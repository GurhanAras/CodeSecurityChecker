import asyncio
import json
import logging
import time
from pathlib import Path
from typing import Any

import httpx
import numpy as np

from config import (
    EMBED_CONCURRENCY,
    EMBEDDING_MODEL,
    KB_ADAPTER,
    KB_JSON_PATH,
    KB_MATRIX_PATH,
    OLLAMA_BASE_URL,
)

logger = logging.getLogger(__name__)


def _normalize_l2(vector: np.ndarray, item_id: Any = None) -> np.ndarray:
    arr = np.asarray(vector, dtype=np.float32)
    norm = float(np.linalg.norm(arr))
    if norm == 0.0:
        logger.warning(
            "Zero-norm vector for item_id=%s; similarity will be 0.0.",
            item_id,
        )
        return arr
    return (arr / norm).astype(np.float32)


def _extract_code_text(item: dict[str, Any]) -> str:
    raw_code = item.get("vulnerable_code", [])
    code_str = (
        "\n".join(str(line) for line in raw_code)
        if isinstance(raw_code, list)
        else str(raw_code)
    )
    vuln_type = str(item.get("vulnerability_type", "")).strip()
    cwe = str(item.get("cwe") or "").strip()
    explanation = str(item.get("short_explanation", "")).strip()

    meta_parts = [part for part in (vuln_type, cwe) if part]
    header = f"[{' | '.join(meta_parts)}]" if meta_parts else ""
    if explanation:
        header = f"{header} {explanation}".strip()

    return f"{header}\n{code_str}".strip() if header else code_str


def _load_knowledge_base(kb_json_path: Path) -> list[dict[str, Any]]:
    kb_json_path = Path(kb_json_path)
    if not kb_json_path.exists():
        raise FileNotFoundError(
            f"Knowledge base file not found: {kb_json_path.resolve()}"
        )

    with open(kb_json_path, "r", encoding="utf-8") as file:
        raw_data = json.load(file)

    validated_items = KB_ADAPTER.validate_python(raw_data)
    if not validated_items:
        raise ValueError(
            "knowledge_base.json must contain a non-empty list of items."
        )

    return [item.model_dump() for item in validated_items]


def _build_normalized_matrix(
    raw_vectors: list[list[float]],
    kb_data: list[dict[str, Any]],
) -> np.ndarray:
    if not raw_vectors:
        raise ValueError("Cannot build embedding matrix from empty vectors.")

    expected_dim = len(raw_vectors[0])
    normalized_vectors: list[np.ndarray] = []

    for idx, vector in enumerate(raw_vectors):
        item_id = kb_data[idx].get("id", idx)
        if len(vector) != expected_dim:
            raise ValueError(
                f"Embedding dimension mismatch for item id={item_id}: "
                f"expected dimension {expected_dim}, got {len(vector)}"
            )
        normalized_vectors.append(
            _normalize_l2(np.array(vector, dtype=np.float32), item_id=item_id)
        )

    return np.vstack(normalized_vectors).astype(np.float32)


def _save_embeddings_matrix(embeddings: np.ndarray, kb_vectors_path: Path) -> Path:
    target_path = Path(kb_vectors_path)
    if target_path.suffix != ".npy":
        target_path = target_path.with_name(f"{target_path.name}.npy")

    target_path.parent.mkdir(parents=True, exist_ok=True)
    np.save(target_path, embeddings)

    resolved = target_path.resolve()
    if not resolved.exists():
        raise RuntimeError(f"Embedding matrix file could not be saved: {resolved}")

    size_kb = resolved.stat().st_size / 1024.0
    logger.info(
        "Verified file on disk: %s (%.1f KB, shape=%s, dtype=%s)",
        resolved,
        size_kb,
        embeddings.shape,
        embeddings.dtype,
    )
    return resolved


async def _embed_batch(
    client: httpx.AsyncClient,
    texts: list[str],
    batch_idx: int,
    max_retries: int = 3,
    keep_alive: int | str | None = None,
) -> list[list[float]]:
    last_exc: Exception | None = None
    request_body: dict[str, Any] = {
        "model": EMBEDDING_MODEL,
        "input": texts,
    }
    if keep_alive is not None:
        request_body["keep_alive"] = keep_alive

    for attempt in range(1, max_retries + 1):
        try:
            response = await client.post(
                f"{OLLAMA_BASE_URL}/api/embed",
                json=request_body,
            )
            response.raise_for_status()
            payload = response.json()
            embeddings = payload.get("embeddings")
            if not isinstance(embeddings, list) or len(embeddings) != len(texts):
                raise ValueError(
                    f"Invalid batch embedding response for batch={batch_idx}: "
                    f"expected {len(texts)}, got {type(embeddings).__name__}"
                )
            return embeddings
        except (httpx.TimeoutException, httpx.HTTPStatusError) as exc:
            last_exc = exc
            logger.warning(
                "Batch %d failed (attempt %d/%d): %s",
                batch_idx,
                attempt,
                max_retries,
                exc,
            )
            if attempt < max_retries:
                await asyncio.sleep(0.5 * attempt)
            else:
                raise

    raise RuntimeError(f"Failed to embed batch={batch_idx}: {last_exc}")


async def generate_kb_embeddings_batch(
    kb_json_path: Path = KB_JSON_PATH,
    kb_vectors_path: Path = KB_MATRIX_PATH,
    batch_size: int = 32,
    client: httpx.AsyncClient | None = None,
    unload_on_finish: bool = True,
) -> np.ndarray:
    t0 = time.perf_counter()
    kb_data = _load_knowledge_base(kb_json_path)
    texts = [_extract_code_text(item) for item in kb_data]
    raw_vectors: list[list[float]] = []

    async def _run(active_client: httpx.AsyncClient) -> None:
        total = len(texts)
        for batch_idx, start in enumerate(range(0, total, batch_size), start=1):
            chunk = texts[start : start + batch_size]
            is_last = (start + batch_size) >= total
            keep_alive = 0 if (unload_on_finish and is_last) else None

            bt0 = time.perf_counter()
            chunk_vectors = await _embed_batch(
                active_client,
                chunk,
                batch_idx,
                keep_alive=keep_alive,
            )
            raw_vectors.extend(chunk_vectors)
            logger.info(
                "[batch_size=%d] %d/%d completed (%.2fs)",
                batch_size,
                min(start + batch_size, total),
                total,
                time.perf_counter() - bt0,
            )
            if keep_alive == 0:
                logger.info(
                    "Sent keep_alive=0 on final batch; Ollama runner unloaded."
                )

    if client is not None:
        await _run(client)
    else:
        async with httpx.AsyncClient(timeout=180.0) as managed_client:
            await _run(managed_client)

    embeddings = _build_normalized_matrix(raw_vectors, kb_data)
    saved_path = _save_embeddings_matrix(embeddings, kb_vectors_path)

    elapsed = time.perf_counter() - t0
    logger.info(
        "Saved %d embeddings (dim=%d, batch_size=%d) to %s in %.2fs",
        embeddings.shape[0],
        embeddings.shape[1],
        batch_size,
        saved_path,
        elapsed,
    )
    return embeddings


async def generate_kb_embeddings(
    kb_json_path: Path = KB_JSON_PATH,
    kb_vectors_path: Path = KB_MATRIX_PATH,
    concurrency: int = EMBED_CONCURRENCY,
    client: httpx.AsyncClient | None = None,
    batch_size: int = 32,
    unload_on_finish: bool = True,
) -> np.ndarray:
    return await generate_kb_embeddings_batch(
        kb_json_path=kb_json_path,
        kb_vectors_path=kb_vectors_path,
        batch_size=batch_size,
        client=client,
        unload_on_finish=unload_on_finish,
    )


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )
    asyncio.run(generate_kb_embeddings())
    