import json
import logging
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import numpy as np
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from rank_bm25 import BM25Okapi
from sentence_transformers import CrossEncoder

from analyze import router as analyze_router
from config import (
    FRONTEND_ORIGIN,
    KB_ADAPTER,
    KB_JSON_PATH,
    KB_MATRIX_PATH,
    RERANKER_MODEL,
)
from generate_embeddings import generate_kb_embeddings
from sinks import detect_dangerous_sinks

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    force=True,
)
logging.getLogger("retrieval").setLevel(logging.INFO)
logger = logging.getLogger(__name__)

_CODE_TOKEN_RE = re.compile(r"cwe-\d+|[a-zA-Z_][a-zA-Z0-9_]*")


def _tokenize_code(text: str) -> list[str]:
    return _CODE_TOKEN_RE.findall(text.lower())


def _normalize_rows(matrix: np.ndarray) -> np.ndarray:
    if matrix.ndim != 2 or matrix.shape[0] == 0:
        return matrix
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    safe_norms = np.where(norms == 0.0, 1.0, norms)
    return (matrix / safe_norms).astype(np.float32)


def _build_bm25(kb_data: list[dict[str, Any]]) -> BM25Okapi | None:
    if not kb_data:
        return None

    corpus: list[list[str]] = []
    for item in kb_data:
        raw_code = item.get("vulnerable_code", [])
        code_text = (
            "\n".join(str(line) for line in raw_code)
            if isinstance(raw_code, list)
            else str(raw_code)
        )
        item_lang = str(item.get("language") or "").strip() or None
        vuln_type = str(item.get("vulnerability_type") or "")
        cwe = str(item.get("cwe") or "")
        explanation = str(item.get("short_explanation") or "")
        sink_tokens = [
            hit.symbol.lower()
            for hit in detect_dangerous_sinks(code_text, language=item_lang)
        ]

        tokens = (
            _tokenize_code(code_text)
            + _tokenize_code(vuln_type)
            + _tokenize_code(cwe)
            + _tokenize_code(explanation)
            + sink_tokens
        )
        corpus.append(tokens)

    return BM25Okapi(corpus)


def _load_knowledge_base(kb_json_path: Path) -> list[dict[str, Any]]:
    if not kb_json_path.exists():
        raise FileNotFoundError(
            f"Knowledge base file not found: {kb_json_path}"
        )

    with open(kb_json_path, "r", encoding="utf-8") as file:
        raw_data = json.load(file)

    validated_items = KB_ADAPTER.validate_python(raw_data)
    if not validated_items:
        raise ValueError(
            "knowledge_base.json must contain a non-empty list of items."
        )

    return [item.model_dump() for item in validated_items]


def _load_valid_matrix(
    kb_matrix_path: Path,
    expected_rows: int,
) -> np.ndarray | None:
    has_content = (
        kb_matrix_path.exists() and kb_matrix_path.stat().st_size > 0
    )
    if not has_content:
        return None

    try:
        matrix = np.load(kb_matrix_path)
    except Exception as exc:
        logger.warning(
            "Could not load matrix from %s: %s",
            kb_matrix_path,
            exc,
        )
        return None

    is_valid_shape = (
        matrix.ndim == 2
        and matrix.shape[0] == expected_rows
        and matrix.shape[1] > 0
    )
    if not is_valid_shape:
        logger.warning(
            "Matrix shape mismatch in %s: got %s, "
            "expected (%d, D > 0).",
            kb_matrix_path,
            matrix.shape,
            expected_rows,
        )
        return None

    return _normalize_rows(matrix)


@asynccontextmanager
async def lifespan(app: FastAPI):
    kb_data = _load_knowledge_base(KB_JSON_PATH)

    app.state.kb_data = kb_data
    app.state.bm25 = _build_bm25(kb_data)
    app.state.kb_matrix = _load_valid_matrix(KB_MATRIX_PATH, len(kb_data))
    app.state.http_client = httpx.AsyncClient(timeout=180.0)

    if app.state.kb_matrix is None:
        logger.info("Generating embeddings at %s...", KB_MATRIX_PATH)
        try:
            matrix = await generate_kb_embeddings(
                kb_json_path=KB_JSON_PATH,
                kb_vectors_path=KB_MATRIX_PATH,
                client=app.state.http_client,
                batch_size=32,
                unload_on_finish=True,
            )
            app.state.kb_matrix = _normalize_rows(matrix)
            logger.info("Vectors successfully generated and saved.")
        except Exception as exc:
            logger.warning(
                "Could not generate embeddings at startup: %s",
                exc,
            )
            logger.info(
                "Embeddings unavailable; running with BM25 and LLM "
                "fallback until vectors are generated.",
            )

    reranker_path = Path(RERANKER_MODEL)
    if not reranker_path.is_dir():
        raise FileNotFoundError(
            f"Local reranker model directory not found: {reranker_path}. "
            "Download reranker-model.zip from the GitHub Release and extract "
            "its contents into models/reranker/."
        )

    app.state.reranker = CrossEncoder(
        str(reranker_path),
        local_files_only=True,
    )
    logger.info("Local CrossEncoder loaded from %s", reranker_path)

    yield

    if app.state.http_client is not None:
        await app.state.http_client.aclose()
        app.state.http_client = None
    app.state.reranker = None
    if isinstance(app.state.kb_data, list):
        app.state.kb_data.clear()
    app.state.bm25 = None
    app.state.kb_matrix = None


app = FastAPI(
    title="Local Code Security Checker",
    description="RAG and Ollama-powered security analysis API",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[FRONTEND_ORIGIN],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(analyze_router)
