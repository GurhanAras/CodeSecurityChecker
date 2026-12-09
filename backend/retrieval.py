import asyncio
import logging
import re
from typing import Any

import httpx
import numpy as np
from sentence_transformers import CrossEncoder

from ast_chunks import CodeChunk
from config import (
    EMBEDDING_MODEL,
    OLLAMA_BASE_URL,
    RRF_K,
    SIMILARITY_THRESHOLD,
    TOP_K_RETRIEVAL,
)
from reranker import rerank_candidates
from schemas import MatchedExample
from sinks import detect_dangerous_sinks
from text_helpers import normalize_chunks, normalize_l2

logger = logging.getLogger(__name__)

_CODE_TOKEN_RE = re.compile(r"cwe-\d+|[a-zA-Z_][a-zA-Z0-9_]*")
RERANK_SCORE_THRESHOLD = 0.25


def _tokenize_code(text: str) -> list[str]:
    return _CODE_TOKEN_RE.findall(text.lower())


def _get_language_indices(
    kb_data: list[dict[str, Any]],
    language: str,
) -> np.ndarray:
    target_lang = language.strip().lower()
    matching = [
        idx
        for idx, item in enumerate(kb_data)
        if str(item.get("language", "")).strip().lower() == target_lang
    ]
    if not matching:
        return np.arange(len(kb_data), dtype=np.int64)
    return np.array(matching, dtype=np.int64)


async def _embed_query_texts(
    client: httpx.AsyncClient,
    texts: list[str],
) -> list[list[float]] | None:
    if not texts:
        return []
    resp = await client.post(
        f"{OLLAMA_BASE_URL}/api/embed",
        json={"model": EMBEDDING_MODEL, "input": texts},
    )
    resp.raise_for_status()
    embeddings = resp.json().get("embeddings")
    if isinstance(embeddings, list) and len(embeddings) == len(texts):
        return embeddings
    return None


async def _score_chunks(
    client: httpx.AsyncClient,
    code_snippet: str,
    language: str,
    normalized_chunks: list[CodeChunk],
    candidate_indices: np.ndarray,
    kb_matrix: np.ndarray | None,
    bm25: Any,
) -> tuple[np.ndarray, np.ndarray, list[str]]:
    n_candidates = len(candidate_indices)
    sub_bm25_scores = np.zeros(n_candidates, dtype=np.float32)
    sub_vector_scores = np.zeros(n_candidates, dtype=np.float32)
    best_chunk_scores = np.full(n_candidates, -1.0, dtype=np.float32)
    best_chunk_for_candidate: list[str] = [code_snippet] * n_candidates

    has_vectors = kb_matrix is not None and kb_matrix.size > 0
    sub_matrix = kb_matrix[candidate_indices] if has_vectors else None

    chunk_vectors: list[np.ndarray | None] = [None] * len(normalized_chunks)
    if has_vectors and sub_matrix is not None:
        raw_vectors = await _embed_query_texts(
            client, [ch.code for ch in normalized_chunks]
        )
        if raw_vectors is not None:
            for idx, raw_vec in enumerate(raw_vectors):
                if (
                    isinstance(raw_vec, list)
                    and len(raw_vec) == sub_matrix.shape[1]
                ):
                    chunk_vectors[idx] = normalize_l2(
                        np.array(raw_vec, dtype=np.float32)
                    )

    per_chunk_scores = np.zeros(n_candidates, dtype=np.float32)
    for idx, ch in enumerate(normalized_chunks):
        per_chunk_scores.fill(0.0)

        if bm25 is not None:
            sinks = [
                hit.symbol.lower()
                for hit in detect_dangerous_sinks(ch.code, language=language)
            ]
            tokens = _tokenize_code(ch.code) + sinks
            full_bm25 = np.array(bm25.get_scores(tokens), dtype=np.float32)
            bm25_sub = full_bm25[candidate_indices]
            sub_bm25_scores = np.maximum(sub_bm25_scores, bm25_sub)
            per_chunk_scores += bm25_sub

        vec = chunk_vectors[idx]
        if has_vectors and sub_matrix is not None and vec is not None:
            sim_scores = np.dot(sub_matrix, vec).astype(np.float32)
            sub_vector_scores = np.maximum(sub_vector_scores, sim_scores)
            per_chunk_scores += sim_scores * 10.0

        for rel in range(n_candidates):
            if per_chunk_scores[rel] > best_chunk_scores[rel]:
                best_chunk_scores[rel] = per_chunk_scores[rel]
                best_chunk_for_candidate[rel] = ch.code

    return sub_bm25_scores, sub_vector_scores, best_chunk_for_candidate


def _compute_rrf_scores(
    sub_bm25_scores: np.ndarray,
    sub_vector_scores: np.ndarray,
    has_vectors: bool,
) -> np.ndarray:
    n_candidates = len(sub_bm25_scores)
    rrf_scores = np.zeros(n_candidates, dtype=np.float32)
    bm25_ranks = {
        rel: rank for rank, rel in enumerate(np.argsort(sub_bm25_scores)[::-1])
    }

    if has_vectors:
        vector_ranks = {
            rel: rank
            for rank, rel in enumerate(np.argsort(sub_vector_scores)[::-1])
        }
        for rel in range(n_candidates):
            rrf_scores[rel] = (1.0 / (RRF_K + vector_ranks[rel])) + (
                1.0 / (RRF_K + bm25_ranks[rel])
            )
    else:
        for rel in range(n_candidates):
            rrf_scores[rel] = 1.0 / (RRF_K + bm25_ranks[rel])

    return rrf_scores


async def _retrieve_context(
    client: httpx.AsyncClient,
    code_snippet: str,
    language: str,
    chunks: list[str] | list[CodeChunk],
    kb_data: list[dict[str, Any]],
    kb_matrix: np.ndarray | None,
    bm25: Any,
    reranker_instance: CrossEncoder | None = None,
) -> tuple[list[dict[str, Any]], list[MatchedExample]]:
    if not kb_data:
        logger.info("[RETRIEVAL] kb_data empty, returning []")
        return [], []

    n_items = len(kb_data)
    candidate_indices = _get_language_indices(kb_data, language)
    if len(candidate_indices) == 0:
        logger.info("[RETRIEVAL] no candidates for lang=%s", language)
        return [], []

    normalized_chunks = normalize_chunks(code_snippet, chunks)
    has_vectors = (
        kb_matrix is not None
        and kb_matrix.ndim == 2
        and kb_matrix.shape[0] == n_items
    )

    logger.info(
        "[RETRIEVAL] lang=%s chunks=%d candidates=%d has_vectors=%s thresh=%.2f top_k=%d",
        language,
        len(normalized_chunks),
        len(candidate_indices),
        has_vectors,
        SIMILARITY_THRESHOLD,
        TOP_K_RETRIEVAL,
    )

    sub_bm25, sub_vec, best_chunks = await _score_chunks(
        client=client,
        code_snippet=code_snippet,
        language=language,
        normalized_chunks=normalized_chunks,
        candidate_indices=candidate_indices,
        kb_matrix=kb_matrix if has_vectors else None,
        bm25=bm25,
    )

    rrf_scores = _compute_rrf_scores(sub_bm25, sub_vec, has_vectors)
    k_retrieve = min(TOP_K_RETRIEVAL, len(candidate_indices))
    top_rel_candidates = np.argsort(rrf_scores)[-k_retrieve:][::-1]

    rrf_summary = [
        f"#{pos} {kb_data[int(candidate_indices[rel])].get('id', f'kb-{int(candidate_indices[rel])}')}"
        f"({kb_data[int(candidate_indices[rel])].get('cwe')}) "
        f"rrf={float(rrf_scores[rel]):.4f} vec={float(sub_vec[rel]):.3f} bm25={float(sub_bm25[rel]):.2f}"
        for pos, rel in enumerate(top_rel_candidates, start=1)
    ]
    logger.info("[RETRIEVAL][RRF_TOP] %s", " | ".join(rrf_summary))

    reranked_items = await asyncio.to_thread(
        rerank_candidates,
        top_rel_candidates=top_rel_candidates,
        candidate_indices=candidate_indices,
        best_chunks=best_chunks,
        kb_data=kb_data,
        reranker_instance=reranker_instance,
        rrf_scores=rrf_scores,
    )

    rerank_summary = [
        f"#{pos} {kb_data[int(candidate_indices[rel])].get('id', f'kb-{int(candidate_indices[rel])}')}"
        f"({kb_data[int(candidate_indices[rel])].get('cwe')}) "
        f"score={score:.4f} vec={float(sub_vec[rel]):.3f}"
        for pos, (rel, score) in enumerate(reranked_items, start=1)
    ]
    logger.info("[RETRIEVAL][RERANK_TOP] %s", " | ".join(rerank_summary))

    matched_items: list[dict[str, Any]] = []
    matched_examples: list[MatchedExample] = []

    for rel_idx, rerank_score in reranked_items:
        kb_idx = int(candidate_indices[rel_idx])
        vec_sim = float(sub_vec[rel_idx]) if has_vectors else 1.0
        item = kb_data[kb_idx]
        item_id = str(item.get("id", f"kb-{kb_idx}"))

        if rerank_score < RERANK_SCORE_THRESHOLD or (
            has_vectors and vec_sim < SIMILARITY_THRESHOLD
        ):
            logger.info(
                "[RETRIEVAL][SKIPPED] id=%s cwe=%s vec=%.3f score=%.4f",
                item_id,
                item.get("cwe"),
                vec_sim,
                rerank_score,
            )
            continue

        cwe_val = str(item["cwe"]).strip() if item.get("cwe") else None
        is_vuln = bool(item.get("is_vulnerable", True))
        code_lines = (
            item.get("vulnerable_code")
            if is_vuln
            else (item.get("safe_code") or item.get("vulnerable_code"))
        )

        matched_items.append(
            {
                "id": item_id,
                "language": item.get("language", ""),
                "is_vulnerable": is_vuln,
                "vulnerability_type": item.get("vulnerability_type", ""),
                "cwe": cwe_val,
                "lecture_topic": item.get("lecture_topic", ""),
                "vulnerable_line": item.get("vulnerable_line", 0),
                "short_explanation": item.get("short_explanation", ""),
                "code": code_lines or [],
            }
        )
        matched_examples.append(
            MatchedExample(
                id=item_id,
                lecture_topic=str(item.get("lecture_topic", "General Security")),
                cwe=cwe_val,
                is_vulnerable=is_vuln,
            )
        )

    logger.info(
        "[RETRIEVAL][MATCHED] %s",
        [(ex.id, ex.cwe) for ex in matched_examples],
    )
    return matched_items, matched_examples
    