from pathlib import Path
from typing import Any

import numpy as np
from sentence_transformers import CrossEncoder

from config import RERANKER_MODEL, TOP_K_RERANK
from text_helpers import item_index_text

_fallback_reranker: CrossEncoder | None = None


def get_reranker(reranker_instance: CrossEncoder | None = None) -> CrossEncoder:
    global _fallback_reranker
    if reranker_instance is not None:
        return reranker_instance
    if _fallback_reranker is None:
        reranker_path = Path(RERANKER_MODEL)
        if not reranker_path.is_dir():
            raise FileNotFoundError(
                f"Local reranker model directory not found: {reranker_path}. "
                "Download reranker-model.zip from the GitHub Release and extract "
                "its contents into models/reranker/."
            )
        _fallback_reranker = CrossEncoder(
            str(reranker_path),
            local_files_only=True,
        )
    return _fallback_reranker


def _sigmoid(logits: np.ndarray) -> np.ndarray:
    clipped = np.clip(logits, -30.0, 30.0)
    return (1.0 / (1.0 + np.exp(-clipped))).astype(np.float32)


def rerank_candidates(
    top_rel_candidates: np.ndarray,
    candidate_indices: np.ndarray,
    best_chunks: list[str],
    kb_data: list[dict[str, Any]],
    reranker_instance: CrossEncoder | None = None,
    rrf_scores: np.ndarray | None = None,
) -> list[tuple[int, float]]:
    if len(top_rel_candidates) == 0:
        return []

    rerank_pairs = [
        [
            best_chunks[int(rel)],
            item_index_text(kb_data[int(candidate_indices[int(rel)])]),
        ]
        for rel in top_rel_candidates
    ]

    active_reranker = get_reranker(reranker_instance)
    raw_logits = np.asarray(
        active_reranker.predict(rerank_pairs), dtype=np.float32
    )
    ce_probs = _sigmoid(raw_logits)

    if rrf_scores is not None:
        cand_rrf = np.asarray(
            [rrf_scores[int(rel)] for rel in top_rel_candidates],
            dtype=np.float32,
        )
        rrf_max = float(np.max(cand_rrf))
        rrf_norm = cand_rrf / rrf_max if rrf_max > 0.0 else cand_rrf
        final_scores = (0.55 * ce_probs) + (0.45 * rrf_norm)
    else:
        final_scores = ce_probs

    k_rerank = min(TOP_K_RERANK, len(top_rel_candidates))
    sorted_positions = np.argsort(final_scores)[::-1]

    selected: list[tuple[int, float]] = []
    deferred: list[tuple[int, float]] = []
    seen_cwes: set[str] = set()

    for pos in sorted_positions:
        rel = int(top_rel_candidates[pos])
        score = float(final_scores[pos])
        item = kb_data[int(candidate_indices[rel])]
        cwe = str(item.get("cwe") or "").strip().upper()

        if cwe and cwe in seen_cwes:
            deferred.append((rel, score))
            continue

        if cwe:
            seen_cwes.add(cwe)
        selected.append((rel, score))
        if len(selected) == k_rerank:
            break

    if len(selected) < k_rerank:
        selected.extend(deferred[: k_rerank - len(selected)])

    return selected
    