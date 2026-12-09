from typing import Any

import numpy as np

from ast_chunks import CodeChunk


def normalize_l2(vector: np.ndarray) -> np.ndarray:
    arr = np.asarray(vector, dtype=np.float32)
    norm = float(np.linalg.norm(arr))
    if norm == 0.0:
        return arr
    return (arr / norm).astype(np.float32)


def item_code_str(item: dict[str, Any]) -> str:
    is_vuln = bool(item.get("is_vulnerable", True))
    if is_vuln:
        raw_code = item.get("vulnerable_code") or item.get("safe_code") or []
    else:
        raw_code = item.get("safe_code") or item.get("vulnerable_code") or []

    if isinstance(raw_code, list):
        return "\n".join(str(line) for line in raw_code)
    return str(raw_code)


def item_index_text(item: dict[str, Any]) -> str:
    code_str = item_code_str(item)
    status = "SAFE EXAMPLE" if not item.get("is_vulnerable", True) else "VULNERABLE"
    vuln_type = str(item.get("vulnerability_type", "")).strip()
    cwe = str(item.get("cwe") or "").strip()
    explanation = str(item.get("short_explanation", "")).strip()
    parts = [p for p in (status, vuln_type, cwe, explanation) if p]
    header = " | ".join(parts)
    return f"{header}\n{code_str}".strip() if header else code_str


def normalize_chunks(
    code_snippet: str,
    chunks: list[str] | list[CodeChunk],
) -> list[CodeChunk]:
    total_lines = max(len(code_snippet.splitlines()), 1)
    normalized: list[CodeChunk] = []
    for item in chunks:
        if isinstance(item, CodeChunk):
            normalized.append(item)
        else:
            normalized.append(
                CodeChunk(code=str(item), start_line=1, end_line=total_lines)
            )
    return normalized or [
        CodeChunk(code=code_snippet, start_line=1, end_line=total_lines)
    ]
    