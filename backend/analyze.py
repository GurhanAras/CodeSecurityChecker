import asyncio
import json
import logging
from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, Request

from ast_chunks import CodeChunk, extract_function_chunks_ast
from call_context import build_call_and_struct_context
from config import (
    FUNCTION_SPLIT_LINE_THRESHOLD,
    LLM_CONCURRENCY,
    LLM_MODEL,
    OLLAMA_BASE_URL,
)
from prompt_builder import (
    build_analysis_prompt,
    format_numbered_lines,
    format_sink_hints,
)
from report_parsers import deduplicate_findings, parse_findings
from retrieval import _retrieve_context
from schemas import (
    AnalyzeRequest,
    Finding,
    LLMAnalysisOutput,
    MatchedExample,
    VulnerabilityReport,
)

logger = logging.getLogger(__name__)
router = APIRouter()

CANONICAL_CWE_MAP: dict[str, tuple[str, set[str]]] = {
    "buffer_overflow": ("CWE-120", {"CWE-119", "CWE-120", "CWE-787"}),
    "out_of_bounds_write": ("CWE-787", {"CWE-119", "CWE-787"}),
    "out_of_bounds_read": ("CWE-125", {"CWE-119", "CWE-125"}),
    "integer_overflow": ("CWE-190", {"CWE-190", "CWE-119"}),
    "command_injection": ("CWE-78", {"CWE-78"}),
    "os_command_injection": ("CWE-78", {"CWE-78"}),
    "null_pointer_dereference": ("CWE-476", {"CWE-476"}),
    "use_after_free": ("CWE-416", {"CWE-416"}),
    "dangling_pointer": ("CWE-416", {"CWE-416"}),
    "double_free": ("CWE-415", {"CWE-415"}),
    "memory_leak": ("CWE-401", {"CWE-401"}),
    "uninitialized_memory_read": ("CWE-908", {"CWE-908"}),
    "sql_injection": ("CWE-89", {"CWE-89"}),
    "xss": ("CWE-79", {"CWE-79"}),
    "cross_site_scripting": ("CWE-79", {"CWE-79"}),
    "path_traversal": ("CWE-22", {"CWE-22"}),
    "directory_traversal": ("CWE-22", {"CWE-22"}),
    "nosql_injection": ("CWE-943", {"CWE-943"}),
    "code_injection": ("CWE-94", {"CWE-94", "CWE-95"}),
    "insecure_deserialization": ("CWE-502", {"CWE-502"}),
    "ssrf": ("CWE-918", {"CWE-918"}),
    "server_side_request_forgery": ("CWE-918", {"CWE-918"}),
    "csrf": ("CWE-352", {"CWE-352"}),
    "cross_site_request_forgery": ("CWE-352", {"CWE-352"}),
    "improper_authentication": ("CWE-287", {"CWE-287"}),
    "auth_session": ("CWE-287", {"CWE-287", "CWE-384"}),
    "missing_authentication": ("CWE-306", {"CWE-306"}),
}

def _apply_cwe_fallback(
    findings: list[Finding],
    matched_examples: list[MatchedExample],
) -> None:
    fallback_cwe = next((ex.cwe for ex in matched_examples if ex.cwe), None)
    for finding in findings:
        vtype = (finding.vulnerability_type or "").strip().lower()
        current_cwe = (finding.cwe or "").strip().upper()

        if vtype in CANONICAL_CWE_MAP:
            default_cwe, valid_cwes = CANONICAL_CWE_MAP[vtype]
            if current_cwe not in valid_cwes:
                finding.cwe = default_cwe
        elif not current_cwe and fallback_cwe:
            finding.cwe = fallback_cwe


async def _run_single_llm_analysis(
    client: httpx.AsyncClient,
    language: str,
    target_numbered_code: str,
    context_text: str,
    sink_hints: str,
    extra_context: str,
    line_offset: int,
    min_valid_line: int,
    max_valid_line: int,
) -> list[Finding]:
    prompt = build_analysis_prompt(
        language=language,
        target_numbered_code=target_numbered_code,
        context_text=context_text,
        sink_hints=sink_hints,
        extra_context=extra_context,
    )

    gen_response = await client.post(
        f"{OLLAMA_BASE_URL}/api/generate",
        json={
            "model": LLM_MODEL,
            "prompt": prompt,
            "format": LLMAnalysisOutput.model_json_schema(),
            "stream": False,
            "options": {
                "temperature": 0,
                "num_ctx": 8192,
            },
        },
    )
    gen_response.raise_for_status()

    raw_output = gen_response.json().get("response", "{}")
    parsed = json.loads(raw_output)

    reasoning_text = parsed.get("reasoning", "")
    if reasoning_text:
        logger.info(
            "[LLM][REASONING][%d-%d] %s",
            min_valid_line,
            max_valid_line,
            reasoning_text,
        )

    return parse_findings(
        parsed.get("findings", []),
        line_offset=line_offset,
        min_valid_line=min_valid_line,
        max_valid_line=max_valid_line,
    )


@router.post("/analyze", response_model=VulnerabilityReport)
async def analyze_code(
    payload: AnalyzeRequest,
    request: Request,
) -> VulnerabilityReport:
    kb_data: list[dict[str, Any]] = getattr(request.app.state, "kb_data", [])
    kb_matrix = getattr(request.app.state, "kb_matrix", None)
    bm25 = getattr(request.app.state, "bm25", None)
    reranker_instance = getattr(request.app.state, "reranker", None)
    shared_client: httpx.AsyncClient | None = getattr(
        request.app.state, "http_client", None
    )

    lines = payload.code_snippet.splitlines()
    if not lines:
        raise HTTPException(status_code=400, detail="Boş kod gönderilemez.")

    max_line = len(lines)
    chunks: list[CodeChunk] = extract_function_chunks_ast(
        payload.code_snippet,
        payload.language,
    )

    async def _execute_analysis(client: httpx.AsyncClient) -> VulnerabilityReport:
        top_matches, matched_examples = await _retrieve_context(
            client=client,
            code_snippet=payload.code_snippet,
            language=payload.language,
            chunks=chunks,
            kb_data=kb_data,
            kb_matrix=kb_matrix,
            bm25=bm25,
            reranker_instance=reranker_instance,
        )

        context_text = (
            json.dumps(top_matches, ensure_ascii=False)
            if top_matches
            else "Benzer geçmiş kayıt bulunamadı."
        )

        should_split_functions = (
            max_line > FUNCTION_SPLIT_LINE_THRESHOLD
            and len(chunks) > 1
            and not (len(chunks) == 1 and chunks[0].name == "<snippet>")
        )

        if not should_split_functions:
            findings = await _run_single_llm_analysis(
                client=client,
                language=payload.language,
                target_numbered_code=format_numbered_lines(lines, 1, max_line),
                context_text=context_text,
                sink_hints=format_sink_hints(
                    lines, 1, max_line, language=payload.language
                ),
                extra_context="",
                line_offset=0,
                min_valid_line=1,
                max_valid_line=max_line,
            )
            unique_findings = deduplicate_findings(findings)
            _apply_cwe_fallback(unique_findings, matched_examples)
            return VulnerabilityReport(
                vulnerable=len(unique_findings) > 0,
                findings=unique_findings,
                matched_examples=matched_examples,
            )

        semaphore = asyncio.Semaphore(LLM_CONCURRENCY)

        async def _analyze_chunk(ch: CodeChunk) -> list[Finding]:
            async with semaphore:
                return await _run_single_llm_analysis(
                    client=client,
                    language=payload.language,
                    target_numbered_code=format_numbered_lines(
                        lines, ch.start_line, ch.end_line
                    ),
                    context_text=context_text,
                    sink_hints=format_sink_hints(
                        lines,
                        ch.start_line,
                        ch.end_line,
                        language=payload.language,
                    ),
                    extra_context=build_call_and_struct_context(
                        payload.code_snippet, ch
                    ),
                    line_offset=ch.start_line - 1,
                    min_valid_line=ch.start_line,
                    max_valid_line=ch.end_line,
                )

        chunk_results = await asyncio.gather(
            *(_analyze_chunk(ch) for ch in chunks)
        )

        all_findings: list[Finding] = []
        for c_findings in chunk_results:
            all_findings.extend(c_findings)

        unique_findings = deduplicate_findings(all_findings)
        _apply_cwe_fallback(unique_findings, matched_examples)

        return VulnerabilityReport(
            vulnerable=len(unique_findings) > 0,
            findings=unique_findings,
            matched_examples=matched_examples,
        )

    try:
        if shared_client is not None:
            return await _execute_analysis(shared_client)
        async with httpx.AsyncClient(timeout=120.0) as managed_client:
            return await _execute_analysis(managed_client)
    except httpx.ReadTimeout:
        raise HTTPException(
            status_code=504, detail="Ollama 120 saniyede yanıt veremedi."
        )
    except httpx.HTTPStatusError as exc:
        raise HTTPException(
            status_code=502,
            detail=(
                f"Ollama HTTP hatası ({exc.response.status_code}): "
                f"{exc.response.text}"
            ),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Analiz motoru hatası: {str(exc)}"
        )
        