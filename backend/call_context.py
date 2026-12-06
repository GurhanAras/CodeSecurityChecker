import re

from ast_chunks import CodeChunk

_FUNC_SIG_RE = re.compile(
    r"^\s*(?:static\s+|inline\s+|const\s+|extern\s+)*[A-Za-z_][\w\s\*\[\]]*?\b([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:const\s*)?(\{?)\s*$"
)
_PREPROC_RE = re.compile(r"^\s*#")


def _find_function_body_bounds(
    lines: list[str],
    sig_line: int,
    has_inline_brace: bool,
) -> tuple[int, int] | None:
    total_lines = len(lines)
    brace_line: int | None = sig_line if has_inline_brace else None

    if brace_line is None:
        lookahead_end = min(total_lines, sig_line + 4)
        for scan_no in range(sig_line + 1, lookahead_end + 1):
            stripped = lines[scan_no - 1].strip()
            if not stripped or _PREPROC_RE.match(stripped):
                continue
            if stripped.startswith("{"):
                brace_line = scan_no
                break
            break

    if brace_line is None:
        return None

    brace_depth = 0
    found_open = False
    end_line = brace_line

    for scan_no in range(brace_line, total_lines + 1):
        for ch in lines[scan_no - 1]:
            if ch == "{":
                brace_depth += 1
                found_open = True
            elif ch == "}" and found_open:
                brace_depth -= 1
        end_line = scan_no
        if found_open and brace_depth <= 0:
            return sig_line, end_line

    return None


def _extract_called_function_definitions(
    code_snippet: str,
    target_chunk: CodeChunk,
) -> list[str]:
    lines = code_snippet.splitlines()
    total_lines = len(lines)
    if total_lines == 0:
        return []

    definitions: dict[str, tuple[int, int]] = {}

    line_no = 1
    while line_no <= total_lines:
        if target_chunk.start_line <= line_no <= target_chunk.end_line:
            line_no += 1
            continue

        match = _FUNC_SIG_RE.match(lines[line_no - 1])
        if match:
            func_name = match.group(1)
            has_inline_brace = bool(match.group(2))
            bounds = _find_function_body_bounds(
                lines=lines,
                sig_line=line_no,
                has_inline_brace=has_inline_brace,
            )
            if bounds is not None:
                start_ln, end_ln = bounds
                definitions[func_name] = (start_ln, end_ln)
                line_no = end_ln + 1
                continue

        line_no += 1

    called_lines: list[str] = []
    for func_name, (start_ln, end_ln) in definitions.items():
        if func_name == target_chunk.name:
            continue
        call_re = re.compile(rf"\b{re.escape(func_name)}\s*\(")
        if call_re.search(target_chunk.code):
            for ln in range(start_ln, min(end_ln, start_ln + 40) + 1):
                called_lines.append(f"{ln}: {lines[ln - 1]}")

    return called_lines


def build_call_and_struct_context(
    code_snippet: str,
    target_chunk: CodeChunk,
) -> str:
    lines = code_snippet.splitlines()
    context_lines: list[str] = []

    if target_chunk.name and target_chunk.name not in ("<snippet>", "<function>"):
        call_pattern = re.compile(rf"\b{re.escape(target_chunk.name)}\s*\(")
        for line_no, line in enumerate(lines, start=1):
            if target_chunk.start_line <= line_no <= target_chunk.end_line:
                continue
            if call_pattern.search(line):
                context_lines.append(f"{line_no}: {line}")

    context_lines.extend(
        _extract_called_function_definitions(code_snippet, target_chunk)
    )

    struct_pattern = re.compile(r"^\s*(typedef\s+)?struct\b")
    for line_no, line in enumerate(lines, start=1):
        if target_chunk.start_line <= line_no <= target_chunk.end_line:
            continue
        if struct_pattern.match(line):
            end_idx = min(len(lines), line_no + 12)
            for inner_no in range(line_no, end_idx + 1):
                context_lines.append(f"{inner_no}: {lines[inner_no - 1]}")

    if not context_lines:
        return ""
    unique_lines = list(dict.fromkeys(context_lines))
    return "\n".join(unique_lines[:45])
    