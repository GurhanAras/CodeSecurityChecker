from dataclasses import dataclass
from typing import Any

from tree_sitter import Parser
from tree_sitter_language_pack import get_language

_TARGET_FUNCTION_NODES = {
    "function_definition",
    "function_declaration",
    "method_declaration",
    "method_definition",
    "arrow_function",
}

_LANGUAGE_MAP = {
    "c": "c",
    "php": "php",
    "js": "javascript",
}


@dataclass(slots=True)
class CodeChunk:
    code: str
    start_line: int
    end_line: int
    name: str = "<snippet>"


def _extract_function_name(node: Any, source_bytes: bytes) -> str:
    for child in node.children:
        if child.type in ("identifier", "field_identifier", "property_identifier"):
            return source_bytes[child.start_byte : child.end_byte].decode(
                "utf-8", errors="replace"
            )
        if child.type == "function_declarator":
            for sub in child.children:
                if sub.type in ("identifier", "parenthesized_declarator"):
                    text = source_bytes[sub.start_byte : sub.end_byte].decode(
                        "utf-8", errors="replace"
                    )
                    cleaned = text.strip("()* ")
                    if cleaned:
                        return cleaned
    return "<function>"


def extract_function_chunks_ast(
    code_snippet: str,
    language: str,
) -> list[CodeChunk]:
    lines = code_snippet.splitlines()
    total_lines = max(len(lines), 1)
    fallback = [
        CodeChunk(
            code=code_snippet,
            start_line=1,
            end_line=total_lines,
            name="<snippet>",
        )
    ]

    parser_lang = _LANGUAGE_MAP.get(language.strip().lower())
    if not parser_lang:
        return fallback

    try:
        parser = Parser(get_language(parser_lang))
        source_bytes = code_snippet.encode("utf-8")
        tree = parser.parse(source_bytes)

        chunks: list[CodeChunk] = []

        def traverse(node: Any) -> None:
            if node.type in _TARGET_FUNCTION_NODES:
                start_line = int(node.start_point[0]) + 1
                end_line = max(int(node.end_point[0]) + 1, start_line)
                func_code = source_bytes[node.start_byte : node.end_byte].decode(
                    "utf-8", errors="replace"
                )
                func_name = _extract_function_name(node, source_bytes)
                chunks.append(
                    CodeChunk(
                        code=func_code,
                        start_line=start_line,
                        end_line=end_line,
                        name=func_name,
                    )
                )
            for child in node.children:
                traverse(child)

        traverse(tree.root_node)
        return chunks if chunks else fallback
    except Exception:
        return fallback


def extract_functions_ast(code_snippet: str, language: str) -> list[str]:
    return [
        chunk.code for chunk in extract_function_chunks_ast(code_snippet, language)
    ]
    