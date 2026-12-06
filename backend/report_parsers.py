from typing import Any

from schemas import Finding, MatchedExample


def parse_findings(
    raw_findings: list[Any],
    line_offset: int,
    min_valid_line: int,
    max_valid_line: int,
) -> list[Finding]:
    parsed_list: list[Finding] = []
    for f_item in raw_findings:
        if not isinstance(f_item, dict):
            continue
        try:
            raw_line = int(f_item.get("vulnerable_line", 0))
            adjusted_line = (
                raw_line + line_offset
                if raw_line < min_valid_line and line_offset > 0
                else raw_line
            )
            if min_valid_line <= adjusted_line <= max_valid_line:
                raw_cwe = f_item.get("cwe")
                cwe_str = str(raw_cwe).strip() if raw_cwe else None
                parsed_list.append(
                    Finding(
                        vulnerability_type=str(
                            f_item.get("vulnerability_type", "unknown")
                        ),
                        cwe=cwe_str,
                        vulnerable_line=adjusted_line,
                        explanation=str(f_item.get("explanation", "")),
                        fix=str(f_item.get("fix", "")),
                    )
                )
        except (TypeError, ValueError):
            continue
    return parsed_list


def parse_examples(raw_examples: list[Any]) -> list[MatchedExample]:
    examples: list[MatchedExample] = []
    for ex in raw_examples:
        if not isinstance(ex, dict):
            continue
        if ex.get("id") and ex.get("lecture_topic"):
            examples.append(
                MatchedExample(
                    id=str(ex["id"]),
                    lecture_topic=str(ex["lecture_topic"]),
                    cwe=str(ex["cwe"]).strip() if ex.get("cwe") else None,
                )
            )
    return examples


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, int]] = set()
    unique: list[Finding] = []
    for item in findings:
        key = (item.vulnerability_type.strip().lower(), item.vulnerable_line)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    unique.sort(key=lambda f: f.vulnerable_line)
    return unique


def deduplicate_examples(
    primary: list[MatchedExample],
    secondary: list[MatchedExample],
) -> list[MatchedExample]:
    merged: list[MatchedExample] = []
    seen_ids: set[str] = set()
    for ex in (*primary, *secondary):
        if ex.id and ex.id not in seen_ids:
            seen_ids.add(ex.id)
            merged.append(ex)
    return merged
    