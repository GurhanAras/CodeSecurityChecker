from typing import Literal, Self

from pydantic import BaseModel, Field, field_validator, model_validator


class KnowledgeBaseItem(BaseModel):
    id: str = Field(min_length=1)
    language: Literal["c", "php", "js"]
    vulnerability_type: str = Field(min_length=1)
    cwe: str | None = Field(default=None)
    lecture_topic: str = Field(min_length=1)
    is_vulnerable: bool = Field(default=True)
    vulnerable_code: list[str] | str | None = Field(default=None)
    safe_code: list[str] | str | None = Field(default=None)
    vulnerable_line: int = Field(default=0, ge=0)
    short_explanation: str = Field(min_length=1)

    @model_validator(mode="after")
    def validate_code_and_line(self) -> Self:
        if not self.vulnerable_code and not self.safe_code:
            raise ValueError("Either vulnerable_code or safe_code must be provided.")
        if self.is_vulnerable and self.vulnerable_line < 1:
            raise ValueError("vulnerable_line must be >= 1 when is_vulnerable is True.")
        return self


class Finding(BaseModel):
    explanation: str = Field(
        description="Clear explanation of why this line is vulnerable",
    )
    vulnerability_type: str = Field(
        description="Detected vulnerability, e.g. buffer_overflow",
    )
    cwe: str | None = Field(
        default=None,
        description="CWE identifier if applicable, e.g. CWE-119",
    )
    vulnerable_line: int = Field(
        ge=1,
        description="1-based line number in the analyzed code",
    )
    fix: str = Field(
        description="Concrete remediation or safe code replacement",
    )


class MatchedExample(BaseModel):
    id: str
    lecture_topic: str
    cwe: str | None = Field(
        default=None,
        description="CWE identifier from the knowledge base item",
    )
    is_vulnerable: bool = True


class LLMAnalysisOutput(BaseModel):
    reasoning: str = Field(
        description=(
            "Briefly list existing bounds checks (both source/input length and "
            "destination buffer capacity) and lifecycle guards already present "
            "in the code before deciding if any real vulnerability remains."
        ),
    )
    findings: list[Finding] = Field(default_factory=list)


class VulnerabilityReport(BaseModel):
    vulnerable: bool
    findings: list[Finding] = Field(default_factory=list)
    matched_examples: list[MatchedExample] = Field(default_factory=list)

    @model_validator(mode="after")
    def sync_vulnerable_flag(self) -> Self:
        self.vulnerable = len(self.findings) > 0
        return self


class AnalyzeRequest(BaseModel):
    language: Literal["c", "php", "js"] = Field(
        description="Programming language: c, php, or js",
    )
    code_snippet: str = Field(
        min_length=1,
        max_length=16000,
        description="Code snippet to analyze (string or list of lines)",
    )

    @field_validator("code_snippet", mode="before")
    @classmethod
    def join_code_lines(cls, value: object) -> object:
        if isinstance(value, list):
            if not all(isinstance(line, str) for line in value):
                raise ValueError("code_snippet list items must be strings.")
            return "\n".join(line.rstrip("\r\n") for line in value)
        return value

    @field_validator("code_snippet")
    @classmethod
    def validate_non_whitespace(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Code snippet cannot contain only whitespace.")
        return value
