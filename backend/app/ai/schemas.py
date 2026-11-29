from pydantic import BaseModel, ConfigDict, Field


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AnalysisOutput(Strict):
    """Validated AI analyst output. Every provider must produce exactly this shape."""
    explanation: str = Field(min_length=10, max_length=2000)
    why_it_matters: str = Field(min_length=10, max_length=1500)
    exploitation_scenario: str = Field(min_length=10, max_length=1500)
    severity_justification: str = Field(min_length=10, max_length=1000)
    remediation: str = Field(min_length=10, max_length=2000)
    secure_coding_recommendation: str = Field(min_length=10, max_length=1000)
    confidence: float = Field(ge=0, le=1)
    evidence: list[str] = Field(min_length=1, max_length=10)
    limitations: list[str] = Field(default_factory=list, max_length=6)


class RemediationOutput(Strict):
    summary: str = Field(min_length=5, max_length=500)
    explanation: str = Field(min_length=10, max_length=2000)
    before_code: str | None = Field(default=None, max_length=4000)
    after_code: str | None = Field(default=None, max_length=4000)
    side_effects: list[str] = Field(default_factory=list, max_length=6)
    validation_requirements: list[str] = Field(min_length=1, max_length=8)
    confidence: float = Field(ge=0, le=1)
