"""The structures of the analyzer: steps, judgments and scores."""
from typing import Literal

from pydantic import BaseModel, Field

Outcome = Literal["achieved", "partial", "stopped", "unclear"]


# 1. One command from a Caldera report, in the same shape for every format
class Step(BaseModel):
    report: str
    operation: str
    start: str
    host: str
    paw: str
    time: str
    ability_id: str
    ability_name: str
    description: str
    attack_tactic: str
    attack_id: str
    attack_name: str
    command: str
    status: int
    has_output: bool
    stdout: str
    stderr: str

    @property
    def key(self) -> str:
        return f"{self.operation}|{self.paw}|{self.ability_id}|{self.time}"


# 2. The form that the model fills
class Judgment(BaseModel):
    """Did one command achieve what it was trying to do?"""
    step: str = Field(description="The step label, copied exactly")
    outcome: Outcome = Field(
        description="achieved: the command got its full result. "
        "partial: it got only part of it. stopped: it got nothing. "
        "unclear: the log does not show which"
    )
    evidence: str = Field(
        description="Short text copied exactly from stdout or stderr that "
        "proves the outcome. Empty if there is no output"
    )
    reason: str = Field(description="One sentence")


class Judgments(BaseModel):
    """One judgment for every step."""
    judgments: list[Judgment]


# 3. The final result. Our code calculates it, not the model
class Attempt(BaseModel):
    """One run of an attack, and what we decided about it."""
    phase: Literal["before", "after"]
    operation: str
    host: str
    time: str
    outcome: Outcome
    evidence: str
    reason: str
    decided_by: Literal["llm", "status", "success_check"]


class AttackScore(BaseModel):
    """How well the defense did against one attack ability."""
    ability_id: str
    ability_name: str
    attack_id: str
    attack_name: str
    success_before: float | None
    success_after: float | None
    score: int | None
    attempts: list[Attempt]


class DefenseAnalysis(BaseModel):
    """The score of one D3FEND technique, saved as analysis.json."""
    technique_id: str
    technique: str
    tactic: str
    score: int | None = Field(description="0-100. None if not measurable")
    confidence: Literal["high", "medium", "low", "none"]
    attacks: list[AttackScore]
    notes: list[str]
