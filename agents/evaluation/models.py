"""The structure of the code review."""
from typing import Literal

from pydantic import BaseModel, Field

# What we check in every defense: name -> question for the reviewer
CRITERIA = {
    "matches_plan": "Does the defense do every step of the plan, "
    "and nothing outside the technique's definition?",
    "achieves_goal": "Would this really work against a real attacker? "
    "Look for anything that reveals, weakens or bypasses the defense.",
    "validates_input": "Does it refuse missing, invalid or unsafe "
    "parameters before it changes anything?",
    "protects_system": "Does it refuse targets that would break the "
    "machine or destroy existing data?",
    "honest_result": "Is every important command checked, so a failure "
    "can never end with a success message or exit code 0?",
    "safe_to_repeat": "Does a second run leave the right state and "
    "report it correctly, without losing a saved state?",
    "correct_rollback": "Does the rollback undo only what the defense "
    "did, and refuse anything else?",
    "real_success_check": "Does success_check test the real effect, and "
    "never report success when it cannot tell?",
    "isolated_test": "Do test_setup and test_cleanup touch only their "
    "own test target, and is it absent from the defense?",
}

# A failure in one of these rejects the defense, whatever the score is
CRITICAL = {
    "matches_plan", "achieves_goal", "validates_input",
    "protects_system", "honest_result", "real_success_check",
}


# 1. The form that the model fills
class Check(BaseModel):
    """The answer to one review question."""
    criterion: str = Field(description="The criterion name, copied exactly")
    status: Literal["pass", "fail", "not_applicable"]
    evidence: str = Field(
        description="The script name and the line that proves the answer, "
        "or what is missing"
    )
    fix: str = Field(
        description="What to change if it failed. Empty otherwise"
    )


class CodeReview(BaseModel):
    """Review of the scripts of one defense."""
    checks: list[Check] = Field(
        description="Exactly one check for each criterion"
    )


# 2. The final result. Our code calculates it, not the model
class EvaluationResult(BaseModel):
    technique_id: str
    passed: bool
    score: int
    code_problems: list[str]
    checks: list[Check]
    notes: list[str]
    feedback: str