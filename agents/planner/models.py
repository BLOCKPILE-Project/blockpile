"""The structure of the plan that the planner returns."""
from pydantic import BaseModel, Field


class DefensePlan(BaseModel):
    """Implementation plan for one D3FEND technique."""
    technique_id: str = Field(description="D3FEND ID, copied from the input")
    technique: str = Field(description="D3FEND technique name")
    tactic: str = Field(description="D3FEND tactic, copied from the input")
    environment: str = Field(
        description="Target machine, copied from the input"
    )
    feasible: bool = Field(
        description="Can this be implemented in Bash on the target machine?"
    )
    feasibility_reason: str = Field(description="One sentence explaining why")
    goal: str = Field(description="What the defense should achieve")
    parameters: list[str] = Field(
        description="Values the defense needs at run time, as "
        "'name: meaning', for example 'target_pid: process to stop'"
    )
    test_setup: list[str] = Field(
        description="Steps that create a safe test target. Testing only"
    )
    steps: list[str] = Field(
        description="The defense itself, as ordered steps doable in Bash. "
        "Works on the parameters, never on the test target by name"
    )
    success_check: str = Field(
        description="How to verify the defense had the desired effect"
    )
    reversible: bool = Field(
        description="Can the effect of the defense really be undone?"
    )
    rollback: str = Field(
        description="How to undo the defense. If not reversible, say so"
    )
    test_cleanup: list[str] = Field(
        description="Steps that remove everything test_setup created"
    )
