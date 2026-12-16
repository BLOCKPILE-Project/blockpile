"""The structure of the choice that the attack selector returns."""
from typing import Literal

from pydantic import BaseModel, Field


class AttackSelection(BaseModel):
    """The attack chosen to test one defense in Caldera."""
    technique_id: str = Field(description="D3FEND ID, copied from the input")
    platform: str = Field(description="Caldera platform, copied from the input")
    attack_id: str = Field(
        description="ATT&CK ID of the chosen technique, copied exactly "
        "from the candidate list"
    )
    attack_name: str = Field(description="ATT&CK name of that technique")
    ability_id: str = Field(
        description="ID of the chosen Stockpile ability, copied exactly "
        "from the candidate list"
    )
    ability_name: str = Field(description="Name of that ability")
    fit: Literal["strong", "partial", "weak"] = Field(
        description="How well running this ability tests the defense"
    )
    reason: str = Field(
        description="Why this ability, and for partial or weak, what "
        "the test will not show. Three sentences at most"
    )
    order: Literal["defense_first", "attack_first"] = Field(
        description="defense_first if the defense prevents the attack, "
        "attack_first if it removes or stops an attack already running"
    )
    parameter_sources: list[str] = Field(
        description="For each defense parameter, where its value comes "
        "from in the attack run, as 'name: source', for example "
        "'target_pid: PID of the process the ability started'"
    )
    expected_result: str = Field(
        description="What the analyzer should see if the defense worked, "
        "and what it would see if it failed"
    )
