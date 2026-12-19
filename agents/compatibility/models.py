"""The structures that move between the parts of the compatibility check."""
from typing import Literal

from pydantic import BaseModel, Field


class StepResult(BaseModel):
    """What happened when one command ran in the sandbox."""
    name: str = Field(description="Which step, for example attack_after")
    command: str = Field(description="The command that ran")
    user: str = Field(description="The Linux user that ran it")
    exit_code: int = Field(description="0 is success. 124 is a timeout")
    stdout: str
    stderr: str


class Binding(BaseModel):
    """How one defense and one attack point at the same resource."""
    bindable: bool = Field(
        description="False if no values can make this defense act on "
        "something this attack uses"
    )
    reason: str = Field(
        description="Which shared resource (file, process, user, port) "
        "the values point at, or why there is none. Two sentences at most"
    )
    prepare: str = Field(
        description="Bash run as root before the attack, that creates "
        "what the attack needs on a clean Ubuntu 24.04 machine, for "
        "example a user, a file with content, a running service. "
        "Empty if nothing is needed"
    )
    attack_user: str = Field(
        description="Linux user that runs the attack, like the Caldera "
        "agent would. root, or a user that prepare creates"
    )
    facts: dict[str, str] = Field(
        description="Value for every #{fact} in the ability command, "
        "by fact name without #{ }. Empty if it has none"
    )
    defense_values: dict[str, str] = Field(
        description="Value for every defense parameter, by its exact "
        "upper-case name. Leave out parameters that capture prints"
    )
    capture: str = Field(
        description="attack_first only: Bash run as root after the "
        "attack, that prints NAME=value lines for the defense "
        "parameters that exist only once the attack ran, for example "
        "TARGET_PID of the process it started. Prints nothing if the "
        "trace is missing. Empty for defense_first"
    )
    trace_check: str = Field(
        description="attack_first only: Bash run as root that exits 0 "
        "if the attack's trace still exists, and 1 if it is gone. "
        "Empty for defense_first"
    )


Route = Literal["compatible", "rebind", "reimplement", "reselect"]


class Verdict(BaseModel):
    """The decision for one defense and attack pair, and where to go next."""
    verdict: Route = Field(
        description="compatible: the defense blocks the attack. "
        "rebind: the defense did not act on the resource the attack "
        "uses, so other values are needed. "
        "reimplement: the defense acted on the right resource but did "
        "not do its job. "
        "reselect: this attack cannot be stopped by this kind of "
        "defense, so another attack is needed"
    )
    reason: str = Field(
        description="Why, from the logs. Three sentences at most"
    )
    defense_feedback: str = Field(
        description="reimplement only: what to fix in the defense "
        "scripts. Never name the attack, the ability or its command. "
        "Empty otherwise"
    )
    decided_by: Literal["rules", "llm"] = Field(
        default="llm", description="Leave as llm"
    )


class CompatibilityReport(BaseModel):
    """Everything one check did, saved as compatibility.json."""
    technique_id: str
    ability_id: str
    ability_name: str
    order: str
    binding: Binding | None
    self_test: list[StepResult]
    pair_run: list[StepResult]
    verdict: Verdict
