"""Loads what the compatibility check works on, for one defense:
the implementer's scripts and the chosen attack. Never plan.json.
No LLM.
"""
import json
import re
from pathlib import Path

from checks.parameter_check import ASSIGNED, READ_INTO, SHELL_VARIABLES, USED
from integrations.caldera.stockpile_client import (
    StockpileAbility,
    get_abilities,
)

# Scripts and attack.json are in <project>/output/<technique ID>/
OUTPUT_DIR = Path(__file__).resolve().parents[2] / "output"

SCRIPT_NAMES = ["test_setup", "defense", "success_check", "rollback",
                "test_cleanup"]

# The executors that the sandbox can run, and the shell for each
SUPPORTED_EXECUTORS = {"sh": "sh", "bash": "bash"}

FACT = re.compile(r"#\{([^}]+)\}")


def load_scripts(technique_id: str) -> dict[str, str]:
    """The implementer's scripts, by name. Missing ones are left out."""
    folder = OUTPUT_DIR / technique_id
    scripts = {
        name: (folder / f"{name}.sh").read_text(encoding="utf-8")
        for name in SCRIPT_NAMES
        if (folder / f"{name}.sh").exists()
    }
    for needed in ["defense", "test_setup", "success_check"]:
        if needed not in scripts:
            raise ValueError(f"No {needed}.sh for {technique_id}. "
                             "Run the implementer first.")
    return scripts


def parameter_names(scripts: dict[str, str]) -> list[str]:
    """The defense parameters, read from defense.sh itself.

    A parameter is a variable that defense.sh reads but never sets,
    and that Bash does not set either. Same rules as parameter_check.
    """
    code = scripts["defense"]
    used = set(USED.findall(code))
    set_here = set(ASSIGNED.findall(code)) | set(READ_INTO.findall(code))
    return sorted(used - set_here - SHELL_VARIABLES)


def load_attack(technique_id: str) -> dict:
    """attack.json as a dict, so older files without every field work."""
    attack_file = OUTPUT_DIR / technique_id / "attack.json"
    if not attack_file.exists():
        raise ValueError(f"No attack.json for {technique_id}. "
                         "Run the attack selector first.")
    attack = json.loads(attack_file.read_text(encoding="utf-8"))
    if not attack.get("ability_id"):
        raise ValueError(f"attack.json for {technique_id} has no "
                         "ability_id. Run the attack selector again.")
    if attack.get("order") not in ("defense_first", "attack_first"):
        raise ValueError(f"attack.json for {technique_id} has no valid "
                         "order (defense_first or attack_first).")
    return attack


def load_ability(attack: dict, platform: str = "linux") -> StockpileAbility:
    """The Stockpile ability that attack.json chose, preferring sh."""
    found = [a for a in get_abilities(attack.get("attack_id", ""), platform)
             if a.id == attack["ability_id"]]
    if not found:
        raise ValueError(f"Ability {attack['ability_id']} is not a "
                         f"{platform} ability of {attack.get('attack_id')}")
    found.sort(key=lambda a: a.executor not in SUPPORTED_EXECUTORS)
    return found[0]


def facts_in(command: str) -> list[str]:
    """'cat #{file.path}' gives ['file.path']."""
    return sorted(set(FACT.findall(command)))


def why_not_testable(ability: StockpileAbility) -> str:
    """Empty if the sandbox can run the ability, otherwise why not."""
    if ability.executor not in SUPPORTED_EXECUTORS:
        return (f"executor {ability.executor} cannot run in the Linux "
                "sandbox")
    if ability.payloads:
        return ("it needs payload files from the Caldera server: "
                + ", ".join(ability.payloads))
    if not ability.command.strip():
        return "it has no command"
    return ""
