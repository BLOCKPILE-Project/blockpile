"""Checks that the defense scripts and the chosen attack agree on
the defense parameters, before they run together in Caldera.

Runs after the implementer and the attack selector. No LLM:
it only compares the files in output/<technique ID>/.
"""
import re
import sys
from pathlib import Path

from agents.attack_selector.models import AttackSelection
from agents.planner.models import DefensePlan

# Plans, scripts and attack.json are in <project>/output/<technique ID>/
OUTPUT_DIR = Path(__file__).resolve().parents[1] / "output"

# Scripts that read the parameters as environment variables
READING_SCRIPTS = ["defense", "success_check", "rollback", "test_cleanup"]

# Variables that Bash or the system set, so a script may read them
SHELL_VARIABLES = {
    "BASH", "BASHPID", "BASH_SOURCE", "BASH_REMATCH", "EUID", "FUNCNAME",
    "HOME", "HOSTNAME", "IFS", "LANG", "LC_ALL", "LINENO", "OSTYPE",
    "PATH", "PIPESTATUS", "PPID", "PWD", "RANDOM", "SECONDS", "SHELL",
    "TMPDIR", "UID", "USER",
}

USED = re.compile(r"\$\{?([A-Z_][A-Z0-9_]*)")
ASSIGNED = re.compile(
    r"(?:^|[\s;(])(?:local\s+|declare\s+(?:-\w+\s+)?|readonly\s+|"
    r"export\s+)?([A-Z_][A-Z0-9_]*)\+?="
)
READ_INTO = re.compile(r"\b(?:read(?:\s+-\w+)*|for)\s+([A-Z_][A-Z0-9_]*)")


def _parameter_names(plan: DefensePlan) -> list[str]:
    """'target_pid: process to stop' becomes 'target_pid'."""
    return [p.split(":", 1)[0].strip() for p in plan.parameters if p.strip()]


def check(technique_id: str) -> list[str]:
    """Every mismatch found, as one line each. Empty if all agree."""
    folder = OUTPUT_DIR / technique_id
    plan_file = folder / "plan.json"
    attack_file = folder / "attack.json"
    for needed, step in [(plan_file, "planner"),
                         (attack_file, "attack selector")]:
        if not needed.exists():
            raise ValueError(f"No {needed.name} for {technique_id}. "
                             f"Run the {step} first.")
    plan = DefensePlan.model_validate_json(
        plan_file.read_text(encoding="utf-8"))
    attack = AttackSelection.model_validate_json(
        attack_file.read_text(encoding="utf-8"))
    scripts = {
        name: (folder / f"{name}.sh").read_text(encoding="utf-8")
        for name in READING_SCRIPTS + ["test_setup"]
        if (folder / f"{name}.sh").exists()
    }
    if "defense" not in scripts:
        raise ValueError(f"No defense.sh for {technique_id}. "
                         "Run the implementer first.")

    problems = []
    names = _parameter_names(plan)
    variables = {name.upper() for name in names}

    # 1. The attack must say where each parameter gets its value
    sources = {
        line.split(":", 1)[0].strip().lower()
        for line in attack.parameter_sources if ":" in line
    }
    for name in names:
        if name.lower() not in sources:
            problems.append(
                f"attack.json does not say where {name} comes from "
                f"in the run of '{attack.ability_name}'"
            )
    for source in sorted(sources - {n.lower() for n in names}):
        problems.append(
            f"attack.json gives a value for {source}, "
            "which is not a parameter of the plan"
        )

    # 2. The defense must read every parameter, by its expected name
    used_in_defense = set(USED.findall(scripts["defense"]))
    for variable in sorted(variables - used_in_defense):
        problems.append(f"defense.sh never reads {variable}")

    # 3. No script may read a variable that nobody sets
    for name, code in scripts.items():
        if name == "test_setup":
            continue
        set_here = set(ASSIGNED.findall(code)) | set(READ_INTO.findall(code))
        unknown = (
            set(USED.findall(code)) - variables - set_here - SHELL_VARIABLES
        )
        for variable in sorted(unknown):
            problems.append(
                f"{name}.sh reads {variable}, which is not a plan "
                "parameter, so the attack run will not supply it"
            )

    # 4. test_setup must print every parameter as NAME=value
    if "test_setup" in scripts:
        for variable in sorted(variables):
            if not re.search(rf"\b{variable}=", scripts["test_setup"]):
                problems.append(
                    f"test_setup.sh does not print {variable}=value"
                )
    return problems


# Runs only when you execute this module directly
if __name__ == "__main__":
    if len(sys.argv) > 1:
        chosen_id = sys.argv[1]
    else:
        chosen_id = input("D3FEND technique ID (for example D3-PT): ")
    chosen_id = chosen_id.strip().upper()

    try:
        found = check(chosen_id)
    except ValueError as error:
        sys.exit(str(error))
    if not found:
        print("OK: the scripts and the chosen attack use the same parameters")
    for problem in found:
        print(f"MISMATCH: {problem}")
    sys.exit(1 if found else 0)
