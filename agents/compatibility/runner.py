"""Runs the scripts in the sandbox, in a fixed order. No LLM.

Two runs, each in its own fresh container:
1. Self-test: the implementer's own test, without any attack.
   Shows whether the defense works at all.
2. Pair run: the attack and the defense together, in the order
   that attack.json gives (defense_first or attack_first).
"""
import re

from agents.compatibility.inputs import SUPPORTED_EXECUTORS, FACT
from agents.compatibility.models import Binding, StepResult
from agents.compatibility.sandbox import SCRIPTS_DIR, Sandbox
from integrations.caldera.stockpile_client import StockpileAbility

NAME_VALUE = re.compile(r"^([A-Z_][A-Z0-9_]*)=(.*)$")


def read_values(text: str) -> dict[str, str]:
    """NAME=value lines, as printed by test_setup.sh or capture."""
    values = {}
    for line in text.splitlines():
        match = NAME_VALUE.match(line.strip())
        if match:
            values[match.group(1)] = match.group(2).strip().strip("'\"")
    return values


def _script(name: str) -> str:
    return f"bash {SCRIPTS_DIR}/{name}.sh"


def run_self_test(scripts: dict[str, str]) -> list[StepResult]:
    """test_setup, defense, success_check, rollback, test_cleanup."""
    steps = []
    with Sandbox() as sb:
        sb.copy_scripts(scripts)
        setup = sb.run("test_setup", _script("test_setup"))
        steps.append(setup)
        if setup.exit_code != 0:
            return steps
        env = read_values(setup.stdout)
        for name in ["defense", "success_check", "rollback",
                     "test_cleanup"]:
            if name in scripts and scripts[name].strip():
                steps.append(sb.run(name, _script(name), env=env))
    return steps


def attack_command(ability: StockpileAbility, binding: Binding) -> str:
    """The ability command, with every #{fact} replaced by its value."""
    return FACT.sub(
        lambda m: binding.facts.get(m.group(1), m.group(0)),
        ability.command,
    )


def run_pair(
    scripts: dict[str, str],
    ability: StockpileAbility,
    binding: Binding,
    order: str,
) -> list[StepResult]:
    """The attack and the defense together. Stops early when a later
    step would mean nothing, for example after a failed prepare."""
    steps = []
    shell = SUPPORTED_EXECUTORS[ability.executor]
    command = attack_command(ability, binding)
    env = dict(binding.defense_values)

    def attack(name: str) -> StepResult:
        return sb.run(name, command, user=binding.attack_user, shell=shell)

    with Sandbox() as sb:
        sb.copy_scripts(scripts)
        if binding.prepare.strip():
            steps.append(sb.run("prepare", binding.prepare))
            if steps[-1].exit_code != 0:
                return steps
        steps.append(attack("attack_before"))
        if steps[-1].exit_code != 0:
            return steps

        if order == "attack_first":
            steps.append(sb.run("capture", binding.capture or "true"))
            env.update(read_values(steps[-1].stdout))
            steps.append(sb.run("trace_before",
                                binding.trace_check or "false"))
            if steps[-1].exit_code != 0:
                return steps

        steps.append(sb.run("defense", _script("defense"), env=env))
        if steps[-1].exit_code == 2:
            return steps
        steps.append(sb.run("success_check", _script("success_check"),
                            env=env))

        if order == "attack_first":
            steps.append(sb.run("trace_after",
                                binding.trace_check or "false"))
        else:
            steps.append(attack("attack_after"))
    return steps
