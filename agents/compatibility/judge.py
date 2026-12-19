"""Judge: decides whether the pair is compatible, and if not, which
agent the pipeline goes back to.

Layer 1, fixed rules (no LLM), by the step that failed.
Layer 2, an LLM, only when everything ran but the result is unclear.
"""
import json
from functools import cache

from dotenv import load_dotenv
from langchain.agents import create_agent
from langchain.chat_models import init_chat_model

from agents.compatibility.models import Binding, StepResult, Verdict
from agents.compatibility.runner import read_values
from integrations.caldera.stockpile_client import StockpileAbility

# Load the API key from .env
load_dotenv()

REQUEST_TIMEOUT = 300
MAX_RETRIES = 2

SYSTEM_PROMPT = """
You judge one test of a defense against an attack, that ran in
a clean Ubuntu 24.04 Docker container. Before this test, the
defense passed its own self-test, so its scripts work on their
own test target.
Every step ran, but the result is unclear: the attack may still
work after the defense, or success_check disagrees with the
attack result.

Decide, from the logs, the scripts and the values:
- compatible: the attack really was stopped by the defense
  (for example it ran but printed an error instead of data).
- rebind: the defense did not act on the resource the attack
  uses, or the values were too weak, for example another file,
  another process, or a mode that still lets the attack's user
  in. Other values for the same scripts would work.
- reimplement: the defense acted on the right resource with
  the right values, but did not do its job. Then write
  defense_feedback for the implementer: what to change in the
  defense scripts. The implementer must not learn the attack,
  so never name the attack, the ability, its command or its
  user in defense_feedback.
- reselect: no values could make this kind of defense stop this
  attack, for example the attack does not need the resource the
  defense protects.
Prefer rebind over reselect when other values could work.
"""


@cache
def _agent():
    """Created on first use, so importing needs no API key."""
    return create_agent(
        model=init_chat_model(
            "google_genai:gemini-3.6-flash",
            timeout=REQUEST_TIMEOUT,
            max_retries=MAX_RETRIES,
        ),
        tools=[],
        system_prompt=SYSTEM_PROMPT,
        response_format=Verdict,
    )


def _rule(verdict: str, reason: str, feedback: str = "") -> Verdict:
    return Verdict(verdict=verdict, reason=reason,
                   defense_feedback=feedback, decided_by="rules")


def _log(step: StepResult) -> str:
    return (f"[{step.name}] as {step.user}, exit {step.exit_code}\n"
            f"$ {step.command.strip()}\n"
            f"stdout: {step.stdout.strip()[:1500]}\n"
            f"stderr: {step.stderr.strip()[:1500]}")


def judge_self_test(
    steps: list[StepResult], parameters: list[str]
) -> Verdict | None:
    """A failed self-test is always the implementer's bug, because it
    ran without any attack. None if the self-test passed."""
    by_name = {s.name: s for s in steps}
    logs = "\n\n".join(_log(s) for s in steps)
    setup = by_name["test_setup"]
    if setup.exit_code != 0:
        return _rule("reimplement", "test_setup.sh failed.",
                     f"test_setup.sh failed on its own:\n{logs}")
    missing = set(parameters) - set(read_values(setup.stdout))
    if missing:
        return _rule("reimplement",
                     f"test_setup.sh did not print {', '.join(missing)}.",
                     f"test_setup.sh must print NAME=value for "
                     f"{', '.join(sorted(missing))}.\n{logs}")
    for name in ["defense", "success_check", "rollback"]:
        if name in by_name and by_name[name].exit_code != 0:
            return _rule(
                "reimplement",
                f"{name}.sh failed in the self-test, without any attack.",
                f"In the self-test, with the values from test_setup.sh, "
                f"{name}.sh exited {by_name[name].exit_code}:\n{logs}",
            )
    return None


def judge_pair(
    steps: list[StepResult],
    parameters: list[str],
    binding: Binding,
    ability: StockpileAbility,
    attack: dict,
    scripts: dict[str, str],
) -> Verdict:
    by_name = {s.name: s for s in steps}

    # Layer 1: fixed rules, by the step that failed
    if "prepare" in by_name and by_name["prepare"].exit_code != 0:
        return _rule("rebind", "The prepare commands failed: "
                     + by_name["prepare"].stderr.strip()[:300])
    if "#{" in by_name["attack_before"].command:
        return _rule("rebind", "A fact in the attack command has no "
                     "value.")
    if by_name["attack_before"].exit_code != 0:
        return _rule("reselect", "The attack failed before any defense "
                     "ran, so it does not run on this machine: "
                     + by_name["attack_before"].stderr.strip()[:300])

    if attack["order"] == "attack_first":
        if by_name["trace_before"].exit_code != 0:
            return _rule("reselect", "The attack left no trace for the "
                         "defense to remove, so this test cannot show "
                         "whether the defense works.")
        captured = read_values(by_name["capture"].stdout)
        missing = (set(parameters) - set(binding.defense_values)
                   - set(captured))
        if missing:
            return _rule("rebind", "The trace exists, but capture did "
                         f"not print {', '.join(sorted(missing))}.")

    defense = by_name["defense"]
    if defense.exit_code == 2:
        return _rule("rebind", "defense.sh refused the values "
                     f"(exit 2): {defense.stdout.strip()[:300]}")

    check_ok = by_name["success_check"].exit_code == 0
    if attack["order"] == "attack_first":
        stopped = by_name["trace_after"].exit_code != 0
    else:
        before, after = by_name["attack_before"], by_name["attack_after"]
        stopped = after.exit_code != 0 or (
            bool(before.stdout.strip()) and not after.stdout.strip()
        )
    if defense.exit_code == 0 and check_ok and stopped:
        return _rule("compatible", "The defense ran, success_check "
                     "passed, and the attack was stopped.")

    # Layer 2: an LLM, only for the unclear case
    task = "\n\n".join([
        "Attack: " + json.dumps({
            "ability": ability.name,
            "command": ability.command,
            "order": attack["order"],
            "expected_result": attack.get("expected_result", ""),
        }, indent=2),
        "Values: " + binding.model_dump_json(indent=2),
        f"--- defense.sh ---\n{scripts['defense']}",
        f"--- success_check.sh ---\n{scripts['success_check']}",
        "Logs:\n" + "\n\n".join(_log(s) for s in steps),
    ])
    try:
        result = _agent().invoke(
            {"messages": [{"role": "user", "content": task}]}
        )
    except Exception as error:
        raise ValueError(f"Gemini did not answer: {error}") from error
    verdict = result["structured_response"]
    verdict.decided_by = "llm"
    # The implementer must not learn the attack, even by mistake
    for secret in (ability.command.strip(), ability.name):
        if secret and secret in verdict.defense_feedback:
            verdict.defense_feedback = verdict.defense_feedback.replace(
                secret, "the test")
    return verdict
