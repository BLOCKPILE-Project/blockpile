"""Compatibility check: does the implemented defense stop the chosen
attack, and if not, which agent should try again?

Runs after the implementer and the attack selector, before Caldera.
Its inputs are the implementer's scripts and attack.json, never the
plan. The same code serves every defense and attack pair.
"""
import argparse
import sys
from pathlib import Path

from agents.compatibility.binder import run_binder
from agents.compatibility.inputs import (
    OUTPUT_DIR,
    facts_in,
    load_ability,
    load_attack,
    load_scripts,
    parameter_names,
    why_not_testable,
)
from agents.compatibility.judge import judge_pair, judge_self_test
from agents.compatibility.models import (
    Binding,
    CompatibilityReport,
    StepResult,
    Verdict,
)
from agents.compatibility.runner import run_pair, run_self_test


def run_compatibility(
    technique_id: str,
    feedback: str = "",
    self_test: list[StepResult] | None = None,
    binding: Binding | None = None,
) -> CompatibilityReport:
    """One full check. feedback goes to the binder on a rebind.
    self_test can be reused when the scripts did not change.
    binding skips the binder, for tests by hand."""
    scripts = load_scripts(technique_id)
    parameters = parameter_names(scripts)
    attack = load_attack(technique_id)
    ability = load_ability(attack)

    def report(verdict: Verdict, pair=None) -> CompatibilityReport:
        return CompatibilityReport(
            technique_id=technique_id, ability_id=ability.id,
            ability_name=ability.name, order=attack["order"],
            binding=binding, self_test=self_test or [],
            pair_run=pair or [], verdict=verdict,
        )

    # 1. Does the defense work on its own, without any attack?
    if self_test is None:
        print("Self-test of the defense...")
        self_test = run_self_test(scripts)
    verdict = judge_self_test(self_test, parameters)
    if verdict:
        return report(verdict)

    # 2. Can the sandbox run this ability at all?
    problem = why_not_testable(ability)
    if problem:
        return report(Verdict(verdict="reselect", decided_by="rules",
                              reason=f"The ability cannot be tested: "
                                     f"{problem}.", defense_feedback=""))

    # 3. Point the defense and the attack at the same resource
    if binding is None:
        print("Binding the defense to the attack...")
        binding = run_binder(scripts, parameters, attack, ability, feedback)
    if not binding.bindable:
        return report(Verdict(verdict="reselect", decided_by="rules",
                              reason=binding.reason, defense_feedback=""))
    missing = set(facts_in(ability.command)) - set(binding.facts)
    if missing:
        return report(Verdict(
            verdict="rebind", decided_by="rules", defense_feedback="",
            reason=f"No value for the facts {', '.join(sorted(missing))}."))

    # 4. Run them together, and decide
    print(f"Running {attack['order']}: attack '{ability.name}' "
          "and the defense...")
    pair = run_pair(scripts, ability, binding, attack["order"])
    verdict = judge_pair(pair, parameters, binding, ability, attack,
                         scripts)
    return report(verdict, pair)


def save_report(report: CompatibilityReport) -> Path:
    folder = OUTPUT_DIR / report.technique_id
    path = folder / "compatibility.json"
    path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    if report.binding:
        (folder / "binding.json").write_text(
            report.binding.model_dump_json(indent=2), encoding="utf-8")
    return path


# Runs only when you execute this module directly
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("technique_id", nargs="?")
    parser.add_argument("--binding", help="binding JSON file. Skips the "
                        "LLM binder, for tests by hand")
    args = parser.parse_args()
    chosen_id = (args.technique_id
                 or input("D3FEND technique ID (for example D3-LFP): "))
    chosen_id = chosen_id.strip().upper()
    given = None
    if args.binding:
        given = Binding.model_validate_json(
            Path(args.binding).read_text(encoding="utf-8"))

    try:
        result = run_compatibility(chosen_id, binding=given)
    except ValueError as error:
        sys.exit(str(error))
    for step in result.self_test + result.pair_run:
        print(f"  {step.name:<14} exit {step.exit_code}  "
              f"{(step.stdout or step.stderr).strip()[:70]}")
    print(f"Verdict: {result.verdict.verdict} "
          f"({result.verdict.decided_by}): {result.verdict.reason}")
    print(f"Saved to: {save_report(result)}")
