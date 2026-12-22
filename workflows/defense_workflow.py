"""Connects the agents with LangGraph:
planner -> implementer -> evaluation -> attack selector -> compatibility
-> (stop: manual run in Caldera) -> analyzer -> library or implementer.

The evaluation sends weak scripts back to the implementer, up to
MAX_REVIEW_ATTEMPTS times. Only scripts that passed the review are
tested with an attack.

The compatibility check sends the pipeline back when the pair fails:
to the binder (inside the check), to the implementer, or to the
attack selector. Each way back has a limit, so it never loops forever.
When the pair is compatible the workflow stops: the defense is ready
for the manual run in Caldera.

After the Caldera run, continue from the analyzer:
    python -m workflows.defense_workflow D3-LFP --analyze
or name the Caldera operations (or report files) to analyze:
    python -m workflows.defense_workflow D3-LFP --analyze op1 op2 op3
The analyzer scores the reports of the current scripts, and then:
  passed       the defense goes into the library (data/, as Caldera
               abilities of the plugin)
  reimplement  back to the implementer with the analyzer's feedback,
               through the review and the compatibility check, and the
               workflow stops again for a new Caldera run. After
               MAX_CALDERA_ATTEMPTS such rounds in a row it gives up.
  rerun        the Caldera test itself is not valid; fix it and run
               --analyze again. The defense is not changed.
Only score, with no model call and no library:  --score-only

When a defense is ready, the values to use in Caldera are printed. To
print them again for a saved defense (nothing runs, no file changes):
    python -m workflows.defense_workflow D3-LFP --values

A saved plan and saved scripts are reused. Add --new to start over.
"""
import json
import shlex
import sys
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from agents.analyzer.analyzer import (
    failed_attempts,
    missing_reports_message,
    run_analysis,
)
from agents.analyzer.library import add_to_library
from agents.analyzer.models import AnalysisResult
from agents.attack_selector.attack_selector import (
    run_attack_selector,
    save_selection,
)
from agents.attack_selector.models import AttackSelection
from agents.compatibility.compatibility import run_compatibility, save_report
from agents.compatibility.inputs import parameter_names
from agents.compatibility.models import CompatibilityReport
from agents.evaluation.evaluation import (
    load_scripts,
    run_evaluation,
    save_review,
)
from agents.evaluation.models import EvaluationResult
from agents.implementer.implementer import (
    OUTPUT_DIR,
    load_plan,
    run_implementer,
    save_scripts,
)
from agents.implementer.models import DefenseScripts
from agents.planner.models import DefensePlan
from agents.planner.planner import (
    DEFAULT_ENVIRONMENT,
    run_planner,
    save_plan,
)

# How many times the implementer may write scripts in one review loop
MAX_REVIEW_ATTEMPTS = 3

# How many times each way back from the compatibility check may be taken
MAX_RETRIES = {"rebind": 3, "reimplement": 3, "reselect": 3}

# How many Caldera tests in a row may send the defense back to the
# implementer before the workflow gives up
MAX_CALDERA_ATTEMPTS = 3


# 1. The information that moves between the steps
class WorkflowState(TypedDict, total=False):
    technique_id: str
    environment: str
    start_over: bool
    plan: DefensePlan
    scripts: DefenseScripts
    # The review loop
    review: EvaluationResult | None
    review_attempts: int
    best_scripts: DefenseScripts | None
    best_review: EvaluationResult | None
    # The compatibility check
    selection: AttackSelection
    report: CompatibilityReport
    implementer_feedback: str
    selector_feedback: str
    binder_feedback: str
    # Abilities that already failed, never chosen again
    excluded: list[str]
    # How many times each way back was taken
    retries: dict[str, int]
    # The analyzer: Caldera operations or report files, and the result
    report_refs: list[str]
    analysis: AnalysisResult | None
    # At the end: waiting_for_caldera, in_library, rerun_caldera,
    # failed_in_caldera, incompatible or rejected_by_review
    status: str


# 2. Find work from an earlier run that still fits
def load_saved_work(technique_id: str, environment: str) -> dict:
    """Return the saved plan and scripts, or only what is usable."""
    technique_id = technique_id.strip().upper()
    try:
        plan = load_plan(technique_id)
    except ValueError:
        return {}
    if plan.environment != environment:
        return {}
    saved = {"plan": plan}

    # Scripts that are older than the plan belong to an earlier plan
    folder = OUTPUT_DIR / technique_id
    script = folder / "defense.sh"
    if script.exists() and (
        script.stat().st_mtime >= (folder / "plan.json").stat().st_mtime
    ):
        saved["scripts"] = load_scripts(technique_id)
    return saved


# 3. The steps. Each one returns what it added
def planner_step(state: WorkflowState) -> dict:
    start = {"review_attempts": 0, "retries": {}, "excluded": []}
    saved = {}
    if not state["start_over"]:
        saved = load_saved_work(state["technique_id"], state["environment"])
    if saved:
        print(f"Using saved {' and '.join(saved)}")
        return {**saved, **start}

    print("Planning...")
    plan = run_planner(state["technique_id"], state["environment"])
    print(f"Plan saved to: {save_plan(plan)}")
    return {"plan": plan, **start}


def implementer_step(state: WorkflowState) -> dict:
    attempt = state["review_attempts"] + 1
    review = state.get("review")
    # Feedback from the compatibility check, and from the last review.
    # Neither one names the attack, so the defense stays general
    feedback = [
        text for text in (
            state.get("implementer_feedback", ""),
            review.feedback if review else "",
        ) if text
    ]
    action = "Fixing" if feedback else "Writing"
    print(f"{action} scripts, attempt {attempt} of "
          f"{MAX_REVIEW_ATTEMPTS}...")
    if feedback:
        # Named arguments: the second parameter is previous, not feedback
        scripts = run_implementer(
            state["plan"],
            previous=state["scripts"],
            feedback="\n".join(feedback),
        )
    else:
        scripts = run_implementer(state["plan"])
    save_scripts(state["plan"], scripts)
    return {"scripts": scripts, "review_attempts": attempt}


def evaluation_step(state: WorkflowState) -> dict:
    print("Reviewing...")
    review = run_evaluation(state["plan"], state["scripts"])
    # Save every review, so it always matches the saved scripts
    save_review(review)
    failed = [c.criterion for c in review.checks if c.status == "fail"]
    failed += review.code_problems
    print(f"  Score: {review.score}  Passed: {review.passed}")
    if failed:
        print(f"  Problems: {', '.join(failed)}")

    # A fix can also make things worse, so remember the best attempt
    update = {"review": review}
    best = state.get("best_review")
    if best is None or (review.passed, review.score) > (best.passed, best.score):
        update["best_review"] = review
        update["best_scripts"] = state["scripts"]
    return update


def finish_review_step(state: WorkflowState) -> dict:
    best_scripts = state["best_scripts"]
    folder = save_scripts(state["plan"], best_scripts)
    save_review(state["best_review"])
    print(f"Best attempt saved to: {folder}")
    # The next steps use the best scripts, not the last ones
    update = {"scripts": best_scripts}
    if not state["best_review"].passed:
        # Do not test a defense that the review rejected
        update["status"] = "rejected_by_review"
    return update


def attack_selector_step(state: WorkflowState) -> dict:
    print("Choosing an attack...")
    selection = run_attack_selector(
        state["plan"],
        state.get("selector_feedback", ""),
        tuple(state.get("excluded", [])),
    )
    print(f"Attack saved to: {save_selection(selection)}")
    # A new attack starts its own count of rebinds
    retries = {**state.get("retries", {}), "rebind": 0}
    return {"selection": selection, "binder_feedback": "",
            "retries": retries}


def compatibility_step(state: WorkflowState) -> dict:
    print("Checking that the defense and the attack work together...")
    previous = state.get("report")
    # After a rebind the scripts did not change, so the self-test
    # result is still valid and is not run again
    reuse = (previous.self_test
             if previous and previous.verdict.verdict == "rebind"
             else None)
    report = run_compatibility(
        state["technique_id"],
        feedback=state.get("binder_feedback", ""),
        self_test=reuse,
    )
    print(f"Report saved to: {save_report(report)}")
    verdict = report.verdict
    print(f"Verdict: {verdict.verdict} ({verdict.decided_by}): "
          f"{verdict.reason}")

    # Feedback for the implementer is only for the next rewrite
    update: dict = {"report": report, "implementer_feedback": ""}
    route = verdict.verdict
    if route == "compatible":
        # Ready for the manual run in Caldera; the analyzer goes on later
        update["status"] = "waiting_for_caldera"
        return update

    retries = dict(state.get("retries", {}))
    retries[route] = retries.get(route, 0) + 1
    update["retries"] = retries
    if retries[route] > MAX_RETRIES[route]:
        update["status"] = "incompatible"
        return update

    if route == "rebind":
        values = (report.binding.model_dump_json()
                  if report.binding else "none")
        update["binder_feedback"] = (
            f"Values tried: {values}\nResult: {verdict.reason}"
        )
    elif route == "reimplement":
        update["implementer_feedback"] = verdict.defense_feedback
        # A new review loop. Forget the old best attempt, because it
        # already failed this test, even if its review score was high
        update.update({
            "review": None, "review_attempts": 0,
            "best_review": None, "best_scripts": None,
        })
    elif route == "reselect":
        update["excluded"] = state.get("excluded", []) + [report.ability_id]
        update["selector_feedback"] = (
            state.get("selector_feedback", "")
            + f"\n- {report.ability_name}: {verdict.reason}"
        ).strip()
    return update


def analyzer_step(state: WorkflowState) -> dict:
    technique_id = state["technique_id"]
    print("Analyzing the Caldera reports...")
    result = run_analysis(technique_id, state.get("report_refs") or None)
    if result is None:
        print(missing_reports_message(technique_id))
        return {"analysis": None, "status": "waiting_for_caldera"}
    update: dict = {"analysis": result}
    if result.route == "rerun":
        update["status"] = "rerun_caldera"
    elif result.route == "reimplement":
        if failed_attempts(technique_id) >= MAX_CALDERA_ATTEMPTS:
            update["status"] = "failed_in_caldera"
            return update
        update.update({
            "implementer_feedback": result.defense_feedback,
            # A new review loop for the new scripts
            "review": None, "review_attempts": 0,
            "best_review": None, "best_scripts": None,
            "status": "",
        })
    return update


def library_step(state: WorkflowState) -> dict:
    files = add_to_library(state["analysis"])
    print("Added to the library: " + ", ".join(str(f) for f in files))
    return {"status": "in_library"}


# 4. The decisions
def after_planner(state: WorkflowState) -> str:
    if not state["plan"].feasible:
        return END
    # Saved scripts are reviewed first. They are rewritten only if needed
    return "evaluation" if state.get("scripts") else "implementer"


def after_evaluation(state: WorkflowState) -> str:
    if (state["review"].passed
            or state["review_attempts"] >= MAX_REVIEW_ATTEMPTS):
        return "finish_review"
    return "implementer"


def after_finish_review(state: WorkflowState) -> str:
    if state.get("status"):
        return END
    # A rewrite after a failed check keeps the attack that was chosen
    return "compatibility" if state.get("selection") else "attack_selector"


def after_compatibility(state: WorkflowState) -> str:
    if state.get("status"):
        return END
    return {
        "rebind": "compatibility",
        "reimplement": "implementer",
        "reselect": "attack_selector",
    }[state["report"].verdict.verdict]


def after_analyzer(state: WorkflowState) -> str:
    if state.get("status"):
        return END
    return {"passed": "library",
            "reimplement": "implementer"}[state["analysis"].route]


# 5. The graph: which step runs after which
def build_workflow(entry: str = "planner"):
    """entry: "planner" for a new run, "analyzer" after Caldera."""
    graph = StateGraph(WorkflowState)
    graph.add_node("planner", planner_step)
    graph.add_node("implementer", implementer_step)
    graph.add_node("evaluation", evaluation_step)
    graph.add_node("finish_review", finish_review_step)
    graph.add_node("attack_selector", attack_selector_step)
    graph.add_node("compatibility", compatibility_step)
    graph.add_node("analyzer", analyzer_step)
    graph.add_node("library", library_step)

    graph.add_edge(START, entry)
    graph.add_conditional_edges(
        "planner", after_planner, ["implementer", "evaluation", END]
    )
    graph.add_edge("implementer", "evaluation")
    graph.add_conditional_edges(
        "evaluation", after_evaluation, ["implementer", "finish_review"]
    )
    graph.add_conditional_edges(
        "finish_review", after_finish_review,
        ["attack_selector", "compatibility", END],
    )
    graph.add_edge("attack_selector", "compatibility")
    graph.add_conditional_edges(
        "compatibility", after_compatibility,
        ["compatibility", "implementer", "attack_selector", END],
    )
    graph.add_conditional_edges(
        "analyzer", after_analyzer, ["library", "implementer", END]
    )
    graph.add_edge("library", END)
    return graph.compile()


def resume_state(technique_id: str, environment: str,
                 report_refs: list[str]) -> dict:
    """The state to continue from the analyzer: the saved plan, scripts
    and chosen attack of the defense that ran in Caldera."""
    technique_id = technique_id.strip().upper()
    saved = load_saved_work(technique_id, environment)
    if "scripts" not in saved:
        raise ValueError(f"No saved plan and scripts of {technique_id} "
                         f"for {environment}. Run the workflow first.")
    state = {"technique_id": technique_id, "environment": environment,
             "start_over": False, "report_refs": report_refs,
             "review_attempts": 0, "retries": {}, "excluded": [], **saved}
    attack_file = OUTPUT_DIR / technique_id / "attack.json"
    try:   # a rewrite keeps the attack that was tested in Caldera
        state["selection"] = AttackSelection.model_validate_json(
            attack_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    return state


# 6. The values that the user copies into Caldera
# PREPARE runs twice: before the agents start, and again right before the
# attack. A plain "useradd x && ..." would stop there the second time, so
# these skip a user or a group that already exists.
SAFE_TO_REPEAT = {
    "useradd": 'useradd() { id -u "${@: -1}" >/dev/null 2>&1 '
               '|| command useradd "$@"; }',
    "groupadd": 'groupadd() { getent group "${@: -1}" >/dev/null '
                '|| command groupadd "$@"; }',
}


def caldera_values(technique_id: str) -> str:
    """Everything the manual run in Caldera needs, ready to copy, from
    the saved files of the defense. Only reads, never writes."""
    folder = OUTPUT_DIR / technique_id.strip().upper()
    try:
        plan, attack, binding = (
            json.loads((folder / name).read_text(encoding="utf-8"))
            for name in ("plan.json", "attack.json", "binding.json"))
        defense = (folder / "defense.sh").read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise ValueError(f"No values for Caldera yet: {error.filename} is "
                         "missing. Run the workflow first.") from error

    values = {name: shlex.quote(value)
              for name, value in binding["defense_values"].items()}
    if binding["capture"].strip():
        # These exist only after the attack ran; CAPTURE prints them
        for name in parameter_names({"defense": defense}):
            values.setdefault(name, "FROM_CAPTURE")
    prefix = "".join(f"{name}={value} " for name, value in values.items())

    def as_root(code: str, then: str = "") -> str:
        # On stdin, so that pgrep -f never finds the code itself
        return (f"sudo bash <<'END_OF_CODE'{then}\n{code.strip()}\n"
                "END_OF_CODE")

    items = [
        ("TECHNIQUE_NAME", plan["technique"]),
        ("TACTIC", plan["tactic"]),
        ("ORDER", attack["order"]),
        ("ATTACK_NAME", attack["ability_name"]),
        ("ATTACK_ID", attack["attack_id"]),
        ("ATTACK_USER", binding["attack_user"]),
    ]
    items += [("FACT", f"{name} = {value}")
              for name, value in binding["facts"].items()]
    if binding["prepare"].strip():
        repeat = [line for name, line in SAFE_TO_REPEAT.items()
                  if name in binding["prepare"]]
        items.append(("PREPARE",
                      as_root("\n".join([*repeat, binding["prepare"]]))))
    if attack["order"] == "attack_first":
        if binding["capture"].strip():
            items.append(("CAPTURE", as_root(binding["capture"])))
        if binding["trace_check"].strip():
            items.append(("TRACE_CHECK",
                          as_root(binding["trace_check"], "; echo $?")))
    items += [("DEFENSE_COMMAND", f"{prefix}bash defense.sh"),
              ("CHECK_COMMAND", f"{prefix}bash success_check.sh")]
    if (folder / "rollback.sh").exists():
        items.append(("ROLLBACK_COMMAND", f"{prefix}bash rollback.sh"))
    items.append(("EXPECTED", attack["expected_result"]))
    return "\n\n".join(["=== Values for Caldera ==="]
                       + [f"{name}:\n{value}" for name, value in items])


# 7. Runs only when you execute this module directly
if __name__ == "__main__":
    flags = ("--new", "--analyze", "--score-only", "--env", "--values")
    start_over = "--new" in sys.argv
    analyze = "--analyze" in sys.argv
    score_only = "--score-only" in sys.argv
    # --env <environment>: the machine under attack, for --analyze
    environment = DEFAULT_ENVIRONMENT
    words = sys.argv[1:]
    if "--env" in words and words.index("--env") + 1 < len(words):
        environment = words.pop(words.index("--env") + 1)
    arguments = [word for word in words if word not in flags]
    if arguments:
        chosen_id = arguments[0]
    else:
        chosen_id = input("D3FEND technique ID (for example D3-DF): ")

    # Only print the values of a saved defense. Nothing runs
    if "--values" in sys.argv:
        try:
            print(caldera_values(chosen_id))
        except ValueError as error:
            sys.exit(str(error))
        sys.exit(0)

    # Only score the Caldera reports. No model is called
    if score_only:
        try:
            analysis = run_analysis(chosen_id, arguments[1:])
        except ValueError as error:
            sys.exit(str(error))
        sys.exit(0 if analysis else missing_reports_message(chosen_id))

    if analyze:
        # After the Caldera run: the operation names / report files
        start = "analyzer"
        try:
            first_state = resume_state(chosen_id, environment, arguments[1:])
        except ValueError as error:
            sys.exit(str(error))
    else:
        # Optional second argument: the machine under attack
        if len(arguments) > 1:
            environment = arguments[1]
        start = "planner"
        first_state = {"technique_id": chosen_id,
                       "environment": environment,
                       "start_over": start_over}

    try:
        result = build_workflow(start).invoke(
            first_state,
            # Each way back is a few steps, so allow enough of them
            {"recursion_limit": 150},
        )
    except ValueError as error:
        sys.exit(str(error))
    except Exception as error:
        if "RESOURCE_EXHAUSTED" in str(error):
            sys.exit("The daily model quota is used up. Try again tomorrow.")
        raise

    status = result.get("status")
    analysis = result.get("analysis")
    if not result["plan"].feasible:
        print(f"Not feasible: {result['plan'].feasibility_reason}")
    elif status == "rejected_by_review":
        review = result["best_review"]
        print(f"Stopped: the scripts did not pass the review "
              f"(best score {review.score}). No attack was run.")
    elif status == "in_library":
        print(f"Done: score {analysis.score} in the Caldera test. The "
              "defense was added to the library.")
    elif status == "rerun_caldera":
        print(f"The Caldera test is not valid: {analysis.route_reason}\n"
              f"Fix it, run it again, then --analyze.")
    elif status == "failed_in_caldera":
        print(f"Stopped: the defense failed {MAX_CALDERA_ATTEMPTS} Caldera "
              f"tests in a row (last score {analysis.score}).")
    elif status == "waiting_for_caldera":
        if analysis is not None:
            print(f"The defense was rewritten after a score of "
                  f"{analysis.score} in Caldera.")
        print("The defense is ready. Run it in Caldera, then:\n"
              f"  python -m workflows.defense_workflow {chosen_id} "
              "--analyze\n")
        print(caldera_values(chosen_id))
    else:
        report = result["report"]
        print(f"Incompatible after {result['retries']}: "
              f"{report.verdict.reason}")
