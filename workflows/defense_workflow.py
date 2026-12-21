"""Connects the agents with LangGraph:
planner -> implementer -> evaluation -> attack selector -> compatibility
-> analyzer.

The evaluation sends weak scripts back to the implementer, up to
MAX_REVIEW_ATTEMPTS times. Only scripts that passed the review are
tested with an attack.

The compatibility check sends the pipeline back when the pair fails:
to the binder (inside the check), to the implementer, or to the
attack selector. Each way back has a limit, so it never loops forever.

A saved plan and saved scripts are reused. Add --new to start over.

The analyzer scores the Caldera reports of the test and decides the
next step: passed, rebind, reimplement or rerun. If the reports are
not there yet the workflow stops and says where to put them. Then
score them alone, with no model call:
    python -m workflows.defense_workflow D3-LFP --analyze
or fetch them from Caldera by operation name:
    python -m workflows.defense_workflow D3-LFP --analyze 1-baseline \
        2-defense 3-attack-after
"""
import sys
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from agents.analyzer.analyzer import missing_reports_message, run_analysis
from agents.attack_selector.attack_selector import (
    run_attack_selector,
    save_selection,
)
from agents.attack_selector.models import AttackSelection
from agents.compatibility.compatibility import run_compatibility, save_report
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
    # The analyzer's result, as a dict
    analysis: dict | None
    # At the end: analyzed, waiting_for_caldera, incompatible or
    # rejected_by_review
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
        update["status"] = "compatible"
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
    print("Analyzing the Caldera reports...")
    result = run_analysis(state["technique_id"])
    if result is None:
        print(missing_reports_message(state["technique_id"]))
        return {"analysis": None, "status": "waiting_for_caldera"}
    return {"analysis": result.to_dict(), "status": "analyzed"}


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
    if state.get("status") == "compatible":
        return "analyzer"
    if state.get("status"):
        return END
    return {
        "rebind": "compatibility",
        "reimplement": "implementer",
        "reselect": "attack_selector",
    }[state["report"].verdict.verdict]


# 5. The graph: which step runs after which
def build_workflow():
    graph = StateGraph(WorkflowState)
    graph.add_node("planner", planner_step)
    graph.add_node("implementer", implementer_step)
    graph.add_node("evaluation", evaluation_step)
    graph.add_node("finish_review", finish_review_step)
    graph.add_node("attack_selector", attack_selector_step)
    graph.add_node("compatibility", compatibility_step)
    graph.add_node("analyzer", analyzer_step)

    graph.add_edge(START, "planner")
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
        ["compatibility", "implementer", "attack_selector", "analyzer", END],
    )
    graph.add_edge("analyzer", END)
    return graph.compile()


# 6. Runs only when you execute this module directly
if __name__ == "__main__":
    start_over = "--new" in sys.argv
    analyze_only = "--analyze" in sys.argv
    arguments = [word for word in sys.argv[1:]
                 if word not in ("--new", "--analyze")]
    # After --analyze: Caldera operation names / ids or report files
    report_refs = arguments[1:] if analyze_only else []
    if arguments:
        chosen_id = arguments[0]
    else:
        chosen_id = input("D3FEND technique ID (for example D3-DF): ")

    # Only score the Caldera reports. No model is called
    if analyze_only:
        try:
            analysis = run_analysis(chosen_id, report_refs)
        except ValueError as error:
            sys.exit(str(error))
        sys.exit(0 if analysis else missing_reports_message(chosen_id))
    # Optional second argument: the machine under attack
    environment = arguments[1] if len(arguments) > 1 else DEFAULT_ENVIRONMENT

    try:
        result = build_workflow().invoke(
            {
                "technique_id": chosen_id,
                "environment": environment,
                "start_over": start_over,
            },
            # Each way back is a few steps, so allow enough of them
            {"recursion_limit": 150},
        )
    except ValueError as error:
        sys.exit(str(error))
    except Exception as error:
        if "RESOURCE_EXHAUSTED" in str(error):
            sys.exit("The daily model quota is used up. Try again tomorrow.")
        raise

    if not result["plan"].feasible:
        print(f"Not feasible: {result['plan'].feasibility_reason}")
    elif result.get("status") == "rejected_by_review":
        review = result["best_review"]
        print(f"Stopped: the scripts did not pass the review "
              f"(best score {review.score}). No attack was run.")
    elif result.get("status") == "analyzed":
        analysis = result["analysis"]
        print(f"Done: {analysis['route']}, score {analysis['score']} "
              f"in the Caldera test. Next: {analysis['next_step']}")
    elif result.get("status") == "waiting_for_caldera":
        print("The defense is ready. Run it in Caldera, then analyze "
              "the reports with --analyze.")
    else:
        report = result["report"]
        print(f"Incompatible after {result['retries']}: "
              f"{report.verdict.reason}")
