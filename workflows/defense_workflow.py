"""Connects the agents with LangGraph:
planner -> implementer -> evaluation, and back to the implementer.

A saved plan and saved scripts are reused. Add --new to start over."""
import sys
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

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

# How many times the implementer may write scripts in one run
MAX_ATTEMPTS = 3


# 1. The information that moves between the steps
class WorkflowState(TypedDict, total=False):
    technique_id: str
    environment: str
    start_over: bool
    plan: DefensePlan
    scripts: DefenseScripts
    review: EvaluationResult
    attempts: int
    best_scripts: DefenseScripts
    best_review: EvaluationResult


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
    saved = {}
    if not state["start_over"]:
        saved = load_saved_work(state["technique_id"], state["environment"])
    if saved:
        print(f"Using saved {' and '.join(saved)}")
        return {**saved, "attempts": 0}

    print("Planning...")
    plan = run_planner(state["technique_id"], state["environment"])
    print(f"Plan saved to: {save_plan(plan)}")
    return {"plan": plan, "attempts": 0}


def implementer_step(state: WorkflowState) -> dict:
    attempt = state["attempts"] + 1
    review = state.get("review")
    action = "Fixing" if review else "Writing"
    print(f"{action} scripts, attempt {attempt} of {MAX_ATTEMPTS}...")
    if review:
        # Fix the last scripts according to the review
        scripts = run_implementer(
            state["plan"], state["scripts"], review.feedback
        )
    else:
        scripts = run_implementer(state["plan"])
    save_scripts(state["plan"], scripts)
    return {"scripts": scripts, "attempts": attempt}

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


def finish_step(state: WorkflowState) -> dict:
    folder = save_scripts(state["plan"], state["best_scripts"])
    save_review(state["best_review"])
    print(f"Best attempt saved to: {folder}")
    return {}


# 4. The decisions
def after_planner(state: WorkflowState) -> str:
    if not state["plan"].feasible:
        return END
    # Saved scripts are reviewed first. They are rewritten only if needed
    return "evaluation" if state.get("scripts") else "implementer"


def after_evaluation(state: WorkflowState) -> str:
    if state["review"].passed or state["attempts"] >= MAX_ATTEMPTS:
        return "finish"
    return "implementer"


# 5. The graph: which step runs after which
def build_workflow():
    graph = StateGraph(WorkflowState)
    graph.add_node("planner", planner_step)
    graph.add_node("implementer", implementer_step)
    graph.add_node("evaluation", evaluation_step)
    graph.add_node("finish", finish_step)

    graph.add_edge(START, "planner")
    graph.add_conditional_edges(
        "planner", after_planner, ["implementer", "evaluation", END]
    )
    graph.add_edge("implementer", "evaluation")
    graph.add_conditional_edges(
        "evaluation", after_evaluation, ["implementer", "finish"]
    )
    graph.add_edge("finish", END)
    return graph.compile()


# 6. Runs only when you execute this module directly
if __name__ == "__main__":
    start_over = "--new" in sys.argv
    arguments = [word for word in sys.argv[1:] if word != "--new"]
    if arguments:
        chosen_id = arguments[0]
    else:
        chosen_id = input("D3FEND technique ID (for example D3-DF): ")
    # Optional second argument: the machine under attack
    environment = arguments[1] if len(arguments) > 1 else DEFAULT_ENVIRONMENT

    try:
        result = build_workflow().invoke({
            "technique_id": chosen_id,
            "environment": environment,
            "start_over": start_over,
        })
    except Exception as error:
        if "RESOURCE_EXHAUSTED" in str(error):
            sys.exit("The daily model quota is used up. Try again tomorrow.")
        raise

    if not result["plan"].feasible:
        print(f"Not feasible: {result['plan'].feasibility_reason}")
    else:
        review = result["best_review"]
        status = "Passed" if review.passed else "Did not pass"
        print(f"Done. {status} the review with {result['attempts']} "
              f"writing attempt(s), best score {review.score}")
