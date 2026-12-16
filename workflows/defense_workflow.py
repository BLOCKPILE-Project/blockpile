"""Connects the agents with LangGraph: planner -> implementer."""
import sys
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from agents.implementer.implementer import run_implementer, save_scripts
from agents.implementer.models import DefenseScripts
from agents.planner.models import DefensePlan
from agents.planner.planner import (
    DEFAULT_ENVIRONMENT,
    run_planner,
    save_plan,
)


# 1. The information that moves between the steps
class WorkflowState(TypedDict, total=False):
    technique_id: str
    environment: str
    plan: DefensePlan
    scripts: DefenseScripts


# 2. The steps. Each one runs an agent and returns what it added
def planner_step(state: WorkflowState) -> dict:
    print("Planning...")
    plan = run_planner(state["technique_id"], state["environment"])
    print(f"Plan saved to: {save_plan(plan)}")
    return {"plan": plan}


def implementer_step(state: WorkflowState) -> dict:
    print("Writing scripts...")
    scripts = run_implementer(state["plan"])
    print(f"Scripts saved to: {save_scripts(state['plan'], scripts)}")
    return {"scripts": scripts}


# 3. The decision after the planner: continue or stop
def after_planner(state: WorkflowState) -> str:
    return "implementer" if state["plan"].feasible else END


# 4. The graph: which step runs after which
def build_workflow():
    graph = StateGraph(WorkflowState)
    graph.add_node("planner", planner_step)
    graph.add_node("implementer", implementer_step)

    graph.add_edge(START, "planner")
    graph.add_conditional_edges(
        "planner", after_planner, ["implementer", END]
    )
    graph.add_edge("implementer", END)
    return graph.compile()


# 5. Runs only when you execute this module directly
if __name__ == "__main__":
    if len(sys.argv) > 1:
        chosen_id = sys.argv[1]
    else:
        chosen_id = input("D3FEND technique ID (for example D3-DF): ")
    # Optional second argument: the machine under attack
    if len(sys.argv) > 2:
        environment = sys.argv[2]
    else:
        environment = DEFAULT_ENVIRONMENT

    try:
        result = build_workflow().invoke(
            {"technique_id": chosen_id, "environment": environment}
        )
    except ValueError as error:
        sys.exit(str(error))

    if result["plan"].feasible:
        print("Done")
    else:
        print(f"Not feasible: {result['plan'].feasibility_reason}")
