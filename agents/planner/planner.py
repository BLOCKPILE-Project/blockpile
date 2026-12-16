"""Planner agent: turns a D3FEND technique into a defense plan."""
import sys
from pathlib import Path

from dotenv import load_dotenv
from langchain.agents import create_agent

from agents.planner.models import DefensePlan
from integrations.d3fend.d3fend_client import get_technique

# Load the API key from .env
load_dotenv()

# Plans are saved in <project>/output/<technique ID>/plan.json
OUTPUT_DIR = Path(__file__).resolve().parents[2] / "output"

# The machine under attack, where the defense will run
DEFAULT_ENVIRONMENT = (
    "OS: Ubuntu 24.04; Privileges: root; "
    "Shell: bash; Tools: standard installation"
)

# 1. The agent's instructions
SYSTEM_PROMPT = """
You are a planner for defensive security on Linux.
You receive a D3FEND technique (ID, name, tactic and
definition) and a description of the target machine.
Write a short plan for implementing it in Bash.
Do not write the code itself.
Stay within the definition you were given.

First decide if the technique can be implemented in Bash
on the target machine described in the input, with its
OS, privileges and tools. If it cannot, set
feasible to false, explain why, set reversible to false,
and leave all the other fields you write empty, except goal.
Do not force a plan.

Rules for a feasible plan:
- Keep the defense separate from its test. The steps must
  work on a real target in a real attack. The test target
  belongs only in test_setup and test_cleanup.
- Anything that changes between attacks (a process, file,
  user or address) is a parameter. Do not hardcode it.
- The steps must first validate the parameters, and refuse
  targets that would break the system.
- Test targets must use only what exists on the target
  machine, or be created in test_setup.
- If the defense changes a setting, first include a step
  that saves the current state. The rollback must use
  only what the steps saved.
- Be honest about rollback. If the effect cannot be undone,
  set reversible to false and say so. Deleting temporary
  files is cleanup, not rollback.
- Prefer the gentlest action that works, and escalate
  only if it fails.
- The success check must test the effect of the defense,
  not only that a command ran. If the defense blocks
  something, try that action and confirm it fails.
  Also confirm that legitimate use still works.

Environment: the plan will run through MITRE Caldera.
- It runs unattended, so no step may need user input.
- Each run is a separate process. Do not rely on shell
  variables or state from an earlier run.
- It must finish on its own within one minute.
- State in the first step if root is required.
"""

# 2. The agent
agent = create_agent(
    model="google_genai:gemini-3.6-flash",
    tools=[],
    system_prompt=SYSTEM_PROMPT,
    response_format=DefensePlan,
)


# 3. A function other agents can call
def run_planner(
    technique_id: str, environment: str = DEFAULT_ENVIRONMENT
) -> DefensePlan:
    technique = get_technique(technique_id)
    task = (
        f"ID: {technique.id}\n"
        f"Technique: {technique.name}\n"
        f"Tactic: {technique.tactic}\n"
        f"Definition: {technique.definition or 'Not provided'}\n"
        f"Target machine: {environment}"
    )
    result = agent.invoke(
        {"messages": [{"role": "user", "content": task}]}
    )
    plan = result["structured_response"]
    # These facts come from our input, not from the model
    plan.technique_id = technique.id
    plan.technique = technique.name
    plan.tactic = technique.tactic
    plan.environment = environment
    return plan


# 4. Save the plan, so the implementer uses this exact one
def save_plan(plan: DefensePlan) -> Path:
    folder = OUTPUT_DIR / plan.technique_id
    folder.mkdir(parents=True, exist_ok=True)
    plan_file = folder / "plan.json"
    plan_file.write_text(plan.model_dump_json(indent=2), encoding="utf-8")
    return plan_file


# 5. Runs only when you execute this module directly
if __name__ == "__main__":
    if len(sys.argv) > 1:
        chosen_id = sys.argv[1]
    else:
        chosen_id = input("D3FEND technique ID (for example D3-LFP): ")
    # Optional second argument: the machine under attack
    if len(sys.argv) > 2:
        environment = sys.argv[2]
    else:
        environment = DEFAULT_ENVIRONMENT

    try:
        plan = run_planner(chosen_id, environment)
    except ValueError as error:
        sys.exit(str(error))

    # If not feasible, print only the fields that matter
    fields = None
    if not plan.feasible:
        fields = {
            "technique_id", "technique", "tactic", "environment",
            "feasible", "feasibility_reason",
        }
    print(plan.model_dump_json(indent=2, include=fields))
    print(f"Saved to: {save_plan(plan)}")