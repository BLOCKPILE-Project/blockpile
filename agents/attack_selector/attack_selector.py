"""Attack selector agent: picks the ATT&CK attack that best tests a
defense plan, and the Caldera Stockpile ability that runs it."""
import sys
from pathlib import Path

from dotenv import load_dotenv
from langchain.agents import create_agent
from langchain.chat_models import init_chat_model

from agents.attack_selector.models import AttackSelection
from agents.planner.models import DefensePlan
from integrations.caldera.stockpile_client import (
    StockpileAbility,
    get_abilities,
)
from integrations.d3fend.attack_mapping import (
    AttackTechnique,
    get_attack_techniques,
)

# Load the API key from .env
load_dotenv()

# Plans are in <project>/output/<technique ID>/plan.json
# and the choice is saved next to them as attack.json
OUTPUT_DIR = Path(__file__).resolve().parents[2] / "output"

# Long texts are cut, to keep the prompt short
MAX_DEFINITION = 200
MAX_COMMAND = 200

# Stop waiting for Gemini after this many seconds, and retry
# at most this many times, instead of waiting silently
REQUEST_TIMEOUT = 300
MAX_RETRIES = 2

# Only abilities for these platforms are sent to the agent.
# Linux only for now. Add "windows" or "darwin" here later
SUPPORTED_PLATFORMS = ["linux"]

# Only the plan fields that matter for choosing an attack
PLAN_FIELDS = {
    "technique_id", "technique", "tactic", "environment",
    "goal", "parameters", "steps", "success_check",
}

# 1. The agent's instructions
SYSTEM_PROMPT = """
You are an attack selector for testing defenses on Linux.
You receive a defense plan as JSON, and the ATT&CK
techniques that D3FEND maps to that defense, each with
the MITRE Caldera Stockpile abilities that implement it
on the target platform.
Choose the one existing ability that best tests whether
this defense, as the plan implements it, works.
You must always choose one ability from the list.

How to choose:
- The mapping only says that the attack and the defense
  touch the same kind of artifact. Prefer the ability whose
  effect the defense most directly stops, blocks or
  removes on the target machine.
- The ability should leave evidence that the analyzer can
  check, such as a running process, a file, or command
  output, so that a success and a failure look different.
- Then prefer an ability that runs without facts from
  earlier abilities, needs no payload files, has a cleanup
  command, and does not need privileges the defense would
  not stop.
- Copy ability_id and attack_id exactly from the list.
  attack_id is the ATT&CK technique the ability is listed
  under. Never invent an ID.

Fill the other fields:
- fit: strong if running this ability really shows whether
  the defense works. partial if it shows only part of it.
  weak if it is the best there is but a poor test.
- reason: why this ability, and for partial or weak,
  what the test will not show.
- order: defense_first for a defense that hardens or
  isolates before the attack. attack_first for a defense
  that evicts or restores after the attack has started.
- parameter_sources: one line for each plan parameter.
- expected_result: what the analyzer should see in the
  ability's result and on the machine if the defense
  worked, and what it would see if it failed.

Environment: the attack and the defense run through
MITRE Caldera on the same target machine, unattended.
"""

# 2. The agent
agent = create_agent(
    model=init_chat_model(
        "google_genai:gemini-3.6-flash",
        timeout=REQUEST_TIMEOUT,
        max_retries=MAX_RETRIES,
    ),
    tools=[],
    system_prompt=SYSTEM_PROMPT,
    response_format=AttackSelection,
)


def platform_of(environment: str) -> str:
    """The Caldera platform name for the plan's target machine."""
    text = environment.lower()
    if "windows" in text:
        return "windows"
    if "macos" in text or "darwin" in text:
        return "darwin"
    return "linux"


def _cut(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "..."


def _describe(
    technique: AttackTechnique, abilities: list[StockpileAbility]
) -> str:
    """One candidate, as text for the prompt."""
    lines = [
        f"ATT&CK {technique.id}: {technique.name}",
        f"Link to the defense: {'; '.join(technique.links)}",
        f"Definition: {_cut(technique.definition, MAX_DEFINITION)}",
    ]
    for ability in abilities:
        lines += [
            f"- Ability {ability.id}: {ability.name}",
            f"  Implements: {ability.technique_id}, "
            f"executor {ability.executor}",
            f"  Description: {_cut(ability.description, MAX_COMMAND)}",
            f"  Command: {_cut(ability.command, MAX_COMMAND)}",
            f"  Cleanup: {'yes' if ability.cleanup else 'no'}; "
            f"Payloads: {', '.join(ability.payloads) or 'none'}; "
            f"Needs facts: {'yes' if ability.needs_facts else 'no'}; "
            f"Privilege: {ability.privilege or 'any'}",
        ]
    return "\n".join(lines)


# 3. A function other agents can call
def run_attack_selector(
    plan: DefensePlan,
    feedback: str = "",
    excluded: tuple[str, ...] = (),
) -> AttackSelection:
    """feedback and excluded come from the compatibility check:
    why earlier abilities failed, and their IDs, never offered again."""
    if not plan.feasible:
        raise ValueError(f"Not feasible: {plan.feasibility_reason}")

    # The ATT&CK mapping component: every attack mapped to the defense
    techniques = get_attack_techniques(plan.technique_id)
    if not techniques:
        raise ValueError(
            f"D3FEND maps no ATT&CK technique to {plan.technique_id}"
        )
    platform = platform_of(plan.environment)
    if platform not in SUPPORTED_PLATFORMS:
        raise ValueError(
            f"The target machine is {platform}. Supported platforms: "
            f"{', '.join(SUPPORTED_PLATFORMS)}"
        )
    abilities = {
        t.id: [a for a in get_abilities(t.id, platform)
               if a.id not in excluded]
        for t in techniques
    }
    with_abilities = [t for t in techniques if abilities[t.id]]
    print(
        f"{len(techniques)} ATT&CK techniques mapped, "
        f"{len(with_abilities)} with {platform} abilities in Stockpile"
    )
    if not with_abilities:
        raise ValueError(
            f"Stockpile has no {platform} ability for any of the "
            f"{len(techniques)} ATT&CK techniques mapped to "
            f"{plan.technique_id}"
        )
    if feedback:
        feedback_text = (
            "\n\nEarlier choices failed the compatibility check. "
            f"Do not choose a similar ability:\n{feedback}"
        )
    else:
        feedback_text = ""

    task = (
        f"Defense plan:\n"
        f"{plan.model_dump_json(indent=2, include=PLAN_FIELDS)}\n\n"
        f"Platform: {platform}\n\n"
        f"Attacks with Stockpile abilities ({len(with_abilities)}):\n\n"
        + "\n\n".join(_describe(t, abilities[t.id])
                      for t in with_abilities)
        + feedback_text
    )
    try:
        result = agent.invoke(
            {"messages": [{"role": "user", "content": task}]}
        )
    except Exception as error:
        raise ValueError(f"Gemini did not answer: {error}") from error
    selection = result["structured_response"]

    # These facts come from our input, not from the model
    chosen = next(
        (t for t in techniques if t.id == selection.attack_id.strip()), None
    )
    if chosen is None:
        raise ValueError(
            f"The agent chose {selection.attack_id}, which is not mapped "
            f"to {plan.technique_id}. Run it again."
        )
    ability = next(
        (a for a in abilities[chosen.id]
         if a.id == selection.ability_id.strip()),
        None,
    )
    if ability is None:
        raise ValueError(
            f"The agent chose ability {selection.ability_id}, which is "
            f"not a {platform} ability of {chosen.id}. Run it again."
        )
    selection.technique_id = plan.technique_id
    selection.platform = platform
    selection.attack_id = chosen.id
    selection.attack_name = chosen.name
    selection.ability_id = ability.id
    selection.ability_name = ability.name
    return selection


# 4. Load the plan that the planner saved
def load_plan(technique_id: str) -> DefensePlan:
    plan_file = OUTPUT_DIR / technique_id / "plan.json"
    if not plan_file.exists():
        raise ValueError(
            f"No plan for {technique_id}. Run the planner first."
        )
    try:
        return DefensePlan.model_validate_json(
            plan_file.read_text(encoding="utf-8")
        )
    except ValueError as error:
        raise ValueError(
            f"The plan for {technique_id} is not valid. "
            "Run the planner again."
        ) from error


# 5. Save the choice next to the plan
def save_selection(selection: AttackSelection) -> Path:
    folder = OUTPUT_DIR / selection.technique_id
    folder.mkdir(parents=True, exist_ok=True)
    selection_file = folder / "attack.json"
    selection_file.write_text(
        selection.model_dump_json(indent=2), encoding="utf-8"
    )
    return selection_file


# 6. Runs only when you execute this module directly
if __name__ == "__main__":
    if len(sys.argv) > 1:
        chosen_id = sys.argv[1]
    else:
        chosen_id = input("D3FEND technique ID (for example D3-PT): ")
    chosen_id = chosen_id.strip().upper()

    try:
        plan = load_plan(chosen_id)
        print("Choosing an attack...")
        selection = run_attack_selector(plan)
    except ValueError as error:
        sys.exit(str(error))

    print(selection.model_dump_json(indent=2))
    print(f"Saved to: {save_selection(selection)}")
