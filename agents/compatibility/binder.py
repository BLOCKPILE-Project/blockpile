"""Binder: the only step that depends on the specific pair.

It chooses values so that the defense parameters and the attack
facts point at the same resource (file, process, user or port),
and writes the commands that prepare a clean machine for the attack.
It reads the implementer's scripts, never the plan.
"""
import json
from functools import cache

from dotenv import load_dotenv
from langchain.agents import create_agent
from langchain.chat_models import init_chat_model

from agents.compatibility.models import Binding
from integrations.caldera.stockpile_client import StockpileAbility

# Load the API key from .env
load_dotenv()

REQUEST_TIMEOUT = 300
MAX_RETRIES = 2

# 1. The agent's instructions
SYSTEM_PROMPT = """
You connect one defense to one attack, so that a test in a
clean Ubuntu 24.04 Docker container shows whether the defense
stops the attack.
You receive the defense as Bash scripts, the names of its
parameters (environment variables), and one MITRE Caldera
ability with its command.

Choose values so that the defense acts on exactly the
resource that the attack uses: the same file, process, user
or port. Read the ability command and the defense scripts
closely, including which user each one runs as, and pick
values that make the defense actually stop this command.
The example values in test_setup.sh were made for another
target. Do not copy them unless they fit this attack.

The test runs like this:
- defense_first: prepare (root), attack (attack_user, must
  succeed), defense (root), success_check (root), attack
  again (attack_user, should now fail).
- attack_first: prepare (root), attack (attack_user), capture
  (root, prints NAME=value), trace_check (root, exit 0), defense
  (root), success_check (root), trace_check (should exit 1).

Rules:
- prepare creates everything the attack needs, because the
  container is empty: users, files with realistic content,
  services. It must not run the defense.
- If the attack would start a long-running process, prepare
  must not start it: the attack does.
- attack_user is the user a Caldera agent would run as when it
  runs this ability. Prefer a regular user when the ability does
  not need root.
- Give a value for every #{fact} in the command.
- Give a value for every parameter in defense_values, except
  parameters that exist only after the attack. capture prints
  those, and nothing if the attack left no trace.
- If no values can make this defense act on anything this
  attack uses, set bindable to false and say why.
- If you get feedback on an earlier attempt, fix that problem.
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
        response_format=Binding,
    )


# 2. A function other agents can call
def run_binder(
    scripts: dict[str, str],
    parameters: list[str],
    attack: dict,
    ability: StockpileAbility,
    feedback: str = "",
) -> Binding:
    task = "\n\n".join([
        f"Defense parameters: {', '.join(parameters) or 'none'}",
        *(f"--- {name}.sh ---\n{code}" for name, code in scripts.items()
          if name in ("test_setup", "defense", "success_check")),
        "--- Attack ---\n" + json.dumps({
            "ability": ability.name,
            "description": ability.description,
            "executor": ability.executor,
            "command": ability.command,
            "privilege": ability.privilege or "any",
            "order": attack["order"],
            "parameter_sources": attack.get("parameter_sources", []),
            "expected_result": attack.get("expected_result", ""),
        }, indent=2),
    ])
    if feedback:
        task += f"\n\nFeedback on the earlier attempt:\n{feedback}"
    try:
        result = _agent().invoke(
            {"messages": [{"role": "user", "content": task}]}
        )
    except Exception as error:
        raise ValueError(f"Gemini did not answer: {error}") from error
    return result["structured_response"]
