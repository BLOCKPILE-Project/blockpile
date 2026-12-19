"""Implementer agent: turns a defense plan into Bash scripts."""
import sys
from pathlib import Path

from dotenv import load_dotenv
from langchain.agents import create_agent

from agents.implementer.models import DefenseScripts
from agents.planner.models import DefensePlan
from common.run_log import run_logged

# Load the API key from .env
load_dotenv()

# Plans and scripts are in <project>/output/<technique ID>/
OUTPUT_DIR = Path(__file__).resolve().parents[2] / "output"

# 1. The agent's instructions
SYSTEM_PROMPT = """
You are an implementer for defensive security on Linux.
You receive a defense plan as JSON.
Write Bash scripts that implement it on the target
machine described in the plan's environment field.
Follow the plan. Do not add actions that are not in it,
except the checks required by the rules below.

Rules for every script:
- Start with #!/usr/bin/env bash and set -uo pipefail.
- Return plain script text, without Markdown fences.
- Use only tools that exist on that target machine.
- Never ask for keyboard input.
- Quote all variables.

How the scripts exchange values:
- Each plan parameter is an environment variable with the
  same name in upper case. target_pid becomes TARGET_PID.
- test_setup prints one line per parameter to stdout, as
  NAME=value, and nothing else. Any process it leaves
  running must be detached, with its output redirected.
- All the other scripts read these environment variables.

Exit codes:
- defense: 0 on success, 1 if the action failed,
  2 if a parameter is missing, invalid or unsafe.
- success_check: 0 if the defense had the desired effect,
  1 if it did not, 2 if a parameter is missing.
- The other scripts: 0 on success, 1 on failure.

The defense script must never mention the test target.

Safety and correctness:
- Before every exit, print one short line that explains
  the result, for example: ERROR: TARGET_PID is missing.
  In test_setup, print messages to stderr only.
- A zombie process (state Z in /proc/PID/status) counts
  as terminated. An existing /proc/PID directory alone
  does not prove that a process is still running.
- A defense that acts on a process must refuse its own
  process and ALL of its ancestors. Walk up the PPid
  values in /proc/PID/status until PID 1.
- It must also refuse critical services. Identify them by
  the real path from readlink /proc/PID/exe, never by the
  process name: names are cut to 15 characters and an
  attacker can fake them. Refuse /usr/lib/systemd/*,
  /usr/sbin/sshd and /usr/bin/dbus-daemon.
- If a command fails because of missing permissions, say
  so in the message and exit 1 right away.
- The defense must be safe to run twice. Never overwrite
  a saved state that already exists.
- Refuse a change that would leave the target less
  protected than it is now.
- When refusing critical directories, refuse the directory
  itself, not every file inside it. Still refuse files
  whose restriction breaks the system, like /etc/passwd.
- success_check must never report success if a check was
  skipped. If something it needs is missing, exit 2.
- success_check must support every kind of target that the
  defense accepts, for example both files and directories.
- A failed command is not proof of success. For example,
  kill -0 also fails when permissions are missing. Decide
  from direct evidence, such as the state in /proc. If
  success_check cannot tell, exit 2, never 0.
- If the target does not exist when the defense starts,
  exit 2 with a clear message. Do not report success.
  This does not apply to a target the defense creates.
- test_cleanup may remove only what test_setup created.
  Before it kills or deletes, verify that the target
  really is the test target, and refuse anything else.
- test_cleanup may remove only what test_setup created.
  Before it kills or deletes, verify that the target
  really is the test target, and refuse anything else.
- test_setup must refuse to start if something already
  exists at the test target. Never delete it.
- If the defense records what it created, only root may
  read the record. Save a checksum in it, and compare it
  before reporting success or removing anything. If the
  record cannot be saved, undo the change and exit 1.
"""

# 2. The agent
agent = create_agent(
    model="google_genai:gemini-3.6-flash",
    tools=[],
    system_prompt=SYSTEM_PROMPT,
    response_format=DefenseScripts,
)


# 3. A function other agents can call
def run_implementer(
    plan: DefensePlan,
    previous: DefenseScripts | None = None,
    feedback: str = "",
) -> DefenseScripts:
    if not plan.feasible:
        raise ValueError(f"Not feasible: {plan.feasibility_reason}")
    content = plan.model_dump_json(indent=2)
    if previous and feedback:
        # A second try: send the last scripts and what was wrong
        content += (
            "\n\nYour previous scripts:\n"
            f"{previous.model_dump_json(indent=2)}\n\n"
            f"A review found these problems:\n{feedback}\n\n"
            "Fix all of them. Keep everything that already works, "
            "and return all the scripts."
        )
    return run_logged(
        agent, "implementer", plan.technique_id, SYSTEM_PROMPT, content
    )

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


# 5. Save the scripts next to the plan. Nothing is executed here
def save_scripts(plan: DefensePlan, scripts: DefenseScripts) -> Path:
    folder = OUTPUT_DIR / plan.technique_id
    folder.mkdir(parents=True, exist_ok=True)
    for name, code in scripts.model_dump().items():
        path = folder / f"{name}.sh"
        if code.strip():
            # Linux needs \n line endings, also when saved on Windows
            path.write_text(
                code.strip() + "\n", encoding="utf-8", newline="\n"
            )
        else:
            # Remove a leftover script from an earlier run
            path.unlink(missing_ok=True)
    return folder


# 6. Runs only when you execute this module directly
if __name__ == "__main__":
    if len(sys.argv) > 1:
        chosen_id = sys.argv[1]
    else:
        chosen_id = input("D3FEND technique ID (for example D3-PT): ")
    chosen_id = chosen_id.strip().upper()

    try:
        plan = load_plan(chosen_id)
        print("Writing scripts...")
        scripts = run_implementer(plan)
    except ValueError as error:
        sys.exit(str(error))
    print(f"Saved to: {save_scripts(plan, scripts)}")