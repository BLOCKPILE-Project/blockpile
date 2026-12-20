"""Reads the files that Caldera lets you download after an operation.
No LLM.

Supports both kinds: the full report, and the event logs.
Finds the defense steps, and which attacks ran before and after them.
"""
import csv
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from agents.analyzer.models import Step
from integrations.caldera.stockpile_client import STOCKPILE_FILE
from integrations.d3fend.d3fend_client import D3FEND_FILE, get_technique

D3FEND_ID = re.compile(r"\bD3-[A-Z0-9]+\b", re.IGNORECASE)
ATTACK_ID = re.compile(r"^T\d{4}", re.IGNORECASE)
FACT = re.compile(r"#\{[^}]+\}")

# What a step of a defense does, by words in its name
ROLES = [
    ("other", re.compile(r"test[ _-]?(setup|cleanup)", re.I)),
    ("success_check", re.compile(r"success[ _-]?check|\bverif|\bcheck", re.I)),
    ("rollback", re.compile(r"roll[ _-]?back|\bundo\b|\brestore\b", re.I)),
]


# 1. Turn both file formats into one list of steps
def _output(raw) -> tuple[str, str]:
    if isinstance(raw, dict):
        return str(raw.get("stdout") or ""), str(raw.get("stderr") or "")
    return str(raw or ""), ""


def _from_report(data: dict, name: str) -> list[Step]:
    hosts = {a.get("paw"): a.get("host") for a in data.get("host_group") or []}
    steps = []
    for paw, agent in data["steps"].items():
        for raw in agent.get("steps", []):
            attack = raw.get("attack") or {}
            stdout, stderr = _output(raw.get("output"))
            steps.append(Step(
                report=name, operation=data.get("name") or name,
                start=data.get("start") or "", host=hosts.get(paw) or paw,
                paw=paw, time=raw.get("delegated") or raw.get("run") or "",
                ability_id=raw.get("ability_id") or "",
                ability_name=raw.get("name") or "",
                description=raw.get("description") or "",
                attack_tactic=attack.get("tactic") or "",
                attack_id=attack.get("technique_id") or "",
                attack_name=attack.get("technique_name") or "",
                command=raw.get("plaintext_command") or raw.get("command")
                or "",
                status=int(raw.get("status", -3)),
                has_output="output" in raw, stdout=stdout, stderr=stderr,
            ))
    return steps


def _from_event_logs(data: list, name: str) -> list[Step]:
    steps = []
    for raw in data:
        agent = raw.get("agent_metadata") or {}
        ability = raw.get("ability_metadata") or {}
        operation = raw.get("operation_metadata") or {}
        attack = raw.get("attack_metadata") or {}
        stdout, stderr = _output(raw.get("output"))
        paw = agent.get("paw") or "unknown"
        steps.append(Step(
            report=name, operation=operation.get("operation_name") or name,
            start=operation.get("operation_start") or "",
            host=agent.get("host") or paw, paw=paw,
            time=raw.get("delegated_timestamp") or "",
            ability_id=ability.get("ability_id") or "",
            ability_name=ability.get("ability_name") or "",
            description=ability.get("ability_description") or "",
            attack_tactic=attack.get("tactic") or "",
            attack_id=attack.get("technique_id") or "",
            attack_name=attack.get("technique_name") or "",
            command=raw.get("plaintext_command") or raw.get("command") or "",
            status=int(raw.get("status", -3)),
            has_output="output" in raw, stdout=stdout, stderr=stderr,
        ))
    return steps


def read_report(path: Path) -> list[Step]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except ValueError as error:
        raise ValueError(f"{path.name} is not a JSON file") from error
    if isinstance(data, dict) and isinstance(data.get("steps"), dict):
        return _from_report(data, path.name)
    if isinstance(data, list) and all(
        isinstance(x, dict) and "ability_metadata" in x for x in data
    ):
        return _from_event_logs(data, path.name)
    raise ValueError(f"{path.name} is not a Caldera report or event log")


def read_reports(paths: list[Path]) -> list[Step]:
    """All the steps that really ran. A step that is in two files, for
    example in the report and in the event logs, is counted once."""
    steps = {}
    for path in paths:
        for step in read_report(path):
            if step.status < 0:
                continue  # Discarded, or never finished
            known = steps.get((step.start, step.key, step.command))
            if known is None or (step.has_output and not known.has_output):
                steps[(step.start, step.key, step.command)] = step
    return sorted(steps.values(), key=lambda s: (s.start, s.time))


# 2. Recognize the steps of a defense
def _technique_names() -> list[tuple[str, str]]:
    """D3FEND names and IDs, the longest name first."""
    names = []
    with open(D3FEND_FILE, encoding="utf-8-sig", newline="") as f:
        for row in csv.DictReader(f):
            name = (row["D3FEND Technique"] or row["D3FEND Technique Level 0"]
                    or row["D3FEND Technique Level 1"]).strip()
            names.append((name, row["ID"].strip()))
    return sorted(names, key=lambda pair: -len(pair[0]))


def defense_of(step: Step, names: list[tuple[str, str]]) -> str | None:
    """The D3FEND ID of a defense step. None for an attack."""
    for text in (step.attack_id, step.ability_name, step.attack_name,
                 step.description):
        for found in D3FEND_ID.findall(text):
            try:
                return get_technique(found).id
            except ValueError:
                continue
    if ATTACK_ID.match(step.attack_id):
        return None
    for name, technique_id in names:
        if name.lower() in step.ability_name.lower():
            return technique_id
    return None


def role_of(step: Step, technique_id: str) -> str:
    # The technique's own name may contain a word like "verification"
    own_name = re.escape(get_technique(technique_id).name)
    text = re.sub(own_name, "", step.ability_name, flags=re.I)
    for role, pattern in ROLES:
        if pattern.search(text):
            return role
    return "defense"


# 3. Caldera reports a cleanup under the same ability as the attack
def _cleanup_patterns() -> dict[str, list[re.Pattern]]:
    patterns = {}
    for raw in json.loads(STOCKPILE_FILE.read_text(encoding="utf-8")):
        if raw["cleanup"] and raw["cleanup"] != raw["command"]:
            parts = [re.escape("".join(part.split()))
                     for part in FACT.split(raw["cleanup"])]
            patterns.setdefault(raw["id"], []).append(
                re.compile(".*".join(parts)))
    return patterns


def is_cleanup(step: Step, patterns: dict[str, list[re.Pattern]]) -> bool:
    command = "".join(step.command.split())
    return any(p.fullmatch(command) for p in patterns.get(step.ability_id, []))


# 4. Which attacks ran before and after each defense
@dataclass
class Timeline:
    """Everything the reports say about one defense."""
    technique_id: str
    defense: list[Step] = field(default_factory=list)
    checks: list[Step] = field(default_factory=list)
    after: list[Step] = field(default_factory=list)
    # (attack, success_check) pairs from runs where the attack ran only
    # before the defense. This is how an eviction is tested
    evicted: list[tuple[Step, Step]] = field(default_factory=list)
    shared: bool = False
    # An attack ran in a later operation than the defense
    carried: bool = False


def build_timelines(
    steps: list[Step],
    defended: dict[str, str] | None = None,
    defense_reports: dict[str, str] | None = None,
    baseline: set[str] | None = None,
) -> tuple[list[Step], dict[str, Timeline]]:
    """Return the attacks that ran without any defense, and a timeline
    for each defense.

    A defense stays active on its host, also in the next operations,
    until its rollback. An operation that installs the defense itself
    starts without it. The other arguments use report names:
    defended: this defense was already active in the report.
    defense_reports: every step in the report belongs to this defense.
    baseline: no defense was active, for example after a VM snapshot."""
    defended, baseline = defended or {}, baseline or set()
    defense_reports = defense_reports or {}
    names, patterns = _technique_names(), _cleanup_patterns()
    before: list[Step] = []
    timelines: dict[str, Timeline] = {}

    def find_defense(step: Step) -> str | None:
        return defense_reports.get(step.report) or defense_of(step, names)

    hosts: dict[str, dict[tuple, list[Step]]] = {}
    for step in steps:
        runs = hosts.setdefault(step.host, {})
        runs.setdefault((step.start, step.operation), []).append(step)

    for runs in hosts.values():
        active: dict[str, tuple] = {}  # Defense -> the run that started it
        # Since the last rollback of each defense
        waiting: list[Step] = []
        attacked: dict[str, set[str]] = {}
        checked: dict[str, tuple[Step, list[Step]]] = {}

        def finish(technique_id: str) -> None:
            """The defense ended. Keep the attacks that never ran again."""
            active.pop(technique_id, None)
            again = attacked.pop(technique_id, set())
            check, earlier = checked.pop(technique_id, (None, []))
            if check:
                timelines[technique_id].evicted += [
                    (s, check) for s in earlier if s.ability_id not in again]

        for run_key, run in runs.items():
            reports = {step.report for step in run}
            installed = {
                t for s in run if (t := find_defense(s))
                and role_of(s, t) == "defense"
            }
            for technique_id in list(active):
                if technique_id in installed or reports & baseline:
                    finish(technique_id)
            for name in reports & set(defended):
                active.setdefault(defended[name], run_key)
                timelines.setdefault(
                    defended[name], Timeline(defended[name]))

            first_commands: dict[str, str] = {}
            for step in run:
                technique_id = find_defense(step)
                if technique_id is None:
                    if is_cleanup(step, patterns):
                        continue
                    if not active:
                        before.append(step)
                        waiting.append(step)
                    for defense_id, started in active.items():
                        timeline = timelines[defense_id]
                        timeline.after.append(step)
                        timeline.shared |= len(active) > 1
                        timeline.carried |= started != run_key
                        attacked.setdefault(defense_id, set()).add(
                            step.ability_id)
                    continue

                timeline = timelines.setdefault(
                    technique_id, Timeline(technique_id))
                role = role_of(step, technique_id)
                first = first_commands.setdefault(
                    step.ability_id, step.command)
                if role == "defense" and first != step.command:
                    role = "rollback"  # The ability's own cleanup command
                if role == "defense":
                    timeline.defense.append(step)
                    active[technique_id] = run_key
                elif role == "success_check" and technique_id in active:
                    timeline.checks.append(step)
                    checked[technique_id] = (step, list(waiting))
                elif role == "rollback":
                    finish(technique_id)
                    waiting = []
        for technique_id in list(active):
            finish(technique_id)
    return before, timelines
