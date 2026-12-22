"""Reading the Caldera reports of one test.

1. Parse a report (Full Report JSON, or an Event Logs list) into steps.
2. Find the defense (its ability carries the D3FEND id, e.g. D3-LFP, as
   its technique id), its success_check and its rollback, and the time
   window in which the defense was active.
3. Place every attack step on that timeline, by the real times, never
   by a fixed order of operations:
     before      ended before the defense started (a baseline)
     during      was running while the defense started (it may have
                 been stopped in the middle)
     after       started once the defense was in place
     no_defense  ran after the rollback (a baseline too)
   So any test works: three operations, one operation with everything
   inside, a defense that runs first and waits, a defense that starts
   while the attack runs, a separate baseline operation...
4. Build the context: tactic, parameters (export X=... in the command),
   whether the defense and its success_check passed, and the chosen
   attack from output/<ID>/attack.json when there is one.
5. Say why an attack step failed: blocked, cut off, killed, or broken.
"""
import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Union

from agents.analyzer.models import (
    AFTER,
    BEFORE,
    DURING,
    NO_DEFENSE,
    AttackRun,
    DefenseContext,
    DefenseEvent,
    DefenseWindow,
    Step,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
OUTPUT_DIR = REPO_ROOT / "output"

Source = Union[str, Path, dict, list]

DEFENSE_ID = re.compile(r"^D3-[A-Z0-9]+$", re.I)
EXPORT = re.compile(r"\b([A-Z][A-Z0-9_]*)=(\"[^\"]*\"|'[^']*'|[^\s;&]+)")
ROLLBACK = re.compile(r"rollback\.sh|\brollback\b", re.I)
CHECK = re.compile(r"success_check|success check", re.I)
DEFENSE_SCRIPT = re.compile(r"defense\.sh", re.I)

# Defense parameters that name the resource the defense protects
ASSET_PARAMS = ("TARGET_PATH", "TARGET_FILE", "TARGET_DIR", "TARGET_HOST",
                "TARGET_USER", "TARGET_PROCESS", "TARGET_PID")

# Why a step failed, from the agent output
BLOCKED = re.compile(
    r"permission denied|operation not permitted|access is denied|"
    r"read-only file system|cannot open .* for writing|"
    r"apparmor=\"?denied|avc: +denied|blocked by", re.I)
NETWORK = re.compile(
    r"network is unreachable|no route to host|connection refused|"
    r"connection timed out|name or service not known|"
    r"temporary failure in name resolution|could not resolve host|"
    r"failed to connect", re.I)
KILLED = re.compile(r"\bkilled\b|\bterminated\b|signal 9|sigkill|sigterm",
                    re.I)
KILLED_EXIT = {"137", "143", "-9", "-15"}     # 128+9, 128+15
# Failures that point at a broken ability, not at the defense
ATTACK_BROKEN = re.compile(
    r"command not found|syntax error|is not recognized as an internal|"
    r"unknown option|invalid option", re.I)
# A defense (or its check) that reports it saw the attack
DETECTED = re.compile(r"\b(detected|alert|suspicious|intrusion)\b", re.I)


# 1. Parse a report ------------------------------------------------------
def parse_time(value: Any) -> Optional[datetime]:
    if value in (None, "", 0):
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    text = str(value).strip()
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            dt = datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _maybe_b64(text: str) -> str:
    """Caldera stores commands base64-encoded; decode when it looks so."""
    if not text or " " in text:
        return text or ""
    try:
        decoded = base64.b64decode(text, validate=True).decode("utf-8")
        return decoded if decoded.isprintable() or "\n" in decoded else text
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return text


def _output(raw: Any) -> tuple[str, str]:
    """(text, exit code). Output is a string, base64, or a dict."""
    if raw is None:
        return "", ""
    if isinstance(raw, dict):
        code = raw.get("exit_code")
        code = "" if code in (None, "") else str(code)
        parts = [str(raw.get(k, "")) for k in ("stdout", "stderr")]
        if code:
            parts.append(f"exit_code={code}")
        return "\n".join(p for p in parts if p), code
    return (_maybe_b64(raw) if isinstance(raw, str) else str(raw)), ""


def _step(paw, ability_id, name, attack, command, status, output,
          delegated, finished, host, user, operation) -> Step:
    text, code = _output(output)
    return Step(
        paw=paw, ability_id=ability_id, ability_name=name,
        attack_tactic=attack.get("tactic", ""),
        technique_id=attack.get("technique_id", ""),
        technique_name=attack.get("technique_name", ""),
        command=command, status=int(status), output=text,
        delegated=parse_time(delegated), finished=parse_time(finished),
        host=host, user=user, exit_code=code, operation=operation)


def load_json(source: Source):
    if isinstance(source, (str, Path)):
        return json.loads(Path(source).read_text(encoding="utf-8"))
    return source


def load_steps(source: Source) -> list[Step]:
    """A Full Report (dict) or Event Logs (list) -> steps sorted by time."""
    data = load_json(source)
    steps: list[Step] = []
    if isinstance(data, list):                        # event logs
        for e in data:
            agent = e.get("agent_metadata") or {}
            ability = e.get("ability_metadata") or {}
            operation = (e.get("operation_metadata") or {}).get(
                "operation_name", "")
            steps.append(_step(
                agent.get("paw", ""), ability.get("ability_id", ""),
                ability.get("ability_name", ""),
                e.get("attack_metadata") or {},
                e.get("plaintext_command") or _maybe_b64(e.get("command", "")),
                e.get("status", 1), e.get("output"),
                e.get("delegated_timestamp"),
                e.get("finished_timestamp") or e.get("collected_timestamp"),
                agent.get("host"), agent.get("username", ""), operation))
    elif isinstance(data, dict) and "steps" in data:  # full report
        agents = {a.get("paw"): a for a in data.get("host_group") or []
                  if isinstance(a, dict)}
        for paw, block in (data.get("steps") or {}).items():
            agent = agents.get(paw, {})
            items = block.get("steps", []) if isinstance(block, dict) else block
            for s in items:
                steps.append(_step(
                    paw, s.get("ability_id", ""),
                    s.get("name") or s.get("ability_name", ""),
                    s.get("attack") or {},
                    s.get("plaintext_command") or _maybe_b64(s.get("command", "")),
                    s.get("status", 1), s.get("output"),
                    s.get("delegated"), s.get("run") or s.get("finished"),
                    agent.get("host"), agent.get("username", ""),
                    data.get("name", "")))
    else:
        raise ValueError("Not a Caldera report: expected a Full Report "
                         "(a dict with 'steps') or Event Logs (a list).")
    far = datetime.max.replace(tzinfo=timezone.utc)
    return sorted(steps, key=lambda s: s.start or far)


def load_skipped(source: Source) -> list[dict]:
    """Abilities Caldera skipped, for example on an untrusted agent."""
    data = load_json(source)
    out = []
    if isinstance(data, dict):
        for entry in data.get("skipped_abilities") or []:
            for paw, items in entry.items():
                out += [{"paw": paw, **it} for it in items]
    return out


# 2. The defense and its window --------------------------------------------
def is_defense(step: Step) -> bool:
    return bool(DEFENSE_ID.match(step.technique_id or ""))


def is_check_only(step: Step) -> bool:
    """success_check.sh alone, without defense.sh (e.g. after the attack)."""
    text = f"{step.command} {step.ability_name}"
    return bool(CHECK.search(text)) and not DEFENSE_SCRIPT.search(text) \
        and "defense" not in step.ability_name.lower()


def is_rollback(step: Step) -> bool:
    text = f"{step.command} {step.ability_name}"
    return bool(ROLLBACK.search(text)) and not CHECK.search(step.command)


def check_passed(step: Step) -> bool:
    return step.status == 0 and not re.search(r"\bERROR\b", step.output)


@dataclass
class Runs:
    """The steps of all the reports of one test, on one timeline."""
    defense: list[Step] = field(default_factory=list)
    rollback: list[Step] = field(default_factory=list)
    checks: list[Step] = field(default_factory=list)   # success_check runs
    attack: list[AttackRun] = field(default_factory=list)
    window: Optional[DefenseWindow] = None
    skipped: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def in_phase(self, *phases: str) -> list[AttackRun]:
        return [a for a in self.attack if a.phase in phases]

    @property
    def baseline(self) -> list[Step]:
        return [a.step for a in self.in_phase(BEFORE, NO_DEFENSE)]

    @property
    def under_defense(self) -> list[AttackRun]:
        return self.in_phase(DURING, AFTER)


def phase_of(step: Step, window: DefenseWindow) -> Optional[str]:
    start, end = step.start, step.end
    if start is None:
        return None
    if window.end is not None and start >= window.end:
        return NO_DEFENSE
    if end is not None and end <= window.start:
        return BEFORE
    if start < window.ready:
        return DURING
    return AFTER


def sort_runs(reports: list[Source]) -> Runs:
    """All the steps of all the reports, in any order, on one timeline."""
    runs = Runs()
    attack: list[Step] = []
    for src in reports:
        data = load_json(src)
        runs.skipped += load_skipped(data)
        for s in load_steps(data):
            if not is_defense(s):
                attack.append(s)
            elif is_rollback(s):
                runs.rollback.append(s)
            elif is_check_only(s):
                runs.checks.append(s)
            else:
                runs.defense.append(s)
                if CHECK.search(s.command):   # defense.sh && success_check.sh
                    runs.checks.append(s)

    if not runs.defense:
        raise ValueError(
            "No defense step in the reports. The defense ability must have "
            "the D3FEND id (e.g. D3-LFP) as its technique id.")
    ids = {s.technique_id.upper() for s in runs.defense}
    if len(ids) > 1:
        raise ValueError(f"Several defenses in one analysis: {sorted(ids)}")
    timed = [s for s in runs.defense if s.start]
    if not timed:
        raise ValueError("The defense step has no time in the report.")

    start = min(s.start for s in timed)
    ready = max(s.end for s in timed)
    end = min((s.start for s in runs.rollback if s.start and s.start >= ready),
              default=None)
    runs.window = DefenseWindow(start, ready, end)

    for s in attack:
        phase = phase_of(s, runs.window)
        if phase is None:
            runs.warnings.append(f"'{s.ability_name}' has no time, ignored")
            continue
        runs.attack.append(AttackRun(s, phase, failure_cause(s)))
    return runs


# 3. The context ---------------------------------------------------------
def _read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def d3fend_tactic(technique_id: str) -> str:
    """The tactic from the official D3FEND table, if it is in the repo."""
    try:
        from integrations.d3fend.d3fend_client import D3FEND_FILE, get_technique
        if D3FEND_FILE.exists():
            return get_technique(technique_id).tactic
    except (ImportError, ValueError, KeyError):
        pass
    return ""


def build_context(runs: Runs, output_dir: Optional[Path] = None
                  ) -> DefenseContext:
    output_dir = output_dir or OUTPUT_DIR
    first = runs.defense[0]
    technique_id = first.technique_id.upper()
    plan = _read_json(output_dir / technique_id / "plan.json")
    selection = _read_json(output_dir / technique_id / "attack.json")

    tactic = (d3fend_tactic(technique_id) or plan.get("tactic")
              or first.attack_tactic or "").strip()
    if not tactic:
        raise ValueError(f"No tactic for {technique_id}: not in the report "
                         "and no plan.json in the output folder")

    params: dict[str, str] = {}
    for s in runs.defense:
        for key, value in EXPORT.findall(s.command):
            params[key] = value.strip("\"'")
    assets = [params[p] for p in ASSET_PARAMS if params.get(p)]
    succeeded = all(s.status == 0 and not re.search(r"^ERROR|\bERROR:",
                                                     s.output, re.M)
                    for s in runs.defense)

    targets: dict[str, list[str]] = {}
    if selection.get("ability_id"):
        targets["abilities"] = [selection["ability_id"]]
    if assets:
        targets["assets"] = assets

    window = runs.window
    events = [DefenseEvent(window.ready, "ran", {})]
    events += [DefenseEvent(s.end, "rollback", {}) for s in runs.rollback]
    attack_start = min((a.step.start for a in runs.under_defense
                        if a.step.start), default=None)
    attack_end = max((a.step.end for a in runs.under_defense
                      if a.step.end), default=None)
    for s in runs.checks:   # the defense's own proof that it worked
        events.append(DefenseEvent(s.end, "success_check", {
            "passed": check_passed(s),
            "after_attack": bool(attack_end and s.end and s.end > attack_end),
            "output": s.output.strip()[:300]}))
    # A defense (or a check) that reports it saw the attack, once the
    # attack had started: a detector that runs during the attack
    for s in runs.defense + runs.checks:
        if (attack_start and s.end and s.end > attack_start
                and DETECTED.search(s.output)):
            events.append(DefenseEvent(s.end, "detected", {
                "output": s.output.strip()[:300]}))

    return DefenseContext(
        technique_id=technique_id, tactic=tactic.capitalize(),
        technique_name=first.technique_name or plan.get("technique", ""),
        window=window, targets=targets, events=events,
        params={"defense_params": params,
                "defense_succeeded": succeeded,
                "attack": selection.get("ability_name", ""),
                "fit": selection.get("fit", ""),
                "expected_result": selection.get("expected_result", "")})


# 4. Why a step failed -----------------------------------------------------
def failure_cause(step: Step) -> str:
    """success, not_executed, blocked, network, killed, attack_broken
    or unknown."""
    if step.succeeded:
        return "success"
    if not step.executed:
        return "not_executed"
    if step.exit_code in KILLED_EXIT:
        return "killed"
    for cause, pattern in (("blocked", BLOCKED), ("network", NETWORK),
                           ("killed", KILLED), ("attack_broken", ATTACK_BROKEN)):
        if pattern.search(step.output):
            return cause
    return "unknown"


def mentions(step: Step, needles: list[str]) -> list[str]:
    """Which of these strings (paths, users...) the step touched."""
    hay = f"{step.command}\n{step.output}".lower()
    return [n for n in needles if n and n.lower() in hay]
