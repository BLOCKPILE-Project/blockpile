"""Analyzer agent: how well did the defense do in its Caldera test?

Where it sits in the pipeline:
  planner -> implementer <-> evaluation -> attack selector -> compatibility
  -> (stop) manual run in Caldera -> analyzer
       passed       -> the defense goes into the library (library.py)
       reimplement  -> back to the implementer, with defense_feedback
                       (which never names the attack, its ability or
                       command), and from there to a new Caldera run
       rerun        -> the test itself is not valid (the attack failed
                       even without the defense, the defense step never
                       ran...). The defense is not judged; fix the test
                       in Caldera and run it again.

Any kind of test works. The Analyzer does not expect a fixed order of
operations: it puts every attack step on the timeline of the defense
(before / during / after it, see reports.py), so it handles a defense
that prevents the attack, one that stops it in the middle, one that
only detects it, and one that cleans up after it.

Only reports of the current scripts are used: an operation that started
before output/<ID>/defense.sh was last written tested an older version
of the defense, and is ignored.

The reports come from Caldera through its REST API
(integrations/caldera/caldera_api.py; CALDERA_URL, CALDERA_API_KEY in
.env). With no names given, every operation since the scripts were
written that ran this defense or the chosen attack is used. A copy of
every report goes to output/<ID>/reports/ (older ones to
reports/archive/). If Caldera is not reachable, saved reports of the
current scripts are used.

Examples, from the project folder:
  python -m agents.analyzer.analyzer --list
  python -m agents.analyzer.analyzer D3-LFP
  python -m agents.analyzer.analyzer D3-LFP 1-baseline 2-defense 3-attack-after
  python -m agents.analyzer.analyzer report1.json report2.json
In the workflow (and then the library or the implementer):
  python -m workflows.defense_workflow D3-LFP --analyze
"""
import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from agents.analyzer import reports
from agents.analyzer.models import (
    AFTER,
    BEFORE,
    DURING,
    NO_DEFENSE,
    PHASES,
    AnalysisResult,
    DefenseContext,
    Step,
    TimelineEntry,
)
from agents.analyzer.reports import (
    DEFENSE_ID,
    Runs,
    Source,
    build_context,
    is_defense,
    load_steps,
    mentions,
    parse_time,
    sort_runs,
)
from agents.analyzer.scoring import Scorer

NEXT_STEP = {
    "passed": "Passed: the defense is added to the library of "
              "implementations.",
    "reimplement": "Back to the implementer with defense_feedback, then "
                   "a new Caldera test.",
    "rerun": "The test is not valid, so the defense was not judged. Fix "
             "the Caldera test and run it again, then --analyze.",
}


# 1. The reports: from a file, or from Caldera ----------------------------
def load_ref(ref: Source):
    """Loaded JSON, a report file, or a Caldera operation (id, name or a
    unique part of the name) fetched through the API."""
    if not isinstance(ref, (str, Path)):
        return ref
    path = Path(ref).expanduser()
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    if isinstance(ref, Path) or str(ref).lower().endswith(".json"):
        raise ValueError(f"No such report file: {ref}")
    from integrations.caldera.caldera_api import fetch_report, find_operation
    operation = find_operation(str(ref))
    print(f"Fetching from Caldera: {operation['name']}")
    return fetch_report(operation["id"])


def scripts_time(technique_id: str) -> Optional[datetime]:
    """When the current defense.sh was written. Reports of operations
    that started earlier tested an older defense."""
    script = reports.OUTPUT_DIR / technique_id.strip().upper() / "defense.sh"
    if not script.exists():
        return None
    return datetime.fromtimestamp(script.stat().st_mtime, tz=timezone.utc)


def report_start(data) -> Optional[datetime]:
    """When the operation of a report started."""
    if isinstance(data, dict) and parse_time(data.get("start")):
        return parse_time(data.get("start"))
    try:
        times = [s.start for s in load_steps(data) if s.start]
    except ValueError:
        return None
    return min(times) if times else None


def chosen_ability(technique_id: str) -> Optional[str]:
    selection = reports._read_json(
        reports.OUTPUT_DIR / technique_id.strip().upper() / "attack.json")
    return selection.get("ability_id") or None


def _ids_in(report) -> tuple[set[str], set[str]]:
    """(D3FEND ids of defense steps, ability ids of other steps)."""
    try:
        steps = load_steps(report)
    except ValueError:
        return set(), set()
    return ({s.technique_id.upper() for s in steps if is_defense(s)},
            {s.ability_id for s in steps if not is_defense(s)})


def discover_reports(technique_id: str) -> list[dict]:
    """Every Caldera operation of the current test of this defense: since
    the scripts were written, with the defense or the chosen attack in
    it. [] if the defense did not run yet."""
    from integrations.caldera.caldera_api import fetch_report, operations_since
    technique_id = technique_id.strip().upper()
    since = scripts_time(technique_id)
    chosen = chosen_ability(technique_id)
    found, has_defense = [], False
    for op in operations_since(since):
        report = fetch_report(op["id"])
        defenses, abilities = _ids_in(report)
        if technique_id in defenses:
            has_defense = True
        elif defenses:
            continue   # the test of another defense
        elif chosen and chosen not in abilities:
            continue   # an unrelated operation
        found.append(report)
    if not has_defense:
        return []
    print("Found in Caldera: " + ", ".join(r.get("name", "?") for r in found))
    return found


def find_reports(technique_id: str) -> list[Path]:
    """Saved reports of the current scripts in output/<ID>/reports/."""
    technique_id = technique_id.strip().upper()
    folder = reports.OUTPUT_DIR / technique_id / "reports"
    since = scripts_time(technique_id)
    files = []
    for f in sorted(folder.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        start = report_start(data)
        if since is None or (start and start >= since):
            files.append(f)
    if not any(technique_id in _ids_in(reports.load_json(f))[0]
               for f in files):
        return []
    return files


def save_reports(technique_id: str, refs: list) -> list[Path]:
    """A copy of every report in output/<ID>/reports/."""
    folder = reports.OUTPUT_DIR / technique_id.strip().upper() / "reports"
    data = [load_ref(ref) for ref in refs]   # fetch first, then move files
    old = sorted(folder.glob("*.json"))
    if old:   # keep earlier tests, out of the way
        archive = folder / "archive" / datetime.now().strftime("%Y%m%d-%H%M%S")
        archive.mkdir(parents=True, exist_ok=True)
        for f in old:
            f.rename(archive / f.name)
    folder.mkdir(parents=True, exist_ok=True)
    saved = []
    for i, item in enumerate(data, 1):
        name = item.get("name") if isinstance(item, dict) else None
        name = "".join(c if c.isalnum() or c in "-_" else "_"
                       for c in str(name or f"report{i}"))
        path = folder / f"{i}-{name}.json"
        path.write_text(json.dumps(item, indent=2, ensure_ascii=False),
                        encoding="utf-8")
        saved.append(path)
    return saved


# 2. The end-to-end story --------------------------------------------------
def _one_line(text: str, limit: int = 80) -> str:
    return " | ".join(line.strip() for line in text.strip().splitlines()
                      if line.strip())[:limit]


def build_timeline(runs: Runs) -> list[TimelineEntry]:
    entries = []
    for s in runs.defense:
        entries.append(TimelineEntry(
            s.start, "defense", f"started: {s.ability_name}"))
        entries.append(TimelineEntry(
            s.end, "defense", f"ended status={s.status}: "
            f"{_one_line(s.output)}"))
    for s in runs.checks:
        if s in runs.defense:
            continue
        entries.append(TimelineEntry(
            s.end, "check", f"success_check status={s.status}: "
            f"{_one_line(s.output)}"))
    for s in runs.rollback:
        entries.append(TimelineEntry(s.end, "rollback",
                                     f"status={s.status}"))
    for a in runs.attack:
        s = a.step
        entries.append(TimelineEntry(
            s.start, "attack", f"{s.ability_name} on {s.user or s.paw}: "
            f"{a.cause}", a.phase))
        if a.phase == DURING and s.end:   # show where it was cut
            entries.append(TimelineEntry(
                s.end, "attack", f"{s.ability_name} ended: "
                f"{_one_line(s.output, 60)}", a.phase))
    far = datetime.max.replace(tzinfo=timezone.utc)
    return sorted(entries, key=lambda e: e.time or far)


# 3. The next step -------------------------------------------------------
def _scrub(text: str, attack: list[Step]) -> str:
    """The implementer must not learn the attack."""
    for s in attack:
        for secret in (s.command.strip(), s.ability_name, s.technique_id):
            if secret:
                text = text.replace(secret, "the test")
    return text


def decide(runs: Runs, ctx: DefenseContext, result: AnalysisResult,
           relevant: list[Step]) -> tuple[str, str, str]:
    """(route, reason, defense_feedback)"""
    rel = {id(s) for s in relevant}
    before = [s for s in runs.baseline if id(s) in rel]
    under = [a for a in runs.under_defense if id(a.step) in rel]

    # Did the defense itself run, and accept its values?
    for s in runs.defense:
        if not s.executed:
            return "rerun", (f"The defense step did not run (status "
                             f"{s.status})."), ""
        if s.exit_code == "2":
            return "rerun", ("defense.sh refused the values it was given "
                             "in Caldera (exit 2). Fix the values in the "
                             "Caldera ability: " + s.output.strip()[:300]), ""
        if s.status != 0 or not ctx.params.get("defense_succeeded"):
            return "reimplement", "The defense step failed in Caldera.", (
                "The defense failed on a real machine.\n"
                f"$ {s.command.strip()[:500]}\n"
                f"output: {s.output.strip()[:1500]}")

    # Is the test valid?
    not_run = [s for s in before if not s.executed]
    if not_run:
        return "rerun", (f"'{not_run[0].ability_name}' did not run without "
                         f"the defense (status {not_run[0].status})."), ""
    if before and not any(s.succeeded for s in before):
        return "rerun", ("The attack failed even without the defense: "
                         + before[0].output.strip()[:300]), ""
    users_before = {s.user for s in before if s.succeeded and s.user}
    users_under = {a.step.user for a in under if a.step.user}
    if users_before and users_under and users_before != users_under:
        return "rerun", (f"The attack ran as {sorted(users_before)} without "
                         f"the defense and as {sorted(users_under)} with "
                         "it. Run both on the same agent."), ""
    if under and all(a.cause == "attack_broken" for a in under):
        return "rerun", ("With the defense the attack broke with a command "
                         "error, not because of the defense."), ""
    if result.verdict == "INCONCLUSIVE":
        return "rerun", ("Nothing to score: "
                         + "; ".join(result.warnings[-2:])), ""

    # The test is valid: judge by the score
    if result.verdict == "SUCCESS":
        return "passed", (f"Score {result.score}: the {result.tactic} "
                          "success rule holds."), ""

    weak = [c for c in result.criteria
            if c.weight > 0 and c.value is not None and c.value < 1]
    lines = [f"The defense ran on a real machine with "
             f"{ctx.params.get('defense_params')}, but the test shows:"]
    stop_told = False
    for c in weak:
        if c.name in ("attack_stopped", "objective_prevented"):
            if stop_told:
                continue
            stop_told = True
            still = [a for a in under if a.step.succeeded]
            during = [a for a in still if a.phase == DURING]
            lines.append(
                f"- {len(still)} of {len(under)} attempts to use the "
                "protected resource still succeeded"
                + (f" ({len(during)} of them were already running when the "
                   "defense started and were not stopped)" if during else "")
                + ". Check what the defense leaves open: another user, "
                "group, inherited access, a copy of the resource, or a "
                "process that is already running.")
            assets = ctx.targets.get("assets", [])
            if assets and still and not any(mentions(a.step, assets)
                                            for a in still):
                lines.append("- The attempts that succeeded did not touch "
                             f"{assets}: the defense may protect a "
                             "different resource than the one in use.")
        elif c.name in ("defense_check", "trace_removed", "detected"):
            failed = [e for e in ctx.events_of("success_check")
                      if not e.details.get("passed")]
            shown = failed[-1].details.get("output", "") if failed else ""
            what = {"detected": "did not report the activity it should see",
                    "trace_removed": "did not confirm that the changes "
                                     "were removed",
                    "defense_check": "did not confirm the result"}[c.name]
            lines.append(f"- success_check {what}"
                         + (f": {shown}" if shown else "")
                         + ". Make the defense do what success_check "
                         "expects, and make success_check test the real "
                         "effect.")
    return "reimplement", (f"Score {result.score}: the defense ran, but the "
                           f"{result.tactic} success rule does not hold."), \
        _scrub("\n".join(lines), [a.step for a in runs.attack])


# 4. Analyze ---------------------------------------------------------------
def analyze_reports(sources: list[Source],
                    output_dir: Optional[Path] = None) -> AnalysisResult:
    """The reports of one test, in any order -> score and next step."""
    data = [load_ref(r) for r in sources]
    runs = sort_runs(data)
    ctx = build_context(runs, Path(output_dir) if output_dir else None)
    warnings = list(runs.warnings)

    wanted = ctx.targets.get("abilities")
    attack = runs.attack
    if wanted:
        chosen = [a for a in attack if a.step.ability_id in wanted]
        if chosen:
            attack = chosen
        else:
            warnings.append("the attack chosen by the selector is not in "
                            "the reports; every attack step is judged")
    relevant = [a.step for a in attack]
    baseline = [a.step for a in attack if a.phase in (BEFORE, NO_DEFENSE)]
    baseline_ok = ({s.ability_id for s in baseline if s.succeeded}
                   if baseline else None)
    under = [a for a in attack if a.phase in (DURING, AFTER)]

    result = Scorer(under, ctx, baseline_ok, runs.skipped,
                    all_steps=len(runs.attack)).score()
    w = ctx.window
    result.evidence = [
        f"defense {ctx.technique_id} ({ctx.tactic}) active from "
        f"{w.start:%H:%M:%S}, in place at {w.ready:%H:%M:%S}"
        + (f", rolled back at {w.end:%H:%M:%S}" if w.end else ""),
        f"parameters: {ctx.params['defense_params']}",
    ] + ([f"attack chosen by the selector: {ctx.params['attack']} "
          f"(fit: {ctx.params['fit']})"] if ctx.params.get("attack") else []) \
        + result.evidence
    if not ctx.params["defense_succeeded"]:
        warnings.append("the defense step itself failed or printed ERROR")
    if baseline_ok is None:
        warnings.append("no run of the attack without the defense: nothing "
                        "proves the attack would have worked")
    result.warnings = warnings + result.warnings
    result.phases = {p: sum(a.phase == p for a in attack) for p in PHASES}
    result.timeline = [str(e) for e in build_timeline(runs)]
    result.defense_params = dict(ctx.params["defense_params"])
    result.reports = {
        str(r) if isinstance(r, (str, Path)) else f"#{i}":
        d.get("name", "") if isinstance(d, dict) else ""
        for i, (r, d) in enumerate(zip(sources, data))}
    route, reason, feedback = decide(runs, ctx, result, relevant)
    result.route, result.route_reason = route, reason
    result.defense_feedback, result.next_step = feedback, NEXT_STEP[route]
    return result


def format_result(r: AnalysisResult) -> str:
    score = "n/a" if r.score is None else f"{r.score}/100"
    phases = ", ".join(f"{k}={v}" for k, v in r.phases.items() if v)
    lines = [f"[{r.tactic}] {r.defense_id}: {r.verdict}  score={score}",
             f"relevant steps: {r.steps_relevant}/{r.steps_total}"
             + (f"  ({phases})" if phases else ""), "timeline:"]
    lines += [f"  {t}" for t in r.timeline]
    lines.append("criteria:")
    for c in r.criteria:
        v = "n/a" if c.value is None else f"{c.value:.2f}"
        w = "info" if c.weight == 0 else f"w={c.weight}"
        lines.append(f"  - {c.name:<20} {v:>5}  ({w})  {c.note}")
    lines += ["evidence:"] + [f"  * {e}" for e in r.evidence]
    if r.warnings:
        lines += ["warnings:"] + [f"  ! {w}" for w in r.warnings]
    if r.route:
        lines.append(f"route: {r.route} - {r.route_reason}")
        if r.defense_feedback:
            lines.append(f"feedback for the implementer: {r.defense_feedback}")
        lines.append(f"next: {r.next_step}")
    return "\n".join(lines)


def save_analysis(result: AnalysisResult, seconds: float = 0) -> Path:
    """output/<ID>/analysis.json, a line in analysis_history.json, and a
    record in experiments/runs/."""
    data = result.to_dict()
    folder = reports.OUTPUT_DIR / result.defense_id
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "analysis.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False,
                               default=str), encoding="utf-8")
    history_file = folder / "analysis_history.json"
    try:
        history = json.loads(history_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        history = []
    history.append({"time": datetime.now().astimezone().isoformat(
        timespec="seconds"), "score": result.score,
        "verdict": result.verdict, "route": result.route})
    history_file.write_text(json.dumps(history, indent=2), encoding="utf-8")
    try:   # the same log as the other agents; no model, so no tokens
        from common.run_log import save_record
        start = datetime.now().astimezone()
        save_record({"agent": "analyzer", "technique_id": result.defense_id,
                     "status": "success", "error": None,
                     "start_time": start.isoformat(timespec="seconds"),
                     "duration_seconds": round(seconds, 2), "model": None,
                     "input_tokens": 0, "output_tokens": 0,
                     "total_tokens": 0, "output": data}, start)
    except ImportError:
        pass
    return path


def failed_attempts(technique_id: str) -> int:
    """How many Caldera tests in a row sent this defense back to the
    implementer (since it last passed)."""
    history_file = (reports.OUTPUT_DIR / technique_id.strip().upper()
                    / "analysis_history.json")
    try:
        history = json.loads(history_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    count = 0
    for entry in reversed(history):
        if entry.get("route") == "passed":
            break
        count += entry.get("route") == "reimplement"
    return count


# 5. A function other agents can call ---------------------------------------
def run_analysis(technique_id: str, refs: Optional[list] = None
                 ) -> Optional[AnalysisResult]:
    """refs: Caldera operation names / ids or report files. Without refs
    the test is found in Caldera, or in the saved reports if Caldera is
    not reachable. None if there are no reports of the current scripts."""
    timer = time.perf_counter()
    if not refs:
        try:
            refs = discover_reports(technique_id)
        except ValueError as error:   # Caldera not reachable
            print(f"{error}\nUsing saved reports instead.")
            refs = []
    files = (save_reports(technique_id, refs) if refs
             else find_reports(technique_id))
    if not files:
        return None
    print("Analyzing: " + ", ".join(f.name for f in files))
    result = analyze_reports(files)
    print(format_result(result))
    path = save_analysis(result, time.perf_counter() - timer)
    print(f"Analysis saved to: {path}")
    return result


def missing_reports_message(technique_id: str) -> str:
    return (f"No Caldera test of the current {technique_id} scripts yet. "
            "Run it in Caldera (the attack, and the defense before, during "
            "or after it), then:\n"
            f"  python -m workflows.defense_workflow {technique_id} --analyze\n"
            "or give the operation names:\n"
            f"  python -m workflows.defense_workflow {technique_id} --analyze "
            "<operation> [<operation> ...]")


# 6. Runs only when you execute this module directly ------------------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("args", nargs="*", help="a D3FEND ID, then optional "
                        "operation names / ids or report files; or only "
                        "report files")
    parser.add_argument("--list", action="store_true",
                        help="list the operations in Caldera and exit")
    args = parser.parse_args()
    try:
        if args.list:
            from integrations.caldera.caldera_api import list_operations
            for op in list_operations():
                print(f"{op['id']}  {op.get('state', ''):<10} {op['name']}")
        elif args.args and DEFENSE_ID.match(args.args[0]):
            if run_analysis(args.args[0], args.args[1:]) is None:
                sys.exit(missing_reports_message(args.args[0]))
        elif args.args:
            print(format_result(analyze_reports(args.args)))
        else:
            parser.error("give a D3FEND ID or report files")
    except ValueError as error:
        sys.exit(f"Error: {error}")
