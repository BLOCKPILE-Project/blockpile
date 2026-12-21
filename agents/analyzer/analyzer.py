"""Analyzer agent: how well did the defense do in its Caldera test?

A test is three Caldera operations (or one with the defense inside):
  1. the attack, before the defense. It must work.
  2. the defense: defense.sh and then success_check.sh. Its ability has
     the D3FEND id (for example D3-LFP) as its technique id.
  3. the same attack, after the defense.
  Optional: success_check alone, after the attack (Detect, Deceive).

The Analyzer returns:
  - a score 0-100 by the D3FEND tactic of the defense (scoring.py)
  - the next step of the pipeline, by fixed rules, no model:
      passed       the tactic's success rule holds -> new ability
      rebind       defense.sh refused its values (exit 2), or it
                   protected another resource than the attack used
      reimplement  the defense failed, or ran on the right resource and
                   the rule still does not hold -> defense_feedback,
                   which never names the attack, its ability or command
      rerun        the test is not valid: a step did not run, the attack
                   failed even before the defense, ran as another user...

The reports come from Caldera through its REST API
(integrations/caldera/caldera_api.py; CALDERA_URL, CALDERA_API_KEY in
.env). With no names given, the test of the defense is found by itself:
the latest operation with a step of this D3FEND id is the defense, the
first attack operation after it is the attack-after, and the last one
before it with the same adversary is the baseline (only operations that
ran the ability in output/<ID>/attack.json, if there is one). A copy of
every report goes to output/<ID>/reports/ (older ones to reports/archive/).
If Caldera is not reachable, the saved reports are used.

Examples, from the project folder:
  python -m agents.analyzer.analyzer --list
  python -m agents.analyzer.analyzer D3-LFP
  python -m agents.analyzer.analyzer D3-LFP 1-baseline 2-defense 3-attack-after
  python -m agents.analyzer.analyzer report1.json report2.json report3.json
In the workflow:  python -m workflows.defense_workflow D3-LFP --analyze
"""
import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from agents.analyzer.models import AnalysisResult, DefenseContext, Step
from agents.analyzer.reports import (
    DEFENSE_ID,
    OUTPUT_DIR,
    REPO_ROOT,
    Runs,
    Source,
    build_context,
    failure_cause,
    is_check_only,
    is_defense,
    load_steps,
    mentions,
    parse_time,
    sort_runs,
)
from agents.analyzer.scoring import Scorer

# The folder shared with the Caldera VM, a fallback for saved reports
SAMPLES_DIR = REPO_ROOT / "samples"

NEXT_STEP = {
    "passed": "Passed: add the defense to the Caldera plugin as a new "
              "ability.",
    "rebind": "Retry: run the compatibility check again, so the binder "
              "picks other values for the same scripts. Then a new "
              "Caldera test.",
    "reimplement": "Retry: back to the implementer with defense_feedback. "
                   "Then a new Caldera test.",
    "rerun": "The test is not valid, so the defense was not judged. Fix "
             "the Caldera test and run it again.",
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


def _defense_ids(report: dict, checks_only: bool = False) -> set[str]:
    """D3FEND ids of an operation's defense steps, or (checks_only) of
    an operation that only ran success_check."""
    try:
        steps = [s for s in load_steps(report) if is_defense(s)]
    except ValueError:
        return set()
    only_checks = bool(steps) and all(is_check_only(s) for s in steps)
    return ({s.technique_id.upper() for s in steps}
            if only_checks == checks_only else set())


def discover_reports(technique_id: str) -> list[dict]:
    """The latest Caldera test of this defense. [] if there is none."""
    from integrations.caldera.caldera_api import fetch_report, list_operations
    technique_id = technique_id.strip().upper()
    ops = []
    for op in list_operations():
        report = fetch_report(op["id"])
        start = parse_time(report.get("start") or op.get("start"))
        if start is None:
            continue
        ops.append({"start": start, "name": op["name"], "report": report,
                    "adversary": (report.get("adversary") or {})
                    .get("adversary_id", ""),
                    "defense": _defense_ids(report),
                    "check": _defense_ids(report, checks_only=True)})
    ops.sort(key=lambda o: o["start"])

    defenses = [o for o in ops if technique_id in o["defense"]]
    if not defenses:
        return []
    defense = defenses[-1]
    attacks = [o for o in ops if not o["defense"] and not o["check"]]
    try:   # only operations that ran the ability the selector chose
        chosen = json.loads((OUTPUT_DIR / technique_id / "attack.json")
                            .read_text(encoding="utf-8")).get("ability_id")
    except (OSError, ValueError):
        chosen = None
    if chosen:
        attacks = [o for o in attacks if any(
            s.ability_id == chosen for s in load_steps(o["report"]))]
    after = next((o for o in attacks if o["start"] > defense["start"]), None)
    before = [o for o in attacks if o["start"] < defense["start"]
              and (after is None or o["adversary"] == after["adversary"])]
    found = before[-1:] + [defense] + ([after] if after else [])
    # success_check alone, after the attack (Detect, Deceive need it)
    last = (after or defense)["start"]
    found += [o for o in ops
              if technique_id in o["check"] and o["start"] > last][-1:]
    print("Found in Caldera: " + ", ".join(o["name"] for o in found))
    return [o["report"] for o in found]


def find_reports(technique_id: str) -> list[Path]:
    """Saved reports of this defense: output/<ID>/reports/, then samples/."""
    technique_id = technique_id.strip().upper()
    for folder in (OUTPUT_DIR / technique_id / "reports", SAMPLES_DIR):
        files = sorted(folder.glob("*.json"))
        try:
            if files and sort_runs(files).defense[0].technique_id.upper() \
                    == technique_id:
                return files
        except ValueError:
            continue   # no defense step, or several defenses
    return []


def save_reports(technique_id: str, refs: list) -> list[Path]:
    """A copy of every report in output/<ID>/reports/."""
    folder = OUTPUT_DIR / technique_id.strip().upper() / "reports"
    old = sorted(folder.glob("*.json"))
    if old:   # keep earlier tests, out of the way
        archive = folder / "archive" / datetime.now().strftime("%Y%m%d-%H%M%S")
        archive.mkdir(parents=True, exist_ok=True)
        for f in old:
            f.rename(archive / f.name)
    folder.mkdir(parents=True, exist_ok=True)
    saved = []
    for i, ref in enumerate(refs, 1):
        data = load_ref(ref)
        name = "".join(c if c.isalnum() or c in "-_" else "_"
                       for c in str(data.get("name") or f"report{i}"))
        path = folder / f"{i}-{name}.json"
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False),
                        encoding="utf-8")
        saved.append(path)
    return saved


# 2. The next step -------------------------------------------------------
def _scrub(text: str, attack: list[Step]) -> str:
    """The implementer must not learn the attack."""
    for s in attack:
        for secret in (s.ability_name, s.command.strip(), s.technique_id):
            if secret:
                text = text.replace(secret, "the test")
    return text


def decide(runs: Runs, ctx: DefenseContext,
           result: AnalysisResult) -> tuple[str, str, str]:
    """(route, reason, defense_feedback)"""
    wanted = ctx.targets.get("abilities")
    before = [s for s in runs.baseline if not wanted or s.ability_id in wanted]
    after = [s for s in runs.after if not wanted or s.ability_id in wanted]

    # Did the defense itself run, and accept its values?
    for s in runs.defense:
        if not s.executed:
            return "rerun", f"The defense step did not run (status {s.status}).", ""
        if s.exit_code == "2":
            return "rebind", ("defense.sh refused its values (exit 2): "
                              + s.output.strip()[:300]), ""
        if s.status != 0 or not ctx.params.get("defense_succeeded"):
            return "reimplement", "The defense step failed in Caldera.", (
                "The defense failed on a real machine.\n"
                f"$ {s.command.strip()[:500]}\n"
                f"output: {s.output.strip()[:1500]}")

    # Is the test valid?
    not_run = [s for s in before + after if not s.executed]
    if not_run:
        return "rerun", (f"'{not_run[0].ability_name}' did not run "
                         f"(status {not_run[0].status})."), ""
    if ctx.params.get("order") == "defense_first":
        if not before:
            return "rerun", ("No attack before the defense, so nothing "
                             "shows it worked without the defense."), ""
        worked = [s for s in before if s.succeeded]
        if not worked:
            return "rerun", ("The attack failed even before the defense: "
                             + before[0].output.strip()[:300]), ""
        if not after:
            return "rerun", "No attack after the defense.", ""
        users_before = {s.user for s in worked if s.user}
        users_after = {s.user for s in after if s.user}
        if users_before and users_after and users_before != users_after:
            return "rerun", (f"The attack ran as {sorted(users_before)} "
                             f"before the defense and as "
                             f"{sorted(users_after)} after it. Run both on "
                             "the same agent."), ""
    if after and all(failure_cause(s) == "attack_broken" for s in after):
        return "rerun", ("After the defense the attack broke with a "
                         "command error, not a denial."), ""

    # The test is valid: judge by the score
    if result.verdict == "SUCCESS":
        return "passed", (f"Score {result.score}: the {result.tactic} "
                          "success rule holds."), ""
    if result.verdict == "INCONCLUSIVE":
        return "rerun", "Nothing to score: " + "; ".join(result.warnings[:2]), ""

    if result.tactic.lower() in ("harden", "isolate"):
        still = [s for s in (after or before) if s.succeeded]
        assets = ctx.targets.get("assets", [])
        if assets and still and not any(mentions(s, assets) for s in still):
            return "rebind", ("The defense protected another resource than "
                              "the one the attack used."), ""
        feedback = (
            f"After the defense ran with {ctx.params.get('defense_params')}, "
            f"{len(still)} of {len(after or before)} attempts to use the "
            "protected resource still succeeded. Check what the defense "
            "leaves open, for example another user, group, inherited "
            "access or a copy of the resource.")
    else:
        failed = [e for e in ctx.events_of("success_check")
                  if not e.details.get("passed")]
        shown = failed[-1].details.get("output", "") if failed else ""
        feedback = (
            f"The {result.tactic} defense ran, but its own success_check "
            "did not confirm the result" + (f": {shown}" if shown else "")
            + ". Make the defense do what success_check expects, and make "
            "success_check test the real effect.")
    return "reimplement", (f"Score {result.score}: the defense ran, but the "
                           f"{result.tactic} success rule does not hold."), \
        _scrub(feedback, before + after)


# 3. Analyze ---------------------------------------------------------------
def analyze_reports(reports: list[Source],
                    output_dir: Optional[Path] = None) -> AnalysisResult:
    """The reports of one test, in any order -> score and next step."""
    data = [load_ref(r) for r in reports]
    runs = sort_runs(data)
    ctx = build_context(runs, Path(output_dir) if output_dir else OUTPUT_DIR)
    if ctx.params["order"] == "attack_first":
        # the defense acts on an attack that is already running
        steps, baseline = runs.baseline + runs.after, None
    else:
        steps, baseline = runs.after, (runs.baseline or None)

    result = Scorer(steps, ctx, baseline, runs.skipped).score()
    result.evidence = [
        f"defense {ctx.technique_id} ({ctx.tactic}) ran at "
        f"{ctx.activated_at:%Y-%m-%d %H:%M:%S}",
        f"parameters: {ctx.params['defense_params']}",
    ] + ([f"attack chosen by the selector: {ctx.params['attack']} "
          f"(fit: {ctx.params['fit']})"] if ctx.params.get("attack") else []) \
        + result.evidence
    if not ctx.params["defense_succeeded"]:
        result.warnings.insert(0, "the defense step itself failed or printed "
                               "ERROR - check it before trusting the score")
    if baseline is None and ctx.params["order"] != "attack_first":
        result.warnings.append("no baseline run: cannot prove the attack "
                               "worked without the defense")
    result.warnings = runs.warnings + result.warnings
    result.reports = {str(r) if isinstance(r, (str, Path)) else f"#{i}":
                      d.get("name", "") if isinstance(d, dict) else ""
                      for i, (r, d) in enumerate(zip(reports, data))}
    route, reason, feedback = decide(runs, ctx, result)
    result.route, result.route_reason = route, reason
    result.defense_feedback, result.next_step = feedback, NEXT_STEP[route]
    return result


def format_result(r: AnalysisResult) -> str:
    score = "n/a" if r.score is None else f"{r.score}/100"
    lines = [f"[{r.tactic}] {r.defense_id}: {r.verdict}  score={score}",
             f"relevant steps: {r.steps_relevant}/{r.steps_total}", "criteria:"]
    for c in r.criteria:
        v = "n/a" if c.value is None else f"{c.value:.2f}"
        lines.append(f"  - {c.name:<28} {v:>5}  (w={c.weight})  {c.note}")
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
    """output/<ID>/analysis.json, and a record in experiments/runs/."""
    data = result.to_dict()
    path = OUTPUT_DIR / result.defense_id / "analysis.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False,
                               default=str), encoding="utf-8")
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


# 4. A function other agents can call ---------------------------------------
def run_analysis(technique_id: str, refs: Optional[list] = None
                 ) -> Optional[AnalysisResult]:
    """refs: Caldera operation names / ids or report files. Without refs
    the test is found in Caldera, or in the saved reports if Caldera is
    not reachable. None if there are no reports yet."""
    timer = time.perf_counter()
    if not refs:
        try:
            refs = discover_reports(technique_id)
        except ValueError as error:   # Caldera not reachable
            print(f"{error}\nUsing saved reports instead.")
            refs = []
        if not refs:
            print(f"No Caldera test of {technique_id} found; "
                  "looking for saved reports.")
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
    return (f"No Caldera test of {technique_id} yet. Run it in Caldera "
            "(attack, defense, attack again), then:\n"
            f"  python -m workflows.defense_workflow {technique_id} --analyze\n"
            "or give the operation names:\n"
            f"  python -m workflows.defense_workflow {technique_id} --analyze "
            "<before> <defense> <after>")


# 5. Runs only when you execute this module directly ------------------------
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
