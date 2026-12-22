"""The score of one test, 0-100, by what the defense is meant to do.

Every attack step is placed on the timeline of the defense (reports.py),
so the same rules work for a defense that runs before the attack, one
that starts while the attack runs and stops it in the middle, and one
that runs after the attack to clean up.

The criteria (each one is measured only when the reports show it):
  attack_stopped       attack steps that ran while the defense was active
                       (during or after it started) and failed because of
                       it: denied, cut off, killed. Weighted: dangerous
                       steps (impact, credential access...) count more
  objective_prevented  the most dangerous steps did not succeed
  defense_check        the defense's own success_check passed
  detected             the defense saw the attack: a success_check after
                       the attack passed, or the defense reported it
  trace_removed        a success_check after the defense shows that what
                       the attack left or changed is gone

What counts depends on the D3FEND tactic (WEIGHTS). The first criterion
of each tactic is the main one: if it cannot be measured the result is
INCONCLUSIVE, whatever else is known. A criterion with weight 0 is shown
but not scored (for example a Detect defense that also stopped the
attack). The score is the weighted mean of the measured criteria.
>= 80 SUCCESS, >= 40 PARTIAL, else FAIL.
"""
from datetime import datetime, timezone
from typing import Optional

from agents.analyzer.models import (
    DURING,
    AnalysisResult,
    AttackRun,
    Criterion,
    DefenseContext,
)

SUCCESS_THRESHOLD = 80.0
PARTIAL_THRESHOLD = 40.0

# The main criterion first
WEIGHTS = {
    "harden":  {"attack_stopped": .5, "objective_prevented": .3,
                "defense_check": .2},
    "isolate": {"attack_stopped": .5, "objective_prevented": .3,
                "defense_check": .2},
    "evict":   {"trace_removed": .6, "attack_stopped": .4},
    "restore": {"trace_removed": 1.0, "attack_stopped": 0},
    "detect":  {"detected": 1.0, "attack_stopped": 0},
    "deceive": {"detected": 1.0, "attack_stopped": 0},
    "model":   {"defense_check": 1.0},
}

# Credit for one attack step that ran while the defense was active
CREDIT = {"success": 0.0, "blocked": 1.0, "killed": 1.0, "network": 0.8,
          "not_executed": 0.3, "unknown": 0.5}
# Cutting the agent off is the goal of these tactics
CREDIT_BY_TACTIC = {
    "isolate": {"network": 1.0, "not_executed": 1.0},
    "evict": {"not_executed": 1.0, "network": 1.0},
}

# ATT&CK tactics that matter most if they get through
CRITICAL = {"impact": 2.0, "exfiltration": 2.0, "credential-access": 1.5,
            "privilege-escalation": 1.5, "persistence": 1.5,
            "lateral-movement": 1.5, "defense-evasion": 1.2}

_OLD = datetime.min.replace(tzinfo=timezone.utc)


def weight(run: AttackRun) -> float:
    return CRITICAL.get(run.step.attack_tactic.lower(), 1.0)


class Scorer:
    def __init__(self, runs: list[AttackRun], ctx: DefenseContext,
                 baseline_ok: Optional[set[str]] = None,
                 skipped: Optional[list[dict]] = None,
                 all_steps: int = 0):
        """runs: the relevant attack steps that ran during or after the
        defense. baseline_ok: abilities that worked without the defense
        (None = there is no baseline)."""
        self.runs, self.ctx, self.baseline_ok = runs, ctx, baseline_ok
        self.skipped = skipped or []
        self.all_steps = all_steps
        self.tactic = ctx.tactic.lower()
        self.evidence: list[str] = []
        self.warnings: list[str] = []
        self.credit_table = {**CREDIT, **CREDIT_BY_TACTIC.get(self.tactic, {})}

    # -- which steps can say something about the defense -----------------
    def judged(self) -> list[AttackRun]:
        out = []
        for r in self.runs:
            s = r.step
            if r.cause == "attack_broken":
                self.warnings.append(f"'{s.ability_name}' broke with a "
                                     "command error, not because of the "
                                     "defense; not judged")
                continue
            if (r.phase == DURING and s.succeeded and s.end
                    and self.ctx.window and s.end <= self.ctx.window.ready):
                self.warnings.append(
                    f"'{s.ability_name}' ended while the defense was still "
                    "starting, so the defense had no chance to act on it; "
                    "not judged")
                continue
            if (self.baseline_ok is not None and not s.succeeded
                    and s.ability_id not in self.baseline_ok):
                self.warnings.append(
                    f"'{s.ability_name}' failed without the defense too, so "
                    "it says nothing about the defense; not judged")
                continue
            out.append(r)
        return out

    # -- the criteria ---------------------------------------------------
    def attack_stopped(self, runs: list[AttackRun]) -> Optional[float]:
        num = den = 0.0
        for r in runs:
            c = self.credit_table.get(r.cause, 0.0)
            num += c * weight(r)
            den += weight(r)
            how = " (stopped in the middle)" if (
                r.phase == DURING and not r.step.succeeded) else ""
            self.evidence.append(f"{r.phase:<6} {r.step.short()} "
                                 f"cause={r.cause} credit={c:.2f}{how}")
        return num / den if den else None

    def objective_prevented(self, runs: list[AttackRun]
                            ) -> tuple[Optional[float], str]:
        critical = [r for r in runs if weight(r) > 1] or runs[-1:]
        if not critical:
            return None, ""
        stopped = [r for r in critical if not r.step.succeeded]
        return (len(stopped) / len(critical),
                f"{len(stopped)}/{len(critical)} of the most dangerous "
                "steps did not succeed")

    def _last_check(self, after_attack: bool):
        checks = [e for e in self.ctx.events_of("success_check")
                  if e.details.get("after_attack") or not after_attack]
        return max(checks, key=lambda e: e.time or _OLD) if checks else None

    def defense_check(self) -> tuple[Optional[float], str]:
        last = self._last_check(after_attack=False)
        if last is None:
            return None, ""
        ok = bool(last.details.get("passed"))
        self.evidence.append(f"success_check {'passed' if ok else 'FAILED'}"
                             f": {last.details.get('output', '')[:150]}")
        return float(ok), "the defense's own success_check"

    def detected(self) -> tuple[Optional[float], str]:
        seen = self.ctx.events_of("detected")
        if seen:
            self.evidence.append("the defense reported the attack: "
                                 + seen[-1].details.get("output", "")[:150])
            return 1.0, "the defense reported the attack while it ran"
        last = self._last_check(after_attack=True)
        if last is None:
            self.warnings.append(
                f"{self.ctx.tactic} is judged by what the defense saw. Run "
                "success_check after the attack (in the same or a separate "
                "operation), or have the defense print DETECTED/ALERT")
            return None, ""
        ok = bool(last.details.get("passed"))
        self.evidence.append(f"success_check after the attack "
                             f"{'passed' if ok else 'FAILED'}: "
                             f"{last.details.get('output', '')[:150]}")
        return float(ok), "success_check run after the attack"

    def trace_removed(self) -> tuple[Optional[float], str]:
        last = self._last_check(after_attack=False)
        if last is None:
            self.warnings.append("nothing shows the trace is gone: no "
                                 "success_check after the defense")
            return None, ""
        ok = bool(last.details.get("passed"))
        self.evidence.append(f"success_check after the defense "
                             f"{'passed' if ok else 'FAILED'}: "
                             f"{last.details.get('output', '')[:150]}")
        return float(ok), "success_check after the defense"

    def criteria(self, runs: list[AttackRun]) -> list[Criterion]:
        weights = WEIGHTS.get(self.tactic)
        if weights is None:
            raise ValueError(f"No rule for the tactic '{self.ctx.tactic}'")
        crits = []
        for name, w in weights.items():
            if name == "attack_stopped":
                during = sum(r.phase == DURING for r in runs)
                value = self.attack_stopped(runs)
                note = (f"{len(runs)} attack steps while the defense was "
                        f"active ({during} of them while it started)")
            elif name == "objective_prevented":
                value, note = self.objective_prevented(runs)
            else:
                value, note = getattr(self, name)()
            crits.append(Criterion(name, value, w, note))
        return crits

    # -- main -----------------------------------------------------------
    def score(self) -> AnalysisResult:
        runs = self.judged()
        # A skip matters only if the ability never ran on any agent
        ran = {r.step.ability_id for r in self.runs}
        seen = set()
        for sk in self.skipped:
            key = (sk.get("ability_name"), sk.get("reason"))
            if sk.get("ability_id") not in ran and key not in seen:
                seen.add(key)
                self.warnings.append(f"Caldera skipped '{key[0]}': {key[1]}")

        crits = self.criteria(runs)
        main = crits[0]
        measured = [c for c in crits if c.value is not None and c.weight > 0]
        total = sum(c.weight for c in measured)
        score = None
        if main.value is not None and total:
            score = round(100 * sum(c.value * c.weight for c in measured)
                          / total, 1)
        elif main.name == "attack_stopped":
            self.warnings.append("no attack step ran while the defense was "
                                 "active, so nothing shows it stops the "
                                 "attack")
        verdict = ("INCONCLUSIVE" if score is None else
                   "SUCCESS" if score >= SUCCESS_THRESHOLD else
                   "PARTIAL" if score >= PARTIAL_THRESHOLD else "FAIL")
        return AnalysisResult(
            defense_id=self.ctx.technique_id, tactic=self.ctx.tactic,
            score=score, verdict=verdict, criteria=crits,
            evidence=self.evidence, warnings=self.warnings,
            steps_total=self.all_steps, steps_relevant=len(runs))
