"""The score of one test, 0-100, by the D3FEND tactic of the defense.

What counts as success depends on the tactic:
  prevent  Harden, Isolate   the attack fails after the defense, because
                             of it (Permission denied, unreachable...)
  observe  Detect, Deceive   the attack still runs, and success_check run
                             AFTER the attack shows the defense saw it
  remove   Evict, Restore    success_check after the defense shows that
                             what the attack left or changed is gone
  Model                      maps the system; judged by success_check only

The score is the weighted mean of the criteria that could be measured.
Every attack step gets credit by why it failed; dangerous steps
(impact, credential access...) weigh more.
>= 80 SUCCESS, >= 40 PARTIAL, else FAIL; nothing measured: INCONCLUSIVE.
"""
from datetime import datetime, timezone
from typing import Optional

from agents.analyzer.models import AnalysisResult, Criterion, DefenseContext, Step
from agents.analyzer.reports import failure_cause

SUCCESS_THRESHOLD = 80.0
PARTIAL_THRESHOLD = 40.0

KIND = {"harden": "prevent", "isolate": "prevent",
        "detect": "observe", "deceive": "observe",
        "evict": "remove", "restore": "remove", "model": "model"}

# Credit for one attack step after the defense, by why it failed
CREDIT = {
    "harden":  {"success": 0, "blocked": 1, "network": .8, "killed": .8,
                "not_executed": .3, "unknown": .5},
    "isolate": {"success": 0, "blocked": 1, "network": 1, "killed": .8,
                "not_executed": 1, "unknown": .5},   # agent cut off counts
    "evict":   {"success": 0, "blocked": .6, "network": .6, "killed": 1,
                "not_executed": 1, "unknown": .5},
}

# ATT&CK tactics that matter most if they get through
CRITICAL = {"impact": 2.0, "exfiltration": 2.0, "credential-access": 1.5,
            "privilege-escalation": 1.5, "persistence": 1.5,
            "lateral-movement": 1.5, "defense-evasion": 1.2}


class Scorer:
    def __init__(self, steps: list[Step], ctx: DefenseContext,
                 baseline: Optional[list[Step]] = None,
                 skipped: Optional[list[dict]] = None):
        self.steps, self.ctx, self.baseline = steps, ctx, baseline
        self.skipped = skipped or []
        self.tactic = ctx.tactic.lower()
        self.evidence: list[str] = []
        self.warnings: list[str] = []

    # -- helpers --------------------------------------------------------
    def relevant_steps(self) -> list[Step]:
        """The attack steps to judge: the chosen ability if attack.json
        named one, and with a baseline only steps that worked there."""
        steps = self.steps
        if self.ctx.targets.get("abilities"):
            steps = [s for s in steps
                     if s.ability_id in self.ctx.targets["abilities"]]
        if self.baseline is not None:
            ok = {s.ability_id for s in self.baseline if s.succeeded}
            for s in steps:
                if s.ability_id not in ok:
                    self.warnings.append(
                        f"ignored '{s.ability_name}': it failed without the "
                        "defense too, so it says nothing about the defense")
            steps = [s for s in steps if s.ability_id in ok]
        return steps

    def weight(self, step: Step) -> float:
        return CRITICAL.get(step.attack_tactic.lower(), 1.0)

    def credit(self, steps: list[Step], table: dict) -> Optional[float]:
        """Weighted share of the steps the defense stopped."""
        num = den = 0.0
        for s in steps:
            cause = failure_cause(s)
            if cause == "attack_broken":
                continue   # not the defense's doing
            if cause == "unknown" and self.baseline is not None:
                c = 1.0    # it worked without the defense
            else:
                c = table.get(cause, 0.0)
            num += c * self.weight(s)
            den += self.weight(s)
            self.evidence.append(f"{s.short()} cause={cause} credit={c:.2f}")
        return num / den if den else None

    def check(self, weight: float, after_attack: bool = False,
              name: str = "success_check_passed") -> Optional[Criterion]:
        """The defense's own success_check, as it ran in Caldera.
        after_attack: only a check that ran after the attack counts."""
        checks = [e for e in self.ctx.events_of("success_check")
                  if e.details.get("after_attack") or not after_attack]
        if not checks:
            return None
        last = max(checks, key=lambda e: e.time or datetime.min.replace(
            tzinfo=timezone.utc))
        ok = bool(last.details.get("passed"))
        self.evidence.append(f"success_check {'passed' if ok else 'FAILED'}"
                             f": {last.details.get('output', '')[:150]}")
        when = ("after the attack" if last.details.get("after_attack")
                else "after the defense")
        return Criterion(name, 1.0 if ok else 0.0, weight,
                         f"the defense's own check, run {when}")

    # -- the rules ------------------------------------------------------
    def criteria(self, relevant: list[Step]) -> list[Criterion]:
        kind = KIND.get(self.tactic)
        if kind == "prevent":
            crits = [Criterion("attack_stopped",
                               self.credit(relevant, CREDIT[self.tactic]), 0.55,
                               "weighted share of attack steps the defense "
                               "stopped")]
            critical = [s for s in relevant if self.weight(s) > 1] or relevant[-1:]
            critical = [s for s in critical
                        if failure_cause(s) != "attack_broken"]
            stopped = [s for s in critical if not s.succeeded]
            crits.append(Criterion(
                "objective_prevented",
                len(stopped) / len(critical) if critical else None, 0.3,
                f"{len(stopped)}/{len(critical)} critical steps did not "
                "succeed"))
            check = self.check(0.15)
            return crits + ([check] if check else [])

        if kind == "observe":
            check = self.check(1.0, after_attack=True,
                               name="seen_by_success_check")
            if check is None:
                self.warnings.append(
                    f"{self.ctx.tactic} is judged by success_check AFTER the "
                    "attack, and it did not run then. Run it after the "
                    "attack, in the same or a separate operation")
                return [Criterion("seen_by_success_check", None, 1.0)]
            return [check]

        if kind == "remove":
            crits = []
            check = self.check(0.6, name="trace_gone_by_success_check")
            if check:
                crits.append(check)
            if self.tactic == "evict":
                t0 = self.ctx.activated_at
                after = [s for s in relevant
                         if t0 and (s.delegated or s.time) and
                         (s.delegated or s.time) >= t0]
                if after:
                    crits.append(Criterion(
                        "nothing_ran_after", self.credit(after, CREDIT["evict"]),
                        0.4, f"{len(after)} attack steps tried after the "
                        "eviction"))
            if not crits:
                self.warnings.append("nothing shows the trace is gone: no "
                                     "success_check after the defense")
                return [Criterion("trace_gone_by_success_check", None, 0.6)]
            return crits

        if kind == "model":
            check = self.check(1.0, name="model_built_by_success_check")
            if check is None:
                self.warnings.append("Model maps the system and does not act "
                                     "against the attack; there is no "
                                     "success_check to judge it by")
                return [Criterion("model_built_by_success_check", None, 1.0)]
            return [check]

        raise ValueError(f"No rule for the tactic '{self.ctx.tactic}'")

    # -- main -----------------------------------------------------------
    def score(self) -> AnalysisResult:
        relevant = self.relevant_steps()
        if not relevant:
            self.warnings.append("no relevant attack steps in the reports")
        for s in relevant:
            if failure_cause(s) == "attack_broken":
                self.warnings.append(f"'{s.ability_name}' looks broken (a "
                                     "command error), not blocked")
        # A skip matters only if the ability never ran on any agent
        # (old dead agents in the group are skipped all the time)
        ran, seen = {s.ability_id for s in self.steps}, set()
        for sk in self.skipped:
            key = (sk.get("ability_name"), sk.get("reason"))
            if sk.get("ability_id") not in ran and key not in seen:
                seen.add(key)
                self.warnings.append(f"Caldera skipped '{key[0]}': {key[1]}")

        needs_steps = KIND.get(self.tactic) == "prevent"
        crits = self.criteria(relevant) if relevant or not needs_steps else []
        measured = [c for c in crits if c.value is not None]
        total = sum(c.weight for c in measured)
        score = (round(100 * sum(c.value * c.weight for c in measured) / total, 1)
                 if total else None)
        verdict = ("INCONCLUSIVE" if score is None else
                   "SUCCESS" if score >= SUCCESS_THRESHOLD else
                   "PARTIAL" if score >= PARTIAL_THRESHOLD else "FAIL")
        return AnalysisResult(
            defense_id=self.ctx.technique_id, tactic=self.ctx.tactic,
            score=score, verdict=verdict, criteria=crits,
            evidence=self.evidence, warnings=self.warnings,
            steps_total=len(self.steps), steps_relevant=len(relevant))
