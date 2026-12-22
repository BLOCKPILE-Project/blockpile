"""The structures of the Analyzer: what ran in Caldera, and the result."""
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Optional

# Caldera link status: 0 success, 1 error, 124 timeout.
# Negative: the link never ran (paused, discarded, untrusted...)
STATUS_SUCCESS = 0
NOT_EXECUTED = {124, -1, -2, -3, -4, -5}

D3FEND_TACTICS = ("Model", "Harden", "Detect", "Isolate",
                  "Deceive", "Evict", "Restore")

# Where an attack step ran, compared with the time the defense was active
BEFORE = "before"          # ended before the defense started: a baseline
DURING = "during"          # was running while the defense was starting
AFTER = "after"            # started once the defense was in place
NO_DEFENSE = "no_defense"  # ran after the rollback: a baseline too
PHASES = (BEFORE, DURING, AFTER, NO_DEFENSE)


@dataclass
class Step:
    """One link of a Caldera operation: one ability on one agent."""
    paw: str
    ability_id: str
    ability_name: str
    attack_tactic: str
    technique_id: str
    technique_name: str
    command: str
    status: int
    output: str = ""
    delegated: Optional[datetime] = None
    finished: Optional[datetime] = None
    host: Optional[str] = None
    user: str = ""                 # Linux user of the agent that ran it
    exit_code: str = ""
    operation: str = ""            # name of the Caldera operation

    @property
    def succeeded(self) -> bool:
        return self.status == STATUS_SUCCESS

    @property
    def executed(self) -> bool:
        return self.status not in NOT_EXECUTED

    @property
    def start(self) -> Optional[datetime]:
        return self.delegated or self.finished

    @property
    def end(self) -> Optional[datetime]:
        return self.finished or self.delegated

    @property
    def time(self) -> Optional[datetime]:
        return self.end

    def short(self) -> str:
        return f"{self.ability_name} [{self.technique_id}] status={self.status}"


@dataclass
class AttackRun:
    """One attack step, placed on the timeline of the defense."""
    step: Step
    phase: str                     # one of PHASES
    cause: str                     # see reports.failure_cause


@dataclass
class DefenseWindow:
    """When the defense was active.
    start: the defense step began.  ready: the last defense step ended.
    end: the rollback ran (None = still active at the end of the test)."""
    start: datetime
    ready: datetime
    end: Optional[datetime] = None


@dataclass
class DefenseEvent:
    """Something the defense did, read from the reports."""
    time: Optional[datetime]
    type: str                      # ran | rollback | success_check | detected
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class DefenseContext:
    """Everything the reports say about the defense that ran."""
    technique_id: str
    tactic: str
    technique_name: str = ""
    window: Optional[DefenseWindow] = None
    targets: dict[str, list[str]] = field(default_factory=dict)
    events: list[DefenseEvent] = field(default_factory=list)
    params: dict[str, Any] = field(default_factory=dict)

    @property
    def activated_at(self) -> Optional[datetime]:
        return self.window.ready if self.window else None

    def events_of(self, *types: str) -> list[DefenseEvent]:
        return [e for e in self.events if e.type in types]


@dataclass
class TimelineEntry:
    """One line of the end-to-end story of the test."""
    time: Optional[datetime]
    actor: str                     # attack | defense | check | rollback
    text: str
    phase: str = ""

    def __str__(self) -> str:
        when = f"{self.time:%H:%M:%S}" if self.time else "--:--:--"
        phase = f" ({self.phase})" if self.phase else ""
        return f"{when}  {self.actor:<8} {self.text}{phase}"


@dataclass
class Criterion:
    name: str
    value: Optional[float]         # 0..1, None = could not be measured
    weight: float                  # 0 = shown, but not part of the score
    note: str = ""


@dataclass
class AnalysisResult:
    defense_id: str
    tactic: str
    score: Optional[float]         # 0..100, None = inconclusive
    verdict: str                   # SUCCESS | PARTIAL | FAIL | INCONCLUSIVE
    criteria: list[Criterion]
    evidence: list[str]
    warnings: list[str]
    steps_total: int
    steps_relevant: int
    timeline: list[str] = field(default_factory=list)
    phases: dict[str, int] = field(default_factory=dict)
    defense_params: dict[str, str] = field(default_factory=dict)
    # What the pipeline does next
    route: str = ""                # passed | reimplement | rerun
    route_reason: str = ""
    defense_feedback: str = ""     # for the implementer; never names the attack
    next_step: str = ""
    reports: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
