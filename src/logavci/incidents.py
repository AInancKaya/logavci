"""Joins alerts into incidents: what happened on one computer in one stretch of time."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from logavci.attack import TACTICS
from logavci.correlate import Alert

GAP = timedelta(minutes=30)  # a longer silence starts a new incident
LEVELS = {"informational": 0, "low": 1, "medium": 3, "high": 8, "critical": 20}


@dataclass(frozen=True)
class Finding:
    """All alerts of one rule inside an incident."""

    alerts: tuple[Alert, ...]

    @property
    def rule(self):
        return self.alerts[0].rule


@dataclass(frozen=True)
class Incident:
    host: str
    findings: tuple[Finding, ...]

    @property
    def start(self) -> datetime:
        return min(a.time for f in self.findings for a in f.alerts)

    @property
    def end(self) -> datetime:
        return max(a.time for f in self.findings for a in f.alerts)

    @property
    def tactics(self) -> list[str]:
        tags = {t.lower().replace("_", "-") for f in self.findings for t in f.rule.tags}
        return [name for key, name in TACTICS.items() if f"attack.{key}" in tags]

    @property
    def techniques(self) -> list[str]:
        return sorted({t for f in self.findings for t in f.rule.techniques})

    @property
    def score(self) -> int:
        """Each rule counts once, so one noisy rule cannot outweigh several different signs."""
        base = sum(LEVELS.get(f.rule.level, 3) for f in self.findings)
        return base * max(1, len(self.tactics))


def build_incidents(alerts: list[Alert]) -> list[Incident]:
    by_host: dict[str, list[list[Alert]]] = defaultdict(list)
    for alert in sorted(alerts, key=lambda a: a.time):
        groups = by_host[alert.host]
        if not groups or alert.time - groups[-1][-1].time > GAP:
            groups.append([])
        groups[-1].append(alert)
    incidents = []
    for host, groups in by_host.items():
        for group in groups:
            by_rule: dict[str, list[Alert]] = defaultdict(list)
            for alert in group:
                by_rule[alert.rule.id].append(alert)
            findings = sorted(
                (Finding(tuple(a)) for a in by_rule.values()),
                key=lambda f: (-LEVELS.get(f.rule.level, 3), f.alerts[0].time),
            )
            incidents.append(Incident(host, tuple(findings)))
    return sorted(incidents, key=lambda i: (-i.score, i.start))
