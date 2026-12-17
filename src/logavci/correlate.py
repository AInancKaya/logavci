"""Sigma correlation rules: patterns that only show up across several events."""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import yaml

from logavci.events import Event, event_host, event_time
from logavci.sigma import COMPARE, Engine, Rule, SigmaError

UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
TYPES = ("event_count", "value_count", "temporal", "temporal_ordered")


@dataclass(frozen=True)
class Alert:
    rule: Rule
    time: datetime
    host: str
    event: Event
    count: int = 1  # events behind this alert


@dataclass(frozen=True)
class Correlation:
    rule: Rule  # carries the title, level and ATT&CK tags
    type: str
    sources: tuple[str, ...]  # ids or names of the rules it watches
    group_by: tuple[str, ...]
    window: timedelta
    compare: str
    limit: int
    field: str = ""


def parse_correlation(data: dict) -> Correlation:
    body = data["correlation"]
    kind = body.get("type")
    if kind not in TYPES:
        raise SigmaError(f"unsupported correlation type: {kind}")
    span = re.fullmatch(r"(\d+)([smhd])", str(body.get("timespan", "")))
    if not span:
        raise SigmaError("timespan must look like 5m")
    sources = body.get("rules") or []
    sources = tuple([sources] if isinstance(sources, str) else map(str, sources))
    if not sources:
        raise SigmaError("a correlation needs rules")
    condition = dict(body.get("condition") or {})
    counted = str(condition.pop("field", ""))
    if kind.startswith("temporal"):
        condition = condition or {"gte": len(sources)}
    if len(condition) != 1 or next(iter(condition)) not in COMPARE:
        raise SigmaError("a correlation needs one of gt, gte, lt, lte")
    if next(iter(condition)).startswith("lt"):
        raise SigmaError("'fewer than' correlations are not supported")
    if kind == "value_count" and not counted:
        raise SigmaError("value_count needs a field")
    compare, limit = next(iter(condition.items()))
    rule = Rule(
        id=str(data.get("id") or data.get("name") or data.get("title")),
        title=str(data.get("title", "")),
        level=str(data.get("level", "medium")),
        tags=tuple(str(t) for t in data.get("tags") or ()),
        channel="",
        event_ids=(),
        matches=lambda event: False,
        description=str(data.get("description") or "").strip(),
        false_positives=tuple(str(f) for f in data.get("falsepositives") or ()),
    )
    group_by = tuple(str(g) for g in body.get("group-by") or ())
    window = timedelta(**{UNITS[span[2]]: int(span[1])})
    return Correlation(rule, kind, sources, group_by, window, compare, int(limit), counted)


def load_correlations(folder: Path) -> list[Correlation]:
    found = []
    for path in sorted(folder.rglob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "correlation" in data:
            found.append(parse_correlation(data))
    return found


def _in_order(alerts: list[Alert], sources: tuple[str, ...]) -> bool:
    wanted = list(sources)
    for alert in alerts:
        if wanted and alert.rule.id == wanted[0]:
            wanted.pop(0)
    return not wanted


def _reached(c: Correlation, window: list[Alert]) -> bool:
    if c.type == "event_count":
        number = len(window)
    elif c.type == "value_count":
        number = len({str(a.event.get(c.field)).lower() for a in window if a.event.get(c.field)})
    else:
        number = len({a.rule.id for a in window})
        if c.type == "temporal_ordered" and not _in_order(window, c.sources):
            return False
    return COMPARE[c.compare](number, c.limit)


def correlate(correlations: list[Correlation], alerts: list[Alert]) -> list[Alert]:
    """One alert per burst: after firing, a group starts again from zero."""
    out = []
    for c in correlations:
        groups: dict[tuple, list[Alert]] = defaultdict(list)
        for alert in sorted(alerts, key=lambda a: a.time):
            if alert.rule.id not in c.sources:
                continue
            key = tuple(str(alert.event.get(g) or "").lower() for g in c.group_by)
            if c.group_by and not all(key):
                continue  # without the grouping value, unrelated events would be joined
            window = groups[key]
            window.append(alert)
            while alert.time - window[0].time > c.window:
                window.pop(0)
            if _reached(c, window):
                out.append(Alert(c.rule, alert.time, alert.host, alert.event, len(window)))
                window.clear()
    return out


@dataclass
class Scan:
    events: int = 0
    undated: int = 0  # matching events without a usable time; reported, not hidden
    alerts: list[Alert] = field(default_factory=list)


def scan(events, rules: list[Rule], correlations: list[Correlation] = ()) -> Scan:
    """Run every rule over ``events``. Rules of level "informational" only feed correlations."""
    engine, result, matched = Engine(rules), Scan(), []
    for event in events:
        result.events += 1
        hits = engine.match(event)
        if not hits:
            continue
        time = event_time(event)
        if time is None:
            result.undated += 1
            continue
        matched += [Alert(rule, time, event_host(event), event) for rule in hits]
    result.alerts = [a for a in matched if a.rule.level != "informational"]
    result.alerts += correlate(list(correlations), matched)
    result.alerts.sort(key=lambda a: a.time)
    return result
