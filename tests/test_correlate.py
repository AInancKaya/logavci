from datetime import UTC, datetime, timedelta

import pytest

from logavci.correlate import parse_correlation, scan
from logavci.evaluate import chance, verdict
from logavci.incidents import build_incidents
from logavci.sigma import SigmaError, parse_rule

START = datetime(2026, 1, 1, tzinfo=UTC)


def base(name, event_id, level="informational", tags=()):
    return parse_rule(
        {
            "title": name,
            "name": name,
            "level": level,
            "tags": list(tags),
            "logsource": {"product": "windows", "service": "security"},
            "detection": {"s": {"EventID": event_id}, "condition": "s"},
        }
    )


def event(event_id, seconds, **fields):
    time = (START + timedelta(seconds=seconds)).isoformat()
    return {"Channel": "Security", "EventID": event_id, "@timestamp": time, "Hostname": "PC"} | {
        **fields
    }


def correlation(**body):
    body = {"rules": ["fail"], "group-by": ["IpAddress"], "timespan": "1m"} | body
    return parse_correlation({"title": "c", "correlation": body})


RULES = [base("fail", 4625), base("ok", 4624)]


def count(corr, events):
    return len(scan(events, RULES, [corr]).alerts)


def test_event_count_respects_window_and_group():
    corr = correlation(type="event_count", condition={"gte": 3})
    burst = [event(4625, s, IpAddress="1") for s in (0, 10, 20)]
    assert count(corr, burst) == 1
    assert count(corr, [event(4625, s, IpAddress="1") for s in (0, 50, 100)]) == 0
    assert count(corr, [event(4625, s, IpAddress=str(s)) for s in (0, 10, 20)]) == 0
    assert count(corr, [event(4625, s) for s in (0, 10, 20)]) == 0


def test_value_count_counts_different_values():
    corr = correlation(type="value_count", condition={"gte": 3, "field": "TargetUserName"})
    same = [event(4625, s, IpAddress="1", TargetUserName="a") for s in range(5)]
    many = [event(4625, s, IpAddress="1", TargetUserName=f"u{s}") for s in range(3)]
    assert (count(corr, same), count(corr, many)) == (0, 1)


def test_order_matters_only_for_temporal_ordered():
    wrong = [event(4624, 0, IpAddress="1"), event(4625, 5, IpAddress="1")]
    right = [event(4625, 0, IpAddress="1"), event(4624, 5, IpAddress="1")]
    ordered = correlation(type="temporal_ordered", rules=["fail", "ok"])
    anyway = correlation(type="temporal", rules=["fail", "ok"])
    assert [count(ordered, e) for e in (wrong, right)] == [0, 1]
    assert [count(anyway, e) for e in (wrong, right)] == [1, 1]


def test_events_may_arrive_out_of_order():
    corr = correlation(type="temporal_ordered", rules=["fail", "ok"])
    assert count(corr, [event(4624, 5, IpAddress="1"), event(4625, 0, IpAddress="1")]) == 1


@pytest.mark.parametrize(
    "body",
    [
        {"type": "magic", "condition": {"gte": 1}},
        {"type": "event_count"},
        {"type": "event_count", "condition": {"gte": 1}, "timespan": "soon"},
        {"type": "value_count", "condition": {"gte": 1}},
        {"type": "event_count", "condition": {"lt": 5}},
    ],
)
def test_unsupported_correlations_are_refused(body):
    with pytest.raises(SigmaError):
        correlation(**body)


def test_incidents_split_on_silence_and_order_by_score():
    rules = [
        base("a", 1, "high", ["attack.execution", "attack.t1059"]),
        base("b", 2, "high", ["attack.persistence", "attack.t1053.005"]),
    ]
    events = [event(1, 0), event(1, 7200), event(2, 7260), event(1, 7300)]
    first, second = build_incidents(scan(events, rules).alerts)
    assert first.tactics == ["Execution", "Persistence"]
    assert first.techniques == ["T1053.005", "T1059"]
    assert first.score > second.score and len(first.findings) == 2


def test_verdict():
    labels = ("T1003.006",)
    assert verdict(labels, {"T1003.006", "T1059"}) == "exact"
    assert verdict(labels, {"T1003.001"}) == "parent"
    assert verdict(labels, {"T1059"}) == "other"
    assert verdict(labels, set()) == "none"


def test_chance_is_high_for_a_rule_set_that_always_fires():
    everything = ["T1", "T2", "T3"]
    noisy = [{"labels": [t], "techniques": everything} for t in everything]
    precise = [{"labels": [t], "techniques": [t]} for t in everything]
    assert (chance(noisy), chance(precise)) == (1.0, 0.0)
