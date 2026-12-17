import pytest

from logavci.sigma import Engine, SigmaError, _base64_offsets, parse_rule

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def rule(detection, **logsource):
    source = logsource or {"product": "windows", "category": "process_creation"}
    return parse_rule({"title": "t", "logsource": source, "detection": detection})


def hit(body, event, condition="sel"):
    return rule({"sel": body, "condition": condition}).matches(event)


@pytest.mark.parametrize(
    ("body", "event", "expected"),
    [
        ({"Image": "C:\\a.exe"}, {"Image": "c:\\A.EXE"}, True),
        ({"Image": "a.exe"}, {"Image": "C:\\a.exe"}, False),
        ({"Image|endswith": "\\a.exe"}, {"Image": "C:\\a.exe"}, True),
        ({"Image|endswith": "\\a.exe"}, {}, False),
        ({"C|contains": ["x", "y"]}, {"C": "a y b"}, True),
        ({"C|contains|all": ["x", "y"]}, {"C": "a y b"}, False),
        ({"C|contains|all": ["x", "y"]}, {"C": "y\nx"}, True),
        ({"C": "a*c"}, {"C": "abbc"}, True),
        ({"C": "a\\*c"}, {"C": "abbc"}, False),
        ({"C": "a\\*c"}, {"C": "a*c"}, True),
        ({"C": "\\\\\\\\srv\\\\*"}, {"C": "\\\\srv\\share"}, True),
        ({"C|re": "^a+$"}, {"C": "aaa"}, True),
        ({"C|re": "^a+$"}, {"C": "AAA"}, False),
        ({"C|cased": "abc"}, {"C": "ABC"}, False),
        ({"Ip|cidr": "10.0.0.0/8"}, {"Ip": "10.2.3.4"}, True),
        ({"Ip|cidr": "10.0.0.0/8"}, {"Ip": "-"}, False),
        ({"N|gte": 5}, {"N": "5"}, True),
        ({"N|gt": 5}, {"N": "x"}, False),
        ({"EventID": 4624}, {"EventID": "4624"}, True),
        ({"U": None}, {}, True),
        ({"U": None}, {"U": "x"}, False),
        ({"U": ""}, {"U": ""}, True),
        ({"U|exists": True}, {"U": "x"}, True),
        ({"U|exists": False}, {"U": "x"}, False),
        ({"A|fieldref": "B"}, {"A": "x", "B": "X"}, True),
        ({"A|fieldref": "B"}, {"A": "x"}, False),
        ({"C|contains|windash": " -enc"}, {"C": "ps /enc x"}, True),
        ([{"A": "1"}, {"B": "2"}], {"B": "2"}, True),
        ({"A": "1", "B": "2"}, {"B": "2"}, False),
        (["mimikatz"], {"Any": "run Mimikatz now"}, True),
        ({"|all": ["one", "two"]}, {"A": "one", "B": "two"}, True),
        ({"|all": ["one", "two"]}, {"A": "one"}, False),
    ],
)
def test_matching(body, event, expected):
    assert hit(body, event) is expected


def test_base64offset_finds_text_at_every_position():
    import base64

    for pad in range(3):
        whole = base64.b64encode(b"x" * pad + b"http://evil" + b"tail!").decode()
        assert any(part in whole for part in _base64_offsets("http://evil"))
        assert hit({"C|base64offset|contains": "http://evil"}, {"C": whole})


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("a and b", False),
        ("a or b", True),
        ("a and not b", True),
        ("not a or b", False),
        ("not (a and b)", True),
        ("b or a and not b", True),
        ("1 of x*", True),
        ("all of x*", False),
        ("1 of them", True),
        ("all of them", False),
    ],
)
def test_conditions(condition, expected):
    selections = {"a": {"F": "1"}, "b": {"F": "2"}, "x1": {"F": "1"}, "x2": {"F": "2"}}
    assert rule({**selections, "condition": condition}).matches({"F": "1"}) is expected


@pytest.mark.parametrize(
    "detection",
    [
        {"sel": {"A|nonsense": "1"}, "condition": "sel"},
        {"sel": {"A": "1"}, "condition": "sel and"},
        {"sel": {"A": "1"}, "condition": "other"},
        {"sel": {"A": "1"}, "condition": "(sel"},
        {"sel": {"A": "1"}, "condition": "sel | count() > 5"},
        {"sel": {"A": []}, "condition": "sel"},
        {"sel": {"A": "1"}},
    ],
)
def test_what_is_not_understood_is_refused(detection):
    with pytest.raises(SigmaError):
        rule(detection)


def test_engine_uses_the_log_source():
    engine = Engine([rule({"sel": {"Image": "*"}, "condition": "sel"})])
    event = {"Channel": SYSMON, "EventID": 1, "Image": "a"}
    assert len(engine.match(event)) == 1
    assert engine.match({**event, "EventID": 3}) == []
    assert engine.match({**event, "Channel": "Security"}) == []


def test_old_attack_numbers_are_translated():
    data = {"title": "t", "tags": ["attack.t1562.002", "attack.t1685.001", "attack.execution"]}
    data["logsource"] = {"product": "windows", "service": "security"}
    data["detection"] = {"s": {"EventID": 1}, "condition": "s"}
    assert parse_rule(data).techniques == ("T1685.001",)
