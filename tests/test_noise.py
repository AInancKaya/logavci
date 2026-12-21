from datetime import UTC, datetime

from logavci.correlate import Alert
from logavci.noise import keep, key
from logavci.sigma import Rule


def alert(rule="r1", level="medium", image="", parent=""):
    made = Rule(rule, rule, level, (), "security", (), lambda event: True)
    event = {"Image": image, "ParentImage": parent}
    return Alert(made, datetime(2026, 1, 1, tzinfo=UTC), "pc", event)


def test_key_is_the_same_for_another_user_and_version():
    a = alert(image=r"C:\Users\ann\App\1.2\Setup.exe")
    b = alert(image=r"c:\users\Bob Smith\app\3.40\setup.exe")
    assert key(a) == key(b)


def test_key_ignores_random_identifiers_but_not_the_folder():
    one = alert(image=r"C:\Temp\{0A1B2C3D-1111-2222-3333-444455556666}\x.exe")
    two = alert(image=r"C:\Temp\{ffffffff-aaaa-bbbb-cccc-dddddddddddd}\x.exe")
    other = alert(image=r"C:\Windows\{ffffffff-aaaa-bbbb-cccc-dddddddddddd}\x.exe")
    assert key(one) == key(two) != key(other)


def test_exceptions_need_the_same_rule_program_and_parent():
    normal = {key(alert(image="a.exe", parent="p.exe"))}
    same = alert(image="A.EXE", parent="P.EXE")
    others = [
        alert(image="a.exe", parent="word.exe"),
        alert(image="b.exe", parent="p.exe"),
        alert(rule="r2", image="a.exe", parent="p.exe"),
    ]
    assert keep("exceptions", [same, *others], normal) == others


def test_switch_off_removes_the_whole_rule():
    normal = {key(alert(image="a.exe"))}
    other = alert(rule="r2")
    assert keep("switch off", [alert(image="b.exe"), other], normal) == [other]


def test_high_only_and_none():
    alerts = [alert(level=level) for level in ("low", "medium", "high", "critical")]
    assert keep("high only", alerts, set()) == alerts[2:]
    assert keep("none", alerts, set()) == alerts
