import json

import pytest

from logavci import cli


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    def go(events, *options):
        log = tmp_path / "log.json"
        log.write_text("\n".join(json.dumps(e) for e in events))
        monkeypatch.setattr("sys.argv", ["logavci", str(log), *map(str, options)])
        return cli.main(), capsys.readouterr()

    return go


ATTACK = {
    "Channel": "Security",
    "EventID": 5145,
    "@timestamp": "2026-01-01T10:00:00Z",
    "Hostname": "SRV<script>alert(1)</script>",
    "ShareName": "\\\\*\\IPC$",
    "RelativeTargetName": "svcctl",
    "SubjectUserName": "eve\x1b[2J<img src=x onerror=alert(1)>",
}
INSTALL = {
    "Channel": "Security",
    "EventID": 4697,
    "@timestamp": "2026-01-01T10:00:30Z",
    "Hostname": ATTACK["Hostname"],
    "ServiceName": "x",
}


def test_chain_is_found_and_exit_codes(run):
    code, out = run([ATTACK, INSTALL], "--json")
    (incident,) = json.loads(out.out)["incidents"]
    assert code == 1
    assert [f["level"] for f in incident["findings"]] == ["high", "medium"]
    assert incident["tactics"] == ["Execution", "Lateral movement"]
    assert run([{"EventID": 1}])[0] == 0
    assert run([ATTACK], "--min-level", "high")[0] == 0
    assert run([ATTACK], "--rules", "/does/not/exist")[0] == 2


def test_log_text_cannot_inject_into_reports(run, tmp_path):
    report = tmp_path / "r.html"
    _, out = run([ATTACK], "--html", report)
    assert "\x1b" not in out.out
    page = report.read_text()
    assert "<script" not in page and "<img" not in page and "&lt;img" in page


def test_undated_matches_are_reported(run):
    _, out = run([{k: v for k, v in ATTACK.items() if k != "@timestamp"}])
    assert "1 matching events had no usable time" in out.out
