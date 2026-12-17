"""Terminal, JSON and HTML output. Everything from a log is untrusted and gets escaped."""

import html
import json
from collections.abc import Iterable

from logavci.attack import NAMES
from logavci.correlate import Alert, Scan
from logavci.incidents import Finding, Incident

# What an analyst wants to see first, in this order.
FIELDS = (
    "User", "SubjectUserName", "TargetUserName", "IpAddress", "Image", "NewProcessName",
    "CommandLine", "ParentImage", "ParentCommandLine", "SourceImage", "TargetImage",
    "GrantedAccess", "ImageLoaded", "TargetFilename", "TargetObject", "Details", "PipeName",
    "ShareName", "RelativeTargetName", "ServiceName", "ServiceFileName", "ImagePath",
    "ObjectName", "ObjectDN", "AttributeLDAPDisplayName", "DestinationIp", "DestinationPort",
    "QueryName", "ScriptBlockText", "Payload",
)  # fmt: skip


def clean(text: object, limit: int = 300) -> str:
    """One printable line: control characters in a log could otherwise rewrite the terminal."""
    line = " ".join(str(text).split())
    line = "".join(c if c.isprintable() else "?" for c in line)
    return line if len(line) <= limit else line[: limit - 1] + "…"


def evidence(alert: Alert) -> list[tuple[str, str]]:
    event = alert.event
    return [(f, clean(event[f])) for f in FIELDS if event.get(f) not in (None, "", "-")]


def _times(finding: Finding) -> str:
    number = sum(a.count for a in finding.alerts)
    first = finding.alerts[0].time.strftime("%H:%M:%S")
    return first if number == 1 else f"{first}, {number} events"


def as_text(scan: Scan, incidents: list[Incident]) -> str:
    out = [f"{scan.events:,} events, {len(scan.alerts)} alerts, {len(incidents)} incidents"]
    if scan.undated:
        out.append(f"Warning: {scan.undated} matching events had no usable time and were left out.")
    for number, i in enumerate(incidents, start=1):
        out += ["", f"#{number}  {clean(i.host)}  {i.start:%Y-%m-%d %H:%M} UTC  score {i.score}"]
        out.append("    " + (" > ".join(i.tactics) or "no ATT&CK tactic"))
        for f in i.findings:
            techniques = " ".join(f.rule.techniques)
            out.append(f"    [{f.rule.level}] {clean(f.rule.title)} {techniques} ({_times(f)})")
            for name, value in evidence(f.alerts[0])[:4]:
                out.append(f"        {name}: {clean(value, 110)}")
    return "\n".join(out)


def as_json(scan: Scan, incidents: list[Incident]) -> str:
    data = {
        "events": scan.events,
        "alerts": len(scan.alerts),
        "undated": scan.undated,
        "incidents": [
            {
                "host": i.host,
                "start": i.start.isoformat(),
                "end": i.end.isoformat(),
                "score": i.score,
                "tactics": i.tactics,
                "techniques": i.techniques,
                "findings": [
                    {
                        "rule": f.rule.title,
                        "id": f.rule.id,
                        "level": f.rule.level,
                        "techniques": f.rule.techniques,
                        "first": f.alerts[0].time.isoformat(),
                        "events": sum(a.count for a in f.alerts),
                        "evidence": dict(evidence(f.alerts[0])),
                    }
                    for f in i.findings
                ],
            }
            for i in incidents
        ],
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


STYLE = """
:root{color-scheme:light dark;--bg:#fafaf8;--fg:#1c1d1f;--soft:#5d6066;--line:#dcdcd6;--card:#fff;
--low:#5d6066;--medium:#8a5a00;--high:#b3261e;--critical:#7a0f4b}
@media(prefers-color-scheme:dark){:root{--bg:#151618;--fg:#e8e8e6;--soft:#a2a5ab;--line:#33353a;
--card:#1d1f22;--low:#a2a5ab;--medium:#e5b454;--high:#ff8a80;--critical:#ff8ac4}}
*{box-sizing:border-box}body{margin:0 auto;max-width:62rem;padding:2rem 1rem 4rem;
background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif}
h1{font-size:1.6rem;margin:0 0 .25rem}h2{font-size:1.15rem;margin:0}p{margin:.25rem 0}
.soft{color:var(--soft)}section{background:var(--card);border:1px solid var(--line);
border-radius:8px;padding:1rem 1.25rem;margin-top:1.25rem}
.path{margin:.5rem 0 1rem}details{border-top:1px solid var(--line);padding:.6rem 0}
summary{cursor:pointer}.level{font-weight:600;display:inline-block;min-width:4.5rem}
.low,.informational{color:var(--low)}.medium{color:var(--medium)}.high{color:var(--high)}
.critical{color:var(--critical)}table{border-collapse:collapse;margin:.5rem 0;width:100%}
th,td{text-align:left;vertical-align:top;padding:.2rem .75rem .2rem 0;font-weight:400}
th{color:var(--soft);white-space:nowrap;width:1%}td{overflow-wrap:anywhere;
font-family:ui-monospace,monospace;font-size:.875rem}
"""


def _finding(f: Finding) -> Iterable[str]:
    e = html.escape
    level = f.rule.level if f.rule.level in ("low", "medium", "high", "critical") else "low"
    yield f'<details><summary><span class="level {level}">{level}</span> {e(clean(f.rule.title))}'
    yield f' <span class="soft">{e(_times(f))}</span></summary>'
    if f.rule.description:
        yield f"<p>{e(clean(f.rule.description, 800))}</p>"
    names = ", ".join(f"{t} {NAMES.get(t, '')}".strip() for t in f.rule.techniques)
    rows = [("ATT&CK", names)] if names else []
    if f.rule.false_positives:
        rows.append(("Can also be", "; ".join(clean(x) for x in f.rule.false_positives)))
    rows += evidence(f.alerts[0])
    cells = "".join(f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in rows)
    yield f"<table>{cells}</table></details>"


def as_html(scan: Scan, incidents: list[Incident], source: str) -> str:
    e = html.escape
    out = [
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        # No scripts and no outside requests, even if something slips through the escaping.
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>Incident report</title><style>{STYLE}</style></head><body>",
        f'<h1>Incident report</h1><p class="soft">{e(clean(source))}: {scan.events:,} events, '
        f"{len(scan.alerts)} alerts, {len(incidents)} incidents. Times are UTC.</p>",
    ]
    if scan.undated:
        out.append(f"<p>{scan.undated} matching events had no usable time and were left out.</p>")
    if not incidents:
        out.append("<p>No rule matched. That is not proof that nothing happened.</p>")
    for i in incidents:
        out.append(
            f"<section><h2>{e(clean(i.host))}</h2>"
            f'<p class="soft">{i.start:%Y-%m-%d %H:%M:%S} to {i.end:%H:%M:%S}, score {i.score}</p>'
            f'<p class="path">{e(" → ".join(i.tactics))}</p>'
        )
        for finding in i.findings:
            out += _finding(finding)
        out.append("</section>")
    return "\n".join(out) + "</body></html>\n"
