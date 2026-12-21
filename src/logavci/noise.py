"""Third evaluation: alerts on normal computers, and what it costs to tune them away."""

import argparse
import json
import pickle
import re
import warnings
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path

from logavci import events
from logavci.correlate import Alert, load_correlations, scan
from logavci.dataset import load_index
from logavci.evaluate import _load, wilson
from logavci.incidents import LEVELS, build_incidents
from logavci.sigma import load_rules

BASELINE = Path("data/baseline")  # github.com/NextronSystems/evtx-baseline v0.8.5
TUNE = ("win10-client", "win2022-evtx", "win11-client")
MEASURE = ("win11-client-2023", "win2022-ad", "win7-x86")
WAYS = ("none", "high only", "switch off", "exceptions")
Key = tuple[str, str, str]


def _general(path: object) -> str:
    """The same program on another computer: without user name, identifiers and numbers."""
    text = re.sub(r"(\\users\\)[^\\]+", r"\1*", str(path or "").lower())
    text = re.sub(r"\{?[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?", "*", text)
    return re.sub(r"\d+", "#", text)


def key(alert: Alert) -> Key:
    """Rule, program and parent program. Events that name no program share the empty name."""
    names = ("Image", "SourceImage", "NewProcessName")
    program = next((alert.event[n] for n in names if alert.event.get(n)), "")
    parent = alert.event.get("ParentImage") or alert.event.get("ParentProcessName")
    return alert.rule.id, _general(program), _general(parent)


def keep(way: str, alerts: list[Alert], normal: set[Key]) -> list[Alert]:
    """The alerts left after tuning. ``normal`` holds the keys seen on the tuning machines."""
    if way == "high only":
        return [a for a in alerts if LEVELS.get(a.rule.level, 3) >= LEVELS["high"]]
    if way == "switch off":
        noisy = {rule for rule, _, _ in normal}
        return [a for a in alerts if a.rule.id not in noisy]
    if way == "exceptions":
        return [a for a in alerts if key(a) not in normal]
    return alerts


def collect(folders: tuple[Path, ...], cache: Path, log: Path) -> tuple[int, list[tuple]]:
    """Scan one log. The result is cached, because the machines take minutes to read."""
    stored = cache / f"{log.name}.pickle"
    if not stored.exists():
        rules, correlations = _load(folders)
        events.MAX_BYTES = 4_000_000_000  # one known archive holds a log of more than 2 GB
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            result = scan(events.read_events(log), rules, correlations)
        used = ("Image", "SourceImage", "NewProcessName", "ParentImage", "ParentProcessName")
        rows = [
            (a.rule.id, a.time, a.host, {f: a.event[f] for f in used if a.event.get(f)}, a.count)
            for a in result.alerts
        ]
        stored.write_bytes(pickle.dumps((result.events, rows)))
    return pickle.loads(stored.read_bytes())


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--public", type=Path, default=Path("data/sigma/rules/windows"))
    ap.add_argument("--cache", type=Path, default=Path("data/noise"))
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    args.cache.mkdir(parents=True, exist_ok=True)
    folders = (Path("rules"), args.public)

    recordings = load_index()
    machines = [BASELINE / f"{name}.tgz" for name in (*MEASURE, *TUNE)]
    logs = machines + [r.file for r in recordings]
    with ProcessPoolExecutor(4) as pool:
        found = list(pool.map(partial(collect, folders, args.cache), logs))

    own = {r.id for r in load_rules(folders[0])[0]}
    own |= {c.rule.id for c in load_correlations(folders[0])}
    rules = {r.id: r for r in _load(folders)[0]} | {c.rule.id: c.rule for c in _load(folders)[1]}
    alerts = {
        log.name: [Alert(rules[i], time, host, event, n) for i, time, host, event, n in rows]
        for log, (_, rows) in zip(logs, found, strict=True)
    }
    counts = {log.name: count for log, (count, _) in zip(logs, found, strict=True)}

    results = []
    for name, wanted in (
        ("mine", own),
        ("public", rules.keys() - own),
        ("both", rules.keys()),
    ):
        chosen = {log: [a for a in found if a.rule.id in wanted] for log, found in alerts.items()}
        normal = {key(a) for machine in TUNE for a in chosen[f"{machine}.tgz"]}
        for way in WAYS:
            row = {"rules": name, "tuning": way, "machines": {}, "detected": {}}
            for machine in (*TUNE, *MEASURE):
                left = keep(way, chosen[f"{machine}.tgz"], normal)
                row["machines"][machine] = {
                    "events": counts[f"{machine}.tgz"],
                    "alerts": len(left),
                    "rules": len({a.rule.id for a in left}),
                    "incidents": len(build_incidents(left)),
                    "top": Counter(a.rule.title for a in left).most_common(5),
                }
            for split in ("dev", "test"):
                part = [r for r in recordings if r.split == split]
                row["detected"][split] = sum(
                    bool(
                        {t for a in keep(way, chosen[r.name], normal) for t in a.rule.techniques}
                        & set(r.techniques)
                    )
                    for r in part
                )
            results.append(row)
    args.out.write_text(json.dumps(results, indent=1) + "\n")
    print(summary(results))


def summary(results: list[dict]) -> str:
    out = ["rules   tuning      " + "".join(f"{m:>24}" for m in MEASURE) + "   detected (test)"]
    for row in results:
        cells = [row["machines"][m] for m in MEASURE]
        total = sum(row["detected"].values())
        low, high = wilson(total, 108)
        out.append(
            f"{row['rules']:<8}{row['tuning']:<12}"
            + "".join(f"{c['alerts']:>9} /{c['rules']:>4} /{c['incidents']:>5}  " for c in cells)
            + f"{total}/108 (CI {100 * low:.0f}-{100 * high:.0f}%) ({row['detected']['test']}/46)"
        )
    return "\n".join([*out, "Each machine: alerts / rules that fired / incidents"])


if __name__ == "__main__":
    main()
