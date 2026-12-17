"""Second evaluation: EVTX-ATTACK-SAMPLES, sorted into folders by ATT&CK tactic."""

import argparse
import json
import warnings
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path

from logavci.correlate import scan
from logavci.evaluate import _load, wilson
from logavci.events import LogError, read_events

SAMPLES = Path("data/evtx-samples")  # commit 4ceed2f4706daf601c212a8f91c113dd85349a2c
TACTIC = {
    "Command and Control": {"command-and-control"},
    "Credential Access": {"credential-access"},
    "Defense Evasion": {"defense-evasion", "stealth", "defense-impairment"},
    "Discovery": {"discovery"},
    "Execution": {"execution"},
    "Lateral Movement": {"lateral-movement"},
    "Persistence": {"persistence"},
    "Privilege Escalation": {"privilege-escalation"},
}


def measure(folders: tuple[Path, ...], path: Path) -> dict:
    rules, correlations = _load(folders)
    row = {"name": str(path.relative_to(SAMPLES)), "folder": path.relative_to(SAMPLES).parts[0]}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            result = scan(read_events(path), rules, correlations)
        except LogError as error:
            return {**row, "error": str(error), "events": 0, "tactics": [], "alerts": {}}
    tags = {t.removeprefix("attack.").replace("_", "-") for a in result.alerts for t in a.rule.tags}
    return {
        **row,
        "events": result.events,
        "tactics": sorted(tags & set().union(*TACTIC.values())),
        "alerts": dict(Counter(a.rule.title for a in result.alerts)),
    }


def summary(rows: list[dict]) -> str:
    out = []
    for folder in [*TACTIC, None]:
        part = [r for r in rows if folder in (None, r["folder"])]
        hits = sum(bool(TACTIC[r["folder"]] & set(r["tactics"])) for r in part)
        others = [
            bool(tactics & set(r["tactics"]))
            for r in part
            for name, tactics in TACTIC.items()
            if name != r["folder"]
        ]
        low, high = wilson(hits, len(part))
        out.append(
            f"{folder or 'All'}: {hits}/{len(part)} ({100 * hits / len(part):.0f}%, "
            f"CI {100 * low:.0f}-{100 * high:.0f}), "
            f"any alert {sum(bool(r['alerts']) for r in part)}, "
            f"by chance {100 * sum(others) / len(others):.0f}%"
        )
    unreadable = [r["name"] for r in rows if "error" in r]
    return "\n".join([*out, f"{len(unreadable)} unreadable files: {unreadable}"])


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("rules", nargs="+", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    logs = [p for folder in TACTIC for p in sorted((SAMPLES / folder).rglob("*.evtx"))]
    with ProcessPoolExecutor(4) as pool:
        rows = list(pool.map(partial(measure, tuple(args.rules)), logs))
    args.out.write_text(json.dumps(rows, indent=1) + "\n")
    print(summary(rows))


if __name__ == "__main__":
    main()
