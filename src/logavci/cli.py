"""Command line: ``logavci LOG... [--rules DIR] [--html FILE]``."""

import argparse
import sys
import warnings
from collections.abc import Iterator
from pathlib import Path

from logavci.correlate import load_correlations, scan
from logavci.events import Event, LogError, read_events
from logavci.incidents import LEVELS, build_incidents
from logavci.report import as_html, as_json, as_text
from logavci.sigma import SigmaError, load_rules

PACKAGED = Path(__file__).parent / "rules"
BUILT_IN = PACKAGED if PACKAGED.is_dir() else Path(__file__).parents[2] / "rules"


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="logavci",
        description="Looks for attacks in Windows event logs. Reads .evtx, JSON lines, .zip, "
        ".tar.gz and folders.",
        epilog="Exit code: 0 nothing at the chosen level, 1 alerts found, 2 error.",
    )
    ap.add_argument("logs", nargs="+", type=Path)
    ap.add_argument("--rules", action="append", type=Path, default=[], help="more Sigma rules")
    ap.add_argument("--only-my-rules", action="store_true", help="leave out the built-in rules")
    ap.add_argument("--min-level", choices=list(LEVELS)[1:], default="low")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--html", type=Path, metavar="FILE", help="also write a report")
    args = ap.parse_args()
    warnings.showwarning = lambda text, *_: print(f"Warning: {text}", file=sys.stderr)

    folders = args.rules if args.only_my_rules else [BUILT_IN, *args.rules]
    try:
        for path in [*folders, *args.logs]:
            if not path.exists():
                raise LogError(f"not found: {path}")
        rules, failed, correlations = [], [], []
        for folder in folders:
            loaded, bad = load_rules(folder)
            rules += loaded
            failed += bad
            correlations += load_correlations(folder)
        if not rules:
            raise LogError("no usable rules")

        def events() -> Iterator[Event]:
            for path in args.logs:
                yield from read_events(path)

        result = scan(events(), rules, correlations)
    except (LogError, SigmaError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    result.alerts = [
        a for a in result.alerts if LEVELS.get(a.rule.level, 3) >= LEVELS[args.min_level]
    ]
    incidents = build_incidents(result.alerts)
    if failed:
        print(f"{len(failed)} rules were skipped because they are not supported.", file=sys.stderr)
    print(as_json(result, incidents) if args.json else as_text(result, incidents))
    if args.html:
        source = ", ".join(p.name for p in args.logs)
        args.html.write_text(as_html(result, incidents, source), encoding="utf-8")
    return 1 if result.alerts else 0


if __name__ == "__main__":
    sys.exit(main())
