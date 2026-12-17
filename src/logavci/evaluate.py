"""Measures a rule set on the labelled recordings."""

import argparse
import json
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache, partial
from math import sqrt
from pathlib import Path

from logavci.correlate import load_correlations, scan
from logavci.dataset import Recording, load_index
from logavci.events import read_events
from logavci.sigma import load_rules


def wilson(hits: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """95% confidence interval for a proportion."""
    if not total:
        return 0.0, 0.0
    p, n = hits / total, total
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    spread = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - spread), min(1.0, centre + spread)


def verdict(labels: tuple[str, ...], found: set[str]) -> str:
    """exact: the labelled technique; parent: same technique, other sub-technique."""
    if found & set(labels):
        return "exact"
    if {t[:5] for t in found} & {t[:5] for t in labels}:
        return "parent"
    return "other" if found else "none"


@lru_cache  # once per worker process
def _load(folders: tuple[Path, ...]):
    rules = [r for folder in folders for r in load_rules(folder)[0]]
    return rules, [c for folder in folders for c in load_correlations(folder)]


def measure(folders: tuple[Path, ...], recording: Recording) -> dict:
    rules, correlations = _load(folders)
    result = scan(read_events(recording.file), rules, correlations)
    found = {t for a in result.alerts for t in a.rule.techniques}
    return {
        "name": recording.name,
        "split": recording.split,
        "labels": recording.techniques,
        "verdict": verdict(recording.techniques, found),
        "techniques": sorted(found),
        "events": result.events,
        "undated": result.undated,
        "alerts": dict(Counter(a.rule.title for a in result.alerts)),
    }


def chance(rows: list[dict]) -> float:
    """How often a recording would count as detected if it had another recording's label.

    Some rules fire on ordinary background activity. A rule set that fires everywhere gets a high
    detection rate and a high chance rate; only the distance between the two means something.
    """
    rates = []
    for row in rows:
        others = [set(o["labels"]) for o in rows if not set(o["labels"]) & set(row["labels"])]
        if others:
            rates.append(sum(bool(o & set(row["techniques"])) for o in others) / len(others))
    return sum(rates) / len(rates) if rates else 0.0


def summary(rows: list[dict]) -> str:
    out = []
    known = {t for r in load_index() if r.split == "dev" for t in r.techniques}
    parts = {split: [r for r in rows if r["split"] == split] for split in ("dev", "test")}
    parts["test, technique not in dev"] = [r for r in parts["test"] if not known & set(r["labels"])]
    for split, part in parts.items():
        if not part:
            continue
        count = Counter(r["verdict"] for r in part)
        low, high = wilson(count["exact"], len(part))
        events = sum(r["events"] for r in part)
        alerts = sum(sum(r["alerts"].values()) for r in part)
        out.append(
            f"{split}: exact {count['exact']}/{len(part)} "
            f"({100 * count['exact'] / len(part):.0f}%, CI {100 * low:.0f}-{100 * high:.0f}), "
            f"same parent technique +{count['parent']}, only other techniques {count['other']}, "
            f"no alert {count['none']}; by chance {100 * chance(part):.0f}%; "
            f"{10000 * alerts / events:.1f} alerts per 10,000 events"
        )
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("rules", nargs="+", type=Path)
    ap.add_argument("--split", choices=("dev", "test"), nargs="+", default=["dev", "test"])
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    index = [r for r in load_index() if r.split in args.split]
    with ProcessPoolExecutor(4) as pool:
        rows = list(pool.map(partial(measure, tuple(args.rules)), index))
    args.out.write_text(json.dumps(rows, indent=1) + "\n")
    print(summary(rows))


if __name__ == "__main__":
    main()
