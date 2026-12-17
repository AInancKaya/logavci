"""Downloads the labelled attack recordings and splits them into dev and test."""

import hashlib
import json
import re
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import yaml

from logavci.attack import NAMES, current

COMMIT = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
RAW = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{COMMIT}/"
TREE = f"https://api.github.com/repos/OTRF/Security-Datasets/git/trees/{COMMIT}?recursive=1"
DATA = Path("data")
LINK = re.compile(r"datasets/atomic/windows/[^\s\"']+/host/[^\s\"']+")


@dataclass(frozen=True)
class Recording:
    name: str
    path: str
    title: str
    techniques: tuple[str, ...]  # for example T1003.006

    @property
    def split(self) -> str:
        """Fixed by the file name alone, so it cannot depend on how well a rule does."""
        return "dev" if hashlib.sha256(self.name.encode()).digest()[0] % 2 else "test"

    @property
    def file(self) -> Path:
        return DATA / "raw" / self.name


def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "logavci"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def technique_ids(mappings: list[dict] | None) -> tuple[str, ...]:
    ids = []
    for m in mappings or []:
        technique, sub = str(m.get("technique", "")), m.get("sub-technique")
        if re.fullmatch(r"T\d{4}", technique):
            ids.append(f"{technique}.{int(sub):03d}" if str(sub or "").isdigit() else technique)
    # "T0000" is a placeholder in one recording; it names no technique.
    return tuple(dict.fromkeys(t for t in map(current, ids) if t in NAMES))


def build_index() -> list[Recording]:
    """Join the metadata files to the host recordings they describe."""
    tree = [x["path"] for x in json.loads(_get(TREE))["tree"] if x["type"] == "blob"]
    files = {p for p in tree if LINK.fullmatch(p) and p.endswith((".zip", ".tar.gz"))}
    metadata = [p for p in tree if "/_metadata/" in p and p.endswith(".yaml")]
    titles: dict[str, str] = {}
    labels: dict[str, list[str]] = defaultdict(list)
    with ThreadPoolExecutor(8) as pool:
        for raw in pool.map(lambda p: _get(RAW + p), metadata):
            info = yaml.safe_load(raw)
            for entry in info.get("files") or []:
                match = LINK.search(str(entry.get("link", "")))
                if match and match[0] in files:
                    titles.setdefault(match[0], info["title"])
                    labels[match[0]] += technique_ids(info.get("attack_mappings"))
    return [
        Recording(Path(p).name, p, titles[p], tuple(dict.fromkeys(labels[p])))
        for p in sorted(labels)
        if labels[p]
    ]


def load_index() -> list[Recording]:
    rows = json.loads((DATA / "index.json").read_text())
    return [Recording(**{**r, "techniques": tuple(r["techniques"])}) for r in rows]


def main() -> None:
    index = build_index()
    (DATA / "raw").mkdir(parents=True, exist_ok=True)

    def fetch(r: Recording) -> None:
        if not r.file.exists():
            r.file.write_bytes(_get(RAW + r.path))

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(fetch, index))
    (DATA / "index.json").write_text(json.dumps([vars(r) for r in index], indent=1))
    print(len(index), "recordings,", sum(r.split == "dev" for r in index), "dev")


if __name__ == "__main__":
    main()
