"""Parses Sigma rules and turns each one into a function over events.

Anything the engine does not support raises SigmaError when the rule is loaded. A rule that is
silently half-understood would look like "no attack found".
"""

import base64
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from logavci.attack import current
from logavci.events import Event

Check = Callable[[Event], bool]
SYSMON = "microsoft-windows-sysmon/operational"
POWERSHELL = "microsoft-windows-powershell/operational"

# logsource category -> (channel, event ids)
CATEGORIES: dict[str, tuple[str, tuple[int, ...]]] = {
    "process_creation": (SYSMON, (1,)),
    "file_change": (SYSMON, (2,)),
    "network_connection": (SYSMON, (3,)),
    "process_termination": (SYSMON, (5,)),
    "driver_load": (SYSMON, (6,)),
    "image_load": (SYSMON, (7,)),
    "create_remote_thread": (SYSMON, (8,)),
    "raw_access_thread": (SYSMON, (9,)),
    "process_access": (SYSMON, (10,)),
    "file_event": (SYSMON, (11,)),
    "registry_add": (SYSMON, (12,)),
    "registry_delete": (SYSMON, (12,)),
    "registry_set": (SYSMON, (13,)),
    "registry_rename": (SYSMON, (14,)),
    "registry_event": (SYSMON, (12, 13, 14)),
    "create_stream_hash": (SYSMON, (15,)),
    "pipe_created": (SYSMON, (17, 18)),
    "wmi_event": (SYSMON, (19, 20, 21)),
    "dns_query": (SYSMON, (22,)),
    "file_delete": (SYSMON, (23, 26)),
    "process_tampering": (SYSMON, (25,)),
    "ps_module": (POWERSHELL, (4103,)),
    "ps_script": (POWERSHELL, (4104,)),
}
SERVICES = {
    "sysmon": SYSMON,
    "security": "security",
    "system": "system",
    "application": "application",
    "powershell": POWERSHELL,
    "powershell-classic": "windows powershell",
    "taskscheduler": "microsoft-windows-taskscheduler/operational",
    "wmi": "microsoft-windows-wmi-activity/operational",
    "windefend": "microsoft-windows-windows defender/operational",
    "bits-client": "microsoft-windows-bits-client/operational",
}


class SigmaError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    level: str
    tags: tuple[str, ...]
    channel: str
    event_ids: tuple[int, ...]  # empty: every event of the channel
    matches: Check
    description: str = ""
    false_positives: tuple[str, ...] = ()

    @property
    def techniques(self) -> tuple[str, ...]:
        """Current ATT&CK technique numbers, for example ``T1003.001``."""
        found = (re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", t.lower()) for t in self.tags)
        return tuple(dict.fromkeys(current(m[1].upper()) for m in found if m))


# --- values ---------------------------------------------------------------------------


def wildcard_regex(value: str) -> str:
    r"""Sigma text: ``*`` and ``?`` are wildcards, ``\*`` and ``\\`` are escapes."""
    out, i = [], 0
    while i < len(value):
        char = value[i]
        if char == "\\" and value[i + 1 : i + 2] in ("*", "?", "\\"):
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        out.append({"*": ".*", "?": "."}.get(char) or re.escape(char))
        i += 1
    return "".join(out)


def _literal(value: str) -> str | None:
    """The text without escapes, or None if it has wildcards."""
    plain = re.sub(r"\\([*?\\])", "", value)
    return None if "*" in plain or "?" in plain else re.sub(r"\\([*?\\])", r"\1", value)


def _windash(value: str) -> list[str]:
    """Windows tools accept several characters as the dash before an option."""
    return [re.sub(r"(?<!\S)[-/](?=\w)", lambda _, d=d: d, value) for d in "-/–—―"]


def _base64_offsets(value: str) -> list[str]:
    """The three ways ``value`` can look inside longer base64 text."""
    raw, out = value.encode(), []
    for offset, start in enumerate((0, 2, 3)):
        text = base64.b64encode(b" " * offset + raw).decode()
        end = {0: None, 1: -3, 2: -2}[(len(raw) + offset) % 3]
        out.append(text[start:end])
    return out


ENCODINGS = {"wide": "utf-16-le", "utf16le": "utf-16-le"}
SHAPES = {"contains": ".*{}.*", "startswith": "{}.*", "endswith": ".*{}"}
COMPARE = {
    "gt": lambda a, b: a > b,
    "gte": lambda a, b: a >= b,
    "lt": lambda a, b: a < b,
    "lte": lambda a, b: a <= b,
}


def _number(value: object) -> float | None:
    try:
        return float(str(value))
    except ValueError:
        return None


def _in_network(value: str, network) -> bool:
    try:
        return ipaddress.ip_address(value) in network
    except ValueError:
        return False


def _plain_test(texts: list[str], mods: list[str]) -> Callable[[str], bool]:
    """String methods instead of a regular expression: several times faster on real logs."""
    if "contains" in mods:
        return lambda text: any(t in text.lower() for t in texts)
    if "startswith" in mods:
        return lambda text: text.lower().startswith(tuple(texts))
    if "endswith" in mods:
        return lambda text: text.lower().endswith(tuple(texts))
    return lambda text: text.lower() in texts


def _value_test(value: object, mods: list[str]) -> Callable[[str], bool]:
    """A test for one value; it receives the event field as text."""
    if "re" in mods:
        flags = re.I if "i" in mods else 0
        flags |= re.M if "m" in mods else 0
        flags |= re.S if "s" in mods else 0
        try:
            return lambda text, rx=re.compile(str(value), flags): rx.search(text) is not None
        except re.error as error:
            raise SigmaError(f"bad regular expression: {error}") from error
    if "cidr" in mods:
        network = ipaddress.ip_network(str(value), strict=False)
        return lambda text: _in_network(text, network)
    for name, compare in COMPARE.items():
        if name in mods:
            limit = _number(value)
            if limit is None:
                raise SigmaError(f"{name} needs a number")
            return lambda text: (n := _number(text)) is not None and compare(n, limit)

    texts = [str(value)]
    if "windash" in mods:
        texts = [t for text in texts for t in _windash(text)]
    encoding = next((ENCODINGS[m] for m in mods if m in ENCODINGS), None)
    if "base64offset" in mods or "base64" in mods:
        if encoding:
            texts = [t.encode(encoding).decode("latin-1") for t in texts]
        if "base64offset" in mods:
            texts = [t for text in texts for t in _base64_offsets(text)]
        else:
            texts = [base64.b64encode(t.encode("latin-1")).decode() for t in texts]
    elif encoding:
        raise SigmaError("wide needs base64 or base64offset")
    literals = [_literal(t) for t in texts]
    if "cased" not in mods and None not in literals:
        return _plain_test([t.lower() for t in literals], mods)
    shape = next((SHAPES[m] for m in mods if m in SHAPES), "{}")
    pattern = "|".join(shape.format(wildcard_regex(t)) for t in dict.fromkeys(texts))
    rx = re.compile(pattern, re.S | (0 if "cased" in mods else re.I))
    return lambda text: rx.fullmatch(text) is not None


KNOWN = {
    *SHAPES, *COMPARE, *ENCODINGS, "all", "re", "i", "m", "s", "cidr", "cased", "windash",
    "base64", "base64offset", "exists", "fieldref",
}  # fmt: skip


def _field_check(key: str, wanted: object) -> Check:
    field, *mods = key.split("|")
    if unknown := set(mods) - KNOWN:
        raise SigmaError(f"unsupported modifier: {', '.join(sorted(unknown))}")
    values = wanted if isinstance(wanted, list) else [wanted]
    if not values:
        raise SigmaError(f"{field} has an empty list")
    if any(isinstance(v, (dict, list)) for v in values):
        raise SigmaError(f"{field} has a nested value")
    if "exists" in mods:
        return lambda event: (event.get(field) is not None) == bool(values[0])
    if "fieldref" in mods:
        shape = next((SHAPES[m] for m in mods if m in SHAPES), "{}")

        def same(event: Event) -> bool:
            left = event.get(field)
            others = (event.get(str(v)) for v in values)
            return left is not None and any(
                re.fullmatch(shape.format(re.escape(str(o))), str(left), re.I | re.S) is not None
                for o in others
                if o is not None
            )

        return same

    has_null = any(v is None for v in values)
    tests = [_value_test(v, mods) for v in values if v is not None]
    combine = all if "all" in mods else any

    @lru_cache(maxsize=2048)  # logs repeat the same paths and names thousands of times
    def test_all(text: str) -> bool:
        return combine(test(text) for test in tests)

    def check(event: Event) -> bool:
        actual = event.get(field)
        if actual is None:
            return has_null
        if not tests:
            return False
        if isinstance(actual, list):
            return combine(any(test(str(item)) for item in actual) for test in tests)
        return test_all(str(actual))

    return check


def _keyword_check(words: list, require_all: bool = False) -> Check:
    tests = [_value_test(word, ["contains"]) for word in words]
    combine = all if require_all else any

    def check(event: Event) -> bool:
        texts = [str(v) for v in event.values() if v is not None]
        return combine(any(test(text) for text in texts) for test in tests)

    return check


def _selection(body: object) -> Check:
    """A mapping needs every field; a list needs any of its items."""
    if isinstance(body, dict) and body:
        checks = [
            _keyword_check(v if isinstance(v, list) else [v], require_all=True)
            if k == "|all"
            else _field_check(str(k), v)
            for k, v in body.items()
        ]
        return lambda event: all(check(event) for check in checks)
    if isinstance(body, list) and body:
        if all(isinstance(item, dict) for item in body):
            parts = [_selection(item) for item in body]
            return lambda event: any(part(event) for part in parts)
        if not any(isinstance(item, (dict, list)) for item in body):
            return _keyword_check(body)
    if isinstance(body, (str, int)):
        return _keyword_check([body])
    raise SigmaError("unsupported selection")


# --- condition ------------------------------------------------------------------------


class _Condition:
    """Recursive descent: or < and < not < ( ... ) | name | 1 of x* | all of them."""

    def __init__(self, text: str, selections: dict[str, Check]) -> None:
        self.tokens = re.findall(r"[()]|[^\s()]+", text)
        self.selections = selections
        self.at = 0

    def _peek(self) -> str:
        return self.tokens[self.at] if self.at < len(self.tokens) else ""

    def _next(self) -> str:
        token = self._peek()
        self.at += 1
        return token

    def parse(self) -> Check:
        result = self._or()
        if self._peek():
            raise SigmaError(f"unexpected '{self._peek()}' in the condition")
        return result

    def _or(self) -> Check:
        parts = [self._and()]
        while self._peek().lower() == "or":
            self._next()
            parts.append(self._and())
        return parts[0] if len(parts) == 1 else lambda e: any(p(e) for p in parts)

    def _and(self) -> Check:
        parts = [self._not()]
        while self._peek().lower() == "and":
            self._next()
            parts.append(self._not())
        return parts[0] if len(parts) == 1 else lambda e: all(p(e) for p in parts)

    def _not(self) -> Check:
        if self._peek().lower() == "not":
            self._next()
            inner = self._not()
            return lambda e: not inner(e)
        return self._atom()

    def _atom(self) -> Check:
        token = self._next()
        if token == "(":
            inner = self._or()
            if self._next() != ")":
                raise SigmaError("missing ')' in the condition")
            return inner
        if token.lower() in ("1", "any", "all") and self._peek().lower() == "of":
            self._next()
            name = self._next()
            pattern = "[^_].*" if name == "them" else re.escape(name).replace(r"\*", ".*")
            chosen = [c for n, c in self.selections.items() if re.fullmatch(pattern, n)]
            if not chosen:
                raise SigmaError(f"no selection matches '{name}'")
            combine = all if token.lower() == "all" else any
            return lambda e: combine(c(e) for c in chosen)
        if token not in self.selections:
            raise SigmaError(f"unknown selection '{token}'")
        return self.selections[token]


# --- rules ----------------------------------------------------------------------------


def _logsource(source: dict) -> tuple[str, tuple[int, ...]]:
    category, service = source.get("category"), source.get("service")
    if source.get("product") not in (None, "windows"):
        raise SigmaError(f"unsupported product: {source['product']}")
    if category in CATEGORIES:
        return CATEGORIES[category]
    if category is None and service in SERVICES:
        return SERVICES[service], ()
    raise SigmaError(f"unsupported log source: {category or service}")


def parse_rule(data: dict) -> Rule:
    try:
        channel, event_ids = _logsource(data["logsource"])
        detection = dict(data["detection"])
        condition = detection.pop("condition")
    except (KeyError, TypeError) as error:
        raise SigmaError(f"missing part: {error}") from error
    if "timeframe" in detection:
        raise SigmaError("timeframe belongs in a correlation rule")
    if isinstance(condition, list):
        condition = " or ".join(f"({c})" for c in condition)
    selections = {str(name): _selection(body) for name, body in detection.items()}
    return Rule(
        id=str(data.get("id") or data.get("name") or data.get("title")),
        title=str(data.get("title", "")),
        level=str(data.get("level", "medium")),
        tags=tuple(str(t) for t in data.get("tags") or ()),
        channel=channel,
        event_ids=event_ids,
        matches=_Condition(str(condition), selections).parse(),
        description=str(data.get("description") or "").strip(),
        false_positives=tuple(str(f) for f in data.get("falsepositives") or ()),
    )


def load_rules(folder: Path) -> tuple[list[Rule], list[tuple[Path, str]]]:
    """The rules under ``folder``, and the files that could not be loaded with the reason."""
    rules, failed = [], []
    for path in sorted(folder.rglob("*.yml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "detection" in data:
                rules.append(parse_rule(data))
        except (SigmaError, yaml.YAMLError, ValueError) as error:
            failed.append((path, str(error).splitlines()[0]))
    return rules, failed


class Engine:
    """Sends each event only to the rules written for its channel and event id."""

    def __init__(self, rules: list[Rule]) -> None:
        self._by_source: dict[tuple[str, str | None], list[Rule]] = {}
        for rule in rules:
            for event_id in [str(i) for i in rule.event_ids] or [None]:
                self._by_source.setdefault((rule.channel, event_id), []).append(rule)

    def match(self, event: Event) -> list[Rule]:
        channel = str(event.get("Channel") or "").lower()
        event_id = str(event.get("EventID"))
        rules = self._by_source.get((channel, event_id), [])
        rules = rules + self._by_source.get((channel, None), [])
        return [rule for rule in rules if rule.matches(event)]
