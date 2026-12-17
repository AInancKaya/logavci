"""Streams events from JSON and EVTX logs. Archives are untrusted: never extracted."""

import io
import json
import tarfile
import warnings
import zipfile
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path

from evtx import PyEvtxParser

MAX_BYTES = 2_000_000_000  # uncompressed, per archive: stops decompression bombs
MAX_LINE = 5_000_000
Event = dict[str, object]


class LogError(ValueError):
    pass


def _is_log(name: str, endings: tuple[str, ...] = (".json", ".log", ".evtx")) -> bool:
    """macOS adds ``._name.json`` files to archives; they are not logs."""
    base = name.rsplit("/", 1)[-1].lower()
    return base.endswith(endings) and not base.startswith("._")


def _plain(value: object) -> object:
    """XML as JSON: an element with attributes keeps its text under ``#text``."""
    return value.get("#text") if isinstance(value, dict) else value


def flatten(record: dict) -> Event:
    """Give an EVTX record the flat field names that Sigma rules use."""
    root = record.get("Event") or {}
    system = root.get("System") or {}
    attributes = {k: v.get("#attributes") or {} for k, v in system.items() if isinstance(v, dict)}
    provider = attributes.get("Provider", {}).get("Name")
    event: Event = {
        "EventID": _plain(system.get("EventID")),
        "Channel": system.get("Channel"),
        "Computer": system.get("Computer"),
        "Provider_Name": provider,
        "SourceName": provider,
        "TimeCreated": attributes.get("TimeCreated", {}).get("SystemTime"),
        "UserID": attributes.get("Security", {}).get("UserID"),
    }
    # UserData wraps its fields in one more element, named after the event.
    inner = next((v for v in (root.get("UserData") or {}).values() if isinstance(v, dict)), {})
    for name, value in {**(root.get("EventData") or {}), **inner}.items():
        if not name.startswith("#"):
            event.setdefault(name, _plain(value))
    return {k: v for k, v in event.items() if v is not None}


def _evtx(source: str | io.BytesIO, name: str) -> Iterator[Event]:
    """Damaged records are common in files taken from a running computer: skip and count them."""
    good = damaged = 0
    try:
        records = iter(PyEvtxParser(source).records_json())
    except (RuntimeError, OSError, ValueError) as error:
        raise LogError(f"not a readable EVTX file: {name}") from error
    while True:
        try:
            record = next(records)
        except StopIteration:
            break
        except (RuntimeError, OSError, ValueError):
            damaged += 1
            continue
        good += 1
        yield flatten(json.loads(record["data"]))
    if damaged and not good:
        raise LogError(f"no readable record in {name}")
    if damaged:
        warnings.warn(f"{name}: {damaged} damaged records were skipped", stacklevel=2)


def _lines(stream) -> Iterator[bytes]:
    read = 0
    while line := stream.readline(MAX_LINE + 1):
        read += len(line)
        if read > MAX_BYTES:
            raise LogError("the log is larger than the 2 GB limit")
        if len(line) > MAX_LINE:
            raise LogError("a log line is longer than 5 MB")
        yield line


def _parse(lines: Iterable[bytes]) -> Iterator[Event]:
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except ValueError as error:
            raise LogError(f"line {number} is not JSON") from error
        if not isinstance(event, dict):
            raise LogError(f"line {number} is not a JSON object")
        yield event


def _member(stream, name: str) -> Iterator[Event]:
    if not name.lower().endswith(".evtx"):
        yield from _parse(_lines(stream))
        return
    content = stream.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise LogError("the log is larger than the 2 GB limit")
    yield from _evtx(io.BytesIO(content), name)


def read_events(path: Path) -> Iterator[Event]:
    """Events of a ``.evtx``/``.json``/``.log`` file, or of every log in an archive or folder."""
    name = path.name.lower()
    if path.is_dir():
        logs = [p for p in sorted(path.rglob("*")) if p.is_file() and _is_log(p.name)]
        if not logs:
            raise LogError(f"no .evtx, .json or .log file in {path}")
        for log in logs:
            yield from read_events(log)
        return
    try:
        if name.endswith(".evtx"):
            yield from _evtx(str(path), path.name)
        elif name.endswith(".zip"):
            with zipfile.ZipFile(path) as archive:
                for member in archive.infolist():
                    if _is_log(member.filename):
                        with archive.open(member) as stream:
                            yield from _member(stream, member.filename)
        elif name.endswith((".tar.gz", ".tgz")):
            with tarfile.open(path, "r:gz") as archive:
                for member in archive:
                    if member.isfile() and _is_log(member.name):
                        yield from _member(archive.extractfile(member), member.name)
        else:
            with path.open("rb") as stream:
                yield from _parse(_lines(stream))
    except (zipfile.BadZipFile, tarfile.TarError, EOFError) as error:
        raise LogError(f"damaged archive: {path.name}") from error


def event_time(event: Event) -> datetime | None:
    """When it happened (UTC): the event's own clock first, the collector's clock last."""
    for field in ("UtcTime", "EventTime", "@timestamp", "TimeCreated"):
        value = str(event.get(field) or "").replace("Z", "+00:00")
        try:
            time = datetime.fromisoformat(value)
        except ValueError:
            continue
        return time if time.tzinfo else time.replace(tzinfo=UTC)
    return None


def event_host(event: Event) -> str:
    return str(event.get("Hostname") or event.get("Computer") or event.get("host") or "?").lower()
