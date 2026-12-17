"""Streams events from JSON logs. Archives are untrusted: read in memory, never extracted."""

import json
import tarfile
import zipfile
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path

MAX_BYTES = 2_000_000_000  # uncompressed, per archive: stops decompression bombs
MAX_LINE = 5_000_000
Event = dict[str, object]


class LogError(ValueError):
    pass


def _is_log(name: str) -> bool:
    """macOS adds ``._name.json`` files to archives; they are not logs."""
    base = name.rsplit("/", 1)[-1].lower()
    return base.endswith((".json", ".log")) and not base.startswith("._")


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


def read_events(path: Path) -> Iterator[Event]:
    """Events of a ``.json``/``.log`` file, or of every JSON file in a ``.zip`` or ``.tar.gz``."""
    name = path.name.lower()
    try:
        if name.endswith(".zip"):
            with zipfile.ZipFile(path) as archive:
                for member in archive.infolist():
                    if _is_log(member.filename):
                        with archive.open(member) as stream:
                            yield from _parse(_lines(stream))
        elif name.endswith((".tar.gz", ".tgz")):
            with tarfile.open(path, "r:gz") as archive:
                for member in archive:
                    if member.isfile() and _is_log(member.name):
                        yield from _parse(_lines(archive.extractfile(member)))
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
