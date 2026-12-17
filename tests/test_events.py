import io
import json
import tarfile
import zipfile

import pytest

from logavci.events import LogError, event_time, read_events


def test_reads_plain_zip_and_tar_and_skips_macos_files(tmp_path):
    line = json.dumps({"EventID": 1}).encode() + b"\n"
    (tmp_path / "a.json").write_bytes(line * 2)
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as z:
        z.writestr("a.json", line)
        z.writestr("__MACOSX/._a.json", b"\x00\x05\x16")
    with tarfile.open(tmp_path / "a.tar.gz", "w:gz") as t:
        info = tarfile.TarInfo("x/a.json")
        info.size = len(line)
        t.addfile(info, io.BytesIO(line))
    assert [len(list(read_events(tmp_path / n))) for n in ("a.json", "a.zip", "a.tar.gz")] == [
        2,
        1,
        1,
    ]


@pytest.mark.parametrize("content", [b"not json\n", b"[1]\n"])
def test_bad_lines_are_reported(tmp_path, content):
    path = tmp_path / "a.json"
    path.write_bytes(content)
    with pytest.raises(LogError, match="line 1"):
        list(read_events(path))


def test_damaged_archive(tmp_path):
    path = tmp_path / "a.zip"
    path.write_bytes(b"nope")
    with pytest.raises(LogError, match="damaged"):
        list(read_events(path))


def test_time_prefers_the_event_clock():
    event = {"UtcTime": "2020-06-10 02:51:04.728", "@timestamp": "2020-06-10T02:51:05.723Z"}
    assert event_time(event).isoformat() == "2020-06-10T02:51:04.728000+00:00"
    assert event_time({}) is None
