import io
import json
import tarfile
import zipfile

import pytest

from logavci.events import LogError, event_time, flatten, read_events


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


RECORD = {
    "Event": {
        "System": {
            "Provider": {"#attributes": {"Name": "Microsoft-Windows-Eventlog"}},
            "EventID": {"#attributes": {"Qualifiers": 0}, "#text": 1102},
            "TimeCreated": {"#attributes": {"SystemTime": "2020-09-23T16:49:41.5786921Z"}},
            "Channel": "Security",
            "Computer": "PC1",
            "Security": None,
        },
        "UserData": {
            "LogFileCleared": {"#attributes": {"xmlns": "x"}, "SubjectUserName": "Administrator"}
        },
    }
}


def test_evtx_record_gets_the_field_names_rules_use():
    event = flatten(RECORD)
    assert event == {
        "EventID": 1102,
        "Channel": "Security",
        "Computer": "PC1",
        "Provider_Name": "Microsoft-Windows-Eventlog",
        "SourceName": "Microsoft-Windows-Eventlog",
        "TimeCreated": "2020-09-23T16:49:41.5786921Z",
        "SubjectUserName": "Administrator",
    }
    assert event_time(event).year == 2020


def test_event_data_cannot_replace_the_system_fields():
    record = {"Event": {"System": {"EventID": 1}, "EventData": {"EventID": 9, "Image": "a.exe"}}}
    assert flatten(record) == {"EventID": 1, "Image": "a.exe"}


def test_evtx_damaged_records_are_counted_not_hidden(tmp_path, monkeypatch):
    class Parser:
        def __init__(self, source):
            pass

        def records_json(self):
            return self

        steps = [{"data": json.dumps(RECORD)}, RuntimeError("bad chunk"), {"data": "{}"}]

        def __iter__(self):
            return self

        def __next__(self):
            if not self.steps:
                raise StopIteration
            step = self.steps.pop(0)
            if isinstance(step, Exception):
                raise step
            return step

    monkeypatch.setattr("logavci.events.PyEvtxParser", Parser)
    with pytest.warns(UserWarning, match="1 damaged"):
        assert len(list(read_events(tmp_path / "a.evtx"))) == 2


def test_bad_evtx_and_empty_folder_are_errors(tmp_path):
    (tmp_path / "x").mkdir()
    with pytest.raises(LogError, match="no .evtx"):
        list(read_events(tmp_path / "x"))
    (tmp_path / "x" / "a.evtx").write_bytes(b"nope")
    with pytest.raises(LogError, match="EVTX"):
        list(read_events(tmp_path / "x"))
