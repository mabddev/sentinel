"""Threat lists, online lookups, and live monitoring.  No test uses the network."""

from __future__ import annotations

import json
import os
import subprocess
from unittest.mock import patch

import pytest

from sentinel.core.database import init_database
from sentinel.modules.detection import DetectionService
from sentinel.modules.detection.monitor import LogTail, Watch, WindowsLogTail
from sentinel.modules.intelligence import feeds, lookup
from sentinel.modules.intelligence.feeds import FeedService
from sentinel.modules.intelligence.lookup import look_up
from sentinel.modules.intelligence.web import WebError, fetch
from sentinel.modules.logs.importer import LogImporter
from sentinel.modules.logs.preset import build_default_registry

TOR = {"relays": [
    {"nickname": "exit1", "or_addresses": ["185.220.101.1:443", "[2001:db8::1]:443"], "exit_addresses": ["185.220.101.9"], "flags": ["Exit"]},
    {"nickname": "guard1", "or_addresses": ["185.220.102.1:443"], "flags": ["Guard"]},
]}


def fake_fetch(url: str, **_kwargs) -> bytes:
    if "onionoo" in url:
        return json.dumps(TOR).encode()
    if "spamhaus" in url:
        return b'{"cidr":"45.9.20.0/24","sblid":"SBL1"}\n{"type":"metadata"}\nnot json\n'
    if "feodo" in url:
        return b'# note\n"first_seen_utc","dst_ip","dst_port"\n"2026-01-01","45.77.1.1","443"\n'
    if "cins" in url:
        raise WebError("no connection")
    return b"# list\n45.33.32.156\n10.0.0.1\n0.0.0.0/0\nrubbish\n"


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "s.db"
    init_database(path)
    return path


@pytest.fixture
def lists(db):
    with patch.object(feeds, "fetch", fake_fetch):
        yield FeedService(db)


def test_lists_are_stored_replaced_and_failures_reported(lists, db):
    status = {s.name: s for s in lists.update()}
    assert {n: s.entries for n, s in status.items()} == {
        "Tor Project": 4, "Spamhaus DROP": 1, "Feodo Tracker": 1, "Emerging Threats": 1, "CINS Army": 0, "blocklist.de": 1,
    }
    assert status["CINS Army"].error == "no connection" and not status["Tor Project"].is_old
    again = {s.name: s.entries for s in lists.update()}
    assert again["Tor Project"] == 4  # replaced, not added to
    with patch.object(feeds, "fetch", side_effect=AssertionError("must not download")), pytest.raises(AssertionError):
        lists.update()
    with patch.object(feeds, "fetch", side_effect=WebError("down")):
        assert {s.name: s.entries for s in lists.update()}["Tor Project"] == 4  # the old copy is kept


def test_tor_and_listed_addresses_become_findings(lists, db, tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Jan  1 00:00:00 h sshd[1]: Accepted password for bob from 185.220.101.9 port 1 ssh2\n"
        "Jan  1 00:00:01 h sshd[1]: Connection from 45.9.20.7 port 2\n"
        "Jan  1 00:00:02 h sshd[1]: Connection from 185.220.102.1 port 2\n", encoding="utf-8",
    )
    LogImporter(build_default_registry(), db).import_file(log)
    service = DetectionService(db)
    assert service.scan_all() == []
    lists.update()
    assert len(service.scan_known_addresses()) == 2  # the guard relay cannot be a source of connections
    titles = {f["title"] for f in service.list_findings()}
    assert titles == {
        "Activity through the Tor network: 185.220.101.9", "Activity from an address on Spamhaus DROP: 45.9.20.7",
    }
    service.scan_all()
    assert len(service.list_findings()) == 2


def fake_json(url: str, **_kwargs):
    if "ipwho.is" in url:
        return {"success": True, "country": "Germany", "city": "Berlin", "connection": {"asn": 1, "org": "Example"}}
    if "isc.sans" in url:
        return {"ip": {"attacks": 40, "maxdate": "2026-01-01", "asabusecontact": "abuse@example.com"}}
    if "hashlookup" in url or "internetdb" in url:
        raise WebError("nothing is known about it")
    raise WebError("no connection")


def test_lookup(lists, db):
    lists.update()
    with patch.object(lookup, "fetch_json", fake_json):
        report = look_up(" hxxp://185[.]220[.]101[.]9/x ", db)
        assert (report.kind, report.severity, report.verdict) == ("address", "medium", "Tor exit relay")
        assert dict(report.facts)["Location"] == "Berlin, Germany" and not report.problems
        assert look_up("45.77.1.1", db).severity == "critical"
        assert "not in the list" in look_up("a" * 64, db).facts[0][1]
        with patch.object(lookup.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("45.9.20.7", 0))]):
            report = look_up("bad.example.com", db)
        assert report.severity == "high" and "rdap.org: no connection" in report.problems
    with patch.object(lookup, "fetch_json", side_effect=AssertionError("nothing may be sent")):
        assert "Private" in look_up("10.0.0.5", db).verdict
        assert "Not an IP" in look_up("hello world", db).verdict
    with pytest.raises(WebError):
        fetch("http://example.com")


def test_live_log_file(db, tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("Jan  1 00:00:00 h sshd[1]: Failed password for old from 192.0.2.1 port 1 ssh2\n" * 20, encoding="utf-8")
    service = DetectionService(db)
    watch = Watch(LogTail(path), service)
    assert watch.poll().events == 0  # only new lines count
    bad = "Jan  1 00:01:{:02d} h sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n"
    with path.open("a", encoding="utf-8", newline="") as f:
        f.write("".join(bad.format(i) for i in range(5)) + "Jan  1 00:01:06 h ss")
    result = watch.poll()
    assert (result.events, result.alerts) == (5, [])
    with path.open("a", encoding="utf-8", newline="") as f:
        f.write("hd[1]: x\n" + "".join(bad.format(i) for i in range(10, 20)))
    alerts = watch.poll().alerts
    assert [a.title for a in alerts] == ["Password brute force from 203.0.113.9"]
    with path.open("a", encoding="utf-8") as f:
        f.write(bad.format(30))
    assert watch.poll().alerts == []  # the same attack is reported once
    [stored] = service.list_findings()
    assert stored["observed_data"]["failed_logins"] == 16 and "(live " in stored["source_file"]
    path.write_text("Jan  1 00:05:00 h bash[1]: root ran: history -c\n", encoding="utf-8")  # emptied and started again
    assert [a.title for a in watch.poll().alerts] == ["Shell history erased"]
    service.scan_all()
    assert len(service.list_findings()) == 2


def test_files_that_cannot_be_watched(tmp_path):
    path = tmp_path / "a.csv"
    path.write_text("timestamp,message\n2026-01-01,hello\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Import it instead"):
        LogTail(path)


def test_windows_log_is_read_from_the_last_record():
    event = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="P"/><EventID>{}</EventID>'
        "<EventRecordID>{}</EventRecordID><Channel>Security</Channel></System><EventData><Data Name='x'>a&#x1;b</Data></EventData></Event>"
    )
    records = {5: "4624"}

    def run(command, **_kwargs):
        query = next((c for c in command if c.startswith("/q:")), "")
        after = int(query.split(">")[1].split(")")[0]) if query else max(records) - 1
        body = "".join(event.format(e, n) for n, e in records.items() if n > after)
        return subprocess.CompletedProcess(command, 0, f"<Events>{body}</Events>".encode("utf-16"), b"")

    with patch("sentinel.modules.detection.monitor.subprocess.run", run):
        tail = WindowsLogTail("Security")
        assert tail.read() == []
        records[6] = "1102"
        assert [e.event_id for e in tail.read()] == ["1102"] and tail.read() == []
        records.clear()
        records[1] = "1102"  # cleared: numbering starts again
        assert [e.record_offset for e in tail.read()] == [1]
    denied = subprocess.CompletedProcess([], 5, b"", b"")
    with patch("sentinel.modules.detection.monitor.subprocess.run", return_value=denied), pytest.raises(PermissionError, match="administrator"):
        WindowsLogTail("Security")


@pytest.mark.skipif(os.name != "nt", reason="needs Windows")
def test_real_windows_system_log():
    assert WindowsLogTail("System")._query("/c:3", "/rd:true")[0].source == "System"


def test_monitor_page(qtbot, db, tmp_path):
    from sentinel.gui.monitor_panel import MonitorPanel

    path = tmp_path / "app.log"
    path.write_text("hello\n", encoding="utf-8")
    panel = MonitorPanel(DetectionService(db))
    qtbot.addWidget(panel)
    raised: list = []
    panel.alerts_raised.connect(raised.extend)
    panel.watch(str(path))
    panel.watch(str(tmp_path / "missing.log"))
    qtbot.waitUntil(lambda: panel._rows[0].watch is not None and panel._rows[1].job_id is None, timeout=5000)
    assert "app.log" in panel.current_task and "could not be opened" in panel.banner.text()
    with path.open("a", encoding="utf-8") as f:
        f.write("cmd: mimikatz sekurlsa\n")
    panel.poll()
    qtbot.waitUntil(lambda: panel.alerts_table.rowCount() == 1, timeout=5000)
    assert raised[0].severity == "critical"
    panel.stop_all()
    assert panel.current_task == "" and not panel._timer.isActive()
