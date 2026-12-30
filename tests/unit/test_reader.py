"""The Rust module must give exactly what the Python code gives, also for damaged files."""

from __future__ import annotations

import json
import random
import struct

import pytest

from sentinel.core.database import init_database
from sentinel.modules.detection import log_rules, rulebook
from sentinel.modules.detection.rulebook import RuleBook, RuleSet
from sentinel.modules.detection.sigma import compile_rule
from sentinel.modules.logs import fast
from sentinel.modules.logs.parsers import epoch_timestamp
from sentinel.modules.logs.preset import build_default_registry

needs_rust = pytest.mark.skipif(fast.rust is None, reason="the Rust module is not installed")

EVENT = (
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Sec"/><EventID>4625</EventID>'
    '<TimeCreated SystemTime="2026-01-15T09:00:{:02d}.1234567Z"/><EventRecordID>{}</EventRecordID><Channel>Security</Channel><Computer>pc1</Computer></System>'
    '<EventData><Data Name="TargetUserName">Zoë</Data><Data Name="IpAddress">::ffff:203.0.113.9</Data><Data Name="Cmd">a &amp; b &lt;c&gt; "q"</Data><Data>x</Data></EventData></Event>'
)
HOST = (
    '<host endtime="17684676{:02d}"><address addr="10.0.0.{}" addrtype="ipv4"/><ports><port protocol="tcp" portid="23"><state state="open"/>'
    '<service name="telnet" product="BusyBox telnetd"/></port><port protocol="tcp" portid="80"><state state="closed"/></port></ports></host>'
)
SAMPLES = {
    "auth.log": [f"Jan 15 09:00:{n:02d} web1 sshd[42]: Failed password for invalid user zoë from 203.0.113.{n} port 22 ssh2" for n in range(40)],
    "syslog": [f"<34>1 2026-01-15T09:00:{n:02d}.123+01:00 web1 app 7 ID47 - user=anna did it" for n in range(40)],
    "access.log": [f'203.0.113.{n} - - [15/Jan/2026:09:00:{n:02d} +0100] "GET /a?x={n}%27 HTTP/1.1" 200 5 "-" "curl/8"' for n in range(40)],
    "audit.log": [f'type=USER_LOGIN msg=audit(17684676{n:02d}.123:{n}): pid=1 uid=0 acct="root" exe="/usr/sbin/sshd" addr=203.0.113.9 res=failed' for n in range(40)],
    "u_ex.log": ["#Fields: date time c-ip cs-method cs-uri-stem cs-username sc-status", *(f"2026-01-15 09:00:{n:02d} 203.0.113.9 GET /a - 404" for n in range(40))],
    "a.jsonl": [json.dumps({"time": f"2026-01-15 09:00:{n:02d}", "User": "zoë", "n": n / 7, "http": {"a": [1, None, True]}, "msg": "it's \"so\""}) for n in range(40)],
    "journal.json": [json.dumps({"__REALTIME_TIMESTAMP": str(1768467600000000 + n), "MESSAGE": "session opened for user root", "_PID": "1", "_COMM": "su"}) for n in range(40)],
    "table.csv": ["time,user,message,Extra", *(f'2026-01-15 09:00:{n:02d},anna,"a ""quoted"", text",{n}' for n in range(40))],
    "events.xml": ["<Events>", *(EVENT.format(n, n) for n in range(40)), "</Events>"],
    "scan.xml": ['<?xml version="1.0"?><nmaprun scanner="nmap">', *(HOST.format(n, n) for n in range(40)), "</nmaprun>"],
    "list.json": ["[", *(json.dumps({"time": 1768467600 + n, "message": f"[{n}] }}{{", "src_ip": "::1"}) + "," for n in range(40)), '{"message": "end"}]'],
}
PIECES = [" ", "\t", '"', "'", "\\", "<", "&", "&#65;", "é", "١", "²", "\u200d", "\x1d", "\u2028", "1.2.3.4", "::1", "user=", "2026-02-30T10:00:00", "-0", "1e400",
          "null", "{", "]", ",", "\0", "<!--x-->", "#", "\r", "İ", "1700000000000"]


def read_both(path):
    parser = build_default_registry().detect(path)
    results = []
    for read in (fast.read_rows, lambda *a: fast._slow(*a, None)):
        result = parser.new_result()
        rows = [row for batch in read(parser, path, result) for row in batch]
        if parser.name == "text":
            rows = [(*row[:15], True) for row in rows]
        results.append((rows, result.diagnostics))
    return parser, results


@needs_rust
@pytest.mark.parametrize("name", SAMPLES)
def test_rust_reads_the_same_as_python(name, tmp_path):
    path = tmp_path / name
    path.write_text("\n".join(SAMPLES[name]) + "\n", encoding="utf-8")
    _parser, (rust, python) = read_both(path)
    if name == "events.xml":  # only the space between two events differs in the kept original
        rust, python = (([(*r[:11], r[11].replace("\\n", ""), *r[12:]) for r in rows], notes) for rows, notes in (rust, python))
    assert len(rust[0]) >= 40 and rust == python


@needs_rust
@pytest.mark.parametrize("name", [n for n in SAMPLES if not n.endswith(".xml") and n != "list.json"])
def test_rust_reads_damaged_lines_the_same_as_python(name, tmp_path):
    chance = random.Random(name)
    head, lines = (SAMPLES[name][:1], SAMPLES[name][1:]) if name in ("table.csv", "u_ex.log") else ([], SAMPLES[name])
    damaged = []
    for line in lines * 10:
        for _ in range(chance.choice((0, 1, 1, 2, 5))):
            at = chance.randrange(len(line) + 1)
            line = line[:at] + (chance.choice(PIECES) if chance.random() < 0.6 else "") + line[at + chance.choice((0, 0, 3)):]
        damaged.append(line)
    path = tmp_path / name
    path.write_bytes("\n".join([*head, *damaged]).encode("utf-8", "replace"))
    _parser, (rust, python) = read_both(path)
    assert rust[1] == python[1] and len(rust[0]) == len(python[0])
    for ours, theirs in zip(rust[0], python[0]):
        assert ours == theirs


def _object(kind: int, body: bytes, flags: int = 0) -> bytes:
    data = struct.pack("<BB6xQ", kind, flags, 16 + len(body)) + body
    return data + bytes(-len(data) % 8)


def journal_file(entries: list[dict[str, bytes]]) -> bytes:
    """Write a journal like systemd does, without its hash tables."""
    out = bytearray(240)
    places = []
    for number, fields in enumerate(entries):
        items = b""
        for name, value in fields.items():
            items += struct.pack("<QQ", len(out), 0)
            out += _object(1, bytes(48) + name.encode() + b"=" + value)
        places.append(len(out))
        out += _object(3, struct.pack("<QQQ16sQ", number, (1768467600 + number) * 10**6, number, bytes(16), 0) + items)
    start = len(out)
    out += _object(6, struct.pack(f"<Q{len(places) + 1}Q", 0, *places, 0))
    out[:16] = b"LPKSHHRH" + bytes(8)
    struct.pack_into("<Q", out, 176, start)
    return bytes(out)


@needs_rust
def test_journal_files_open_on_every_system(tmp_path):
    message = b"Failed password for root from 203.0.113.9 port 22 ssh2"
    path = tmp_path / "system.journal"
    whole = journal_file([{"MESSAGE": message, "SYSLOG_IDENTIFIER": b"sshd", "_HOSTNAME": b"web1", "_PID": b"42"}] * 3 + [{"MESSAGE": b"\xff\x01"}])
    path.write_bytes(whole)
    parser = build_default_registry().detect(path)
    result = parser.new_result()
    rows = [row for batch in fast.read_rows(parser, path, result) for row in batch]
    assert len(rows) == 4 and not result.diagnostics
    assert (rows[1][0], rows[1][2], rows[1][6], rows[1][8], rows[1][9]) == ("2026-01-15T09:00:01+00:00", "sshd", "203.0.113.9", "root", "web1")
    chance = random.Random(1)
    for _ in range(300):  # a damaged file must not stop the program
        damaged = bytearray(whole)
        for _ in range(chance.choice((1, 4, 30))):
            damaged[chance.randrange(16, len(damaged))] = chance.randrange(256)
        path.write_bytes(damaged[: chance.choice((len(damaged), chance.randrange(208, len(damaged))))])
        try:
            list(fast.rust.open_journal(path))
        except ValueError:
            pass


def test_absurd_times_do_not_hang():
    assert epoch_timestamp("9" * 400) is None and epoch_timestamp("50000000000") is None


# ---------------------------------------------------------------------- #
# Detection rules
# ---------------------------------------------------------------------- #
def _event(number: int, **values):
    return {
        "id": number, "timestamp": "2026-01-15T09:00:00+00:00", "platform": "windows", "source": "Microsoft-Windows-Sysmon/Operational", "event_type": None,
        "event_id": "11", "source_ip": None, "destination_ip": None, "username": None, "hostname": "pc1", "message": "", "source_specific": "{}",
        "line_number": number, **values,
    }


CONDITIONS = {
    "plain": ({"TargetFilename|endswith": "\\a.TXT"}, "s", r"C:\x\A.txt"),
    "wildcard": ({"TargetFilename": "C:\\q*b?.txt"}, "s", "C:\\q\n\\b1.txt"),
    "list": ({"TargetFilename|contains|all": ["one", "two"]}, "s", "C:\\TWO\\one"),
    "regex": ({"TargetFilename|re": r"[[&]x{,2}\.(?:dat|bin)$"}, "s", "C:\\[xx.dat\n"),
    "lookahead": ({"TargetFilename|re|i": r"^(?!d:).+\.LOG\Z"}, "s", r"c:\y.log"),
    "cased": ({"TargetFilename|contains|cased": "Secret"}, "s", r"C:\Secret"),
    "network": ({"Address|cidr": "10.0.0.0/8"}, "s", "10.1.2.3"),
    "exists": ({"Other|exists": False}, "s", "x"),
    "word": (["needle"], "s", "a NEEDLE here"),
    "not": ({"TargetFilename|contains": "good"}, "not s", "bad"),
    "nested": ({"Hashes|contains": "'sha': 'ab"}, "s", "x"),
}


@pytest.mark.parametrize("name", CONDITIONS)
@pytest.mark.parametrize("python_only", ["", "1"])
def test_sigma_rules_match_with_and_without_rust(name, python_only, monkeypatch):
    monkeypatch.setenv("SENTINEL_PYTHON_READER", python_only)
    selection, condition, value = CONDITIONS[name]
    rule = compile_rule({"title": name, "logsource": {"product": "windows", "category": "file_event"}, "detection": {"s": selection, "condition": condition}})
    fields = {"TargetFilename": value, "Address": value, "Hashes": {"sha": "ab", "n": 1.5, "x": None}}
    rows = [_event(1), _event(2, source_specific=json.dumps(fields)), _event(3, source_specific="{", message="good")]
    found = log_rules.detect_in_events(rows, scope="x", rules=RuleSet(sigma=[rule]))
    lines = {"not": "line:1", "exists": "line:1"}
    assert [f.record_reference for f in found if f.title == name] == [lines.get(name, "line:2")]


def test_a_custom_rule_sees_events_that_nothing_else_matches():
    rule = rulebook.CustomRule("mine", value="harmless", group_by="")
    assert [f.title for f in log_rules.detect_in_events([_event(1, message="quite harmless")], scope="x", rules=RuleSet(custom=[rule]))] == ["mine"]


def test_security_log_registry_changes_are_judged_like_those_of_sysmon():
    fields = {"ObjectName": r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "ObjectValueName": "UseLogonCredential",
              "NewValue": "1", "NewValueType": "%%1876", "ProcessName": r"C:\Windows\regedit.exe"}
    row = _event(1, event_id="4657", source="Security", source_specific=json.dumps(fields))
    finding = next(f for f in log_rules.detect_in_events([row], scope="x") if f.detection_rule == "SEN-L016")
    assert finding.observed_data["registry_key"].startswith("HKLM\\SYSTEM") and finding.observed_data["value"] == "DWORD (0x00000001)"


def _rule(number: str, title: str) -> str:
    return f"title: {title}\nid: {number}\nlogsource:\n  product: windows\ndetection:\n  s:\n    Image: {title}\n  condition: s\n"


def test_rules_with_similar_numbers_are_both_kept(tmp_path):
    db = tmp_path / "r.db"
    init_database(db)
    folder = tmp_path / "rules"
    folder.mkdir()
    (folder / "a.yml").write_text(_rule("12345678-1234-aaaa-0000-000000000001", "one"))
    (folder / "b.yml").write_text(_rule("12345678-1234-bbbb-0000-000000000002", "two"))
    (folder / "big.yml").write_text(_rule("22345678-1234-bbbb-0000-000000000002", "big") + "# " + "x" * (2 << 20))
    for _again in range(2):
        result = RuleBook(db).import_sigma(folder)
        assert result.added == 2 and result.refused == {"the file is too large": 1}
    rules = RuleBook(db).load().sigma
    assert {r.title for r in rules} == {"one", "two"} and len({r.rule_id for r in rules}) == 2


def test_failed_download_changes_no_rules(tmp_path, monkeypatch):
    db = tmp_path / "r.db"
    init_database(db)

    def fetch(url, **_options):
        if "hayabusa" in url:
            raise ValueError("no connection")
        return b"title: x"

    monkeypatch.setattr(rulebook, "fetch", fetch)
    monkeypatch.setattr(RuleBook, "import_sigma", lambda *a, **k: pytest.fail("imported too early"))
    with pytest.raises(ValueError):
        RuleBook(db).download_sigma()
