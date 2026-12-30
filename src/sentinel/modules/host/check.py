"""The one-click check: a snapshot, probable malware, and the logs of the last days, all scanned at once."""

from __future__ import annotations

import glob
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger
from sentinel.modules.detection.monitor import SYSTEM_LOGS, WINDOWS_LOGS
from sentinel.modules.detection.service import DetectionService
from sentinel.modules.host import malware
from sentinel.modules.host.collect import describe, take_snapshot
from sentinel.modules.logs.importer import LogImporter
from sentinel.modules.logs.parsers.journal import JOURNALCTL
from sentinel.modules.logs.preset import build_default_registry

log = get_logger(__name__)

DAYS = 7
RECENT_FILES, RECENT_BYTES = 2000, 50 * 1024 * 1024  # so that a check stays quick
MAX_LOG = 300 * 1024 * 1024
CLEAN = "clean.json"
_WEB_LOGS = (
    "/var/log/apache2/*access*.log*", "/var/log/apache2/*error*.log*", "/var/log/httpd/*access_log*", "/var/log/httpd/*error_log*", "/var/log/nginx/*.log*",
    "/var/log/lighttpd/*.log*", "/var/log/caddy/*.log*", "/opt/lampp/logs/*_log", "/var/log/tomcat*/*access*",
    r"C:\inetpub\logs\LogFiles\*\*.log", r"C:\xampp\apache\logs\*.log", r"C:\Apache24\logs\*.log", r"C:\nginx\logs\*.log", r"C:\wamp64\logs\*.log",
)
Cancel = Optional[Callable[[], bool]]


@dataclass
class CheckResult:
    """What a check looked at and found."""

    snapshot: Optional[Path] = None
    files: list[str] = field(default_factory=list)
    events: int = 0
    items: int = 0
    findings: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    compared: bool = False

    @property
    def serious(self) -> int:
        counts = Counter(f["severity"] for f in self.findings if f.get("status") != "dismissed")
        return counts["critical"] + counts["high"]

    def summary(self) -> str:
        verdict = f"{self.serious} serious finding(s) to look at." if self.serious else "Nothing serious found."
        return f"{verdict} {self.checked()}"

    def checked(self) -> str:
        return f"Checked {self.items:,} programs, settings, and connections, and {self.events:,} events from {len(self.files)} log(s)."


def _windows_logs(folder: Path, notes: list[str]) -> Iterator[Path]:
    refused = []
    for channel in WINDOWS_LOGS:
        name = channel.replace("Microsoft-Windows-", "").replace("/Operational", "").replace("/", " ")
        target = folder / f"{name}.evtx"
        recent = f"*[System[TimeCreated[timediff(@SystemTime) <= {DAYS * 86_400_000}]]]"
        try:
            done = subprocess.run(["wevtutil", "epl", channel, str(target), f"/q:{recent}", "/ow:true"], capture_output=True, timeout=180,
                                  stdin=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (OSError, subprocess.TimeoutExpired):
            continue
        if done.returncode == 0 and target.is_file():
            yield target
        elif done.returncode == 5:
            refused.append(name)
    if refused:
        notes.append(f"Not read: {', '.join(refused)}. Start SENTINEL with 'Run as administrator' to include logins and accounts.")


def _copied_logs(folder: Path, notes: list[str]) -> Iterator[Path]:
    """Copy log files, so that the evidence does not change while the originals grow."""
    known = [] if sys.platform == "win32" else list(SYSTEM_LOGS)
    known += [p for name in known for end in (".*", "-*") for p in sorted(glob.glob(name + end))]  # rotated ones hold the days before
    paths = dict.fromkeys([*known, *(p for pattern in _WEB_LOGS for p in sorted(glob.glob(pattern)))])
    refused, oldest = [], time.time() - DAYS * 86400
    for name in paths:
        path = Path(name)
        try:
            if not path.is_file() or not path.stat().st_size or path.stat().st_mtime < oldest:
                continue
            if path.stat().st_size > MAX_LOG:
                notes.append(f"Not read: {name} is very large. Open it yourself if you need it.")
                continue
            short = re.sub(r"[^\w.-]+", "_", name.strip("/"))[-60:]  # long paths do not work on Windows
            target = folder / (f"{len(list(folder.iterdir()))} {short}" if (folder / short).exists() else short)
            shutil.copyfile(path, target)
            yield target
        except OSError:
            refused.append(name)
    if refused:
        notes.append(f"Not read: {', '.join(refused)}. Start SENTINEL with sudo, or join the group that may read logs, to include them.")
    if sys.platform.startswith("linux") and shutil.which("journalctl") and not any((folder / f).exists() for f in ("var_log_auth.log", "var_log_secure")):
        target = folder / "journal.json"
        try:
            with target.open("wb") as file:
                subprocess.run([*JOURNALCTL, f"--since=-{DAYS}days"], stdout=file, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=300)
        except (OSError, subprocess.TimeoutExpired):
            notes.append("The systemd journal could not be read completely.")
        if target.is_file() and target.stat().st_size:
            yield target


def _program_of(command: str) -> str:
    """Return the program at the start of a command."""
    command = os.path.expandvars(command.strip())
    if quoted := re.match(r'"([^"]+)"', command):
        return quoted[1]
    match = re.match(r".+?\.(?:exe|com|bat|cmd|ps1|vbs)\b", command, re.IGNORECASE) or re.match(r"\S+", command)
    return match[0] if match else ""


def _suspects(items: list[dict], cancel: Cancel) -> Iterator[Path]:
    """Yield the files worth checking for malware: what runs, what starts by itself, and recent downloads."""
    windows = (os.environ.get("SystemRoot") or r"C:\Windows").lower() + "\\"
    protected = (windows, windows[:3] + "program files")  # only an administrator can write there
    for item in items:
        name = {"program": item.get("path") or "", "autostart": _program_of(item.get("command") or "")}.get(item["kind"], "")
        if name and item.get("signature") != "Valid" and not name.lower().startswith(protected) and os.path.isabs(name) and os.path.isfile(name):
            yield Path(name)
    folders = [Path.home() / "Downloads", Path(tempfile.gettempdir())]
    if sys.platform != "win32":
        folders += [Path("/tmp"), Path("/var/tmp"), Path("/dev/shm")]
    recent = sorted(malware.candidates(dict.fromkeys(folders), days=30, largest=RECENT_BYTES, cancel=cancel), key=_age)
    yield from recent[:RECENT_FILES]


def _age(path: Path) -> float:
    try:
        return -path.stat().st_mtime
    except OSError:
        return 0.0


def _own_folders(checks: Path) -> Iterator[Path]:
    """Yield the folders of earlier checks, and never one that somebody else put there."""
    for folder in checks.glob("20*/"):
        snapshot = next(folder.glob("* snapshot.json"), None)
        if snapshot is None or folder.is_symlink() or not re.fullmatch(r"\d{4}-\d\d-\d\d \d\d\.\d\d\.\d\d", folder.name):
            continue
        with snapshot.open("rb") as file:
            if file.read(40).startswith(b'{"format": "sentinel-snapshot-'):
                yield folder


def _same(finding: dict[str, Any]) -> tuple:
    return finding["detection_rule"], finding["title"], json.dumps(finding["observed_data"], sort_keys=True)


def _forget_old(service: DetectionService, checks: Path, result: CheckResult) -> None:
    """Replace earlier checks.  What the user decided about a finding is kept, also when this check found it again."""
    new = {_same(f): f for f in result.findings}
    folders = [f for f in _own_folders(checks) if result.snapshot is None or f != result.snapshot.parent]
    places = {str(f.resolve()) for f in folders}
    for old in service.list_findings():
        again = new.get(_same(old))
        if str(Path(old["source_file"] or "").parent) not in places or again is None or (old["status"] == "new" and not old["note"]):
            continue
        with get_connection(service.db_path) as conn:
            conn.execute("UPDATE findings SET status = ?, note = ? WHERE finding_id = ?", (old["status"], old["note"], again["finding_id"]))
            conn.execute("DELETE FROM findings WHERE finding_id = ?", (old["finding_id"],))
        again.update(status=old["status"], note=old["note"])
    for folder in folders:
        prefix = str(folder.resolve()) + os.sep
        with get_connection(service.db_path) as conn:
            kept = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE substr(source_file, 1, ?) = ? AND (status = 'confirmed' OR note != '')", (len(prefix), prefix)
            ).fetchone()[0]
        if not kept:
            service.remove_evidence_under(folder.resolve())
            shutil.rmtree(folder, ignore_errors=True)


def _new_folder(checks: Path) -> Path:
    folder = checks / f"{datetime.now():%Y-%m-%d %H.%M.%S}"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _load(result: CheckResult, service: DetectionService, paths: list[Path], cancel: Cancel) -> None:
    importer, wanted = LogImporter(build_default_registry(), service.db_path), set()
    for path in paths:
        if cancel and cancel():
            break
        try:
            evidence = importer.import_file(path, cancel=cancel)
        except (OSError, ValueError) as exc:  # one odd file must not stop the check
            log.warning("Check: %s was not read: %s", path.name, exc)
            result.notes.append(f"Not read: {path.name}. Its content could not be understood.")
            continue
        service.scan_logs(evidence.id, cancel=cancel)
        wanted.add(str(path.resolve()))
        if path != result.snapshot:
            result.files.append(path.name)
            result.events += evidence.record_count
    result.findings = [f for f in service.list_findings() if f["source_file"] in wanted]


def check_computer(service: DetectionService, checks: Path, *, online: bool = True, cancel: Cancel = None) -> CheckResult:
    """Look at this computer and store what was seen as evidence.  Nothing on the computer is changed."""
    checks = Path(checks)
    try:
        clean = json.loads((checks / CLEAN).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        clean = None
    snapshot = take_snapshot(clean, cancel=cancel)
    count = len(snapshot["items"])
    snapshot["items"] += malware.scan(_suspects(snapshot["items"], cancel), malware.listed_hashes(service.db_path), online=online, cancel=cancel, notes=snapshot["notes"])
    result = CheckResult(items=count, notes=list(snapshot["notes"]), compared=bool(clean))
    if cancel and cancel():
        return result
    folder = _new_folder(checks)
    computer = re.sub(r"[^A-Za-z0-9_-]+", "_", snapshot["computer"]) or "computer"
    result.snapshot = folder / f"{computer} snapshot.json"
    try:
        _write(result.snapshot, snapshot)
        logs = [*(_windows_logs(folder, result.notes) if sys.platform == "win32" else ()), *_copied_logs(folder, result.notes)]
        _load(result, service, [result.snapshot, *logs], cancel)
        if not (cancel and cancel()):
            _forget_old(service, checks, result)
            return result
    except Exception:
        _discard(service, folder)
        raise
    _discard(service, folder)  # cancelled: the earlier check stays as it was
    return CheckResult()


def _discard(service: DetectionService, folder: Path) -> None:
    service.remove_evidence_under(folder.resolve())
    shutil.rmtree(folder, ignore_errors=True)


def _write(target: Path, snapshot: dict) -> None:
    """Save a snapshot.  Linux allows file names that are no valid text, which the database cannot store."""
    target.write_bytes(json.dumps(snapshot, ensure_ascii=False).encode("utf-8", "replace"))


def scan_folder(service: DetectionService, checks: Path, target: Path, *, online: bool = True, cancel: Cancel = None) -> CheckResult:
    """Check the files in one folder for malware."""
    result = CheckResult()
    files = list(malware.candidates([target], cancel=cancel, notes=result.notes))
    result.items = len(files)
    found = list(malware.scan(files, malware.listed_hashes(service.db_path), online=online, cancel=cancel, notes=result.notes))
    if found and not (cancel and cancel()):
        result.snapshot = _new_folder(Path(checks) / "folders") / "malware scan.json"
        _write(result.snapshot, describe(platform.node(), found))
        _load(result, service, [result.snapshot], cancel)
    return result


def remember_clean(checks: Path, snapshot: Path) -> None:
    """Use this snapshot for comparison from now on."""
    shutil.copyfile(snapshot, Path(checks) / CLEAN)
