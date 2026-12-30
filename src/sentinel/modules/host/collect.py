"""Lists what runs, starts by itself, listens, and may log in on this computer."""

from __future__ import annotations

import json
import os
import platform
import re
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from sentinel.modules.host.webfiles import web_shells

FORMAT = "sentinel-snapshot-1"
Item = dict[str, Any]

# Prints one JSON object.  Every part may fail alone, for example without administrator rights.
_WINDOWS = r"""
$ErrorActionPreference='SilentlyContinue'; $ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$r=[ordered]@{}
$r.admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
$r.programs=@(Get-CimInstance Win32_Process | Where-Object ProcessId -ne $PID | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine)
$r.autostart=@(Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User)
$r.services=@(Get-CimInstance Win32_Service | Where-Object StartMode -eq 'Auto' | Select-Object Name,DisplayName,PathName,StartName)
$r.tasks=@(Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled'} | ForEach-Object {
  [ordered]@{Name=$_.TaskPath+$_.TaskName; User=$_.Principal.UserId; Command=(($_.Actions | ForEach-Object {"$($_.Execute) $($_.Arguments)"}) -join '; ')}})
$r.connections=@(Get-NetTCPConnection | Where-Object {$_.State -in 'Listen','Established'} | ForEach-Object {
  [ordered]@{L=$_.LocalAddress; LP=$_.LocalPort; R=$_.RemoteAddress; RP=$_.RemotePort; S="$($_.State)"; P=$_.OwningProcess}})
$admins=@(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object {$_.Name.Split('\')[-1]})
$r.accounts=@(Get-LocalUser | Where-Object Enabled | ForEach-Object {[ordered]@{Name=$_.Name; Admin=($admins -contains $_.Name)}})
$d=Get-MpComputerStatus; if($d){$r.defender=[ordered]@{RealTime=$d.RealTimeProtectionEnabled; Mode="$($d.AMRunningMode)"}}
$r.firewall=@(Get-NetFirewallProfile | ForEach-Object {[ordered]@{Name=$_.Name; On=("$($_.Enabled)" -eq 'True')}})
$paths=@($r.programs.ExecutablePath) | Where-Object {$_ -and $_ -notlike "$env:windir\*" -and $_ -notlike "$env:SystemDrive\Program Files*"} | Sort-Object -Unique
$r.signatures=[ordered]@{}; foreach($p in $paths){$r.signatures[$p]="$((Get-AuthenticodeSignature -LiteralPath $p).Status)"}
$r | ConvertTo-Json -Depth 4 -Compress
"""


def _run(command: list[str], *, text: str = "", timeout: int = 120) -> str:
    try:
        done = subprocess.run(command, input=text.encode(), capture_output=True, timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout.decode("utf-8", "replace").strip()


def _list(value: Any) -> list[dict]:
    """PowerShell writes a list of one thing as that thing."""
    return [x for x in (value if isinstance(value, list) else [value]) if isinstance(x, dict)]


def windows_items(data: dict) -> Iterator[Item]:
    """Turn the answer of the PowerShell script into items."""
    signatures = data.get("signatures") or {}
    names = {p.get("ProcessId"): p for p in _list(data.get("programs"))}
    for number, p in names.items():
        path = p.get("ExecutablePath") or ""
        yield {"kind": "program", "name": p.get("Name") or "", "path": path, "command": p.get("CommandLine") or "", "pid": number,
               "parent": (names.get(p.get("ParentProcessId")) or {}).get("Name") or "", "signature": signatures.get(path, "")}
    for a in _list(data.get("autostart")):
        yield {"kind": "autostart", "name": a.get("Name") or "", "command": a.get("Command") or "", "where": a.get("Location") or "", "user": a.get("User") or ""}
    for s in _list(data.get("services")):
        yield {"kind": "autostart", "name": s.get("DisplayName") or s.get("Name") or "", "command": s.get("PathName") or "", "where": "Service", "user": s.get("StartName") or ""}
    for t in _list(data.get("tasks")):
        yield {"kind": "autostart", "name": t.get("Name") or "", "command": t.get("Command") or "", "where": "Scheduled task", "user": t.get("User") or ""}
    for c in _list(data.get("connections")):
        owner = names.get(c.get("P")) or {}
        yield _connection(c.get("L"), c.get("LP"), c.get("R"), c.get("RP"), c.get("S") == "Listen", owner.get("Name"), owner.get("ExecutablePath"))
    for u in _list(data.get("accounts")):
        yield {"kind": "account", "name": u.get("Name") or "", "admin": bool(u.get("Admin"))}
    defender = data.get("defender") or {}
    if defender.get("RealTime") is False and "passive" not in str(defender.get("Mode")).lower() and defender.get("Mode") != "Not running":
        yield {"kind": "protection", "name": "Microsoft Defender real-time protection is off"}
    for profile in _list(data.get("firewall")):
        if not profile.get("On"):
            yield {"kind": "protection", "name": f"Windows Firewall is off for {profile.get('Name')} networks"}


def _connection(local: Any, port: Any, remote: Any, remote_port: Any, listening: bool, name: Any, path: Any) -> Item:
    return {"kind": "listening" if listening else "connection", "name": name or "unknown program", "path": path or "", "address": str(local or ""), "port": port,
            **({} if listening else {"remote": str(remote or ""), "remote_port": remote_port})}


# --------------------------------------------------------------------------- #
# Linux
# --------------------------------------------------------------------------- #
def _read(path: Path) -> str:
    try:
        with path.open("rb") as file:
            return file.read(256 * 1024).decode("utf-8", "replace")
    except OSError:
        return ""


def _files(root: Path, *patterns: str) -> Iterator[Path]:
    for pattern in patterns:
        try:
            yield from sorted(p for p in root.glob(pattern) if p.is_file())
        except OSError:
            continue


def _linux_address(text: str) -> tuple[str, int]:
    """Decode an address of /proc/net/tcp."""
    address, _, port = text.partition(":")
    raw = bytes.fromhex(address)
    raw = b"".join(raw[i : i + 4][::-1] for i in range(0, len(raw), 4))
    if len(raw) == 16 and raw[:12] == b"\0" * 10 + b"\xff\xff":
        raw = raw[12:]
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw), int(port, 16)


def linux_items(root: Path = Path("/"), own: Optional[int] = None) -> Iterator[Item]:
    """Read programs, connections, autostart entries, accounts, and settings from the files of a Linux system."""
    programs: dict[int, Item] = {}
    sockets: dict[str, int] = {}
    parents: dict[int, int] = {}
    for folder in (root / "proc").glob("[0-9]*"):
        number = int(folder.name) if folder.name.isdigit() else 0
        status = dict(line.split(":", 1) for line in _read(folder / "status").splitlines() if ":" in line)
        if not status or number == own:
            continue
        command = _read(folder / "cmdline").replace("\0", " ").strip()
        try:
            path = os.readlink(folder / "exe")
        except OSError:
            path = ""
        if not command and not path:
            continue  # part of the kernel
        parents[number] = int(status.get("PPid", "0").strip() or 0)
        programs[number] = {"kind": "program", "name": status.get("Name", "").strip(), "path": path, "command": command, "pid": number,
                            "uid": status.get("Uid", "").split()[0] if status.get("Uid", "").split() else ""}
        try:
            for link in (folder / "fd").iterdir():
                if (target := os.readlink(link)).startswith("socket:["):
                    sockets.setdefault(target[8:-1], number)
        except OSError:
            pass  # someone else's program, and we are not root
    for number, item in programs.items():
        item["parent"] = programs.get(parents[number], {}).get("name", "")
        yield item

    for table in ("tcp", "tcp6"):
        for line in _read(root / "proc" / "net" / table).splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10 or parts[3] not in ("01", "0A"):
                continue
            try:
                (local, port), (remote, remote_port) = _linux_address(parts[1]), _linux_address(parts[2])
            except (ValueError, OSError):
                continue
            owner = programs.get(sockets.get(parts[9], -1), {})
            yield _connection(local, port, remote, remote_port, parts[3] == "0A", owner.get("name"), owner.get("path"))

    for path in _files(root, "etc/crontab", "etc/cron.d/*", "var/spool/cron/crontabs/*", "var/spool/cron/*", "etc/rc.local", "etc/anacrontab"):
        for line in _read(path).splitlines():
            line = line.strip()
            if line and not line.startswith("#") and not re.match(r"^\w+\s*=", line) and line not in ("exit 0",):
                yield {"kind": "autostart", "name": path.name, "command": line[:500], "where": f"/{path.relative_to(root).as_posix()}"}
    for path in _files(root, "etc/systemd/system/*.service", "etc/systemd/system/*.timer", "home/*/.config/systemd/user/*.service",
                       "root/.config/systemd/user/*.service", "home/*/.config/autostart/*.desktop", "etc/xdg/autostart/*.desktop"):
        commands = re.findall(r"^Exec\w*=[-@+!:]*(.+)$", _read(path), re.MULTILINE)
        yield {"kind": "autostart", "name": path.name, "command": "; ".join(commands)[:500], "where": f"/{path.relative_to(root).as_posix()}"}
    for path in _files(root, "home/*/.ssh/authorized_keys", "root/.ssh/authorized_keys"):
        for line in _read(path).splitlines():
            if line.strip() and not line.startswith("#"):
                parts = line.split()
                yield {"kind": "key", "name": parts[-1][:100] if len(parts) > 2 else "unnamed key", "command": parts[1][-24:] if len(parts) > 1 else "",
                       "where": f"/{path.relative_to(root).as_posix()}"}
    if preload := _read(root / "etc/ld.so.preload").strip():
        yield {"kind": "preload", "name": preload[:200], "where": "/etc/ld.so.preload"}

    groups = [line.split(":") for line in _read(root / "etc/group").splitlines()]
    admins = {user for g in groups if len(g) > 3 and g[0] in ("sudo", "wheel", "admin") for user in g[3].split(",")}
    for line in _read(root / "etc/passwd").splitlines():
        parts = line.split(":")
        if len(parts) > 6 and not parts[6].endswith(("nologin", "false", "sync", "halt", "shutdown")):
            yield {"kind": "account", "name": parts[0], "uid": parts[2], "admin": parts[2] == "0" or parts[0] in admins}
    ssh = {}
    for path in (*_files(root, "etc/ssh/sshd_config.d/*.conf"), root / "etc/ssh/sshd_config"):
        for key, value in re.findall(r"^\s*(PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords)\s+(\S+)", _read(path), re.MULTILINE | re.IGNORECASE):
            ssh.setdefault(key.lower(), value.lower())  # the first one counts
    if ssh.get("permitrootlogin") == "yes" and ssh.get("passwordauthentication", "yes") == "yes":
        yield {"kind": "protection", "name": "SSH lets root log in with a password"}
    if ssh.get("permitemptypasswords") == "yes":
        yield {"kind": "protection", "name": "SSH allows accounts without a password"}


def _mac_items() -> Iterator[Item]:
    for line in _run(["ps", "-axo", "pid=,comm="]).splitlines():
        number, _, path = line.strip().partition(" ")
        yield {"kind": "program", "name": path.rpartition("/")[2], "path": path.strip(), "command": "", "pid": number}
    home = Path.home()
    for folder in (Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons"), home / "Library/LaunchAgents"):
        for path in _files(folder, "*.plist"):
            yield {"kind": "autostart", "name": path.name, "command": "", "where": str(folder)}


def _key(item: Item) -> tuple:
    """What makes an item the same one in two snapshots.  Numbers change with versions and sessions."""
    if item["kind"] == "listening":
        return item["kind"], item["name"].lower(), item.get("port") if (item.get("port") or 0) < 49152 else 0
    if item["kind"] in ("account", "key"):  # here a number makes a difference: user1 is not user2
        return item["kind"], item["name"], item.get("command"), item.get("where"), str(item.get("uid", "")), bool(item.get("admin"))
    where = item.get("path") or item.get("command") or ""
    return (item["kind"], *(re.sub(r"[0-9a-f]*\d[0-9a-f]*", "#", f"{x}".lower()) for x in (item["name"], where, item.get("where", ""))), bool(item.get("admin")))


def compare(items: list[Item], clean: list[Item]) -> None:
    """Mark every item that the clean snapshot does not have."""
    known = {_key(i) for i in clean}
    for item in items:
        if item["kind"] != "connection" and _key(item) not in known:
            item["new"] = True


def describe(computer: str, items: list[Item], **more: Any) -> dict:
    """Return a snapshot as it is stored; ``format`` comes first, so that the reader recognizes the file."""
    system = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
    return {"format": FORMAT, "computer": computer, "system": system, "taken": datetime.now(timezone.utc).isoformat(), "notes": [], **more, "items": items}


def take_snapshot(clean: Optional[dict] = None, cancel: Optional[Callable[[], bool]] = None) -> dict:
    """Return a description of this computer, compared with an earlier one if given."""
    notes, admin = [], False
    if sys.platform == "win32":
        answer = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "-"], text=_WINDOWS + "\n")
        try:
            data = json.loads(answer)
        except ValueError:
            data = {}
            notes.append("Windows did not answer the questions about programs and settings, so only logs were checked.")
        admin, items = bool(data.get("admin")), list(windows_items(data))
    elif sys.platform == "darwin":
        admin, items = os.geteuid() == 0, list(_mac_items())
    else:
        admin, items = os.geteuid() == 0, list(linux_items(own=os.getpid()))
    items += [{"kind": "webfile", "name": Path(path).name, "path": path, "command": why} for path, why in web_shells(cancel=cancel)]
    if clean:
        compare(items, clean.get("items", []))
    return describe(platform.node(), items, administrator=admin, compared_with=clean.get("taken") if clean else None, notes=notes)
