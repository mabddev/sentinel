"""Rules for the snapshot of a computer: programs, autostart entries, accounts, and settings."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Iterator

from sentinel.modules.detection.process_rules import SERVERS
from sentinel.modules.detection.windows_common import Match

if TYPE_CHECKING:
    from sentinel.modules.detection.log_rules import LogEvent

_I = re.IGNORECASE
_WINDOWS_ONLY = {"svchost.exe", "lsass.exe", "services.exe", "csrss.exe", "winlogon.exe", "smss.exe", "wininit.exe", "spoolsv.exe", "taskhostw.exe", "conhost.exe", "dllhost.exe"}
_IN_WINDOWS = re.compile(r"^(?:\\\\\?\\|\\\?\?\\)?[a-z]:\\windows\\(?:system32|syswow64|winsxs)\\", _I)
_TEMPORARY = re.compile(r"\\temp\\|\\users\\public\\|\\perflogs\\|\\\$recycle\.bin\\|\\windows\\(?:tasks|debug|fonts|tracing)\\|^/(?:tmp|var/tmp|dev/shm|run/user/\d+)/|^/memfd:", _I)
_BAD_COMMAND = re.compile(
    r"/(?:tmp|var/tmp|dev/shm)/|/dev/(?:tcp|udp)/|\b(?:curl|wget)\b.*\|\s*(?:ba|z|da)?sh\b|\bbase64\s+(?:-d|--decode)\b|\bn(?:c|cat)\b.*\s-e\b"
    r"|\\temp\\|\\users\\public\\|\\perflogs\\|\bmshta(?:\.exe)?\b|-enc(?:odedcommand)?\s|-w(?:indowstyle)?\s+hid|downloadstring|frombase64string|\bregsvr32\b.*https?:", _I)
_WEB = {*SERVERS, "apache2", "httpd", "nginx", "lighttpd", "php-fpm", "caddy", "tomcat", "java", "node", "gunicorn", "uwsgi"}
_SHELLS = {"sh", "bash", "dash", "zsh", "nc", "ncat", "netcat", "socat", "cmd.exe", "powershell.exe", "pwsh.exe"}
_NEW = {"autostart": ("medium", "Starts by itself since the clean state: {}"), "account": ("medium", "Account added or changed since the clean state: {}"),
        "key": ("medium", "SSH key added since the clean state: {}"), "listening": ("medium", "Waits for connections since the clean state: {}"),
        "program": ("low", "Programs that did not run in the clean state")}


def match_snapshot(e: LogEvent) -> Iterator[Match]:
    """Yield what one item of a snapshot shows."""
    f = e.fields
    kind, name = str(f.get("kind") or ""), str(f.get("name") or "")
    path, command, parent = str(f.get("path") or ""), str(f.get("command") or ""), str(f.get("parent") or "").lower()
    short, signed = name.lower(), f.get("signature") == "Valid"
    seen = {k: v for k, v in (("program", path or name), ("command", command[:500]), ("place", f.get("where")), ("started_by", f.get("parent"))) if v}
    if kind == "program":
        if short in _WINDOWS_ONLY and path and not _IN_WINDOWS.match(path):
            yield Match("SEN-L023", "high", f"{name} runs outside the Windows folder", "Malware takes the name of a part of Windows to hide.", None, seen)
        elif _TEMPORARY.search(path) and not signed:
            yield Match("SEN-L031", "high" if path.startswith(("/dev/shm", "/memfd:")) else "medium", f"{name} runs from a temporary folder",
                        "Any user can write there, and downloaded malware usually starts from such a place.", ("T1036.005", "Match Legitimate Resource Name or Location"), seen)
        if short in _SHELLS and re.sub(r"[\d.]+$", "", parent) in _WEB - {"java", "node"}:
            yield Match("SEN-L019", "high", f"The web server runs a command window ({name})", "Attackers who break into a website run their commands this way.",
                        ("T1505.003", "Web Shell"), seen)
    elif kind == "autostart" and _BAD_COMMAND.search(command):
        yield Match("SEN-L020", "high", f"Suspicious program starts by itself: {name}", "The command downloads, hides, or lies in a folder that every user can write to.",
                    ("T1053", "Scheduled Task/Job"), seen)
    elif kind == "listening" and short in _SHELLS:
        yield Match("SEN-L026", "high", f"{name} waits for connections on port {f.get('port')}", "Someone who connects can control the computer.",
                    ("T1571", "Non-Standard Port"), {**seen, "port": f.get("port")})
    elif kind == "account":
        if f.get("uid") == "0" and name != "root":
            yield Match("SEN-L011", "high", f"{name} has the same rights as root", "Only root should have the user number 0.", ("T1136.001", "Local Account"), {"username": name})
        if name.endswith("$"):
            yield Match("SEN-L010", "high", f"Hidden account: {name}", "Windows does not show accounts whose name ends with a dollar sign.", ("T1564.002", "Hidden Users"), {"username": name})
    elif kind == "preload":
        yield Match("SEN-L025", "high", "A library is loaded into every program", f"{f.get('where')} names {name}. Rootkits use this to hide.",
                    ("T1574.006", "Dynamic Linker Hijacking"), {"library": name})
    elif kind == "protection":
        yield Match("SEN-L009", "medium", name, "The computer is easier to attack like this.", None, {"setting": name})
    elif kind == "webfile":
        yield Match("SEN-L004", "critical" if command.startswith("It runs") else "medium", f"Possible web shell: {name}", command, ("T1505.003", "Web Shell"), {"file": path})
    elif kind == "file" and f.get("found"):
        yield Match("SEN-L033", str(f.get("severity") or "medium"), f"{f['found']}: {name}", str(f.get("why") or ""), None, {"file": path, "sha256": f.get("sha256")})
    if f.get("new") and kind in _NEW:
        severity, title = _NEW[kind]
        yield Match("SEN-L032", severity, title.format(name), "The snapshot that you marked as clean does not have it.", None, {**seen, "port": f.get("port")} if kind == "listening" else seen)
