"""Looks for web shells: small programs that attackers leave in the folder of a website."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Iterator

WEB_ROOTS = (
    "/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html", "/usr/local/www", "/opt/lampp/htdocs", "/var/lib/tomcat9/webapps",
    r"C:\inetpub\wwwroot", r"C:\xampp\htdocs", r"C:\wamp64\www", r"C:\nginx\html", r"C:\Apache24\htdocs",
)
SCRIPTS = (".php", ".phtml", ".php5", ".php7", ".phar", ".asp", ".aspx", ".ashx", ".jsp", ".jspx", ".cgi")
MAX_FILES, MAX_BYTES = 50_000, 1024 * 1024
_INPUT = r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b"
SHELL = re.compile(
    rf"\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(\s*(?:@?\w+\s*\(\s*){{0,4}}@?{_INPUT}"
    rf"|{_INPUT}\s*\[[^\]]{{1,40}}\]\s*\(|`[^`\n]{{0,80}}{_INPUT}[^`\n]{{0,80}}`"
    r"|\b(?:eval|assert)\s*\(\s*(?:@?\w+\s*\(\s*){0,4}(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\("
    r"|\beval\s*\(\s*Request\b|\beval\s*\(\s*Request\.(?:Item|Form|QueryString)|Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter"
    r"|ProcessStartInfo\b[\s\S]{0,400}Request\.(?:Form|QueryString|Item|\[)", re.IGNORECASE)
_UPLOADS = re.compile(r"[\\/](?:uploads?|images?|img|cache|tmp|files|media)[\\/].*\.(?:ph\w+|aspx?|ashx|jspx?)$", re.IGNORECASE)


def web_shells(roots=WEB_ROOTS, cancel=None) -> Iterator[tuple[str, str]]:
    """Yield ``(path, why)`` for each suspicious script below the web folders."""
    seen = 0
    for root in roots:
        for folder, _folders, names in os.walk(root):  # does not follow links
            for name in names:
                if not name.lower().endswith(SCRIPTS):
                    continue
                seen += 1
                if seen > MAX_FILES or (cancel and cancel()):
                    return
                path = Path(folder) / name
                try:
                    if not stat.S_ISREG(path.stat().st_mode):  # opening a named pipe would wait forever
                        continue
                    with path.open("rb") as file:
                        text = file.read(MAX_BYTES).decode("utf-8", "replace")
                except OSError:
                    continue
                if SHELL.search(text):
                    yield str(path), "It runs whatever a visitor sends to it."
                elif _UPLOADS.search(str(path)[len(str(root)):]) and len(text) > 40:
                    yield str(path), "It is a program in a folder meant for pictures or uploads."
