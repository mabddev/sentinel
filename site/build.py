"""Builds the project website with the web app.

    python site/build.py [output folder]

Needs only Python with PyYAML and an internet connection.  Everything a visitor
needs is copied into the output folder, so the finished pages load nothing from
other servers.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import shutil
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

SITE = Path(__file__).resolve().parent
ROOT = SITE.parent
PACKAGE = ROOT / "src" / "sentinel"

PYODIDE = "https://registry.npmjs.org/pyodide/-/pyodide-314.0.8.tgz"
PYODIDE_SHA512 = "74Wq1kXOC+CCEzAfxuRAO701nAcCMLjf8NrwvWpu8S41dVMXwXmLQ05dYB+F4e46AdnGo0oq7YHSVUpHsoarLQ=="
PYODIDE_FILES = ("pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json")

# Windows, desktop tools, and AI providers have no place in a browser.
LEFT_OUT = ("gui", "modules/adapters", "modules/ai", "modules/config_builder", "modules/plugins", "app.py", "__main__.py")


def download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as answer:
        return answer.read()


def add_pyodide(out: Path) -> None:
    """Add Python for the browser, after checking that it is the expected file."""
    data = download(PYODIDE)
    if base64.b64encode(hashlib.sha512(data).digest()).decode() != PYODIDE_SHA512:
        raise SystemExit("The Pyodide download is not the expected file.")
    folder = out / "pyodide"
    folder.mkdir()
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for name in PYODIDE_FILES:
            (folder / name).write_bytes(archive.extractfile(f"package/{name}").read())


def add_scanner(out: Path) -> None:
    """Pack the parts of SENTINEL that the web app uses."""
    with zipfile.ZipFile(out / "app" / "sentinel.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(PACKAGE.rglob("*.py")):
            name = path.relative_to(PACKAGE).as_posix()
            if not any(name == part or name.startswith(f"{part}/") for part in LEFT_OUT):
                archive.write(path, f"sentinel/{name}")
        for path in sorted((SITE / "stubs").rglob("*.py")):
            archive.write(path, path.relative_to(SITE / "stubs").as_posix())


def add_sigma(out: Path) -> int:
    """Convert the Sigma rules here, so that visitors do not have to wait for it."""
    sys.path[:0] = [str(SITE / "stubs"), str(ROOT / "src")]
    from sentinel.core.database import get_connection, init_database
    from sentinel.modules.detection.rulebook import SIGMA_URL, RuleBook

    with tempfile.TemporaryDirectory() as folder:
        archive, db = Path(folder) / "sigma.zip", Path(folder) / "rules.db"
        archive.write_bytes(download(SIGMA_URL))
        init_database(db)
        RuleBook(db).import_sigma(archive)
        with get_connection(db) as conn:
            rows = conn.execute("SELECT rule_id, title, severity, definition FROM detection_rules ORDER BY rule_id").fetchall()
    rules = [[r["rule_id"], r["title"], r["severity"], json.loads(r["definition"])] for r in rows]
    (out / "app" / "sigma.json").write_text(json.dumps(rules, separators=(",", ":")), encoding="utf-8")
    return len(rules)


def main() -> None:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "_site").resolve()
    if out.exists() and any(out.iterdir()) and not (out / "app" / "engine.py").exists():
        raise SystemExit(f"{out} holds other files. Choose an empty folder.")
    shutil.rmtree(out, ignore_errors=True)
    shutil.copytree(SITE, out, ignore=shutil.ignore_patterns("build.py", "stubs", "__pycache__"))
    shutil.copytree(ROOT / "docs" / "images", out / "images")
    shutil.copy(PACKAGE / "gui" / "assets" / "sentinel.png", out / "images" / "logo.png")
    add_pyodide(out)
    add_scanner(out)
    rules = add_sigma(out)
    size = sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
    print(f"Built {out} ({size / 1e6:.0f} MB, {rules} Sigma rules)")


if __name__ == "__main__":
    main()
