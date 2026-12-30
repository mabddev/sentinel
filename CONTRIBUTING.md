# Contributing to SENTINEL

Thank you for contributing to SENTINEL!

## Core principles
Every contribution should follow these principles:

- **Works out of the box:** A feature should not need an account, a key, or a file to import first, if that can be avoided. Say in the interface what an online feature sends.
- **Cross-platform:** Keep Linux, macOS, and Windows paths/APIs portable.
- **Low-resource:** Avoid blocking the Qt event loop, unnecessary polling timers, heavy animations, or loading large captures into RAM.
- **Safe-by-default:** Never use shell interpolation for user-supplied subprocess arguments; require explicit confirmation before system modifications or external data transmission.
- **Evidence-based:** Preserve source provenance and separate observed facts from interpretations or AI hypotheses.

## Development setup

```sh
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Running tests

```sh
QT_QPA_PLATFORM=offscreen pytest -v
```

The fast log reader in `reader` needs [Rust](https://rustup.rs). `pip install ./reader` builds it, and `tests/unit/test_reader.py` checks that it gives the same results as the Python readers. Set `SENTINEL_PYTHON_READER=1` to switch it off. A new built-in rule for a busy Windows event must also be listed in `_NEEDED` in `windows_rules.py`.

## Pull requests
- Keep changes focused and add unit tests for new behavior or bug fixes.
- Use synthetic or redacted fixtures in `tests/fixtures/` — never commit real logs, captures, databases, or secrets.
- Verify `sh -n install.sh` if you modify the Unix installer.
