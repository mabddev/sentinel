"""Base adapter class and common data types for SENTINEL tool adapters.

All adapters subclass :class:`BaseAdapter` and implement the abstract
methods.  Adapters never use shell interpolation for user-controlled
arguments — argument lists are always passed as arrays to subprocess.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from sentinel.core.logging import get_logger

log = get_logger(__name__)


class AdapterStatus(Enum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class AdapterInfo:
    """Metadata about an installed tool."""

    name: str  # e.g. "hashcat", "nmap", "tshark"
    executable: str  # e.g. "hashcat", "nmap", "tshark"
    version: Optional[str] = None
    available: bool = False
    capabilities: list[str] = field(default_factory=list)
    error: Optional[str] = None  # human-readable if unavailable


@dataclass
class AdapterResult:
    """Result of running a tool adapter."""

    adapter_name: str
    command: list[str]  # the argument list (no shell)
    status: AdapterStatus
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    raw_output: str = ""  # preserved raw output for review
    findings: list[dict] = field(default_factory=list)
    error: Optional[str] = None
    duration_seconds: Optional[float] = None


class ToolNotAvailable(Exception):
    """Raised when a required tool executable is not installed."""


@dataclass(frozen=True)
class AdapterField:
    """Declarative form field describing an adapter's config inputs.

    Used by the Tool Center to build validated forms for any registered
    adapter without hardcoded per-tool logic.
    """

    key: str
    label: str
    kind: str = "text"  # "text", "file", "directory", "integer", "choice"
    placeholder: str = ""
    default: str = ""
    choices: tuple[str, ...] = ()
    minimum: int | None = None
    maximum: int | None = None
    required: bool = False
    help_text: str = ""


class BaseAdapter:
    """Base class for all SENTINEL tool adapters.

    Subclasses must implement:
    - ``executable_name`` (class attribute)
    - ``build_arguments()``
    - ``parse_output()``

    Subclasses may override:
    - ``validate_config()`` for input validation
    - ``fields`` / ``version_args`` / ``requires_authorization``
    - ``run()`` if custom process handling is needed
    """

    executable_name: str = ""  # e.g. "hashcat"
    version: str = "1.0"
    capabilities: list[str] = []
    version_args: tuple[str, ...] = ("--version",)
    requires_authorization: bool = False
    fields: tuple[AdapterField, ...] = ()
    install_hint: str = ""  # tool-specific advice shown when it is missing
    # Exit codes that mean the tool ran properly (some use 1 for "match found").
    success_exit_codes: tuple[int, ...] = (0,)

    @property
    def adapter_id(self) -> str:
        """Unique key for menus and settings."""
        return self.executable_name

    @property
    def display_name(self) -> str:
        """Human-readable tool name for menus and headers."""
        return self.executable_name

    @property
    def description(self) -> str:
        """Short description of what the adapter does."""
        return ", ".join(self.capabilities) or "External CLI tool"

    def __init__(self):
        self._info = AdapterInfo(
            name=self.__class__.__name__,
            executable=self.executable_name,
            capabilities=list(self.capabilities),
        )
        self._detect()

    # ------------------------------------------------------------------ #
    # Detection
    # ------------------------------------------------------------------ #
    def _detect(self) -> None:
        """Detect whether the executable is available and its version."""
        from sentinel.modules.adapters.executables import find_executable, get_tool_version, is_batch_wrapper

        path = find_executable(self.executable_name)
        if path is None:
            self._info.available = False
            self._info.error = (
                f"{self.executable_name} is not installed. "
                f"{self.install_hint or 'Install it via your system package manager to use this adapter.'}"
            )
            log.warning("Adapter %s: %s not available", self.executable_name, self.executable_name)
            return

        if is_batch_wrapper(path):
            self._info.available = False
            self._info.error = (
                f"{path} is a batch wrapper, which cannot be given arguments safely. "
                f"Install the native {self.executable_name} executable instead."
            )
            log.warning("Adapter %s: refusing batch wrapper %s", self.executable_name, path)
            return

        self._info.available = True
        if self.version_args:
            try:
                ver = get_tool_version([path, *self.version_args])
                self._info.version = ver
            except Exception as exc:  # pragma: no cover - version detection is best-effort
                log.debug("Could not determine version for %s: %s", self.executable_name, exc)
                self._info.version = "unknown"
        else:
            self._info.version = "unknown"

        log.info("Adapter %s: available at %s (v%s)", self.executable_name, path, self._info.version)

    @property
    def info(self) -> AdapterInfo:
        return self._info

    def is_available(self) -> bool:
        return self._info.available

    # ------------------------------------------------------------------ #
    # Abstract interface
    # ------------------------------------------------------------------ #
    def validate_config(self, config: dict) -> list[str]:
        """Validate user-provided configuration.  Returns a list of error
        messages (empty if valid)."""
        return []

    def build_arguments(self, config: dict) -> list[str]:
        """Build the subprocess argument list from validated config.

        Must return a list of strings suitable for subprocess execution.
        Never use shell interpolation — always pass arguments as a list.
        """
        raise NotImplementedError

    def build_command(self, config: dict) -> list[str]:
        """Return the full argument list, including the user's extra arguments.

        Extra arguments go before a ``--`` marker, after which a tool would
        read them as file names.
        """
        argv = self.build_arguments(config)
        extra = [str(a) for a in config.get("extra_args") or []]
        at = argv.index("--") if "--" in argv else len(argv)
        return [*argv[:at], *extra, *argv[at:]]

    def parse_output(self, stdout: str, stderr: str) -> list[dict]:
        """Parse tool output into a list of finding dictionaries."""
        raise NotImplementedError

    # ------------------------------------------------------------------ #
    # Execution
    # ------------------------------------------------------------------ #
    def run(
        self,
        config: dict,
        *,
        timeout: Optional[float] = None,
        cancel=None,
    ) -> AdapterResult:
        """Execute the tool asynchronously with the given config.

        Parameters
        ----------
        config:
            Validated user configuration.
        timeout:
            Maximum seconds to wait before terminating the process.
        cancel:
            Optional callable returning True to request cancellation.

        Returns
        -------
        AdapterResult
            The result, including stdout, stderr, exit code, and parsed
            findings.
        """
        import subprocess
        import time

        from sentinel.modules.adapters.executables import resolve_command

        start = time.time()

        # Validate config first.
        errors = self.validate_config(config)
        if errors:
            return AdapterResult(
                adapter_name=self.executable_name,
                command=[],
                status=AdapterStatus.FAILED,
                error="; ".join(errors),
            )

        # Build argument list (no shell interpolation).
        try:
            argv = self.build_command(config)
        except Exception as exc:  # pragma: no cover - defensive
            return AdapterResult(
                adapter_name=self.executable_name,
                command=[],
                status=AdapterStatus.FAILED,
                error=f"Failed to build arguments: {exc}",
            )

        log.info("Running %s: %s", self.executable_name, " ".join(shlex.quote(a) for a in argv))

        # Optional explicit working directory (e.g. for tools that write logs
        # into cwd).  Must be an existing directory; never created implicitly.
        cwd = config.get("cwd")
        if cwd is not None:
            from pathlib import Path

            if not Path(cwd).is_dir():
                return AdapterResult(
                    adapter_name=self.executable_name,
                    command=argv,
                    status=AdapterStatus.FAILED,
                    error=f"Working directory does not exist: {cwd}",
                )

        try:
            proc = subprocess.Popen(
                resolve_command(argv),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=cwd,
            )
        except FileNotFoundError:
            return AdapterResult(
                adapter_name=self.executable_name,
                command=argv,
                status=AdapterStatus.FAILED,
                error=f"{self.executable_name} executable not found",
            )
        except Exception as exc:  # pragma: no cover - defensive
            return AdapterResult(
                adapter_name=self.executable_name,
                command=argv,
                status=AdapterStatus.FAILED,
                error=f"Failed to start process: {exc}",
            )

        # Drain pipes continuously so verbose tools cannot deadlock on a full
        # pipe buffer, while checking cancellation and timeout frequently.
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        try:
            while True:
                if cancel and cancel():
                    proc.terminate()
                    try:
                        proc.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.communicate()
                    return AdapterResult(
                        adapter_name=self.executable_name,
                        command=argv,
                        status=AdapterStatus.CANCELLED,
                        error="Cancelled by user",
                        duration_seconds=time.time() - start,
                    )

                if timeout is not None and (time.time() - start) > timeout:
                    proc.kill()
                    out, err = proc.communicate()
                    stdout_parts.append(out or "")
                    stderr_parts.append(err or "")
                    return AdapterResult(
                        adapter_name=self.executable_name,
                        command=argv,
                        status=AdapterStatus.FAILED,
                        error=f"Timed out after {timeout} seconds",
                        stdout="".join(stdout_parts),
                        stderr="".join(stderr_parts),
                        raw_output="".join(stdout_parts) + "\n--- STDERR ---\n" + "".join(stderr_parts),
                        duration_seconds=time.time() - start,
                    )

                try:
                    out, err = proc.communicate(timeout=0.1)
                    stdout_parts.append(out or "")
                    stderr_parts.append(err or "")
                    break
                except subprocess.TimeoutExpired:
                    continue

            stdout, stderr = "".join(stdout_parts), "".join(stderr_parts)
            ret = proc.returncode
            duration = time.time() - start

            findings = self.parse_output(stdout, stderr)

            return AdapterResult(
                adapter_name=self.executable_name,
                command=argv,
                status=AdapterStatus.COMPLETED if ret in self.success_exit_codes else AdapterStatus.FAILED,
                exit_code=ret,
                stdout=stdout,
                stderr=stderr,
                raw_output=stdout + "\n--- STDERR ---\n" + stderr,
                findings=findings,
                duration_seconds=duration,
            )

        except Exception as exc:  # pragma: no cover - defensive
            try:
                proc.kill()
            except Exception:
                pass
            return AdapterResult(
                adapter_name=self.executable_name,
                command=argv,
                status=AdapterStatus.FAILED,
                error=f"Execution error: {exc}",
                duration_seconds=time.time() - start,
            )

