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


class BaseAdapter:
    """Base class for all SENTINEL tool adapters.

    Subclasses must implement:
    - ``executable_name`` (class attribute)
    - ``check_available()``
    - ``get_version()``
    - ``build_arguments()``
    - ``parse_output()``

    Subclasses may override:
    - ``run()`` if custom process handling is needed
    """

    executable_name: str = ""  # e.g. "hashcat"
    version: str = "1.0"
    capabilities: list[str] = []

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
        from sentinel.modules.adapters.executables import find_executable, get_tool_version

        path = find_executable(self.executable_name)
        if path is None:
            self._info.available = False
            self._info.error = (
                f"{self.executable_name} is not installed. "
                f"Install it via your system package manager to use this adapter."
            )
            log.warning("Adapter %s: %s not available", self.executable_name, self.executable_name)
            return

        self._info.available = True
        try:
            ver = get_tool_version([path, "--version"])
            self._info.version = ver
        except Exception as exc:  # pragma: no cover - version detection is best-effort
            log.debug("Could not determine version for %s: %s", self.executable_name, exc)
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
            argv = self.build_arguments(config)
        except Exception as exc:  # pragma: no cover - defensive
            return AdapterResult(
                adapter_name=self.executable_name,
                command=[],
                status=AdapterStatus.FAILED,
                error=f"Failed to build arguments: {exc}",
            )

        log.info("Running %s: %s", self.executable_name, " ".join(shlex.quote(a) for a in argv))

        try:
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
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

        # Wait with optional cancellation and timeout.
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        try:
            while True:
                if cancel and cancel():
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                    return AdapterResult(
                        adapter_name=self.executable_name,
                        command=argv,
                        status=AdapterStatus.CANCELLED,
                        error="Cancelled by user",
                        duration_seconds=time.time() - start,
                    )

                # Poll for completion.
                ret = proc.poll()
                if ret is not None:
                    break

                # Check timeout.
                if timeout is not None and (time.time() - start) > timeout:
                    proc.kill()
                    proc.wait()
                    return AdapterResult(
                        adapter_name=self.executable_name,
                        command=argv,
                        status=AdapterStatus.FAILED,
                        error=f"Timed out after {timeout} seconds",
                        duration_seconds=time.time() - start,
                    )

                # Small sleep to avoid busy-waiting.
                import time as _time

                _time.sleep(0.1)

            stdout, stderr = proc.communicate()
            duration = time.time() - start

            findings = self.parse_output(stdout or "", stderr or "")

            return AdapterResult(
                adapter_name=self.executable_name,
                command=argv,
                status=AdapterStatus.COMPLETED if ret == 0 else AdapterStatus.FAILED,
                exit_code=ret,
                stdout=stdout or "",
                stderr=stderr or "",
                raw_output=(stdout or "") + "\n--- STDERR ---\n" + (stderr or ""),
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

