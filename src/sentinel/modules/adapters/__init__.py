"""External CLI tool adapters package for SENTINEL.

SENTINEL calls existing installed tools; it does not rebuild or silently
bundle them.  Each adapter implements a documented common interface:

- Check executable availability
- Determine version and supported capabilities
- Validate configuration
- Construct an argument list without shell interpolation
- Start and monitor a process asynchronously (off the GUI thread)
- Capture stdout and stderr separately
- Provide progress, exit code, cancellation, and error information
- Parse supported output formats into common findings
- Preserve raw output for review
- Enforce configured timeouts and resource limits

Per project specification section 11 (External CLI tool orchestration).
"""

from sentinel.modules.adapters.base import (
    AdapterField,
    BaseAdapter,
    AdapterInfo,
    AdapterResult,
    AdapterStatus,
    ToolNotAvailable,
)
from sentinel.modules.adapters.registry import AdapterRegistry, build_default_registry

__all__ = [
    "AdapterField",
    "BaseAdapter",
    "AdapterInfo",
    "AdapterResult",
    "AdapterStatus",
    "ToolNotAvailable",
    "AdapterRegistry",
    "build_default_registry",
]
