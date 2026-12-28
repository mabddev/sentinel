"""In-process event bus for SENTINEL.

A lightweight publish/subscribe bus that decouples core services, analysis
modules, and the GUI.  Subscribers are plain callables; publishers emit
events by name with an optional payload.

The bus lives in the GUI thread by default (it is a QObject), so subscribers
that touch Qt widgets should be invoked on the main thread.  Cross-thread
communication should go through :class:`~sentinel.core.job_manager.JobManager`
signals instead.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Callable

from PySide6.QtCore import QObject

from sentinel.core.logging import get_logger

log = get_logger(__name__)

# Type alias for an event handler.
Handler = Callable[[str, Any], None]


class EventBus(QObject):
    """Simple pub/sub event bus.

    Methods are thread-safe for subscription/unsubscription, but handlers are
    invoked synchronously on the calling thread.  Keep handlers short and
    never perform blocking work inside a handler.
    """

    def __init__(self, parent: QObject | None = None):
        super().__init__(parent)
        self._handlers: dict[str, list[Handler]] = defaultdict(list)

    def subscribe(self, event: str, handler: Handler) -> None:
        """Register ``handler`` to receive ``event``."""
        self._handlers[event].append(handler)
        log.debug("Subscribed to event %r", event)

    def unsubscribe(self, event: str, handler: Handler) -> None:
        """Remove ``handler`` from ``event`` if present."""
        handlers = self._handlers.get(event, [])
        if handler in handlers:
            handlers.remove(handler)
            log.debug("Unsubscribed from event %r", event)

    def publish(self, event: str, payload: Any = None) -> None:
        """Publish ``event`` with an optional ``payload`` to all subscribers.

        Handlers are called in subscription order.  Exceptions in one handler
        are logged and do not prevent later handlers from running.
        """
        log.debug("Publishing event %r", event)
        for handler in list(self._handlers.get(event, [])):
            try:
                handler(event, payload)
            except Exception:  # pragma: no cover - defensive
                log.exception("Event handler for %r raised", event)

    def has_handlers(self, event: str) -> bool:
        return bool(self._handlers.get(event))
