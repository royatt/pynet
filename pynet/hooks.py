"""Lightweight event-hook registry for observability callbacks."""
import logging
import threading
from typing import Any, Callable, Dict, List

_LOG = logging.getLogger("pynet.hooks")

__all__ = ["Hook", "HookRegistry"]

Hook = Callable[..., None]


class HookRegistry:
    """Event callbacks keyed by name; :meth:`fire` never propagates errors.

    Hooks are plain callables registered with :meth:`add`.  Firing takes a
    snapshot of the listener list first, so handlers may add or remove
    hooks from inside a callback, and a handler that raises is logged and
    skipped: observability must never take down the thread that fires it.
    """

    def __init__(self) -> None:
        self._hooks: Dict[str, List[Hook]] = {}
        self._lock = threading.Lock()

    def add(self, event: str, fn: Hook) -> None:
        with self._lock:
            self._hooks.setdefault(event, []).append(fn)

    def remove(self, event: str, fn: Hook) -> None:
        with self._lock:
            listeners = self._hooks.get(event)
            if listeners is None:
                raise ValueError(f"no hooks registered for {event!r}")
            listeners.remove(fn)  # ValueError if fn was never added

    def fire(self, event: str, *args: Any) -> None:
        with self._lock:
            listeners = list(self._hooks.get(event, ()))
        for fn in listeners:
            try:
                fn(*args)
            except Exception:
                _LOG.exception("hook %r raised on event %r", fn, event)
