"""The contract between the orchestrator (Green) and the work it runs.

Engines never touch job records directly. They receive a :class:`JobContext`,
report progress through it and check it for cancellation.

Cancellation has two sources: an in process ``threading.Event`` (set by the
worker pool or by Ctrl+C in the CLI) and a ``cancel_requested`` flag in the
database, so a job started from the CLI can be cancelled from the dashboard.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

from netweave.core.exceptions import JobCancelled

EventSink = Callable[[str, str], None]
ProgressSink = Callable[[str], None]
CancelProbe = Callable[[], bool]


class JobContext:
    def __init__(
        self,
        job_id: str,
        *,
        cancel_event: threading.Event | None = None,
        on_event: EventSink | None = None,
        on_progress: ProgressSink | None = None,
        cancel_probe: CancelProbe | None = None,
        probe_interval: float = 1.0,
    ) -> None:
        self.job_id = job_id
        self.cancel_event = cancel_event or threading.Event()
        self._on_event = on_event
        self._on_progress = on_progress
        self._probe = cancel_probe
        self._probe_interval = probe_interval
        self._last_probe = 0.0

    @property
    def cancelled(self) -> bool:
        if self.cancel_event.is_set():
            return True
        if self._probe is not None:
            now = time.monotonic()
            if now - self._last_probe >= self._probe_interval:
                self._last_probe = now
                if self._probe():
                    self.cancel_event.set()
                    return True
        return False

    def raise_if_cancelled(self) -> None:
        if self.cancelled:
            raise JobCancelled("Job was cancelled")

    def log(self, message: str, level: str = "info") -> None:
        if self._on_event:
            self._on_event(level, message)

    def progress(self, text: str) -> None:
        if self._on_progress:
            self._on_progress(text)
