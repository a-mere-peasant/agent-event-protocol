"""Non-blocking background batching client for the AEP Python SDK."""
from __future__ import annotations

import logging
import queue
import threading
from typing import Any

from .client import AEPClient

logger = logging.getLogger("aep.batch")


class BatchingAEPClient:
    """Thread-safe background event emitter with bounded queue and clean flush.

    Usage::

        with BatchingAEPClient(api_key="aep_...") as emitter:
            emitter.submit(event)
            emitter.flush()
    """

    def __init__(
        self,
        client: AEPClient | None = None,
        *,
        max_queue: int = 1000,
        **client_kwargs: Any,
    ) -> None:
        self._owns_client = client is None
        self._client = client if client is not None else AEPClient(**client_kwargs)
        self._q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max(1, max_queue))
        self._pending = 0
        self._dropped = 0
        self._cond = threading.Condition()
        self._stop = threading.Event()
        self._worker = threading.Thread(target=self._run, name="aep-batch-emit", daemon=True)
        self._worker.start()

    @property
    def dropped(self) -> int:
        with self._cond:
            return self._dropped

    def __enter__(self) -> BatchingAEPClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def submit(self, event: dict[str, Any]) -> bool:
        """Enqueue *event* without blocking. Returns ``False`` if closed or queue is full."""
        with self._cond:
            if self._stop.is_set():
                return False
            try:
                self._q.put_nowait(event)
                self._pending += 1
                return True
            except queue.Full:
                self._dropped += 1
                if self._dropped == 1 or self._dropped % 100 == 0:
                    logger.warning(
                        "AEP BatchingAEPClient queue full — dropped %d event(s)", self._dropped
                    )
                return False

    def _run(self) -> None:
        while not self._stop.is_set() or not self._q.empty():
            try:
                event = self._q.get(timeout=0.05)
            except queue.Empty:
                continue
            try:
                self._client.emit(event)
            except Exception as exc:
                logger.warning("AEP BatchingAEPClient emit failed: %s", exc)
            finally:
                self._q.task_done()
                with self._cond:
                    self._pending = max(0, self._pending - 1)
                    if self._pending == 0:
                        self._cond.notify_all()

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until all submitted events have been processed or *timeout* elapses."""
        with self._cond:
            return self._cond.wait_for(lambda: self._pending == 0, timeout=timeout)

    def close(self, timeout: float = 5.0) -> None:
        """Flush queued events, stop the worker thread, and close owned HTTP client."""
        self.flush(timeout)
        with self._cond:
            self._stop.set()
            self._cond.notify_all()
        self._worker.join(timeout=1.0)
        if self._owns_client:
            self._client.close()
