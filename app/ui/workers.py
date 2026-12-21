"""Background worker utility for non-blocking PySide6 operations."""

from __future__ import annotations

import traceback
from typing import Any, Callable

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal, Slot


class WorkerSignals(QObject):
    finished = Signal(object)
    error = Signal(str)
    status = Signal(str)


class FunctionWorker(QRunnable):
    """Execute a blocking callable in QThreadPool and emit result/error signals."""

    def __init__(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.signals = WorkerSignals()
        self.setAutoDelete(True)

    @Slot()
    def run(self) -> None:
        try:
            result = self.fn(*self.args, **self.kwargs)
        except Exception as exc:
            detail = str(exc) or traceback.format_exc(limit=3)
            self.signals.error.emit(detail)
        else:
            self.signals.finished.emit(result)


def run_async(
    fn: Callable[..., Any],
    on_success: Callable[[Any], None] | None = None,
    on_error: Callable[[str], None] | None = None,
    *args: Any,
    **kwargs: Any,
) -> FunctionWorker:
    """Submit a callable to the global Qt thread pool."""
    worker = FunctionWorker(fn, *args, **kwargs)
    if on_success is not None:
        worker.signals.finished.connect(on_success)
    if on_error is not None:
        worker.signals.error.connect(on_error)
    QThreadPool.globalInstance().start(worker)
    return worker
