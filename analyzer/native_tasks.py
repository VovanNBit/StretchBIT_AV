"""Отмена owned native-процессов без ожидания engine lock в GUI."""
from contextlib import contextmanager
import threading


class AnalysisCancelled(Exception):
    pass


class Cancellation:
    def __init__(self):
        self.event = threading.Event()
        self._lock = threading.Lock()
        self._callbacks = set()

    def check(self):
        if self.event.is_set():
            raise AnalysisCancelled("Анализ отменён")

    def cancel(self):
        with self._lock:
            self.event.set()
            callbacks = tuple(self._callbacks)
        for callback in callbacks:
            callback()

    @contextmanager
    def bind(self, callback):
        with self._lock:
            self.check()
            self._callbacks.add(callback)
        try:
            yield
            self.check()
        finally:
            with self._lock:
                self._callbacks.discard(callback)
