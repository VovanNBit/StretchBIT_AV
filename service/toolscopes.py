"""Ограниченные lease закреплённых объектов: GUI не получает системные дескрипторы."""
import secrets
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass

from service import scopedfs as fs, winapi

TTL = 600
MAX_SCOPES = 512
PER_OWNER = 256


@dataclass
class Lease:
    owner: tuple
    kind: str
    handle: int
    expires: float


class Scopes:
    def __init__(self):
        self.items = {}
        self.lock = threading.Lock()
        self.closed = False

    def _expire(self):
        for key, value in list(self.items.items()):
            if value.expires <= time.monotonic():
                winapi.close(value.handle)
                del self.items[key]

    def issue(self, owner, kind, handle):
        """Store получает владение handle, в том числе при отказе лимита."""
        with self.lock:
            self._expire()
            if self.closed:
                winapi.close(handle)
                raise OSError("Файловые области backend закрыты")
            if len(self.items) >= MAX_SCOPES or sum(x.owner == owner for x in self.items.values()) >= PER_OWNER:
                winapi.close(handle)
                raise OSError("Достигнут лимит закреплённых файловых объектов")
            key = secrets.token_hex(32)
            self.items[key] = Lease(owner, kind, handle, time.monotonic() + TTL)
            return key

    @contextmanager
    def borrow(self, owner, kind, key):
        with self.lock:
            self._expire()
            value = self.items.get(key)
            if value is None or value.owner != owner or value.kind != kind:
                raise PermissionError("Закреплённый объект устарел или принадлежит другому клиенту")
            copied = fs.duplicate(value.handle)
        with fs.owned(copied):
            yield copied

    def release(self, owner, key):
        with self.lock:
            value = self.items.get(key)
            if value is None:
                return
            if value.owner != owner:
                raise PermissionError("Закреплённый объект принадлежит другому клиенту")
            winapi.close(value.handle)
            del self.items[key]

    def close(self):
        with self.lock:
            self.closed = True
            for value in self.items.values():
                winapi.close(value.handle)
            self.items.clear()
