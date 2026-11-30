"""Короткоживущие ссылки на объекты, найденные backend, а не присланные GUI."""
import copy
import re
import secrets
import threading
import time
from dataclasses import dataclass

TTL = 600
MAX_ITEMS = 8192
PER_OWNER = 4096
MAX_WEIGHT = 8 * 1024 * 1024


@dataclass
class Selection:
    owner: tuple
    kind: str
    value: object
    stamp: object
    expires: float
    weight: int


class Catalog:
    def __init__(self):
        self.items = {}
        self.lock = threading.Lock()

    def issue(self, owner: tuple, kind: str, value, stamp=None) -> str:
        with self.lock:
            now = time.monotonic()
            self.items = {key: item for key, item in self.items.items() if item.expires > now}
            for key, item in self.items.items():
                if item.owner == owner and item.kind == kind and item.value == value and item.stamp == stamp:
                    item.expires = now + TTL
                    return key
            weight = len(repr(value)) + len(repr(stamp))
            limit = 1024 * 1024 if kind == "process-batch" else 128 * 1024
            if weight > limit or sum(item.weight for item in self.items.values()) + weight > MAX_WEIGHT:
                raise OSError("Достигнут лимит данных объектов инструментов")
            if len(self.items) >= MAX_ITEMS or sum(item.owner == owner for item in self.items.values()) >= PER_OWNER:
                raise OSError("Слишком много объектов инструментов; обновите список позже")
            key = secrets.token_hex(32)
            self.items[key] = Selection(owner, kind, copy.deepcopy(value), copy.deepcopy(stamp), now + TTL, weight)
            return key

    def get(self, owner: tuple, kind: str, key: str, *, consume=False) -> Selection:
        if not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key, re.ASCII):
            raise ValueError("Неверная ссылка на объект инструмента")
        with self.lock:
            item = self.items.get(key)
            if item is None or item.owner != owner or item.kind != kind or item.expires <= time.monotonic():
                raise PermissionError("Объект устарел или принадлежит другому клиенту; обновите список")
            if consume:
                del self.items[key]
            return copy.deepcopy(item)

    def clear(self, owner: tuple, kind: str) -> None:
        with self.lock:
            self.items = {key: item for key, item in self.items.items()
                          if item.owner != owner or item.kind != kind}
