"""Пароль программы: DPAPI службы, сброс через UAC, ограниченные разрешения."""
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from pathlib import Path

import privatefiles
from service.passwordpolicy import ACCESS_VERSION, MAX_LEN, MIN_LEN, SCOPE_TITLES, duration

SCOPES = frozenset(SCOPE_TITLES)
TOOL_ACTIONS = frozenset({
    "drivers.disable", "vss.restore", "journal.undo_batch", "journal.legacy_undo",
})


def dpapi(data, protect):
    """User-scope DPAPI SYSTEM, не CRYPTPROTECT_LOCAL_MACHINE; без тихого fallback."""
    from service import winapi
    if winapi.current_sid() != "S-1-5-18":
        raise PermissionError("Хранилище пароля требует ядро под SYSTEM")
    from service.secretstore import crypt
    return crypt(data, protect)


def identity(client):
    from service import toolprocesses, winapi
    from service.toolbroker import owner
    principal = owner(client)
    handle = winapi.k32().OpenProcess(0x1000, False, client.pid)
    if not handle:
        raise PermissionError("Не удалось удостоверить экземпляр программы")
    try:
        birth = toolprocesses.creation(handle)
        if client.extra.get("birth") != birth:
            raise PermissionError("Экземпляр программы изменился; переподключите окно")
        return (*principal, birth)
    finally:
        winapi.close(handle)


def verifier(text):
    salt = secrets.token_hex(16)
    return {"salt": salt, "hash": derive(text, salt)}


def derive(text, salt):
    # Memory-hard KDF stdlib: ~32 MiB, фиксированные параметры, не из GUI/файла.
    return hashlib.scrypt(text.encode("utf-8"), salt=bytes.fromhex(salt),
                          n=32768, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32).hex()


def matches(text, record):
    return hmac.compare_digest(derive(text, record["salt"]), record["hash"])


def password(value):
    if not isinstance(value, str) or not MIN_LEN <= len(value) <= MAX_LEN or "\0" in value:
        raise ValueError(f"Длина пароля: от {MIN_LEN} до {MAX_LEN} символов")
    return value


class PasswordAuth:
    def __init__(self, folder, *, crypt=dpapi, principal=identity, clock=time.monotonic):
        self.path = Path(folder) / "admin-access" / "credentials.bin"
        self.crypt, self.principal, self.clock = crypt, principal, clock
        self.lock = threading.RLock()
        self.grants, self.pending = {}, {}
        self.failures = 0
        self.retry_at = 0.0

    def _load(self):
        privatefiles._check_path(self.path)
        try:
            encrypted = self.path.read_bytes()
        except FileNotFoundError:
            return None
        if not encrypted or len(encrypted) > 65536:
            raise PermissionError("Повреждено хранилище пароля; автоматический сброс запрещён")
        try:
            data = json.loads(self.crypt(encrypted, False))
            if set(data) != {"version", "password", "recovery"} or data["version"] != 1:
                raise ValueError("schema")
            for field in ("password", "recovery"):
                record = data[field]
                if record is not None and (not isinstance(record, dict) or
                        set(record) != {"salt", "hash"} or
                        not re.fullmatch(r"[0-9a-f]{32}", record["salt"]) or
                        not re.fullmatch(r"[0-9a-f]{64}", record["hash"])):
                    raise ValueError("verifier")
            if data["password"] is None and data["recovery"] is not None:
                raise ValueError("orphan recovery")
            return data
        except (ValueError, TypeError, KeyError) as error:
            raise PermissionError("Повреждено хранилище пароля; автоматический сброс запрещён") from error

    def _save(self, data):
        encrypted = self.crypt(json.dumps(data, separators=(",", ":")).encode("utf-8"), True)
        privatefiles.write_bytes(self.path, encrypted)
        # Только после устойчивой атомарной записи отзываются разрешения/заявки.
        self.grants.clear()
        self.pending.clear()
        self.failures = 0
        self.retry_at = 0.0

    def status(self):
        with self.lock:
            data = self._load()
            return {"version": ACCESS_VERSION, "custom": bool(data and data["password"]),
                    "initialized": data is not None}

    def _attempt(self):
        if self.clock() < self.retry_at:
            raise PermissionError("Слишком много попыток. Повторите позже")

    def _failed(self):
        self.failures += 1
        if self.failures >= 5:
            self.retry_at = self.clock() + min(300, 2 ** min(self.failures - 1, 9))
        raise PermissionError("Неверный пароль")

    def _check(self, text, data):
        if not data or not data["password"]:
            raise PermissionError("Пароль не задан. Требуется подтверждение Windows (UAC)")
        self._attempt()
        if not isinstance(text, str) or len(text) > MAX_LEN or not matches(text, data["password"]):
            self._failed()
        self.failures = 0

    @staticmethod
    def _scope(scope):
        if not isinstance(scope, str) or scope not in SCOPES:
            raise ValueError("Неизвестное разрешение")
        return scope

    def remaining_ms(self, client):
        """Единый срок для всех разрешённых функций этого экземпляра программы."""
        with self.lock:
            if not self.grants:
                return 0
            who = self.principal(client)
            left = int((self.grants.get(who, 0) - self.clock()) * 1000)
            if left <= 0:
                self.grants.pop(who, None)
                return 0
            return left

    def valid(self, client, scope):
        self._scope(scope)
        return self.remaining_ms(client) > 0

    def _drop_requests(self, who):
        self.pending = {key: item for key, item in self.pending.items()
                        if item["owner"] != who or item["state"] != "pending"}

    def revoke(self, client):
        with self.lock:
            who = self.principal(client)
            self.grants.pop(who, None)
            self._drop_requests(who)
            return True

    def _grant(self, who, seconds):
        now = self.clock()
        self.grants = {key: expires for key, expires in self.grants.items() if expires > now}
        if who not in self.grants and len(self.grants) >= 256:
            raise PermissionError("Слишком много временных разрешений")
        self.grants[who] = now + duration(seconds)
        self._drop_requests(who)
        return {"authorized": True, "seconds": seconds}

    def unlock(self, client, text, scope, seconds):
        with self.lock:
            self._scope(scope)
            duration(seconds)
            who = self.principal(client)
            self._check(text, self._load())
            return self._grant(who, seconds)

    def verify(self, client, text):
        """Свежая проверка для выхода или смены пароля без выдачи временных разрешений."""
        with self.lock:
            self.principal(client)
            self._check(text, self._load())
            return True

    def _propose(self, client, kind, scope="", seconds=0):
        who = self.principal(client)
        now = self.clock()
        self.pending = {key: value for key, value in self.pending.items() if value["expires"] > now}
        if len(self.pending) >= 16:
            raise PermissionError("Слишком много заявок подтверждения")
        ticket = secrets.token_hex(32)
        self.pending[ticket] = {"kind": kind, "owner": who, "scope": scope, "seconds": seconds,
                                "expires": now + 180, "state": "pending"}
        return {"ticket": ticket}

    def propose_scope(self, client, scope, seconds):
        with self.lock:
            self._scope(scope)
            duration(seconds)
            if self.status()["custom"]:
                raise PermissionError("Для собственного пароля требуется ввод пароля")
            return self._propose(client, "session", scope, seconds)

    def propose_exit(self, client):
        with self.lock:
            if self.status()["custom"]:
                raise PermissionError("Для выхода требуется пароль программы")
            return self._propose(client, "exit", "exit")

    def propose_reset(self, client):
        with self.lock:
            state = self.status()
            # До первой инициализации может действовать пароль старого GUI.
            if state["initialized"] and not state["custom"]:
                raise ValueError("Пароль уже снят")
            return self._propose(client, "reset")

    def create(self, client, new):
        """Первый пароль возможен только в пределах действующего входа через UAC."""
        with self.lock:
            if self.status()["custom"]:
                raise PermissionError("Пароль уже задан. Для смены введите текущий пароль")
            if not self.valid(client, "settings"):
                raise PermissionError("Войдите заново в режим администратора через UAC")
            self._save({"version": 1, "password": verifier(password(new)), "recovery": None})
            return {"created": True}

    def change(self, client, current, new):
        """Свежая проверка обязательна даже при наличии временного разрешения."""
        with self.lock:
            self.principal(client)
            data = self._load()
            self._check(current, data)
            password(new)
            if matches(new, data["password"]):
                raise ValueError("Новый пароль должен отличаться от текущего")
            # Формат v1 читается после обновления. Проверочные данные старого кода не переносим.
            self._save({"version": 1, "password": verifier(new), "recovery": None})
            return {"changed": True}

    def _ticket(self, ticket):
        if not isinstance(ticket, str) or not re.fullmatch(r"[0-9a-f]{64}", ticket):
            raise ValueError("Неверная заявка")
        item = self.pending.get(ticket)
        if item is None or item["expires"] <= self.clock():
            raise PermissionError("Заявка подтверждения устарела")
        return item

    def approval(self, client, ticket, *, approve=False):
        if client.elevated is not True:
            raise PermissionError("Подтверждение требует администратора Windows")
        with self.lock:
            item = self._ticket(ticket)
            if item["state"] != "pending" or client.session != item["owner"][1]:
                raise PermissionError("Заявка уже использована или принадлежит другому сеансу")
            state = self.status()
            reset = item["kind"] == "reset"
            if (reset and state["initialized"] and not state["custom"]) or (
                    not reset and state["custom"]):
                raise PermissionError("Состояние пароля изменилось")
            info = {"requester": item["owner"][0], "session": item["owner"][1],
                    "kind": item["kind"], "scope": item["scope"], "seconds": item["seconds"]}
            if approve:
                if reset:
                    # Оставляем отметку инициализации, чтобы старый локальный пароль не ожил.
                    self._save({"version": 1, "password": None, "recovery": None})
                elif item["kind"] == "session":
                    self._grant(item["owner"], item["seconds"])
                elif item["kind"] != "exit":
                    raise ValueError("Неизвестный тип подтверждения")
                # Для выхода достаточно квитанции. Общий доступ не создаётся.
                # Завершённая заявка хранит только квитанцию, без проверочных данных.
                self.pending[ticket] = {k: item[k] for k in ("owner", "expires")}
                self.pending[ticket]["state"] = "approved"
            return info

    def abandon(self, client, ticket):
        with self.lock:
            item = self._ticket(ticket)
            if item["owner"] != self.principal(client):
                raise PermissionError("Заявка другого экземпляра программы")
            if item["state"] == "pending":
                del self.pending[ticket]
            return True

    def result(self, client, ticket):
        with self.lock:
            item = self._ticket(ticket)
            if item["owner"] != self.principal(client):
                raise PermissionError("Заявка другого экземпляра программы")
            state = item["state"]
            if state == "approved":
                del self.pending[ticket]
            return {"state": state}
