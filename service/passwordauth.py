"""Пароль программы: DPAPI службы, одноразовое восстановление, ограниченные разрешения."""
import hashlib
import hmac
import json
import re
import secrets
import string
import threading
import time
from pathlib import Path

import privatefiles
from service.passwordpolicy import SCOPE_TITLES

GRANT_SECONDS = 300
SCOPES = frozenset(SCOPE_TITLES)
TOOL_ACTIONS = frozenset({
    "drivers.disable", "vss.restore", "journal.undo_batch", "journal.legacy_undo",
})
MIN_LEN, MAX_LEN = 6, 64
CODE_PATTERN = re.compile(r"[0-9a-zA-Z]{4}-[0-9a-zA-Z]{2}-[0-9a-zA-Z]{3}-[0-9a-zA-Z]")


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


def new_code():
    alphabet = string.ascii_letters + string.digits
    raw = "".join(secrets.choice(alphabet) for _ in range(10))
    return f"{raw[:4]}-{raw[4:6]}-{raw[6:9]}-{raw[9:]}"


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

    def status(self):
        with self.lock:
            data = self._load()
            return {"version": 1, "custom": bool(data and data["password"]),
                    "recovery": bool(data and data["recovery"]), "initialized": data is not None}

    def _attempt(self):
        if self.clock() < self.retry_at:
            raise PermissionError("Слишком много попыток. Повторите позже")

    def _failed(self):
        self.failures += 1
        if self.failures >= 5:
            self.retry_at = self.clock() + min(300, 2 ** min(self.failures - 1, 9))
        raise PermissionError("Неверный пароль или код восстановления")

    def _check(self, text, data):
        self._attempt()
        if not isinstance(text, str) or len(text) > MAX_LEN:
            self._failed()
        if data and data["password"]:
            valid = matches(text, data["password"])
        else:
            from service.passwordpolicy import DEFAULT_HASH, DEFAULT_SALT
            digest = hashlib.sha256((DEFAULT_SALT + text.lower()).encode("utf-8")).hexdigest()
            valid = hmac.compare_digest(digest, DEFAULT_HASH)
        if not valid:
            self._failed()
        self.failures = 0

    @staticmethod
    def _scope(scope):
        if not isinstance(scope, str) or scope not in SCOPES:
            raise ValueError("Неизвестное разрешение")
        return scope

    def valid(self, client, scope):
        with self.lock:
            now = self.clock()
            self.grants = {key: expires for key, expires in self.grants.items() if expires > now}
            self._scope(scope)
            if not self.grants:
                return False
            return self.grants.get((self.principal(client), self._scope(scope)), 0) > now

    def _grant(self, who, scope):
        now = self.clock()
        self.grants = {key: expires for key, expires in self.grants.items() if expires > now}
        if len(self.grants) >= 256:
            raise PermissionError("Слишком много временных разрешений")
        self.grants[(who, scope)] = now + GRANT_SECONDS
        return {"authorized": True, "seconds": GRANT_SECONDS}

    def unlock(self, client, text, scope):
        with self.lock:
            who, scope = self.principal(client), self._scope(scope)
            data = self._load()
            self._check(text, data)
            if not (data and data["password"]):
                raise PermissionError("При дефолтном пароле требуется UAC")
            return self._grant(who, scope)

    def verify(self, client, text):
        """Свежая проверка для смены пароля, без выдачи временных разрешений."""
        with self.lock:
            self.principal(client)
            self._check(text, self._load())
            return True

    def propose_scope(self, client, scope):
        with self.lock:
            who, scope = self.principal(client), self._scope(scope)
            if scope == "tools":
                raise ValueError("Для инструментов UAC подтверждает конкретную операцию")
            if self.status()["custom"]:
                raise PermissionError("Для собственного пароля требуется ввод пароля")
            now = self.clock()
            self.pending = {key: value for key, value in self.pending.items() if value["expires"] > now}
            if len(self.pending) >= 16:
                raise PermissionError("Слишком много заявок подтверждения")
            ticket = secrets.token_hex(32)
            self.pending[ticket] = {"kind": "scope", "owner": who, "scope": scope,
                                    "expires": now + 180, "state": "pending"}
            return {"ticket": ticket}

    def change(self, client, current, new=None):
        """Текущий пароль обязателен; первое создание дополнительно утверждает UAC."""
        with self.lock:
            who = self.principal(client)
            data = self._load()
            self._check(current, data)
            if new is not None:
                password(new)
                from service.passwordpolicy import DEFAULT_HINT
                if new.lower() == DEFAULT_HINT.lower():
                    raise ValueError("Собственный пароль должен отличаться от дефолтного")
                if data and data["password"] and matches(new, data["password"]):
                    raise ValueError("Новый пароль должен отличаться от текущего")
            if not (data and data["password"]):
                if new is None:
                    raise ValueError("Уже действует пароль по умолчанию")
                # Секреты не передаются в argv UAC-helper; в заявке только проверочные данные.
                code = new_code()
                record = {"version": 1, "password": verifier(new), "recovery": verifier(code)}
                now = self.clock()
                self.pending = {key: value for key, value in self.pending.items() if value["expires"] > now}
                if len(self.pending) >= 16:
                    raise PermissionError("Слишком много заявок регистрации пароля")
                ticket = secrets.token_hex(32)
                self.pending[ticket] = {"owner": who, "expires": now + 180, "record": record,
                                        "state": "pending", "kind": "password"}
                return {"ticket": ticket, "code": code}
            record = {"version": 1, "password": verifier(new) if new is not None else None,
                      "recovery": data["recovery"] if new is not None else None}
            self._save(record)
            return {"changed": True}

    def recover(self, client, code):
        """Сброс к дефолтному паролю: погашение кода и отзыв прав одной записью."""
        with self.lock:
            self.principal(client)
            self._attempt()
            data = self._load()
            if not isinstance(code, str) or not CODE_PATTERN.fullmatch(code) or \
                    not (data and data["recovery"]) or not matches(code, data["recovery"]):
                self._failed()
            self._save({"version": 1, "password": None, "recovery": None})
            self.failures = 0
            return {"reset": True}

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
            if item["state"] != "pending" or self.status()["custom"]:
                raise PermissionError("Заявка уже использована или пароль изменился")
            info = {"requester": item["owner"][0], "session": item["owner"][1],
                    "kind": item["kind"], "scope": item.get("scope", "")}
            if approve:
                if item["kind"] == "password":
                    self._save(item["record"])
                else:
                    self._grant(item["owner"], item["scope"])
                # Завершённая заявка хранит только квитанцию, без проверочных данных.
                self.pending[ticket] = {k: item[k] for k in ("owner", "expires")}
                self.pending[ticket]["state"] = "approved"
            return info

    def result(self, client, ticket):
        with self.lock:
            item = self._ticket(ticket)
            if item["owner"] != self.principal(client):
                raise PermissionError("Заявка другого экземпляра программы")
            state = item["state"]
            if state == "approved":
                del self.pending[ticket]
            return {"state": state}
