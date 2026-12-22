"""Доступ настроек через ядро; прежний PasswordGate — только чтение/миграция legacy."""
import hashlib
import secrets
from pathlib import Path

import userdata

from service import passwordpolicy
from service.passwordpolicy import (
    ACCESS_VERSION, DEFAULT_HASH, DEFAULT_SALT, MAX_LEN, MIN_LEN,
)

DEFAULT_HINT = passwordpolicy.DEFAULT_HINT  # совместимость с PasswordGate
PASSWORDS_FILE = userdata.ADMIN_DIR / "passwords.txt"  # папка конфигурации пользователя
PBKDF2_PREFIX = "pbkdf2:"
PBKDF2_ROUNDS = 200_000
DEFAULT_OFF = "default:off"     # строка в PASSWORDS_FILE: пароль по умолчанию убран
HEADER = ("# Хэши допустимых паролей (не сами пароли).\n"
          "# Задаётся на вкладке «Отладка».\n")


class PasswordGate:
    """Совместимость прежнего формата; не авторизация системных операций."""

    def __init__(self, path: Path = PASSWORDS_FILE, default: tuple[str, str] | None = None):
        self.path = path
        self._default = (DEFAULT_SALT, DEFAULT_HASH) if default is None else default
        self._salt, self._hashes, self._default_off = self._load()

    def _load(self) -> tuple[str, set[str], bool]:
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return "", set(), False
        salt, hashes, off = "", set(), False
        for line in (s.strip() for s in lines):
            if not line or line.startswith("#"):
                continue
            if line == DEFAULT_OFF:
                off = True
            elif line.startswith("salt:"):
                salt = line[5:]
            else:
                hashes.add(line.lower())
        return salt, hashes, off and bool(hashes)  # без своего пароля «убран» не действует

    def _save(self, salt: str, hashes: set[str], default_off: bool) -> None:
        if not hashes and not default_off:
            self.path.unlink(missing_ok=True)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            body = HEADER + (DEFAULT_OFF + "\n" if default_off else "")
            body += f"salt:{salt}\n" + "".join(h + "\n" for h in sorted(hashes))
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(body, encoding="utf-8")
            tmp.replace(self.path)
        self._salt, self._hashes, self._default_off = self._load()

    @staticmethod
    def _hash(salt: str, text: str) -> str:
        """Прежний вид (один проход SHA-256): пароль по умолчанию и пароли, заданные в
        прежних версиях. Новые пароли — _strong."""
        return hashlib.sha256((salt + text.lower()).encode("utf-8")).hexdigest()

    @staticmethod
    def _strong(salt: str, text: str) -> str:
        """PBKDF2-HMAC-SHA256, 200 000 проходов: перебор украденного файла паролей в сотни
        тысяч раз медленнее. Регистр по-прежнему не учитывается."""
        raw = hashlib.pbkdf2_hmac("sha256", text.lower().encode("utf-8"),
                                  salt.encode("utf-8"), PBKDF2_ROUNDS)
        return PBKDF2_PREFIX + raw.hex()

    def has_default(self) -> bool:
        """Действует ли пароль по умолчанию (и показывается ли подсказка)."""
        return bool(self._default[1]) and not self._default_off

    def has_own_password(self) -> bool:
        return bool(self._hashes)

    def has_password(self) -> bool:
        return self.has_own_password() or self.has_default()

    def check(self, typed: str) -> bool:
        """Верен ли пароль (без учёта регистра)."""
        text = typed.strip()[:MAX_LEN]
        if self._hashes:
            strong = any(h.startswith(PBKDF2_PREFIX) for h in self._hashes)
            if strong and self._strong(self._salt, text) in self._hashes:
                return True
            if self._hash(self._salt, text) in self._hashes:
                return True
        return self.has_default() and self._hash(self._default[0], text) == self._default[1]

    def set_password(self, password: str) -> None:
        """Задаёт свой пароль (заменяет прежний свой)."""
        if len(password) < MIN_LEN or len(password) > MAX_LEN:
            raise ValueError(f"Длина пароля: от {MIN_LEN} до {MAX_LEN} символов")
        salt = secrets.token_hex(8)
        self._save(salt, {self._strong(salt, password)}, self._default_off)

    def remove_password(self) -> None:
        """Убирает свой пароль. Нельзя, если пароль по умолчанию тоже убран."""
        if self._default_off:
            raise ValueError("Сначала верните пароль по умолчанию: иначе не останется ни "
                             "одного пароля")
        self._save("", set(), False)

    def set_default_enabled(self, enabled: bool) -> None:
        """Убрать или вернуть пароль по умолчанию. Убрать можно только при своём пароле."""
        if not enabled and not self._hashes:
            raise ValueError("Сначала задайте свой пароль: иначе не останется ни одного")
        self._save(self._salt, self._hashes, not enabled)


class RemoteGate:
    """Фасад UI: никакого доверенного хэша или разрешения в пользовательском файле."""

    def __init__(self):
        from ui.passworddialogs import install_bridge
        install_bridge()

    def status(self):
        from service.passwordclient import call
        state = call("status")
        if state.get("version") != ACCESS_VERSION:
            raise OSError("Для управления паролем обновите системное ядро StretchBIT")
        return state

    def legacy(self):
        state = self.status()
        if state["initialized"]:
            return None
        # При переносе принимаем только собственный пароль старого профиля.
        gate = PasswordGate(default=("", ""))
        return gate if gate.has_own_password() else None

    def has_own_password(self):
        return self.status()["custom"] or self.legacy() is not None

    def check(self, typed, *, scope, seconds):
        from service.passwordclient import approve_scope, call
        legacy = self.legacy()
        if legacy is not None and scope == "settings":
            if not legacy.check(typed):
                raise PermissionError("Неверный текущий пароль")
            # Локальный файл сам по себе не даёт прав ядра.
            return approve_scope(scope, seconds)
        return call("unlock", password=typed, scope=scope, seconds=seconds)["authorized"] is True

    def verify(self, typed):
        from service.passwordclient import call
        legacy = self.legacy()
        if legacy is not None:
            if not legacy.check(typed):
                raise PermissionError("Неверный текущий пароль")
            return True
        return call("verify", password=typed) is True

    def create(self, new):
        from service.passwordclient import call
        if call("create", new=new).get("created") is not True:
            raise OSError("Ядро не подтвердило создание пароля")

    def change(self, current, new):
        from service.passwordclient import call
        legacy = self.legacy()
        if legacy is not None:
            if not legacy.check(current):
                raise PermissionError("Неверный текущий пароль")
            if legacy.check(new):
                raise ValueError("При переносе задайте новый пароль, отличный от прежнего")
            # Ядро проверит разрешение UAC, полученное при входе.
            self.create(new)
            return
        if call("change", current=current, new=new).get("changed") is not True:
            raise OSError("Ядро не подтвердило смену пароля")


def load_gate():
    return RemoteGate()


def ask_password(parent, gate, scope="settings") -> bool:
    from ui.passworddialogs import authorize
    return authorize(parent, scope, gate=gate)
