"""Протокол канала службы: имена, сообщения, права операций.

Сообщение — JSON в UTF-8, одно сообщение канала (режим PIPE_TYPE_MESSAGE) — один запрос или
ответ:
    запрос  {"id": 1, "op": "status", "args": {...}}
    ответ   {"id": 1, "ok": true, "result": ...}
            {"id": 1, "ok": false, "error": "текст", "type": "PermissionError"}
"""
import json
import os
import sys

from diag import edition

MAX_REQUEST = 1 << 20          # запрос клиента
MAX_REPLY = 32 << 20           # ответ службы (журнал защиты со сводками бывает большим)
PROTOCOL = 2

# уровни прав; описание — в ветке docs/ai-reference, ai/architecture/SERVICE.md
READ, CONTROL, WEAKEN, ADMIN = "read", "control", "weaken", "admin"

OPS = {
    "hello": READ,
    "status": READ,
    "events": READ,
    "protection.set": CONTROL,      # выключение и удаление папок — WEAKEN (core.weakens)
    "bases.reload": CONTROL,
    "bases.update": CONTROL,
    "quarantine.list": READ,
    "quarantine.add": CONTROL,
    "quarantine.delete": CONTROL,
    "quarantine.restore": WEAKEN,
    "threats.list": READ,
    "threats.get": READ,
    "threats.add": CONTROL,
    "threats.set_status": CONTROL,
    "threats.whitelist": WEAKEN,
    "threats.mark_path": CONTROL,
    "threats.dismiss": CONTROL,
    "whitelist.list": READ,
    "whitelist.add": WEAKEN,
    "whitelist.remove": CONTROL,
    "config.set": ADMIN,
    "access.status": READ,
    "access.valid": READ,
    "access.remaining": READ,
    "access.revoke": CONTROL,
    "access.unlock": CONTROL,
    "access.verify": CONTROL,
    "access.change": CONTROL,
    "access.create": CONTROL,
    "access.propose_exit": CONTROL,
    "access.propose_reset": CONTROL,
    "access.abandon": CONTROL,
    "access.propose": CONTROL,
    "access.approval_info": ADMIN,
    "access.approve": ADMIN,
    "access.result": CONTROL,
    # защиты с правами (service/guards.py); выключение — WEAKEN внутри операции
    "guards.state": READ,
    "guards.refresh": CONTROL,
    "guards.set": CONTROL,
    "stealer.decide": CONTROL,      # allow — WEAKEN
    "amsi.register": CONTROL,       # снять — WEAKEN
    "pslog.policy": CONTROL,        # выключить — WEAKEN
    "net.sensors": CONTROL,         # выключить — WEAKEN
    "story.get": ADMIN,
    # брандмауэр
    "firewall.block_ip": CONTROL,
    "firewall.block_program": CONTROL,
    "firewall.unblock": WEAKEN,
    # журнал действий службы
    "journal.list": READ,
    "journal.undo": WEAKEN,
    "journal.cleanup": CONTROL,
    # VPN с правами (service/vpnhost.py)
    "vpn.connect": CONTROL,
    "vpn.disconnect": CONTROL,
    "vpn.status": READ,
    "vpn.counters": READ,
    "vpn.release_block": CONTROL,
    # Разрешение задаёт только администратор установки, не настройка GUI.
    "launcher.status": READ,
    "launcher.open": CONTROL,
    "launcher.policy": ADMIN,
    "tool.start": CONTROL,
    "tool.poll": CONTROL,
    "tool.cancel": CONTROL,
    "tool.release": CONTROL,
    "tool.propose": CONTROL,
    "tool.approval_info": ADMIN,
    "tool.approve": ADMIN,
    "tool.approval_reject": ADMIN,
    "tool.approval_result": CONTROL,
    "tool.approval_abandon": CONTROL,
}

# исключения, которые проходят через канал как есть (остальные — ServiceError)
ERROR_TYPES = ("FileExistsError", "FileNotFoundError", "ValueError", "PermissionError",
               "NeedAdmin", "Refused")


def service_name() -> str:
    return "StretchBITService" + ("-test" if edition.is_test() else "")


def display_name() -> str:
    return "StretchBIT — защита" + (" (тест)" if edition.is_test() else "")


def pipe_name() -> str:
    if dev_mode():
        import hashlib
        from pathlib import Path
        root = os.path.normcase(str(Path(__file__).resolve().parent.parent))
        key = hashlib.sha256(root.encode("utf-8")).hexdigest()[:16]
        return r"\\.\pipe\sbit-dev-" + key + ("-test" if edition.is_test() else "")
    return r"\\.\pipe\sbit-service" + ("-test" if edition.is_test() else "")


DESCRIPTION = ("Движок антивируса StretchBIT: защита файлов, контроль запуска, защита от "
               "стилеров, AMSI, мониторинг сети, брандмауэр и VPN с правами системы. Окно "
               "программы работает без прав администратора и обращается к службе по каналу.")

DEV_ENV = "STRETCHBIT_SERVICE_DEV"   # из исходников: интерфейс ищет службу в консоли


def dev_mode() -> bool:
    """Запуск из исходников с ядром службы в консоли (python -m service --console)."""
    return not getattr(sys, "frozen", False) and os.environ.get(DEV_ENV) == "1"


def encode(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def decode(data: bytes):
    return json.loads(data.decode("utf-8"))


def request(rid: int, op: str, args: dict | None = None) -> bytes:
    return encode({"id": rid, "op": op, "args": args or {}})


def ok(rid, result) -> bytes:
    return encode({"id": rid, "ok": True, "result": result})


def fail(rid, error: str, kind: str = "ServiceError") -> bytes:
    return encode({"id": rid, "ok": False, "error": error, "type": kind})
