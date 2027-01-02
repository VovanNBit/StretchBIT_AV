"""Сводки по фиксированной схеме. Архивы с полными журналами сюда не передаются."""
import io
import json
import logging
import platform
import re
import tempfile
import time
import zipfile
from collections import deque
from contextlib import contextmanager
from pathlib import Path

import appinfo
from diag import events as diagnostics
import datadirs

REPORTS_URL = appinfo.REPORTS_URL
SENDING_AVAILABLE = bool(REPORTS_URL)
MAX_BYTES = 2 * 2**20
MAX_RECORDS = 5000
FILES = {"essential": "events.jsonl", "extra": "events.jsonl", "vpn": "vpn-events.jsonl"}
_LEGACY = {"essential": "important.jsonl", "extra": "technical.jsonl"}
COMPONENTS = {"app", "crash", "service", "proc", "scanner", "vpn", "network", "updater", "qt"}
LEVELS = {10: "DEBUG", 20: "INFO", 30: "WARNING", 40: "ERROR", 50: "CRITICAL"}
ERRORS = {"OSError", "ValueError", "TypeError", "RuntimeError", "PermissionError",
          "FileNotFoundError", "TimeoutError", "MemoryError", "KeyError", "IndexError"}
ESSENTIAL_DETAILS = (
    "Версия и редакция StretchBIT, версия и разрядность Windows. Тип установки, код события, этап и "
    "длительность операции, код действия, известные модуль, функция и строка вызова. Только новые ошибки "
    "ERROR и CRITICAL без VPN. Время, раздел, уровень, тип исключения, числовой код "
    "и известные SHA-256 файлов. Без текстов ошибок, имён, путей и содержимого файлов. "
    "Кадры аварийного завершения отправляются только после отдельного подтверждения.")
EXTRA_DETAILS = (
    "Версия и издание StretchBIT, версия/разрядность Windows. Дополнительные технические "
    "события программы, источник баз, попытки, задержки, раздел окна, "
    "модель ЦП, ядра и потоки (в том числе P/E), объём ОЗУ, тип диска, семейство видеокарты, "
    "нагрузка ЦП и ОЗУ системы, ЦП и память окна, память и число дочерних процессов, "
    "категории срабатываний защиты без объектов и до 5 кодов событий перед ошибкой, "
    "модуль, функция, номер строки, тип запуска, время, раздел, уровень, тип и числовой код ошибки (если известны), "
    "известные SHA-256 файлов. Обычные события без ERROR и CRITICAL.\n\n"
    "Не передаются сырые строки app.log, тексты команд, содержимое файлов, имена и пути, "
    "имя пользователя/компьютера, IP/MAC, URL, ключи, снимки и комментарии. "
    "VPN-диагностика не включается без отдельного согласия.")
VPN_DETAILS = (
    "Версия и издание StretchBIT, версия/разрядность Windows. Тип установки. Отдельная диагностика VPN: "
    "время события, уровень и числовой код/тип ошибки (если известны), "
    "известные SHA-256 файлов. Только техническая сводка из отдельного журнала.\n\n"
    "Без сырых строк VPN-ядер, серверов, IP, доменов, истории посещений, профилей, "
    "подписок, UUID, паролей, токенов, маршрутов и конфигураций.")


def summary(record: logging.LogRecord) -> dict:
    from diag import anon
    component = record.name.removeprefix("sbit.").split(".", 1)[0]
    if component in ("feature", "ui", "res"):
        component = "app"
    data = {"time": int(record.created), "component": component if component in COMPONENTS else "other",
            "level": LEVELS.get(record.levelno, "INFO")}
    from diag import telemetry
    data.update(telemetry.describe(record))
    # Не копируем message, args, traceback, threadName и прочие произвольные строки.
    if record.exc_info and record.exc_info[0]:
        name = record.exc_info[0].__name__
        data["error"] = name if name in ERRORS else "Error"
        code = getattr(record.exc_info[1], "winerror", None)
        if isinstance(code, int) and 0 <= code < 2**32:
            data["code"] = code
    if data.get("event", "").startswith("ALERT_"):
        return data
    try:
        hashes = anon.known_file_hashes(record.getMessage())
        if hashes:
            data["sha256"] = hashes[:32]
    except Exception:  # noqa: BLE001, S110 — нельзя логировать из обработчика журнала рекурсивно
        pass
    return data


class SummaryFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps(summary(record), ensure_ascii=True, separators=(",", ":"))


def valid_record(raw, kind="extra") -> dict | None:
    """Повторный allowlist при экспорте, даже если локальный JSONL был изменён."""
    if not isinstance(raw, dict):
        return None
    stamp = raw.get("time")
    if type(stamp) is not int or not 0 <= stamp < 2**40:
        return None
    result = {"time": stamp, "component": raw.get("component"), "level": raw.get("level")}
    if not isinstance(result["component"], str) or not isinstance(result["level"], str):
        return None
    if result["component"] not in COMPONENTS | {"other"} or result["level"] not in LEVELS.values():
        return None
    if isinstance(raw.get("error"), str) and raw["error"] in ERRORS | {"Error"}:
        result["error"] = raw["error"]
    code = raw.get("code")
    if type(code) is int and 0 <= code < 2**32:
        result["code"] = code
    hashes = raw.get("sha256")
    if isinstance(hashes, list):
        clean = [s.lower() for s in hashes[:32]
                 if isinstance(s, str) and re.fullmatch(r"[a-fA-F0-9]{64}", s)]
        if clean:
            result["sha256"] = clean
    result.update(diagnostics.fields(raw, kind))
    if diagnostics.local_only(result):
        return None
    event = result.get("event", "")
    if event.startswith("ALERT_") or event in ("RESOURCE_SAMPLE", "ERROR_CONTEXT"):
        if kind != "extra" or result["level"] in ("ERROR", "CRITICAL"):
            return None
        result.pop("sha256", None)
    return result


def records(folder: Path, kind: str) -> list[dict]:
    names = [_LEGACY[kind]] if kind in _LEGACY else []
    names.extend((FILES[kind] + ".1", FILES[kind]))
    return [row for name in names for row in _read(folder / name, kind)][-MAX_RECORDS:]


def _read(path, kind):
    out = deque(maxlen=MAX_RECORDS)
    try:
        with path.open("rb") as stream:
            stream.seek(0, 2)
            stream.seek(max(0, stream.tell() - MAX_BYTES))
            # Обрезанная первая строка отбросится JSON-парсером.
            for line in stream.read(MAX_BYTES).decode("utf-8", "replace").splitlines():
                if len(line) > diagnostics.MAX_EVENT_BYTES:
                    continue
                try:
                    value = valid_record(json.loads(line), kind)
                except (ValueError, TypeError, RecursionError):
                    continue
                if value is not None:
                    if kind == "essential" and value["level"] not in ("ERROR", "CRITICAL"):
                        continue
                    if (kind == "vpn") != (value["component"] == "vpn"):
                        continue
                    out.append(value)
    except OSError:
        pass
    return list(out)


def crash_frames(folders, *, pid=None) -> list[dict]:
    """Из faulthandler берём только строку и хэш своего исходного модуля, не путь/код."""
    from diag import sourceindex
    index = sourceindex.load()
    frames = []
    for folder in folders:
        try:
            with (folder / "crash.log").open("rb") as stream:
                stream.seek(0, 2)
                stream.seek(max(0, stream.tell() - 65536))
                text = stream.read(65536).decode("utf-8", "replace")
        except OSError:
            continue
        if pid is not None:
            parts = text.split("--- запуск ")[1:]
            text = next((part for part in reversed(parts) if f" PID {pid} " in part.split("\n", 1)[0]), "")
        for _row, frame in sourceindex.frames(text, index):
            if frame:
                frames.append({"line": frame["line"], "sha256": frame["sha256"]})
    return frames[-64:]


def optional_scopes() -> dict[str, str]:
    """Допустимые пары kind и scope для API. Не дают права на сетевую передачу."""
    from ui import settings as cfg
    if not SENDING_AVAILABLE or not cfg.get("support/extra"):
        return {}
    scopes = {"extra": "extra"}
    if cfg.get("support/vpn"):
        scopes["vpn"] = "extra+vpn"
    return scopes


def collect(target: Path, kind: str = "essential") -> dict:
    """Локальный ZIP из фиксированной схемы. Это не отправка и не очередь."""
    from ui import settings as cfg
    if kind not in (*FILES, "crash"):
        raise ValueError("неизвестный вид диагностики")
    if kind in ("extra", "vpn") and not cfg.get("support/extra"):
        raise PermissionError("нет согласия на дополнительные сведения")
    if kind == "vpn" and not cfg.get("support/vpn"):
        raise PermissionError("нет отдельного согласия на сведения VPN")
    selected = "essential" if kind == "crash" else kind
    folders = {datadirs.LOGS.resolve(), (datadirs.APP_CACHE.parent / "logs").resolve()}
    events = [r for folder in folders for r in records(folder, selected)]
    if kind == "extra":
        from diag import telemetry
        events = list(telemetry.extended(events, 0, 2**40))
    elif kind in ("essential", "crash"):
        events = diagnostics.merge_freezes(events)
    frames = crash_frames(folders) if kind == "crash" else []
    payload, manifest = archive(kind, events, frames)
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    import os
    fd, name = tempfile.mkstemp(prefix="sbit-report-", suffix=".part", dir=target.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return manifest


def archive(kind, events, frames=()):
    """Одинаковый формат для локального экспорта и фоновой отправки."""
    from diag import edition
    events = [r for raw in events if (r := valid_record(raw, kind)) is not None
              and (kind == "vpn") == (r["component"] == "vpn")
              and (kind not in ("essential", "crash") or r["level"] in ("ERROR", "CRITICAL"))]
    if kind == "extra":
        events = [row for row in events if row["level"] not in ("ERROR", "CRITICAL")]
    if kind == "extra" and events:
        from diag import telemetry
        # Один снимок на пакет, не вытесняет последнее событие очереди.
        events[0].setdefault("event", "APP_ACTIVITY")
        events[0].update(telemetry.hardware())
    version = platform.version()
    safe_version = version if re.fullmatch(r"\d+(?:\.\d+){1,4}", version) else ""
    parts = safe_version.split(".")
    manifest = {"app": "StretchBIT", "version": appinfo.VERSION, "kind": kind,
                "edition": "test" if edition.is_test() else "release",
                "created": int(time.time()), "schema": 3, "installation": diagnostics.installation(),
                "windows_build": safe_version,
                "arch": "64" if platform.machine().lower() in ("amd64", "x86_64", "arm64", "aarch64")
                else "32", "events": len(events)}
    manifest["windows"] = {"caption": "Windows", "build": parts[2] if len(parts) >= 3 else "",
                           "arch": manifest["arch"]}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps(manifest, ensure_ascii=True))
        # Повторяющиеся события не должны выглядеть zip-бомбой для импортёра.
        z.writestr("events.jsonl", "".join(json.dumps(r, ensure_ascii=True) + "\n" for r in events),
                   compress_type=zipfile.ZIP_STORED)
        if kind == "crash":
            z.writestr("crash.json", json.dumps({"event": "unexpected_exit", "frames": frames}))
    return buffer.getvalue(), manifest


@contextmanager
def prepare_optional_report(kind: str):
    """На время вызова готовит URL и поля scope/report, без HTTP и постоянной очереди."""
    scope = optional_scopes().get(kind)
    if not scope:
        raise PermissionError("Автоматическая диагностика этого вида не разрешена.")
    with tempfile.TemporaryDirectory(prefix="stretchbit-report-") as folder:
        report = Path(folder) / "report.zip"
        collect(report, kind)
        if optional_scopes().get(kind) != scope:
            raise PermissionError("Согласие на диагностику отозвано.")
        yield REPORTS_URL, scope, report
