"""Сведения о программе одним .zip — расширенный локальный архив для разбора сбоя.

Состав архива:
    manifest.json  — программа, версия, издание (test/release), Windows, время сбора;
    snapshot.txt   — настройки, отличные от стандартных, базы, ядра VPN, мешающие программы,
                     характеристики компьютера (diag/snapshot, diag/specs);
    logs/          — всё из logs/ (app.log с ротацией, crash.log, session.json, specs.json,
                     feature_runs.json, yara_errors.log...);
    service-logs/  — журналы службы (service.log, service-stdout.log из папки программы:
                     окно без прав пишет свои журналы в %LOCALAPPDATA%, а служба — туда);
  тестовая версия или явный developer=True (кнопка обеих редакций):
    feedback/      — комментарии testpanel (comments.jsonl, .log); снимки .png — только
                     с include_screenshots=True (не обезличиваются, по умолчанию нет);
    features/      — статусы функций: status.json и status.txt (как на странице
                     «Тестирование»), эталон «Исправно» baseline.json.

Текстовые файлы ещё раз проходят diag.anon.scrub: app.log обезличен при записи, но crash.log
(faulthandler) и старые журналы — нет. Снимки экрана (.png) — как есть.
Разбор присланного архива у разработчика — dev_tools/diagnostics/import_reports.py.
"""
import json
import platform
import time
import zipfile
import os
import stat
import tempfile
import re
from pathlib import Path

import appinfo
from diag import edition, features
from diag.anon import scrub
import datadirs

LOGS = datadirs.LOGS
SERVICE_LOGS = datadirs.APP_CACHE.parent / "logs"   # папка программы: журналы службы
FEEDBACK = datadirs.REPORTS / "feedback"
TEXT_EXTS = {".log", ".txt", ".json", ".jsonl", ".csv"}
MAX_FILE = 64 * 2 ** 20   # больше — обрезается до последних MAX_FILE байт (журнал разросся)
MAX_TOTAL = 128 * 2 ** 20
MAX_FILES = 256
EXTENDED_DETAILS = (
    "Расширенный локальный архив: app.log и его ротация, crash.log со стеками, журналы "
    "службы, доступные журналы ядра и мастера ZIP, снимок состояния программы и Windows, "
    "статусы функций и комментарии тестирования.\n\n"
    "Тексты проходят маскирование, но полная анонимность НЕ гарантируется: старые логи, "
    "стеки и комментарии могут содержать личные сведения. Не публикуйте ZIP открыто; "
    "проверьте его перед ручной передачей разработчику.\n\n"
    "VPN-логи и снимки экрана включаются только отдельными галочками. Профили, ключи, "
    "пароли, карантин, дампы памяти и личные документы не собираются. Архив сохраняется только локально.")


def default_name(now: float | None = None) -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    return f"logs-{appinfo.SHORT_NAME}-v{appinfo.VERSION}-{stamp}.zip"


def windows_info() -> dict:
    """Версия Windows: из кэша diag/specs (без нового сбора), иначе platform."""
    from diag import specs
    data = (specs.cached() or {}).get("os") or {}
    if data.get("build"):
        return {"caption": data.get("caption", ""), "display_version": data.get("display_version", ""),
                "build": str(data.get("build", "")), "ubr": data.get("ubr"),
                "arch": data.get("arch", "")}
    ver = platform.version()            # 10.0.26100
    build = ver.rsplit(".", 1)[-1]
    caption = f"Windows {'11' if build.isdigit() and int(build) >= 22000 else platform.release()}"
    return {"caption": caption, "display_version": "", "build": build, "ubr": None,
            "arch": platform.machine()}


def feature_status() -> list[dict]:
    """Статус каждой функции: как точка на странице «Тестирование»."""
    runs, ref = features.runs(), features.baseline()
    out = []
    for f in features.FEATURES.values():
        last, base = runs.get(f.id), ref.get(f.id)
        if last and last.get("ok") is False:
            state = "error"
        elif base:
            state = "verified"
        elif last:
            state = "ran"
        else:
            state = "not_run"
        out.append({"id": f.id, "title": f.title, "area": f.area, "state": state,
                    "last_run": last, "verified": base})
    return out


STATE_TEXT = {"error": "ОШИБКА", "verified": "исправно (отмечено)",
              "ran": "запускалось, не отмечено", "not_run": "не запускалось"}


def _status_text(items: list[dict]) -> str:
    lines = []
    for it in items:
        line = f"[{STATE_TEXT[it['state']]}] {it['title']} ({it['id']}, {it['area']})"
        last = it.get("last_run")
        if last:
            when = time.strftime("%d.%m.%Y %H:%M", time.localtime(last.get("time", 0)))
            line += f"\n    последний запуск {when}, {last.get('duration')} с"
            if last.get("errors"):
                line += ": " + "; ".join(last["errors"])
        if it.get("verified"):
            v = it["verified"]
            line += f"\n    отмечено исправным {v.get('verified_at')} (версия {v.get('version')})"
        lines.append(line)
    return "\n".join(lines) + "\n"


def _read(path: Path) -> bytes:
    import privatefiles
    privatefiles._check_path(path)
    with open(path, "rb") as f:
        size = f.seek(0, 2)
        f.seek(max(0, size - MAX_FILE))
        return f.read(MAX_FILE)


def _add_file(z: zipfile.ZipFile, path: Path, arcname: str, budget=None) -> None:
    text = path.suffix.lower() in TEXT_EXTS or re.search(r"\.log\.\d+$", path.name, re.I)
    if not text and path.suffix.lower() != ".png":
        return
    data = _read(path)
    if text:
        data = scrub(data.decode("utf-8", errors="replace")).encode("utf-8")
    if budget is not None:
        if budget["files"] >= MAX_FILES or budget["bytes"] + len(data) > MAX_TOTAL:
            budget["limited"] = True
            return
        budget["files"] += 1
        budget["bytes"] += len(data)
    # Повторяющийся технический лог не должен выглядеть ZIP-бомбой для импортёра.
    z.writestr(arcname, data, zipfile.ZIP_STORED)


def _add_archive_logs(z, progress, budget):
    import archive_runtime
    folder = archive_runtime.data_dir()
    names = {"archive-setup.json", "archive-host.log"}
    names.update(f"archive-host.log.{i}" for i in range(1, 6))
    return _add_folder(z, folder, "archive-logs", progress, skip=lambda p: p.name not in names,
                       budget=budget, flat=True)


def _add_folder(z: zipfile.ZipFile, folder: Path, prefix: str, progress=None, skip=None, budget=None,
                *, flat=False) -> int:
    count = 0
    import privatefiles
    try:
        if not folder.is_dir():
            return 0
        privatefiles._check_path(folder)
    except OSError:
        return 0
    for parent, directories, files in os.walk(folder, followlinks=False):
        def regular(path):
            try:
                value = path.lstat()
                return not stat.S_ISLNK(value.st_mode) and not getattr(value, "st_file_attributes", 0) & 0x400
            except OSError:
                return False
        directories[:] = [] if flat else sorted(name for name in directories if regular(Path(parent) / name))
        for name in sorted(files):
            path = Path(parent) / name
            if not regular(path) or skip is not None and skip(path):
                continue
            if budget and (budget["files"] >= MAX_FILES or budget["bytes"] >= MAX_TOTAL):
                budget["limited"] = True
                return count
            try:
                before = len(z.namelist())
                _add_file(z, path, f"{prefix}/{path.relative_to(folder).as_posix()}", budget)
                count += len(z.namelist()) - before
                if progress:
                    progress(f"{prefix}/{path.name}")
            except OSError:
                continue
    return count


def _snapshot() -> str:
    lines = []
    try:
        from diag import snapshot
        lines += snapshot.lines(passive=True)
    except Exception as e:  # noqa: BLE001 — сбор сведений не должен падать
        lines.append(f"Снимок не собран: {e}")
    try:
        from diag import specs
        lines += ["", "Компьютер:"] + ["  " + s for s in specs.describe(specs.cached())]
    except Exception as e:  # noqa: BLE001
        lines.append(f"Характеристики не собраны: {e}")
    return scrub("\n".join(lines)) + "\n"


def collect(target: Path, progress=None, include_screenshots: bool = False,
            include_vpn: bool = False, *, developer: bool = False) -> dict:
    """Собрать архив в target. Возвращает manifest (с числом файлов по разделам).
    Это старый расширенный ЛОКАЛЬНЫЙ архив разработчика, не формат отправки.
    Минимальная сводка остаётся отдельным форматом diag.support.collect.
    include_screenshots/VPN — только явное отдельное включение, по умолчанию нет."""
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    # что скрывать: свои адреса, профили и серверы VPN (vpn/last_profile в снимке настроек,
    # старые строки журналов, записанные до регистрации) — повторная регистрация безвредна
    from diag import anon
    anon.register_adapters()
    anon.register_vpn_profiles()
    test = edition.is_test()
    manifest = {
        "app": appinfo.APP_NAME, "version": appinfo.VERSION, "edition": edition.edition(),
        "frozen": features.is_frozen(),
        "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "windows": windows_info(),
        "files": {},
        "kind": "extended_local",
        "sending": False,
        "vpn_logs": include_vpn,
        "screenshots": include_screenshots,
        "service": service_state(),
    }
    fd, name = tempfile.mkstemp(prefix="sbit-debug-", suffix=".part", dir=target.parent)
    os.close(fd)
    tmp = Path(name)
    budget = {"files": 0, "bytes": 0, "limited": False}
    def excluded(path):
        name = path.name.lower()
        return (not include_screenshots and path.suffix.lower() == ".png" or
                not include_vpn and name.startswith(("vpn-", "vpn.", "xray", "sing-box")) or
                any(word in name for word in ("profile", "secret", "password", "token", "credential", "key")))
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            manifest["files"]["logs"] = _add_folder(
                z, LOGS, "logs", progress, skip=excluded, budget=budget)
            if SERVICE_LOGS.resolve() != LOGS.resolve():
                manifest["files"]["service-logs"] = _add_folder(
                    z, SERVICE_LOGS, "service-logs", progress,
                    skip=lambda p: excluded(p) or p.parent != SERVICE_LOGS or
                    not p.name.lower().startswith("service"), budget=budget)
            manifest["files"]["archive-logs"] = _add_archive_logs(z, progress, budget)
            z.writestr("snapshot.txt", _snapshot(), zipfile.ZIP_STORED)
            from diag import crashdetail
            detail = crashdetail.describe([LOGS, SERVICE_LOGS])
            manifest["build_id"] = detail["build_id"]
            z.writestr("crash-details.json", json.dumps(detail, ensure_ascii=False, indent=1),
                       zipfile.ZIP_STORED)
            if test or developer:
                manifest["files"]["feedback"] = _add_folder(
                    z, FEEDBACK, "feedback", progress, skip=excluded, budget=budget)
                items = feature_status()
                z.writestr("features/status.json", scrub(json.dumps(items, ensure_ascii=False, indent=1)),
                           zipfile.ZIP_STORED)
                z.writestr("features/status.txt", scrub(_status_text(items)), zipfile.ZIP_STORED)
                if features.BASELINE_FILE.is_file():
                    _add_file(z, features.BASELINE_FILE, "features/baseline.json", budget)
                manifest["files"]["features"] = len(items)
            manifest["limited"] = budget["limited"]
            z.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=1))
        tmp.replace(target)
    finally:
        tmp.unlink(missing_ok=True)
    return manifest


def service_state():
    """Только локальная проверка состояния; не запускать службу и не открывать сеть."""
    from service import protocol, scm
    try:
        value = scm.query(protocol.service_name())
        if value is None:
            return {"state": "missing_or_inaccessible"}
        return {key: int(value[key]) for key in ("state", "pid", "exit_code")}
    except (OSError, ValueError, TypeError, KeyError):
        return {"state": "query_failed"}
