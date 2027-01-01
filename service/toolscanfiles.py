"""Анализ недоступного исполняемого файла: handle клиента, закрытый путь, без выдачи байтов."""
import ctypes
import hashlib
import os
from pathlib import Path

OPERATIONS = frozenset({"files.inspect", "files.scan"})
REFERENCED = frozenset({"files.scan"})
MAX_FILE = 64 * 1024 * 1024
_signatures = None
EXECUTABLE = {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx",
              ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf"}


def stamp(handle):
    from service import winapi
    winapi.check_disk_file(handle)
    info = winapi.BY_HANDLE_FILE_INFORMATION()
    if not winapi.k32().GetFileInformationByHandle(handle, ctypes.byref(info)):
        raise winapi.os_error()
    if info.dwFileAttributes & 0x400:
        raise PermissionError("Сканер ядра не открывает reparse-файлы")
    return [info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow,
            info.nFileSizeHigh, info.nFileSizeLow,
            info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime]


def validate_path(path):
    from service.toolops import _trusted_path
    if path.suffix.lower() not in EXECUTABLE:
        raise PermissionError("Привилегированный анализ поддерживает только исполняемые файлы и скрипты")
    # Никаких UNC, junction, личных каталогов или user-controlled файлов от SYSTEM.
    _trusted_path(path, file_leaf=True)


def reset_bases():
    global _signatures
    _signatures = None


def analyze(data, path):
    """Только собственные базы хэшей/YARA и эвристика по байтам; никаких путей из образца."""
    from scanner import engine, risk
    evidence = risk.Evidence()
    from scanner.hashing import load_all_signatures
    from processmanager.memscan import get_rules
    from scanner.yara_engine import match_details
    from scanner.yara_policy import STRONG, file_review, rule_tier
    from scanner.heuristics import analyze_pe, get_threshold
    global _signatures
    if _signatures is None:
        _signatures = load_all_signatures(Path(__file__).resolve().parent.parent / "signatures")
    digest = hashlib.sha256(data).hexdigest()
    reason = engine.hash_verdict(len(data), digest, hashlib.md5(data).hexdigest(), _signatures)
    if not reason:
        rules = get_rules("all")
        if rules is None:
            raise OSError("Нет правил YARA для привилегированной проверки файла")
        matches = match_details(rules, path, data=data)
        evidence.rules(matches)
        if any(rule_tier(m) == STRONG for m in matches) or file_review(matches):
            # Без проверки подписи своим токеном не обещаем подтверждённую угрозу.
            reason = engine.CHECK_PREFIX + ", ".join(sorted({match.rule for match in matches})[:64])
        else:
            report = analyze_pe(path, data)
            evidence.heuristics(report)
            if report.score >= get_threshold():
                reason = "Heuristic: " + report.summary()
    engine.observe_file(digest, evidence, reason)
    return {"sha256": digest, "reason": reason, "layers": ["hash", "yara", "heuristics"],
            "note": "Архивы, отзыв сертификата и анализ соседних файлов этим маршрутом не выполняются"}


def run(operations, job):
    from service import winapi
    if job.action == "files.inspect":
        handle = winapi.take_handle(job.owner[2], job.request["handle"])
        try:
            identity = stamp(handle)
            path = Path(winapi.final_path(handle))
            validate_path(path)
            if (identity[3] << 32 | identity[4]) > MAX_FILE:
                raise PermissionError("Файл превышает лимит привилегированного анализа (64 МиБ)")
            return {"ref": operations.catalog.issue(job.owner, "scan-file", {"path": str(path)}, identity)}
        finally:
            winapi.close(handle)
    item = operations.catalog.get(job.owner, "scan-file", job.request["ref"], consume=True)
    path = Path(item.value["path"])
    validate_path(path)
    handle = winapi.open_file(str(path), winapi.GENERIC_READ, winapi.FILE_SHARE_READ, winapi.OPEN_EXISTING)
    try:
        if stamp(handle) != item.stamp or Path(winapi.final_path(handle)) != path:
            raise ValueError("Файл изменился после выбора")
        fd = winapi.fd_from_handle(handle, False)
        handle = None  # CRT теперь владеет исходным handle.
        with os.fdopen(fd, "rb") as stream:
            data = stream.read(MAX_FILE + 1)
            if len(data) > MAX_FILE:
                raise PermissionError("Файл превысил лимит анализа")
            return analyze(data, path)
    finally:
        winapi.close(handle)
