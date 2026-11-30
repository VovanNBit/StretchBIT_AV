"""Карантин только защищённых файлов, найденных backend в машинном автозапуске."""
import hashlib
from pathlib import Path

LIMIT = 64 * 1024 * 1024


def fingerprint(path):
    import programfiles
    from service.toolops import _trusted_file
    _trusted_file(path)
    with programfiles.locked_input(path, path.parent) as (stream, _):
        if path.stat().st_size > LIMIT:
            raise PermissionError("Для большого защищённого файла нужен отдельный административный доступ")
        return hashlib.file_digest(stream, "sha256").hexdigest()


def select(operations, job, entry):
    from autoruns import actions
    from scanner import signature
    from service.toolautoruns import allowed
    from service.toolops import local_file
    path = Path(entry.exe)
    if not local_file(path):
        raise PermissionError("Системный карантин открывает только локальные защищённые файлы")
    if path.suffix.lower() not in {".exe", ".dll", ".sys", ".com", ".bat", ".cmd", ".ps1", ".js", ".vbs", ".lnk"}:
        raise PermissionError("Файл не является поддерживаемым объектом автозапуска")
    allowed(entry)
    if entry.exe:
        entry.sig_status = signature.inspect_signature(entry.exe).status
    permitted, reason = actions.can_quarantine(entry)
    if not permitted:
        raise PermissionError(reason)
    stamp = fingerprint(path)
    return operations.catalog.issue(job.owner, "autorun-file", {"path": str(path)}, stamp)


def quarantine(operations, job):
    import quarantine as storage
    import programfiles
    from recovery import journal
    from service import winapi
    from service.toolops import _trusted_file
    item = operations.catalog.get(job.owner, "autorun-file", job.request["ref"], consume=True)
    path = Path(item.value["path"])
    _trusted_file(path)
    with programfiles.locked_input(path, path.parent, deleting=True) as (stream, handle):
        if path.stat().st_size > LIMIT:
            raise PermissionError("Защищённый файл слишком большой")
        qid = storage.quarantine_stream(
            stream, str(path), "Системный автозапуск", sid=job.owner[0],
            expected_sha256=item.stamp, delete=lambda: winapi.delete_by_handle(handle))
    journal.log_action(f"Файл автозапуска {path.name} помещён в карантин", "tool.file",
                       {"tool_owner": job.owner[0], "tool_admin_undo": True,
                        "source": str(path), "id": qid, "sha256": item.stamp})
    return f"Файл {path.name} помещён в карантин. Восстановление системного файла требует администратора."


def undo(data):
    import programfiles
    import quarantine as storage
    from service.toolops import _trusted_parent
    path = Path(data["source"])
    _trusted_parent(path)
    meta = storage._read_meta(data["id"])
    if meta.get("sid") != data["tool_owner"] or meta.get("original_path") != str(path) or \
            meta.get("sha256") != data["sha256"]:
        raise ValueError("Метаданные карантина не соответствуют действию")
    with programfiles.output(path) as stream:  # CREATE_NEW, не затирать появившиеся файлы.
        storage.restore_stream(data["id"], stream, str(path), whitelist=False)
    programfiles.publish_acl(path)
    return "Системный файл восстановлен без перезаписи посторонних файлов"
