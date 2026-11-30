"""Возврат личных документов VSS: исходный SID, закреплённый родитель, CREATE_NEW и CAS."""
import hashlib
import os
import re
import uuid
from contextlib import contextmanager, nullcontext
from pathlib import Path

from service import scopedfs as fs, winapi
from service.toolpermissions import NeedAdmin
from service.toolwalk import directory
from service.toolusb import parent_handle

OPERATIONS = frozenset({"vss.plan", "vss.restore"})
REFERENCED = frozenset({"vss.restore"})
MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
DEVICE = re.compile(r"\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy[0-9]+", re.IGNORECASE)


def profile_path(sid):
    import winreg
    import ntpath
    from service.toolops import _machine_key
    key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" + "\\" + sid
    _machine_key(key)
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
        value, kind = winreg.QueryValueEx(handle, "ProfileImagePath")
    if kind not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) or not isinstance(value, str):
        raise PermissionError("Не подтверждён профиль исходного SID")
    # Только системное раскрытие стандартной переменной, не окружение клиента.
    import syscmd
    value = re.sub(r"%SystemDrive%", Path(syscmd.SYSTEM32).anchor.rstrip("\\"),
                   value, flags=re.IGNORECASE)
    if "%" in value or not ntpath.isabs(value) or value.startswith("\\\\"):
        raise PermissionError("Нестандартный или удалённый профиль VSS не поддерживается")
    return Path(value)


def personal_parts(path, profile):
    try:
        parts = list(Path(path).relative_to(profile).parts)
    except ValueError:
        raise PermissionError("VSS разрешён только внутри профиля исходного SID") from None
    for part in parts:
        fs.name_ok(part)
    return parts


@contextmanager
def snapshot_root(device):
    if not DEVICE.fullmatch(device):
        raise PermissionError("Неверное системное устройство VSS")
    k = winapi.k32()
    handle = k.CreateFileW(device + "\\", fs.READ, 7, None, winapi.OPEN_EXISTING, 0x02200000, None)
    if not handle or handle == winapi.INVALID_HANDLE:
        raise winapi.os_error()
    with fs.owned(handle):
        fs.info(handle, directory=True)
        yield handle


def plan(operations, job):
    from recovery.shadow import original_name
    from toolbox.ransomguard import document_ext
    profile = profile_path(job.owner[0])
    items, leases = [], []
    try:
        for target in job.request["targets"]:
            parent = directory(operations, job.owner, target["ref"])
            source_handle = winapi.take_handle(job.owner[2], target["handle"]) if "handle" in target else None
            with fs.owned(source_handle) as source:
                if source is not None:
                    fs.info(source, directory=False, single=True)
                    path = fs.local_path(source)
                    if path.parent != Path(parent["path"]) or winapi.handle_owner_sid(source) != job.owner[0]:
                        raise PermissionError("Нужен собственный документ в закреплённой родительской папке")
                else:
                    path = Path(parent["path"]) / fs.name_ok(target["name"])
                relative = personal_parts(path.parent, profile)
                if not document_ext(path.name)[0]:
                    raise PermissionError("Выбранный файл не относится к восстанавливаемым документам")
                name = original_name(path).name
                fs.name_ok(name)
                lease = None
                if source is not None:
                    lease = operations.scopes.issue(job.owner, "vss-source", fs.duplicate(source))
                    leases.append(lease)
                else:
                    with operations.scopes.borrow(job.owner, "directory", parent["lease"]) as original, \
                            fs.owned(fs.reopen(original, 1, directory=True)) as folder:
                        try:
                            with fs.owned(fs.child(folder, path.name, fs.ATTR)):
                                raise ValueError("Документ существует: требуется его исходный дескриптор")
                        except FileNotFoundError:
                            pass
                items.append({"parent": parent, "parent_parts": relative, "source": path.name, "target": name,
                              "source_lease": lease, "stamp": fs.stamp(source) if source is not None else None})
        return {"ref": operations.catalog.issue(job.owner, "vss-plan",
                                                {"items": items, "profile": str(profile)})}
    except BaseException:
        for lease in leases:
            operations.scopes.release(job.owner, lease)
        raise


def run(operations, job):
    if job.action == "vss.plan":
        return plan(operations, job)
    selected = operations.catalog.get(job.owner, "vss-plan", job.request["ref"])
    if not job.admin:
        raise NeedAdmin("Подтвердите один пакет восстановления собственных документов из VSS")
    operations.catalog.get(job.owner, "vss-plan", job.request["ref"], consume=True)
    from recovery.shadow import native_shadows
    from recovery import journal
    done, missing, errors, total = [], [], [], 0
    try:
        fs.backup_privileges()
        snapshots = native_shadows(strict=True)
        for item in selected.value["items"]:
            if job.cancelled:
                missing.append(str(Path(item["parent"]["path"]) / item["source"]))
                continue
            try:
                with operations.scopes.borrow(job.owner, "directory", item["parent"]["lease"]) as parent_old, \
                        fs.owned(fs.reopen(parent_old, 1, directory=True)) as parent, \
                        (operations.scopes.borrow(job.owner, "vss-source", item["source_lease"])
                         if item["source_lease"] else nullcontext(None)) as current_old, \
                        (fs.owned(fs.reopen(current_old, fs.READ | fs.DELETE | 0x20000))
                         if current_old is not None else nullcontext(None)) as current:
                    current_path = fs.local_path(current) if current is not None else \
                        fs.local_path(parent) / item["source"]
                    if current is not None and (current_path.parent != fs.local_path(parent) or
                            current_path.name != item["source"] or fs.stamp(current) != item["stamp"] or
                            winapi.handle_owner_sid(current) != job.owner[0]):
                        raise ValueError("Исходный документ изменился после выбора")
                    personal_parts(current_path.parent, Path(selected.value["profile"]))
                    content = previous(snapshots, current_path, item["target"], job.owner[0])
                    if content is None:
                        missing.append(str(current_path))
                        continue
                    data, created = content
                    total += len(data)
                    if total > MAX_TOTAL:
                        raise OSError("Превышен общий лимит пакета VSS")
                    original_sha = hashlib.sha256(fs.read(current, MAX_FILE)).hexdigest() if current is not None else ""
                    temporary = ".sbit-vss-" + uuid.uuid4().hex + ".tmp"
                    backup = ".sbit-damaged-" + uuid.uuid4().hex + ".bak"
                    with fs.owned(fs.child(parent, temporary, fs.READ | fs.WRITE | fs.DELETE, create=True,
                                           owner_sid=job.owner[0])) as output:
                        published, kept = False, False
                        try:
                            fd = winapi.fd_from_handle(fs.duplicate(output), True)
                            with os.fdopen(fd, "wb") as stream:
                                stream.write(data)
                                stream.flush()
                                os.fsync(stream.fileno())
                            if current is not None and item["source"] == item["target"]:
                                fs.rename(current, parent, backup)
                                kept = True
                            fs.rename(output, parent, item["target"])  # Никогда не затирать новый/чужой файл.
                            published = True
                            journal.log_action("Документ возвращён из VSS", "tool.vss",
                                {"tool_owner": job.owner[0], "tool_admin_undo": True, "profile": job.owner[0],
                                 "parent_parts": item["parent_parts"], "parent_identity": fs.identity(parent),
                                 "source": item["source"], "target": item["target"], "backup": backup if kept else "",
                                 "original_sha": original_sha,
                                 "old_identity": fs.identity(current) if current is not None else None,
                                 "new_identity": fs.identity(output), "sha": hashlib.sha256(data).hexdigest(),
                                 "snapshot": created})
                        finally:
                            if not published:
                                fs.delete(output)
                                if kept:
                                    # Если за время операции появилось чужое имя, сохранить обе копии.
                                    try:
                                        fs.rename(current, parent, item["source"])
                                    except FileExistsError:
                                        pass
                    done.append(str(current_path.with_name(item["target"])))
            except (OSError, ValueError) as error:
                errors.append(str(error)[:512])
                missing.append(str(Path(item["parent"]["path"]) / item["source"]))
    finally:
        for item in selected.value["items"]:
            if item["source_lease"]:
                operations.scopes.release(job.owner, item["source_lease"])
    return {"done": done, "missing": missing, "errors": errors}


def previous(snapshots, current_path, target_name, sid):
    # Компоненты берутся из удостоверенного локального файла, устройство — только из CIM.
    parts = [*current_path.parts[1:-1], target_name]
    for snapshot in snapshots[:128]:
        if snapshot.drive.casefold() != current_path.drive.casefold():
            continue
        try:
            with snapshot_root(snapshot.device) as root, parent_handle(root, parts[:-1]) as parent, \
                    fs.owned(fs.child(parent, parts[-1], fs.READ | 0x20000)) as source:
                if winapi.handle_owner_sid(source) != sid:
                    continue  # Старый путь другого SID не является документом нынешнего владельца.
                return fs.read(source, MAX_FILE), snapshot.created
        except (FileNotFoundError, PermissionError):
            continue
    return None


def undo(data):
    from service.toolops import _trusted_path
    fs.backup_privileges()
    profile = profile_path(data["profile"])
    # Доверенные предки профиля проверяются ДО открытия; внутри — только relative NT handles.
    _trusted_path(profile.parent, file_leaf=False)
    with fs.owned(fs.open_directory(profile)) as original, \
            fs.owned(fs.reopen(original, 1, directory=True)) as root, \
            parent_handle(root, data["parent_parts"]) as parent:
        if fs.identity(parent) != data["parent_identity"]:
            raise ValueError("Папка документов заменена; откат VSS запрещён")
        with fs.owned(fs.child(parent, data["target"], fs.READ | fs.DELETE)) as restored:
            if fs.identity(restored) != data["new_identity"] or \
                    hashlib.sha256(fs.read(restored, MAX_FILE)).hexdigest() != data["sha"]:
                raise ValueError("Восстановленный документ изменён; откат не затирает новые данные")
            if not data["backup"]:
                fs.delete(restored)
                return "Восстановленная копия удалена; другие файлы не изменены"
            with fs.owned(fs.child(parent, data["backup"], fs.READ | fs.DELETE)) as kept:
                if fs.identity(kept) != data["old_identity"] or \
                        hashlib.sha256(fs.read(kept, MAX_FILE)).hexdigest() != data["original_sha"]:
                    raise ValueError("Повреждённая копия изменилась; откат VSS запрещён")
                temporary = ".sbit-vss-undo-" + uuid.uuid4().hex + ".tmp"
                fs.rename(restored, parent, temporary)
                try:
                    fs.rename(kept, parent, data["source"])
                except BaseException:
                    try:
                        fs.rename(restored, parent, data["target"])
                    except FileExistsError:
                        pass
                    raise
                fs.delete(restored)
    return "Документ возвращён к состоянию до VSS без перезаписи чужих файлов"
