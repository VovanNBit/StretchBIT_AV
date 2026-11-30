"""Ограниченный ремонт съёмного тома: найденные объекты, относительные handles, без overwrite."""
import hashlib
import time
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

from service import scopedfs as fs, winapi
from service.toolwalk import directory

OPERATIONS = frozenset({"usb.plan", "usb.scan", "usb.repair_plan", "usb.request_plan",
                        "usb.vaccine_plan", "usb.repair"})
REFERENCED = frozenset({"usb.plan", "usb.scan", "usb.vaccine_plan", "usb.repair", "usb.request_plan"})
MAX_ITEMS = 512
MAX_SECONDS = 300
MAX_BYTES = 512 * 1024 * 1024


@contextmanager
def root_handle(operations, owner, value):
    import syscmd
    with operations.scopes.borrow(owner, "directory", value["lease"]) as original:
        path = fs.local_path(original, removable=True)
        if path != Path(path.anchor) or path.anchor.casefold() == Path(syscmd.SYSTEM32).anchor.casefold():
            raise PermissionError("USB-операция разрешена только для корня съёмного тома")
        with fs.owned(fs.reopen(original, 1, directory=True)) as root:
            yield root


@contextmanager
def parent_handle(root, parts):
    current = fs.duplicate(root)
    try:
        for name in parts:
            following = fs.child(current, name, 1, directory=True)
            winapi.close(current)
            current = following
        yield current
    finally:
        winapi.close(current)


def run(operations, job):
    if job.action == "usb.request_plan":
        value = directory(operations, job.owner, job.request["ref"])
        requests = []
        with root_handle(operations, job.owner, value) as root:
            for target in job.request["targets"]:
                with parent_handle(root, target["parts"][:-1]) as parent, \
                        fs.owned(fs.child(parent, target["parts"][-1], fs.ATTR,
                                           directory=target["directory"])) as handle:
                    requests.append({**target, "identity": fs.stamp(handle)})
        return {"ref": operations.catalog.issue(job.owner, "usb-repair", {"root": value, "requests": requests})}
    if job.action in ("usb.plan", "usb.vaccine_plan"):
        value = directory(operations, job.owner, job.request["ref"])
        with operations.scopes.borrow(job.owner, "directory", value["lease"]) as handle:
            path = fs.local_path(handle, removable=True)
            import syscmd
            if path != Path(path.anchor) or path.anchor.casefold() == Path(syscmd.SYSTEM32).anchor.casefold():
                raise PermissionError("Выберите корень съёмного тома")
        kind = "usb-root" if job.action == "usb.plan" else "usb-repair"
        request = {"root": value, "items": [] if kind == "usb-root" else [{"action": "vaccinate"}]}
        return {"ref": operations.catalog.issue(job.owner, kind, request)}
    if job.action == "usb.repair_plan":
        items = [operations.catalog.get(job.owner, "usb-finding", key).value for key in job.request["refs"]]
        root = items[0]["root"]
        if any(item["root"] != root for item in items):
            raise ValueError("Один пакет ремонта относится к одному съёмному тому")
        return {"ref": operations.catalog.issue(job.owner, "usb-repair", {"root": root, "items": items})}
    kind = "usb-root" if job.action == "usb.scan" else "usb-repair"
    item = operations.catalog.get(job.owner, kind, job.request["ref"])
    operations.catalog.get(job.owner, kind, job.request["ref"], consume=True)
    fs.backup_privileges()
    with root_handle(operations, job.owner, item.value["root"]) as root:
        if "requests" in item.value:
            discovered = scan(operations, job, root, item.value["root"])
            found = [operations.catalog.get(job.owner, "usb-finding", row["ref"]).value
                     for row in discovered["items"] if row["ref"]]
            items = []
            for request in item.value["requests"]:
                chosen = next((row for row in found if row["parts"] == request["parts"] and
                               row["action"] == request["action"] and row["identity"] == request["identity"]), None)
                if chosen is None:
                    raise ValueError("Исправление не подтверждено новой диагностикой USB; обновите список")
                items.append(chosen)
            item.value["items"] = items
        return scan(operations, job, root, item.value["root"]) if kind == "usb-root" else \
            repair(job, root, item.value)


def scan(operations, job, root, selected):
    from usbguard import scan as native
    from service.toolscanfiles import MAX_FILE, analyze
    from scanner.engine import reason_level
    rows, errors = [], []
    seen, total, started = 0, 0, time.monotonic()

    def read(handle, maximum):
        nonlocal total
        data = fs.read(handle, maximum)
        total += len(data)
        if total > MAX_BYTES:
            raise OSError("Достигнут общий лимит данных проверки USB")
        return data

    def add(finding, parts, handle):
        finding.detail = "Проверено ядром; сырые команды и содержимое не передаются."
        value = {"root": selected, "parts": parts, "action": finding.fix,
                 "directory": bool(fs.info(handle).dwFileAttributes & fs.DIRECTORY),
                 "identity": fs.stamp(handle), "attrs": fs.info(handle).dwFileAttributes}
        if finding.fix == "restore_folder":
            nodes = list(fs.entries(handle))
            if len(nodes) > 128:
                raise OSError("Слишком много объектов в скрытой папке USB")
            children = []
            for node in nodes:
                if node["attrs"] & fs.REPARSE or Path(node["name"]).suffix.lower() in native.SCRIPT_EXTS:
                    continue
                is_dir = bool(node["attrs"] & fs.DIRECTORY)
                with fs.owned(fs.child(handle, node["name"], fs.ATTR, directory=is_dir)) as selected_child:
                    children.append({**node, "stamp": fs.stamp(selected_child)})
            value["children"] = children
        ref = operations.catalog.issue(job.owner, "usb-finding", value) if finding.fix else ""
        rows.append({"item": asdict(finding), "ref": ref})

    def visit(parent, parts, depth=0):
        nonlocal seen
        for node in fs.entries(parent):
            seen += 1
            if seen > MAX_ITEMS or job.cancelled or time.monotonic() - started > MAX_SECONDS or total > MAX_BYTES:
                errors.append("Обход USB остановлен или достигнут лимит объектов")
                return
            name, attrs = node["name"], node["attrs"]
            if attrs & fs.REPARSE:
                errors.append("Ссылка на USB пропущена: " + name)
                continue
            is_dir = bool(attrs & fs.DIRECTORY)
            if is_dir and name.lower() in native.SERVICE_DIRS:
                continue
            path = str(Path(selected["path"]).joinpath(*parts, name))
            hidden = bool(attrs & (native.HIDDEN | native.SYSTEM))
            suffix = Path(name).suffix.lower()
            try:
                with fs.owned(fs.child(parent, name, 1 if is_dir else fs.READ, directory=is_dir)) as handle:
                    finding = None
                    if name.lower() == "autorun.inf":
                        finding = native.judge_autorun(path, directory=is_dir,
                                                       data=b"" if is_dir else read(handle, 1024 * 1024))
                    elif is_dir and (hidden or native.odd_name(name)):
                        action = "restore_folder" if native.odd_name(name) else "unhide"
                        finding = native.Finding(path, "hidden_folder", "info", "Скрытая папка", "", action)
                    elif not is_dir and suffix == ".lnk":
                        finding = native.judge_shortcut(path, selected["path"], data=read(handle, 1024 * 1024))
                    elif not is_dir and suffix in native.SCRIPT_EXTS:
                        finding = native.Finding(path, "script", "threat" if hidden or depth else "suspicious",
                                                 "Скрипт на USB", "", "quarantine")
                    elif not is_dir and suffix in native.PROGRAM_EXTS:
                        verdict = analyze(read(handle, MAX_FILE), Path(path))
                        if verdict["reason"] or hidden:
                            finding = native.Finding(path, "program",
                                reason_level(verdict["reason"]) if verdict["reason"] else "suspicious",
                                verdict["reason"] or "Скрытая программа на USB", "", "quarantine")
                    elif hidden:
                        finding = native.Finding(path, "hidden_file", "info", "Скрытый файл", "", "unhide")
                    if finding:
                        add(finding, [*parts, name], handle)
                    if is_dir and depth < native.MAX_DEPTH and (hidden or native.odd_name(name) or depth):
                        visit(handle, [*parts, name], depth + 1)
            except (OSError, ValueError) as error:
                if len(errors) < 20:
                    errors.append(str(error)[:512])
    visit(root, [])
    return {"root": selected["path"], "items": rows, "errors": errors}


def _record(job, root, title, changes):
    from recovery import journal
    for change in changes:
        journal.log_action(title, "tool.usb", {"tool_owner": job.owner[0], "tool_admin_undo": True,
                           "root_identity": fs.identity(root), "changes": [change]})


def repair(job, root, plan):
    import quarantine
    from usbguard.scan import SCRIPT_EXTS
    items = plan["items"]
    # Полная проверка сохранённого набора до первого изменения.
    for item in items:
        if item["action"] == "vaccinate":
            continue
        with parent_handle(root, item["parts"][:-1]) as parent, \
                fs.owned(fs.child(parent, item["parts"][-1], fs.ATTR,
                                   directory=item["directory"])) as handle:
            if fs.stamp(handle) != item["identity"] or fs.info(handle).dwFileAttributes != item["attrs"]:
                raise ValueError("Объект USB изменился; повторите проверку")
    done, errors, removed, expected = 0, [], set(), {}
    started, total = time.monotonic(), 0
    for item in sorted(items, key=lambda x: {"quarantine": 0, "restore_folder": 1}.get(x["action"], 2)):
        changes = []
        try:
            if time.monotonic() - started > MAX_SECONDS or total > MAX_BYTES:
                raise OSError("Достигнут лимит пакета ремонта USB")
            if item["action"] == "vaccinate":
                with fs.owned(fs.child(root, "autorun.inf", fs.DELETE | 0x100, directory=True,
                                       create=True, owner_sid=job.owner[0])) as handle:
                    fs.attributes(handle, 7)
                    changes.append({"op": "vaccine", "parts": ["autorun.inf"], "stamp": fs.stamp(handle)})
            else:
                with parent_handle(root, item["parts"][:-1]) as parent, \
                        fs.owned(fs.child(parent, item["parts"][-1], fs.READ | fs.DELETE | 0x100,
                                           directory=item["directory"])) as handle:
                    fs.info(handle, single=True)
                    if fs.stamp(handle) != expected.get(tuple(item["parts"]), item["identity"]):
                        raise ValueError("Объект USB изменился перед исправлением")
                    if item["action"] == "quarantine":
                        payload = fs.read(handle, 64 * 1024 * 1024)
                        total += len(payload)
                        if total > MAX_BYTES:
                            raise OSError("Достигнут общий лимит карантина USB")
                        digest = hashlib.sha256(payload).hexdigest()
                        del payload
                        fd = winapi.fd_from_handle(fs.duplicate(handle), False)
                        import os
                        with os.fdopen(fd, "rb") as stream:
                            stream.seek(0)
                            qid = quarantine.quarantine_stream(stream,
                                str(Path(plan["root"]["path"]).joinpath(*item["parts"])), "Ремонт USB",
                                sid=job.owner[0], expected_sha256=digest,
                                delete=lambda: fs.delete(handle))
                        removed.add(tuple(item["parts"]))
                        expected[tuple(item["parts"][:-1])] = fs.stamp(parent)
                        changes.append({"op": "quarantine", "parts": item["parts"], "id": qid, "sha": digest,
                                        "parent_identity": fs.identity(parent), "attrs": item["attrs"]})
                    elif item["action"] == "restore_folder":
                        nodes = item["children"]
                        for node in nodes:
                            if tuple([*item["parts"], node["name"]]) in removed:
                                continue
                            if node["attrs"] & fs.REPARSE or Path(node["name"]).suffix.lower() in SCRIPT_EXTS:
                                continue
                            is_dir = bool(node["attrs"] & fs.DIRECTORY)
                            with fs.owned(fs.child(handle, node["name"], fs.DELETE | 0x100,
                                                   directory=is_dir)) as source:
                                fs.info(source, single=True)
                                if fs.stamp(source) != node["stamp"]:
                                    raise ValueError("Содержимое скрытой папки USB изменилось")
                                target = free_move(source, root, node["name"])
                                changes.append({"op": "move", "from": [*item["parts"], node["name"]],
                                                "parts": [target], "directory": is_dir, "stamp": fs.stamp(source),
                                                "parent_identity": fs.identity(handle)})
                    elif item["action"] != "unhide":
                        raise PermissionError("Неизвестное исправление USB")
                    if item["action"] in ("unhide", "restore_folder"):
                        before = fs.info(handle).dwFileAttributes
                        fs.attributes(handle, before & ~7)
                        changes.append({"op": "attrs", "parts": item["parts"], "directory": item["directory"],
                                        "before": before, "after": fs.info(handle).dwFileAttributes,
                                        "stamp": fs.stamp(handle)})
                if item["action"] == "quarantine":
                    with parent_handle(root, item["parts"][:-1]) as parent:
                        expected[tuple(item["parts"][:-1])] = fs.stamp(parent)
            done += 1
        except (OSError, ValueError) as error:
            errors.append(str(error)[:512])
        finally:
            if changes:  # Сохранить и частично выполненный пакет, не потерять его откат.
                _record(job, root, "Ремонт USB", changes)
    return {"done": done, "errors": errors}


def free_move(source, parent, name):
    for number in range(1, 101):
        suffix = f" ({number}){Path(name).suffix}"
        target = name if number == 1 else Path(name).stem[:255 - len(suffix)] + suffix
        try:
            fs.rename(source, parent, target)
            return target
        except FileExistsError:
            continue
    raise OSError("Не найдено свободное имя без перезаписи файлов")


@contextmanager
def saved_root(identity):
    from usbguard.scan import removable_drives
    import syscmd
    for path, _label in removable_drives():
        if Path(path).anchor.casefold() == Path(syscmd.SYSTEM32).anchor.casefold():
            continue
        with fs.owned(fs.open_directory(path)) as original:
            if fs.identity(original) == identity:
                with fs.owned(fs.reopen(original, 1, directory=True)) as root:
                    yield root
                return
    raise ValueError("Тот же съёмный том не найден")


def undo(data):
    import quarantine
    import os
    fs.backup_privileges()
    with saved_root(data["root_identity"]) as root:
        for item in reversed(data["changes"]):
            with parent_handle(root, item["parts"][:-1]) as parent:
                name = item["parts"][-1]
                if item["op"] == "quarantine":
                    meta = quarantine._read_meta(item["id"])
                    if meta.get("sid") != data["tool_owner"] or meta.get("sha256") != item["sha"]:
                        raise ValueError("Карантин не соответствует действию USB")
                    with fs.owned(fs.child(parent, name, fs.WRITE | fs.DELETE | 0x100, create=True,
                                           owner_sid=data["tool_owner"])) as target:
                        if fs.identity(parent) != item["parent_identity"]:
                            fs.delete(target)
                            raise ValueError("Родительская папка USB изменилась")
                        try:
                            fd = winapi.fd_from_handle(fs.duplicate(target), True)
                            with os.fdopen(fd, "wb") as stream:
                                quarantine.restore_stream(item["id"], stream, meta["original_path"], whitelist=False)
                            fs.attributes(target, item["attrs"] & 0x27)
                        except BaseException:
                            fs.delete(target)
                            raise
                    continue
                with fs.owned(fs.child(parent, name, fs.DELETE | 0x100 | 1,
                                       directory=item.get("directory", item["op"] == "vaccine"))) as handle:
                    fs.info(handle, single=True)
                    if fs.stamp(handle) != item["stamp"]:
                        raise ValueError("USB-объект изменился после действия; откат остановлен")
                    if item["op"] == "attrs":
                        if fs.info(handle).dwFileAttributes != item["after"]:
                            raise ValueError("Атрибуты USB изменились")
                        fs.attributes(handle, item["before"])
                    elif item["op"] == "move":
                        with parent_handle(root, item["from"][:-1]) as destination:
                            if fs.identity(destination) != item["parent_identity"]:
                                raise ValueError("Прежняя папка USB заменена")
                            fs.rename(handle, destination, item["from"][-1])
                    elif item["op"] == "vaccine":
                        if list(fs.entries(handle)):
                            raise ValueError("Защитная папка уже не пуста")
                        fs.attributes(handle, 0x10)
                        winapi.delete_by_handle(handle)
                    else:
                        raise PermissionError("Неизвестный откат USB")
    return "Изменения USB отменены без перезаписи посторонних файлов"
