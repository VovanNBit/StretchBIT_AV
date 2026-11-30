"""Один диагностический обход подкаталогов закреплённых корней без повторного UAC."""
import time
from pathlib import Path

from service import scopedfs as fs, winapi

OPERATIONS = frozenset({"scope.directory", "scope.release", "files.walk_plan", "files.walk"})
REFERENCED = frozenset({"scope.release", "files.walk"})
MAX_FILES = 100000
MAX_SECONDS = 900
MAX_DEPTH = 64


def scope(operations, job):
    handle = winapi.take_handle(job.owner[2], job.request["handle"])
    try:
        fs.info(handle, directory=True)
        path = fs.local_path(handle)
        value = {"path": str(path), "directory": True, "identity": fs.identity(handle)}
        value["lease"] = operations.scopes.issue(job.owner, "directory", handle)
        handle = None
        try:
            ref = operations.catalog.issue(job.owner, "scope", value)
        except BaseException:
            operations.scopes.release(job.owner, value["lease"])
            raise
        return {"ref": ref, "path": str(path)}
    finally:
        winapi.close(handle)


def directory(operations, owner, ref):
    item = operations.catalog.get(owner, "scope", ref)
    if not item.value["directory"]:
        raise PermissionError("Нужен закреплённый каталог")
    return item.value


def run(operations, job):
    if job.action == "scope.directory":
        return scope(operations, job)
    if job.action == "scope.release":
        item = operations.catalog.get(job.owner, "scope", job.request["ref"], consume=True)
        operations.scopes.release(job.owner, item.value["lease"])
        return True
    if job.action == "files.walk_plan":
        targets = []
        for node in job.request["targets"]:
            selected = directory(operations, job.owner, node["ref"])
            targets.append({**selected, "parts": list(node["parts"]),
                            "recursive": node["recursive"], "limit": node["limit"]})
        return {"ref": operations.catalog.issue(job.owner, "walk-plan", {"items": targets})}
    item = operations.catalog.get(job.owner, "walk-plan", job.request["ref"])
    operations.catalog.get(job.owner, "walk-plan", job.request["ref"], consume=True)
    return scan(operations, job, item.value["items"])


def scan(operations, job, targets):
    from service.toolscanfiles import MAX_FILE, analyze
    from scanner.fullscan import SKIP_DIRS, SKIP_FILES, own_dirs
    from scanner.engine import reason_level
    import os
    import json
    fs.backup_privileges()
    result = {"checked": 0, "files": 0, "skipped": 0, "errors": [], "error_count": 0,
              "findings": [], "resolved": 0, "incomplete": False}
    started = time.monotonic()
    skip = own_dirs()
    weight = 0

    def failed(error):
        result["error_count"] += 1
        if len(result["errors"]) < 20:
            result["errors"].append(str(error)[:512])

    def walk(handle, path, recursive, limit, depth=0):
        nonlocal weight
        if depth > MAX_DEPTH:
            raise OSError("Достигнут лимит глубины обхода")
        for node in fs.entries(handle):
            if result["incomplete"] or job.cancelled or time.monotonic() - started >= MAX_SECONDS or \
                    result["files"] >= MAX_FILES:
                result["incomplete"] = True
                return
            name, attrs = node["name"], node["attrs"]
            if attrs & fs.REPARSE:
                result["skipped"] += 1
                continue
            target = path / name  # Только отображение; открытие — относительно handle.
            if attrs & fs.DIRECTORY:
                if recursive and name.lower() not in SKIP_DIRS and os.path.normcase(str(target)) not in skip:
                    try:
                        with fs.owned(fs.child(handle, name, 1, directory=True)) as child:
                            walk(child, target, recursive, limit, depth + 1)
                    except OSError as error:
                        failed(error)
                continue
            if name.lower() in SKIP_FILES:
                continue
            result["files"] += 1
            if limit is not None and node["size"] >= limit:
                result["skipped"] += 1
                continue
            try:
                with fs.owned(fs.child(handle, name)) as child:
                    data = fs.read(child, MAX_FILE)
                    verdict = analyze(data, target)
                result["checked"] += 1
                if verdict["reason"]:
                    if len(result["findings"]) >= 2048:
                        result["incomplete"] = True
                        return
                    finding = {"path": str(target), "reason": verdict["reason"],
                               "level": reason_level(verdict["reason"])}
                    weight += len(json.dumps(finding, ensure_ascii=True))
                    if weight > 6 * 1024 * 1024:
                        result["incomplete"] = True
                        return
                    result["findings"].append(finding)
            except (OSError, ValueError) as error:
                failed(error)
            with job.lock:
                job.output = f"Недоступные каталоги: проверено файлов {result['checked']}"

    for target in targets:
        if result["incomplete"] or job.cancelled:
            result["incomplete"] = True
            break
        try:
            with operations.scopes.borrow(job.owner, "directory", target["lease"]) as original, \
                    fs.owned(fs.reopen(original, 1, directory=True)) as root:
                # Каждый компонент открывается отдельно с DONT_REPARSE.
                current = fs.duplicate(root)
                try:
                    for part in target["parts"]:
                        next_handle = fs.child(current, part, 1, directory=True)
                        winapi.close(current)
                        current = next_handle
                    walk(current, Path(target["path"]).joinpath(*target["parts"]),
                         target["recursive"], target["limit"])
                    result["resolved"] += 1
                finally:
                    winapi.close(current)
        except (OSError, ValueError) as error:
            failed(error)
    return result
