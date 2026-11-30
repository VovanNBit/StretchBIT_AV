"""Один ограниченный снимок процессов для диагностики через backend без повторного UAC."""
import json
import time
from dataclasses import asdict

from service import toolprocesses

MAX_SECONDS = 600
MAX_BYTES = 6 * 1024 * 1024
OPERATIONS = frozenset({"process.plan", "process.scan_batch", "process.memory_batch"})
REFERENCED = OPERATIONS - {"process.plan"}


def plan(operations, job):
    refs = job.request["refs"]
    # Сохраняем идентичности, а не ссылки, которые могут истечь/измениться при обновлении GUI.
    items = [operations.catalog.get(job.owner, "process", ref).value for ref in refs]
    ref = operations.catalog.issue(job.owner, "process-batch", {"items": items})
    return {"ref": ref, "count": len(items)}


def run(operations, job):
    if job.action == "process.plan":
        return plan(operations, job)
    selection = operations.catalog.get(job.owner, "process-batch", job.request["ref"])
    items = selection.value["items"]
    # Только диагностика сохранённого набора, без выдачи полномочий на управление
    # процессами, историю, сырые байты памяти или новые PID.
    operations.catalog.get(job.owner, "process-batch", job.request["ref"], consume=True)
    from service.toolbroker import Job
    from processmanager import memdeep
    rows, weight = [], 0
    started = time.monotonic()
    for index, item in enumerate(items, 1):
        if job.cancelled or time.monotonic() - started > MAX_SECONDS:
            break
        ref = operations.catalog.issue(job.owner, "process", item)
        action = "process.scan" if job.action == "process.scan_batch" else "process.memory"
        child = Job(job.owner, action, admin=job.admin,
                    request={"ref": ref, "full": job.request.get("full", False),
                             "community": job.request.get("community", False)})
        counts = None
        try:
            result = toolprocesses.run(operations, child)
            if action == "process.memory":
                regions = result["regions"]
                executable = [region for region in regions if region.get("state") == memdeep.MEM_COMMIT and
                              region.get("protect", 0) & memdeep.EXEC_MASK and
                              not region.get("protect", 0) & memdeep.PAGE_GUARD]
                counts = {"suspicious": sum(r["level"] == "suspicious" for r in regions),
                          "check": sum(r["level"] == "check" for r in regions),
                          "private_x": sum(r.get("type") == memdeep.MEM_PRIVATE for r in executable),
                          "rwx": sum(bool(r.get("protect", 0) & memdeep.WRITE_EXEC) for r in executable)}
                # Поиск внедрения возвращает признаки, не многомегабайтные карты всех процессов.
                result["regions"] = [region for region in result["regions"]
                                     if region["level"] in ("suspicious", "check")][:64]
                result["modules"] = []
        except (OSError, ValueError) as error:
            result = ({"status": "denied", "message": str(error)[:512]} if action == "process.scan"
                      else asdict(memdeep.MemoryReport(item["pid"], item["name"], error=str(error)[:512])))
        row = {"pid": item["pid"], "created": item["created"], "name": item["name"],
               "exe": item["exe"], "result": result}
        if counts is not None:
            row["counts"] = counts
        weight += len(json.dumps(row, ensure_ascii=True).encode())
        if weight > MAX_BYTES:
            break
        rows.append(row)
        with job.lock:
            job.output = f"Проверено процессов: {index}/{len(items)}"
    return {"items": rows, "total": len(items), "incomplete": len(rows) != len(items),
            "cancelled": job.cancelled}
