"""Массовый откат собственных записей брокера без загрузки профиля UAC-администратора."""
from service.toolpermissions import NeedAdmin

OPERATIONS = frozenset({"journal.plan", "journal.undo_batch"})
REFERENCED = frozenset({"journal.undo_batch"})


def selected(owner, ids):
    from recovery import journal
    rows = {row["id"]: row for row in journal.read_all()}
    result = []
    for key in ids:
        row = rows.get(key)
        if row is None or not row.get("op", "").startswith("tool.") or \
                row.get("data", {}).get("tool_owner") != owner[0] or row.get("undone"):
            raise PermissionError("Можно выбрать только собственные неотменённые действия брокера")
        result.append(row)
    return result


def run(operations, job):
    from service.toolops import _digest
    from recovery import journal
    if job.action == "journal.plan":
        rows = selected(job.owner, job.request["ids"])
        ref = operations.catalog.issue(job.owner, "journal-batch",
                                       {"items": [{"id": row["id"], "stamp": _digest(row)} for row in rows]})
        return {"ref": ref, "count": len(rows)}
    item = operations.catalog.get(job.owner, "journal-batch", job.request["ref"])
    if not job.admin:
        raise NeedAdmin("Подтвердите один откат выбранного набора системных действий")
    rows = selected(job.owner, [node["id"] for node in item.value["items"]])
    if any(_digest(row) != node["stamp"] for row, node in zip(rows, item.value["items"], strict=True)):
        raise ValueError("Записи журнала изменились после выбора; обновите список")
    operations.catalog.get(job.owner, "journal-batch", job.request["ref"], consume=True)
    messages, errors, undone = [], [], []
    for row in rows:
        try:
            # Исходная подписанная запись и CAS/ACL-проверки соответствующего обработчика.
            messages.append(journal.undo(row["id"]))
            undone.append(row["id"])
        except (OSError, ValueError) as error:
            errors.append(str(error)[:1024])
    return {"undone": undone, "messages": messages, "errors": errors}
