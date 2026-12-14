"""Одноразовые заявки: администратор утверждает сохранённую операцию, не параметры GUI."""
import copy
import secrets
import threading
import time
from dataclasses import dataclass
from types import SimpleNamespace

TTL = 180
MAX_PENDING = 32


@dataclass
class Ticket:
    owner: tuple
    request: dict
    expires: float
    state: str = "pending"
    job: str = ""


class Approvals:
    def __init__(self, broker):
        self.broker = broker
        self.items = {}
        self.lock = threading.RLock()

    def _ticket(self, key):
        # Та же строгая форма идентификатора, не путь/команда.
        import re
        if not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key, re.ASCII):
            raise ValueError("Неверная заявка подтверждения")
        value = self.items.get(key)
        if value is None or value.expires <= time.monotonic():
            raise PermissionError("Заявка устарела")
        return value

    def propose(self, client, args, permitted):
        from service.toolbroker import owner, validate
        self.broker.allowed(permitted)
        validate(args)
        identity = owner(client)
        with self.lock:
            now = time.monotonic()
            self.items = {key: value for key, value in self.items.items() if value.expires > now}
            for key, value in self.items.items():
                if value.owner == identity and value.state == "pending":
                    if value.request == args:
                        return {"ticket": key}
                    raise OSError("Подтверждение другой операции уже ожидается")
            if len(self.items) >= MAX_PENDING:
                raise OSError("Слишком много ожидающих подтверждений")
            # Заявка хранит ровно уже найденный объект и фиксированное действие.
            if "ref" not in args:
                raise ValueError("Подтверждение выдаётся только операции над найденным объектом")
            kind = self.kind(args["action"])
            self.broker.operations.catalog.get(identity, kind, args["ref"])
            key = secrets.token_hex(32)
            self.items[key] = Ticket(identity, copy.deepcopy(args), now + TTL)
            return {"ticket": key}

    @staticmethod
    def kind(action):
        if action == "trust.accept":
            return "trust-file"
        if action == "journal.legacy_undo":
            return "legacy-batch"
        if action == "vss.restore":
            return "vss-plan"
        if action == "usb.scan":
            return "usb-root"
        if action == "usb.repair":
            return "usb-repair"
        if action == "files.walk":
            return "walk-plan"
        if action == "journal.undo_batch":
            return "journal-batch"
        if action in ("process.scan_batch", "process.memory_batch"):
            return "process-batch"
        if action.startswith("process."):
            return "process"
        return {"drivers.disable": "driver", "checks.fix": "finding", "checks.unlock": "policy",
                "autoruns.disable": "autorun", "autoruns.quarantine": "autorun-file",
                "extensions.remove": "extension"}.get(action, "")

    def info(self, client, key):
        if client.elevated is not True:
            raise PermissionError("Подтверждать операцию может только администратор")
        with self.lock:
            ticket = self._ticket(key)
            selection = self.broker.operations.catalog.get(
                ticket.owner, self.kind(ticket.request["action"]), ticket.request["ref"])
            item = selection.value
            if self.kind(ticket.request["action"]) == "trust-file":
                return {"action": ticket.request["action"],
                        "target": f"Принять {item['path']}\nSHA-256: {item['sha256']}\n"
                                  "Изменения могут ослабить защиту. Подтверждается только этот снимок.",
                        "requester": ticket.owner[0], "session": ticket.owner[1], "state": ticket.state}
            if self.kind(ticket.request["action"]) == "legacy-batch":
                return {"action": ticket.request["action"],
                        "target": f"Совместимые подписанные старые действия: {len(item['items'])}.\n" +
                                  "\n".join(x["row"]["op"] + ": " + x["row"]["title"]
                                            for x in item["items"])[:4096] +
                                  "\nВосстановление прежней конфигурации может ослабить защиту.",
                        "requester": ticket.owner[0], "session": ticket.owner[1], "state": ticket.state}
            if self.kind(ticket.request["action"]) == "vss-plan":
                return {"action": ticket.request["action"],
                        "target": f"Документы исходного SID: {len(item['items'])}. "
                                  "VSS → личная папка, повреждённые копии сохраняются.\n" +
                                  "\n".join(x["parent"]["path"] + "\\" + x["source"] for x in item["items"])[:4096],
                        "requester": ticket.owner[0], "session": ticket.owner[1], "state": ticket.state}
            if self.kind(ticket.request["action"]) in ("usb-root", "usb-repair"):
                actions = item.get("requests", item.get("items", []))
                return {"action": ticket.request["action"],
                        "target": f"Съёмный том: {item['root']['path']}; объектов ремонта: {len(actions)}.\n" +
                                  "\n".join("/".join(x.get("parts", ["autorun.inf"])) +
                                            ": " + x["action"] for x in actions)[:4096],
                        "requester": ticket.owner[0], "session": ticket.owner[1], "state": ticket.state}
            if self.kind(ticket.request["action"]) == "walk-plan":
                targets = [str(__import__("pathlib").Path(x["path"]).joinpath(*x["parts"]))
                           for x in item["items"]]
                return {"action": ticket.request["action"],
                        "target": f"Диагностика каталогов: {len(targets)}. Без экспорта файлов и изменений.\n" +
                                  "\n".join(targets)[:4096],
                        "requester": ticket.owner[0], "session": ticket.owner[1], "state": ticket.state}
            if self.kind(ticket.request["action"]) == "journal-batch":
                return {"action": ticket.request["action"],
                        "target": f"Откат сохранённого набора: {len(item['items'])} системных действий. "
                                  "Может включить прежнюю опасную конфигурацию.",
                        "requester": ticket.owner[0], "session": ticket.owner[1], "state": ticket.state}
            if self.kind(ticket.request["action"]) == "process-batch":
                return {"action": ticket.request["action"],
                        "target": f"Сохранённый набор: {len(item['items'])} процессов. "
                                  "Только диагностика, без дампа, управления и новых процессов.",
                        "requester": ticket.owner[0], "session": ticket.owner[1], "state": ticket.state}
            target = item.get("service") or item.get("name") or item.get("path") or item.get("title", "")
            if "pid" in item:
                target = f"{target} (PID {item['pid']})\nПуть: {item.get('exe') or 'недоступен'}"
            # Без командных строк, старых значений реестра и секретов других пользователей.
            return {"action": ticket.request["action"], "target": str(target)[:1024],
                    "requester": ticket.owner[0], "session": ticket.owner[1], "state": ticket.state}

    def approve(self, client, key, permitted):
        if client.elevated is not True:
            raise PermissionError("Подтверждать операцию может только администратор")
        self.broker.allowed(permitted)
        with self.lock:
            ticket = self._ticket(key)
            if ticket.state != "pending":
                raise PermissionError("Заявка уже использована")
            actor = SimpleNamespace(sid=ticket.owner[0], session=ticket.owner[1], pid=ticket.owner[2],
                                    elevated=True)
            result = self.broker.start(actor, ticket.request, permitted)
            ticket.state, ticket.job = "approved", result["job"]
            return True

    def reject(self, client, key):
        if client.elevated is not True:
            raise PermissionError("Подтверждать операцию может только администратор")
        with self.lock:
            ticket = self._ticket(key)
            if ticket.state != "pending":
                raise PermissionError("Заявка уже использована")
            ticket.state = "rejected"
        return True

    def result(self, client, key):
        from service.toolbroker import owner
        with self.lock:
            ticket = self._ticket(key)
            if ticket.owner != owner(client):
                raise PermissionError("Заявка принадлежит другому клиенту")
            return {"state": ticket.state, "job": ticket.job}

    def abandon(self, client, key):
        with self.lock:
            result = self.result(client, key)
            if result["state"] == "pending":
                del self.items[key]
                return True
            return False
