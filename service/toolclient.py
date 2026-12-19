"""Пользовательский клиент фиксированных операций; не получает системный токен."""
import time
import threading

_approval_lock = threading.Lock()
DIAGNOSTIC_ACTIONS = frozenset({
    "process.scan", "process.memory", "process.scan_batch", "process.memory_batch",
    "usb.scan", "files.walk",
})
NO_UAC_ACTIONS = DIAGNOSTIC_ACTIONS | frozenset({
    "usb.repair", "process.terminate", "process.suspend", "process.resume", "process.story",
    "extensions.remove",
})


def available(action: str | None = None) -> bool:
    import launcher
    if launcher.CLIENT is None:
        return False
    try:
        status = launcher.CLIENT.call("launcher.status", timeout=3)
        return status.get("allowed") is True and status.get("broker") == 1 and (
            action is None or action in status.get("operations", []))
    except (OSError, ValueError):
        return False


def run(action: str, *, description=None, ref=None, refs=None, full=None, community=None, output=None,
        on_start=None, cancel=None, handle=None, wait_busy=0, ids=None, targets=None, allow_approval=True):
    import launcher
    from service import client
    # Отдельный канал для длинной операции: не держать lock канала GUI до её окончания.
    if launcher.CLIENT is None:
        raise OSError("Системный брокер недоступен")
    connection = client.connect()
    if connection is None:
        raise OSError("Системный брокер недоступен")
    completed, key = False, None
    try:
        args = {"action": action}
        if description is not None:
            args["description"] = description
        if ref is not None:
            args["ref"] = ref
        if refs is not None:
            args["refs"] = refs
        if handle is not None:
            args["handle"] = handle
        if ids is not None:
            args["ids"] = ids
        if targets is not None:
            args["targets"] = targets
        if full is not None:
            args["full"] = full
        if community is not None:
            args["community"] = community
        deadline = time.monotonic() + min(max(wait_busy, 0), 10)
        while True:
            try:
                key = connection.call("tool.start", **args)["job"]
                break
            except client.ToolBusyRemote:
                if time.monotonic() >= deadline or cancel is not None and cancel.is_set():
                    raise
                time.sleep(0.1)  # Повторяется только явно отклонённый start, не выполненное действие.

        class RemoteProcess:
            def terminate(self):
                # Другой канал: отмена из GUI не ждёт текущего poll.
                cancel = client.connect()
                if cancel is None:
                    raise OSError("Системный брокер недоступен")
                try:
                    cancel.call("tool.cancel", job=key)
                finally:
                    cancel.close()

        if on_start is not None:
            on_start(RemoteProcess())
        previous = ""
        cancel_sent = False
        approved = False
        while True:
            if cancel is not None and cancel.is_set() and not cancel_sent:
                connection.call("tool.cancel", job=key)
                cancel_sent = True
            state = connection.call("tool.poll", job=key)
            text = state["output"]
            if output is not None and text != previous:
                output(text[len(previous):] if text.startswith(previous) else text)
            previous = text
            if state["done"]:
                completed = True
                if state["error"]:
                    if state.get("error_kind") == "NeedAdmin":
                        if not allow_approval:
                            raise PermissionError("Для сохранения конфигурации нет действующего подтверждения")
                        if action in NO_UAC_ACTIONS:
                            raise PermissionError(
                                "Ядро запросило устаревшее подтверждение для этой операции. "
                                "Обновите установленную программу и ядро одной сборкой. "
                                "Повышать окно или вводить пароль администратора для этой операции не нужно.")
                        if approved:
                            raise PermissionError("Подтверждённая операция повторно запросила права; "
                                                  "выполнение остановлено")
                        if cancel is not None and cancel.is_set():
                            raise OSError("Проверка отменена до подтверждения администратора")
                        from service.passwordclient import authorize_settings, authorize_tools
                        from service.passwordauth import TOOL_ACTIONS
                        authorized = (authorize_settings() if action == "trust.accept" else
                                      authorize_tools() if action in TOOL_ACTIONS else False)
                        if authorized:
                            if cancel is not None and cancel.is_set():
                                raise PermissionError("Операция отменена до запуска")
                            connection.call("tool.release", job=key)
                            completed = False
                            key = connection.call("tool.start", **args)["job"]
                            approved = True
                            continue
                        connection.call("tool.release", job=key)
                        completed = False
                        key = _request_admin(connection, args)
                        approved = True
                        cancel_sent = False
                        previous = ""
                        continue
                    raise OSError(state["error"])
                return state["result"]
            time.sleep(0.2)
    finally:
        if completed:
            try:
                connection.call("tool.release", job=key)
            except (OSError, ValueError):
                pass  # Старый backend / потеря канала: результат ограничен общим лимитом и TTL.
        connection.close()


def _request_admin(connection, request):
    """Повысить helper подтверждения одной заявки, не окно инструмента/GUI."""
    from service import elevate, winapi
    import sys
    if not getattr(sys, "frozen", False):
        raise PermissionError("Подтверждение этой операции требует защищённой сборки, не исходников Python")
    if not _approval_lock.acquire(blocking=False):
        raise OSError("Подтверждение администратора уже открыто")
    ticket = None
    try:
        ticket = connection.call("tool.propose", **request)["ticket"]
        handle = elevate.start(["--broker-approve", ticket])
        if handle is None:
            raise PermissionError("Администратор не подтвердил операцию")
        try:
            winapi.k32().WaitForSingleObject(handle, 0xFFFFFFFF)
            code = elevate.exit_code(handle)
            if code is not None:
                handle = None
        finally:
            if handle:
                winapi.close(handle)
        if code != 0:
            raise PermissionError("Операция не подтверждена администратором")
        value = connection.call("tool.approval_result", ticket=ticket)
        if value["state"] != "approved" or not value["job"]:
            raise PermissionError("Системное ядро не подтвердило выполнение заявки")
        return value["job"]
    finally:
        if ticket:
            try:
                connection.call("tool.approval_abandon", ticket=ticket)
            except (OSError, ValueError):
                pass
        _approval_lock.release()


def approve_main(argv):
    """Только protected EXE и реальный административный токен, до личных настроек."""
    import ctypes
    import sys
    import deployment
    import winacl
    from trustseal import is_admin
    from service import client, elevate
    from service.toolapproval import Approvals
    if len(argv) != 3 or argv[1] != "--broker-approve" or not is_admin() or \
            not getattr(sys, "frozen", False) or not winacl.admin_only(sys.executable)[0]:
        return 5
    if not deployment.installed_with_service() and not deployment.ready():
        return 5
    connection = client.connect()
    if connection is None:
        return 1
    try:
        value = connection.call("tool.approval_info", ticket=argv[2])
        if value.get("state") != "pending" or not isinstance(value.get("action"), str) or \
                not Approvals.kind(value["action"]):
            return 5
        if not elevate.interactive_elevation(value):
            text = ("Подтвердите одну системную операцию StretchBIT.\n\n"
                    f"Действие: {value['action']}\nОбъект: {value['target']}\n"
                    f"Пользователь: {value['requester']}\nСеанс: {value['session']}\n\n"
                    "Операция может изменить состояние Windows. Выполнить?")
            if ctypes.windll.user32.MessageBoxW(None, text, "StretchBIT: системная операция", 0x134) != 6:
                connection.call("tool.approval_reject", ticket=argv[2])
                return 5
        connection.call("tool.approve", ticket=argv[2])
        return 0
    except (OSError, ValueError):
        return 1
    finally:
        connection.close()
