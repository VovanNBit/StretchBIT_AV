"""Клиент доступа. Секреты передаются только удостоверенному pipe, не в argv/логи."""
import sys


class ApprovalCancelled(PermissionError):
    """Пользователь отказал в запросе Windows."""


def call(operation, **args):
    import launcher
    if launcher.CLIENT is None:
        raise OSError("Для пароля требуется подключённое обновлённое ядро")
    return launcher.CLIENT.call("access." + operation, **args)


def _request_uac(ticket):
    """В командной строке только идентификатор заявки ядра."""
    from service import elevate
    if not getattr(sys, "frozen", False):
        raise PermissionError("Подтверждение доступа требует защищённой сборки и UAC")
    _wait_for_approval(elevate.start(["--password-approve", ticket]), ticket)


def _wait_for_approval(handle, ticket):
    from service import elevate, winapi
    if handle is None:
        raise ApprovalCancelled("Доступ не подтверждён")
    try:
        winapi.k32().WaitForSingleObject(handle, 0xFFFFFFFF)
        code = elevate.exit_code(handle)
        if code is not None:
            handle = None
    finally:
        if handle:
            winapi.close(handle)
    if code == 5:
        raise ApprovalCancelled("Доступ не подтверждён")
    if code != 0 or call("result", ticket=ticket)["state"] != "approved":
        raise PermissionError("Доступ не подтверждён ядром")


def _confirm(ticket):
    try:
        _request_uac(ticket)
    except (OSError, ValueError):
        try:
            call("abandon", ticket=ticket)
        except (OSError, ValueError):
            pass  # Ядро также ограничивает срок действия заявки.
        raise


def reset_password():
    _confirm(call("propose_reset")["ticket"])


def approve_exit():
    _confirm(call("propose_exit")["ticket"])
    return True


def approve_scope(scope, seconds):
    ticket = call("propose", scope=scope, seconds=seconds)["ticket"]
    _confirm(ticket)
    if not call("valid", scope=scope):
        raise PermissionError("Разрешение не подтверждено ядром")
    return True


def _authorize(scope):
    from ui.passworddialogs import request_authorization
    if not request_authorization(scope):
        raise PermissionError("Доступ администратора не подтверждён")
    return True


def authorize_tools():
    return _authorize("tools")


def authorize_settings():
    return _authorize("settings")


def approve_main(argv):
    """Выход, сброс пароля или временный доступ через защищённый помощник."""
    import deployment
    import winacl
    from trustseal import is_admin
    from service import client
    if len(argv) != 3 or argv[1] != "--password-approve" or not is_admin() or \
            not getattr(sys, "frozen", False) or not winacl.admin_only(sys.executable)[0]:
        return 5
    if not deployment.installed_with_service() and not deployment.ready():
        return 5
    connection = client.connect()
    if connection is None:
        return 1
    return _approve_ticket(connection, argv[2])


def _approve_ticket(connection, ticket):
    """Проверить заявку через уже выбранный канал и закрыть подключение."""
    import ctypes
    from service import elevate
    from service.passwordpolicy import DURATIONS, SCOPE_TITLES, duration
    try:
        info = connection.call("access.approval_info", ticket=ticket)
        if info["kind"] == "reset" and info.get("scope") == "":
            text = "" if elevate.interactive_elevation(info) else (
                "Снять пароль администратора StretchBIT и отозвать временные разрешения?\n\n"
                "После сброса для входа в настройки потребуется подтверждение Windows.")
        elif info["kind"] == "exit" and info.get("scope") == "exit" and info.get("seconds") == 0:
            text = "" if elevate.interactive_elevation(info) else "Подтвердить выход из StretchBIT?"
        elif info["kind"] == "session" and info.get("scope") in SCOPE_TITLES:
            label = DURATIONS[duration(info.get("seconds"))]
            text = "" if elevate.interactive_elevation(info) else (
                f"Открыть доступ ко всем функциям администратора StretchBIT на {label}?\n\n"
                f"Запрошено: {SCOPE_TITLES[info['scope']]}.")
        else:
            return 5
        if text:
            text += f"\n\nПользователь: {info['requester']}\nСеанс: {info['session']}"
            if ctypes.windll.user32.MessageBoxW(None, text, "StretchBIT: подтверждение доступа", 0x134) != 6:
                return 5
        connection.call("access.approve", ticket=ticket)
        return 0
    except (OSError, ValueError):
        return 1
    finally:
        connection.close()
