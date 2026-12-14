"""Клиент доступа. Секреты передаются только удостоверенному pipe, не в argv/логи."""
import sys


def call(operation, **args):
    import launcher
    if launcher.CLIENT is None:
        raise OSError("Для пароля требуется подключённое обновлённое ядро")
    return launcher.CLIENT.call("access." + operation, **args)


def approve_registration(ticket):
    """Подтверждение регистрации или точечного разрешения при дефолтном пароле."""
    from service import elevate, winapi
    if not getattr(sys, "frozen", False):
        raise PermissionError("Подтверждение доступа требует защищённой сборки и UAC")
    handle = elevate.start(["--password-approve", ticket])
    if handle is None:
        raise PermissionError("Доступ не подтверждён")
    try:
        winapi.k32().WaitForSingleObject(handle, 0xFFFFFFFF)
        code = elevate.exit_code(handle)
        if code is not None:
            handle = None
    finally:
        if handle:
            winapi.close(handle)
    if code != 0 or call("result", ticket=ticket)["state"] != "approved":
        raise PermissionError("Доступ не подтверждён ядром")


def approve_scope(scope):
    ticket = call("propose", scope=scope)["ticket"]
    approve_registration(ticket)
    if not call("valid", scope=scope):
        raise PermissionError("Разрешение не подтверждено ядром")
    return True


def authorize_tools():
    # Наличие новой возможности обязательно: старому ядру не доверяем локальный пароль.
    state = call("status")
    if not state["custom"]:
        return False  # дефолтный пароль: прежний scoped UAC-helper
    from ui.passworddialogs import request_authorization
    if not request_authorization("tools"):
        raise PermissionError("Операция не подтверждена паролем")
    return True


def authorize_settings():
    if not call("status")["custom"]:
        return False  # Дефолтный пароль: точечный UAC над снимком, не всем GUI.
    from ui.passworddialogs import request_authorization
    if not request_authorization("settings"):
        raise PermissionError("Принятие конфигурации не подтверждено паролем")
    return True


def approve_main(argv):
    """Регистрация/точечный UAC: только защищённый helper, до личных настроек."""
    import ctypes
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
    try:
        info = connection.call("access.approval_info", ticket=argv[2])
        if info["kind"] == "password":
            text = ("Зарегистрировать общий пароль администратора StretchBIT?\n\n"
                    "Пароль будет разрешать ограниченные системные операции без повторного UAC. "
                    "Подтверждайте, только если сами начали создание пароля.")
        else:
            from service.passwordpolicy import SCOPE_TITLES
            text = ("Открыть на 5 минут только указанную кнопку/окно StretchBIT?\n\n"
                    f"Область: {SCOPE_TITLES[info['scope']]}\nДругие кнопки/окна не разблокируются.")
        text += f"\n\nПользователь: {info['requester']}\nСеанс: {info['session']}"
        if ctypes.windll.user32.MessageBoxW(None, text, "StretchBIT: подтверждение доступа", 0x134) != 6:
            return 5
        connection.call("access.approve", ticket=argv[2])
        return 0
    except (OSError, ValueError):
        return 1
    finally:
        connection.close()
