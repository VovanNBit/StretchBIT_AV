"""Сохранение копии через ограниченный backend, без передачи пути или содержимого в IPC."""
from pathlib import Path


def persist(path, digest, *, interactive=False):
    import userdata
    from service import passwordclient, toolclient, winapi
    path = Path(path)
    if path not in {userdata.SECURE_SETTINGS_FILE, userdata.WHITELIST_FILE,
                    userdata.EXCLUSIONS_FILE, userdata.OVERRIDES_FILE}:
        raise PermissionError("Для этого файла нет операции подтверждения конфигурации")
    if not toolclient.available("trust.accept"):
        if not interactive:
            return False
        raise PermissionError(
            "Не удалось сохранить подтверждение: нужно подключённое обновлённое ядро StretchBIT. "
            "Запуск из исходников без ядра не может обновить защищённую копию. "
            "Настройки не приняты; проверка защиты не отключена.")
    if not interactive and not passwordclient.call("valid", scope="settings"):
        return False  # Фоновое сохранение не открывает пароль/UAC.
    handle = winapi.open_file(str(path), winapi.GENERIC_READ, winapi.FILE_SHARE_READ, winapi.OPEN_EXISTING)
    try:
        selected = toolclient.run("trust.inspect", handle=handle, wait_busy=5, allow_approval=False)
        if selected["sha256"] != digest:
            raise ValueError("Файл изменился после показа предупреждения; проверьте его заново")
        result = toolclient.run("trust.accept", ref=selected["ref"], wait_busy=5,
                                allow_approval=interactive)
        if result.get("persisted") is not True or result.get("sha256") != digest:
            raise OSError("Ядро не подтвердило сохранение защищённой копии")
        return True
    finally:
        winapi.close(handle)
