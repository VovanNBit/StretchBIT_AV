"""Согласие привязано к показанным документам и получателю диагностики."""
import hashlib
import time
from pathlib import Path

import appinfo

EULA_FILE = Path(__file__).resolve().parent.parent / "docs" / "EULA.txt"
LICENSE_FILE = Path(__file__).resolve().parent.parent / "LICENSE"
PRIVACY_FILE = Path(__file__).resolve().parent.parent / "docs" / "PRIVACY.txt"


def text(root: Path | None = None, *, reports_url: str | None = None) -> str:
    """Установщик читает готовый комплект, GUI использует параметры из EXE."""
    url = appinfo.REPORTS_URL if reports_url is None else reports_url
    if root is None:
        license_file = LICENSE_FILE
        docs = (EULA_FILE, PRIVACY_FILE)
        custom = appinfo.CUSTOM_LEGAL
    else:
        license_file = root / "LICENSE"
        docs = (root / "docs" / "EULA.txt", root / "docs" / "PRIVACY.txt")
        custom = any(path.exists() for path in docs)
    parts = [license_file.read_text(encoding="utf-8")]
    if custom or url:
        for document in docs:
            content = document.read_text(encoding="utf-8-sig")
            if not content.strip() or (url and url not in content):
                raise OSError("Документ не соответствует получателю диагностики")
            parts.append(content)
    # Не переносить согласие на другой сервер даже при одинаковых текстах.
    if url:
        parts.append("Получатель диагностических сводок: " + url)
    return "\n\n".join(parts)


def revision() -> str:
    return hashlib.sha256(text().encode("utf-8")).hexdigest()


def accepted() -> bool:
    from ui import settings as cfg
    try:
        return cfg.get("privacy/eula_revision") == revision()
    except OSError:
        return False


def accept() -> None:
    from ui import settings as cfg
    current = revision()
    if cfg.get("privacy/eula_revision") != current:
        # Время в JSONL округлено до секунды. Не захватываем события до согласия.
        cfg.set_("privacy/essential_since", int(time.time()) + 1 if appinfo.REPORTS_URL else 0)
    cfg.set_("privacy/eula_revision", current)
    cfg.store().sync()  # сторож/процесс после UAC должен увидеть согласие сразу


def accept_from_installer(expected_revision: str) -> bool:
    """Только показанная мастером редакция, в процессе исходного пользователя.

    Вызывается мастером после интерактивного принятия, не при тихой установке.
    В сетевой сборке общая отметка разрешает передачу минимальных ошибок. Прежний отказ сохраняется.
    """
    if expected_revision != revision():
        return False
    import userdata
    userdata.protect_config()
    # До settings.ini: иначе отметка сама помешает переносу при первом запуске,
    # а запрошенный перенос другой редакции позже затрёт уже записанное ознакомление.
    userdata.migrate()
    from service import transfer
    transfer.window()
    userdata.protect_config()
    accept()
    return True
