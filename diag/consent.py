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
        parts.append(
            "При принятии условий с включённой отправкой передаются новые сводки ошибок и технические "
            "сводки, включая характеристики оборудования, нагрузку и категории срабатываний защиты. "
            "Чтобы отказаться, снимите отметку «Отправлять доп. сведения и диагностические сведения». "
            "Категории можно отключить по отдельности в настройках диагностики. Прежние отказы сохраняются. "
            "VPN и отчёты о сбоях требуют отдельного подтверждения.")
    return "\n\n".join(parts)


def revision() -> str:
    return hashlib.sha256(text().encode("utf-8")).hexdigest()


def accepted() -> bool:
    from ui import settings as cfg
    try:
        return cfg.get("privacy/eula_revision") == revision()
    except OSError:
        return False


def accept(*, automatic: bool = True) -> None:
    """Вызывается только после явного принятия показанных условий текущим пользователем."""
    from ui import settings as cfg
    current = revision()
    changed = cfg.get("privacy/eula_revision") != current
    if appinfo.REPORTS_URL and (changed or not automatic):
        # Время в JSONL округлено до секунды. Не захватываем события до согласия.
        since = int(time.time()) + 1
        disabled = cfg.get("privacy/essential_disabled") or not automatic
        # У мастера нет административного сеанса StretchBIT. Принимаем условия
        # в профиле пользователя, не перезаписывая защищённый выбор в настройках.
        refused = cfg.get("privacy/technical_since") < 0
        if automatic and disabled and not cfg.get("support/extra"):
            refused = True
        cfg.set_("privacy/technical_since", since if automatic and not refused else -1)
        cfg.set_("privacy/essential_disabled", disabled)
        cfg.set_("privacy/essential_since", 0 if disabled else since)
    elif changed:
        cfg.set_("privacy/essential_since", 0)
        if cfg.get("privacy/technical_since") > 0:
            cfg.set_("privacy/technical_since", 0)
    cfg.set_("privacy/eula_revision", current)
    cfg.store().sync()  # сторож/процесс после UAC должен увидеть согласие сразу


def accept_from_installer(expected_revision: str, *, automatic: bool = False) -> bool:
    """Только показанная мастером редакция, в процессе исходного пользователя.

    Вызывается мастером после интерактивного принятия, не при тихой установке.
    Выбор мастера относится к ошибкам и техническим событиям. Прежний отказ сохраняется.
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
    accept(automatic=automatic)
    return True
