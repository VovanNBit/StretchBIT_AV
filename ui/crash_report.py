"""Отдельное окно живого процесса после завершения аварийного GUI."""
import sys
from pathlib import Path


def main() -> int:
    from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox
    import appinfo
    from diag import consent, support
    from ui import diagnostic_report
    if not consent.accepted():
        return 0
    app = QApplication.instance() or QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(True)
    try:
        pid = int(sys.argv[sys.argv.index("--crash-report") + 1])
    except (ValueError, IndexError):
        pid = 0
    box = QMessageBox()
    box.setWindowTitle("StretchBIT: аварийное завершение")
    box.setIcon(QMessageBox.Icon.Warning)
    box.setText("Сторож не обнаружил отметку штатного выхода GUI. "
                "Хотите подготовить диагностический отчёт?")
    allow_send = pid > 0 and support.SENDING_AVAILABLE
    info = (
        "Можно выбрать расширенный архив с журналами и стеками либо минимальную сводку. "
        "Расширенный архив может содержать личные сведения: проверьте его перед передачей.\n\n"
        "Это не доказательство краша: возможны принудительное завершение, сбой при выходе "
        "или потеря питания. Потеря связи со службой сама по себе не означает падение GUI.")
    if allow_send:
        info += (
            f"\n\nПо кнопке «Отправить сводку» на {appinfo.REPORTS_HOST} при работе программы уйдут версии "
            "StretchBIT и Windows, ошибки за 10 минут без VPN, время, раздел, типы и коды ошибок, "
            "номера строк и известные SHA-256. Без текстов и путей. Повторы возможны в течение 7 дней.")
    box.setInformativeText(info)
    send = box.addButton("Отправить сводку", QMessageBox.ButtonRole.ActionRole) if allow_send else None
    save = box.addButton("Сохранить отчёт…", QMessageBox.ButtonRole.AcceptRole)
    cancel = box.addButton("Не сейчас", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(cancel)
    box.exec()
    if send is not None and box.clickedButton() is send:
        from diag import delivery
        try:
            delivery.queue_crash(pid)
        except FileExistsError:
            QMessageBox.warning(None, "Отчёт о сбое", "В очереди уже есть отчёт о сбое.")
        except (OSError, ValueError):
            QMessageBox.warning(None, "Отчёт о сбое", "Не удалось сохранить сводку для отправки.")
        else:
            QMessageBox.information(None, "Отчёт о сбое", "Сводка в очереди. Для отправки запустите StretchBIT.")
    elif box.clickedButton() is save:
        options = diagnostic_report.choose()
        if options is None:
            return 0
        path, _ = QFileDialog.getSaveFileName(None, "Сохранить crash-report", "StretchBIT-crash.zip",
                                              "ZIP (*.zip)")
        if path:
            try:
                diagnostic_report.collect(Path(path), options, "crash")
                QMessageBox.information(None, "Crash-report", "Отчёт сохранён локально. "
                                        "Ничего не отправлено.")
            except OSError:
                QMessageBox.warning(None, "Crash-report", "Не удалось сохранить отчёт.")
    return 0
