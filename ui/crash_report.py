"""Отдельное окно живого процесса после завершения аварийного GUI."""
import sys
from pathlib import Path


def main() -> int:
    from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox
    from diag import consent
    from ui import diagnostic_report
    if not consent.accepted():
        return 0
    app = QApplication.instance() or QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(True)
    box = QMessageBox()
    box.setWindowTitle("StretchBIT: аварийное завершение")
    box.setIcon(QMessageBox.Icon.Warning)
    box.setText("Сторож не обнаружил отметку штатного выхода GUI. "
                "Хотите подготовить диагностический отчёт?")
    box.setInformativeText(
        "Можно выбрать расширенный архив с журналами и стеками либо минимальную сводку. "
        "Расширенный архив может содержать личные сведения: проверьте его перед передачей.\n\n"
        "Это не доказательство краша: возможны принудительное завершение, сбой при выходе "
        "или потеря питания. Потеря связи со службой сама по себе не означает падение GUI.\n\n"
        "Сервер отправки пока не подключён. Можно сохранить отчёт локально; "
        "это окно показал сторож, а не повторный запуск программы.")
    send = box.addButton("Отправить crash-report", QMessageBox.ButtonRole.ActionRole)
    send.setEnabled(False)
    save = box.addButton("Сохранить отчёт…", QMessageBox.ButtonRole.AcceptRole)
    box.addButton("Не сейчас", QMessageBox.ButtonRole.RejectRole)
    box.exec()
    if box.clickedButton() is save:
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
