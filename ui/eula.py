"""Ознакомление с MIT и диагностикой до запуска окна защиты, в том числе в ZIP."""
from PySide6.QtWidgets import (
    QCheckBox, QDialog, QDialogButtonBox, QLabel, QMessageBox, QTextBrowser, QVBoxLayout,
)

import appinfo
from diag import consent


def acceptance(layout):
    reports = None
    if appinfo.REPORTS_URL:
        hint = QLabel(f"По умолчанию на {appinfo.REPORTS_HOST} отправляются сводки ошибок и технические "
                      "сводки, включая сведения об оборудовании, нагрузке и срабатываниях защиты. "
                      "Отключить каждую категорию можно в настройках. Прежние отказы сохраняются. "
                      "Для VPN и отчётов о сбоях нужно отдельное подтверждение.")
        reports = QCheckBox("Отправлять доп. сведения и диагностические сведения")
        reports.setChecked(True)
        label = "Принимаю условия MIT, EULA и политики конфиденциальности"
    else:
        hint = QLabel("Диагностический архив можно сохранить на компьютере в настройках программы. "
                      "Эта сборка не отправляет отчёты по сети.")
        label = "Я ознакомился с документами" if appinfo.CUSTOM_LEGAL else "Я ознакомился с лицензией MIT"
    hint.setWordWrap(True)
    layout.addWidget(hint)
    checkbox = QCheckBox(label)
    layout.addWidget(checkbox)
    if reports is not None:
        layout.addWidget(reports)
    return checkbox, reports


class EulaDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Лицензия MIT и диагностика StretchBIT")
        self.resize(740, 600)
        layout = QVBoxLayout(self)
        self.body = QTextBrowser()
        self.body.setPlainText(consent.text())
        layout.addWidget(self.body, 1)
        self.checkbox, self.reports = acceptance(layout)
        buttons = QDialogButtonBox()
        self.accept_button = buttons.addButton("Продолжить", QDialogButtonBox.ButtonRole.AcceptRole)
        buttons.addButton("Закрыть программу", QDialogButtonBox.ButtonRole.RejectRole)
        self.accept_button.setEnabled(False)
        self.checkbox.toggled.connect(self.accept_button.setEnabled)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


def ensure_accepted(parent=None) -> bool:
    if consent.accepted():
        return True
    try:
        dialog = EulaDialog(parent)
    except OSError:
        QMessageBox.critical(parent, "Соглашение недоступно",
                             "Не удалось прочитать лицензионные документы. Запуск отменён; "
                             "восстановите файлы программы.")
        return False
    if dialog.exec() != QDialog.DialogCode.Accepted or not dialog.checkbox.isChecked():
        return False
    try:
        consent.accept(automatic=dialog.reports is not None and dialog.reports.isChecked())
    except OSError:
        QMessageBox.critical(parent, "Соглашение", "Не удалось сохранить выбор. Проверьте доступ к настройкам.")
        return False
    return True
