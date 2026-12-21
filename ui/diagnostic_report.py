"""Явный выбор локального отчёта, одинаковый для тестовой и релизной редакций."""


def choose(parent=None):
    from PySide6.QtWidgets import (
        QCheckBox, QComboBox, QDialog, QDialogButtonBox, QLabel, QVBoxLayout,
    )
    from diag import bundle
    dialog = QDialog(parent)
    dialog.setWindowTitle("Локальный диагностический архив")
    layout = QVBoxLayout(dialog)
    mode = QComboBox()
    mode.addItems(["Расширенный архив с журналами", "Минимальная техническая сводка"])
    layout.addWidget(mode)
    warning = QLabel(bundle.EXTENDED_DETAILS)
    warning.setWordWrap(True)
    warning.setMaximumWidth(600)
    layout.addWidget(warning)
    vpn = QCheckBox("Включить VPN-журналы (могут содержать адреса и другие личные сведения)")
    screenshots = QCheckBox("Включить сохранённые снимки экрана (без маскирования)")
    layout.addWidget(vpn)
    layout.addWidget(screenshots)
    def changed(index):
        vpn.setEnabled(index == 0)
        screenshots.setEnabled(index == 0)
    mode.currentIndexChanged.connect(changed)
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save |
                              QDialogButtonBox.StandardButton.Cancel)
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)
    if dialog.exec() != QDialog.DialogCode.Accepted:
        return None
    return {"expanded": mode.currentIndex() == 0, "include_vpn": vpn.isChecked(),
            "include_screenshots": screenshots.isChecked()}


def collect(path, options, category="manual"):
    from diag import bundle, support
    if options["expanded"]:
        return bundle.collect(path, developer=True, include_vpn=options["include_vpn"],
                              include_screenshots=options["include_screenshots"])
    return support.collect(path, "crash" if category == "crash" else "essential")


def save_local(parent, allowed):
    """Администратор выбирает состав и путь. После диалогов проверяем срок доступа."""
    from pathlib import Path
    from concurrent.futures import ThreadPoolExecutor
    from PySide6.QtCore import QTimer, Qt
    from PySide6.QtWidgets import QFileDialog, QMessageBox, QProgressDialog

    options = choose(parent)
    if options is None or not allowed():
        return
    path, _ = QFileDialog.getSaveFileName(parent, "Сохранить сведения", "StretchBIT-report.zip", "ZIP (*.zip)")
    if not path or not allowed():
        return
    progress = QProgressDialog("Собираем сведения о программе…", "", 0, 0, parent)
    progress.setWindowTitle("Диагностика")
    progress.setCancelButton(None)
    progress.setWindowModality(Qt.WindowModality.WindowModal)
    progress.setMinimumDuration(0)
    progress.setWindowFlag(Qt.WindowType.WindowCloseButtonHint, False)
    progress.show()
    pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="local-report")
    result = pool.submit(collect, Path(path), options)
    poll = QTimer(progress)

    def finish():
        if not result.done():
            return
        poll.stop()
        pool.shutdown(wait=False)
        progress.close()
        progress.deleteLater()
        if result.exception() is not None:
            QMessageBox.warning(parent, "Диагностика", "Не удалось сохранить архив. Проверьте папку и свободное место.")
        else:
            QMessageBox.information(parent, "Диагностика", "Отчёт сохранён на компьютере.")

    poll.timeout.connect(finish)
    poll.start(100)
