"""Один диалог установки, восстановления и удаления архивной копии."""
import os
import re
import sys
import time

from PySide6.QtCore import QThread, QTimer, Signal, Qt
from PySide6.QtWidgets import (QApplication, QCheckBox, QDialog, QHBoxLayout, QLabel,
                               QProgressBar, QPushButton, QStackedWidget, QTextBrowser,
                               QVBoxLayout, QWidget)

import appinfo
from diag import consent
from ui import cards
from ui.eula import acceptance


class Worker(QThread):
    progress = Signal(int, str)

    def __init__(self, parent, operation, flags):
        super().__init__(parent)
        self.operation = operation
        self.flags = flags
        self.error = ""
        self.notice = ""

    def run(self):
        try:
            self.notice = self.operation(self.flags, self.progress.emit) or ""
        except Exception as error:
            self.error = str(error) or type(error).__name__
            if getattr(error, "cleanup_error", None):
                self.error += "\n\n" + "\n".join(error.__notes__)


class Wizard(QDialog):
    def __init__(self, root, edition, action, flags, operation, previous="", removing=False, cleanup=False):
        super().__init__()
        self.operation = operation
        self.removing = removing
        self.cleanup = cleanup
        self.action = action
        self.worker = None
        self.flags = flags
        self.automatic = False
        self.setWindowTitle("StretchBIT  ·  " + ("Удаление" if removing else "Мастер установки"))
        cards.style(self)
        self.resize(690, 480 if removing else 530)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(26, 22, 26, 22)
        outer.setSpacing(14)
        top = QHBoxLayout()
        brand = QLabel(f"StretchBIT    /    {edition.upper()}    ·    {appinfo.VERSION}")
        brand.setStyleSheet("color:palette(link); font-weight:600")
        top.addWidget(brand)
        top.addStretch()
        self.step = QLabel()
        top.addWidget(self.step)
        outer.addLayout(top)
        self.title = QLabel()
        self.title.setStyleSheet("font-size:22px;font-weight:600")
        outer.addWidget(self.title)
        self.pages = QStackedWidget()
        outer.addWidget(self.pages, 1)
        first = self.page()
        summary = "Фоновая защита этой редакции будет остановлена." if removing else (
            f"Установлена версия {previous}. Выберите параметры." if previous else "Выберите параметры установки.")
        if cleanup:
            summary = ("Уже установлена версия со службой Windows. Будет удалена только прежняя ZIP-копия. "
                       "Настройки, журналы и карантин сохранятся. Служба останется без изменений.")
        description = QLabel(summary)
        description.setWordWrap(True)
        first.addWidget(description)
        path = QLabel(str(root))
        path.setWordWrap(True)
        path.setStyleSheet("background:palette(base);color:palette(link);padding:12px;border-radius:6px")
        first.addWidget(path)
        texts = (["Сохранить настройки программы", "Сохранить журналы"] if removing else
                 ["Запускать StretchBIT вместе с Windows", "Создать ярлык на рабочем столе",
                  "Создать ярлык в меню «Пуск»"])
        if cleanup:
            texts = []
        self.boxes = []
        for i, text in enumerate(texts):
            box = QCheckBox(text)
            box.setChecked(bool(flags & (1 << i)))
            self.boxes.append(box)
            first.addWidget(box)
        if previous and action in ("Понизить версию", "Заменить сборку"):
            notice = QLabel(f"Предстоит замена {previous} на {appinfo.VERSION}. Проверьте выбранный ZIP.")
            notice.setWordWrap(True)
            notice.setProperty("tone", "warn")
            first.addWidget(notice)
        first.addStretch()
        if not removing:
            legal = self.page()
            document = QTextBrowser()
            document.setPlainText(consent.text())
            legal.addWidget(document, 1)
            self.agreement, self.reports = acceptance(legal)
            self.agreement.toggled.connect(self.refresh)
        status = self.page()
        self.stages = []
        steps = ([(15, "Завершение работы программы"), (45, "Остановка задачи защиты"),
                  (60, "Сохранение данных"), (82, "Удаление компонентов")] if removing else
                 [(7, "Подготовка файлов"), (8, "Копирование компонентов"),
                  (50, "Переключение установки"), (65, "Настройка ядра"),
                  (82, "Проверка подключения"), (91, "Регистрация в Windows")])
        for number, (at, label) in enumerate(steps, 1):
            item = cards.label(f"{number:02}     {label}", "hint")
            status.addWidget(item)
            self.stages.append((at, item))
        status.addStretch()
        self.status = QLabel()
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setWordWrap(True)
        self.status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        status.addWidget(self.status)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(8)
        status.addWidget(self.bar)
        status.addSpacing(8)
        row = QHBoxLayout()
        row.addStretch()
        self.back, self.next, self.cancel = QPushButton("Назад"), QPushButton(), QPushButton("Отмена")
        for button in (self.back, self.next, self.cancel):
            button.setMinimumSize(106, 34)
            button.setAutoDefault(False)
            row.addWidget(button)
        self.next.setProperty("primary", True)
        self.back.clicked.connect(self.go_back)
        self.next.clicked.connect(self.advance)
        self.cancel.clicked.connect(self.reject)
        outer.addLayout(row)
        self.refresh()

    def page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(14)
        self.pages.addWidget(page)
        return layout

    def go_back(self):
        if not self.worker:
            self.pages.setCurrentIndex(0)
            self.refresh()

    def refresh(self):
        i = self.pages.currentIndex()
        self.step.setText(f"Шаг {i + 1} из {self.pages.count()}")
        self.title.setText("Удаление StretchBIT" if self.removing else
                           ("Параметры установки", "Лицензионное соглашение", "Установка StretchBIT")[i])
        if self.cleanup:
            self.title.setText("Удаление прежней ZIP-копии")
        self.back.setVisible(not self.removing and i == 1)
        self.next.setText("Далее" if i == 0 and not self.removing else self.action)
        self.next.setEnabled(self.removing or i == 0 or self.agreement.isChecked())
        self.next.ensurePolished()
        self.next.setMinimumWidth(max(106, self.next.fontMetrics().horizontalAdvance(self.next.text()) + 44,
                                      self.next.sizeHint().width()))

    def advance(self):
        if self.worker:
            return
        if not self.removing:
            if self.pages.currentIndex() == 0:
                self.pages.setCurrentIndex(1)
                self.refresh()
                return
            if not self.agreement.isChecked():
                return
            self.automatic = self.reports is not None and self.reports.isChecked()
        self.flags = 3 if self.cleanup else sum(1 << i for i, box in enumerate(self.boxes) if box.isChecked())
        self.pages.setCurrentIndex(self.pages.count() - 1)
        self.refresh()
        self.next.hide()
        self.cancel.hide()
        self.status.setText("Подготовка…")
        self.bar.setValue(0)
        self.worker = Worker(self, self.operation, self.flags)
        self.worker.progress.connect(self.progress)
        self.worker.finished.connect(self.finished_operation)
        self.worker.start()

    def progress(self, value, text):
        self.status.setText(f"{value}%  ·  {text}")
        self.bar.setValue(value)
        current = max((i for i, (start, _) in enumerate(self.stages) if start <= value), default=0)
        for i, (_, item) in enumerate(self.stages):
            cards.tone(item, "good" if i < current or value == 100 else "info" if i == current else "")

    def finished_operation(self):
        if self.worker.error:
            self.title.setText("Операция не завершена")
            self.status.setText(self.worker.error)
            self.bar.hide()
            for _, item in self.stages:
                item.hide()
            self.cancel.setText("Закрыть")
            self.cancel.show()
        else:
            if self.worker.notice:
                from PySide6.QtWidgets import QMessageBox
                QMessageBox.information(self, "StretchBIT", self.worker.notice)
            self.accept()

    def reject(self):
        if not self.worker or not self.worker.isRunning():
            super().reject()


def _ms():
    return time.perf_counter_ns() // 1_000_000


def _preparation_times(value, now):
    # QPC общий для процессов .NET, Windows PowerShell и Python в этом сеансе.
    if not re.fullmatch(r"[0-9]{1,15}(?:,[0-9]{1,15}){5}", value):
        return {}
    verify, launch, start, elevated, copied, published = map(int, value.split(","))
    if not (0 < start <= elevated <= copied <= published <= now and now - start <= 3600000):
        return {}
    return {"Загрузчик": verify, "До запроса UAC": launch,
            "UAC и запуск PowerShell": elevated - start, "Подготовка файлов": copied - elevated,
            "Права временной копии": published - copied, "Запуск мастера": now - published}


def main(argv):
    timings = _preparation_times(os.environ.pop("STRETCHBIT_ZIP_TIMES", ""), _ms())
    before = _ms()
    from pathlib import Path
    import archive_install as install
    import archive_setup
    import archive_windows as windows
    import deployment
    import programfiles
    import trustseal
    import winacl
    from service import winapi
    from ui import screenfit, theme
    from ui.tray import load_app_icon

    stage = deployment.package_root()
    if (len(argv) != 5 or argv[2] not in ("install", "remove") or not getattr(sys, "frozen", False)
            or not trustseal.is_admin() or stage.parent != deployment.program_files()
            or not re.fullmatch("StretchBIT-maint-[a-f0-9]{32}", stage.name)
            or not winacl.admin_only(sys.executable)[0]):
        return 5
    try:
        mode, flags, parent = argv[2], int(argv[3]), int(argv[4])
        removing = mode == "remove"
        with windows.exclusive(r"Global\StretchBIT-Archive-Maintenance"):
            data = deployment.read_manifest(stage)
            if not data.get("setup") or deployment.installed_with_service(stage):
                return 5
            programfiles.retry_busy(install.verify_release, stage, data)
            verified = _ms()
            timings["Проверка выпуска"] = verified - before
            parent_image = Path(winapi.process_image(parent))
            sid = winapi.process_sid(parent)
            if not sid or parent_image.name != windows.EXE:
                raise PermissionError("Исходный пользователь недоступен. Запустите мастер повторно.")
            inventory = windows.tasks()
            root = install.choose(data, inventory)
            change = install.Change(stage, data, root)
            interrupted = change.journal.exists() and not change.committed()
            old = None if interrupted else install.previous(root, data)
            if removing and (parent_image.parent != root or old != data):
                raise PermissionError("Сначала восстановите установку с помощью ZIP.")
            cleanup = install.service_conflict(data)
            if cleanup:
                if not old or not install.owned(root):
                    raise PermissionError("Уже установлена версия со службой Windows. "
                                          "Подтверждённая ZIP-копия этой редакции не найдена.")
                removing = True
                change = install.Change(stage, old, root)
                action = "Удалить ZIP"
            elif removing:
                action = "Удалить"
            else:
                install.check_conflicts(data, inventory)
                action = install.action(data, old, interrupted or bool(install.owned(root) and not old))

            inspected = _ms()
            timings["Проверка предыдущей установки"] = inspected - verified

            def release_user(options):
                handle = winapi.k32().OpenProcess(0x100000 | 0x1000, False, parent)
                if not handle:
                    raise OSError("Не удалось открыть процесс удаления.")
                try:
                    if winapi.process_image(parent).casefold() != str(parent_image).casefold():
                        raise OSError("Изменился исходный процесс.")
                    from ui import settings
                    settings.remove_install_autostart(archive_root=root)
                    if cleanup:
                        windows.publish_request(stage, "cleanup-user", install.roots(data).index(root))
                    else:
                        windows.publish_request(stage, "remove-user", options)
                    if winapi.k32().WaitForSingleObject(handle, 60000) != 0:
                        raise OSError("Не завершена очистка профиля пользователя.")
                    from service import elevate
                    code = elevate.exit_code(handle)
                    handle = None
                    from archive_user import PROFILE_SAVED
                    if code == PROFILE_SAVED:
                        change.notices.append("Не удалось безопасно открыть профиль владельца ZIP. "
                                              "Личные данные и ярлыки оставлены без изменений.")
                    elif code != 0:
                        raise OSError("Не завершена очистка профиля пользователя.")
                finally:
                    if handle:
                        winapi.close(handle)

            def perform(options, notify):
                change.maintain(action, lambda progress: execute(options, progress), notify,
                                keep_log=not removing or bool(options & 2))
                return "\n".join(change.notices)

            def execute(options, progress):
                if removing:
                    change.remove(options, release_user, progress, parent)
                else:
                    def confirm():
                        progress(87, "Проверка подключения от имени пользователя")
                        windows.wait_for_user(stage, install.roots(data).index(root))

                    change.install(options, sid, progress, confirm, automatic=wizard.automatic)

            screenfit.apply_scale()
            app = QApplication([sys.executable])
            app.setWindowIcon(load_app_icon())
            screenfit.install(app)
            theme.apply_theme(app, "system")
            wizard = Wizard(root, data["edition"], action, flags, perform,
                            old["version"] if old else "", removing, cleanup)
            def shown():
                change.timings.update(timings)
                change.timings["Оформление окна"] = _ms() - inspected
                if mode == "install":
                    try:
                        windows.publish_request(stage, "wizard-ready", 1)
                    except OSError:
                        pass  # индикатор закроется вместе с пользовательским процессом

            QTimer.singleShot(0, shown)
            if not wizard.exec():
                return 11
            if removing:
                return 0
            return 32 + 8 * install.roots(data).index(root) + wizard.flags
    except Exception as error:
        archive_setup._message(f"Мастер StretchBIT не смог продолжить.\n{error}", 0x10)
        return 10
