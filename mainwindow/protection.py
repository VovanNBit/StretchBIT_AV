"""Защита: защита файлов, ловушки и шифровальщик, контроль запуска, стилеры, AMSI, журнал защиты
на странице, папки под наблюдением. Часть главного окна: методы MainWindow (gui.py)."""
from pathlib import Path
import json
import os
import threading
import time
from typing import TYPE_CHECKING

from PySide6.QtCore import QTimer, QUrl, Qt
from PySide6.QtGui import QBrush, QColor, QDesktopServices
from PySide6.QtWidgets import (
    QFileDialog,
    QListWidgetItem,
    QMenu,
    QMessageBox,
    QSystemTrayIcon,
    QWidget,
)

from monitor import RealtimeMonitor
from processmanager.system import is_admin
from quarantine import QUARANTINE_DIR
from recovery import activity, threatlog
from ui import access, settings as cfg
import appinfo
import datadirs
from mainwindow.common import DEFAULT_WATCH, ID_ROLE, RULES_DIR, SIGNATURES, _dlog


def _protection_status(text: str) -> str:
    # Успешное включение уже показано в заголовке. Скрываем и счётчики старой службы.
    return "" if text.startswith("Защита включена.") else text


if TYPE_CHECKING:
    from service.client import RemoteMonitor


class ProtectionMixin:
    """Атрибуты и сигналы — у MainWindow (gui.py)."""

    monitor: "RealtimeMonitor | RemoteMonitor | None"

    def apply_decoys(self):
        """Ловушки работают вместе с защитой файлов (настройка protect/decoys)."""
        if getattr(self, "_service_handoff", False) or self.passive_other:
            return
        from toolbox import decoys
        self.decoy_watcher.stop()
        if not cfg.get("protect/decoys"):
            decoys.remove_all()
        elif self.monitor is not None:
            try:
                decoys.ensure()
            except OSError as e:
                self.statusBar().showMessage(f"Ловушки для шифровальщиков не созданы: {e}", 8000)
            self.decoy_watcher.start()
        self._refresh_decoys_info()

    def _refresh_decoys_info(self):
        from toolbox import decoys
        manifest = decoys.load_manifest()
        tip = ""
        if not cfg.get("protect/decoys"):
            text = "Выключены в дополнительных настройках."
        elif not manifest:
            text = "Появятся, когда включится защита."
        else:
            state = "следят за изменениями" if self.decoy_watcher.running else \
                "ждут включения защиты"
            text = f"{len(manifest)} файлов-приманок, {state}. Папки скрыты в Проводнике."
            tip = "\n".join(str(d) for d in decoys.decoy_dirs(manifest))
        self.decoys_label.setText(text)
        self.decoys_label.setToolTip(tip)
        self.decoys_btn.setToolTip(tip)
        self.decoys_btn.setEnabled(bool(manifest))

    def _open_decoys(self):
        from toolbox import decoys
        dirs = decoys.decoy_dirs()
        if dirs:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(dirs[0])))

    def _on_ransom_burst(self, files: list[str]):
        """Защита файлов увидела, что документы подряд становятся «шумом» (ransomguard)."""
        from toolbox import decoys
        from toolbox.windows import decoy_alarm
        culprit = self.decoy_watcher.find_culprit() if self.decoy_watcher.running else None
        if culprit:
            culprit["suspended"] = decoys.suspend(culprit["pid"])
        name = culprit["name"] if culprit else "неизвестная программа"
        self.add_event(f"Похоже на шифровальщик: {name} — документы становятся нечитаемыми",
                       "threat")
        for path in files[:20]:
            threatlog.add(path, "suspicious", "содержимое похоже на зашифрованное",
                          "Защита файлов")
        self._protect_line(f"[Шифровальщик?] за минуту изменено документов: {len(files)}, "
                           f"содержимое похоже на зашифрованное ({name})", "", "red")
        self.show_main()
        decoy_alarm(self, files, culprit, self.decoy_watcher, burst=True)
        self.refresh_quarantine()
        self._offer_shadow_restore(files)
        self.journal_page.refresh()

    def _offer_shadow_restore(self, files: list[str]):
        """После тревоги: вернуть испорченные документы из теневых копий Windows
        (recovery/shadow.py). Поиск версий — в фоне: список снимков идёт через PowerShell."""
        from recovery import shadow

        def job():
            from service import toolclient
            if toolclient.available("vss.restore"):
                self.shadow_found.emit(files, list(files), {"broker": True})
                return
            known = shadow.shadows()
            have = [f for f in files
                    if shadow.previous_version(shadow.original_name(Path(f)), known)]
            self.shadow_found.emit(files, have, known)

        threading.Thread(target=job, name="shadow-search", daemon=True).start()

    def _on_shadow_found(self, files, have, known):
        from recovery import shadow
        if not have:
            why = ("в Windows нет теневых копий (выключена «Защита системы» или они удалены)"
                   if not known else "в теневых копиях нет прежних версий этих файлов")
            self._protect_line(f"[Шифровальщик?] вернуть документы не из чего: {why}", "",
                               "darkorange")
            return
        answer = QMessageBox.question(
            self, appinfo.APP_NAME,
            (f"Проверить VSS и восстановить выбранные документы ({len(have)}) через ядро? "
             "Один запрос администратора на весь набор.\n\n"
             if isinstance(known, dict) and known.get("broker") else
             f"Прежние версии есть для файлов: {len(have)} из {len(files)}.\n\nВернуть их? ") +
            f"Нынешние файлы сохранятся рядом с меткой «{shadow.DAMAGED_SUFFIX}» "
            "либо под исходным зашифрованным именем; откат — в журнале.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No)
        if answer != QMessageBox.StandardButton.Yes:
            return

        def restore():
            try:
                done, missing = shadow.restore(have, known)
                self.shadow_restored.emit({"done": done, "missing": missing, "error": ""})
            except (OSError, ValueError) as error:
                self.shadow_restored.emit({"error": str(error)})
        self._shadow_thread = threading.Thread(target=restore, name="shadow-restore", daemon=True)
        self._shadow_thread.start()

    def _on_shadow_restored(self, result):
        from toolbox.windows import info_dialog
        if result["error"]:
            QMessageBox.warning(self, "Восстановление VSS", result["error"])
            return
        done, missing = result["done"], result["missing"]
        activity.record("decoy", f"Возвращено из теневой копии: {len(done)}", missing=missing)
        info_dialog(self, "Файлы возвращены",
                    f"Возвращено файлов: {len(done)}.\n\n" + "\n".join(done[:30]) +
                    (f"\n\nНе удалось: {len(missing)}" if missing else ""), 720)
        self.journal_page.refresh()

    def _on_decoy_alarm(self, changed, culprit):
        from toolbox.windows import decoy_alarm
        name = culprit["name"] if culprit else "неизвестная программа"
        self.add_event(f"Ловушка для шифровальщиков: {name}", "threat")
        self.show_main()
        decoy_alarm(self, changed, culprit, self.decoy_watcher)
        self.refresh_quarantine()
        self.journal_page.refresh()

    def start_protection_on_launch(self):
        """Защита файлов и мониторинг сети включаются сразу при старте программы. Со службой
        защита обычно уже работает (включена при загрузке Windows) — окно только узнаёт
        состояние и папки; выключена — включает её."""
        if getattr(self, "service", None) is not None and self.monitor is None:
            self._sync_service_state(adopt_folders=True)
        if self.monitor is None:
            self.toggle_protection()
        if self.net_monitor is None:
            self.toggle_network()

    # ---------- вкладка «Защита» (мониторинг) ----------
    def _build_protection_tab(self) -> QWidget:
        from ui.protection_page import ProtectionPage
        page = ProtectionPage()
        self.protection_page = page
        self.watch_list = page.watch_list
        for folder in self._load_watch_folders():
            self._add_watch_item(folder)
        self.watch_add_btn = page.watch_add_btn
        self.watch_add_btn.clicked.connect(self.add_watch_folder)
        self.watch_remove_btn = page.watch_remove_btn
        self.watch_remove_btn.clicked.connect(self.remove_watch_folder)
        self.protect_btn = page.protect_btn
        self.protect_btn.clicked.connect(self.toggle_protection)
        self.protect_status = page.protect_status
        self.decoys_label = page.decoys_label
        self.decoys_btn = page.decoys_btn
        self.decoys_btn.clicked.connect(self._open_decoys)
        self.protect_log = page.protect_log
        self.protect_log.customContextMenuRequested.connect(self._protect_log_menu)
        page.open_journal.connect(lambda: self.show_log("Журнал защиты"))
        self._refresh_decoys_info()
        self._full_cancel: threading.Event | None = None
        self._full_mode = "full"
        page.full_btn.clicked.connect(lambda checked=False: self.toggle_full_scan("full"))
        page.quick_btn.clicked.connect(lambda checked=False: self.toggle_full_scan("quick"))
        page.full_drive.currentIndexChanged.connect(lambda i: self._update_quick_visible())
        self.full_progress.connect(self._on_full_progress)
        self.full_found.connect(self._on_full_found)
        self.full_done.connect(self._on_full_done)
        self.fill_drives()
        return page

    # ---------- контроль запуска и защита от стилеров ----------
    def apply_guards(self):
        """Работают вместе с защитой файлов, каждый — если включён в настройках. Со службой
        они работают в ней (service/guards.py): окно передаёт настройки и показывает
        состояние."""
        if getattr(self, "_service_handoff", False):
            return
        if getattr(self, "service", None) is not None:
            self._apply_service_guards()
            return
        on = self.monitor is not None
        page = self.protection_page
        want_launch = on and cfg.get("protect/launch")
        if want_launch and self.launch_guard is None:
            from scanner.launchguard import LaunchGuard
            self.launch_guard = LaunchGuard(lambda k, i: self.launch_event.emit(k, i))
            self.launch_guard.start()
            page.launch_label.setText("Загружаю базы...")
        elif not want_launch and self.launch_guard is not None:
            guard, self.launch_guard = self.launch_guard, None
            threading.Thread(target=guard.stop, daemon=True).start()
        if not want_launch and on:
            page.launch_label.setText("Выключен в дополнительных настройках.")
        want_stealer = on and cfg.get("protect/stealer")
        if want_stealer and self.stealer_guard is None:
            from toolbox.stealerguard import StealerGuard
            self.stealer_guard = StealerGuard(
                lambda info: self.stealer_event.emit(info),
                lambda text: self.guard_status.emit("stealer", text))
            self._stealer_start_thread = threading.Thread(target=self.stealer_guard.start, daemon=True)
            self._stealer_start_thread.start()
        elif not want_stealer and self.stealer_guard is not None:
            guard, self.stealer_guard = self.stealer_guard, None
            threading.Thread(target=guard.stop, daemon=True).start()
        if not want_stealer and on:
            page.stealer_label.setText("Выключена в дополнительных настройках.")
        self._apply_amsi(on)
        self._apply_pslog(on)
        self._apply_memwatch(on)

    # ---------- AMSI: скрипты перед выполнением ----------
    def _apply_amsi(self, on: bool) -> None:
        """Сервер канала работает вместе с защитой файлов, если провайдер зарегистрирован."""
        from scanner import amsi
        label = self.protection_page.amsi_label
        server = self.amsi_server
        want = on and cfg.get("protect/amsi")
        if not want:
            if server is not None:
                self.amsi_server = None
                threading.Thread(target=server.stop, daemon=True).start()
            if on:
                label.setText("Выключена в дополнительных настройках.")
            return
        if server is not None:
            return
        # библиотека на месте, в защищённой папке и той же версии — иначе зарегистрировать
        # заново (подменённая или устаревшая копия не должна грузиться в PowerShell)
        note = ""
        if not amsi.registration_ok():
            if is_admin() and amsi.dll_sources():
                try:
                    amsi.install()
                except OSError as e:
                    label.setText(f"Не удалось зарегистрировать провайдер: {e}")
                    return
            elif not amsi.registered():
                label.setText("Провайдер не зарегистрирован: нужны права администратора"
                              if amsi.dll_sources() else
                              "Нет библиотеки провайдера (native/amsi/bin)")
                return
            else:
                note = (" Провайдер нужно обновить — перезапустите программу с правами "
                        "администратора; пока работает прежняя регистрация.")
        server = amsi.AmsiServer(lambda info: self.amsi_event.emit(info))
        if not server.start():
            label.setText(f"Не запущена: {server.error}")
            return
        self.amsi_server = server
        label.setText("PowerShell, VBScript/JScript и макросы Office проверяются перед "
                      "выполнением; вредоносное блокируется." + note)

    def set_amsi(self, on: bool) -> None:
        """Галочка в настройках: регистрация провайдера или её снятие."""
        from scanner import amsi
        if getattr(self, "service", None) is not None:
            self._set_service_amsi(on)
            return
        if on:
            if not is_admin():
                QMessageBox.warning(self, "AMSI", "Чтобы зарегистрировать провайдер AMSI, "
                                    "перезапустите программу с правами администратора.")
                return
            answer = QMessageBox.question(
                self, "AMSI",
                "В Windows будет зарегистрирован провайдер AMSI программы: PowerShell, Windows "
                "Script Host и Office начнут передавать ей скрипты перед выполнением.\n\n"
                "Microsoft Defender и другие антивирусы могут предупредить о регистрации "
                "неподписанного провайдера AMSI — это ожидаемо. Отменить можно галочкой или в "
                "журнале действий.\n\nПродолжить?")
            if answer != QMessageBox.StandardButton.Yes:
                cfg.set_("protect/amsi", False)
                self.settings_page.load_values()
                return
            try:
                amsi.install()
            except OSError as e:
                QMessageBox.warning(self, "AMSI", f"Не удалось зарегистрировать провайдер:\n{e}")
                cfg.set_("protect/amsi", False)
                self.settings_page.load_values()
                return
            self.recovery_journal_changed()
        else:
            server, self.amsi_server = self.amsi_server, None
            if server is not None:
                server.stop()
            if amsi.registered() and is_admin():
                try:
                    amsi.uninstall()
                except OSError as e:
                    QMessageBox.warning(self, "AMSI", f"Не удалось снять регистрацию:\n{e}")
            self.recovery_journal_changed()
        self._apply_amsi(self.monitor is not None)

    def _on_amsi_event(self, info):
        name = info["name"] or info["app"].split("_")[0] or "скрипт"
        what = "заблокирован" if info["blocked"] else "подозрительный, выполнение не остановлено"
        text = f"AMSI: {info['reason']}"
        line = f"[Скрипт] {info['app'].split('_')[0]} (PID {info['pid']}): {name} {what} — " \
               f"{info['reason']}"
        level = "threat" if info["level"] == "threat" else "suspicious"
        activity.record("amsi", line, sha256=info["sha256"], blocked=info["blocked"])
        if not info.get("logged"):  # служба записала находку сама
            story, pid = self._story(info)
            story = (story + "\n\n" if story else "") + "Начало проверенного содержимого:\n" + \
                info["excerpt"]
            threatlog.add(info["name"] or f"{info['app']} (PID {info['pid']})", level, text,
                          "AMSI (скрипты)", story, pid)
        self.protect_journal.refresh()
        self._protect_line(line, "", "red" if level == "threat" else "darkorange")
        if info["blocked"]:
            self.add_event(f"Заблокирован вредоносный скрипт: {name}", "threat")
            if self.tray is not None:
                self.tray.showMessage("Заблокирован скрипт", line[:240],
                                      QSystemTrayIcon.MessageIcon.Critical, 10000)

    # ---------- журнал блоков скриптов PowerShell (4104) ----------
    def _apply_pslog(self, on: bool) -> None:
        from scanner import pslog
        label = self.protection_page.pslog_label
        watch = self.pslog_watch
        if not (on and cfg.get("protect/pslog")):
            if watch is not None:
                self.pslog_watch = None
                threading.Thread(target=watch.stop, daemon=True).start()
            if on:
                label.setText("Выключен в дополнительных настройках.")
            return
        if watch is not None:
            return
        watch = pslog.ScriptBlockWatch(lambda info: self.pslog_event.emit(info))
        error = watch.start()
        if error:
            label.setText(f"Не запущен: {error}.")
            return
        self.pslog_watch = watch
        everything = pslog.policy_enabled()
        label.setText("Блоки скриптов PowerShell проверяются по журналу событий — "
                      + ("все" if everything else "подозрительные (все — галочкой в "
                                                  "дополнительных настройках)") + ".")

    # ---------- память процессов: внедрение кода (scanner/memwatch.py) ----------
    def _apply_memwatch(self, on: bool) -> None:
        label = self.protection_page.memwatch_label
        if not (on and cfg.get("protect/memwatch")):
            if self.memwatch is not None:
                watch, self.memwatch = self.memwatch, None
                threading.Thread(target=watch.stop, daemon=True).start()
            if on:
                label.setText("Выключено в дополнительных настройках.")
            return
        if self.memwatch is not None:
            return
        from scanner.memwatch import MemWatch
        self.memwatch = MemWatch(lambda kind, info: self.memwatch_event.emit(kind, info))
        threading.Thread(target=self.memwatch.start, daemon=True).start()
        label.setText("Запускается...")

    def _on_memwatch_event(self, kind: str, info):
        if kind == "status":
            self.protection_page.memwatch_label.setText(str(info))
            return
        if kind != "found" or not isinstance(info, dict):
            return
        level = "threat" if info.get("level") == "threat" else "suspicious"
        name, pid = info.get("name", ""), info.get("pid", 0)
        line = f"[Память] {name} (PID {pid}): {info.get('text', '')}"
        activity.record("memwatch", line, creator=info.get("creator_exe", ""))
        if not info.get("logged"):  # служба записала находку сама
            from service.guards import log_memwatch
            try:
                log_memwatch(info)
            except OSError as e:
                self._protect_line(f"[Память] журнал защиты: {e}", "", "darkorange")
        self.protect_journal.refresh()
        self._protect_line(line, info.get("exe", ""), "red" if level == "threat" else "darkorange")
        if level == "threat":
            self.add_event(f"Внедрение кода: {name} (PID {pid})", "threat")
            if self.tray is not None:
                self.tray.showMessage(
                    "Внедрение кода в процесс", f"{name} (PID {pid}): {info.get('text', '')}"
                    [:240] + "\nЗавершить процесс — в диспетчере процессов.",
                    QSystemTrayIcon.MessageIcon.Critical, 10000)

    def set_pslog_policy(self, on: bool) -> None:
        from scanner import pslog
        if getattr(self, "service", None) is not None:
            try:
                self.service.call("pslog.policy", timeout=60.0, on=on)
            except OSError as e:
                QMessageBox.warning(self, "PowerShell", f"Служба не изменила политику: {e}")
                cfg.set_("protect/pslog_all", not on)
                self.settings_page.load_values()
                return
            self.recovery_journal_changed()
            self._apply_service_guards()
            return
        if not is_admin():
            QMessageBox.warning(self, "PowerShell", "Политику журнала скриптов меняют с правами "
                                                    "администратора — перезапустите программу.")
            cfg.set_("protect/pslog_all", not on)
            self.settings_page.load_values()
            return
        try:
            pslog.set_policy(on)
        except OSError as e:
            QMessageBox.warning(self, "PowerShell", f"Политика не изменена: {e}")
            cfg.set_("protect/pslog_all", not on)
            self.settings_page.load_values()
            return
        self.recovery_journal_changed()
        self._apply_pslog(False)
        self._apply_pslog(self.monitor is not None)

    def _on_pslog_event(self, info):
        name = os.path.basename(info["path"]) if info["path"] else "блок скрипта"
        what = "процесс завершён" if info["killed"] else "уже выполняется"
        line = f"[PowerShell] PID {info['pid']}: {name} — {info['reason']} ({what})"
        level = "threat" if info["level"] == "threat" else "suspicious"
        activity.record("amsi", line, sha256=info["sha256"], killed=info["killed"])
        if not info.get("logged"):  # служба записала находку сама
            story, pid = self._story(info)
            story = (story + "\n\n" if story else "") + "Блок скрипта (журнал 4104):\n" + \
                info["excerpt"]
            threatlog.add(info["path"] or f"PowerShell (PID {info['pid']})", level,
                          f"Журнал PowerShell: {info['reason']}", "PowerShell (журнал 4104)",
                          story, pid)
        self.protect_journal.refresh()
        self._protect_line(line, info["path"], "red" if level == "threat" else "darkorange")
        if level == "threat":
            self.add_event(f"Опасный скрипт PowerShell: {name} ({what})", "threat")
            if self.tray is not None:
                self.tray.showMessage("Опасный скрипт PowerShell", line[:240],
                                      QSystemTrayIcon.MessageIcon.Critical, 10000)

    def _on_guard_status(self, which: str, text: str):
        label = (self.protection_page.launch_label if which == "launch"
                 else self.protection_page.stealer_label)
        label.setText(text.split(": ", 1)[-1][:1].upper() + text.split(": ", 1)[-1][1:])

    def _protect_line(self, text: str, path: str, color: str):
        item = QListWidgetItem(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {text}")
        if path:
            item.setData(ID_ROLE, path)
            item.setToolTip("Правый клик: в карантин, открыть в сканере, показать в проводнике")
        item.setForeground(QBrush(QColor(color)))
        self.add_protect_item(item, threat=color == "red")

    def add_protect_item(self, item: QListWidgetItem, threat: bool = False) -> None:
        """Строка в журнал защиты, не мешая читать его.

        Журнал прокручивается вниз сам только при угрозе, или если он и так был внизу
        (смотрят новые события). Если пользователь листает выше, проверенные файлы его не
        двигают; удаление старых строк сверху (больше 500) не сдвигает видимую часть."""
        # Повторный показ истории и обычные проверки нужны только в локальном app.log.
        _dlog.log(30 if threat else 10, "Журнал защиты: %s", item.text(), extra={"local_only": not threat})
        if len(item.text()) > 400:  # сотни имён правил в строке: прокрутка списка дёргалась
            item.setToolTip(item.text()[:1500])
            item.setText(item.text()[:400].rstrip(", ") + "…")
        log = self.protect_log
        bar = log.verticalScrollBar()
        at_bottom = bar.value() >= bar.maximum() - 1
        log.addItem(item)
        if log.count() > 500:  # журнал не растёт бесконечно
            log.takeItem(0)
            if not at_bottom and not threat:
                bar.setValue(max(0, bar.value() - 1))  # строка сверху ушла: держим место
        if threat or at_bottom:
            log.scrollToBottom()

    def _on_launch_event(self, kind: str, info):
        if kind == "status":
            self._on_guard_status("launch", info)
            return
        if kind == "error":
            self._protect_line(f"[Запуск] {info}", "", "darkorange")
            return
        name, exe, text = info["name"], info["exe"], info["text"]
        if kind == "blocked":
            what = "завершён" if info.get("killed") else \
                "обнаружен (экстренное завершение отключено)"
            line = f"[Запуск] {name}: {text}. Процесс {what}"
            activity.record("launch", f"{exe}: {text}", killed=info.get("killed"),
                            parent=info.get("parent", ""))
            self.add_event(f"Угроза при запуске: {name}", "threat")
            if not info.get("logged"):
                threatlog.add(exe, "threat", text, "Контроль запуска", *self._story(info))
            self.protect_journal.refresh()
            self._protect_line(line, exe, "red")
            if self.tray is not None:
                self.tray.showMessage(
                    "Обнаружен вирус", f"{name}: {text}\nПравый клик в журнале защиты: "
                    "«В карантин».", QSystemTrayIcon.MessageIcon.Critical, 10000)
            self.refresh_dashboard()
            return
        level = "red" if kind == "threat" else "darkorange"
        activity.record("launch", f"{exe}: {text}")
        self._protect_line(f"[Запуск] {name}: {text}", exe, level)
        if exe and not info.get("logged"):
            threatlog.add(exe, "threat" if kind == "threat" else "suspicious", text,
                          "Контроль запуска", *self._story(info))
        if kind == "threat":
            self.add_event(f"Угроза среди процессов: {name}", "threat")

    @staticmethod
    def _story(info) -> tuple[str, int]:
        """(сводка, PID) для журнала защиты: процесс к просмотру журнала обычно завершён."""
        pid = info.get("pid", 0) if isinstance(info, dict) else 0
        if not pid:
            return "", 0
        from processmanager import story
        try:
            return story.render(pid), pid
        except Exception:  # noqa: BLE001 — сводка не должна мешать записи находки
            from diag.log import swallowed
            swallowed("сводка по процессу")
            return "", pid

    def _on_stealer_event(self, info):
        from toolbox.windows import stealer_alarm
        alarm = info.get("alarm")
        if alarm:  # тревога службы: одно окно на тревогу (событие и состояние при запуске)
            seen = self.__dict__.setdefault("_stealer_alarms", set())
            if alarm in seen:
                return
            seen.add(alarm)
        self.add_event(f"Доступ к паролям браузеров: {info['name']}", "threat")
        self._protect_line(f"[Стилер?] {info['name']} открыл {info['kind']} ({info['owner']})",
                           info.get("exe", ""), "red")
        self.show_main()
        guard = self.stealer_guard
        if getattr(self, "service", None) is not None:
            from service.remote import RemoteStealer
            guard = RemoteStealer(self.service)
        stealer_alarm(self, info, guard)

    def _threat_paths(self) -> list[str]:
        paths = []
        for item in self.protect_log.selectedItems():
            path = item.data(ID_ROLE)
            if path and path not in paths:
                paths.append(path)
        return paths

    def _protect_log_menu(self, pos):
        paths = [p for p in self._threat_paths() if os.path.exists(p)]
        if not paths:
            return
        menu = QMenu(self)
        menu.addAction(f"В карантин ({len(paths)})" if len(paths) > 1 else "В карантин",
                       lambda: self._quarantine_threats(paths))
        menu.addAction("Открыть в сканере", lambda: self.open_analyzer(paths[0]))
        from analyzer import fileops
        menu.addAction("Показать в проводнике", lambda: fileops.show_in_explorer(paths[0]))
        from diag import edition
        if self.debug_mode and edition.is_test():  # разбор ложных — только в тестовой версии
            menu.addAction("Разобрать срабатывание (ложное?)",
                           lambda: self.open_false_positives(paths[0]))
        menu.exec(self.protect_log.viewport().mapToGlobal(pos))

    def _quarantine_threats(self, paths: list[str]):
        from analyzer import fileops
        done, failed = 0, []
        for path in paths:
            try:
                qid = fileops.quarantine(path, "Защита: перемещено пользователем")
                threatlog.mark_path(path, threatlog.QUARANTINED, qid)
                done += 1
            except OSError as e:
                failed.append(f"{os.path.basename(path)}: {e}")
        self.refresh_quarantine()
        self.journal_page.refresh()
        self.refresh_dashboard()
        text = f"Перемещено в карантин: {done}"
        if failed:
            text += "\n\nНе удалось:\n" + "\n".join(failed[:10])
        QMessageBox.information(self, "Карантин", text)

    def _load_watch_folders(self) -> list[str]:
        raw = self.settings.value("monitor/folders", None)
        if raw:
            try:
                folders = json.loads(raw)
                if isinstance(folders, list):
                    return [str(f) for f in folders]
            except (TypeError, ValueError):
                pass
        return list(DEFAULT_WATCH)

    def _save_watch_folders(self):
        folders = [self.watch_list.item(i).text() for i in range(self.watch_list.count())]
        self.settings.setValue("monitor/folders", json.dumps(folders, ensure_ascii=False))

    def _add_watch_item(self, folder: str):
        item = QListWidgetItem(folder)
        item.setToolTip(folder)  # в списке длинный путь сокращён посередине
        self.watch_list.addItem(item)

    def add_watch_folder(self):
        from analyzer.scanpage import documents_dir
        folder = QFileDialog.getExistingDirectory(self, "Папка для наблюдения", documents_dir())
        if folder and not self.watch_list.findItems(folder, Qt.MatchFlag.MatchExactly):
            folders = [self.watch_list.item(i).text() for i in range(self.watch_list.count())]
            self._change_watch_folders([*folders, folder])

    def remove_watch_folder(self):
        row = self.watch_list.currentRow()
        if row >= 0:
            folders = [self.watch_list.item(i).text() for i in range(self.watch_list.count())
                       if i != row]
            self._change_watch_folders(folders)

    def _change_watch_folders(self, folders) -> bool:
        previous = [self.watch_list.item(i).text() for i in range(self.watch_list.count())]
        if self.monitor is not None:
            if set(previous) - set(folders) and access.protection_locked():
                self._off_blocked("наблюдение за папкой")
                return False
            try:
                self.monitor.update_folders(folders)
            except OSError as e:
                QMessageBox.warning(self, "Защита файлов", f"Не удалось изменить папки: {e}")
                return False  # отказ службы не меняет список и настройки окна
        self.watch_list.clear()
        for folder in folders:
            self._add_watch_item(folder)
        self._save_watch_folders()
        return True

    # ---------- другая версия (релизная/тестовая) ведёт защиту: service/editions.py ----------
    def show_passive(self) -> None:
        other = self.passive_other
        text = (f"Защиту сейчас ведёт {other}. Эта версия работает без защиты, мониторинга "
                "сети и VPN: две версии сразу мешают друг другу. Сделать основной эту — "
                "кнопка «Включить защиту».")
        self.protect_status.setText(f"Защиту ведёт {other}")
        self.protection_page.protect_status.setToolTip(text)
        self._network_state("Мониторинг в другой версии", f"Мониторинг сети ведёт {other}", "info")
        self.add_event(text, "warning")

    def offer_activate(self) -> None:
        """Сделать эту версию основной: StretchBIT.exe --service-activate с правами (UAC),
        затем окно перезапускается и подключается к своей службе."""
        other = self.passive_other
        parent = self if self.isVisible() else None
        answer = QMessageBox.question(
            parent, "Другая версия StretchBIT",
            f"Защиту, мониторинг сети и VPN на этом компьютере ведёт {other}. Две версии "
            "сразу мешают друг другу, поэтому работает одна.\n\nСделать основной эту версию? "
            f"Служба {other} будет остановлена и переведена в ручной запуск, программа "
            "перезапустится. Вернуть можно так же — из окна другой версии.")
        if answer != QMessageBox.StandardButton.Yes:
            return
        from service import elevate
        try:
            handle = elevate.start(["--service-activate"])
        except OSError as e:
            QMessageBox.warning(parent, "Другая версия StretchBIT", str(e))
            return
        if handle is None:  # окно UAC закрыли «Нет»
            return
        self.protect_status.setText("Переключаю службу защиты...")
        timer = QTimer(self)

        def poll():
            code = elevate.exit_code(handle)
            if code is None:
                return
            timer.stop()
            if code != 0:
                QMessageBox.warning(parent, "Другая версия StretchBIT",
                                    f"Не удалось сделать эту версию основной (код {code}). "
                                    "Переустановите программу установщиком.")
                self.show_passive()
                return
            self.restart_window()
        timer.timeout.connect(poll)
        timer.start(500)

    def restart_window(self) -> None:
        """Новый экземпляр (ждёт освобождения имени — --relaunched), этот закрывается."""
        import subprocess

        from service import elevate
        exe, params = elevate.command(["--relaunched"])
        subprocess.Popen(f'"{exe}" {params}', close_fds=True,
                         creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))
        self.quit_app(force=True)

    # ---------- служба Windows (service/): защита файлов, карантин, журнал защиты ----------
    def attach_service(self, client) -> None:
        """Окно работает со службой: события защиты — длинным опросом в фоне (EventPump),
        в главный поток — сигналом service_event. Карантин, журнал защиты и белый список уже
        подменены (service.remote.install в gui.py — до создания окна)."""
        from service.client import EventPump, ServiceClient
        self.service = client
        self._backend_offline = False
        label = getattr(self, "_backend_label", None)
        if label is not None:
            label.setText("Ядро: подключено")
            label.setToolTip("")
        if not getattr(self, "_service_signals_connected", False):
            self.service_event.connect(self._on_service_event)
            self.service_status_ready.connect(self._on_service_status_ready)
            self._service_signals_connected = True
        if self._service_pump is not None:
            self._service_pump.stop()
        from service import remote

        def on_event(ev):
            if remote.REMOTE is None or not remote.REMOTE.dispatch(ev):
                self.service_event.emit(ev)
        self._service_pump = EventPump(
            ServiceClient(client.name, client.verify_server), on_event,
            lambda up: self.service_event.emit({"kind": "link", "text": "up" if up else "down"}))
        self._service_pump.start()
        self.protection_page.protect_status.setToolTip(
            "Защита файлов и карантин работают в службе Windows (с правами системы); окно — "
            "без прав администратора.")

    def set_service_lock(self, on: bool) -> None:
        """Запрет выключения защиты действует и в службе (lock_protection): там ослабляющие
        операции — только окну с правами администратора. Менять запрет службы может тоже
        только окно с правами."""
        from service.client import ServiceError
        try:
            self.service.call("config.set", lock_protection=on)
        except PermissionError:
            self.statusBar().showMessage(
                "Запрет записан в настройках окна; в службе его меняют только с правами "
                "администратора (перезапустите программу от имени администратора)", 12000)
        except ServiceError as e:
            self.statusBar().showMessage(f"Служба не приняла запрет: {e}", 12000)

    def _service_status(self) -> dict | None:
        from service.client import ServiceError
        try:
            return self.service.call("status")
        except ServiceError as e:
            self._protect_line(f"[Служба] нет связи со службой защиты: {e}", "", "darkorange")
            return None

    def _sync_service_state(self, adopt_folders: bool = False) -> bool | None:
        """Состояние защиты окна — по службе (её могли включить при загрузке Windows или
        выключить из другого сеанса). True/False — работает ли; None — нет связи.
        Ждёт ответа в главном потоке — только при запуске; по событиям службы —
        _sync_service_state_async."""
        status = self._service_status()
        if status is None:
            return None
        return self._apply_service_status(status, adopt_folders)

    def _sync_service_state_async(self) -> None:
        """То же по событию службы, но запрос — в фоновом потоке и своим подключением:
        15.11.2026 служба на Celeron 17,5 с не отвечала на status, и всё это время окно
        стояло (ожидание шло в главном потоке)."""
        if getattr(self, "_status_busy", False):
            self._status_again = True
            return
        self._status_busy, self._status_again = True, False
        service = self.service

        def job():
            from service.client import ServiceClient
            client = ServiceClient(service.name, service.verify_server)
            try:
                result = client.call("status", timeout=20.0)
                result["_guards"] = client.call("guards.state")
                result["_vpn"] = client.call("vpn.status")
                from service import remote
                if remote.REMOTE is not None:
                    remote.REMOTE.resume_sensors(client)
            except (OSError, ValueError, TypeError) as e:
                result = str(e)
            finally:
                client.close()
            self.service_status_ready.emit(result)
        threading.Thread(target=job, daemon=True, name="svc-status").start()

    def _on_service_status_ready(self, status) -> None:
        self._status_busy = False
        if isinstance(status, dict):
            self._apply_service_status(status, configure_guards=False)
            self._show_service_guards(status.get("_guards", {}))
            vpn = self.tool_windows.get("vpn")
            if vpn is not None:
                vpn.adopt_service_status(status.get("_vpn", {}))
        else:
            self._protect_line(f"[Служба] нет связи со службой защиты: {status}", "",
                               "darkorange")
        if getattr(self, "_status_again", False):
            self._sync_service_state_async()

    def _apply_service_status(self, status: dict, adopt_folders: bool = False,
                              *, configure_guards=True) -> bool:
        from service.client import RemoteMonitor
        if adopt_folders and status["folders"]:
            self.watch_list.clear()
            for folder in status["folders"]:
                self._add_watch_item(folder)
        if status["db_last_update"] != self._service_db_last_update:
            self._service_db_last_update = status["db_last_update"]
            self._reset_service_bases()
        self._service_db_partial = status.get("db_partial", False)
        self._db_issues = status.get("db_issues", [])
        self._db_sources = status.get("db_sources", {})
        self._service_db_progress = status.get("db_progress")  # окно открыли посреди обновления
        remote = getattr(self.monitor, "remote", False)
        if status["running"]:
            if self.monitor is None:
                self.monitor = RemoteMonitor(self.service, run=status["run"])
                self._set_protection_ui(True)
                self.apply_decoys()
                if configure_guards:
                    self.apply_guards()
            elif remote:
                self.monitor.run = status["run"]
            self.protect_status.setText(_protection_status(status["text"]))
            self.refresh_dashboard()
        elif remote:
            self._protection_stopped(configure_guards=configure_guards)
        else:
            self.refresh_dashboard()
        return status["running"]

    def _reset_service_bases(self) -> None:
        """Перечитать локальные кэши также при пропуске события db во время разрыва связи."""
        from analyzer.folderview import reset_bases
        from processmanager.memscan import reset_cache
        from scanner import pool as scan_pool
        self._db_generation = getattr(self, "_db_generation", 0) + 1
        self._db_stats = None
        reset_cache()
        reset_bases()
        scan_pool.reset()
        if self.net_monitor is not None:
            self.net_monitor.reload_bases()

    def _on_service_event(self, ev: dict) -> None:
        kind, text = ev.get("kind", ""), ev.get("text", "")
        if kind == "link":
            from diag import core_status
            self._backend_offline = text == "down"
            core_status.link(not self._backend_offline)
            label = getattr(self, "_backend_label", None)
            if label is not None:
                label.setText("Ядро: нет связи" if text == "down" else "Ядро: подключено")
            if text == "down":
                self._protect_line("[Служба] нет связи со службой защиты", "", "darkorange")
                self._service_db_progress = None
                self.refresh_dashboard()
            else:
                self._sync_service_state_async()
            return
        if ev.get("replay"):  # прежние строки — только в журнал на странице
            if kind in ("scanned", "threat", "error"):
                color = {"threat": "red", "error": "darkorange"}.get(kind, "gray")
                shown = text.replace("\t", " — ") if kind == "threat" else text
                item = QListWidgetItem(f"{ev.get('time', '')}  {shown}")
                if kind == "scanned":
                    from ui.protection_page import SCANNED_ROLE
                    item.setData(SCANNED_ROLE, True)
                if kind == "scanned" and text.startswith("OK: "):
                    item.setData(ID_ROLE, text[4:])  # чистый файл: правый клик тоже работает
                elif kind == "threat":
                    item.setData(ID_ROLE, text.split("\t", 1)[0])
                item.setForeground(QBrush(QColor(color)))
                self.add_protect_item(item)
            return
        if kind == "state":
            self._sync_service_state_async()
            return
        if kind == "feed_trace":
            from diag import events
            meta = events.fields(ev.get("data"))
            if meta.get("event", "").startswith("DB_"):
                import logging
                level = logging.INFO if meta.get("result") == "ok" else logging.WARNING
                events.emit("updater", level=level, **meta)
            return
        if kind == "db":
            if text == "start":
                self._service_db_progress = 0.0
                self.refresh_dashboard()
            else:
                self._service_db_progress = None
                data = ev.get("data") or {}
                self._db_issues = data.get("issues", [])
                self._db_sources = data.get("sources", {})
                if self._db_sources:
                    import feedstate
                    feedstate.report(self._db_sources)
                if text == "ok":
                    updated = data.get("last_update", time.time())
                    if updated != self._service_db_last_update:
                        self._service_db_last_update = updated
                        self._reset_service_bases()
                    self._service_db_partial = data.get("partial", False)
                    if self._service_db_partial:
                        self.add_event("Базы обновлены частично (служба)", "warning")
                    else:
                        self.add_event("Базы сигнатур обновлены (служба)")
                self.refresh_dashboard()
            return
        if kind == "db_progress":
            value = (ev.get("data") or {}).get("value")
            if isinstance(value, (int, float)):
                self._service_db_progress = float(value)
                self.dashboard.set_db_progress(float(value))
            return
        if kind == "guard":
            self._on_service_guard(ev.get("data") or {})
            return
        monitor = self.monitor
        current = getattr(monitor, "remote", False) and ev.get("run") == monitor.run
        if kind in ("status", "stopped") and not current:
            return  # прежний запуск защиты в службе
        self.on_monitor_event(kind, text)

    # ---------- защиты с правами в службе (service/guards.py) ----------
    SERVICE_GUARDS = {"launch": "protect/launch", "stealer": "protect/stealer",
                      "amsi": "protect/amsi", "pslog": "protect/pslog",
                      "memwatch": "protect/memwatch"}

    def _service_labels(self) -> dict:
        page = self.protection_page
        return {"launch": page.launch_label, "stealer": page.stealer_label,
                "amsi": page.amsi_label, "pslog": page.pslog_label,
                "memwatch": page.memwatch_label}

    def _apply_service_guards(self) -> None:
        """Настройки защит — службе; подписи на «Защите» — по её состоянию."""
        from service.client import ServiceError
        wanted = {name: bool(cfg.get(key)) for name, key in self.SERVICE_GUARDS.items()}
        try:
            state = self.service.call("guards.set", **wanted)
        except PermissionError as e:
            self._protect_line(f"[Служба] {e}", "", "darkorange")
            try:
                state = self.service.call("guards.state")
            except ServiceError:
                return
        except ServiceError as e:
            self._protect_line(f"[Служба] защиты не переданы: {e}", "", "darkorange")
            return
        self._show_service_guards(state)

    def _show_service_guards(self, state: dict) -> None:
        on = self.monitor is not None
        running = set(state.get("running") or [])
        for name, label in self._service_labels().items():
            text = (state.get("status") or {}).get(name, "")
            if not on:
                continue
            if not state.get("wanted", {}).get(name, True):
                text = "Выключена в дополнительных настройках."
            elif not text:
                text = "Работает в службе защиты." if name in running else "Не запущена."
            label.setText(text)
        for alarm in state.get("alarms") or []:  # тревоги, пока окна не было
            self._on_stealer_event(alarm)

    def _set_service_amsi(self, on: bool) -> None:
        if on:
            answer = QMessageBox.question(
                self, "AMSI",
                "В Windows будет зарегистрирован провайдер AMSI программы (это сделает служба "
                "защиты): PowerShell, Windows Script Host и Office начнут передавать ей скрипты "
                "перед выполнением.\n\nMicrosoft Defender и другие антивирусы могут "
                "предупредить о регистрации неподписанного провайдера AMSI — это ожидаемо.\n\n"
                "Продолжить?")
            if answer != QMessageBox.StandardButton.Yes:
                cfg.set_("protect/amsi", False)
                self.settings_page.load_values()
                return
        try:
            self.service.call("amsi.register", timeout=60.0, on=on)
        except OSError as e:
            QMessageBox.warning(self, "AMSI", f"Служба не изменила регистрацию:\n{e}")
            cfg.set_("protect/amsi", not on)
            self.settings_page.load_values()
            return
        self.recovery_journal_changed()
        self._apply_service_guards()

    def _on_service_guard(self, data: dict) -> None:
        guard, kind, info = data.get("guard"), data.get("kind"), data.get("info")
        if kind == "status":
            label = self._service_labels().get(guard)
            if label is not None and isinstance(info, str):
                text = info.split(": ", 1)[-1]
                label.setText(text[:1].upper() + text[1:])
            return
        if guard == "launch":
            self._on_launch_event(kind, info)
        elif guard == "stealer" and kind == "alarm":
            self._on_stealer_event(info)
        elif guard == "stealer" and kind == "expired":
            self._protect_line(f"[Стилер?] {info.get('name')}: окно не ответило, процесс "
                               "отпущен (запись в журнале защиты)", info.get("exe", ""),
                               "darkorange")
        elif guard == "amsi":
            self._on_amsi_event(info)
        elif guard == "pslog":
            self._on_pslog_event(info)
        elif guard == "memwatch":
            self._on_memwatch_event(kind, info)

    def toggle_protection(self, force: bool = False):
        """force: выключить и при запрете (возврат состояния после замера ресурсов)."""
        if getattr(self, "_service_handoff", False):
            return
        if self.monitor is None and self.passive_other:
            self.offer_activate()
            return
        if self.monitor is not None:
            if access.protection_locked() and not force and not access.request("protection", self):
                return
            self.protect_btn.setEnabled(False)
            try:
                self.monitor.stop()
            except OSError as e:  # служба: запрещено (Refused) или нет связи
                self.protect_btn.setEnabled(True)
                QMessageBox.warning(self, "Защита файлов", f"Служба не выключила защиту: {e}")
                return
            self._protection_stopped()
            return

        # список может быть пустым: системные папки наблюдаются всегда
        folders = [self.watch_list.item(i).text() for i in range(self.watch_list.count())]

        if getattr(self, "service", None) is not None:
            from service.client import RemoteMonitor
            monitor = RemoteMonitor(self.service, folders)
            try:
                status = monitor.start()
            except OSError as e:
                QMessageBox.warning(self, "Защита файлов", f"Служба не включила защиту: {e}")
                return
            self.monitor = monitor
            self._set_protection_ui(True)
            self.protect_status.setText(_protection_status(status["text"]))
            self.apply_decoys()
            self.apply_guards()
            return

        self.monitor = RealtimeMonitor(
            folders,
            sig_dir=SIGNATURES.parent,
            rules_dir=RULES_DIR,
            # собственная папка программы (logs/, reports/, cache/, карантин, базы) не
            # проверяется: в журналах и отчётах лежат названия YARA-правил прошлых находок,
            # и правила совпадают сами с собой — защита зацикливалась бы на своих же файлах
            exclude=[QUARANTINE_DIR, SIGNATURES.parent.resolve(), datadirs.ROOT],
            on_event=lambda kind, text: self.bridge.event.emit(kind, text),
        )
        self.monitor.start()
        self._set_protection_ui(True)
        self.apply_decoys()  # ловушки для шифровальщиков — часть защиты
        self.apply_guards()  # контроль запуска и защита от стилеров — тоже

    def _set_protection_ui(self, running: bool):
        self.protect_btn.setEnabled(True)
        self.protection_page.set_running(running)
        for w in (self.watch_list, self.watch_add_btn, self.watch_remove_btn):
            w.setEnabled(True)
        self.protect_status.setText("Запускаю..." if running else
                                    "Новые и изменённые файлы не проверяются.")
        self.refresh_dashboard()
        self._apply_off_locks()

    def _protection_stopped(self, *, configure_guards=True):
        self.monitor = None
        self.decoy_watcher.stop()
        if configure_guards:
            self.apply_guards()
        self._refresh_decoys_info()
        self._set_protection_ui(False)

    def on_monitor_event(self, kind: str, text: str):
        if kind == "status":  # «Защита включена» уже в заголовке страницы
            self.protect_status.setText(_protection_status(text))
            self.refresh_dashboard()
            return
        if kind == "stopped":
            self._protection_stopped()
            return
        if kind == "ransom":
            self._on_ransom_burst(text.split("\n"))
            return
        path = ""
        if kind == "threat":
            from scanner.engine import reason_kind, reason_level
            path, reason, action = (text.split("\t") + ["", ""])[:3]
            level = reason_level(reason)
            label = {"threat": "Угроза", "check": "Проверить", "tool": "Инструмент"}[
                reason_kind(reason, level)]
            activity.record(level, f"{path}: {reason}", action=action)
            if not getattr(self.monitor, "remote", False):  # служба записала находку сама
                threatlog.add(path, level, reason, "Защита файлов")
            self.protect_journal.refresh()
            text = f"[!] {path} ({reason}): {action}"
            self.refresh_quarantine()
            self.statusBar().showMessage(text)
            self.add_event(f"{label}: {os.path.basename(path)} ({reason})", level)
            kind = level  # транспортное «threat» означает находку, не её уровень
        elif kind == "scanned" and text.startswith("OK: "):
            path = text[4:]  # проверенный (чистый) файл: правый клик — сканер/Проводник

        item = QListWidgetItem(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {text}")
        if kind == "scanned":
            from ui.protection_page import SCANNED_ROLE
            item.setData(SCANNED_ROLE, True)
        if path:
            item.setData(ID_ROLE, path)
            item.setToolTip("Правый клик: в карантин, открыть в сканере, показать в проводнике")
        color = {"threat": "red", "suspicious": "darkorange",
                 "error": "darkorange", "scanned": "gray"}.get(kind)
        if color:
            item.setForeground(QBrush(QColor(color)))
        self.add_protect_item(item, threat=kind == "threat")
