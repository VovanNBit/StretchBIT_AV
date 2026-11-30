"""Проверяемый барьер остановки локальных защит перед сменой маршрута GUI."""
import threading
import time

CHILDREN = ("_trace", "_dns", "_tls", "_observer")
THREADS = ("_thread", "_worker", "_threads", "_socket_thread", "_stealer_start_thread")


def threads_of(objects):
    found, seen = set(), set()
    def visit(value):
        if value is None or id(value) in seen:
            return
        seen.add(id(value))
        if isinstance(value, threading.Thread):
            found.add(value)
            return
        if isinstance(value, (tuple, list, set)):
            for item in value:
                visit(item)
            return
        for key in (*CHILDREN, *THREADS):
            visit(getattr(value, key, None))
    visit(list(objects))
    return found


class Drain:
    """Не доверяем stop(), который может очистить ссылки после join(timeout)."""
    def __init__(self, objects, starters=()):
        self.objects = [value for value in objects if value is not None]
        self.starters = [value for value in starters if value is not None]
        self.threads = threads_of(self.objects + self.starters)
        self.errors = []

    def run(self, wait=20.0):
        deadline = time.monotonic() + wait
        # start() из отдельного потока не должен продолжиться после stop().
        for thread in self.starters:
            if thread.ident is not None:
                thread.join(max(0, deadline - time.monotonic()))
            if thread.is_alive():
                return False
        self.threads.update(threads_of(self.objects))
        self.errors = []
        for value in self.objects:
            self.threads.update(threads_of([value]))
            try:
                value.stop()
            except Exception as error:  # noqa: BLE001 — отказ не разрешает смену глобальных адаптеров
                self.errors.append(type(error).__name__)
            self.threads.update(threads_of([value]))
        for thread in self.threads:
            if thread is not threading.current_thread() and thread.ident is not None:
                thread.join(max(0, deadline - time.monotonic()))
        # Worker мог создать ETW source уже во время stop/join. Такой source тоже
        # блокирует commit; на следующем проходе повторно остановим его владельца.
        self.threads.update(threads_of(self.objects))
        return not self.errors and not any(thread.is_alive() for thread in self.threads)


def busy_reason(window):
    """Консервативный барьер: не менять глобальные data adapters посреди пользовательской работы."""
    vpn = window.tool_windows.get("vpn")
    backend = getattr(vpn, "backend", None)
    if backend is not None and (getattr(backend, "state", "disconnected") != "disconnected" or
                                getattr(backend, "blocked", False)):
        return "активен VPN или его защитная блокировка; отключите VPN вручную"
    if getattr(window, "_full_cancel", None) is not None or getattr(window, "_updating", False):
        return "идёт проверка или обновление баз"
    jobs = [*getattr(window, "_usb_jobs", []), getattr(window, "_shadow_thread", None)]
    if any(job is not None and job.is_alive() for job in jobs):
        return "идёт проверка USB или восстановление VSS"
    scan = getattr(window, "scan_page", None)
    for value in [scan, getattr(scan, "file_view", None), getattr(scan, "folder_view", None),
                  getattr(window, "usb_window", None), *window.tool_windows.values(),
                  getattr(window, "recovery_window", None), getattr(window, "proc_window", None),
                  getattr(window, "autoruns_window", None)]:
        if value is None:
            continue
        for key in ("_busy", "_broker_busy", "_scanning", "_running"):
            flag = getattr(value, key, False)
            if not callable(flag) and flag:
                return "инструмент выполняет операцию"
        for key in ("worker", "_worker", "thread", "_thread"):
            thread = getattr(value, key, None)
            if isinstance(thread, threading.Thread) and thread.is_alive():
                return "инструмент выполняет операцию"
            if thread is not None and callable(getattr(thread, "isRunning", None)) and thread.isRunning():
                return "инструмент выполняет операцию"
    # Модальный запрос (включая UAC-helper/ремонт) нельзя пересекать сменой backend.
    from PySide6.QtWidgets import QApplication
    if QApplication.activeModalWidget() is not None:
        return "открыт диалог подтверждения"
    from diag import features
    # kind=session — открытое окно, не незавершённое действие.
    with features._lock:
        if any(run.kind == "action" and run.feature != "app.start" for run in features._active):
            return "выполняется пользовательское действие"
    return ""
