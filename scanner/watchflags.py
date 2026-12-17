"""Какие изменения файлов присылает watchdog на Windows.

watchdog подписывается на ReadDirectoryChangesW со всеми флагами, в том числе
FILE_NOTIFY_CHANGE_LAST_ACCESS, ATTRIBUTES и SECURITY. В Windows 11 обновление времени
последнего доступа включено (fsutil behavior query disablelastaccess = 2), поэтому любое
ЧТЕНИЕ файла — запуск программы, загрузка библиотеки, индексатор, чужой антивирус —
приходило событием «изменён». Защита файлов проверяла давно не менявшиеся файлы, а
журнал защиты заполнялся «OK» на одни и те же библиотеки.

Оставляем только то, что меняет содержимое или имя: создание, переименование, удаление,
запись и размер. У каждого наблюдателя своя маска.
"""
import os
from pathlib import Path
import threading
import time

FILE_NOTIFY_CHANGE_FILE_NAME = 0x01
FILE_NOTIFY_CHANGE_DIR_NAME = 0x02
FILE_NOTIFY_CHANGE_SIZE = 0x08
FILE_NOTIFY_CHANGE_LAST_WRITE = 0x10
FILE_NOTIFY_CHANGE_CREATION = 0x40

CONTENT_FLAGS = (FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME
                 | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE
                 | FILE_NOTIFY_CHANGE_CREATION)


def content_observer():
    from watchdog.observers import Observer
    return Observer(notify_filter=CONTENT_FLAGS) if os.name == "nt" else Observer()


class LostFolders:
    """По одному отложенному запросу на корень. Повторы не сдвигают срок."""

    def __init__(self, wake, interval=30.0):
        self._wake = wake
        self._interval = interval
        self._lock = threading.Lock()
        self._pending = {}
        self._after = {}

    def request(self, raw):
        folder = Path(os.fsdecode(raw))
        with self._lock:
            if folder in self._pending:
                return
            self._pending[folder] = None
        self._wake.set()

    def take(self):
        now = time.monotonic()
        with self._lock:
            for folder in self._pending:
                if self._after.get(folder, 0) <= now:
                    del self._pending[folder]
                    self._after[folder] = now + self._interval
                    return folder
        return None

    def completed(self, folder):
        now = time.monotonic()
        with self._lock:
            self._after = {p: t for p, t in self._after.items() if t > now}
            self._after[folder] = now + self._interval

    def timeout(self, maximum):
        now = time.monotonic()
        with self._lock:
            deadline = min((self._after.get(p, 0) for p in self._pending), default=now + maximum)
        return min(maximum, max(0.0, deadline - now))
