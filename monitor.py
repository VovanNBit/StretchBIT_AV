import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers.api import BaseObserver

from scanner.engine import automatic_action, check_file, confirm_automatic
from scanner.hashing import load_all_signatures
from scanner.whitelist import trusted_hashes
from processmanager.memscan import shared_rules
from scanner.watchflags import LostFolders, content_observer as Observer

# временные файлы браузеров и загрузчиков: проверяем уже после переименования
TEMP_SUFFIXES = {".crdownload", ".part", ".partial", ".tmp", ".download", ".opdownload"}
MAX_TRIES = 6  # сколько раз повторять, если файл занят другой программой
QUARANTINE_RETRY_SECONDS = 15.0  # время на решение пользователя после неудачной изоляции
READ_RETRY_SECONDS = 1.0
LARGE_FILE_SIZE = 8 * 1024 * 1024
SCAN_SLOTS = {"small": 2, "large": 1}  # без копий YARA и неограниченного executor backlog
SCAN_EXISTING = True  # при включении проверить файлы, которые уже лежат в папках пользователя
SEED_LIMIT = 256  # опережение фонового обхода, для живых событий лимита нет

# в системных папках файлы меняются постоянно (журналы, кэши, базы): там проверяем только
# то, что может запуститься, — программы, библиотеки, драйверы, скрипты и ярлыки
EXECUTABLE_EXTS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".drv", ".efi", ".msi",
    ".msp", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".hta", ".lnk", ".url", ".jar", ".reg", ".inf", ".application", ".appx", ".msix",
}

# папки документов пользователя: файлы тут — чаще всего «свои», но именно сюда и падают
# вредоносы из браузера и писем, поэтому проверяются все файлы
USER_DOC_FOLDERS = ("Desktop", "Downloads", "Documents", "Pictures", "Videos", "Music")


def user_key_folders(home: Path, full: bool = True) -> list[tuple[Path, bool, bool]]:
    """Папки документов пользователя: (папка, с подпапками, все файлы). full — все папки;
    иначе — только Downloads и Documents (для неведущих профилей)."""
    names = USER_DOC_FOLDERS if full else ("Downloads", "Documents")
    return [(home / name, True, True) for name in names]


def system_folders() -> list[tuple[Path, bool, bool]]:
    """Системные папки, за которыми защита следит всегда: (папка, с подпапками, все файлы).

    «Все файлы» — для папок автозапуска и заданий планировщика: там любой файл может
    оказаться способом закрепиться в системе. В остальных проверяются только
    исполняемые файлы и скрипты (EXECUTABLE_EXTS)."""
    env = os.environ.get
    windows = Path(env("SystemRoot", r"C:\Windows"))
    program_data = Path(env("ProgramData", r"C:\ProgramData"))
    appdata = Path(env("APPDATA", str(Path.home() / "AppData" / "Roaming")))
    local = Path(env("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    startup = r"Microsoft\Windows\Start Menu\Programs\Startup"
    folders = [
        (appdata / startup, True, True),                       # автозагрузка пользователя
        (program_data / startup.replace("Startup", "StartUp"), True, True),  # для всех
        (windows / "System32" / "Tasks", True, True),          # задания планировщика
        (windows, False, False),
        (windows / "System32", False, False),
        (windows / "System32" / "drivers", False, False),
        (windows / "SysWOW64", False, False),
        (windows / "Temp", True, False),
        (Path(env("TEMP", str(local / "Temp"))), True, False),
        (appdata, True, False),
        (local, True, False),
        (program_data, True, False),
        (Path(env("PUBLIC", r"C:\Users\Public")), True, False),
        (Path(env("ProgramFiles", r"C:\Program Files")), True, False),
        (Path(env("ProgramFiles(x86)", r"C:\Program Files (x86)")), True, False),
        # документы текущего пользователя (Desktop, Downloads, Documents, ...)
        *user_key_folders(Path(env("USERPROFILE", str(Path.home())))),
    ]
    seen, result = set(), []
    for folder, recursive, all_files in folders:
        key = str(folder).lower()
        if key not in seen:
            seen.add(key)
            result.append((folder, recursive, all_files))
    return result


def _inside(path: Path, folder: Path) -> bool:
    try:
        return path == folder or path.is_relative_to(folder)
    except ValueError:
        return False


def _readable(folder: Path) -> bool:
    """Папку можно читать: без доступа watchdog падает целиком при запуске."""
    try:
        with os.scandir(folder):
            return True
    except OSError:
        return False


class _Handler(FileSystemEventHandler):
    def __init__(self, enqueue, lost):
        self._enqueue = enqueue
        self._lost = lost

    def on_events_lost(self, event):
        self._lost.request(event.src_path)

    def on_created(self, event):
        if not event.is_directory:
            self._enqueue(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._enqueue(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._enqueue(event.dest_path)  # файл получил итоговое имя


def auto_quarantine(path, reason: str) -> bool:
    """Сразу в карантин: уровень «угроза» (хэш в базе или сильное правило YARA), файл не из
    папки Windows. «Подозрительное» (эвристика, слабые YARA, PUA/HackTool, уязвимые драйверы,
    расширения) не карантинится — только сообщение в журнале защиты."""
    if not automatic_action(reason):
        return False
    windows = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")) + os.sep
    return not os.path.normcase(str(path)).startswith(windows)


def _kill_processes(path) -> int:
    """Завершает процессы, запущенные из файла path (вместе с дочерними). Возвращает, сколько
    завершено (0 — никого или сбой). Нужно, чтобы карантин мог удалить запущенный файл и чтобы
    вредонос не продолжал работать."""
    from processmanager import ntsnap
    from scanner.launchguard import _kill_tree
    target = os.path.normcase(str(path))
    killed = 0
    try:
        procs = ntsnap.list_processes()
    except OSError:
        return 0
    for p in procs:
        if p.pid in (0, 4):
            continue
        try:
            exe, _ = ntsnap.identity(p.pid)
        except OSError:
            continue
        if exe and os.path.normcase(exe) == target and _kill_tree(p.pid):
            killed += 1
    return killed


class RealtimeMonitor:
    """Следит за папками и проверяет новые и изменённые файлы.

    folders — папки пользователя (все файлы, с подпапками); кроме них всегда
    наблюдаются системные папки (system_folders), если не передано system=[].
    on_event(kind, text): kind = status | scanned | threat | error | stopped.
    У события threat текст имеет вид «путь\\tпричина\\tчто сделано».
    Вызывается из потока монитора, поэтому GUI должен передавать его в главный
    поток через сигнал Qt.
    """

    def __init__(self, folders, sig_dir: Path, rules_dir: Path,
                 exclude: list[Path], on_event, settle: float = 0.4,
                 system: list[tuple[Path, bool, bool]] | None = None, system_provider=None):
        self.folders = [Path(f) for f in folders]
        self.system = system_folders() if system is None else system
        self.sig_dir = sig_dir
        self.rules_dir = rules_dir
        self.exclude = [e.resolve() for e in exclude]
        self.on_event = on_event
        self.settle = settle

        self._pending: dict[Path, tuple[float, int]] = {}  # путь -> (время события, попытки)
        self._recovered = set()
        self._lanes = {}  # классификация отложенных путей до следующего события
        self._retry_after: dict[Path, tuple[float, int]] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._reload = threading.Event()
        self._folder_request = None
        self._system_request = None
        self._system_provider = system_provider
        self._next_system_refresh = time.monotonic() + 60
        self._thread: threading.Thread | None = None
        self._signatures = None
        self._rules = None
        self._clean = {}
        self._ransom_lock = threading.Lock()

    # ---------- управление ----------
    def start(self):
        if self._thread is not None and self._thread.is_alive():
            raise RuntimeError("предыдущий монитор ещё не остановлен")
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()
        if self._thread:
            self._thread.join(timeout=15)

    def reload_bases(self):
        """Базы обновились: перечитать их в потоке монитора."""
        self._reload.set()
        self._wake.set()

    def update_folders(self, folders):
        """Передать новый список в поток монитора, не выключая остальные защиты."""
        with self._lock:
            self._folder_request = [Path(f) for f in folders]
        self._wake.set()

    def update_system_folders(self, folders):
        """Служба обнаружила новые профили пользователей: применить без остановки защиты."""
        proposed = list(folders)
        with self._lock:
            self._system_request = proposed if proposed != self.system else None
        self._wake.set()

    def _refresh_system_folders(self, now: float) -> None:
        if self._system_provider is None or now < self._next_system_refresh:
            return
        self._next_system_refresh = now + 60
        try:
            self.update_system_folders(self._system_provider())
        except Exception as e:
            self._emit("error", f"Не удалось обновить папки пользователей: {e}")

    def _replace_observer(self, observer, handler):
        with self._lock:
            folders, self._folder_request = self._folder_request, None
            systems, self._system_request = self._system_request, None
        if folders is None and systems is None:
            return observer
        previous, previous_system = self.folders, self.system
        replacement = Observer()
        if folders is not None:
            self.folders = folders
        if systems is not None:
            self.system = systems
        try:
            user, system = self._schedule(replacement, handler)
            if user + system == 0:
                raise OSError("нет доступных папок для наблюдения")
            # Сначала новый наблюдатель: не оставляем окно без наблюдения.
            replacement.start()
        except Exception as e:
            self.folders = previous
            self.system = previous_system
            replacement.stop()
            if replacement.ident is not None:
                replacement.join(timeout=5)
            self._emit("error", f"Не удалось применить папки, прежнее наблюдение сохранено: {e}")
            return observer
        observer.stop()
        observer.join(timeout=5)
        with self._lock:
            self._pending = {p: v for p, v in self._pending.items() if self._wanted(p)}
            self._recovered.intersection_update(self._pending)
            self._lanes = {p: lane for p, lane in self._lanes.items() if p in self._pending}
        self._emit("status", "Защита включена.")
        return replacement

    def _emit(self, kind: str, text: str = ""):
        try:
            self.on_event(kind, text)
        except Exception:  # noqa: S110 — ошибка в обработчике интерфейса не должна ронять монитор
            pass

    # ---------- очередь ----------
    def _wanted(self, path: Path) -> bool:
        if path.suffix.lower() in TEMP_SUFFIXES:
            return False
        if any(_inside(path, f) for f in self.folders):
            return True  # папка пользователя: все файлы
        for folder, recursive, all_files in self.system:
            inside = _inside(path, folder) if recursive else path.parent == folder
            if inside and (all_files or path.suffix.lower() in EXECUTABLE_EXTS):
                return True
        return False

    def _enqueue(self, raw_path, tries: int = 0):
        path = Path(os.fsdecode(raw_path))
        if not self._wanted(path):
            return
        with self._lock:
            # каждое новое событие по файлу сдвигает время проверки вперёд
            self._recovered.discard(path)
            self._lanes.pop(path, None)
            retry = self._retry_after.get(path)
            if retry is not None:
                tries = max(tries, retry[1])
            self._pending[path] = (time.monotonic(), tries)
        self._wake.set()

    def _take_ready(self) -> list[tuple[Path, int]]:
        now = time.monotonic()
        with self._lock:
            ready = [(p, tries) for p, (ts, tries) in self._pending.items()
                     if now >= ts + self.settle
                     and now >= self._retry_after.get(p, (0, 0))[0]]
            for p, _ in ready:
                del self._pending[p]
        return ready

    def _quarantine_failed(self, path: Path, tries: int, *, recovered=False) -> None:
        self._defer(path, tries, QUARANTINE_RETRY_SECONDS, recovered=recovered)

    def _defer(self, path: Path, tries: int, delay: float, *, recovered=False) -> None:
        now = time.monotonic()
        with self._lock:
            self._retry_after = {p: value for p, value in self._retry_after.items()
                                 if value[0] > now}
            self._retry_after[path] = (now + delay, tries + 1)
            if tries + 1 < MAX_TRIES:
                if recovered and path not in self._pending:
                    self._recovered.add(path)
                self._pending[path] = (now, tries + 1)
        self._wake.set()

    def _wait_timeout(self, blocked=()) -> float:
        """До ближайшего deadline, не опрос каждые 0.5 с; завершение worker будит отдельно."""
        now = time.monotonic()
        with self._lock:
            deadlines = [max(ts + self.settle, self._retry_after.get(p, (0, 0))[0])
                         for p, (ts, _) in self._pending.items() if p not in blocked]
        maintenance = self._next_system_refresh if self._system_provider is not None else now + 60
        return max(0.0, min([maintenance, now + 60, *deadlines]) - now)

    def _dispatch_ready(self, executors, active):
        """Не более SCAN_SLOTS задач; один путь не проверяется одновременно дважды."""
        for path, (future, _) in list(active.items()):
            if future.done():
                del active[path]
                try:
                    future.result()
                except Exception as e:
                    self._emit("error", f"Ошибка проверки {path}: {e}")
        used = {lane: sum(value[1] == lane for value in active.values()) for lane in SCAN_SLOTS}
        blocked = set(active)
        for path, tries in self._take_ready():
            if self._stop.is_set():
                break
            with self._lock:
                lane = self._lanes.pop(path, None)
            if lane is None and path not in active and any(used[k] < n for k, n in SCAN_SLOTS.items()):
                try:
                    lane = "large" if path.stat().st_size >= LARGE_FILE_SIZE else "small"
                except OSError:
                    lane = "small"  # _handle выдаст обычный retry/отсутствие файла
            if path in active or lane is None or used[lane] >= SCAN_SLOTS[lane]:
                with self._lock:
                    if lane is not None and path not in self._pending:
                        self._lanes[path] = lane
                    self._pending.setdefault(path, (time.monotonic() - self.settle, tries))
                blocked.add(path)
                continue
            with self._lock:
                recovered = path in self._recovered
                self._recovered.discard(path)
            if recovered:
                future = executors[lane].submit(self._handle, path, tries, recovered=True)
            else:
                future = executors[lane].submit(self._handle, path, tries)
            active[path] = (future, lane)
            used[lane] += 1
            blocked.add(path)
            future.add_done_callback(lambda done: self._wake.set())
        return blocked

    # ---------- основной цикл ----------
    def _load_bases(self):
        signatures = load_all_signatures(self.sig_dir)
        rules = shared_rules(self.rules_dir)
        with self._lock:
            self._signatures, self._rules = signatures, rules

    def _schedule(self, observer: BaseObserver, handler) -> tuple[int, int]:
        """Ставит папки на наблюдение. (папок пользователя, системных)."""
        user = system = 0
        recursive_roots: list[Path] = []
        for folder in self.folders:
            if folder.is_dir() and _readable(folder):
                observer.schedule(handler, str(folder), recursive=True)
                recursive_roots.append(folder)
                user += 1
            else:
                self._emit("error", f"Папка не найдена или нет доступа: {folder}")
        for folder, recursive, _ in self.system:
            if not folder.is_dir() or not _readable(folder):
                continue  # например, C:\Windows\Temp без прав администратора
            if any(_inside(folder, root) for root in recursive_roots):
                system += 1  # события и так приходят от папки выше
                continue
            observer.schedule(handler, str(folder), recursive=recursive)
            if recursive:
                recursive_roots.append(folder)
            system += 1
        return user, system

    def _watch_depth(self, root):
        if root in self.folders:
            return True
        return next((recursive for folder, recursive, _ in self.system if folder == root), None)

    def _recover_folder(self, root):
        """Один фоновый обход после потери событий. Живые события имеют приоритет."""
        recursive = self._watch_depth(root)
        if recursive is None or self._stop.is_set():
            return
        self._emit("error", f"Потеряны события файловой системы. Перепроверяю {root}")

        def skipped(path):
            return (any(_inside(path, p) for p in self.exclude)
                    or path.is_symlink() or path.is_junction())

        def failed(exc):
            self._emit("error", f"Неполная перепроверка папки {root}: {exc}")

        if skipped(root):
            return
        for directory, dirs, files in os.walk(root, onerror=failed, followlinks=False):
            if self._stop.is_set() or self._watch_depth(root) != recursive:
                return
            parent = Path(directory)
            dirs[:] = [d for d in dirs if not skipped(parent / d)] if recursive else []
            for name in files:
                path = parent / name
                if self._stop.is_set():
                    return
                if not self._wanted(path) or skipped(path):
                    continue
                while not self._stop.is_set():
                    with self._lock:
                        if self._watch_depth(root) != recursive:
                            return
                        if path in self._pending:
                            break
                        # _take_ready временно вынимает задания из _pending до выбора слота.
                        if len(self._pending) < 512 and len(self._recovered) < 512:
                            self._pending[path] = (time.monotonic(), self._retry_after.get(path, (0, 0))[1])
                            self._recovered.add(path)
                            self._wake.set()
                            break
                    self._stop.wait(0.1)

    def _existing_files(self):
        """Начальный обход порциями: новые события обслуживаются между порциями."""
        for folder in list(self.folders):
            try:
                if folder.is_dir():
                    for path in folder.rglob("*"):
                        if self._stop.is_set():
                            return
                        yield path
            except OSError as e:
                self._emit("error", f"Не удалось перечислить файлы {folder}: {e}")

    def _seed_pending(self, existing):
        with self._lock:
            capacity = SEED_LIMIT - len(self._pending)
        for _ in range(min(64, capacity)):
            try:
                path = next(existing)
            except StopIteration:
                return None
            if self._stop.is_set():
                return None
            try:
                if path.is_file():
                    self._enqueue(path)
            except OSError:
                continue
        return existing

    def _run(self):
        self._emit("status", "Загружаю базы сигнатур и правила...")
        try:
            self._load_bases()
        except Exception as e:
            self._emit("error", f"Не удалось загрузить базы: {e}")
            self._emit("stopped")
            return

        observer = Observer()
        lost = LostFolders(self._wake)
        handler = _Handler(self._enqueue, lost)
        user, system = self._schedule(observer, handler)
        if user + system == 0:
            self._emit("error", "Нет доступных папок для наблюдения")
            self._emit("stopped")
            return
        try:
            observer.start()
        except OSError as e:
            self._emit("error", f"Не удалось начать наблюдение: {e}")
            self._emit("stopped")
            return

        existing = self._existing_files() if SCAN_EXISTING else None
        self._emit("status", "Защита включена.")
        executors = {lane: ThreadPoolExecutor(max_workers=slots, thread_name_prefix=f"sbit-{lane}")
                     for lane, slots in SCAN_SLOTS.items()}
        active = {}
        recovery = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sbit-rescan")
        rescan = None
        root = None
        try:
            while not self._stop.is_set():
                self._wake.clear()  # до чтения состояния: enqueue/done не потеряется перед wait
                if existing is not None:
                    existing = self._seed_pending(existing)
                self._refresh_system_folders(time.monotonic())
                observer = self._replace_observer(observer, handler)
                if rescan is not None and rescan.done():
                    try:
                        rescan.result()
                    except Exception as exc:
                        self._emit("error", f"Ошибка перепроверки {root}: {exc}")
                    lost.completed(root)
                    rescan = None
                if rescan is None:
                    root = lost.take()
                    if root is not None:
                        rescan = recovery.submit(self._recover_folder, root)
                        rescan.add_done_callback(lambda _: self._wake.set())
                if self._reload.is_set():
                    self._reload.clear()
                    try:
                        self._load_bases()
                    except Exception as e:
                        self._emit("error", f"Не удалось перечитать базы: {e}")
                blocked = self._dispatch_ready(executors, active)
                if existing is not None:
                    with self._lock:
                        if len(self._pending) < SEED_LIMIT:
                            self._wake.set()  # при полной очереди разбудит завершение проверки
                timeout = self._wait_timeout(blocked)
                self._wake.wait(lost.timeout(timeout) if rescan is None else timeout)
        finally:
            self._stop.set()
            observer.stop()
            observer.join(timeout=5)
            recovery.shutdown(wait=True, cancel_futures=True)
            for executor in executors.values():
                executor.shutdown(wait=True, cancel_futures=True)
            self._emit("stopped", "Защита выключена")

    def _watch_ransom(self, path: Path) -> None:
        """Шифровальщик по поведению (toolbox/ransomguard.py): много документов в папках
        пользователя за минуту стали «шумом»."""
        if not any(_inside(path, f) for f in self.folders):
            return
        try:
            # __new__ используется в старых тестах, полноценный монитор создаёт lock в init.
            if not hasattr(self, "_ransom_lock"):
                self._ransom_lock = threading.Lock()
            with self._ransom_lock:
                if not hasattr(self, "_ransom"):
                    from toolbox.ransomguard import BurstDetector
                    self._ransom = BurstDetector()
                found = self._ransom.feed(path)
        except Exception:  # noqa: BLE001 — дополнительный признак не должен ронять защиту
            return
        if found:
            self._emit("ransom", "\n".join(found))

    def _handle(self, path: Path, tries: int, *, recovered=False):
        if self._stop.is_set():
            return
        with self._lock:
            signatures, rules = self._signatures, self._rules
            retry = self._retry_after.get(path)
            if retry is not None:
                if time.monotonic() < retry[0]:
                    return  # в том числе уже извлечённые из очереди события
                tries = max(tries, retry[1])
                del self._retry_after[path]
        from toolbox.decoys import is_decoy
        if is_decoy(path):
            return  # ловушки сторожит DecoyWatcher, своё чтение его только тревожит
        try:
            if not path.is_file():
                return  # файл успели удалить или переименовать
            if any(e in path.resolve().parents for e in self.exclude):
                return
            # белый список читаем при каждой проверке: восстановление файла
            # пользователем должно учитываться сразу
            before = path.stat()
            reason = check_file(path, signatures, rules, trusted_hashes())
            after = path.stat()
            identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            if identity(before) != identity(after):
                raise OSError("файл изменился во время проверки")
        except OSError:
            if tries + 1 < MAX_TRIES:
                self._defer(path, tries, min(5.0, READ_RETRY_SECONDS * (tries + 1)), recovered=recovered)
            else:
                self._emit("error", f"Не удалось прочитать файл: {path}")
            return

        if self._stop.is_set():
            return

        if not recovered:
            self._watch_ransom(path)  # обход после потери событий не доказывает свежую запись
        if reason is None:
            # «создан» и «изменён» по одному файлу приходят порознь: на вторую проверку
            # отвечает кэш вердиктов, а вторую строку «OK» в журнал не пишем
            try:
                st = path.stat()
                mark = (st.st_size, st.st_mtime_ns)
            except OSError:
                mark = None
            with self._lock:
                if mark is not None and self._clean.get(path) == mark:
                    return
                self._clean[path] = mark
                if len(self._clean) > 4000:
                    for old in list(self._clean)[:2000]:
                        del self._clean[old]
            self._emit("scanned", f"OK: {path}")
            return

        # Автокарантин уровня «угроза» (хэш или сильное правило YARA) и не в папке Windows:
        # сначала завершаем запущенный из файла процесс (иначе файл занят и не удалится),
        # затем сам файл в карантин. «Подозрительное» — только сообщение, в карантин вручную.
        if auto_quarantine(path, reason):
            killed = 0
            def stop_processes():
                nonlocal killed
                if self._stop.is_set():
                    raise OSError("защита останавливается; изоляция отменена")
                killed = _kill_processes(path)
            try:
                from quarantine import quarantine_file
                digest = getattr(reason, "sha256", "")
                if not digest:
                    raise OSError("нет хэша проверенного файла; требуется повторная проверка")
                quarantine_file(path, reason=reason, expected_sha256=digest,
                                before_delete=stop_processes,
                                verify=lambda fin: confirm_automatic(
                                     path, fin, signatures, rules, trusted_hashes()))
                action = "перемещён в карантин" + \
                    (f", процесс завершён ({killed})" if killed else "")
                self._emit("threat", f"{path}\t{reason}\t{action}")
            except OSError as e:
                if self._stop.is_set():
                    return
                self._quarantine_failed(path, tries, recovered=recovered)
                retry_text = ("повторная проверка не раньше чем через 15 с"
                              if tries + 1 < MAX_TRIES else
                              "лимит повторов исчерпан; новые события — не раньше чем через 15 с")
                self._emit("threat", f"{path}\t{reason}\tне удалось изолировать: {e}; "
                           f"{retry_text}; можно добавить в белый список")
            return
        action = "обнаружен (правый клик: «В карантин»)"
        self._emit("threat", f"{path}\t{reason}\t{action}")
