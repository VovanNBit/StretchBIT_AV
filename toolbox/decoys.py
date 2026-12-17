"""Ловушки для шифровальщиков.

В «Документах» и «Изображениях» создаются папки со случайными именами и файлами
(docx, xlsx, pdf, jpg, txt). Папка — «защищённая системная» (атрибуты скрытый +
системный): Проводник её не показывает, пока не снят флажок «Скрывать защищённые
системные файлы». Файлы внутри — обычные. Ловушки создаются сами вместе
с защитой файлов (ensure), настройка protect/decoys.
Изменение, удаление или переименование такого файла — сигнал: DecoyWatcher находит
процесс, который больше всех писал на диск в последние секунды (неподписанный, не сама
программа и не Проводник), и приостанавливает его. Решение — за пользователем.

Создание и удаление ловушек пишется в журнал с откатом; хэши файлов — в MANIFEST.
"""
import hashlib
import json
import os
import secrets
import re
import tempfile
import threading
import time
from collections import deque
from contextlib import ExitStack
from pathlib import Path

from recovery import journal
from recovery.journal import active_check, undo_op

LEGACY_NAMES = ("!SBIT — файлы-ловушки", "!myav — файлы-ловушки")
FOLDERS = ("Архив", "Материалы", "Копии", "Проекты", "Документы", "Работа")
MANIFEST = journal.JOURNAL_DIR / "decoys.json"
README = "ПРОЧТИТЕ.txt"
SAMPLE_SECONDS = 1.0
HISTORY = 8           # сколько секунд истории записи хранить
IGNORE_NAMES = {"explorer.exe", "searchindexer.exe", "searchprotocolhost.exe",
                "onedrive.exe", "system", "registry", "memcompression"}

# Расширение → варианты имени и заголовок формата.
FILES = {
    ".docx": (("Договор", "Заявление", "Отчёт"), b"PK\x03\x04\x14\x00\x06\x00"),
    ".xlsx": (("Бюджет", "Расходы", "Расчёт"), b"PK\x03\x04\x14\x00\x06\x00"),
    ".pdf": (("Скан", "Квитанция", "Акт"), b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"),
    ".jpg": (("Фото", "IMG", "DSC"), b"\xff\xd8\xff\xe0\x00\x10JFIF\x00"),
    ".txt": (("Список", "План", "Заметки"), b"\xef\xbb\xbf"),
}
OLD_FILES = {"Договор аренды 2025.docx", "Бюджет семьи.xlsx", "Паспорт скан.pdf",
             "Фото 2024-07-12.jpg", "Пароли.txt"}


def _random_name(options):
    return f"{secrets.choice(options)} {secrets.randbelow(90000000) + 10000000}"


def _owned_name(path):
    if path.parent.name in LEGACY_NAMES:
        return path.name in OLD_FILES
    def matches(name, options):
        prefix, _, number = name.rpartition(" ")
        return prefix in options and re.fullmatch("[0-9]{8}", number)
    return (matches(path.parent.name, FOLDERS) and path.suffix in FILES
            and matches(path.stem, FILES[path.suffix][0]))


KNOWN_FOLDERS = {  # FOLDERID_Documents, FOLDERID_Pictures
    "Documents": "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}",
    "Pictures": "{33E28130-4E1E-4676-835A-98395C3BC3BB}",
}


def _known_folder(guid: str) -> Path | None:
    """Настоящий путь папки: «Документы» могут быть перенесены, например в OneDrive."""
    import ctypes
    import uuid
    if os.name != "nt":
        return None
    raw = (ctypes.c_byte * 16).from_buffer_copy(uuid.UUID(guid).bytes_le)
    out = ctypes.c_wchar_p()
    if ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(raw), 0, None,
                                                  ctypes.byref(out)) != 0:
        return None
    path = out.value
    ctypes.windll.ole32.CoTaskMemFree(out)
    return Path(path) if path else None


def default_folders() -> list[Path]:
    home = Path.home()
    return [_known_folder(guid) or home / name for name, guid in KNOWN_FOLDERS.items()]


def _content(head: bytes) -> bytes:
    return head + secrets.token_bytes(48 * 1024)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_manifest() -> dict[str, str]:
    """{путь к файлу-ловушке: sha256}."""
    try:
        data = json.loads(MANIFEST.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {}
        return {p: h for p, h in data.items() if isinstance(h, str) and Path(p).is_absolute()
                and _owned_name(Path(p)) and re.fullmatch("[0-9a-f]{64}", h)}
    except (OSError, ValueError):
        return {}


def _save_manifest(data: dict) -> None:
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    if data:
        with tempfile.NamedTemporaryFile(dir=MANIFEST.parent, delete=False, mode="w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        try:
            os.replace(f.name, MANIFEST)
        finally:
            Path(f.name).unlink(missing_ok=True)
    else:
        MANIFEST.unlink(missing_ok=True)


def installed() -> bool:
    return bool(load_manifest())


def decoy_dirs(manifest: dict | None = None) -> list[Path]:
    return sorted({Path(p).parent for p in (load_manifest() if manifest is None else manifest)})


def _rollback_folder(folder):
    if folder.is_dir() and not folder.is_symlink() and not folder.is_junction():
        set_attributes(folder, 0)
        if not any(folder.iterdir()):
            folder.rmdir()


def _create(folders: list[Path], keep=None) -> dict[str, str]:
    """Записываем новые пути вместе. При ошибке удаляем только созданные нами файлы."""
    manifest = dict(keep or {})
    with ExitStack() as rollback:
        _populate(folders, manifest, rollback)
        _save_manifest(manifest)
        rollback.pop_all()
    return manifest


def _populate(folders, manifest, rollback):
    for base in dict.fromkeys(Path(p).absolute() for p in folders):
        if not base.is_dir():
            continue
        for _ in range(10):
            folder = base / _random_name(FOLDERS)
            try:
                folder.mkdir()
                rollback.callback(_rollback_folder, folder)
                break
            except FileExistsError:
                continue
        else:
            raise FileExistsError("Не удалось выбрать свободное имя папки")
        for ext, (options, head) in FILES.items():
            path = folder / (_random_name(options) + ext)
            with path.open("xb") as f:
                rollback.callback(path.unlink, missing_ok=True)
                f.write(_content(head))
            manifest[str(path)] = _sha(path)
        protect_folder(folder)


HIDDEN, SYSTEM = 0x2, 0x4


def set_attributes(path: Path, attrs: int) -> None:
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.SetFileAttributesW(str(path), attrs or 0x80)


def protect_folder(folder: Path) -> None:
    """Защищённая системная папка: скрыта в Проводнике, файлы внутри обычные."""
    set_attributes(folder, HIDDEN | SYSTEM)


def is_protected(folder: Path) -> bool:
    try:
        attrs = os.stat(folder).st_file_attributes
    except (OSError, AttributeError):
        return False
    return attrs & (HIDDEN | SYSTEM) == HIDDEN | SYSTEM


def ensure() -> int:
    """Защита включена: ловушки на месте и папки защищены. Создаёт их, если их нет."""
    manifest = load_manifest()
    old = {p: h for p, h in manifest.items() if Path(p).parent.name in LEGACY_NAMES}
    if old and all(d.is_dir() and not d.is_symlink() and not d.is_junction()
                   for d in decoy_dirs(old)) and not changed_files(old):
        bases = [d.parent for d in decoy_dirs(old)]
        manifest = _create(bases, {p: h for p, h in manifest.items() if p not in old})
        _remove_dirs(decoy_dirs(old), old)
    if not manifest:
        return len(_create(default_folders()))
    for folder in decoy_dirs(manifest):
        if folder.is_dir() and not folder.is_symlink() and not folder.is_junction() and not is_protected(folder):
            protect_folder(folder)  # папки, созданные прежней версией, были видимыми
    return len(manifest)


def remove_all() -> None:
    """Настройка «Ловушки» выключена: папки удаляются без записи в журнал."""
    _remove_dirs(decoy_dirs())
    _save_manifest({})


def install(folders: list[Path] | None = None) -> int:
    manifest = load_manifest()
    existing = {d.parent for d in decoy_dirs(manifest)}
    new = [p for p in folders or default_folders() if p.absolute() not in existing]
    if not new:
        return len(manifest)
    manifest = _create(new, manifest)
    journal.log_action(f"Созданы файлы-ловушки для шифровальщиков ({len(manifest)})",
                       "decoys_remove", {"folders": [str(f) for f in decoy_dirs(manifest) if f.parent not in existing]})
    return len(manifest)


def _remove_dirs(dirs: list[Path], manifest=None) -> None:
    manifest = load_manifest() if manifest is None else manifest
    for folder in set(dirs).intersection(decoy_dirs(manifest)):
        if folder.is_symlink() or folder.is_junction() or not folder.is_dir():
            continue
        set_attributes(folder, 0)
        for path in map(Path, manifest):
            if path.parent == folder and _owned_name(path):
                path.unlink(missing_ok=True)
        if folder.name in LEGACY_NAMES:
            notice = folder / README
            if (notice.is_file() and not notice.is_symlink() and notice.stat().st_size < 4096
                    and notice.read_bytes().startswith("\ufeffЭто файлы-ловушки антивируса.".encode())):
                notice.unlink()
        if not any(folder.iterdir()):
            folder.rmdir()


def uninstall() -> None:
    dirs = decoy_dirs()
    _remove_dirs(dirs)
    _save_manifest({})
    journal.log_action("Файлы-ловушки для шифровальщиков убраны", "decoys_create",
                       {"folders": [str(d.parent) for d in dirs]})


@active_check("decoys_remove")
def _decoys_active(d: dict) -> bool:
    return bool(load_manifest())


@active_check("decoys_create")
def _no_decoys_active(d: dict) -> bool:
    return not load_manifest()


@undo_op("decoys_remove")
def _undo_install(d: dict) -> str:
    manifest = load_manifest()
    bases = {Path(f).parent for f in d["folders"]}
    _remove_dirs([f for f in decoy_dirs(manifest) if f.parent in bases], manifest)
    _save_manifest({p: h for p, h in manifest.items() if Path(p).parent.parent not in bases})
    return "Файлы-ловушки убраны"


@undo_op("decoys_create")
def _undo_uninstall(d: dict) -> str:
    manifest = _create([Path(f) for f in d["folders"]])
    return f"Файлы-ловушки созданы снова ({len(manifest)})"


def repair() -> int:
    """Пересоздаёт изменённые и удалённые ловушки (после срабатывания)."""
    manifest = load_manifest()
    for folder in decoy_dirs(manifest):
        if folder.is_symlink() or folder.is_junction():
            raise OSError("Папка ловушек заменена ссылкой")
        folder.mkdir(exist_ok=True)
        protect_folder(folder)
    for raw in changed_files(manifest):
        path = Path(raw)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            f.write(_content(FILES[path.suffix][1]))
        try:
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)
        manifest[raw] = _sha(path)
    _save_manifest(manifest)
    return len(manifest)


def is_decoy(path) -> bool:
    """Исключаем только файлы, зарегистрированные программой."""
    path = Path(path)
    return bool(_owned_name(path) and path in set(map(Path, load_manifest())))


LOCK_RETRIES = 6      # занятый файл (антивирус, индексатор) — ждём до ~3 с, это не изменение
LOCK_WAIT = 0.5


def _file_changed(path: Path, sha: str) -> bool:
    for attempt in range(LOCK_RETRIES):
        try:
            return _sha(path) != sha
        except (FileNotFoundError, NotADirectoryError):
            return True                     # удалён или переименован
        except OSError:                     # занят другим процессом на чтение
            if attempt + 1 < LOCK_RETRIES:
                time.sleep(LOCK_WAIT)
    return True  # всё время заблокирован: так делает и шифровальщик


def changed_files(manifest: dict | None = None) -> list[str]:
    return [path for path, sha in (load_manifest() if manifest is None else manifest).items()
            if _file_changed(Path(path), sha)]


class DecoyWatcher:
    """Следит за ловушками; при изменении находит и приостанавливает виновника.

    on_alarm(changed: list[str], culprit: dict | None) вызывается из рабочего потока.
    """

    def __init__(self, on_alarm):
        self.on_alarm = on_alarm
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._history: deque = deque(maxlen=HISTORY)
        self._paused_until = 0.0
        self._muted_until = 0.0

    def mute(self, seconds: float) -> None:
        """Не поднимать тревогу: программа сама пересоздаёт приманки."""
        self._muted_until = time.monotonic() + seconds

    def start(self) -> None:
        if self._thread is None and installed():
            self._stop, self._wake = threading.Event(), threading.Event()
            self._thread = threading.Thread(target=self._run, args=(self._stop, self._wake),
                                            daemon=True, name="decoys")
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        self._thread = None

    @property
    def running(self) -> bool:
        return self._thread is not None

    def _snapshot(self) -> dict[int, tuple[int, str]]:
        from processmanager import ntsnap
        try:
            return {p.pid: (p.written, p.name) for p in ntsnap.list_processes()}
        except OSError:
            return {}

    def _run(self, stop, wake) -> None:
        from watchdog.events import FileSystemEventHandler
        from scanner.watchflags import LostFolders, content_observer

        manifest = load_manifest()
        files = {os.path.normcase(p) for p in manifest}
        touched = threading.Event()
        lost = LostFolders(wake)

        class Handler(FileSystemEventHandler):
            def on_any_event(self, event):
                paths = [event.src_path, getattr(event, "dest_path", "")]
                if any(os.path.normcase(p) in files for p in paths if p):
                    touched.set()
                    wake.set()

            def on_events_lost(self, event):
                lost.request(event.src_path)

        observer = content_observer()
        for folder in decoy_dirs(manifest):
            if folder.is_dir():
                observer.schedule(Handler(), str(folder), recursive=False)
        observer.start()
        try:
            while not stop.is_set():
                self._history.append((time.monotonic(), self._snapshot()))
                wake.wait(lost.timeout(SAMPLE_SECONDS))
                wake.clear()
                if stop.is_set():
                    break
                direct = touched.is_set()
                folder = lost.take()
                if direct or folder is not None:
                    if direct:
                        touched.clear()
                    if time.monotonic() < self._muted_until:
                        if folder is not None:
                            lost.request(folder)
                        continue
                    if stop.wait(0.3):
                        break
                    self._history.append((time.monotonic(), self._snapshot()))
                    if direct:
                        changed = changed_files()
                    else:
                        subset = {p: h for p, h in load_manifest().items() if Path(p).parent == folder}
                        changed = changed_files(subset) if subset else []
                    if folder is not None:
                        lost.completed(folder)
                    if changed and not stop.is_set() and time.monotonic() >= self._paused_until:
                        self._paused_until = time.monotonic() + 30  # одно окно, не десять
                        # При потере событий неизвестно время записи и нельзя выбирать процесс.
                        culprit = self.find_culprit() if direct and folder is None else None
                        if culprit:
                            culprit["suspended"] = suspend(culprit["pid"])
                        self.on_alarm(changed, culprit)
        finally:
            observer.stop()
            observer.join(timeout=5)

    def find_culprit(self) -> dict | None:
        if len(self._history) < 2:
            return None
        (_, first), (_, last) = self._history[0], self._history[-1]
        own = {os.getpid(), os.getppid(), 0, 4}
        ranked = sorted(((written - first.get(pid, (written, ""))[0], pid, name)
                         for pid, (written, name) in last.items()), reverse=True)
        for delta, pid, name in ranked[:15]:
            if delta <= 0:
                break
            if pid in own or name.lower() in IGNORE_NAMES:
                continue
            exe = _exe(pid)
            if exe and _signed(exe):
                continue
            import ownproc
            if ownproc.is_own_process(pid, exe or None):  # и другая версия программы
                continue  # окно программы и её проверка дисков (служба — отдельный процесс)
            return {"pid": pid, "name": name, "exe": exe, "written": delta}
        return None


def _exe(pid: int) -> str:
    try:
        import psutil
        return psutil.Process(pid).exe()
    except Exception:
        return ""


def _signed(exe: str) -> bool:
    try:
        from scanner.signature import VALID, inspect_signature
        return inspect_signature(Path(exe)).status == VALID
    except Exception:
        return False


def suspend(pid: int) -> bool:
    try:
        import psutil
        psutil.Process(pid).suspend()
        return True
    except Exception:
        return False


def resume(pid: int) -> bool:
    try:
        import psutil
        psutil.Process(pid).resume()
        return True
    except Exception:
        return False
