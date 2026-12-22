"""Подлинные уведомления Windows на временных файлах и моделирование переполнения."""
import os
from pathlib import Path
import threading
from types import SimpleNamespace

import pytest
from watchdog.events import EventsLostEvent, FileSystemEventHandler
from watchdog.observers import Observer

import monitor
from scanner import watchflags
from toolbox import decoys


@pytest.mark.skipif(os.name != "nt", reason="ReadDirectoryChangesW")
@pytest.mark.parametrize("flag", [0x04, 0x20], ids=["attributes", "last_access"])
def test_native_filter_delivers_write_and_rename_but_not_metadata(tmp_path, flag):
    import ctypes
    import msvcrt
    target = tmp_path / "existing.txt"
    target.write_bytes(b"before")
    other = tmp_path / "other.txt"
    moved = tmp_path / "moved.txt"
    metadata, created, modified, renamed = (threading.Event() for _ in range(4))
    seen = []

    class Handler(FileSystemEventHandler):
        def on_any_event(self, event):
            src = Path(event.src_path)
            if src == target:
                seen.append(event.event_type)
            if src == other and event.event_type == "created":
                created.set()
            if src == other and event.event_type == "modified":
                modified.set()
            if event.event_type == "moved" and Path(event.dest_path) == moved:
                renamed.set()

    class Control(FileSystemEventHandler):
        def on_any_event(self, event):
            if Path(event.src_path) == target:
                metadata.set()

    content = monitor.Observer()
    control = Observer(notify_filter=flag)
    content.schedule(Handler(), str(tmp_path))
    control.schedule(Control(), str(tmp_path))
    content.start()
    control.start()
    try:
        if flag == 0x04:
            assert ctypes.windll.kernel32.SetFileAttributesW(str(target), 0x02)
        else:
            # Изменить только время доступа. os.utime задаёт также время записи.
            with target.open("r+b") as f:
                handle = ctypes.c_void_p(msvcrt.get_osfhandle(f.fileno()))
                atime = ctypes.c_uint64(132537600000000000)
                assert ctypes.windll.kernel32.SetFileTime(handle, None, ctypes.byref(atime), None)
        assert metadata.wait(5)
        other.touch()
        assert created.wait(5)
        other.write_bytes(b"after")
        assert modified.wait(5)
        other.rename(moved)
        assert renamed.wait(5)
        assert not seen
    finally:
        for observer in (content, control):
            observer.stop()
            observer.join(5)
        ctypes.windll.kernel32.SetFileAttributesW(str(target), 0x80)


def test_loss_throttled_per_root_with_one_trailing_pass(tmp_path, monkeypatch):
    t = [5.0]
    monkeypatch.setattr(watchflags, "time", SimpleNamespace(monotonic=lambda: t[0]))
    wake = threading.Event()
    lost = watchflags.LostFolders(wake)
    handler = monitor._Handler(lambda *_: pytest.fail("обычное событие"), lost)
    event = EventsLostEvent(os.fsencode(tmp_path), is_directory=True)
    handler.dispatch(event)
    assert wake.is_set() and lost.take() == tmp_path
    for _ in range(500):
        handler.dispatch(event)
    t[0] += 42
    lost.completed(tmp_path)
    lost.request(tmp_path / "other")
    assert lost.take() == tmp_path / "other"
    assert lost.take() is None and lost.timeout(60) == 30
    t[0] += 30
    handler.dispatch(event)
    assert lost.take() == tmp_path and lost.take() is None


class FakeObserver:
    def __init__(self):
        self.handlers = {}
        self.ready = threading.Event()

    def schedule(self, handler, path, **kwargs):
        self.handlers[Path(path)] = handler

    def start(self):
        self.ready.set()

    def stop(self):
        pass

    def join(self, **kwargs):
        pass

    def overflow(self, folder):
        self.handlers[folder].dispatch(EventsLostEvent(str(folder), is_directory=True))


def test_background_recheck_scoped_filtered_and_stoppable(tmp_path, monkeypatch):
    observer = FakeObserver()
    monkeypatch.setattr(monitor, "Observer", lambda: observer)
    monkeypatch.setattr(monitor, "SCAN_EXISTING", False)
    user, nested, system, excluded = [tmp_path / p for p in ("docs", "docs/sub", "sys", "docs/skip")]
    for folder in (user, nested, system, excluded, system / "sub"):
        folder.mkdir()
    for p in (nested / "ok.txt", user / "bad.tmp", excluded / "skip.exe", system / "ok.exe",
              system / "skip.txt", system / "sub/skip.exe"):
        p.touch()
    mon = monitor.RealtimeMonitor([user], tmp_path, tmp_path, [excluded], lambda *a: None,
                                  settle=0, system=[(system, False, False)])
    monkeypatch.setattr(mon, "_load_bases", lambda: None)
    done = threading.Event()
    seen = []

    def handle(path, tries, *, recovered=False):
        seen.append((path, recovered, threading.current_thread() is not threading.main_thread()))
        done.set()

    monkeypatch.setattr(mon, "_handle", handle)
    mon.start()
    try:
        assert observer.ready.wait(5)
        observer.overflow(user)
        assert done.wait(5)
        assert seen == [(nested / "ok.txt", True, True)]
        done.clear()
        observer.overflow(system)
        assert done.wait(5)
    finally:
        mon.stop()
    assert seen == [(nested / "ok.txt", True, True), (system / "ok.exe", True, True)]
    assert not mon._thread.is_alive()


def test_decoy_overflow_only_verifies_affected_files(tmp_path, monkeypatch):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    data = {str(f / "doc.txt"): "hash" for f in (a, b)}
    observer = FakeObserver()
    monkeypatch.setattr(watchflags, "content_observer", lambda: observer)
    monkeypatch.setattr(decoys, "load_manifest", lambda: data)
    monkeypatch.setattr(decoys, "changed_files", lambda subset: list(subset))
    done = threading.Event()
    alarms = []

    def alarm(*args):
        alarms.append(args)
        done.set()

    watcher = decoys.DecoyWatcher(alarm)
    monkeypatch.setattr(watcher, "_snapshot", lambda: {})
    monkeypatch.setattr(watcher, "find_culprit", lambda: pytest.fail("нет времени записи"))
    watcher.start()
    thread = watcher._thread
    try:
        assert observer.ready.wait(5)
        observer.overflow(a)
        assert done.wait(5)
    finally:
        watcher.stop()
        thread.join(3)
    assert alarms == [([str(a / "doc.txt")], None)]
    assert not thread.is_alive()


@pytest.mark.parametrize("old", decoys.LEGACY_NAMES)
def test_migration_random_paths_stable_and_foreign_files_preserved(tmp_path, monkeypatch, old):
    monkeypatch.setattr(decoys, "MANIFEST", tmp_path / "manifest.json")
    monkeypatch.setattr(decoys, "default_folders", lambda: [tmp_path])
    folder = tmp_path / old
    folder.mkdir()
    foreign = folder / "mine.txt"
    foreign.write_bytes(b"keep")
    victim = folder / "Пароли.txt"
    victim.write_bytes(b"test")
    decoys._save_manifest({str(victim): decoys._sha(victim)})
    assert decoys.is_decoy(victim)
    assert decoys.ensure() == len(decoys.FILES)
    paths = list(map(Path, decoys.load_manifest()))
    assert len({p.parent for p in paths}) == 1
    assert all(p.exists() and p.name not in decoys.OLD_FILES and "ловуш" not in p.parent.name for p in paths)
    assert not victim.exists() and foreign.read_bytes() == b"keep"
    decoys.ensure()
    assert paths == list(map(Path, decoys.load_manifest()))
    paths[0].unlink()
    decoys.repair()
    assert paths[0].exists() and not decoys.changed_files()
    decoys.remove_all()
    assert not paths[0].parent.exists() and foreign.exists()


def test_random_name_collision_and_manifest_failure_leave_existing_data(tmp_path, monkeypatch):
    occupied = tmp_path / "Архив 10000000"
    occupied.mkdir()
    keep = occupied / "mine"
    keep.write_bytes(b"keep")
    numbers = iter(range(10))
    monkeypatch.setattr(decoys.secrets, "randbelow", lambda n: next(numbers))
    monkeypatch.setattr(decoys.secrets, "choice", lambda options: options[0])

    def failed(data):
        assert all(Path(p).parent != occupied for p in data)
        raise OSError("нет места")
    monkeypatch.setattr(decoys, "_save_manifest", failed)
    with pytest.raises(OSError, match="нет места"):
        decoys._create([tmp_path])
    assert list(tmp_path.iterdir()) == [occupied] and keep.read_bytes() == b"keep"


def test_recovery_retry_does_not_count_as_fresh_write(tmp_path, monkeypatch):
    mon = monitor.RealtimeMonitor([tmp_path], tmp_path, tmp_path, [], lambda *a: None, system=[])
    path = tmp_path / "test.bin"
    path.touch()
    monkeypatch.setattr(monitor, "trusted_hashes", lambda: set())
    monkeypatch.setattr(monitor, "check_file", lambda *args: None)
    monkeypatch.setattr(mon, "_watch_ransom", lambda *_: pytest.fail("ложная тревога"))
    mon._handle(path, 0, recovered=True)
    mon._defer(path, 0, 0, recovered=True)
    assert path in mon._recovered
    mon._enqueue(path)
    assert path not in mon._recovered


def test_recovery_limit_also_counts_jobs_waiting_for_worker(tmp_path, monkeypatch):
    mon = monitor.RealtimeMonitor([tmp_path], tmp_path, tmp_path, [], lambda *a: None, system=[])
    path = tmp_path / "next.bin"
    path.touch()
    mon._recovered.update(tmp_path / str(i) for i in range(512))
    waiting = threading.Event()

    def wait(timeout):
        waiting.set()
        mon._stop.set()
    monkeypatch.setattr(mon._stop, "wait", wait)
    mon._recover_folder(tmp_path)
    assert waiting.is_set() and not mon._pending
