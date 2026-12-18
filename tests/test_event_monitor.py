"""Событийная очередь: короткие ожидания без тяжёлых сканов или настоящего карантина."""
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

import monitor
from scanner import engine


def make_monitor(tmp_path, **kw):
    return monitor.RealtimeMonitor([tmp_path], tmp_path, tmp_path, [], lambda *a: None,
                                   system=[], **kw)


def test_default_debounce_is_400ms_and_event_wakes_queue(tmp_path, monkeypatch):
    clock = [10.0]
    monkeypatch.setattr(monitor.time, "monotonic", lambda: clock[0])
    mon = make_monitor(tmp_path)
    path = tmp_path / "file.bin"
    assert mon.settle == 0.4
    mon._enqueue(path)
    assert mon._wake.is_set()
    assert mon._wait_timeout() == pytest.approx(0.4)
    clock[0] = 10.3
    mon._enqueue(path)  # дописывание откладывает проверку
    clock[0] = 10.69
    assert mon._take_ready() == []
    clock[0] = 10.71
    assert mon._take_ready() == [(path, 0)]
    assert mon._wait_timeout() == pytest.approx(60)


def test_controls_wake_idle_monitor(tmp_path):
    mon = make_monitor(tmp_path)
    for operation in (mon.reload_bases, lambda: mon.update_folders([tmp_path]),
                      lambda: mon.update_system_folders([]), mon.stop):
        mon._wake.clear()
        operation()
        assert mon._wake.is_set()


def test_quarantine_pause_is_per_file_not_global(tmp_path, monkeypatch):
    clock = [10.0]
    monkeypatch.setattr(monitor.time, "monotonic", lambda: clock[0])
    mon = make_monitor(tmp_path)
    failed, other = tmp_path / "failed.bin", tmp_path / "other.bin"
    mon._quarantine_failed(failed, 0)
    mon._enqueue(other)
    clock[0] = 10.41
    assert mon._take_ready() == [(other, 0)]
    assert failed in mon._pending
    clock[0] = 25.01
    assert mon._take_ready() == [(failed, 1)]


def test_large_lane_does_not_block_small_and_backlog_is_bounded(tmp_path, monkeypatch):
    mon = make_monitor(tmp_path, settle=0)
    monkeypatch.setattr(monitor, "LARGE_FILE_SIZE", 10)
    large = [tmp_path / f"large{i}.bin" for i in range(2)]
    small = [tmp_path / f"small{i}.bin" for i in range(3)]
    for path in large:
        path.write_bytes(b"x" * 20)
    for path in small:
        path.write_bytes(b"x")
    release = threading.Event()
    large_started, small_finished = threading.Event(), threading.Event()
    def handle(path, tries):
        if path in large:
            large_started.set()
            assert release.wait(5)
        else:
            small_finished.set()
    monkeypatch.setattr(mon, "_handle", handle)
    executors = {lane: ThreadPoolExecutor(max_workers=slots)
                 for lane, slots in monitor.SCAN_SLOTS.items()}
    active = {}
    try:
        for path in [*large, *small]:
            mon._enqueue(path)
        blocked = mon._dispatch_ready(executors, active)
        assert large_started.wait(2)
        assert small_finished.wait(2) and not release.is_set()
        assert len(active) == 3  # не отправляем все файлы в скрытую очередь executor
        assert large[1] in mon._pending and small[2] in mon._pending
        assert set(mon._pending) <= blocked
        assert mon._wait_timeout(blocked) > 0  # нет busy loop при занятых слотах
    finally:
        release.set()
        for executor in executors.values():
            executor.shutdown(wait=True)


def test_same_path_not_submitted_twice_until_previous_task_finishes(tmp_path, monkeypatch):
    mon = make_monitor(tmp_path, settle=0)
    path = tmp_path / "file.bin"
    path.write_bytes(b"x")
    release, started = threading.Event(), threading.Event()
    calls = []
    def handle(path, tries):
        calls.append(path)
        started.set()
        assert release.wait(5)
    monkeypatch.setattr(mon, "_handle", handle)
    executors = {lane: ThreadPoolExecutor(max_workers=slots)
                 for lane, slots in monitor.SCAN_SLOTS.items()}
    active = {}
    try:
        mon._enqueue(path)
        mon._dispatch_ready(executors, active)
        assert started.wait(2)
        mon._enqueue(path)
        mon._dispatch_ready(executors, active)
        assert calls == [path] and path in mon._pending
        mon._wake.clear()
        release.set()
        assert mon._wake.wait(2)  # завершение проверки само будит диспетчер
    finally:
        release.set()
        for executor in executors.values():
            executor.shutdown(wait=True)


def test_changed_during_scan_retried_without_quarantine_or_clean_event(tmp_path, monkeypatch):
    mon = make_monitor(tmp_path, settle=0)
    path = tmp_path / "file.bin"
    path.write_bytes(b"start")
    events = []
    mon.on_event = lambda *args: events.append(args)
    def check(*args):
        path.write_bytes(b"changed contents")
        return engine.Finding("hash match", "a" * 64)
    monkeypatch.setattr(monitor, "check_file", check)
    monkeypatch.setattr("quarantine.quarantine_file", lambda *a, **kw: pytest.fail("нестабильный файл"))
    mon._handle(path, 0)
    assert not events and path in mon._pending
    assert mon._retry_after[path][1] == 1
    assert mon._take_ready() == []


def test_stopped_scan_cannot_start_quarantine(tmp_path, monkeypatch):
    mon = make_monitor(tmp_path, settle=0)
    path = tmp_path / "file.bin"
    path.write_bytes(b"x")
    def check(*args):
        mon._stop.set()
        return engine.Finding("hash match", "a" * 64)
    monkeypatch.setattr(monitor, "check_file", check)
    monkeypatch.setattr("quarantine.quarantine_file", lambda *a, **kw: pytest.fail("после stop"))
    mon._handle(path, 0)


def test_stop_during_quarantine_verification_prevents_process_kill(tmp_path, monkeypatch):
    mon = make_monitor(tmp_path, settle=0)
    path = tmp_path / "file.bin"
    path.write_bytes(b"x")
    monkeypatch.setattr(monitor, "check_file",
                        lambda *a: engine.Finding("hash match", "a" * 64))
    monkeypatch.setattr(mon, "_watch_ransom", lambda *a: None)
    monkeypatch.setattr(monitor, "_kill_processes", lambda *a: pytest.fail("kill после stop"))
    def quarantine(path, **kw):
        mon._stop.set()  # отмена пришла во время долгой закреплённой проверки
        kw["before_delete"]()
    monkeypatch.setattr("quarantine.quarantine_file", quarantine)
    mon._handle(path, 0)
    assert not mon._pending and not mon._retry_after


def test_scan_and_locked_verification_use_same_database_snapshot(tmp_path, monkeypatch):
    mon = make_monitor(tmp_path, settle=0)
    path = tmp_path / "file.bin"
    path.write_bytes(b"x")
    signatures, rules = object(), object()
    mon._signatures, mon._rules = signatures, rules
    def check(path, sig, yara, whitelist):
        assert sig is signatures and yara is rules
        mon._signatures, mon._rules = object(), object()  # reload во время проверки
        return engine.Finding("hash match", "a" * 64)
    def confirm(path, stream, sig, yara, whitelist):
        assert sig is signatures and yara is rules
        return True
    def quarantine(path, **kw):
        assert kw["verify"](object())
    monkeypatch.setattr(monitor, "check_file", check)
    monkeypatch.setattr(monitor, "confirm_automatic", confirm)
    monkeypatch.setattr(mon, "_watch_ransom", lambda *a: None)
    monkeypatch.setattr("quarantine.quarantine_file", quarantine)
    mon._handle(path, 0)


@pytest.mark.parametrize("trusted,known_hash", [(True, True), (False, True)])
def test_whitelist_and_hash_layers_precede_yara(tmp_path, monkeypatch, trusted, known_hash):
    path = tmp_path / "file.bin"
    data = b"fixture"
    path.write_bytes(data)
    digest, md5 = engine.data_hashes(data)
    monkeypatch.setattr(engine, "analyze", lambda *a, **kw: pytest.fail("YARA не нужен"))
    result = engine.check_file(path, {digest} if known_hash else set(),
                               rules=object(), whitelist={digest} if trusted else set(),
                               use_cache=False)
    assert result is None if trusted else str(result) == "hash match"


def test_engine_does_not_cache_verdict_for_file_changed_during_yara(tmp_path, monkeypatch):
    path = tmp_path / "file.bin"
    path.write_bytes(b"old")
    monkeypatch.setattr(engine, "cache_version", lambda *a: "test-version")
    monkeypatch.setattr(engine.verdict_cache, "get", lambda *a: None)
    monkeypatch.setattr(engine.verdict_cache, "put", lambda *a: pytest.fail("нестабильный кэш"))
    def analyze(*a, **kw):
        path.write_bytes(b"new content")
        return None
    monkeypatch.setattr(engine, "analyze", analyze)
    with pytest.raises(OSError, match="изменился"):
        engine.check_file(path, set(), rules=object())


def test_read_small_is_bounded_if_file_has_grown(tmp_path, monkeypatch):
    path = tmp_path / "file.bin"
    path.write_bytes(b"x" * 10)
    monkeypatch.setattr(engine, "ONE_READ_LIMIT", 4)
    with pytest.raises(OSError, match="Размер"):
        engine.read_small(path, 1)


def test_running_scheduler_wakes_and_drains_without_real_observer_or_scanner(tmp_path, monkeypatch):
    mon = make_monitor(tmp_path)
    watching, handled = threading.Event(), threading.Event()
    class FakeObserver:
        def start(self):
            watching.set()
        def stop(self):
            pass
        def join(self, **kw):
            pass
    monkeypatch.setattr(monitor, "Observer", FakeObserver)
    monkeypatch.setattr(monitor, "SCAN_EXISTING", False)
    monkeypatch.setattr(mon, "_load_bases", lambda: None)
    monkeypatch.setattr(mon, "_schedule", lambda *a: (1, 0))
    monkeypatch.setattr(mon, "_handle", lambda *a: handled.set())
    path = tmp_path / "file.bin"
    path.write_bytes(b"x")
    try:
        mon.start()
        assert watching.wait(2)
        mon._enqueue(path)
        assert handled.wait(3)
    finally:
        mon.stop()
    assert not mon._thread.is_alive()


def test_initial_walk_is_chunked_not_a_blocking_complete_scan(tmp_path):
    mon = make_monitor(tmp_path)
    paths = [tmp_path / f"{i}.bin" for i in range(65)]
    for path in paths:
        path.write_bytes(b"x")
    existing = iter(paths)
    assert mon._seed_pending(existing) is existing
    assert len(mon._pending) == 64
    assert mon._seed_pending(existing) is None
    assert len(mon._pending) == 65


def test_busy_lane_reuses_size_until_next_write(tmp_path, monkeypatch):
    from concurrent.futures import Future
    from pathlib import Path
    from types import SimpleNamespace
    from unittest.mock import Mock

    mon = make_monitor(tmp_path, settle=0)
    pool = SimpleNamespace(submit=lambda *_a, **_kw: Future())
    pools = dict.fromkeys(monitor.SCAN_SLOTS, pool)
    active = {}
    stat = Mock(return_value=SimpleNamespace(st_size=1))
    with monkeypatch.context() as patch:
        patch.setattr(Path, "stat", stat)
        for i in range(20):
            for j in range(64):
                mon._pending[tmp_path / str(i * 64 + j)] = (0, 0)
            mon._dispatch_ready(pools, active)
    assert len(active) == 2 and len(mon._pending) == 1278 and stat.call_count == 1280
    changed = next(iter(mon._pending))
    mon._enqueue(changed)
    with monkeypatch.context() as patch:
        patch.setattr(Path, "stat", lambda p: SimpleNamespace(st_size=monitor.LARGE_FILE_SIZE))
        mon._dispatch_ready(pools, active)
    assert active[changed][1] == "large"


def test_seed_limit_pauses_iterator_but_accepts_live_events(tmp_path, monkeypatch):
    mon = make_monitor(tmp_path)
    monkeypatch.setattr(monitor, "SEED_LIMIT", 2)
    files = [tmp_path / str(i) for i in range(4)]
    for p in files:
        p.touch()
    existing = iter(files)
    assert mon._seed_pending(existing) is existing
    mon._enqueue(files[-1])
    assert mon._seed_pending(existing) is existing
    assert list(mon._pending) == [files[0], files[1], files[3]]
    assert next(existing) == files[2]
