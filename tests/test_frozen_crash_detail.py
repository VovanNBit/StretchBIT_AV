"""Карта сборки и аварийные записи: только собственные временные фикстуры."""
import hashlib
import json
import os
from pathlib import Path

from diag import crash, crashdetail, sourceindex, support
import selfguard


def fixture_index(tmp_path):
    path = tmp_path / "service" / "example.py"
    path.parent.mkdir()
    path.write_text("def operation():\n    raise RuntimeError('fixture')\n", encoding="utf-8")
    return sourceindex.build(tmp_path, [path]), path


def test_build_index_maps_frozen_paths_without_shipping_developer_path(tmp_path):
    index, path = fixture_index(tmp_path)
    assert str(tmp_path) not in json.dumps(index)
    frame = sourceindex.resolve(r"C:\Program Files\StretchBIT\app\service\example.py", 2, index)
    assert frame["module"] == "service/example.py" and frame["function"] == "operation"
    assert frame["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    first_id = index["build_id"]
    path.write_text("def operation():\n    return 1\n", encoding="utf-8")
    assert sourceindex.build(tmp_path, [path])["build_id"] != first_id


def test_frozen_missing_index_never_falls_back_to_recorded_paths(tmp_path, monkeypatch):
    monkeypatch.setattr(sourceindex.sys, "frozen", True, raising=False)
    monkeypatch.setattr(sourceindex, "INDEX", tmp_path / "missing.json")
    assert sourceindex.load() == {}


def test_frozen_frames_use_build_hash_without_reading_source_from_stack(tmp_path, monkeypatch):
    index, path = fixture_index(tmp_path)
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "crash.log").write_text(
        f"--- запуск role=gui build={index['build_id']}\n"
        'Windows fatal exception: access violation\nCurrent thread 0x123:\n'
        '  File "C:\\build\\app\\service\\example.py", line 2, in operation\n'
        '  File "\\\\foreign\\share\\secret.py", line 8, in hidden\n', encoding="utf-8")
    monkeypatch.setattr(sourceindex, "load", lambda: index)
    path.unlink()  # Исходник отсутствует, как в frozen. Хэш остаётся известным.
    frames = support.crash_frames([logs])
    assert frames[0]["sha256"] == index["modules"]["service/example.py"]["sha256"]
    assert frames[1]["sha256"] == ""
    detail = crashdetail.describe([logs])
    own, foreign = detail["logs"][0]["frames"]
    assert own["function"] == "operation" and foreign["match"] == "unresolved"
    assert "foreign" not in json.dumps(detail)
    assert any("access violation" in row for row in detail["logs"][0]["evidence"])


def test_old_or_unknown_build_is_not_assigned_current_source_hash(tmp_path):
    index, _ = fixture_index(tmp_path)
    for marker in ("", "build=" + "0" * 64 + "\n"):
        parsed = [frame for _, frame in sourceindex.frames(
            marker + 'File "service/example.py", line 2, in operation', index) if frame]
        assert parsed[0]["match"] == "unverified_build" and parsed[0]["sha256"] == ""


def test_untrusted_frame_names_are_not_filesystem_inputs(tmp_path):
    index, _ = fixture_index(tmp_path)
    for name in (r"\\server\share\service\example.py", "../service/example.py",
                 r"C:\app\..\service\example.py", "<frozen unknown>", "service/example.py:ads"):
        assert sourceindex.resolve(name, 2, index) is None


def test_clean_gui_exit_then_service_death_is_not_gui_crash(tmp_path, monkeypatch):
    session = tmp_path / "session.json"
    monkeypatch.setattr(crash, "SESSION", session)
    monkeypatch.setattr(selfguard, "SESSION", session)
    crash._write_session()
    assert selfguard.abnormal_exit(os.getpid())
    crash.mark_clean_exit()
    assert not selfguard.abnormal_exit(os.getpid())
    # Даже если служба оставит свою запись, она не является сеансом GUI.
    session.write_text(json.dumps({"pid": os.getpid(), "role": "service", "phase": "running"}))
    assert not selfguard.abnormal_exit(os.getpid())


def test_clean_marker_survives_failed_unlink(tmp_path, monkeypatch):
    session = tmp_path / "session.json"
    monkeypatch.setattr(crash, "SESSION", session)
    monkeypatch.setattr(selfguard, "SESSION", session)
    crash._write_session()
    original = Path.unlink
    def unlink(path, *args, **kwargs):
        if path == session:
            raise PermissionError("fixture")
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, "unlink", unlink)
    crash.mark_clean_exit()
    assert json.loads(session.read_text())["phase"] == "clean"
    assert not selfguard.abnormal_exit(os.getpid())
