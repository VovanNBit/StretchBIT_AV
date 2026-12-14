import hashlib
import json
import zipfile

import pytest

from bench.native_artifacts import (
    INDEX, apply_retention, compact, exists, read_bytes, register_root, sha256_file, size, write_bytes,
)


def test_dedup_zip_roundtrip_and_plain_summary(tmp_path):
    register_root(tmp_path)
    raw = b'{"value":"' + b"x" * 100000 + b'"}'
    first, second = tmp_path / "a/model.json", tmp_path / "b/model.json"
    write_bytes(first, raw)
    write_bytes(second, raw)
    summary = tmp_path / "summary.json"
    summary.write_bytes(raw)
    assert first.is_file() and not second.exists()
    assert read_bytes(second) == raw
    result = compact(tmp_path)
    assert result["raw_bytes_removed"] == len(raw)
    assert summary.read_bytes() == raw
    assert not first.exists() and not second.exists()
    for path in (first, second):
        assert exists(path) and size(path) == len(raw)
        assert read_bytes(path) == raw
        assert sha256_file(path) == hashlib.sha256(raw).hexdigest()
    archive = next(tmp_path.glob("artifacts-*.zip"))
    with zipfile.ZipFile(archive) as z:
        assert len(z.infolist()) == 1
        assert z.infolist()[0].compress_type == zipfile.ZIP_DEFLATED
    assert compact(tmp_path)["raw_bytes_removed"] == 0


def test_immutable_and_size_guard(tmp_path):
    path = tmp_path / "model.json"
    write_bytes(path, b"old")
    with pytest.raises(ValueError, match="immutable"):
        write_bytes(path, b"new")
    with pytest.raises(ValueError, match="size"):
        read_bytes(path, maximum=2)
    assert read_bytes(path) == b"old"


def test_failed_archive_keeps_originals(tmp_path, monkeypatch):
    path = tmp_path / "model.json"
    path.write_bytes(b"payload" * 10000)
    monkeypatch.setattr(zipfile.ZipFile, "testzip", lambda self: "bad")
    with pytest.raises(ValueError, match="CRC"):
        compact(tmp_path)
    assert path.read_bytes() == b"payload" * 10000
    assert not list(tmp_path.glob("artifacts-*.zip"))


def test_sha_corruption_is_detected_without_extracting(tmp_path):
    raw = b"x" * 100000
    path = tmp_path / "model.json"
    write_bytes(path, raw)
    compact(tmp_path)
    index = json.loads((tmp_path / INDEX).read_text())
    digest, entry = next(iter(index["objects"].items()))
    with zipfile.ZipFile(tmp_path / entry["zip"], "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr(digest, b"y" * len(raw))  # Valid CRC, invalid SHA.
    with pytest.raises(ValueError, match="SHA-256"):
        read_bytes(path)
    assert not path.exists()


@pytest.mark.parametrize("target", ["../outside.zip", "C:/outside.zip", r"..\outside.zip"])
def test_index_cannot_escape_root(tmp_path, target):
    register_root(tmp_path)
    digest = "a" * 64
    (tmp_path / INDEX).write_text(json.dumps({
        "schema": "native-artifacts-v1", "paths": {"model.json": digest},
        "objects": {digest: {"size": 1, "zip": target}},
    }))
    with pytest.raises(ValueError, match="Unsafe"):
        read_bytes(tmp_path / "model.json")


def test_plain_bounded_read_and_tampered_alias(tmp_path):
    plain = tmp_path / "model.json"
    plain.write_bytes(b"123")
    with pytest.raises(ValueError, match="size limit"):
        read_bytes(plain, maximum=2)
    register_root(tmp_path)
    write_bytes(tmp_path / "other/model.json", b"123")
    write_bytes(plain, b"123")
    plain.write_bytes(b"456")
    with pytest.raises(ValueError, match="changed"):
        read_bytes(plain)


def test_member_size_guard(tmp_path):
    path = tmp_path / "model.json"
    write_bytes(path, b"x" * 100000)
    compact(tmp_path)
    index = json.loads((tmp_path / INDEX).read_text())
    digest, entry = next(iter(index["objects"].items()))
    with zipfile.ZipFile(tmp_path / entry["zip"], "w") as z:
        z.writestr(digest, b"x" * 200000)
    with pytest.raises(ValueError, match="member"):
        read_bytes(path)


def test_only_bulk_snapshots_are_compressed(tmp_path):
    for name in ("summary.json", "build.json", "case.json", "metrics.json", "README.md"):
        (tmp_path / name).write_bytes(b"x" * 100000)
    snapshot = tmp_path / "0001-pdgx.stdout"
    snapshot.write_bytes(b"<xml>" * 20000)
    compact(tmp_path)
    assert not snapshot.exists() and read_bytes(snapshot) == b"<xml>" * 20000
    assert all((tmp_path / n).exists() for n in
               ("summary.json", "build.json", "case.json", "metrics.json", "README.md"))


def test_json_transport_keeps_utf8_contract(tmp_path):
    from bench.native_build import load_json
    payload = {"text": "данные" * 10000}
    path = tmp_path / "model.json"
    write_bytes(path, json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    compact(tmp_path)
    assert load_json(path) == payload
    path = tmp_path / "summary.json"
    path.write_bytes(json.dumps(payload).encode("utf-16"))
    with pytest.raises(UnicodeDecodeError):
        load_json(path)


def test_concurrent_writer_fails_closed_and_existing_file_is_not_overwritten(tmp_path):
    register_root(tmp_path)
    lock = tmp_path / (INDEX + ".lock")
    lock.write_bytes(b"other writer")
    with pytest.raises(FileExistsError):
        write_bytes(tmp_path / "model.json", b"x")
    lock.unlink()
    plain = tmp_path / "model.json"
    plain.write_bytes(b"user data")
    with pytest.raises(FileExistsError):
        write_bytes(plain, b"new")
    assert plain.read_bytes() == b"user data"


@pytest.mark.parametrize("unique", [False, True])
def test_authorized_retention_validates_before_deletion(tmp_path, unique):
    raw = b"old model" * 10000
    for folder in ("keeper", "duplicate"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "model.json").write_bytes(raw)
    archive = tmp_path / "legacy.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("keeper/model.json", b"unique" if unique else raw)
        z.writestr("duplicate/model.json", raw)
    plan = {
        "model_duplicate_groups": [{"sha256": hashlib.sha256(raw).hexdigest(),
            "bytes_each": len(raw), "keep": "keeper/model.json", "candidates": ["duplicate/model.json"]}],
        "archive_candidate": {"path": "legacy.zip", "bytes": archive.stat().st_size,
                              "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(), "members": 2},
    }
    if unique:
        with pytest.raises(ValueError, match="Unique"):
            apply_retention(tmp_path, plan)
        assert archive.exists() and (tmp_path / "duplicate/model.json").exists()
    else:
        assert apply_retention(tmp_path, plan)["duplicate_models_removed"] == 1
        assert not archive.exists() and not (tmp_path / "duplicate/model.json").exists()
        assert read_bytes(tmp_path / "duplicate/model.json") == raw
        compact(tmp_path)
        assert read_bytes(tmp_path / "duplicate/model.json") == raw
