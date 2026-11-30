"""Четыре миграции: mock ОС и нативные операции только над своими temp-фикстурами."""
import copy
import os
from contextlib import contextmanager

import pytest

from service import scopedfs as fs, toolbroker, toollegacy, toolops, toolusb, toolvss, toolwalk, winapi
from service.toolpermissions import NeedAdmin


def owner():
    return winapi.current_sid(), 2, os.getpid()


def task(action, *, admin=False, **request):
    return toolbroker.Job(owner(), action, admin=admin, request=request)


@pytest.fixture
def scoped(tmp_path):
    if os.name != "nt":
        pytest.skip("Windows handles")
    operations = toolops.Operations()
    with fs.owned(fs.open_directory(tmp_path)) as handle:
        ref = operations.run(task("scope.directory", handle=handle))["ref"]
    selected = operations.catalog.get(owner(), "scope", ref).value
    try:
        yield operations, ref, selected, tmp_path
    finally:
        operations.scopes.close()


def test_scope_is_owned_typed_bounded_and_closed(scoped, monkeypatch):
    operations, ref, selected, path = scoped
    with pytest.raises(PermissionError):
        operations.catalog.get(("S-1-5-21-1-2-3-1001", 3, 1), "scope", ref)
    with pytest.raises(PermissionError), operations.scopes.borrow(owner(), "vss-source", selected["lease"]):
        pytest.fail("Wrong type")
    operations.run(task("scope.release", ref=ref))
    with pytest.raises(PermissionError), operations.scopes.borrow(owner(), "directory", selected["lease"]):
        pytest.fail("Released handle")
    operations.scopes.close()
    with fs.owned(fs.open_directory(path)) as handle, pytest.raises(OSError):
        operations.scopes.issue(owner(), "directory", fs.duplicate(handle))


def test_directory_walk_needs_no_uac_and_scans_only_anchored_subtree(scoped, monkeypatch):
    operations, ref, selected, path = scoped
    folder = path / "denied"
    folder.mkdir()
    (folder / "sample.exe").write_bytes(b"own sample")
    (path / "outside.exe").write_bytes(b"not selected")
    from service import toolscanfiles
    calls = []
    monkeypatch.setattr(toolscanfiles, "analyze", lambda data, target:
                        calls.append(target.name) or {"reason": "hash match"})
    plan = operations.run(task("files.walk_plan", targets=[
        {"ref": ref, "parts": ["denied"], "recursive": True, "limit": None}]))["ref"]
    assert not calls
    result = operations.run(task("files.walk", ref=plan))
    assert calls == ["sample.exe"] and result["checked"] == 1 and result["resolved"] == 1
    assert result["findings"][0]["path"] == str(folder / "sample.exe")
    with pytest.raises(PermissionError):
        operations.run(task("files.walk", ref=plan))


def test_walk_reports_caps_and_cancellation_not_success(scoped, monkeypatch):
    operations, ref, selected, path = scoped
    (path / "one.exe").write_bytes(b"sample")
    monkeypatch.setattr(toolwalk, "MAX_FILES", 0)
    plan = operations.run(task("files.walk_plan", targets=[
        {"ref": ref, "parts": [], "recursive": True, "limit": None}]))["ref"]
    result = operations.run(task("files.walk", ref=plan, admin=True))
    assert result["incomplete"] and result["checked"] == 0


@pytest.mark.parametrize("args", [
    {"action": "files.walk_plan", "targets": [{"ref": "a" * 64, "parts": [".."],
       "recursive": True, "limit": None}]},
    {"action": "files.walk_plan", "targets": [{"ref": "a" * 64, "parts": ["C:\\Windows"],
       "recursive": True, "limit": None}]},
    {"action": "usb.request_plan", "ref": "a" * 64, "targets": [
        {"parts": ["..", "Windows"], "action": "quarantine", "directory": False}]},
    {"action": "usb.request_plan", "ref": "a" * 64, "targets": [
        {"parts": ["sample.exe"], "action": "run", "directory": False}]},
    {"action": "vss.plan", "targets": [{"ref": "a" * 64, "handle": True}]},
    {"action": "vss.restore", "ref": "a" * 64, "device": r"\\?\GLOBALROOT\Device\Harddisk0"},
    {"action": "journal.legacy_plan", "ids": ["1" * 32], "handle": -1},
    {"action": "journal.legacy_undo", "ref": "a" * 64, "op": "run", "data": {}},
])
def test_new_routes_reject_escape_commands_and_raw_devices(args):
    with pytest.raises(ValueError):
        toolbroker.validate(args)


@pytest.fixture
def usb(scoped, monkeypatch):
    operations, ref, selected, path = scoped
    @contextmanager
    def root(ops, who, value):
        with ops.scopes.borrow(who, "directory", value["lease"]) as original, \
                fs.owned(fs.reopen(original, 1, directory=True)) as handle:
            yield handle
    monkeypatch.setattr(toolusb, "root_handle", root)
    @contextmanager
    def saved(identity):
        with root(operations, owner(), selected) as handle:
            assert fs.identity(handle) == identity
            yield handle
    monkeypatch.setattr(toolusb, "saved_root", saved)
    from recovery import journal
    records = []
    monkeypatch.setattr(journal, "log_action", lambda title, op, data: records.append(copy.deepcopy(data)))
    return operations, ref, selected, path, records


def test_usb_scan_needs_no_uac_and_does_not_change_files(usb):
    operations, ref, selected, path, records = usb
    document = path / "ordinary.txt"
    document.write_bytes(b"personal document")
    plan = operations.catalog.issue(owner(), "usb-root", {"root": selected})
    result = operations.run(task("usb.scan", ref=plan))
    assert result["root"] == str(path)
    assert not records and document.read_bytes() == b"personal document"
    with pytest.raises(PermissionError):
        operations.run(task("usb.scan", ref=plan))


def test_usb_repairs_only_freshly_discovered_objects_without_overwriting_and_has_undo(usb):
    operations, ref, selected, path, records = usb
    hidden = path / "\u00a0"
    hidden.mkdir()
    (hidden / "document.txt").write_bytes(b"personal document")
    (path / "document.txt").write_bytes(b"foreign file")
    plan = operations.run(task("usb.request_plan", ref=ref, targets=[
        {"parts": ["\u00a0"], "action": "restore_folder", "directory": True}]))["ref"]
    assert (hidden / "document.txt").exists()
    result = operations.run(task("usb.repair", ref=plan))
    assert result["done"] == 1 and not result["errors"]
    assert (path / "document.txt").read_bytes() == b"foreign file"
    assert (path / "document (2).txt").read_bytes() == b"personal document"
    for row in reversed(records):
        toolusb.undo(row)
    assert (hidden / "document.txt").read_bytes() == b"personal document"
    assert (path / "document.txt").read_bytes() == b"foreign file"


def test_usb_arbitrary_document_cannot_be_quarantined_by_claiming_a_finding(usb):
    operations, ref, selected, path, records = usb
    document = path / "ordinary.txt"
    document.write_bytes(b"not a USB finding")
    plan = operations.run(task("usb.request_plan", ref=ref, targets=[
        {"parts": ["ordinary.txt"], "action": "quarantine", "directory": False}]))["ref"]
    with pytest.raises(ValueError):
        operations.run(task("usb.repair", ref=plan))
    assert document.read_bytes() == b"not a USB finding" and not records


def test_usb_changed_object_is_refused_before_changes(usb):
    operations, ref, selected, path, records = usb
    script = path / "sample.vbs"
    script.write_bytes(b"first")
    plan = operations.run(task("usb.request_plan", ref=ref, targets=[
        {"parts": ["sample.vbs"], "action": "quarantine", "directory": False}]))["ref"]
    script.write_bytes(b"different content")
    with pytest.raises(ValueError):
        operations.run(task("usb.repair", ref=plan))
    assert script.read_bytes() == b"different content" and not records


def test_usb_vaccine_never_replaces_existing_file(usb):
    operations, ref, selected, path, records = usb
    (path / "autorun.inf").write_bytes(b"foreign")
    key = operations.catalog.issue(owner(), "usb-repair",
                                   {"root": selected, "items": [{"action": "vaccinate"}]})
    result = operations.run(task("usb.repair", ref=key))
    assert result["errors"] and (path / "autorun.inf").read_bytes() == b"foreign"


@pytest.fixture
def vss(scoped, monkeypatch):
    operations, ref, selected, path = scoped
    monkeypatch.setattr(toolvss, "profile_path", lambda sid: path)
    monkeypatch.setattr(toolops, "_trusted_path", lambda *args, **kwargs: None)
    from recovery import journal, shadow
    monkeypatch.setattr(shadow, "native_shadows", lambda **kwargs: ["mock snapshot"])
    monkeypatch.setattr(toolvss, "previous", lambda *args: (b"previous personal document", "fixture"))
    records = []
    monkeypatch.setattr(journal, "log_action", lambda title, op, data: records.append(copy.deepcopy(data)))
    return operations, ref, selected, path, records


def vss_plan(operations, ref, path):
    with fs.owned(winapi.open_file(str(path), 0x20080, 7, winapi.OPEN_EXISTING)) as source:
        return operations.run(task("vss.plan", targets=[{"ref": ref, "handle": source}]))["ref"]


def test_vss_copies_through_native_handles_preserves_source_owner_and_supports_guarded_undo(vss):
    operations, ref, selected, path, records = vss
    source = path / "document.txt"
    source.write_bytes(b"encrypted original")
    plan = vss_plan(operations, ref, source)
    with pytest.raises(NeedAdmin):
        operations.run(task("vss.restore", ref=plan))
    assert source.read_bytes() == b"encrypted original"
    result = operations.run(task("vss.restore", ref=plan, admin=True))
    assert result["done"] == [str(source)] and not result["errors"]
    assert source.read_bytes() == b"previous personal document"
    with fs.owned(winapi.open_file(str(source), 0x20080, 7, winapi.OPEN_EXISTING)) as handle:
        assert winapi.handle_owner_sid(handle) == owner()[0]
    assert len(list(path.glob(".sbit-damaged-*.bak"))) == 1
    toolvss.undo(records[0])
    assert source.read_bytes() == b"encrypted original" and not list(path.glob(".sbit-damaged-*.bak"))


def test_vss_will_not_overwrite_new_or_edited_documents(vss):
    operations, ref, selected, path, records = vss
    source = path / "document.txt.locked"
    source.write_bytes(b"encrypted")
    target = path / "document.txt"
    target.write_bytes(b"foreign existing document")
    result = operations.run(task("vss.restore", ref=vss_plan(operations, ref, source), admin=True))
    assert result["errors"] and not result["done"]
    assert source.read_bytes() == b"encrypted" and target.read_bytes() == b"foreign existing document"
    target.unlink()  # Только собственная temp-фикстура.
    result = operations.run(task("vss.restore", ref=vss_plan(operations, ref, source), admin=True))
    assert result["done"]
    target.write_bytes(b"new user changes")
    with pytest.raises(ValueError):
        toolvss.undo(records[0])
    assert target.read_bytes() == b"new user changes" and source.read_bytes() == b"encrypted"


def test_vss_rejects_foreign_profile_and_non_document_paths(vss, monkeypatch):
    operations, ref, selected, path, records = vss
    source = path / "program.exe"
    source.write_bytes(b"not a document")
    with pytest.raises(PermissionError):
        vss_plan(operations, ref, source)
    monkeypatch.setattr(toolvss, "profile_path", lambda sid: path / "another-profile")
    source = path / "document.txt"
    source.write_bytes(b"own document")
    with pytest.raises(PermissionError):
        vss_plan(operations, ref, source)
    assert not records


def test_vss_can_restore_deleted_document_but_never_replace_one_that_appeared_later(vss):
    operations, ref, selected, path, records = vss
    plan = operations.run(task("vss.plan", targets=[{"ref": ref, "name": "deleted.txt"}]))["ref"]
    target = path / "deleted.txt"
    target.write_bytes(b"new unrelated document")
    result = operations.run(task("vss.restore", ref=plan, admin=True))
    assert result["errors"] and target.read_bytes() == b"new unrelated document" and not records
    target.unlink()  # Только собственная temp-фикстура.
    plan = operations.run(task("vss.plan", targets=[{"ref": ref, "name": "deleted.txt"}]))["ref"]
    result = operations.run(task("vss.restore", ref=plan, admin=True))
    assert result["done"] == [str(target)] and target.read_bytes() == b"previous personal document"
    toolvss.undo(records[0])
    assert not target.exists()


def test_vss_device_is_only_a_cim_snapshot_not_arbitrary_device():
    for path in (r"\\?\GLOBALROOT\Device\Harddisk0", r"\\server\share", r"C:\Windows",
                 r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\..\Windows"):
        with pytest.raises(PermissionError), toolvss.snapshot_root(path):
            pytest.fail("Unvalidated device was opened")


def test_old_privileged_undo_path_is_closed_before_any_profile_initialization():
    import bootstrap
    from service import elevate
    assert bootstrap.dispatch(["app.exe", "--undo", "1" * 32]) == 5
    assert elevate.run_undo(["app.exe", "--undo", "1" * 32]) == 5


def test_legacy_import_requires_signature_and_runs_one_owned_frozen_batch(scoped, monkeypatch):
    operations, ref, selected, path = scoped
    from recovery import journal
    row = {"id": "1" * 32, "op": "reg_restore", "title": "old signed operation",
           "data": {"hive": "HKLM"}, "undone": False, "mac": "verified"}
    original = path / "old.jsonl"
    import json
    original.write_text(json.dumps(row), encoding="utf-8")
    monkeypatch.setattr(journal, "read_all", lambda: [])
    monkeypatch.setattr(journal, "check", lambda value: "ok" if value.get("mac") == "verified" else "forged")
    calls = []
    monkeypatch.setattr(toollegacy, "prepare", lambda value: "unchanged")
    monkeypatch.setattr(toollegacy, "execute", lambda value: calls.append(value) or "restored")
    with fs.owned(winapi.open_file(str(original), fs.READ, 7, winapi.OPEN_EXISTING)) as handle:
        plan = operations.run(task("journal.legacy_plan", ids=[row["id"]], handle=handle))["ref"]
    with pytest.raises(NeedAdmin):
        operations.run(task("journal.legacy_undo", ref=plan))
    assert not calls
    result = operations.run(task("journal.legacy_undo", ref=plan, admin=True))
    assert result["local_undone"] == [row["id"]] and calls == [row]


def test_legacy_unsigned_unknown_and_changed_states_never_reach_a_handler(scoped, monkeypatch):
    operations, ref, selected, path = scoped
    from recovery import journal
    row = {"id": "1" * 32, "op": "arbitrary_command", "data": {}, "undone": False}
    monkeypatch.setattr(journal, "read_all", lambda: [copy.deepcopy(row)])
    monkeypatch.setattr(journal, "check", lambda value: "unsigned")
    with pytest.raises(PermissionError):
        operations.run(task("journal.legacy_plan", ids=[row["id"]]))
    with pytest.raises(PermissionError):
        toollegacy.prepare(row)
    row["op"], row["mac"] = "reg_restore", "signed"
    monkeypatch.setattr(journal, "check", lambda value: "ok")
    state = ["before"]
    monkeypatch.setattr(toollegacy, "prepare", lambda value: state[0])
    monkeypatch.setattr(toollegacy, "execute", lambda value: pytest.fail("Changed state"))
    plan = operations.run(task("journal.legacy_plan", ids=[row["id"]]))["ref"]
    state[0] = "changed"
    with pytest.raises(ValueError):
        operations.run(task("journal.legacy_undo", ref=plan, admin=True))


def test_legacy_personal_signature_is_verified_without_elevating_its_hkcu_undo(scoped, monkeypatch):
    operations, ref, selected, path = scoped
    from recovery import journal
    import json
    row = {"id": "2" * 32, "time": "fixture", "title": "personal", "op": "reg_restore",
           "data": {"hive": "HKCU"}, "undone": False, "mac": "verified"}
    original = path / "personal.jsonl"
    original.write_text(json.dumps(row), encoding="utf-8")
    monkeypatch.setattr(journal, "read_all", lambda: [])
    monkeypatch.setattr(journal, "check", lambda value: "ok" if value.get("mac") == "verified" else "forged")
    with fs.owned(winapi.open_file(str(original), fs.READ, 7, winapi.OPEN_EXISTING)) as handle:
        result = operations.run(task("journal.verify_local", ids=[row["id"]], handle=handle))
    assert result["verified"] == [{"id": row["id"], "digest": journal.record_digest(row)}]
    with pytest.raises(PermissionError):
        toollegacy.prepare(row)  # Никогда не переносить личный HKCU в SYSTEM.


def test_legacy_registry_adapter_rejects_arbitrary_keys_and_new_user_changes(monkeypatch):
    from recovery import policies, registry
    monkeypatch.setattr(toolops, "_machine_key", lambda path: None)
    monkeypatch.setattr(registry, "read_value", lambda *args: (False, None, None))
    row = {"op": "reg_restore", "data": {"hive": "HKLM", "path": policies.SYSTEM,
           "name": "DisableTaskMgr", "existed": True, "type": 4, "data": 1}}
    assert toollegacy.prepare(row)
    row["data"]["path"] = r"Software\Classes\CLSID\Untrusted"
    with pytest.raises(PermissionError):
        toollegacy.prepare(row)
    row["data"]["path"] = policies.SYSTEM
    monkeypatch.setattr(registry, "read_value", lambda *args: (True, 2, 4))
    with pytest.raises(ValueError):
        toollegacy.prepare(row)
