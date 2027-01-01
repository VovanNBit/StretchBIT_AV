"""Архивная поставка: только временные каталоги, без UAC, Program Files и настоящих задач."""
import base64
import ctypes
import hashlib
import json
import secrets
import subprocess
import sys
from contextlib import contextmanager, nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

import appinfo
import archive_runtime
import archive_setup
from dev_tools import build_release
import deployment
import ed25519
import programfiles

TEST_KEY = secrets.token_bytes(32)


@pytest.fixture(autouse=True)
def archive_trust(monkeypatch):
    monkeypatch.setattr(appinfo, "ARCHIVE_PUBLIC_KEY", ed25519.public_key(TEST_KEY).hex())


@pytest.fixture
def no_uac(monkeypatch):
    # Даже если проверка подписи сломается, отрицательные тесты не должны запросить UAC.
    win_dll = getattr(ctypes, "WinDLL", None)

    def without_shell(library, *args, **kwargs):
        if str(library).lower().removesuffix(".dll") == "shell32":
            pytest.fail("Реальный ShellExecute в тесте настройки архива")
        return win_dll(library, *args, **kwargs)

    monkeypatch.setattr(ctypes, "WinDLL", without_shell, raising=False)


def signed_manifest(folder, manifest, key=TEST_KEY):
    manifest["signature"] = ed25519.sign(key, deployment.manifest_message(manifest)).hex()
    (folder / deployment.MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


def package(folder, edition="release"):
    (folder / "app").mkdir(parents=True)
    contents = {"StretchBIT.exe": b"not-an-executable", "app/library.dll": b"fake-library",
                "app/install-mode.json": b'{"installed_with_service": false}',
                "app/edition.txt": edition.encode("ascii")}
    for name, data in contents.items():
        (folder / name).write_bytes(data)
    manifest = {"format": 2, "edition": edition, "version": appinfo.VERSION,
                "files": {name: hashlib.sha256(data).hexdigest() for name, data in contents.items()}}
    return signed_manifest(folder, manifest)


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    source = tmp_path / "Downloads" / "StretchBIT"
    data = package(source)
    pf = tmp_path / "Program Files"
    pf.mkdir()
    state = tmp_path / "ProgramData"
    state.mkdir()
    monkeypatch.setattr(deployment, "program_files", lambda: pf)
    monkeypatch.setattr(deployment, "package_root", lambda: source)
    monkeypatch.setattr("trustseal.protected_dir", lambda: state)
    monkeypatch.setattr("trustseal.ensure_root", lambda: state)
    monkeypatch.setattr("trustseal.is_admin", lambda: False)
    monkeypatch.setattr("winacl._problem", lambda *args: "")
    monkeypatch.setattr("winacl.admin_only", lambda *args: (True, ""))
    monkeypatch.setattr("privatefiles.protect_directory", lambda *args, **kwargs: None)
    monkeypatch.setattr(programfiles, "mkdir", lambda path: path.mkdir())
    monkeypatch.setattr(programfiles, "publish_acl", lambda path: None)
    @contextmanager
    def output(path):
        with path.open("xb") as stream:
            yield stream
    monkeypatch.setattr(programfiles, "output", output)
    monkeypatch.setattr(archive_runtime, "conflicting_service", lambda: False)
    registered = []
    monkeypatch.setattr(archive_runtime, "register_task",
                        lambda root, state: registered.append((root, state)))
    return SimpleNamespace(source=source, data=data, pf=pf, state=state, registered=registered)


def test_mode_defaults_false_and_true_is_not_a_truthy_string(tmp_path):
    assert not deployment.installed_with_service(tmp_path)
    (tmp_path / "app").mkdir()
    mode = tmp_path / "app" / deployment.MODE_FILE
    for value in (False, "true", 1, None):
        mode.write_text(json.dumps({"installed_with_service": value}), encoding="utf-8")
        assert not deployment.installed_with_service(tmp_path)
    mode.write_text('{"installed_with_service": true}', encoding="utf-8")
    assert deployment.installed_with_service(tmp_path)


@pytest.mark.parametrize("path", ["../secret", "/absolute", r"app\..\secret", "C:/Windows/file",
                                  "app/a:stream", "app//file", "app/./file", "app/nul.txt",
                                  "app/file.", "app/file ", "app/a?b"])
def test_manifest_cannot_target_outside_program_or_windows_devices(path):
    with pytest.raises(ValueError):
        deployment.relative_file(path)


def test_relocation_verifies_copy_keeps_source_and_unknown_files(sandbox):
    extra = sandbox.source / "important-user-document.txt"
    extra.write_text("keep", encoding="utf-8")
    target = archive_setup.provision(sandbox.source)
    assert target.parent == sandbox.pf
    assert deployment.ready(target)
    assert not deployment.installed_with_service(target)
    assert (target / "StretchBIT.exe").read_bytes() == b"not-an-executable"
    assert (sandbox.source / "StretchBIT.exe").exists()  # ещё исполняющийся оригинал не удалялся
    assert extra.read_text(encoding="utf-8") == "keep"
    assert not (target / extra.name).exists()
    assert sandbox.registered[0][0] == target
    config = json.loads((sandbox.registered[0][1] / "config.json").read_text(encoding="utf-8"))
    assert config["launcher_allowed"] is True
    assert not (sandbox.source / "settings.ini").exists()


def test_modified_package_never_registers_system_task(sandbox):
    (sandbox.source / "app" / "library.dll").write_bytes(b"modified")
    with pytest.raises(ValueError, match="изменён"):
        archive_setup.provision(sandbox.source)
    assert not sandbox.registered
    assert not deployment.archive_target(sandbox.data, sandbox.source).exists()
    assert (sandbox.source / "StretchBIT.exe").exists()


@pytest.mark.parametrize("change", [
    "unsigned", "wrong-key", "missing-key", "signature", "version", "edition", "extra",
    "duplicate-field", "duplicate-path", "rehash", "legacy", "root-only",
])
def test_untrusted_manifest_stops_before_prompt_or_uac(sandbox, monkeypatch, change):
    source, data = sandbox.source, sandbox.data
    path = source / deployment.MANIFEST
    # Даже заведомо исправная копия прежнего расположения не даёт права на установку.
    (source / "archive-files.json").write_bytes(path.read_bytes())
    if change == "unsigned":
        del data["signature"]
    elif change == "wrong-key":
        signed_manifest(source, data, secrets.token_bytes(32))
    elif change == "missing-key":
        monkeypatch.setattr(appinfo, "ARCHIVE_PUBLIC_KEY", "")
    elif change == "signature":
        data["signature"] = "00" * 64
    elif change == "version":
        data["version"] = "0.0.0"
    elif change == "edition":
        data["edition"] = "test"
        data["files"]["app/edition.txt"] = hashlib.sha256(b"test").hexdigest()
    elif change == "extra":
        data["public_key"] = appinfo.ARCHIVE_PUBLIC_KEY
    elif change == "rehash":
        (source / "app/library.dll").write_bytes(b"changed")
        data["files"]["app/library.dll"] = hashlib.sha256(b"changed").hexdigest()
    elif change == "legacy":
        data["format"] = 1
        del data["signature"]
    raw = json.dumps(data)
    if change == "duplicate-field":
        raw = '{"format":2,' + raw[1:]
    if change == "duplicate-path":
        raw = raw.replace('"files": {', '"files": {"StretchBIT.exe": "bad", ')
    if change == "root-only":
        path.unlink()
    else:
        path.write_text(raw, encoding="utf-8")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(archive_setup, "_start_provisioner", lambda *args: pytest.fail("Запрошен UAC"))
    messages = []
    monkeypatch.setattr(archive_setup, "_message", lambda text, flags: messages.append(flags))
    assert archive_setup.ensure(["app"]) == 1
    assert messages == [0x10] and not sandbox.registered and not list(sandbox.pf.iterdir())
    assert (source / "StretchBIT.exe").exists()


def test_manifest_change_invalidates_ready_and_blocks_finalize_and_cleanup(sandbox):
    target = archive_setup.provision(sandbox.source)
    sandbox.registered.clear()
    other_key = secrets.token_bytes(32)
    altered = signed_manifest(target, sandbox.data, other_key)
    # Пересчитанный маркер готовности не заменяет подпись.
    ready = target / deployment.READY_FILE
    marker = json.loads(ready.read_bytes())
    marker["manifest"] = deployment.manifest_id(altered)
    ready.write_text(json.dumps(marker))
    assert not deployment.ready(target)
    with pytest.raises(ValueError, match="Подпись"):
        archive_setup.finalize(target)
    with pytest.raises(ValueError, match="Подпись"):
        archive_setup.cleanup_source(sandbox.source, target)
    assert not sandbox.registered and (sandbox.source / "StretchBIT.exe").exists()


@pytest.mark.parametrize("legacy", [False, True])
def test_unfinished_older_copy_only_selects_a_separate_target(sandbox, legacy):
    target = deployment.archive_base(sandbox.data)
    old = package(target)
    if legacy:
        (target / deployment.MANIFEST).unlink()
        old["format"] = 1
        del old["signature"]
        old["files"]["release.json"] = hashlib.sha256(b"legacy").hexdigest()
        (target / "archive-files.json").write_text(json.dumps(old))
    else:
        signed_manifest(target, old, secrets.token_bytes(32))
    with pytest.raises((ValueError, OSError)):
        deployment.read_manifest(target)
    assert not deployment.ready(target)
    retried = archive_setup.provision(sandbox.source)
    assert retried.name == target.name + "-retry"
    assert deployment.ready(retried) and sandbox.registered[0][0] == retried
    assert not (target / deployment.READY_FILE).exists()


def test_unknown_destination_is_never_overwritten(sandbox):
    target = deployment.archive_target(sandbox.data, sandbox.source)
    target.mkdir()
    keep = target / "unknown.txt"
    keep.write_bytes(b"keep")
    with pytest.raises((OSError, ValueError)):
        archive_setup.provision(sandbox.source)
    assert keep.read_bytes() == b"keep" and not sandbox.registered


def test_existing_service_conflict_does_not_move_or_stop_anything(sandbox, monkeypatch):
    monkeypatch.setattr(archive_runtime, "conflicting_service", lambda: True)
    with pytest.raises(RuntimeError, match="две защиты"):
        archive_setup.provision(sandbox.source)
    assert not sandbox.registered and list(sandbox.pf.iterdir()) == []


def test_failed_task_registration_leaves_no_ready_flag_and_can_retry(sandbox, monkeypatch):
    def fail(*args):
        raise OSError("scheduler")
    monkeypatch.setattr(archive_runtime, "register_task", fail)
    with pytest.raises(OSError):
        archive_setup.provision(sandbox.source)
    target = deployment.archive_target(sandbox.data, sandbox.source)
    assert target.exists() and not deployment.ready(target)
    monkeypatch.setattr(archive_runtime, "register_task", lambda *args: None)
    assert archive_setup.provision(sandbox.source) == target and deployment.ready(target)


def test_cleanup_removes_only_unchanged_manifest_files(sandbox):
    target = archive_setup.provision(sandbox.source)
    changed = sandbox.source / "app" / "library.dll"
    changed.write_bytes(b"changed-by-user")
    unknown = sandbox.source / "notes.txt"
    unknown.write_bytes(b"keep")
    shortcut = sandbox.source / "StretchBIT - Program Files.lnk"
    shortcut.write_bytes(b"fake-shortcut")
    archive_setup.cleanup_source(sandbox.source, target)
    assert not (sandbox.source / "StretchBIT.exe").exists()
    assert changed.read_bytes() == b"changed-by-user"
    assert unknown.read_bytes() == b"keep" and shortcut.exists()
    assert (target / "StretchBIT.exe").exists()


def test_cleanup_is_never_run_as_administrator(sandbox, monkeypatch):
    target = archive_setup.provision(sandbox.source)
    monkeypatch.setattr("trustseal.is_admin", lambda: True)
    archive_setup.cleanup_source(sandbox.source, target)
    assert (sandbox.source / "StretchBIT.exe").exists()


def test_hardlinks_are_rejected_before_any_system_task(sandbox):
    link = sandbox.source / "another-library.dll"
    link.hardlink_to(sandbox.source / "app" / "library.dll")
    with pytest.raises(OSError):
        archive_setup.provision(sandbox.source)
    assert not sandbox.registered


def test_task_is_system_not_highest_available_user(sandbox):
    target = deployment.archive_target(sandbox.data, sandbox.source)
    xml = archive_runtime.task_xml(target)
    assert archive_runtime.task_matches(xml, target)
    assert not archive_runtime.task_matches(xml.replace("S-1-5-18", "user"), target)
    assert not archive_runtime.task_matches(xml.replace("--archive-host", "--service"), target)
    assert "O:BAG:BAD:P" in xml and "<BootTrigger>" in xml
    assert "<LogonType>" not in xml  # ServiceAccount не входит в схему XML планировщика
    assert "<UserId>S-1-5-18</UserId>" in xml
    assert "IgnoreNew" in xml


@pytest.mark.parametrize("action,code,stderr,stdout,expected", [
    ("/Create", 1, "Неверный XML".encode(), b"", "Неверный XML"),
    ("/Run", 5, b"", b"Access denied", "Access denied"),
    ("/Create", 87, b"", b"", "87"),
])
def test_task_failure_uses_child_error(tmp_path, monkeypatch, action, code, stderr, stdout, expected):
    import syscmd
    calls = []

    def command(args, **kwargs):
        calls.append(args[1])
        return subprocess.CompletedProcess(args, code if args[1] == action else 0, stdout, stderr)

    monkeypatch.setattr(syscmd, "system_exe", lambda name: name)
    monkeypatch.setattr(subprocess, "run", command)
    monkeypatch.setattr(programfiles, "write_new", lambda path, data: path.write_bytes(data))
    with pytest.raises(OSError) as error:
        archive_runtime.register_task(tmp_path, tmp_path)
    assert f"schtasks.exe: {code}" in str(error.value) and expected in str(error.value)
    assert "WinError 0" not in str(error.value)
    assert calls == (["/Create"] if action == "/Create" else ["/Create", "/Run"])


@pytest.mark.parametrize("edition", ["test", "release"])
def test_rebuilt_archive_keeps_incomplete_copy_and_its_state(sandbox, edition):
    sandbox.data["edition"] = edition
    (sandbox.source / "app/edition.txt").write_bytes(edition.encode())
    sandbox.data["files"]["app/edition.txt"] = hashlib.sha256(edition.encode()).hexdigest()
    target = deployment.archive_base(sandbox.data)
    prior = package(target, edition)
    state = archive_runtime.data_dir(target)
    state.mkdir(parents=True)
    (state / "archive-owner.json").write_text("previous")
    (sandbox.source / "StretchBIT.exe").write_bytes(b"new-package")
    sandbox.data["files"]["StretchBIT.exe"] = hashlib.sha256(b"new-package").hexdigest()
    signed_manifest(sandbox.source, sandbox.data)
    corrected = archive_setup.provision(sandbox.source)
    assert corrected == target.with_name(target.name + "-retry")
    assert deployment.ready(corrected) and deployment.read_manifest(target) == prior
    assert (state / "archive-owner.json").read_text() == "previous"
    assert deployment.task_name(target) != deployment.task_name(corrected)
    assert (target / "StretchBIT.exe").read_bytes() == b"not-an-executable"
    assert deployment.archive_target(sandbox.data, sandbox.source) == corrected


def test_ready_marker_prevents_second_archive_after_rebuild(sandbox):
    target = archive_setup.provision(sandbox.source)
    changed = dict(sandbox.data, files={**sandbox.data["files"], "StretchBIT.exe": "0" * 64})
    assert deployment.archive_target(changed, sandbox.source) == target
    (target / deployment.READY_FILE).write_text("invalid")
    assert deployment.archive_target(changed, sandbox.source) == target


def test_archive_host_requires_system_and_prepared_copy(monkeypatch):
    monkeypatch.setattr("service.winapi.current_sid", lambda: "S-1-5-21-1")
    assert archive_runtime.main(["app", "--archive-host"]) == 5


def test_archive_pipe_cannot_be_impersonated_by_user_process(monkeypatch):
    from service import client, winapi
    closed = []
    kernel = SimpleNamespace(CreateFileW=lambda *args: 123, SetNamedPipeHandleState=lambda *args: True)
    monkeypatch.setattr(winapi, "k32", lambda: kernel)
    monkeypatch.setattr(winapi, "server_pid", lambda handle: 200)
    monkeypatch.setattr(winapi, "handle_owner_sid", lambda handle: "S-1-5-21-1")
    monkeypatch.setattr(winapi, "close", closed.append)
    connection = client.ServiceClient(r"\\.\pipe\sbit-archive-test", verify_server=lambda pid: True)
    with pytest.raises(client.ServiceUnavailable, match="SYSTEM"):
        connection._open()
    assert closed == [123]


def test_ready_metadata_alone_does_not_allow_system_client_connection(sandbox, monkeypatch):
    from service import client, winapi
    monkeypatch.setattr(client.sys, "frozen", True, raising=False)
    monkeypatch.setattr(winapi, "available", lambda: True)
    assert client.connect() is None


def test_cancelled_uac_does_not_move_files_or_launch_admin_gui(sandbox, monkeypatch):
    monkeypatch.setattr(archive_setup.sys, "frozen", True, raising=False)
    monkeypatch.setattr(archive_setup, "_message", lambda *args: 6)
    monkeypatch.setattr(archive_setup, "_start_provisioner", lambda *args: None)
    import archive_user
    monkeypatch.setattr(archive_user, "verify_setup", lambda *_: None)
    monkeypatch.setattr(archive_user, "defaults", lambda *_: 6)
    monkeypatch.setattr(archive_user.windows, "exclusive", lambda *_: nullcontext())
    monkeypatch.setattr(archive_user.windows, "probe_event", lambda *_: nullcontext())
    assert archive_setup.ensure(["app", "--zip-wizard"]) == 1
    assert list(sandbox.pf.iterdir()) == [] and (sandbox.source / "StretchBIT.exe").exists()


def test_prepared_archive_gui_rejects_elevated_user_before_profile_initialization(sandbox, monkeypatch):
    target = archive_setup.provision(sandbox.source)
    monkeypatch.setattr(archive_setup.sys, "frozen", True, raising=False)
    monkeypatch.setattr(deployment, "package_root", lambda: target)
    monkeypatch.setattr("trustseal.is_admin", lambda: True)
    messages = []
    monkeypatch.setattr(archive_setup, "_message", lambda text, *args: messages.append(text))
    assert archive_setup.ensure(["app"]) == 1
    assert "обычным запуском" in messages[0]


def test_prepared_archive_relaunches_from_original_parent_without_runas(sandbox, monkeypatch):
    target = archive_setup.provision(sandbox.source)
    monkeypatch.setattr(archive_setup.sys, "frozen", True, raising=False)
    monkeypatch.setattr(deployment, "package_root", lambda: target)
    monkeypatch.setattr(archive_setup, "_start_provisioner", lambda *args: pytest.fail("Уже настроено"))
    monkeypatch.setattr(archive_setup.subprocess, "Popen", lambda *a, **k: pytest.fail("Второе окно"))
    assert archive_setup.ensure(["app"]) is None



def test_archive_server_requires_system_even_with_matching_image(monkeypatch):
    from service import winapi
    monkeypatch.setattr(winapi, "process_image", lambda pid: archive_runtime.sys.executable)
    monkeypatch.setattr(winapi, "process_sid", lambda pid: "S-1-5-21-111-222-333-1001")
    assert not archive_runtime.server_check(123)
    monkeypatch.setattr(winapi, "process_sid", lambda pid: "S-1-5-18")
    assert archive_runtime.server_check(123)


def test_archive_metadata_is_not_created_in_installer_source(tmp_path, monkeypatch):
    root = tmp_path / "project"
    (root / "docs").mkdir(parents=True)
    for name in ("EULA.txt", "PRIVACY.txt"):
        (root / "docs" / name).write_text("legal", encoding="utf-8")
    (root / "LICENSE").write_text("MIT", encoding="utf-8")
    folder = root / "dist" / "StretchBIT"
    package(folder)
    monkeypatch.setattr(build_release, "ROOT", root)
    monkeypatch.setattr(build_release.Scanner, "_pyinstaller", lambda self, path: None)
    build_release.prepare_archive(folder, archive_key=TEST_KEY)
    assert not deployment.installed_with_service(folder)
    assert deployment.read_manifest(folder)["files"]["StretchBIT.exe"]


def test_archive_is_zip_without_rar_dependency(tmp_path, monkeypatch):
    root = tmp_path / "project"
    (root / "docs").mkdir(parents=True)
    for name in ("EULA.txt", "PRIVACY.txt"):
        (root / "docs" / name).write_text("legal", encoding="utf-8")
    (root / "LICENSE").write_text("MIT", encoding="utf-8")
    folder = root / "dist" / "StretchBIT"
    package(folder)
    monkeypatch.setattr(build_release, "ROOT", root)
    monkeypatch.setattr(build_release.Scanner, "_pyinstaller", lambda self, path: None)
    result = build_release.make_zip(folder, archive_key=TEST_KEY)
    assert result.suffix == ".zip" and result.is_file()
    import zipfile
    with zipfile.ZipFile(result) as z:
        prefix = "StretchBIT/"
        setup = z.read(prefix + "StretchBIT-Setup.exe")
        assert setup.startswith(b"MZ") and len(setup) < 1024 * 1024
        assert deployment.read_manifest(folder)["setup"] == hashlib.sha256(setup).hexdigest()
        assert z.read(prefix + "package/StretchBIT.exe") == b"not-an-executable"
        assert prefix + "StretchBIT.exe" not in z.namelist()
    assert not hasattr(build_release, "make_rar")


def stage_package(sandbox):
    script = Path(archive_setup.__file__).with_name("archive_stage.ps1").read_bytes()
    (sandbox.source / "app" / "archive_stage.ps1").write_bytes(script)
    sandbox.data["files"]["app/archive_stage.ps1"] = hashlib.sha256(script).hexdigest()
    signed_manifest(sandbox.source, sandbox.data)


def test_staging_integrity_is_checked_before_any_uac(sandbox, no_uac):
    stage_package(sandbox)
    (sandbox.source / "app" / "archive_stage.ps1").write_bytes(b"untrusted")
    with pytest.raises(ValueError, match="Сценарий"):
        archive_setup._start_provisioner(sandbox.source, sandbox.data)


def test_manifest_is_pinned_before_staging(sandbox, no_uac):
    stage_package(sandbox)
    (sandbox.source / deployment.MANIFEST).write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="Список"):
        archive_setup._start_provisioner(sandbox.source, sandbox.data)


def test_staging_rechecks_signed_bytes_even_if_caller_data_matches(sandbox, no_uac):
    stage_package(sandbox)
    signed_manifest(sandbox.source, sandbox.data, secrets.token_bytes(32))
    with pytest.raises(ValueError, match="подпись"):
        archive_setup._start_provisioner(sandbox.source, sandbox.data)


@pytest.mark.parametrize("name", ["app/release.json", "app/edition.txt", "app/install-mode.json"])
def test_changed_metadata_rejected_before_uac(sandbox, name, no_uac):
    sandbox.data["files"]["app/release.json"] = hashlib.sha256(b"passport").hexdigest()
    (sandbox.source / "app/release.json").write_bytes(b"passport")
    stage_package(sandbox)
    (sandbox.source / name).write_bytes(b"changed")
    with pytest.raises(ValueError, match="Файл архива изменён"):
        archive_setup._start_provisioner(sandbox.source, sandbox.data)


def test_staging_uses_system_powershell_encoded_text_and_safe_cwd(sandbox, monkeypatch):
    from service import elevate
    stage_package(sandbox)
    captured = []
    def directory(buffer, size):
        buffer.value = r"C:\Windows\System32"
        return len(buffer.value)
    def launch(pointer):
        info = ctypes.cast(pointer, ctypes.POINTER(elevate.SHELLEXECUTEINFOW)).contents
        captured.append((info.lpFile, info.lpDirectory, info.lpParameters, info.lpVerb))
        info.hProcess = 123
        return True
    class Function:
        def __init__(self, callback):
            self.callback = callback
        def __call__(self, *args):
            return self.callback(*args)
    kernel = SimpleNamespace(GetSystemDirectoryW=Function(directory))
    shell = SimpleNamespace(ShellExecuteExW=Function(launch))
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kwargs: kernel if name == "kernel32" else shell)
    monkeypatch.setattr(elevate, "start", lambda *args: pytest.fail("Source EXE elevation is forbidden"))
    assert archive_setup._start_provisioner(sandbox.source, sandbox.data) == 123
    executable, cwd, parameters, verb = captured[0]
    assert archive_setup._start_provisioner(sandbox.source, sandbox.data, mode="remove") == 123
    assert captured[-1][3] == "runas"
    monkeypatch.setattr("trustseal.is_admin", lambda: True)
    assert archive_setup._start_provisioner(sandbox.source, sandbox.data, mode="remove") == 123
    assert captured[-1][3] == "open"
    assert executable == r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    assert cwd == r"C:\Windows\System32" and verb == "runas"
    text = base64.b64decode(parameters.split()[-1]).decode("utf-16-le")
    assert "__SOURCE_BASE64__" not in text and "__MANIFEST_SHA256__" not in text
    assert hashlib.sha256((sandbox.source / deployment.MANIFEST).read_bytes()).hexdigest() in text
    assert len(executable) + len(parameters) + 4 < 32767
    assert "OpenSource 'app/archive-files.json'" in text
    assert r"Combine($stage,'app\archive-files.json')" in text
    assert "--archive-maintenance install 6" in text
    assert "StretchBIT-maint-" in text and "__NONCE__" not in text
    assert "--archive-finalize" not in text
    assert "StretchBIT-archive" not in text  # PowerShell готовит только временный мастер.



@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell / NTFS")
def test_archive_publishes_read_access_on_every_staged_file_and_directory(tmp_path):
    import syscmd
    script = Path(archive_setup.__file__).with_name("archive_stage.ps1").read_text(encoding="utf-8")
    # Только функция ACL в одноразовой папке. Владелец тестовых данных остаётся текущим пользователем.
    function = script[script.index("  function PublishAccess"):script.index("  function Trusted")]
    function = function.replace(";;;BA)", ";;;$sid)").replace("'D:P", '"D:P').replace("BU)'", 'BU)"')
    probe = """
    $ErrorActionPreference='Stop'
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    """ + function + """
    foreach ($i in 1..2) {
        $dir=[IO.Directory]::CreateDirectory((Join-Path $pwd "sample$i")).FullName
        $file=Join-Path $dir "probe"
        [IO.File]::WriteAllText($file,'sample')
        PublishAccess $file $false
        PublishAccess $dir $true
        foreach ($path in $file,$dir) {
            $acl=[IO.File]::GetAccessControl($path)
            $sddl=$acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
            if (!$acl.AreAccessRulesProtected -or $sddl -notmatch '0x1200a9;;;BU') {throw 'Bad ACL'}
        }
    }
    """
    result = subprocess.run([syscmd.POWERSHELL, "-NoProfile", "-NonInteractive", "-EncodedCommand",
                             base64.b64encode(probe.encode("utf-16-le")).decode("ascii")],
                            cwd=tmp_path, capture_output=True, timeout=20)
    assert result.returncode == 0, result.stderr.decode(errors="replace")[-900:]


def test_finalization_never_relocates_or_accepts_user_writable_code(sandbox, monkeypatch):
    monkeypatch.setattr(archive_setup, "provision", lambda *args: pytest.fail("Unexpected relocation"))
    with pytest.raises(PermissionError):
        archive_setup.finalize(sandbox.source)
    target = sandbox.pf / "protected"
    package(target)
    monkeypatch.setattr("winacl.admin_only", lambda *args: (False, "writable"))
    with pytest.raises(PermissionError):
        archive_setup.finalize(target)
    assert not sandbox.registered


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell / WinAPI")
def test_stager_native_reader_without_elevation(tmp_path):
    """Исполняется только префикс чтения: без копирования, UAC, задач и сообщений."""
    import syscmd
    script = Path(archive_setup.__file__).with_name("archive_stage.ps1").read_text(encoding="utf-8")
    prefix, marker, _ = script.partition("  $pf=[Environment]::GetFolderPath")
    assert marker and "Schedule.Service" not in prefix and "ProcessStartInfo" not in prefix
    assert "OpenSource 'app/archive-files.json'" in prefix and "CreateDirectory" not in prefix
    manifest = package(tmp_path)
    raw = (tmp_path / deployment.MANIFEST).read_bytes()
    prefix = prefix.replace("__MANIFEST_SHA256__", hashlib.sha256(raw).hexdigest())
    prefix = prefix.replace("__SOURCE_BASE64__", base64.b64encode(
        str(tmp_path).encode("utf-8")).decode("ascii"))
    probe = prefix + """
      Write-Output $data.signature
      Write-Output $names.Count
      $bytes=[byte[]]::new(555555)
      $bytes[555554]=37
      $src=[IO.MemoryStream]::new($bytes)
      $expected=Digest $src
      $src.Position=0
      $dst=[IO.MemoryStream]::new()
      CopyVerified $src $dst $expected
      if ($dst.Length -ne $bytes.Length) {throw 'Bad copy'}
      $dst.Position=0
      if ((Digest $dst) -ne $expected) {throw 'Bad bytes'}
      $bad=$false
      $src.Position=0
      try {CopyVerified $src ([IO.Stream]::Null) ('a'*64)}
      catch {if ($_.Exception.Message -ne 'Package bytes changed') {throw};$bad=$true}
      if (!$bad) {throw 'Wrong digest accepted'}
    } catch { Write-Error $_; exit 1 }
    """
    encoded = base64.b64encode(probe.encode("utf-16-le")).decode("ascii")
    result = subprocess.run([syscmd.POWERSHELL, "-NoProfile", "-NonInteractive",
                             "-EncodedCommand", encoded], capture_output=True, timeout=20)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert result.stdout.decode().splitlines() == [manifest["signature"], str(len(manifest["files"]))]


def test_stager_is_packaged_and_old_source_helper_is_disabled():
    root = Path(archive_setup.__file__).parent
    assert '(str(ROOT / "archive_stage.ps1"), ".")' in (root / "StretchBIT.spec").read_text(encoding="utf-8")
    import bootstrap
    assert bootstrap.dispatch(["app", "--archive-setup"]) == 5


@pytest.mark.parametrize("tool", ["processes", "autoruns", "drivers"])
def test_unprepared_archive_cannot_bypass_staging_with_tool_uac(sandbox, monkeypatch, tool):
    from service import elevate
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(ctypes, "WinDLL", lambda *args, **kwargs: pytest.fail("Source EXE elevation"))
    with pytest.raises(PermissionError, match="защищённую копию"):
        elevate.start(["--tool", tool])


@pytest.mark.parametrize("edition", ["zip", "installer"])
@pytest.mark.parametrize("tool", ["autoruns", "drivers"])
def test_fallback_elevates_only_the_selected_packaged_tool(sandbox, monkeypatch, edition, tool):
    from service import elevate
    if edition == "zip":
        root = archive_setup.provision(sandbox.source)
    else:
        root = sandbox.pf / "installed"
        package(root)
        (root / "app" / deployment.MODE_FILE).write_text('{"installed_with_service": true}', encoding="utf-8")
    exe = str(root / "StretchBIT.exe")
    monkeypatch.setattr(deployment, "package_root", lambda: root)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", exe)
    calls = []

    def launch(pointer):
        info = ctypes.cast(pointer, ctypes.POINTER(elevate.SHELLEXECUTEINFOW)).contents
        calls.append((info.lpFile, info.lpVerb, info.lpParameters))
        info.hProcess = 123
        return True

    shell = SimpleNamespace(ShellExecuteExW=launch)
    monkeypatch.setattr(ctypes, "WinDLL", lambda *args, **kwargs: shell)
    assert elevate.start(elevate.tool_arguments(tool)) == 123
    assert calls == [(exe, "runas", f"--tool {tool}")]


@pytest.fixture
def maintenance(sandbox, monkeypatch):
    import archive_install as install
    import archive_windows as windows
    monkeypatch.setattr(install.consent, "revision", lambda: "test")
    monkeypatch.setattr(install.appinfo, "REPORTS_PUBLIC_KEY", "")
    monkeypatch.setattr(install.appinfo, "REPORTS_URL", "")
    monkeypatch.setattr(install, "check_conflicts", lambda *_: None)
    tasks = {}
    registrations = {}
    monkeypatch.setattr(windows, "tasks", lambda: tasks)
    monkeypatch.setattr(windows, "detach", lambda *_: None)
    monkeypatch.setattr(windows, "stop", lambda *_a, **_kw: None)
    monkeypatch.setattr(windows, "delete_task", lambda r: tasks.pop(deployment.task_name(r).lower(), None))
    monkeypatch.setattr(windows, "probe", lambda *_: None)

    def register(root, data, remove=False):
        if remove:
            registrations.pop(root, None)
        else:
            registrations[root] = data["version"]

    def task(root, _state):
        tasks[deployment.task_name(root).lower()] = archive_runtime.task_xml(root)

    monkeypatch.setattr(windows, "register", register)
    monkeypatch.setattr(archive_runtime, "register_task", task)
    sandbox.data["setup"] = "a" * 64
    signed_manifest(sandbox.source, sandbox.data)
    sandbox.target = deployment.archive_base(sandbox.data)
    sandbox.change = install.Change(sandbox.source, sandbox.data, sandbox.target)
    sandbox.tasks = tasks
    sandbox.registrations = registrations
    sandbox.install = lambda: sandbox.change.install(6, "S-1-5-21-99", lambda *_: None)
    return sandbox


@pytest.mark.parametrize("automatic", [False, True])
def test_zip_protected_choice_for_original_user(maintenance, monkeypatch, automatic):
    import archive_user
    from diag import consent
    from ui import settings
    s = maintenance
    sid = "S-1-5-21-99"
    s.change.install(6, sid, lambda *_: None, automatic=automatic)
    calls = []
    monkeypatch.setattr(archive_user.winapi, "current_sid", lambda: sid)
    monkeypatch.setattr(archive_user, "shortcuts", lambda *_: None)
    monkeypatch.setattr(settings, "autostart_current", lambda: True)
    monkeypatch.setattr(consent, "accept_from_installer",
                        lambda revision, **kw: not calls.append((revision, kw["automatic"])))
    archive_user.finish_install(s.target, 6)
    assert calls == [("test", automatic)]


def test_zip_repair_and_remove_preserves_quarantine(maintenance):
    s = maintenance
    s.install()
    assert deployment.ready(s.target)
    quarantine = s.target / "app/quarantine_data/protected.quar"
    quarantine.write_bytes(b"keep")
    (s.target / "app/library.dll").write_bytes(b"broken")
    (s.target / "notes.txt").write_text("mine")
    s.install()
    assert (s.target / "app/library.dll").read_bytes() == b"fake-library"
    assert quarantine.read_bytes() == b"keep"
    assert len(s.tasks) == len(s.registrations) == 1
    assert next(s.pf.glob("*.backup-*/notes.txt")).read_text() == "mine"
    results = []
    s.change.remove(0, results.append, lambda *_: None)
    assert results == [0] and not s.tasks and not s.registrations
    assert not s.target.exists()
    assert (s.change.saved / "app/quarantine_data/protected.quar").read_bytes() == b"keep"
    s.install()
    assert quarantine.read_bytes() == b"keep"


def test_failed_zip_update_rolls_back_exe_data_task_and_owner(maintenance, monkeypatch):
    import archive_install as install
    s = maintenance
    s.install()
    previous = deployment.read_manifest(s.target)
    (s.target / "app/quarantine_data/kept").write_bytes(b"history")
    (s.source / "StretchBIT.exe").write_bytes(b"new")
    s.data["files"]["StretchBIT.exe"] = hashlib.sha256(b"new").hexdigest()
    signed_manifest(s.source, s.data)
    monkeypatch.setattr(install.windows, "probe", lambda *_: (_ for _ in ()).throw(OSError("offline")))
    with pytest.raises(OSError, match="offline"):
        s.install()
    assert deployment.ready(s.target)
    assert (s.target / "StretchBIT.exe").read_bytes() == b"not-an-executable"
    assert (s.target / "app/quarantine_data/kept").read_bytes() == b"history"
    assert install.previous(s.target, s.data) == previous
    assert not s.change.journal.exists()
    assert len(s.tasks) == 1


def test_old_retry_task_after_manual_removal(maintenance):
    import archive_install as install
    s = maintenance
    retry = install.roots(s.data)[1]
    s.change = install.Change(s.source, s.data, retry)
    s.install()
    retry.rename(s.pf / "simulated-manual-removal")
    assert install.choose(s.data, s.tasks) == retry
    s.install()
    assert deployment.ready(retry) and len(s.tasks) == 1 and not s.target.exists()


def test_never_take_over_task_with_other_action_or_without_owner(maintenance):
    import archive_install as install
    s = maintenance
    name = deployment.task_name(s.target).lower()
    xml = archive_runtime.task_xml(s.target)
    for candidate in (xml.replace("--archive-host", "--other"),
                      xml.replace("</Actions>", "<Exec/></Actions>"), xml):
        s.tasks[name] = candidate
        with pytest.raises(PermissionError):
            install.choose(s.data, s.tasks)
        assert s.tasks[name] == candidate


def test_update_rejects_different_issuer(maintenance, monkeypatch):
    import archive_install as install
    s = maintenance
    s.install()
    monkeypatch.setattr(appinfo, "REPORTS_PUBLIC_KEY", "a" * 64)
    with pytest.raises(PermissionError, match="Издатель"):
        install.choose(s.data, s.tasks)


@pytest.mark.parametrize("old,new,expected", [
    ("2.0.0-rc.4", "2.0.0-rc.5", "Обновить"),
    ("2.0.0", "2.0.0-rc.5", "Понизить версию"),
    ("2.0.0-rc.5", "2.0.0-rc.5", "Заменить сборку"),
])
def test_zip_modes(old, new, expected):
    from archive_install import action
    assert action({"version": new}, {"version": old, "setup": "previous"}, False) == expected
    assert action({}, None, True) == "Восстановить"
    assert action({}, None, False) == "Установить"


def test_direct_open_only_verified_setup(tmp_path, monkeypatch):
    import archive_user
    calls = []
    source = tmp_path / "package"
    source.mkdir()
    setup = tmp_path / "StretchBIT-Setup.exe"
    setup.write_bytes(b"fixture")
    data = {"setup": hashlib.sha256(b"fixture").hexdigest()}
    monkeypatch.setattr(archive_user.subprocess, "Popen", lambda cmd, **kw: calls.append(cmd))
    archive_user.verify_setup(source, data, True)
    setup.write_bytes(b"changed")
    with pytest.raises(ValueError):
        archive_user.verify_setup(source, data, True)
    assert calls == [[str(setup)]]


@pytest.mark.parametrize("enabled", [True, False])
def test_wizard_optional_reports_below_required_agreement(tmp_path, monkeypatch, enabled):
    from PySide6.QtWidgets import QApplication
    from ui.archive_wizard import Wizard
    from diag import consent
    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(consent, "text", lambda: "TEST")
    monkeypatch.setattr("appinfo.REPORTS_URL", "https://reports.example.org/")
    monkeypatch.setattr("appinfo.REPORTS_HOST", "reports.example.org")
    calls = []
    wizard = Wizard(tmp_path, "test", "Установить", 6, lambda *_: calls.append(wizard.automatic))
    wizard.show()
    wizard.next.click()
    assert wizard.reports.isChecked() and not wizard.agreement.isChecked()
    assert wizard.reports.y() > wizard.agreement.y()
    wizard.reports.setChecked(enabled)
    assert not wizard.next.isEnabled()
    wizard.agreement.click()
    wizard.next.click()
    assert wizard.worker.wait(2000)
    app.processEvents()
    assert calls == [enabled]
    wizard.close()


def test_wizard_progress_uses_system_palette(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication
    from ui import cards, theme
    from ui.archive_wizard import Wizard

    app = QApplication.instance() or QApplication([])
    wizard = Wizard(tmp_path, "test", "Удалить", 3, None, removing=True)
    wizard.pages.setCurrentIndex(1)
    wizard.show()
    try:
        wizard.progress(45, "Остановка задачи защиты")
        for dark in (False, True):
            monkeypatch.setattr(theme, "system_is_dark", lambda _, value=dark: value)
            spec = theme.SPECS[theme.resolve(app, "system")]
            palette = theme.build_palette(spec)
            wizard.setPalette(palette)
            wizard.setStyleSheet(cards.stylesheet(palette))
            app.processEvents()
            colors = [label.palette().windowText().color() for _, label in wizard.stages]
            assert colors[1].name() == spec.link
            assert len(set(color.name() for color in colors)) == 3
            assert all((color.lightness() > 128) == dark for color in colors)
            assert wizard.bar.value() == 45 and "45%" in wizard.status.text()
    finally:
        wizard.close()


def test_preparation_times_include_uac_but_not_user_selection(monkeypatch):
    from ui.archive_wizard import _preparation_times
    monkeypatch.setenv("STRETCHBIT_ZIP_CHECK_MS", "500")
    monkeypatch.setenv("STRETCHBIT_ZIP_LAUNCH_MS", "120")
    monkeypatch.setattr(archive_setup.time, "perf_counter_ns", lambda: 300_000_000)
    times = archive_setup._preparation_clock()
    assert times == "500,180,300"
    result = _preparation_times(times + ",1400,2400,2700", 3000)
    assert list(result.values()) == [500, 180, 1100, 1000, 300, 300]
    assert not _preparation_times("1,2,3,2000,1999,4000", 6000)
    monkeypatch.setenv("STRETCHBIT_ZIP_CHECK_MS", "0;Write-Output 1")
    monkeypatch.setenv("STRETCHBIT_ZIP_LAUNCH_MS", "9" * 8000)
    assert archive_setup._preparation_clock() == "0,0,300"


@pytest.mark.skipif(sys.platform != "win32", reason="Именованная память Windows")
def test_preparation_indicator_only_reports_status(monkeypatch):
    import mmap
    import uuid
    import archive_user
    name = "Local\\StretchBIT-Zip-" + uuid.uuid4().hex
    monkeypatch.setenv("STRETCHBIT_ZIP_STATUS", name)
    with mmap.mmap(-1, 4, tagname=name) as view:
        for phase in range(1, 5):
            archive_user._preparation(phase)
            assert int.from_bytes(view[:], "little") == phase
        monkeypatch.setenv("STRETCHBIT_ZIP_STATUS", name + "-other")
        archive_user._preparation(1)
        assert int.from_bytes(view[:], "little") == 4


def test_transfer_only_from_own_temporary_master(sandbox, monkeypatch):
    s = sandbox
    stage = s.pf / ("StretchBIT-maint-" + "a" * 32)
    stage.mkdir()
    target = s.pf / "StretchBIT-archive.new-example"
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(stage / "StretchBIT.exe"))
    assert not archive_setup._can_transfer(s.source, target)
    assert not archive_setup._can_transfer(stage, s.source / "new")
    if sys.platform == "win32":
        assert archive_setup._can_transfer(stage, target)
        monkeypatch.setattr("winacl._problem", lambda *_: "открыта для записи")
        assert not archive_setup._can_transfer(stage, target)


@pytest.mark.parametrize("locked", [False, True])
def test_transfer_tools_and_vpn_keeps_runtime_and_falls_back_to_copy(sandbox, monkeypatch, locked):
    s = sandbox
    monkeypatch.setattr(archive_setup, "_can_transfer", lambda *_: True)
    target = s.pf / "new"
    names = ("app/tools/bin/rizin/bin/rz_bin-0.9.dll", "app/vpn/bin/helper.exe")
    for name in names:
        path = s.source / name
        path.parent.mkdir(parents=True)
        path.write_bytes(b"fixture")
        s.data["files"][name] = hashlib.sha256(path.read_bytes()).hexdigest()
    original = Path.rename
    moved = []

    def rename(path, dest):
        if path.is_file():
            assert path.relative_to(s.source).as_posix() in names
            if locked:
                error = PermissionError("busy")
                error.winerror = 32
                raise error
            moved.append(path)
        return original(path, dest)

    monkeypatch.setattr(Path, "rename", rename)
    archive_setup.copy_package(s.source, target, s.data)
    assert len(moved) == (0 if locked else 2)
    assert (s.source / "StretchBIT.exe").exists() and (s.source / "app/library.dll").exists()
    for name in names:
        assert (s.source / name).exists() == locked
        assert (target / name).read_bytes() == b"fixture"


def test_transfer_rejects_bad_hash_before_move(sandbox):
    src = sandbox.source
    relative = Path("app/tools/worker.exe")
    (src / relative).parent.mkdir()
    (src / relative).write_bytes(b"bad")
    out = sandbox.pf / "worker.exe"
    with pytest.raises(ValueError, match="изменён"):
        archive_setup._transfer_file(src, relative, out, "0" * 64, True)
    assert not out.exists() and (src / relative).is_file()


@pytest.mark.parametrize("busy", [32, 33, 5])
def test_copy_retry_only_for_transient_lock(sandbox, monkeypatch, busy):
    original = programfiles.copy_verified
    calls = []

    def copy(*args):
        calls.append(args[1])
        if len(calls) == 1:
            error = PermissionError("busy")
            error.winerror = busy
            raise error
        original(*args)

    monkeypatch.setattr(programfiles, "copy_verified", copy)
    monkeypatch.setattr(programfiles.time, "sleep", lambda _: None)
    target = sandbox.pf / "new"
    if busy == 5:
        with pytest.raises(PermissionError):
            archive_setup.copy_package(sandbox.source, target, sandbox.data)
        assert len(calls) == 1 and not list(sandbox.pf.iterdir())
    else:
        archive_setup.copy_package(sandbox.source, target, sandbox.data)
        assert calls[0] == calls[1] and (target / "app/library.dll").is_file()


@pytest.mark.parametrize("permanent", [False, True])
def test_cleanup_lock_never_masks_primary_error(maintenance, monkeypatch, permanent):
    s = maintenance
    original = Path.unlink
    locked = []

    def unlink(path, **kwargs):
        if path.name == "library.dll" and (permanent or not locked):
            locked.append(path)
            error = PermissionError("busy")
            error.winerror = 32
            raise error
        original(path, **kwargs)

    def publication(path):
        raise OSError(13, "первичный сбой")

    monkeypatch.setattr(Path, "unlink", unlink)
    monkeypatch.setattr(programfiles, "publish_acl", publication)
    monkeypatch.setattr(programfiles.time, "sleep", lambda _: None)
    with pytest.raises(OSError, match="первичный сбой") as caught:
        s.change.maintain("Установить", lambda progress: s.change.install(6, "test", progress), lambda *_: None)
    assert not s.change.journal.exists() and not s.tasks
    assert locked and locked[0].exists() == permanent
    row = json.loads((s.change.state / "archive-setup.json").read_bytes())[-1]
    assert row["code"] == 13 and "Копирование компонентов" in row["timings_ms"]
    if permanent:
        assert row["cleanup_code"] == caught.value.cleanup_error.winerror == 32
        assert len(locked) == 5
    else:
        assert "cleanup_code" not in row and not list(s.pf.iterdir())


def test_zip_steps_consent_and_no_quarantine_checkbox(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication
    from ui.archive_wizard import Wizard
    from diag import consent
    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(consent, "text", lambda: "TEST")
    calls = []
    wizard = Wizard(tmp_path, "test", "Установить", 6, lambda flags, report: calls.append(flags))
    wizard.show()
    wizard.next.click()
    assert wizard.pages.currentIndex() == 1 and not wizard.next.isEnabled()
    wizard.back.click()
    wizard.boxes[0].click()
    wizard.next.click()
    wizard.agreement.click()
    wizard.next.click()
    assert wizard.pages.currentIndex() == 2
    assert wizard.worker.wait(2000)
    app.processEvents()
    assert calls == [7]
    wizard.close()
    remove = Wizard(tmp_path, "release", "Удалить", 3, None, removing=True)
    assert len(remove.boxes) == 2 and remove.pages.count() == 2
    assert all("карантин" not in box.text().lower() for box in remove.boxes)
    remove.close()


def test_ready_waits_for_normal_user_and_persists_databases(maintenance):
    s = maintenance
    s.install()
    feeds = s.target / "app/signatures/feeds"
    feeds.mkdir(parents=True)
    (feeds / "database").write_bytes(b"local")
    observations = []

    def during():
        observations.append((deployment.ready(s.target), deployment.ready(s.target, pending=True)))

    s.change.install(6, "S-1-5-21-99", lambda *_: None, during)
    assert observations == [(False, True)]
    assert deployment.ready(s.target)
    assert (feeds / "database").read_bytes() == b"local"


def test_recover_after_interruption_at_registration(maintenance, monkeypatch):
    s = maintenance
    s.install()
    (s.target / "app/quarantine_data/kept").write_bytes(b"history")
    with monkeypatch.context() as patch:
        def interrupt(*args):
            raise KeyboardInterrupt
        patch.setattr(archive_runtime, "register_task", interrupt)
        with pytest.raises(KeyboardInterrupt):
            s.install()
    assert s.change.journal.exists()
    s.install()
    assert (s.target / "app/quarantine_data/kept").read_bytes() == b"history"
    assert deployment.ready(s.target) and not s.change.journal.exists()
    assert len(s.tasks) == 1


def test_bad_update_cannot_erase_old_archive(maintenance):
    s = maintenance
    s.install()
    (s.source / "app/library.dll").write_bytes(b"changed")
    with pytest.raises(ValueError):
        s.install()
    assert deployment.ready(s.target) and len(s.tasks) == 1
    assert (s.target / "app/library.dll").read_bytes() == b"fake-library"


def test_legacy_to_current_with_other_ephemeral_key(maintenance, monkeypatch):
    s = maintenance
    s.data.pop("setup")
    signed_manifest(s.source, s.data)
    archive_setup.provision(s.source)
    key = secrets.token_bytes(32)
    monkeypatch.setattr(appinfo, "ARCHIVE_PUBLIC_KEY", ed25519.public_key(key).hex())
    s.data["setup"] = "2" * 64
    signed_manifest(s.source, s.data, key)
    s.install()
    assert deployment.ready(s.target)
    assert len(s.tasks) == 1


def test_per_user_probe_event_without_uac():
    import archive_windows as windows
    import uuid
    if sys.platform == "win32":
        from service import winapi
        with windows.probe_event(uuid.uuid4().hex) as event:
            windows.signal_probe(event)
            assert winapi.k32().WaitForSingleObject(event, 0) == 0


def test_zip_request_published_only_after_acl(tmp_path, monkeypatch, sandbox):
    import archive_windows as windows

    request = tmp_path / "probe-user"

    def publish(path):
        assert not request.exists()
        assert path.read_bytes() == b"1"

    monkeypatch.setattr(windows.programfiles, "publish_acl", publish)
    windows.publish_request(tmp_path, request.name, 1)
    assert request.read_bytes() == b"1"


@pytest.fixture
def busy_driver(maintenance, monkeypatch):
    import archive_install as install
    import archive_windows as windows
    s = maintenance
    driver = s.source / install.DRIVER
    driver.parent.mkdir(parents=True)
    driver.write_bytes(b"test driver")
    s.data["files"][install.DRIVER] = hashlib.sha256(driver.read_bytes()).hexdigest()
    signed_manifest(s.source, s.data)
    s.pending = []
    s.driver = s.target / install.DRIVER
    monkeypatch.setattr(windows, "delete_on_reboot", s.pending.append)
    s.install()
    original = Path.unlink

    def locked(path, *args, **kwargs):
        if path.name == driver.name:
            exc = PermissionError("driver in use")
            exc.winerror = 5
            raise exc
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", locked)
    return s


def test_zip_busy_backup_does_not_cancel_gui_launch(busy_driver):
    s = busy_driver
    (s.target / "keep.txt").write_text("private")
    s.install()
    assert deployment.ready(s.target) and not s.change.journal.exists()
    assert s.driver.exists() and len(s.tasks) == 1
    assert s.pending[0].name == "WinDivert64.sys"
    backup = s.pending[0].relative_to(s.pf).parts[0]
    assert backup.startswith(s.target.name + ".backup-")
    assert s.pf / backup not in s.pending
    assert (s.pf / backup / "keep.txt").read_text() == "private"
    assert all(p.is_relative_to(s.pf / backup) for p in s.pending)
    assert "перезагрузке" in s.change.notices[0]


def test_zip_remove_busy_driver_then_reinstall(busy_driver):
    s = busy_driver
    (s.target / "app/quarantine_data/protected").write_bytes(b"keep")
    s.change.remove(3, lambda _: None, lambda *_: None)
    assert not s.tasks and not s.registrations and not s.target.exists()
    assert s.pending[-1].name.startswith(s.target.name + ".retired-")
    assert all(p.parent == q for p, q in zip(s.pending, s.pending[1:]))
    s.install()
    assert (s.target / "app/quarantine_data/protected").read_bytes() == b"keep"
    assert s.driver.is_file() and all(not p.is_relative_to(s.target) for p in s.pending)


def test_zip_driver_modified_never_scheduled(busy_driver):
    s = busy_driver
    s.driver.write_bytes(b"changed")
    s.install()
    assert not s.pending
    assert next(s.pf.glob("*.backup-*/app/native/windivert/WinDivert64.sys")).read_bytes() == b"changed"


def test_zip_cleanup_failure_after_commit_is_visible(busy_driver, monkeypatch):
    import archive_windows as windows
    s = busy_driver

    def denied(_path):
        raise PermissionError("blocked")

    monkeypatch.setattr(windows, "delete_on_reboot", denied)
    s.install()
    assert deployment.ready(s.target) and not s.change.journal.exists()
    assert "blocked" in s.change.notices[0] and s.driver.exists()


def test_zip_remove_completes_interrupted_backup_cleanup(busy_driver, monkeypatch):
    import archive_install as install
    s = busy_driver
    with monkeypatch.context() as patch:
        def interrupted(*args):
            raise KeyboardInterrupt

        patch.setattr(install, "discard", interrupted)
        with pytest.raises(KeyboardInterrupt):
            s.install()
    assert s.change.committed() and deployment.ready(s.target)
    s.change.remove(3, lambda _: None, lambda *_: None)
    assert not s.change.journal.exists() and not s.target.exists()
    assert any(".backup-" in str(p) for p in s.pending)


def test_zip_remove_failed_move_preserves_installation(maintenance, monkeypatch):
    import archive_windows as windows
    s = maintenance
    s.install()
    (s.target / "app/quarantine_data/item").write_bytes(b"keep")
    calls = []

    def denied(*args):
        raise PermissionError("locked")

    monkeypatch.setattr(windows, "rename_folder", denied)
    monkeypatch.setattr(archive_runtime, "_task_command", lambda *args: calls.append(args))
    with pytest.raises(PermissionError, match="locked"):
        s.change.remove(3, lambda _: None, lambda *_: None)
    assert s.tasks and s.registrations and len(calls) == 1
    assert (s.target / "app/quarantine_data/item").read_bytes() == b"keep"


def test_zip_rename_retries_transient_denial_only(tmp_path, monkeypatch):
    import archive_windows as windows
    calls = []
    src, dst = tmp_path / "source", tmp_path / "target"

    def rename(*_):
        calls.append(True)
        if len(calls) == 1:
            exc = PermissionError("locked")
            exc.winerror = 32
            raise exc

    monkeypatch.setattr(Path, "rename", rename)
    windows.rename_folder(src, dst)
    assert len(calls) == 2
    calls.clear()
    dst.mkdir()
    with pytest.raises(PermissionError):
        windows.rename_folder(src, dst)
    assert len(calls) == 1


def test_zip_conflict_ui_requires_explicit_confirmation(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication
    from ui.archive_wizard import Wizard
    app = QApplication.instance() or QApplication([])
    calls = []
    for confirmed in (False, True):
        panel = Wizard(tmp_path, "test", "Удалить ZIP", 0, lambda flags, _: calls.append(flags),
                       removing=True, cleanup=True)
        panel.show()
        assert not panel.boxes and not calls
        if confirmed:
            panel.next.click()
            assert panel.worker.wait(2000)
            app.processEvents()
        panel.close()
    assert calls == [3]
    monkeypatch.setattr("diag.consent.text", lambda: "TEST")
    wizard = Wizard(tmp_path, "test", "Заменить сборку", 6, None)
    wizard.show()
    wizard.next.click()
    wizard.agreement.click()
    app.processEvents()
    assert wizard.next.width() >= wizard.next.fontMetrics().horizontalAdvance("Заменить сборку") + 24
    wizard.close()


def test_zip_stage_and_installer_interlock():
    root = Path(archive_setup.__file__).parent
    script = (root / "archive_stage.ps1").read_text(encoding="utf-8")
    assert "[IO.Directory]::Move" not in script and ".setup-" not in script
    assert script.index("PublishAccess $stage $true") < script.index("ProcessStartInfo")
    assert "GetBaseException().Message" in script
    iss = (root / "installer.iss").read_text(encoding="utf-8")
    assert r"SetupMutex=Global\StretchBIT-Archive-Maintenance" in iss
    before_stop = iss.split("function PrepareToInstall", 1)[1].split("Stopped := StopService()", 1)[0]
    assert "ArchiveInstalled('test', '-test')" in before_stop and "ArchiveInstalled('release', '')" in before_stop


def test_zip_running_host_yields_to_installer_service(monkeypatch, tmp_path):
    states = iter([False, True])
    monkeypatch.setattr(archive_runtime, "conflicting_service", lambda: next(states))
    waits = []
    monkeypatch.setattr(archive_runtime.time, "sleep", waits.append)
    archive_runtime.wait_for_shutdown(tmp_path, lambda _: False)
    assert waits == [1] * 5


def test_zip_external_cleanup_keeps_installer_startup(monkeypatch, tmp_path):
    from ui import settings
    archived = tmp_path / "StretchBIT-archive-test"
    installed = tmp_path / "StretchBIT-test"
    tasks = {settings.TASK_NAME + "-S-1-2": archived, settings.TASK_NAME + "-S-1-3": installed}
    deleted = []

    def schtasks(*args):
        if args[0] == "/Delete":
            deleted.append(args[2])
            return SimpleNamespace(returncode=0)
        if "/XML" not in args:
            return SimpleNamespace(returncode=0, stdout="\n".join(tasks))
        path = tasks[args[2]]
        xml = ('<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec>'
               f'<Command>{path / "StretchBIT.exe"}</Command><WorkingDirectory>{path / "app"}</WorkingDirectory>'
               '</Exec></Actions></Task>')
        return SimpleNamespace(returncode=0, stdout=xml)

    monkeypatch.setattr(settings, "_schtasks", schtasks)
    monkeypatch.setattr(settings, "machine_startup_current", lambda: pytest.fail("Installer startup"))
    settings.remove_install_autostart(archive_root=archived)
    assert deleted == [settings.TASK_NAME + "-S-1-2"]


@pytest.fixture
def removal_entry(maintenance, monkeypatch):
    import archive_user as user

    s = maintenance
    s.install()
    monkeypatch.setattr(deployment, "package_root", lambda: s.target)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(s.target / "StretchBIT.exe"))
    monkeypatch.setattr(user.winapi, "current_sid", lambda: "S-1-5-21-99")
    monkeypatch.setattr(user.windows, "exclusive", lambda _: nullcontext())
    monkeypatch.setattr(user.windows, "probe_event", lambda _: pytest.fail("No install probe during removal"))
    kernel = user.winapi.k32() if sys.platform == "win32" else SimpleNamespace()
    monkeypatch.setattr(kernel, "WaitForSingleObject", lambda *_: 258, raising=False)
    monkeypatch.setattr(user.winapi, "k32", lambda: kernel)
    close = user.winapi.close
    monkeypatch.setattr(user.winapi, "close", lambda handle: None if handle == 81 else close(handle))
    monkeypatch.setattr(archive_setup, "_start_provisioner", lambda *_: pytest.fail("Unexpected UAC"))
    monkeypatch.setattr(user.windows, "run_limited_cleanup", lambda _: pytest.fail("Unexpected launch"))
    s.finish_remove = user.finish_remove
    monkeypatch.setattr(user, "finish_remove", lambda *_: pytest.fail("Unexpected profile access"))
    monkeypatch.setattr(user, "shortcuts", lambda *_: pytest.fail("Unexpected shortcuts"))
    s.args = [sys.executable, "--archive-remove"]
    s.entry = lambda: user.begin(s.target, s.data, s.args, removing=True)
    return s


@pytest.mark.parametrize("elevated", [True, False])
@pytest.mark.parametrize("cleanup", [True, False])
def test_zip_windows_remove_runs_profile_only_as_user(removal_entry, monkeypatch, elevated, cleanup):
    import archive_user as user
    s = removal_entry
    calls = []

    def start(root, data, nonce, mode, flags):
        assert (root, data, mode, flags) == (s.target, s.data, "remove", 3)
        stage = s.pf / ("StretchBIT-maint-" + nonce)
        stage.mkdir()
        (stage / ("cleanup-user" if cleanup else "remove-user")).write_text("0" if cleanup else "2")
        return 81

    def limited(nonce):
        calls.append("limited")
        monkeypatch.setattr("trustseal.is_admin", lambda: False)
        return user.begin(s.target, s.data, s.args + ["--profile-only", nonce], removing=True)

    monkeypatch.setattr("trustseal.is_admin", lambda: elevated)
    monkeypatch.setattr(archive_setup, "_start_provisioner", start)
    monkeypatch.setattr(user.windows, "run_limited_cleanup", limited)
    monkeypatch.setattr(user, "finish_remove", lambda *args: calls.append(args))
    monkeypatch.setattr(user, "shortcuts", lambda *args: calls.append(args))
    assert s.entry() == 0
    assert calls == (["limited"] if elevated else []) + [(s.target, 0 if cleanup else 2)]


def test_zip_elevated_remove_rejects_untrusted_or_unprepared_source(removal_entry, monkeypatch):
    import archive_user as user
    s = removal_entry
    monkeypatch.setattr("trustseal.is_admin", lambda: True)
    with pytest.raises(PermissionError):
        user.begin(s.target, s.data, s.args, removing=False)
    with pytest.raises(PermissionError):
        user.begin(s.source, s.data, s.args, removing=True)
    with pytest.raises(PermissionError):
        user.begin(s.target, s.data, s.args + ["--profile-only", "a" * 32], removing=True)
    with pytest.raises(PermissionError):
        s.finish_remove(s.target, 0)
    with monkeypatch.context() as patch:
        patch.setattr("winacl.admin_only", lambda _: (False, "writable"))
        with pytest.raises(PermissionError):
            s.entry()
    (s.target / deployment.READY_FILE).unlink()
    with pytest.raises(PermissionError):
        s.entry()


def test_zip_profile_helper_requires_protected_request(removal_entry, monkeypatch):
    import archive_user as user
    s = removal_entry
    nonce = "f" * 32
    s.args.extend(["--profile-only", nonce])
    with pytest.raises(PermissionError):
        s.entry()
    stage = s.pf / ("StretchBIT-maint-" + nonce)
    stage.mkdir()
    marker = stage / "remove-user"
    marker.write_text("0")
    with monkeypatch.context() as patch:
        patch.setattr("winacl.admin_only", lambda p: (Path(p) != marker, ""))
        with pytest.raises(PermissionError):
            s.entry()
    marker.write_text("9")
    with pytest.raises(ValueError):
        s.entry()
    marker.write_text("0")
    monkeypatch.setattr(user.winapi, "current_sid", lambda: "another-admin")
    assert s.entry() == user.PROFILE_SAVED


def test_zip_missing_limited_token_preserves_profile(removal_entry, monkeypatch):
    import archive_user as user
    monkeypatch.setattr("trustseal.is_admin", lambda: True)
    monkeypatch.setattr(user.windows, "run_limited_cleanup", lambda _: None)
    assert user.complete_profile((removal_entry.target, 0), "d" * 32) == user.PROFILE_SAVED


@pytest.mark.parametrize("kind,same_user", [(2, True), (3, False), (3, True)])
def test_zip_only_own_limited_profile_process(tmp_path, monkeypatch, kind, same_user):
    import archive_windows as windows
    from service import elevate, winapi
    closed, launched = [], []

    def launch(token, flags, exe, args, creation, env, cwd, startup, process):
        launched.append((exe, args.value, cwd))
        pi = ctypes.cast(process, ctypes.POINTER(winapi.PROCESS_INFORMATION)).contents
        pi.hThread, pi.hProcess = 42, 43
        return True

    monkeypatch.setattr(deployment, "package_root", lambda: tmp_path)
    monkeypatch.setattr(winapi, "full_elevation", lambda: True)
    monkeypatch.setattr(winapi, "_current_token_info", lambda _: ctypes.create_string_buffer(
        (41).to_bytes(ctypes.sizeof(ctypes.c_void_p), "little")))
    monkeypatch.setattr(winapi, "_token_info", lambda *_: ctypes.create_string_buffer(kind.to_bytes(4, "little")))
    monkeypatch.setattr(winapi, "current_sid", lambda: "owner")
    monkeypatch.setattr(winapi, "token_sid", lambda _: "owner" if same_user else "other")
    monkeypatch.setattr(winapi, "advapi", lambda: SimpleNamespace(CreateProcessWithTokenW=launch))
    monkeypatch.setattr(winapi, "k32", lambda: SimpleNamespace(WaitForSingleObject=lambda *_: 0))
    monkeypatch.setattr(winapi, "close", closed.append)
    monkeypatch.setattr(elevate, "exit_code", lambda h: closed.append(h) or 0)
    nonce = "b" * 32
    result = windows.run_limited_cleanup(nonce)
    if kind == 3 and same_user:
        exe = str(tmp_path / "StretchBIT.exe")
        cmd = subprocess.list2cmdline([exe, "--archive-remove", "--profile-only", nonce])
        assert result == 0 and launched == [(exe, cmd, str(tmp_path))]
        assert closed == [41, 42, 43]
    else:
        assert result is None and not launched and closed == [41]
