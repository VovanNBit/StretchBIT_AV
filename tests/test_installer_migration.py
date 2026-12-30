"""Исполняем Pascal-код переноса в одноразовой оболочке Inno без повышения прав.

Временные папки вместо Program Files, без реестра, настоящих служб и удаления.
Внешняя команда только robocopy. Запрос удаления отмечаем файлом для проверки.
"""
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from dev_tools import build_release

SCRIPT = (build_release.ROOT / "installer.iss").read_text(encoding="utf-8")

SHELL = r"""
#define AppKey "x86"
#define OtherKey "test"
#define ServiceName "own"
#define OtherService "other"
[Setup]
AppName=Migration probe
AppVersion=1
DefaultDirName={src}\target
PrivilegesRequired=lowest
Uninstallable=no
UsePreviousAppDir=no
CreateUninstallRegKey=no
CloseApplications=no
RestartApplications=no
SetupLogging=no
OutputDir=.
OutputBaseFilename=probe
[Code]
procedure Mark(const Name: String);
begin
  SaveStringToFile(ExpandConstant('{src}\') + Name, '1', False);
end;

function ProbeRegistered(const Key: String): Boolean;
begin
  Result := FileExists(ExpandConstant('{src}\registered'));
end;

procedure CloseFolder(const Dir: String);
begin
end;

procedure RemoveLegacy(const Dir: String; X86: Boolean);
begin
  Mark('remove-' + ExtractFileName(Dir));
end;

procedure RemoveOther();
begin
  Mark('remove-other');
end;

function ProbeExec(const Name, Args, Work: String; Show: Integer; Wait: TExecWait;
                   var Code: Integer): Boolean;
begin
  Result := True;
  Code := 0;
  if ExtractFileName(Name) <> 'robocopy.exe' then
  begin
    if Pos('start ', Args) = 1 then Mark('resume-' + Copy(Args, 7, 20));
    exit;
  end;
  if FileExists(ExpandConstant('{src}\no-exe')) then
  begin
    Code := 2;
    Result := False;
  end
  else if FileExists(ExpandConstant('{src}\error')) then Code := 8
  else if FileExists(ExpandConstant('{src}\skipped')) then Code := 0
  else Result := Exec(Name, Args, Work, Show, Wait, Code);
end;
"""


def _migration_code():
    def part(start, end):
        return SCRIPT[SCRIPT.index(start):SCRIPT.index(end, SCRIPT.index(start))]

    code = (part("function DataAttributes", "procedure InstallServiceChecked") +
            part("procedure PauseFolder", "function OtherDir") +
            part("procedure RequestTransfer", "procedure RemoveLegacy") +
            part("procedure ResumeService", "function InitializeUninstall"))
    code = code.replace("Exec(", "ProbeExec(")
    code = code.replace("'{#OldDir}'", r"ExpandConstant('{src}\old')")
    code = code.replace("{commonpf32}", "{src}").replace("{commonpf64}", "{src}")
    code = code.replace("RegKeyExists(HKLM64, ", "ProbeRegistered(")
    code = code.replace("OtherDir()", r"ExpandConstant('{src}\other')")
    return code.replace("OtherFound and (OtherPage.SelectedValueIndex = 0) and not WizardSilent",
                        r"FileExists(ExpandConstant('{src}\switch'))")


def test_probe_has_no_system_actions():
    code = _migration_code()
    assert "robocopy.exe" in code and "CheckTree(Src, Dst, True)" in code
    for token in ("{commonpf", "{#OldDir}", "DelTree(", "RegKeyExists", "HKLM", "RegDelete", "ShellExec(", " Exec("):
        assert token not in code


@pytest.fixture(scope="module")
def probe(tmp_path_factory):
    iscc = build_release.find_iscc()
    if os.name != "nt" or not iscc:
        pytest.skip("Для выполнения Pascal-кода нужен Inno Setup 6")
    folder = tmp_path_factory.mktemp("inno")
    script = folder / "probe.iss"
    _put(folder, "payload/StretchBIT.exe", b"rc")
    _put(folder, "payload/app/install-mode.json", b"archive")
    _put(folder, "mode.json", b'{"installed_with_service":true}')
    files = SCRIPT[SCRIPT.index("[Dirs]"):SCRIPT.index("[Icons]")]
    assert "[Run]" not in files and "[Registry]" not in files
    defines = ('#define Edition "release"\n#define SourceDir "payload"\n'
               '#define InstallModeFile "mode.json"\n')
    script.write_text(defines + SHELL.replace("[Code]", files + "[Code]") + _migration_code(),
                      encoding="utf-8-sig")
    subprocess.run([iscc, "/Q", script], cwd=folder, check=True, timeout=60)
    return folder / "probe.exe"


def _run(probe, root, *, success, before_stop=False):
    exe = root / "probe.exe"
    shutil.copyfile(probe, exe)
    log = root / "probe.log"
    run = subprocess.run([exe, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART",
                          "/SP-", f"/LOG={log}"], cwd=root, timeout=40)
    assert run.returncode == (0 if success else 7), log.read_text(encoding="utf-8-sig", errors="replace")
    if not success:
        assert not list(root.glob("remove-*"))
        assert (root / "resume-own").exists() is not before_stop


def _put(root: Path, name: str, data=b"test"):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def test_in_place_and_silent_keep_other(probe, tmp_path):
    exe = _put(tmp_path, "target/StretchBIT.exe", b"1.2.3")
    user_files = [_put(tmp_path, f"target/app/{name}") for name in
                  ("reports/a.txt", "logs/b.txt", "signatures/hashes.txt", "cache/file.bin")]
    own = _put(tmp_path, "target/app/quarantine_data/a.quar")
    other = _put(tmp_path, "other/app/quarantine_data/a.quar", b"different")
    _run(probe, tmp_path, success=True)
    assert exe.read_bytes() == b"rc"
    assert (tmp_path / "target/app/install-mode.json").read_bytes() == b'{"installed_with_service":true}'
    assert all(f.read_bytes() == b"test" for f in user_files)
    assert own.read_bytes() == b"test" and other.read_bytes() == b"different"
    assert not list(tmp_path.glob("remove-*"))
    assert not (tmp_path / "target/app/transfer_from.txt").exists()


@pytest.mark.parametrize("marker", [
    "registered",
    "StretchBIT-archive/archive-ready.json",
    "StretchBIT-archive-test-retry/archive-pending.json",
    "StretchBIT-archive-protected/archive-host.pid",
])
def test_installer_refuses_parallel_zip_before_transfer(probe, tmp_path, marker):
    previous = _put(tmp_path, marker)
    _put(tmp_path, "old/app/reports/keep.txt")
    _run(probe, tmp_path, success=False, before_stop=True)
    assert previous.read_bytes() == b"test"
    assert not (tmp_path / "target/StretchBIT.exe").exists()
    assert not list(tmp_path.glob("remove-*"))


@pytest.mark.parametrize("source", ["old", "x86", "other"])
def test_verified_copy_and_retry(probe, tmp_path, source):
    src = tmp_path / source / "app"
    dst = tmp_path / "target/app"
    switch = source == "other"
    if switch:
        (tmp_path / "switch").touch()
    _put(src, "quarantine_data/a.quar", bytes(range(256)))
    _put(src, "quarantine_data/a.json", b"{}")
    _put(src, "logs/sub/журнал.txt")
    (src / "reports").mkdir()
    _put(src, "signatures/hashes.txt", b"aaa\nbbb\n")
    _put(dst, "signatures/hashes.txt", b"bbb\nccc\n")
    _put(dst, "quarantine_data/mine.quar")
    for _ in range(2):
        _run(probe, tmp_path, success=True)
        assert (tmp_path / f"remove-{source}").exists()
        assert (dst / "transfer_from.txt").exists() == switch
        assert (dst / "quarantine_data/mine.quar").read_bytes() == b"test"
        assert (dst / "quarantine_data/a.quar").read_bytes() == bytes(range(256))
        assert (dst / "quarantine_data/a.json").read_bytes() == b"{}"
        sub = "from-test" if switch else ""
        assert (dst / "logs" / sub / "sub/журнал.txt").read_bytes() == b"test"
        assert (dst / "reports" / sub).is_dir()
        assert sorted((dst / "signatures/hashes.txt").read_text(encoding="utf-8").splitlines()) == [
            "aaa", "bbb", "ccc"]


@pytest.mark.parametrize("fault", ["no-exe", "error", "skipped"])
def test_copy_errors_prevent_cleanup(probe, tmp_path, fault):
    original = _put(tmp_path, "old/app/reports/отчёт.txt")
    (tmp_path / "target/app/reports").mkdir(parents=True)
    (tmp_path / fault).touch()
    _run(probe, tmp_path, success=False)
    assert original.read_bytes() == b"test"


def test_late_conflict_preserves_all_sources(probe, tmp_path):
    _put(tmp_path, "old/app/logs/a.txt")
    _put(tmp_path, "x86/app/reports/b.txt")
    (tmp_path / "switch").touch()
    a = _put(tmp_path, "other/app/quarantine_data/a.quar", b"abcd")
    b = _put(tmp_path, "target/app/quarantine_data/a.quar", b"ABCD")
    os.utime(a, ns=(b.stat().st_atime_ns, b.stat().st_mtime_ns))
    _run(probe, tmp_path, success=False)
    assert (tmp_path / "target/app/reports/b.txt").is_file()
    assert a.read_bytes() == b"abcd" and b.read_bytes() == b"ABCD"
    assert (tmp_path / "resume-other").exists()
    assert not (tmp_path / "target/app/transfer_from.txt").exists()


def test_blocked_marker_keeps_other(probe, tmp_path):
    (tmp_path / "switch").touch()
    _put(tmp_path, "other/app/logs/sample.log")
    (tmp_path / "target/app/transfer_from.txt").mkdir(parents=True)
    _run(probe, tmp_path, success=False)
    assert (tmp_path / "resume-other").exists()


def test_real_robocopy_locked_source_then_retry(probe, tmp_path):
    import ctypes
    from ctypes import wintypes

    original = _put(tmp_path, "x86/app/quarantine_data/locked.quar")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.CreateFileW(str(original), 0x80000000, 0, None, 3, 0, None)
    assert handle != wintypes.HANDLE(-1).value
    try:
        _run(probe, tmp_path, success=False)
    finally:
        kernel.CloseHandle(handle)
    assert original.read_bytes() == b"test"
    _run(probe, tmp_path, success=True)
    assert (tmp_path / "remove-x86").is_file()
    assert (tmp_path / "target/app/quarantine_data/locked.quar").read_bytes() == b"test"


def test_failed_hash_merge_preserves_both_databases(probe, tmp_path):
    src = _put(tmp_path, "old/app/signatures/hashes.txt", b"aaa\n")
    dst = _put(tmp_path, "target/app/signatures/hashes.txt", b"bbb\n")
    temp = _put(tmp_path, "target/app/signatures/hashes.txt.transfer.tmp", b"unfinished")
    _run(probe, tmp_path, success=False)
    assert src.read_bytes() == b"aaa\n" and dst.read_bytes() == b"bbb\n"
    assert temp.read_bytes() == b"unfinished"
