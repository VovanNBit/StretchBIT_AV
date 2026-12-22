"""Проверка сборщика без компиляции приложения и без реальных ключей."""
import base64
import io
import json
from pathlib import Path
import subprocess
import sys
import zipfile

import pytest
from PyInstaller.archive.writers import CArchiveWriter, ZlibArchiveWriter

from dev_tools import build_release as build
from dev_tools import secret_scan
from dev_tools.decompiler import package_decompiler
from dev_tools.secret_scan import Scanner, UnsafePackage

SAMPLE = "example-secret-for-test-84721490"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    for name in ("ABUSECH_AUTH_KEY", "FEEDS_SIGN_KEY", "SBIT_SIGN_PASSWORD", "GITHUB_TOKEN", "GH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(build, "ROOT", tmp_path)
    monkeypatch.setattr(build, "DIST", tmp_path / "dist" / build.NAME)
    monkeypatch.setattr(build, "ISOLATED", False)
    monkeypatch.setattr(build, "open_output_dir", lambda: pytest.fail("Открыта папка после отказа"))


def packed(name, data):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, data)
    return buffer.getvalue()


def pyinstaller_app(root, module="hello", hook="ok"):
    # Настоящие контейнеры PyInstaller, но без загрузчика и запуска кода.
    pyz = root / "PYZ.pyz"
    code = compile(f"value = {module!r}", "example.py", "exec")
    ZlibArchiveWriter(str(pyz), [("example", "example.py", "PYMODULE")], {"example": code})
    script = root / "hook.py"
    script.write_text(f"value = {hook!r}", encoding="utf-8")
    exe = root / "StretchBIT.exe"
    CArchiveWriter(str(exe), [("hook", str(script), True, "s"),
                              ("PYZ.pyz", str(pyz), False, "z")], "python312.dll")
    return exe


@pytest.mark.parametrize("key", ["ABUSECH_AUTH_KEY", "FEEDS_SIGN_KEY", "SBIT_SIGN_PASSWORD", "GH_TOKEN"])
@pytest.mark.parametrize("encoding", ["utf8", "utf-16le", "base64"])
def test_secret_crosses_block_boundary(tmp_path, monkeypatch, key, encoding):
    monkeypatch.setenv(key, SAMPLE)
    path = tmp_path / "data.dll"
    raw = base64.b64encode(SAMPLE.encode()) if encoding == "base64" else SAMPLE.encode(encoding)
    path.write_bytes(b"x" * (secret_scan._BLOCK - 2) + raw)
    with pytest.raises(UnsafePackage, match="секрет") as error:
        Scanner(tmp_path).file(path)
    assert SAMPLE not in str(error.value)


def test_local_and_environment_keys_are_both_checked(tmp_path, monkeypatch):
    (tmp_path / "signatures").mkdir()
    key = tmp_path / "signatures/.abusech_key"
    key.write_text(SAMPLE + "\n", encoding="utf-8-sig")
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "separate-env-test-value")
    guard = Scanner(tmp_path)
    for data in (SAMPLE.encode(), b"separate-env-test-value"):
        with pytest.raises(UnsafePackage):
            guard.check_bytes(data, "данных")
    assert key.exists()


@pytest.mark.parametrize("name", [".env", "project/.db_credentials", "config/.abusech_key",
                                  "myav-private/a", "d/Distribution.JSON", "dir/demo.PFX",
                                  "diagnostics-release-abc/client.bin"])
def test_forbidden_names_in_nested_zip(tmp_path, name):
    bundle = tmp_path / "bundle.zip"
    bundle.write_bytes(packed("inner.zip", packed(name, b"test")))
    with pytest.raises(UnsafePackage, match="закрытый файл"):
        Scanner(tmp_path).file(bundle)


def test_private_key_requires_body_and_open_key_is_allowed(tmp_path):
    guard = Scanner(tmp_path)
    header = b"-----BEGIN PRIVATE KEY-----"
    guard.check_bytes(header + b"\x00", "Qt")
    guard.check_bytes(build.appinfo.FEEDS_PUBLIC_KEY.encode(), "ключе проверки")
    guard.check_bytes(b'os.environ.get("ABUSECH_AUTH_KEY")', "исходниках")
    for data in (header + b"\r\n" + b"A" * 48, b'{"DB_PASS":"example-password"}',
                 b"ghp_" + b"A" * 36, b'FEEDS_SIGN_KEY=' + b"b" * 64,
                 b'X-StretchBIT-Key: ' + b'1' * 64, b'API_KEY=example-secret'):
        for payload in (data, data.decode().encode("utf-16le")):
            with pytest.raises(UnsafePackage):
                guard.check_bytes(payload, "данных")


@pytest.mark.parametrize("where", ["module", "hook"])
def test_compressed_exe_and_zip_are_checked(tmp_path, monkeypatch, where):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", SAMPLE)
    guard = Scanner(tmp_path)
    guard.file(pyinstaller_app(tmp_path))
    exe = pyinstaller_app(tmp_path, **{where: SAMPLE})
    assert SAMPLE.encode() not in exe.read_bytes()
    bundle = tmp_path / "dist.zip"
    bundle.write_bytes(packed("StretchBIT/StretchBIT.exe", exe.read_bytes()))
    for file in (exe, bundle):
        with pytest.raises(UnsafePackage, match="локальный секрет"):
            guard.file(file)


@pytest.mark.parametrize("name", ["StretchBIT.exe", "release.zip"])
def test_unreadable_container_stops_build(tmp_path, name):
    bad = tmp_path / name
    bad.write_bytes(b"broken")
    with pytest.raises(UnsafePackage, match="Не удалось проверить"):
        Scanner(tmp_path).file(bad)


def test_leak_in_profile_prevents_compilation(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["build_release.py", "--release", "--zip"])
    monkeypatch.setenv("ABUSECH_AUTH_KEY", SAMPLE)
    folder = tmp_path / "myav-private"
    folder.mkdir()
    (folder / "distribution.json").write_text(json.dumps({"publisher": SAMPLE}), encoding="utf-8")
    monkeypatch.setattr(build, "check_windivert", lambda: pytest.fail("Начата сборка"))
    with pytest.raises(UnsafePackage) as error:
        build.main()
    streams = capsys.readouterr()
    assert SAMPLE not in streams.out + streams.err + str(error.value)


@pytest.mark.parametrize("flag", ["--sha_R", "--riz_source", "--release"])
def test_old_release_survives_rejection(tmp_path, monkeypatch, flag):
    out = build.output_dir()
    out.mkdir()
    monkeypatch.setenv("ABUSECH_AUTH_KEY", SAMPLE)
    monkeypatch.setattr(sys, "argv", ["build_release.py", flag])
    archive = out / f"{build.NAME}-{build.appinfo.VERSION}.zip"
    archive.write_bytes(packed("test", SAMPLE.encode() if flag == "--sha_R" else b"old"))
    (out / "SHA256SUMS").write_bytes(b"old hashes")
    before = {p.name: p.read_bytes() for p in out.iterdir()}

    def create(path):
        path.write_bytes(packed("file", SAMPLE.encode()))
        return path

    if flag == "--riz_source":
        monkeypatch.setattr(package_decompiler, "prepare_sources", lambda: None)
        monkeypatch.setattr(package_decompiler, "source_archive", create)
    if flag == "--release":
        monkeypatch.setattr(build, "build_packages", lambda args, stage, scanner: [create(stage / archive.name)])
    with pytest.raises(UnsafePackage):
        build.main()
    assert {p.name: p.read_bytes() for p in out.iterdir()} == before
    assert not list((tmp_path / "build").glob("sbit-packages-*"))


@pytest.mark.parametrize("edition", ["release", "test"])
@pytest.mark.parametrize("flags", [[], ["--zip"], ["--installer"]])
def test_leak_in_dist_stops_before_packaging(tmp_path, monkeypatch, edition, flags):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", SAMPLE)
    monkeypatch.setattr(sys, "argv", ["build_release.py", "--" + edition, *flags])
    for name in ("LICENSE", "installer.iss", "ui/assets/icon.ico"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"public")
    folder = build.DIST.parent / build.EDITIONS[edition]
    (folder / "app").mkdir(parents=True)
    (folder / "StretchBIT.exe").write_bytes(pyinstaller_app(tmp_path, hook=SAMPLE).read_bytes())
    monkeypatch.setattr(build, "run_pyinstaller", lambda *args: folder)
    monkeypatch.setattr(build, "find_iscc", lambda: "ISCC.exe")
    for name in ("check_windivert", "build_amsi", "copy_vpn_cores", "copy_decompilers",
                 "copy_signatures", "copy_windivert"):
        monkeypatch.setattr(build, name, lambda *args: None)
    monkeypatch.setattr(package_decompiler, "prepare", lambda: None)
    monkeypatch.setattr(package_decompiler, "verify", lambda *args: None)
    monkeypatch.setattr(build, "make_installer", lambda *a, **kw: pytest.fail("Вызван Inno Setup"))
    monkeypatch.setattr(build.shutil, "make_archive", lambda *a, **kw: pytest.fail("Создан ZIP"))
    with pytest.raises(UnsafePackage, match="локальный секрет"):
        build.main()
    assert not list(build.output_dir().iterdir())
    assert not (folder / build.DIST_MARKER).exists()


def test_unselected_installer_blocks_publication(tmp_path, monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", SAMPLE)
    stage = tmp_path / "stage"
    stage.mkdir()
    build.output_dir().mkdir()
    archive = stage / f"{build.NAME}-{build.appinfo.VERSION}.zip"
    archive.write_bytes(packed("file", b"ok"))
    setup = stage / f"{build.NAME}-test-{build.appinfo.VERSION}-setup.exe"
    setup.write_bytes(SAMPLE.encode())
    with pytest.raises(UnsafePackage):
        build.package_sums(["release"], staged=[archive, setup])
    assert not list(build.output_dir().iterdir())


@pytest.mark.parametrize("name", ["app/data.bin", "installer.iss", "ui/assets/icon.ico"])
def test_installer_inputs_are_checked_before_inno_setup(tmp_path, monkeypatch, name):
    monkeypatch.setenv("SBIT_SIGN_PASSWORD", SAMPLE)
    monkeypatch.setattr(build, "find_iscc", lambda: "ISCC.exe")
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("Вызван Inno Setup"))
    for item in ("app/data.bin", "installer.iss", "ui/assets/icon.ico"):
        path = (build.DIST if item.startswith("app/") else tmp_path) / item
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(SAMPLE.encode() if item == name else b"public")
    with pytest.raises(UnsafePackage, match="локальный секрет"):
        build.make_installer(build.DIST, "release")


def test_sign_error_redacts_password(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["build_release.py", "--sign"])
    monkeypatch.setattr(build, "find_signtool", lambda: Path("signtool.exe"))
    monkeypatch.setenv("SBIT_SIGN_PFX", "test.pfx")
    monkeypatch.setenv("SBIT_SIGN_PASSWORD", SAMPLE)

    def fail(cmd, **kwargs):
        assert SAMPLE in cmd and kwargs["capture_output"]
        raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(SystemExit, match="SignTool") as error:
        build.sign([tmp_path / "sample.exe"])
    streams = capsys.readouterr()
    assert SAMPLE not in str(error.value) + streams.out + streams.err
