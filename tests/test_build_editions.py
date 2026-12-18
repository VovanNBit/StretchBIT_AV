"""Выбор редакций без запуска компилятора, подписи и установленной программы."""
import hashlib
import json
import sys
import zipfile
from pathlib import Path

import pytest

import build_release as build
from tools import package_decompiler


def test_edition_conflict_before_build(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["build_release.py", "--test", "--release", "--installer"])
    monkeypatch.setattr(build, "find_iscc", lambda: pytest.fail("Началась подготовка сборки"))
    with pytest.raises(SystemExit) as exc:
        build.main()
    assert exc.value.code == 2


@pytest.mark.parametrize("editions", [("test",), ("release",), ("release", "test")])
@pytest.mark.parametrize("formats", [(), ("--zip",), ("--installer",), ("--zip", "--installer")])
def test_build_selection(tmp_path, monkeypatch, editions, formats):
    flags = ["--" + editions[0]] if len(editions) == 1 else []
    monkeypatch.setattr(sys, "argv", ["build_release.py", "--isolated", *flags, *formats])
    monkeypatch.setattr(build, "ROOT", tmp_path)
    monkeypatch.setattr(build, "ISOLATED", True)
    dist = tmp_path / "dist" / build.appinfo.VERSION
    monkeypatch.setattr(build, "DIST", dist / build.NAME)
    out = build.output_dir()
    out.mkdir(parents=True)
    for path in ("LICENSE", "docs/EULA.txt", "docs/PRIVACY.txt"):
        (tmp_path / path).parent.mkdir(exist_ok=True)
        (tmp_path / path).write_text("legal", encoding="utf-8")
    preserved = []
    for edition, name in build.EDITIONS.items():
        if edition not in editions:
            (dist / name).mkdir(parents=True)
            preserved.extend([dist / name / "keep", out / f"{name}-{build.appinfo.VERSION}.zip",
                              out / f"{name}-{build.appinfo.VERSION}-setup.exe"])
    for path in preserved:
        path.write_bytes(b"previous")
    build.write_sums(preserved[1:])
    compiles, installers, verified = [], [], []

    def compile_app(cmd, **kwargs):
        assert cmd[1:3] == ["-m", "PyInstaller"]
        args = cmd[cmd.index(str(tmp_path / "StretchBIT.spec")) + 1:]
        assert args == (["--", "--test"] if editions == ("test",) else [])
        target = Path(cmd[cmd.index("--distpath") + 1]) / build.EDITIONS[editions[0]]
        compiles.append(target)
        (target / "app").mkdir(parents=True)
        (target / "StretchBIT.exe").write_bytes(b"app")

    def installer(folder, edition):
        assert folder.name == build.EDITIONS[edition]
        installers.append(edition)
        target = out / f"{folder.name}-{build.appinfo.VERSION}-setup.exe"
        target.write_bytes(b"setup")
        return target

    def sources(path):
        pytest.fail("Обычная сборка не должна создавать архив исходников")

    monkeypatch.setattr(build.subprocess, "run", compile_app)
    monkeypatch.setattr(build, "find_iscc", lambda: "ISCC.exe")
    monkeypatch.setattr(build, "make_installer", installer)
    for name in ("check_windivert", "build_amsi", "copy_vpn_cores", "copy_decompilers",
                 "copy_signatures", "copy_windivert"):
        monkeypatch.setattr(build, name, lambda *args: None)
    monkeypatch.setattr(package_decompiler, "prepare", lambda: None)
    monkeypatch.setattr(package_decompiler, "verify", lambda app: verified.append(app.parent.name))
    monkeypatch.setattr(package_decompiler, "source_archive", sources)
    build.main()

    assert compiles == [dist / build.EDITIONS[editions[0]]]
    assert verified == [build.EDITIONS[e] for e in editions]
    assert installers == (list(editions) if "--installer" in formats else [])
    for path in preserved:
        assert path.read_bytes() == b"previous"
    for edition in editions:
        name = build.EDITIONS[edition]
        folder = dist / name
        assert (folder / "app/edition.txt").read_text() == edition
        assert json.loads((folder / "archive-files.json").read_bytes())["edition"] == edition
        archive = out / f"{name}-{build.appinfo.VERSION}.zip"
        assert archive.exists() == ("--zip" in formats)
        if archive.exists():
            with zipfile.ZipFile(archive) as z:
                assert z.read(f"{name}/app/edition.txt") == edition.encode()
    sums = (out / "SHA256SUMS").read_text().splitlines()
    assert sorted(sums) == sorted(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}"
                                  for f in out.iterdir() if f.name != "SHA256SUMS")


def test_riz_source_only_produces_source_and_updates_hashes(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["build_release.py", "--riz_source"])
    monkeypatch.setattr(build, "output_dir", lambda: tmp_path)
    checked = []
    monkeypatch.setattr(package_decompiler, "prepare_sources", lambda: checked.append(True))
    monkeypatch.setattr(package_decompiler, "prepare", lambda: pytest.fail("Запущена компиляция"))
    old = tmp_path / f"{build.NAME}-{build.appinfo.VERSION}.zip"
    old.write_bytes(b"app")
    build.write_sums([old])

    def sources(path):
        path.write_bytes(b"source")
        return path

    monkeypatch.setattr(package_decompiler, "source_archive", sources)
    build.main()
    archive = tmp_path / f"{build.NAME}-{build.appinfo.VERSION}-rizin-source.zip"
    assert checked == [True] and old.read_bytes() == b"app"
    assert archive.read_bytes() == b"source"
    assert sorted((tmp_path / "SHA256SUMS").read_text().splitlines()) == sorted(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}" for p in (old, archive))


@pytest.mark.parametrize("flag", ["--test", "--release", "--zip", "--installer", "--sign", "--no-windivert"])
def test_riz_source_is_separate(monkeypatch, flag):
    monkeypatch.setattr(sys, "argv", ["build_release.py", "--riz_source", flag])
    with pytest.raises(SystemExit) as exc:
        build.parse_args()
    assert exc.value.code == 2
