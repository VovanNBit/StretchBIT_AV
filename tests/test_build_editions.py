"""Выбор редакций и подпись ZIP без запуска компилятора и установленной программы."""
import ast
import hashlib
import json
import sys
import zipfile
from pathlib import Path

import pytest

import deployment
from dev_tools import build_release as build
import updatecheck
from dev_tools.decompiler import package_decompiler


def write_artifact(path, data):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("data.txt", data)
    else:
        path.write_bytes(data)
    return path.read_bytes()


@pytest.fixture(autouse=True)
def opened(monkeypatch):
    calls = []

    def open_folder(path):
        sums = Path(path) / "SHA256SUMS"
        calls.append((Path(path), sums.read_bytes() if sums.exists() else None))

    monkeypatch.setattr(build.os, "startfile", open_folder, raising=False)
    return calls


def test_edition_conflict_before_build(monkeypatch, opened):
    monkeypatch.setattr(sys, "argv", ["dev_tools/build_release.py", "--test", "--release", "--installer"])
    monkeypatch.setattr(build, "find_iscc", lambda: pytest.fail("Началась подготовка сборки"))
    with pytest.raises(SystemExit) as exc:
        build.main()
    assert exc.value.code == 2
    assert not opened


@pytest.mark.parametrize("edition_name", ["test", "release"])
def test_shared_exclusions_only_from_project(tmp_path, monkeypatch, edition_name):
    from scanner import exclusions, overrides
    from diag import edition
    installed = tmp_path / "Program Files" / build.EDITIONS["test"] / "app" / "signatures"
    installed.mkdir(parents=True)
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "Program Files"))
    monkeypatch.setattr(build, "ROOT", tmp_path)
    monkeypatch.setattr(edition, "_PROJECT", tmp_path)
    signatures = tmp_path / "signatures"
    monkeypatch.setattr(overrides, "RELEASE_FILE", signatures / "release_overrides.json")
    monkeypatch.setattr(exclusions, "RELEASE_FILE", signatures / "release_exclusions.json")
    monkeypatch.setattr(overrides, "OVERRIDES_FILE", tmp_path / "personal.json")
    overrides.OVERRIDES_FILE.write_text('{"rules":{"personal":{}}}', encoding="utf-8")
    (installed / "release_overrides.json").write_text('{"rules":{"installed":{}}}', encoding="utf-8")
    (installed / "release_exclusions.json").write_text('{"network":{"installed":{}}}', encoding="utf-8")
    overrides.disable_rule("shared")
    exclusions.add("network", "shared", "sample")
    (signatures / "overrides.json").write_text('{"rules":{"legacy":{}}}', encoding="utf-8")
    app = tmp_path / "dist" / build.EDITIONS[edition_name] / "app"
    build.copy_signatures(app)
    target = app / "signatures"
    assert {p.name for p in target.iterdir()} == set(build.RELEASE_SIGNATURES)
    assert set(overrides.read_file(target / "release_overrides.json")["rules"]) == {"shared"}
    assert set(json.loads((target / "release_exclusions.json").read_bytes())["network"]) == {"shared"}


@pytest.mark.parametrize("isolated", [False, True])
@pytest.mark.parametrize("editions", [("test",), ("release",), ("release", "test")])
@pytest.mark.parametrize("formats", [(), ("--zip",), ("--installer",), ("--zip", "--installer"),
                                     ("--zip", "--installer", "--sha_R"),
                                     ("--zip", "--installer", "--sha_T"),
                                     ("--zip", "--no-open")])
def test_build_selection(tmp_path, monkeypatch, editions, formats, opened, isolated):
    flags = ["--" + editions[0]] if len(editions) == 1 else []
    if isolated:
        flags.append("--isolated")
    monkeypatch.setattr(sys, "argv", ["dev_tools/build_release.py", *flags, *formats])
    monkeypatch.setattr(build, "ROOT", tmp_path)
    monkeypatch.setattr(build, "ISOLATED", isolated)
    dist = tmp_path / "dist" / (build.appinfo.VERSION if isolated else "")
    monkeypatch.setattr(build, "DIST", dist / build.NAME)
    out = build.output_dir()
    out.mkdir(parents=True)
    for path in ("LICENSE", "docs/EULA.txt", "docs/PRIVACY.txt", "installer.iss", "ui/assets/icon.ico"):
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text("legal", encoding="utf-8")
    preserved = []
    for edition, name in build.EDITIONS.items():
        if edition not in editions:
            (dist / name).mkdir(parents=True)
            preserved.extend([dist / name / "keep", out / f"{name}-{build.appinfo.VERSION}.zip",
                              out / f"{name}-{build.appinfo.VERSION}-setup.exe"])
    original = {path: write_artifact(path, b"previous") for path in preserved}
    build.write_sums(preserved[1:])
    compiles, installers, verified = [], [], []
    settings = {}

    def compile_app(cmd, **kwargs):
        if str(cmd[0]).endswith("csc.exe"):
            output = Path(next(arg[5:] for arg in cmd if arg.startswith("/out:")))
            assert output.name == "StretchBIT-Setup.exe"
            assert " StretchBIT.exe" in output.with_suffix(".txt").read_text(encoding="utf-8")
            output.write_bytes(b"launcher")
            return
        assert cmd[1:3] == ["-m", "PyInstaller"]
        args = cmd[cmd.index(str(tmp_path / "StretchBIT.spec")) + 1:]
        assert args[:-2] == (["--", "--test"] if editions == ("test",) else ["--"])
        assert args[-2] == "--distribution-hook"
        hook = Path(args[-1]).read_text(encoding="utf-8")
        settings.update(ast.literal_eval(hook.split("sys._stretchbit_distribution = ", 1)[1]))
        assert settings.keys() == {"archive_public_key"}
        target = Path(cmd[cmd.index("--distpath") + 1]) / build.EDITIONS[editions[0]]
        compiles.append(target)
        (target / "app").mkdir(parents=True)
        (target / "StretchBIT.exe").write_bytes(b"app")

    def installer(folder, edition, reports_url, *, destination, scanner):
        assert isinstance(scanner, build.Scanner)
        assert not reports_url
        assert folder.name == build.EDITIONS[edition]
        assert not (folder / build.DIST_MARKER).exists()
        installers.append(edition)
        target = destination / f"{folder.name}-{build.appinfo.VERSION}-setup.exe"
        target.write_bytes(b"setup")
        return target

    def sources(path):
        pytest.fail("Обычная сборка не должна создавать архив исходников")

    monkeypatch.setattr(build.subprocess, "run", compile_app)
    # compile_app создаёт трёхбайтовую заглушку. Настоящий формат проверяет test_secret_scan.
    monkeypatch.setattr(build.Scanner, "_pyinstaller", lambda self, path: None)
    monkeypatch.setattr(build, "find_iscc", lambda: "ISCC.exe")
    monkeypatch.setattr(build, "make_installer", installer)
    for name in ("check_windivert", "build_amsi", "copy_vpn_cores", "copy_decompilers",
                 "copy_signatures", "copy_windivert"):
        monkeypatch.setattr(build, name, lambda *args: None)
    monkeypatch.setattr(package_decompiler, "prepare", lambda: None)
    monkeypatch.setattr(package_decompiler, "verify", lambda app: verified.append(app.parent.name))
    monkeypatch.setattr(package_decompiler, "source_archive", sources)
    build.main()

    assert opened == ([] if "--no-open" in formats else [(out, (out / "SHA256SUMS").read_bytes())])
    assert compiles == [dist / build.EDITIONS[editions[0]]]
    assert verified == [build.EDITIONS[e] for e in editions]
    assert installers == (list(editions) if "--installer" in formats else [])
    for path in preserved:
        assert path.read_bytes() == original[path]
    for edition in editions:
        name = build.EDITIONS[edition]
        folder = dist / name
        assert (folder / "app/edition.txt").read_text() == edition
        assert not (folder / "archive-files.json").exists() and not (folder / "release.json").exists()
        assert not (folder / "app/release.json").exists()
        raw = (folder / "app/archive-files.json").read_bytes()
        manifest = deployment.parse_manifest(raw, settings["archive_public_key"])
        assert manifest["format"] == 2 and manifest["version"] == build.appinfo.VERSION
        assert "app/archive-files.json" not in manifest["files"]
        assert manifest["edition"] == edition and build.DIST_MARKER not in manifest["files"]
        assert (folder / build.DIST_MARKER).exists() == (edition == "test" and not isolated)
        archive = out / f"{name}-{build.appinfo.VERSION}.zip"
        assert archive.exists() == ("--zip" in formats)
        if archive.exists():
            with zipfile.ZipFile(archive) as z:
                launcher = f"{name}/StretchBIT-Setup.exe"
                assert hashlib.sha256(z.read(launcher)).hexdigest() == manifest["setup"]
                assert z.read(f"{name}/package/app/edition.txt") == edition.encode()
                assert z.read(f"{name}/package/app/archive-files.json") == raw
                files = {f"{name}/package/{entry}" for entry in manifest["files"]}
                assert set(z.namelist()) == files | {launcher, f"{name}/package/app/archive-files.json"}
    sums = (out / "SHA256SUMS").read_text().splitlines()
    expected = [f for f in out.iterdir() if f.name != "SHA256SUMS"]
    if "--sha_R" in formats:
        expected = [f for f in expected if not f.name.startswith(f"{build.NAME}-test-")]
    if "--sha_T" in formats:
        expected = [f for f in expected if f.name.startswith(f"{build.NAME}-test-")]
    assert sorted(sums) == sorted(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}"
                                  for f in expected)


@pytest.mark.parametrize("name", ["archive-files.json", "release.json", "app/release.json"])
def test_local_archive_rejects_stale_metadata(tmp_path, monkeypatch, name):
    monkeypatch.setattr(build, "ROOT", tmp_path)
    (tmp_path / "LICENSE").write_text("MIT")
    folder = tmp_path / "package"
    (folder / "app").mkdir(parents=True)
    (folder / "app/edition.txt").write_text("test")
    (folder / name).write_bytes(b"old")
    scanner = build.Scanner(tmp_path)
    key = build.prepare_archive_key({}, scanner)
    with pytest.raises(ValueError, match="Пересоберите каталог"):
        build.prepare_archive(folder, archive_key=key, scanner=scanner)
    assert (folder / name).read_bytes() == b"old"
    assert not (folder / deployment.MANIFEST).exists()


@pytest.mark.parametrize("isolated", [False, True])
def test_sums_only_switch_editions_and_recompute_from_disk(tmp_path, monkeypatch, isolated, opened):
    monkeypatch.setattr(build, "ROOT", tmp_path)
    monkeypatch.setattr(build, "ISOLATED", isolated)
    monkeypatch.setattr(build, "check_windivert", lambda: pytest.fail("Началась подготовка сборки"))
    out = build.output_dir()
    out.mkdir(parents=True)
    version = build.appinfo.VERSION
    release = [out / f"{build.NAME}-{version}{suffix}" for suffix in (".zip", "-setup.exe")]
    test = [out / f"{build.NAME}-test-{version}{suffix}" for suffix in (".zip", "-setup.exe")]
    source = out / f"{build.NAME}-{version}-rizin-source.zip"
    other = out / f"{build.NAME}-0.0.1.zip"
    for path in [*release, *test, source, other]:
        write_artifact(path, path.name.encode())
    sums = out / "SHA256SUMS"
    sums.write_text(f"{'0' * 64}  {other.name}\n", encoding="utf-8")

    def check(expected):
        lines = sums.read_text(encoding="utf-8")
        assert len(lines.splitlines()) == len(expected)
        assert updatecheck.parse_sums(lines) == {
            f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in expected}

    argv = ["dev_tools/build_release.py", "--isolated"] if isolated else ["dev_tools/build_release.py"]
    for flags, files in [(["--sha_R"], release), (["--sha_T"], test),
                         (["--sha_R", "--sha_T"], release + test)]:
        monkeypatch.setattr(sys, "argv", [*argv, *flags])
        build.main()
        check(files)
    assert not opened
    write_artifact(release[0], b"rebuilt")
    test[1].unlink()
    build.package_sums()
    check([*release, test[0], source])


def test_missing_selected_packages_preserve_existing_sums(tmp_path, monkeypatch, opened):
    monkeypatch.setattr(build, "output_dir", lambda: tmp_path)
    monkeypatch.setattr(sys, "argv", ["dev_tools/build_release.py", "--sha_T"])
    release = tmp_path / f"{build.NAME}-{build.appinfo.VERSION}.zip"
    release.write_bytes(b"release")
    sums = build.write_sums([release])
    before = sums.read_bytes()
    with pytest.raises(SystemExit, match="SHA256SUMS не изменён"):
        build.main()
    assert sums.read_bytes() == before
    assert not opened


def test_open_release_directory_and_handle_explorer_error(tmp_path, monkeypatch, opened, capsys):
    monkeypatch.setattr(build, "ROOT", tmp_path)
    monkeypatch.setattr(build, "ISOLATED", False)
    build.open_output_dir()
    assert opened == [(tmp_path / "release", None)]

    def fail(path):
        raise OSError("Explorer")

    monkeypatch.setattr(build.os, "startfile", fail)
    build.open_output_dir()
    assert "Explorer" in capsys.readouterr().err


def test_riz_source_only_produces_source_and_updates_hashes(tmp_path, monkeypatch, opened):
    monkeypatch.setattr(sys, "argv", ["dev_tools/build_release.py", "--riz_source"])
    monkeypatch.setattr(build, "ROOT", tmp_path)
    monkeypatch.setattr(build, "output_dir", lambda: tmp_path)
    checked = []
    monkeypatch.setattr(package_decompiler, "prepare_sources", lambda: checked.append(True))
    monkeypatch.setattr(package_decompiler, "prepare", lambda: pytest.fail("Запущена компиляция"))
    old = tmp_path / f"{build.NAME}-{build.appinfo.VERSION}.zip"
    original = write_artifact(old, b"app")
    build.write_sums([old])

    def sources(path):
        write_artifact(path, b"source")
        return path

    monkeypatch.setattr(package_decompiler, "source_archive", sources)
    build.main()
    assert not opened
    archive = tmp_path / f"{build.NAME}-{build.appinfo.VERSION}-rizin-source.zip"
    assert checked == [True] and old.read_bytes() == original
    with zipfile.ZipFile(archive) as z:
        assert z.read("data.txt") == b"source"
    assert sorted((tmp_path / "SHA256SUMS").read_text().splitlines()) == sorted(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}" for p in (old, archive))


@pytest.mark.parametrize("flag", ["--test", "--release", "--zip", "--installer", "--sign", "--no-windivert",
                                  "--sha_R", "--sha_T"])
def test_riz_source_is_separate(monkeypatch, flag):
    monkeypatch.setattr(sys, "argv", ["dev_tools/build_release.py", "--riz_source", flag])
    with pytest.raises(SystemExit) as exc:
        build.parse_args()
    assert exc.value.code == 2
