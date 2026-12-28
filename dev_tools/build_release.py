"""Сборка: python dev_tools/build_release.py [--test | --release] [--zip] [--installer] [--sha_R] [--sha_T]
          [--sign] [--no-windivert] [--isolated] [--no-open] [--telemetry]

--telemetry оставляет только локальный сбор по кнопке. Без флага адрес и документы
берутся из myav-private. Чистая копия без профиля не отправляет диагностику.
--test собирает только тестовую редакцию, --release только релизную. Без них
обе редакции используют один запуск PyInstaller.
--sha_R и --sha_T выбирают хэши Release и Test в SHA256SUMS независимо от сборки.
Сами по себе, в том числе с --isolated, они пересчитывают хэши готовых пакетов.
Без этих ключей в список входят все готовые пакеты текущей версии и архив исходников.
--riz_source создаёт только архив исходников Rizin и rz-ghidra.
--no-open отключает открытие папки release после успешной сборки приложения.

--isolated создаёт подкаталоги версии в dist и release без привязки Test
к общим спискам проекта. Сначала подготовить SDK через dev_tools/decompiler/build_native_bridge.py.

1. PyInstaller по StretchBIT.spec → dist/StretchBIT (для --test сразу dist/StretchBIT-test).
2. Рядом кладутся ядра VPN (vpn/bin), инструменты декомпилятора (tools/bin) и из signatures —
   только файлы из Git (release_exclusions.json, release_overrides.json). Скачанных баз в
   сборке нет: первый запуск сразу их обновляет (db/last_update = 0). Файлов этого
   компьютера (белый список, исключения, своя база хэшей, ключ abuse.ch) — тоже нет.
3. Две версии (diag/edition.py): dist/StretchBIT — релизная, dist/StretchBIT-test — тестовая
   (кнопки «✓ Исправно», «✎ Комментарий», страница «Тестирование», подробный журнал).
   Редакция задаётся в app/edition.txt. Весь состав ZIP подписан в app/archive-files.json.
   Сетевые сборки дополнительно получают паспорт диагностики app/release.json.
4. Исключения и эталон diag/baseline.json берутся только из проекта. С ними работают
   gui.py, dev_tools/dev_gui.py и запущенная прямо из dist/StretchBIT-test локальная Test.
   Установщик и ZIP получают снимок без маркера разработки.
5. --zip — архивы release/StretchBIT-<версия>.zip и StretchBIT-test-<версия>.zip;
   --installer — установщики Inno Setup 6 (installer.iss, ISCC.exe): release/StretchBIT-
   <версия>-setup.exe ставит в C:\\Program Files\\StretchBIT, StretchBIT-test-...-setup.exe —
   в ...\\StretchBIT-test (прежнее C:\\Utils\\SBIT переносится); LZMA2, при удалении — флажок
   «Удалить все настройки пользователя».

6. WinDivert (native/windivert: WinDivert.dll и WinDivert64.sys, официальный выпуск, вне
   Git) — в app/native/windivert, по умолчанию: программа загружает только эту копию (в
   Program Files она закрыта от записи), по чужим папкам (zapret) больше не ищет. Нет файлов —
   сборка останавливается. --no-windivert — без него (TLS на вкладке «Сеть» тогда не
   работает). Microsoft Defender считает официальный архив WinDivert угрозой
   (Misleading:Win32/Malgent) — если остановит установщик у пользователя, см. исключения.
7. release/SHA256SUMS — хэши архивов и установщиков (по ним проверяет обновление
   updatecheck.py; файл выкладывается в выпуск GitHub вместе с ними).
8. --sign — подпись Authenticode (signtool из Windows SDK) StretchBIT.exe, библиотек AMSI и
   установщиков: сертификат — SBIT_SIGN_PFX (+ SBIT_SIGN_PASSWORD) или отпечаток в хранилище
   SBIT_SIGN_THUMBPRINT; метка времени — SBIT_SIGN_TIMESTAMP (по умолчанию DigiCert).

Журналы, карантин, кэш в сборку не попадают; настройки, журнал действий, профили VPN и пароль
администратора — в %APPDATA%\\StretchBitConfiguration[-test] (userdata.py), не в папке программы.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

import appinfo
from diag.edition import DIST_MARKER
from dev_tools.secret_scan import Scanner

NAME = appinfo.APP_NAME
ISOLATED = "--isolated" in sys.argv
DIST = ROOT / "dist" / (appinfo.VERSION if ISOLATED else "") / NAME


def output_dir():
    return ROOT / "release" / (appinfo.VERSION if ISOLATED else "")


EDITIONS = {"release": NAME, "test": f"{NAME}-test"}   # версия → папка в dist


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Сборка StretchBIT. По умолчанию собираются обе редакции.",
        epilog="Без --sha_R и --sha_T в SHA256SUMS входят все пакеты текущей версии. "
               "Сами по себе эти ключи пересчитывают хэши без пересборки.",
        allow_abbrev=False)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--test", dest="edition", action="store_const", const="test",
                       help="только тестовая редакция")
    group.add_argument("--release", dest="edition", action="store_const", const="release",
                       help="только релизная редакция")
    parser.add_argument("--telemetry", action="store_true",
                        help="только локальный сбор ZIP по кнопке, без сетевой диагностики")
    parser.add_argument("--zip", action="store_true", help="создать ZIP")
    parser.add_argument("--installer", action="store_true", help="создать установщик Inno Setup")
    parser.add_argument("--sha_R", dest="sha_editions", action="append_const", const="release",
                        help="включить в SHA256SUMS пакеты Release")
    parser.add_argument("--sha_T", dest="sha_editions", action="append_const", const="test",
                        help="включить в SHA256SUMS пакеты Test")
    parser.add_argument("--isolated", action="store_true", help="каталоги версии без привязки Test к проекту")
    parser.add_argument("--no-open", action="store_true", help="не открывать папку release после сборки")
    parser.add_argument("--sign", action="store_true", help="подписать EXE и библиотеки AMSI")
    parser.add_argument("--no-windivert", action="store_true", help="собрать без WinDivert")
    parser.add_argument("--riz_source", action="store_true", help="только архив исходников Rizin и rz-ghidra")
    args = parser.parse_args()
    build_requested = args.edition or args.zip or args.installer or args.sign or args.no_windivert or args.telemetry
    if args.riz_source and (build_requested or args.sha_editions):
        parser.error("--riz_source запускается отдельно от сборки приложения и выбора редакций SHA256SUMS")
    args.sums_only = bool(args.sha_editions and not build_requested)
    return args


# из signatures/ в сборку — только эти файлы (они в Git); базы скачиваются при первом запуске
RELEASE_SIGNATURES = ("release_exclusions.json", "release_overrides.json")
# файлы signatures/, которые принадлежат только этому компьютеру (или секретны)
LOCAL_ONLY = {"whitelist.json", "exclusions.json", "overrides.json", "hashes.txt",
              ".abusech_key"}


def build_amsi() -> None:
    """Провайдер AMSI (native/amsi): собрать, если библиотек ещё нет."""
    bin_dir = ROOT / "native" / "amsi" / "bin"
    if all((bin_dir / name).is_file() for name in ("sbit_amsi64.dll", "sbit_amsi32.dll")):
        return
    print("Собираю провайдер AMSI (native/amsi/build.py)...")
    subprocess.run([sys.executable, str(ROOT / "native" / "amsi" / "build.py")], check=True,
                   cwd=ROOT)


def run_pyinstaller(edition: str, profile) -> Path:
    # Аргументы после -- получает сам spec. Имя EXE у обеих редакций одинаковое.
    spec_args = ["--test"] if edition == "test" else []
    with tempfile.TemporaryDirectory(prefix="sbit-build-") as folder:
        if profile.settings:
            hook = Path(folder) / "stretchbit_distribution.py"
            profile.write_hook(hook)
            spec_args.extend(["--distribution-hook", str(hook)])
        subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
                        "--distpath", str(DIST.parent), "--workpath", str(ROOT / "build" / "pyinstaller"),
                        str(ROOT / "StretchBIT.spec"), *(["--", *spec_args] if spec_args else [])],
                       check=True, cwd=ROOT)
    return DIST.parent / EDITIONS[edition]


def copy_vpn_cores(app: Path) -> None:
    src = ROOT / "vpn" / "bin"
    if not (src / "xray.exe").exists():
        print("! vpn/bin без xray.exe — VPN в сборке работать не будет")
    shutil.copytree(src, app / "vpn" / "bin", dirs_exist_ok=True)


def copy_decompilers(app: Path) -> None:
    """Общие инструменты и один проверенный комплект Rizin, Ghidra и C++23."""
    src = ROOT / "tools" / "bin"
    if not (src / "dotnet" / "sbit-dotnet.exe").exists():
        print("! tools/bin без sbit-dotnet.exe — сначала python dev_tools/decompiler/build_tools.py")
    if src.is_dir():
        shutil.copytree(src, app / "tools" / "bin", dirs_exist_ok=True,
                        ignore=lambda folder, _: {"rizin", "native-analysis"} if Path(folder) == src else set())
    from dev_tools.decompiler.package_decompiler import package
    package(app)


def copy_signatures(app: Path) -> None:
    """Только файлы из Git: скачанные базы (feeds, netfeeds, rules) не входят — ~70 МБ,
    а первый запуск всё равно сразу их обновляет."""
    src, dst = ROOT / "signatures", app / "signatures"
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    for name in RELEASE_SIGNATURES:
        shutil.copy2(src / name, dst / name)
    leaked = [p for p in dst.rglob("*") if p.name in LOCAL_ONLY]
    if leaked:
        raise SystemExit(f"В сборку попали локальные файлы: {leaked}")


WINDIVERT_SRC = ROOT / "native" / "windivert"
WINDIVERT_FILES = ("WinDivert.dll", "WinDivert64.sys")


def check_windivert() -> None:
    """До сборки: WinDivert на месте (иначе — остановка, а не сборка без TLS)."""
    if "--no-windivert" in sys.argv:
        return
    missing = [n for n in WINDIVERT_FILES if not (WINDIVERT_SRC / n).is_file()]
    if missing:
        raise SystemExit(f"Нет {', '.join(missing)} в native/windivert (официальный выпуск "
                         "WinDivert 2.2, см. native/windivert/THIRD_PARTY.md) — положите их или "
                         "соберите с --no-windivert")


def copy_windivert(app: Path) -> None:
    """WinDivert для вкладки «TLS» (native/windivert, вне Git; THIRD_PARTY.md — версия и
    лицензия LGPL v3) — по умолчанию; --no-windivert — без него."""
    src, files = WINDIVERT_SRC, WINDIVERT_FILES
    dst = app / "native" / "windivert"
    if "--no-windivert" in sys.argv:
        shutil.rmtree(dst, ignore_errors=True)
        print("WinDivert в сборку не кладётся (--no-windivert): TLS на вкладке «Сеть» не "
              "будет работать")
        return
    dst.mkdir(parents=True, exist_ok=True)
    for name in (*files, "LICENSE", "THIRD_PARTY.md"):
        if (src / name).is_file():
            shutil.copy2(src / name, dst / name)


def find_signtool() -> Path | None:
    found = shutil.which("signtool")
    if found:
        return Path(found)
    kits = os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                        "Windows Kits", "10", "bin", "*", "x64", "signtool.exe")
    candidates = sorted(glob.glob(kits))
    return Path(candidates[-1]) if candidates else None


def sign(files: list[Path]) -> None:
    """Подпись Authenticode (--sign). Без сертификата — ошибка: подписать «как-нибудь»
    нельзя, а молча пропустить — значит выпустить неподписанное."""
    if "--sign" not in sys.argv or not files:
        return
    tool = find_signtool()
    if tool is None:
        raise SystemExit("Нет signtool.exe (Windows SDK) для --sign")
    args = [str(tool), "sign", "/fd", "SHA256", "/td", "SHA256",
            "/tr", os.environ.get("SBIT_SIGN_TIMESTAMP", "https://timestamp.digicert.com")]
    if os.environ.get("SBIT_SIGN_PFX"):
        args += ["/f", os.environ["SBIT_SIGN_PFX"]]
        if os.environ.get("SBIT_SIGN_PASSWORD"):
            args += ["/p", os.environ["SBIT_SIGN_PASSWORD"]]
    elif os.environ.get("SBIT_SIGN_THUMBPRINT"):
        args += ["/sha1", os.environ["SBIT_SIGN_THUMBPRINT"]]
    else:
        raise SystemExit("--sign: задайте SBIT_SIGN_PFX или SBIT_SIGN_THUMBPRINT")
    try:
        subprocess.run(args + [str(f) for f in files], check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        # В аргументах /p может находиться пароль сертификата.
        raise SystemExit("SignTool не смог подписать файлы. Проверьте сертификат и метку времени.") from None
    print("Подписано:", ", ".join(f.name for f in files))


def write_sums(files: list[Path], *, destination: Path | None = None) -> Path:
    """release/SHA256SUMS: «хэш  имя» (как sha256sum) — для проверки обновления."""
    out = (destination or output_dir()) / "SHA256SUMS"
    lines = []
    for path in sorted(files, key=lambda p: p.name):
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        lines.append(f"{digest}  {path.name}\n")
    out.write_text("".join(lines), encoding="utf-8")
    return out


def _staging(prefix: str):
    # Временные пакеты не должны попадать в Git или в папку готовых выпусков.
    folder = ROOT / "build"
    folder.mkdir(exist_ok=True, parents=True)
    return tempfile.TemporaryDirectory(prefix=prefix, dir=folder)


def package_sums(editions: list[str] | None = None, *, staged=(), scanner=None) -> Path:
    """Проверить все новые пакеты и старые файлы, которые войдут в SHA256SUMS."""
    folder = output_dir()
    scanner = scanner or Scanner(ROOT)
    pending = {path.name: path for path in staged}
    files = []
    for edition, name in EDITIONS.items():
        if editions and edition not in editions:
            continue
        for suffix in (".zip", "-setup.exe"):
            filename = f"{name}-{appinfo.VERSION}{suffix}"
            path = pending.get(filename, folder / filename)
            if path.is_file():
                files.append(path)
    filename = f"{NAME}-{appinfo.VERSION}-rizin-source.zip"
    source = pending.get(filename, folder / filename)
    if not editions and source.is_file():
        files.append(source)
    if not files:
        raise SystemExit(f"Нет подходящих пакетов версии {appinfo.VERSION} в {folder}. SHA256SUMS не изменён.")
    # --sha_R/--sha_T ограничивают только список хэшей, а не проверки безопасности.
    for path in dict.fromkeys([*staged, *files]):
        scanner.file(path)
    with _staging("sbit-sums-") as tmp:
        sums = write_sums(files, destination=Path(tmp))
        for path in staged:
            path.replace(folder / path.name)
        return sums.replace(folder / sums.name)


def open_output_dir() -> None:
    """Сбой Проводника не отменяет готовую сборку."""
    if hasattr(os, "startfile"):
        try:
            os.startfile(str(output_dir()))
        except OSError as error:
            print(f"Не удалось открыть папку {output_dir()}: {error}", file=sys.stderr)


def make_editions(source: Path, editions: tuple[str, ...]) -> dict[str, Path]:
    """Копировать готовую папку только при сборке сразу двух редакций."""
    folders = {}
    for edition in editions:
        target = source.parent / EDITIONS[edition]
        if target != source:
            if target.exists():
                shutil.rmtree(target)
            shutil.copytree(source, target)
        (target / "app" / "edition.txt").write_text(edition, encoding="utf-8")
        (target / "app" / "install-mode.json").write_text(
            '{"installed_with_service": false}\n', encoding="utf-8")
        folders[edition] = target
    return folders


def prepare_archive_key(settings: dict, scanner: Scanner) -> bytes:
    """Один ключ для одного запуска PyInstaller. В EXE попадает только открытая часть."""
    import ed25519

    key = secrets.token_bytes(32)
    scanner.protect_signer(key)
    settings["archive_public_key"] = ed25519.public_key(key).hex()
    return key


def build_setup(output: Path, files: dict, scanner: Scanner) -> None:
    """Самостоятельный загрузчик .NET Framework. В ресурсе только список хэшей."""
    compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    source = Path(__file__).with_name("archive_setup.cs")
    scanner.file(source)
    resource = output.with_suffix(".txt")
    resource.write_text("".join(f"{digest} {path}\n" for path, digest in files.items()), encoding="utf-8")
    subprocess.run([str(compiler), "/nologo", "/target:winexe", "/platform:x64", "/optimize+",
                    "/codepage:65001", "/r:System.Windows.Forms.dll", f"/resource:{resource},checksums",
                    f"/out:{output}", str(source)], check=True)
    sign([output])
    scanner.file(output)


def prepare_archive(folder: Path, *, archive_key: bytes, scanner: Scanner | None = None, signer=None,
                    setup: Path | None = None) -> None:
    import deployment
    import ed25519
    from diag import release

    scanner = scanner or Scanner(ROOT)
    scanner.protect_signer(archive_key)
    if (folder / "archive-files.json").exists() or (folder / "release.json").exists():
        raise ValueError("В корне найдены метаданные прежней сборки. Пересоберите каталог.")
    # Текст виден рядом с EXE ещё до запуска; рабочая копия для диалога лежит в app/docs.
    shutil.copy2(ROOT / "LICENSE", folder / "LICENSE")
    for name in ("EULA.txt", "PRIVACY.txt"):
        document = folder / "app" / "docs" / name
        if document.is_file():
            shutil.copy2(document, folder / name)
    if (folder / DIST_MARKER).exists():
        raise ValueError("Нельзя упаковать рабочую Test с маркером разработки")
    if (folder / deployment.READY_FILE).exists():
        raise ValueError("Нельзя архивировать уже настроенную рабочую копию")
    for name in ("cache", "logs", "reports", "quarantine_data", "vpn_profiles", "journal"):
        directory = folder / "app" / name
        if directory.exists() and any(path.is_file() for path in directory.rglob("*")):
            raise ValueError(f"В сборке найдены рабочие данные: app/{name}")
    edition_file = folder / "app" / "edition.txt"
    edition = edition_file.read_text(encoding="utf-8").strip()
    if edition not in ("release", "test"):
        raise ValueError("Неизвестная редакция архивной сборки")
    (folder / "app" / "install-mode.json").write_text(
        '{"installed_with_service": false}\n', encoding="utf-8")
    scanner.directory(folder)
    if (folder / release.FILE).exists() and signer is None:
        raise ValueError("Посторонний паспорт выпуска. Пересоберите каталог.")
    files = {}
    for path in sorted(folder.rglob("*")):
        if path.is_symlink():
            raise ValueError("Ссылки не включаются в архив программы")
        if path.is_file() and path.relative_to(folder).as_posix() not in (
                deployment.MANIFEST, deployment.READY_FILE, release.FILE):
            with path.open("rb") as stream:
                files[path.relative_to(folder).as_posix()] = hashlib.file_digest(stream, "sha256").hexdigest()
    if signer:
        passport = signer(files, edition)
        scanner.check_bytes(passport, "паспорте выпуска")
        (folder / release.FILE).write_bytes(passport)
        files[release.FILE] = hashlib.sha256(passport).hexdigest()
    manifest = {"format": 2, "edition": edition, "version": appinfo.VERSION, "files": files}
    if setup is not None:
        build_setup(setup, files, scanner)
        manifest["setup"] = hashlib.sha256(setup.read_bytes()).hexdigest()
    manifest["signature"] = ed25519.sign(archive_key, deployment.manifest_message(manifest)).hex()
    raw = json.dumps(manifest, ensure_ascii=False, sort_keys=True).encode("utf-8")
    scanner.check_bytes(raw, "манифесте ZIP")
    deployment.parse_manifest(raw, ed25519.public_key(archive_key).hex())
    (folder / deployment.MANIFEST).write_bytes(raw)


def make_zip(folder: Path, *, archive_key: bytes, destination: Path | None = None,
             scanner: Scanner | None = None, signer=None) -> Path:
    import deployment
    import ed25519
    out = (destination or output_dir()) / f"{folder.name}-{appinfo.VERSION}.zip"
    out.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sbit-bootstrap-") as work:
        setup = Path(work) / "StretchBIT-Setup.exe"
        prepare_archive(folder, archive_key=archive_key, scanner=scanner, signer=signer, setup=setup)
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.write(setup, f"{folder.name}/{setup.name}")
            data = deployment.parse_manifest((folder / deployment.MANIFEST).read_bytes(),
                                             ed25519.public_key(archive_key).hex())
            for name in [*data["files"], deployment.MANIFEST]:
                archive.write(folder / name, f"{folder.name}/package/{name}")
    return out


def find_iscc() -> Path | None:
    """ISCC.exe Inno Setup 6: PATH, Program Files, установка winget для пользователя."""
    found = shutil.which("ISCC") or shutil.which("iscc")
    if found:
        return Path(found)
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"),
                 os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs")):
        if base and (Path(base) / "Inno Setup 6" / "ISCC.exe").is_file():
            return Path(base) / "Inno Setup 6" / "ISCC.exe"
    return None


def installer_numeric_version(version: str) -> str:
    """Четыре числовых поля Windows; beta/rc остаются в текстовой версии."""
    core = version.split("-", 1)[0].split("+", 1)[0]
    if not re.fullmatch(r"\d+(?:\.\d+){0,3}", core, flags=re.ASCII):
        raise ValueError(f"Некорректная версия установщика: {version}")
    parts = [int(part) for part in core.split(".")]
    if any(part > 65535 for part in parts):
        raise ValueError(f"Версия установщика выходит за пределы Windows: {version}")
    return ".".join(str(part) for part in parts + [0] * (4 - len(parts)))


def make_installer(folder: Path, edition: str, reports_url: str = "", *,
                   destination: Path | None = None, scanner: Scanner | None = None) -> Path:
    """Установщик Inno Setup из готовой папки dist/<версия> (installer.iss)."""
    iscc = find_iscc()
    if iscc is None:
        raise SystemExit("Нет Inno Setup 6 (ISCC.exe): winget install JRSoftware.InnoSetup")
    from diag import consent
    from urllib.parse import urlsplit
    if scanner is None:
        # При отдельном вызове подготовка и проверка dist ещё не выполнялись.
        scanner = Scanner(ROOT)
        scanner.directory(folder)
    scanner.file(ROOT / "installer.iss", "сценарии установщика")
    scanner.file(ROOT / "ui/assets/icon.ico", "значке установщика")
    # Показать именно документы готовой сборки, а не другую редакцию из исходников.
    legal_text = consent.text(folder / "app", reports_url=reports_url)
    scanner.check_bytes(legal_text.encode("utf-8"), "тексте установщика")
    legal_file = ROOT / "build" / f"installer-legal-{edition}.txt"
    legal_file.parent.mkdir(parents=True, exist_ok=True)
    legal_file.write_text(legal_text, encoding="utf-8-sig")
    mode_file = legal_file.with_name(f"installer-mode-{edition}.json")
    mode_file.write_text('{"installed_with_service": true}\n', encoding="utf-8")
    legal_revision = hashlib.sha256(legal_text.encode("utf-8")).hexdigest()
    destination = destination or output_dir()
    subprocess.run([str(iscc), "/Q", f"/DEdition={edition}", f"/DAppVersion={appinfo.VERSION}",
                    f"/DAppNumericVersion={installer_numeric_version(appinfo.VERSION)}",
                    f"/DLegalFile={legal_file}", f"/DLegalRevision={legal_revision}",
                    *([f"/DReportsHost={urlsplit(reports_url).hostname}"] if reports_url else []),
                    f"/DInstallModeFile={mode_file}",
                    f"/DSourceDir={folder}", f"/DOutputDir={destination}",
                    str(ROOT / "installer.iss")], check=True, cwd=ROOT)
    return destination / f"{folder.name}-{appinfo.VERSION}-setup.exe"


def main() -> None:
    args = parse_args()
    scanner = Scanner(ROOT)
    if args.sums_only:
        print("Хэши:", package_sums(args.sha_editions, scanner=scanner))
        return
    folder = output_dir()
    folder.mkdir(exist_ok=True, parents=True)
    # До завершения всех проверок не заменяем файлы предыдущей сборки в release.
    with _staging("sbit-packages-") as tmp:
        staged = build_packages(args, Path(tmp), scanner)
        if staged or args.sha_editions:
            sums = package_sums(args.sha_editions, staged=staged, scanner=scanner)
            for path in staged:
                print("Пакет:", folder / path.name)
            print("Хэши:", sums)
    if args.riz_source:
        return
    if args.edition != "release" and not ISOLATED:
        (DIST.parent / EDITIONS["test"] / DIST_MARKER).touch()
    if not args.no_open:
        open_output_dir()


def build_packages(args, stage: Path, scanner: Scanner) -> list[Path]:
    from dev_tools.decompiler import package_decompiler
    if args.riz_source:
        package_decompiler.prepare_sources()
        return [package_decompiler.source_archive(stage / f"{NAME}-{appinfo.VERSION}-rizin-source.zip")]
    from dev_tools import distribution
    try:
        profile = distribution.load(ROOT, local=args.telemetry)
    except (OSError, ValueError) as error:
        raise SystemExit(f"Проверьте myav-private: {error}") from error
    archive_key = prepare_archive_key(profile.settings, scanner)
    signer = None
    if profile.settings.get("reports_url"):
        from dev_tools import report_signing
        signer = report_signing.prepare(ROOT, profile.settings, scanner)
    for value in profile.settings.values():
        if isinstance(value, str):
            scanner.check_bytes(value.encode(), "профиле издателя")
    for content in profile.documents.values():
        scanner.check_bytes(content, "документах издателя")
    reports_url = profile.settings.get("reports_url", "")
    print("Диагностика:", "HTTPS после согласия" if reports_url else "локальный ZIP по кнопке")
    editions = (args.edition,) if args.edition else tuple(EDITIONS)
    if args.installer and find_iscc() is None:
        raise SystemExit("Нет Inno Setup 6 (ISCC.exe): winget install JRSoftware.InnoSetup")
    check_windivert()
    package_decompiler.prepare()
    build_amsi()
    source = run_pyinstaller(editions[0], profile)
    app = source / "app"
    profile.install_documents(app)
    copy_vpn_cores(app)
    copy_decompilers(app)
    copy_signatures(app)
    copy_windivert(app)
    if args.sign:
        scanner.directory(source)
    sign([source / f"{NAME}.exe", *sorted((app / "native" / "amsi" / "bin").glob("*.dll"))])
    folders = make_editions(source, editions)
    staged = []
    for edition, folder in folders.items():
        package_decompiler.verify(folder / "app")
        if args.zip:
            staged.append(make_zip(folder, archive_key=archive_key, destination=stage, scanner=scanner, signer=signer))
        else:
            prepare_archive(folder, archive_key=archive_key, scanner=scanner, signer=signer)
        size = sum(p.stat().st_size for p in folder.rglob("*") if p.is_file()) / 2 ** 20
        print(f"Проверено ({edition}): {folder} ({size:.0f} МБ)")
        if args.installer:
            installer = make_installer(folder, edition, reports_url, destination=stage, scanner=scanner)
            sign([installer])
            staged.append(installer)
    return staged


if __name__ == "__main__":
    main()
