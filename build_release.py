"""Сборка: python build_release.py [--test | --release] [--zip] [--installer] [--sign] [--no-windivert] [--isolated]

--test собирает только тестовую редакцию, --release только релизную. Без них
обе редакции используют один запуск PyInstaller.
--riz_source создаёт только архив исходников Rizin и rz-ghidra.

--isolated создаёт подкаталоги версии в dist и release без импорта локальных отметок
и исключений. Сначала подготовить SDK через tools/build_native_bridge.py.

1. PyInstaller по StretchBIT.spec → dist/StretchBIT (для --test сразу dist/StretchBIT-test).
2. Рядом кладутся ядра VPN (vpn/bin), инструменты декомпилятора (tools/bin) и из signatures —
   только файлы из Git (release_exclusions.json, release_overrides.json). Скачанных баз в
   сборке нет: первый запуск сразу их обновляет (db/last_update = 0). Файлов этого
   компьютера (белый список, исключения, своя база хэшей, ключ abuse.ch) — тоже нет.
3. Две версии (diag/edition.py): dist/StretchBIT — релизная, dist/StretchBIT-test — тестовая
   (кнопки «✓ Исправно», «✎ Комментарий», страница «Тестирование», подробный журнал).
   Отличаются только файлом app/edition.txt.
4. Эталон исправных функций diag/baseline.json входит в обе. Перед сборкой в него
   добавляются отметки из установленной тестовой версии (Program Files\\StretchBIT-test), если там новее,
   а в signatures/release_overrides.json и release_exclusions.json — её исключения.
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
import shutil
import subprocess
import sys
from pathlib import Path

import appinfo

ROOT = Path(__file__).resolve().parent
NAME = appinfo.APP_NAME
ISOLATED = "--isolated" in sys.argv
DIST = ROOT / "dist" / (appinfo.VERSION if ISOLATED else "") / NAME


def output_dir():
    return ROOT / "release" / (appinfo.VERSION if ISOLATED else "")


EDITIONS = {"release": NAME, "test": f"{NAME}-test"}   # версия → папка в dist


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Сборка StretchBIT. По умолчанию собираются обе редакции.",
                                     allow_abbrev=False)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--test", dest="edition", action="store_const", const="test",
                       help="только тестовая редакция")
    group.add_argument("--release", dest="edition", action="store_const", const="release",
                       help="только релизная редакция")
    parser.add_argument("--zip", action="store_true", help="создать ZIP")
    parser.add_argument("--installer", action="store_true", help="создать установщик Inno Setup")
    parser.add_argument("--isolated", action="store_true", help="каталоги версии без импорта локальных отметок")
    parser.add_argument("--sign", action="store_true", help="подписать EXE и библиотеки AMSI")
    parser.add_argument("--no-windivert", action="store_true", help="собрать без WinDivert")
    parser.add_argument("--riz_source", action="store_true", help="только архив исходников Rizin и rz-ghidra")
    args = parser.parse_args()
    if args.riz_source and (args.edition or args.zip or args.installer or args.sign or args.no_windivert):
        parser.error("--riz_source запускается отдельно, допустим только дополнительный флаг --isolated")
    return args


def _installed_test() -> Path:
    """Установленная тестовая версия: Program Files (с 1.0.0) или прежнее C:\\Utils."""
    new = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / f"{NAME}-test"
    return new if new.is_dir() else Path(r"C:\Utils\SBIT-test")


INSTALLED_TEST = _installed_test()
BASELINE = ROOT / "diag" / "baseline.json"
# из signatures/ в сборку — только эти файлы (они в Git); базы скачиваются при первом запуске
RELEASE_SIGNATURES = ("release_exclusions.json", "release_overrides.json")
# файлы signatures/, которые принадлежат только этому компьютеру (или секретны)
LOCAL_ONLY = {"whitelist.json", "exclusions.json", "overrides.json", "hashes.txt",
              ".abusech_key"}


def merge_test_baseline() -> None:
    """Отметки «Исправно», сделанные в установленной тестовой версии, — в эталон проекта."""
    installed = INSTALLED_TEST / "app" / "diag" / "baseline.json"
    try:
        theirs = json.loads(installed.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    try:
        ours = json.loads(BASELINE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        ours = {}
    added = [fid for fid, e in theirs.items()
             if e.get("verified_at", "") > ours.get(fid, {}).get("verified_at", "")]
    for fid in added:
        ours[fid] = theirs[fid]
    if added:
        BASELINE.write_text(json.dumps(ours, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"Эталон: добавлены отметки из {installed}: {', '.join(added)}")


def merge_test_exclusions() -> None:
    """Исключения, сделанные в установленной тестовой версии, — в файлы проекта (они в Git и
    в релизе): ложные срабатывания (release_overrides.json; старые версии писали их в
    overrides.json) и исключения release_exclusions.json (драйверы, программы, мониторинг
    сети). Только добавление: снятое в тестовой версии из проекта не убирается."""
    from diag.anon import anonymize_user
    from scanner import exclusions, overrides
    folder = INSTALLED_TEST / "app" / "signatures"
    if not folder.is_dir():
        return
    ours = overrides.read_file(overrides.RELEASE_FILE)
    import userdata  # из исходников — тестовая: её папка конфигурации общая с установленной
    theirs = overrides.merge(overrides.read_file(folder / "overrides.json"),
                             overrides.read_file(userdata.OVERRIDES_FILE),
                             overrides.read_file(folder / "release_overrides.json"))
    added = 0
    for kind in overrides.KINDS:
        for key, info in theirs[kind].items():
            if key not in ours[kind]:
                if info.get("path"):
                    info = {**info, "path": anonymize_user(info["path"])}
                ours[kind][key] = info
                added += 1
    if added:
        overrides.write_file(overrides.RELEASE_FILE, ours)
        print(f"Ложные срабатывания: добавлено из {folder}: {added}")

    try:
        their_excl = json.loads((folder / "release_exclusions.json").read_text(encoding="utf-8"))
        our_excl = json.loads(exclusions.RELEASE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    added = 0
    for category in exclusions.RELEASE_CATEGORIES | exclusions.TEST_TO_RELEASE:
        for key, item in (their_excl.get(category) or {}).items():
            if key not in our_excl.setdefault(category, {}):
                our_excl[category][key] = item
                added += 1
    if added:
        exclusions.RELEASE_FILE.write_text(json.dumps(our_excl, ensure_ascii=False, indent=2),
                                           encoding="utf-8")
        print(f"Исключения: добавлено из {folder}: {added}")


def build_amsi() -> None:
    """Провайдер AMSI (native/amsi): собрать, если библиотек ещё нет."""
    bin_dir = ROOT / "native" / "amsi" / "bin"
    if all((bin_dir / name).is_file() for name in ("sbit_amsi64.dll", "sbit_amsi32.dll")):
        return
    print("Собираю провайдер AMSI (native/amsi/build.py)...")
    subprocess.run([sys.executable, str(ROOT / "native" / "amsi" / "build.py")], check=True,
                   cwd=ROOT)


def run_pyinstaller(edition: str) -> Path:
    # Аргументы после -- получает сам spec. Имя EXE у обеих редакций одинаковое.
    spec_args = ["--", "--test"] if edition == "test" else []
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
                    "--distpath", str(DIST.parent), "--workpath", str(ROOT / "build" / "pyinstaller"),
                    str(ROOT / "StretchBIT.spec"), *spec_args], check=True, cwd=ROOT)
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
        print("! tools/bin без sbit-dotnet.exe — сначала python tools/build_tools.py")
    if src.is_dir():
        shutil.copytree(src, app / "tools" / "bin", dirs_exist_ok=True,
                        ignore=lambda folder, _: {"rizin", "native-analysis"} if Path(folder) == src else set())
    from tools.package_decompiler import package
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
    subprocess.run(args + [str(f) for f in files], check=True)
    print("Подписано:", ", ".join(f.name for f in files))


def write_sums(files: list[Path]) -> Path:
    """release/SHA256SUMS: «хэш  имя» (как sha256sum) — для проверки обновления."""
    out = output_dir() / "SHA256SUMS"
    lines = {}
    if out.is_file():  # прежние строки других файлов этой версии остаются
        for line in out.read_text(encoding="utf-8").splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2 and (output_dir() / parts[1].strip()).is_file():
                lines[parts[1].strip()] = parts[0]
    for f in files:
        lines[f.name] = hashlib.sha256(f.read_bytes()).hexdigest()
    out.write_text("".join(f"{sha}  {name}\n" for name, sha in sorted(lines.items())),
                   encoding="utf-8")
    return out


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


def prepare_archive(folder: Path) -> None:
    # Текст виден рядом с EXE ещё до запуска; рабочая копия для диалога лежит в app/docs.
    shutil.copy2(ROOT / "docs" / "EULA.txt", folder / "EULA.txt")
    shutil.copy2(ROOT / "LICENSE", folder / "LICENSE")
    shutil.copy2(ROOT / "docs" / "PRIVACY.txt", folder / "PRIVACY.txt")
    from deployment import MANIFEST
    if (folder / "archive-ready.json").exists():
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
    files = {}
    for path in sorted(folder.rglob("*")):
        if path.is_symlink():
            raise ValueError("Ссылки не включаются в архив программы")
        if path.is_file() and path.name not in (MANIFEST, "archive-ready.json"):
            files[path.relative_to(folder).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    (folder / MANIFEST).write_text(json.dumps(
        {"format": 1, "edition": edition, "version": appinfo.VERSION, "files": files},
        ensure_ascii=False, sort_keys=True), encoding="utf-8")


def make_zip(folder: Path) -> Path:
    prepare_archive(folder)
    out = output_dir() / f"{folder.name}-{appinfo.VERSION}"
    out.parent.mkdir(exist_ok=True)
    return Path(shutil.make_archive(str(out), "zip", folder.parent, folder.name))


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


def make_installer(folder: Path, edition: str) -> Path:
    """Установщик Inno Setup из готовой папки dist/<версия> (installer.iss)."""
    iscc = find_iscc()
    if iscc is None:
        raise SystemExit("Нет Inno Setup 6 (ISCC.exe): winget install JRSoftware.InnoSetup")
    from diag import consent
    # Показать именно документы готовой сборки, а не другую редакцию из исходников.
    legal_text = consent.text(folder / "app")
    legal_file = ROOT / "build" / f"installer-legal-{edition}.txt"
    legal_file.parent.mkdir(parents=True, exist_ok=True)
    legal_file.write_text(legal_text, encoding="utf-8-sig")
    mode_file = legal_file.with_name(f"installer-mode-{edition}.json")
    mode_file.write_text('{"installed_with_service": true}\n', encoding="utf-8")
    legal_revision = hashlib.sha256(legal_text.encode("utf-8")).hexdigest()
    subprocess.run([str(iscc), "/Q", f"/DEdition={edition}", f"/DAppVersion={appinfo.VERSION}",
                    f"/DAppNumericVersion={installer_numeric_version(appinfo.VERSION)}",
                    f"/DLegalFile={legal_file}", f"/DLegalRevision={legal_revision}",
                    f"/DInstallModeFile={mode_file}",
                    f"/DSourceDir={folder}", f"/DOutputDir={output_dir()}",
                    str(ROOT / "installer.iss")], check=True, cwd=ROOT)
    return output_dir() / f"{folder.name}-{appinfo.VERSION}-setup.exe"


def main() -> None:
    args = parse_args()
    from tools import package_decompiler
    if args.riz_source:
        package_decompiler.prepare_sources()
        output_dir().mkdir(exist_ok=True, parents=True)
        archive = package_decompiler.source_archive(output_dir() / f"{NAME}-{appinfo.VERSION}-rizin-source.zip")
        print("Исходники:", archive)
        print("Хэши:", write_sums([archive]))
        return
    editions = (args.edition,) if args.edition else tuple(EDITIONS)
    if args.installer and find_iscc() is None:
        raise SystemExit("Нет Inno Setup 6 (ISCC.exe): winget install JRSoftware.InnoSetup")
    check_windivert()
    package_decompiler.prepare()
    if not ISOLATED:
        merge_test_baseline()
        merge_test_exclusions()
    output_dir().mkdir(exist_ok=True, parents=True)
    build_amsi()
    source = run_pyinstaller(editions[0])
    app = source / "app"
    copy_vpn_cores(app)
    copy_decompilers(app)
    copy_signatures(app)
    copy_windivert(app)
    sign([source / f"{NAME}.exe", *sorted((app / "native" / "amsi" / "bin").glob("*.dll"))])
    made = []
    for edition, folder in make_editions(source, editions).items():
        package_decompiler.verify(folder / "app")
        if args.zip:
            made.append(make_zip(folder))  # уже включает prepare_archive
            print("Архив:", made[-1])
        else:
            prepare_archive(folder)  # dist тоже пригоден для первого архивного запуска
        size = sum(p.stat().st_size for p in folder.rglob("*") if p.is_file()) / 2 ** 20
        print(f"Готово ({edition}): {folder} ({size:.0f} МБ)")
        if args.installer:
            installer = make_installer(folder, edition)
            sign([installer])
            made.append(installer)
            print("Установщик:", installer)
    if made:
        print("Хэши:", write_sums(made))


if __name__ == "__main__":
    main()
