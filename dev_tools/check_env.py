"""Локальная диагностика. Не скачивает, не собирает и не запускает проверяемые файлы."""
from importlib import machinery, metadata
import os
from pathlib import Path
import shutil
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]


def dependency_problems():
    try:
        from packaging.requirements import Requirement
    except ImportError:
        yield "packaging (зависимость pytest)"
        return
    for filename in ("requirements.txt", "requirements-dev.txt"):
        for line in (ROOT / filename).read_text(encoding="utf-8").splitlines():
            spec = line.partition("#")[0].strip()
            if not spec or spec.startswith("-r "):
                continue
            req = Requirement(spec)
            if req.marker and not req.marker.evaluate():
                continue
            try:
                version = metadata.version(req.name)
            except metadata.PackageNotFoundError:
                yield f"{spec} (нет)"
            else:
                if version not in req.specifier:
                    yield f"{spec} (установлено {version})"


def optional_components():
    from analyzer import native_integration, native_worker, rizin
    from bench.native_build import find_msvc
    from dev_tools.build_release import find_iscc

    try:
        find_msvc()
    except FileNotFoundError:
        yield "MSVC x64", False
    else:
        yield "MSVC x64", True
    yield "Inno Setup 6", find_iscc() is not None
    yield "scanner C++", any((ROOT / "scanner" / ("_native" + suffix)).is_file()
                             for suffix in machinery.EXTENSION_SUFFIXES)
    yield "AMSI selftest", (ROOT / "native/amsi/bin/amsi_selftest64.exe").is_file()
    yield "сторонние YARA", (ROOT / "signatures/rules/community/bartblaze/Adfind.yar").is_file()
    yield "pycdc", (ROOT / "tools/bin/pycdc/pycdc.exe").is_file()
    yield "Rizin", rizin.available()
    yield "Ghidra recovery", rizin.recovery_available()
    for name, default in (
        ("C++23", native_worker.DEFAULT_WORKER),
        ("декодеры", ROOT / "build/analysis-worker-decoders/analysis-worker.exe"),
        ("семантика", ROOT / "build/analysis-worker-semantic-final/analysis-worker.exe"),
        ("интеграция", native_integration.INTEGRATION_WORKER),
    ):
        worker = Path(os.environ.get("STRETCHBIT_ANALYSIS_WORKER", default))
        yield f"worker ({name})", (ROOT / worker).is_file()
    pilot = os.environ.get("STRETCHBIT_NONFP_WORKER", "build/nonfp-61-63/worker/analysis-worker.exe")
    yield "worker пилота non-FP", (ROOT / pilot).is_file()


def diagnose():
    bits = struct.calcsize("P") * 8
    print(f"Python {sys.version.split()[0]} · {bits} бит · {sys.executable}")
    print("Окружение:", sys.prefix if sys.prefix != sys.base_prefix else "системный Python")
    supported = sys.platform == "win32" and bits == 64 and sys.version_info[:2] == (3, 12)
    if not supported:
        print("Для проекта нужен Python 3.12 x64 под Windows.")
    git = shutil.which("git")
    print("Git:", git or "не найден в PATH")
    problems = list(dependency_problems())
    if problems:
        print("Зависимости:", ", ".join(problems))
        print(f'PowerShell: & "{sys.executable}" -m pip install -r requirements-dev.txt')
    else:
        print("Зависимости requirements-dev.txt и requirements.txt установлены, включая pytest и Ruff.")
    if supported:
        try:
            components = dict(optional_components())
        except ImportError as error:
            print(f"Не удалось проверить дополнительные компоненты: {error}")
        else:
            for state, label in ((True, "Найдены"), (False, "Необязательные компоненты отсутствуют")):
                names = [name for name, present in components.items() if present == state]
                if names:
                    print(f"{label}: {', '.join(names)}")
    print("Группы тестов и подготовка компонентов описаны в dev_tools/README.md.", flush=True)
    return 0 if supported and git and not problems else 2
