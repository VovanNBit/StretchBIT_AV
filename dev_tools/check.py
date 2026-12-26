"""Проверки StretchBIT из IDE или терминала. Без параметров — pytest, Ruff и git diff --check."""
import argparse
import ctypes
from ctypes import wintypes
from importlib.util import find_spec
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT.parent / "myav-ai-docs"
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

GROUPS = {
    "core": "not (native or experiment or bench or admin or optional)",
    "native": "native",
    "experiments": "experiment",
    "bench": "bench",
    "optional": "optional",
}


def warn_if_running():
    if os.name != "nt":
        return
    try:
        result = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        print("Не удалось проверить процессы StretchBIT.", flush=True)
        return
    if result.returncode:
        print("Не удалось проверить процессы StretchBIT.", flush=True)
    elif b"stretchbit" in result.stdout.lower():
        print("Внимание! StretchBIT запущен. Тесты могут остановиться. Закройте программу вручную.", flush=True)


def pytest_suite(failed=False, *, group=None):
    warn_if_running()
    # pytest при старте очищает --basetemp. Остальные временные файлы держим рядом.
    with tempfile.TemporaryDirectory(prefix="stretchbit-tests-") as folder:
        base = Path(folder) / "pytest"
        cmd = [sys.executable, "-m", "pytest", "tests", "-q", "-rfE", "--tb=short",
               "-p", "dev_tools.check_report", f"--basetemp={base}"]
        if group:
            cmd.extend(["-m", GROUPS[group]])
        if failed:
            cmd.extend(["--last-failed", "--last-failed-no-failures=none"])
        env = {**os.environ, "QT_QPA_PLATFORM": "offscreen", "TMPDIR": folder, "TEMP": folder, "TMP": folder}
        if group == "bench":
            env["STRETCHBIT_NATIVE_BENCH"] = "1"
        else:
            env.pop("STRETCHBIT_NATIVE_BENCH", None)
        return subprocess.run(cmd, cwd=ROOT, env=env).returncode


def admin_check():
    """Повышается только отдельный процесс с фиксированной командой, без pytest."""
    if sys.platform != "win32":
        print("Проверка ссылки требует Windows.")
        return 2
    from service import elevate, winapi

    info = elevate.SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = elevate.SEE_MASK_NOCLOSEPROCESS
    info.lpVerb = "runas"
    info.lpFile, info.lpDirectory = sys.executable, str(ROOT)
    info.lpParameters = subprocess.list2cmdline(["-I", "-S", "-B", str(ROOT / "dev_tools/check_admin.py")])
    info.nShow = 0
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    shell.ShellExecuteExW.argtypes = [ctypes.POINTER(elevate.SHELLEXECUTEINFOW)]
    if not shell.ShellExecuteExW(ctypes.byref(info)):
        error = ctypes.get_last_error()
        if error == elevate.ERROR_CANCELLED:
            print("UAC отклонён. Проверка ссылки не выполнена.")
            return 2
        raise ctypes.WinError(error)
    if not info.hProcess:
        raise OSError("Windows не вернула дескриптор процесса проверки")
    try:
        if winapi.k32().WaitForSingleObject(info.hProcess, 60000) != 0:
            raise OSError("Не удалось дождаться проверки ссылки за 60 с")
        result = wintypes.DWORD()
        if not winapi.k32().GetExitCodeProcess(wintypes.HANDLE(info.hProcess), ctypes.byref(result)):
            raise winapi.os_error()
        if result.value == 3:
            print("Windows не разрешила создание символической ссылки даже после повышения.")
        return result.value
    finally:
        winapi.close(info.hProcess)


def lint(*, fix=False, paths=None):
    if find_spec("ruff") is None:
        print("Ruff не установлен. Установите requirements-dev.txt.", flush=True)
        if not fix and find_spec("pyflakes") is not None:
            print("Доступна только неполная проверка pyflakes.", flush=True)
            ignored = {"dist", "build", "release", "user_reports", "inspections", "cache", "logs", "reports",
                       "signatures", "quarantine_data", "test_samples", "native", "bin", ".git", "__pycache__"}
            files = paths or [p for p in ROOT.rglob("*.py") if not ignored.intersection(p.relative_to(ROOT).parts)]
            subprocess.run([sys.executable, "-m", "pyflakes", *files], cwd=ROOT)
        return 2
    cmd = [sys.executable, "-m", "ruff", "check"]
    if fix:
        cmd.append("--fix")
    return subprocess.run([*cmd, *(paths or ["."])], cwd=ROOT).returncode


def diff_check():
    code = 0
    for repo in (ROOT, DOCS):
        if repo == DOCS and not (repo / ".git").exists():
            continue
        print(repo.name, flush=True)
        if subprocess.run(["git", "diff", "--check"], cwd=repo).returncode:
            code = 1
    return code


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--doctor", action="store_true", help="окружение и недостающие компоненты без запуска тестов")
    group.add_argument("--admin", action="store_true", help="только проверка ссылки Windows через UAC")
    for name, help_text in (
        ("core", "основные тесты без дополнительных компонентов"),
        ("native", "C++, AMSI и декомпиляторы"),
        ("bench", "тяжёлый тест на настоящем корпусе MSVC и Rizin"),
        ("experiments", "архивные эксперименты с локальными данными"),
        ("optional", "Inno Setup и сторонние правила YARA"),
    ):
        group.add_argument("--" + name, action="store_const", dest="suite", const=name, help=help_text)
    group.add_argument("--pytest", action="store_true", help="все тесты")
    group.add_argument("--failed", action="store_true", help="только упавшие тесты из кэша pytest")
    group.add_argument("--ruff", action="store_true", help="только проверка кода")
    group.add_argument("--diff", action="store_true", help="только git diff --check")
    parser.add_argument("--fix", action="store_true", help="только Ruff с автоисправлением")
    args = parser.parse_args(argv)
    if args.fix and (args.pytest or args.failed or args.diff or args.suite or args.admin or args.doctor):
        parser.error("--fix применяется только к Ruff")

    full = not any(vars(args).values())
    checks = []
    if args.doctor or full:
        from dev_tools.check_env import diagnose
        if args.doctor:
            return diagnose()
        diagnose()
    if args.admin:
        checks.append(("Символическая ссылка Windows (UAC)", admin_check))
    if args.suite:
        checks.append((f"pytest --{args.suite}", lambda: pytest_suite(group=args.suite)))
    if full or args.pytest or args.failed:
        checks.append(("pytest", lambda: pytest_suite(args.failed)))
    if full or args.ruff or args.fix:
        checks.append(("Ruff", lambda: lint(fix=args.fix)))
    if full or args.diff:
        checks.append(("git diff --check", diff_check))

    results = {}
    start = time.monotonic()
    for i, (name, check) in enumerate(checks, 1):
        print(f"\n[{i}/{len(checks)}] {name}", flush=True)
        try:
            results[name] = check()
        except OSError as error:
            print(error, file=sys.stderr)
            results[name] = 1

    print(f"\nИтоги за {time.monotonic() - start:.1f} с")
    for name, code in results.items():
        status = "OK" if code == 0 else f"ошибка (код {code})"
        if args.failed and code == 5:
            status = "нет тестов для повторного запуска"
        elif code == 5 and name.startswith("pytest"):
            status = "не выполнено ни одного теста"
        elif not code and name.startswith("pytest"):
            status = "без ошибок, число пропусков указано в отчёте pytest"
        print(f"{name}: {status}")
    return int(any(results.values()))


if __name__ == "__main__":
    sys.exit(main())
