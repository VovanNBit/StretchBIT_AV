"""Проверки StretchBIT из IDE или терминала. Без параметров — pytest, Ruff и git diff --check."""
import argparse
from importlib.util import find_spec
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT.parent / "myav-ai-docs"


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


def pytest_suite(failed=False):
    warn_if_running()
    # pytest при старте очищает --basetemp. Остальные временные файлы держим рядом.
    with tempfile.TemporaryDirectory(prefix="stretchbit-tests-") as folder:
        base = Path(folder) / "pytest"
        cmd = [sys.executable, "-m", "pytest", "tests", "-q", "-rs", "--tb=short", f"--basetemp={base}"]
        if failed:
            cmd.extend(["--last-failed", "--last-failed-no-failures=none"])
        env = {**os.environ, "QT_QPA_PLATFORM": "offscreen", "TMPDIR": folder, "TEMP": folder, "TMP": folder}
        return subprocess.run(cmd, cwd=ROOT, env=env).returncode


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
    group.add_argument("--pytest", action="store_true", help="все тесты")
    group.add_argument("--failed", action="store_true", help="только упавшие тесты из кэша pytest")
    group.add_argument("--ruff", action="store_true", help="только проверка кода")
    group.add_argument("--diff", action="store_true", help="только git diff --check")
    parser.add_argument("--fix", action="store_true", help="только Ruff с автоисправлением")
    args = parser.parse_args(argv)
    if args.fix and (args.pytest or args.failed or args.diff):
        parser.error("--fix применяется только к Ruff")

    full = not any(vars(args).values())
    checks = []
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
        print(f"{name}: {status}")
    return int(any(results.values()))


if __name__ == "__main__":
    sys.exit(main())
