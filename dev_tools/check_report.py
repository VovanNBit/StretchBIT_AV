"""Отчёт для check.py. Обычный запуск pytest из IDE сохраняет штатный вывод."""
from collections import Counter

import pytest


def hint(reason):
    text = reason.lower()
    if "1314" in text:
        return "python dev_tools/check.py --admin (только проверка ссылки через UAC)"
    if "stretchbit_native_bench" in text:
        return "python dev_tools/check.py --bench (тяжёлый тест, отдельно)"
    if "amsi_selftest" in text:
        return "python native/amsi/build.py --selftest"
    if "inno setup" in text:
        return "установите Inno Setup 6 для тестов миграции"
    if "сторонние правила" in text or "стороннее правило" in text:
        return "нужны сторонние правила YARA в signatures/rules"
    if any(word in text for word in ("cases.dll", "pdb", "пилота", "nonfp", "отдельная сборка ghidra")):
        return "нужны локальные материалы эксперимента, в Git их нет"
    if "worker rc" in text or "переносимая сборка rc" in text:
        return "требуется локальная сборка декомпилятора RC"
    if "worker" in text:
        return "проверьте сборку worker и STRETCHBIT_ANALYSIS_WORKER в dev_tools/README.md"
    if any(word in text for word in ("rizin", "ghidra", "pycdc")):
        return "подготовьте инструменты декомпилятора по dev_tools/README.md"
    if "модул" in text and ("c++" in text or "нативный" in text):
        return "python setup.py build_ext --inplace"
    if "интерактивный" in text:
        return "запустите из обычного окна Windows без повышения прав"
    return ""


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session, exitstatus):
    # В выбранной группе могут отсутствовать вообще все компоненты.
    if exitstatus == pytest.ExitCode.OK and session.testscollected:
        reporter = session.config.pluginmanager.get_plugin("terminalreporter")
        if reporter and not reporter.stats.get("passed") and reporter.stats.get("skipped"):
            session.exitstatus = pytest.ExitCode.NO_TESTS_COLLECTED


def pytest_terminal_summary(terminalreporter):
    reasons = Counter()
    for report in terminalreporter.stats.get("skipped", ()):
        detail = report.longrepr
        reason = detail[2] if isinstance(detail, tuple) else str(detail)
        reasons[reason.removeprefix("Skipped: ")] += 1
    if reasons:
        terminalreporter.write_sep("-", "Пропуски — проверен не весь выбранный набор")
        for reason, count in reasons.most_common():
            advice = hint(reason)
            terminalreporter.write_line(f"{count} × {reason}" + (f" → {advice}" if advice else ""))
