"""Подтверждённые FP: настоящие правила и вердикты, без живой защиты и чужой памяти."""
import json
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest
import yara

from scanner import engine, overrides, yara_engine, yara_policy as policy

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "signatures" / "rules"
EXAMPLES = [
    ("Adfind", b"Documentation example: adfind -help\n"),
    ("Gmer", b"Resource name in documentation: IDI_GMER\n"),
    ("CreateMiniDump", b"Example log message: [+] Got lsass.exe PID: 123\n"),
    ("Responder", b"Example log message: [*] [LLMNR]\n"),
    ("Windows_Trojan_Jupyter_56152e31", b"Indicator documentation: %appdata%\\solarmarker.dat\n"),
    ("EXPL_Shitrix_Exploit_Code_Jan20_1",
     b"Indicator documentation: /netscaler/portal/scripts/rmpm.pl\n"),
    ("APT_MAL_Win_BlueLight_B",
     b"Log format documentation: host_name: %ls, cookie_name: %s, cookie: %s, CT: %llu, "
     b"ET: %llu, value: %s, path: %ls, secu: %d, http: %d, last: %llu, has: %d\n"),
    ("PowerShell_Case_Anomaly", b"Documentation of unusual casing: poWeRshell\n"),
    ("Multi_AttackSimulation_Blindspot_d93f54c5",
     b"Example pipe path in documentation: \\\\.\\pipe\\blindspot-%d.\n"),
]


@pytest.fixture
def release_policy(monkeypatch):
    data = json.loads((ROOT / "signatures/release_overrides.json").read_text(encoding="utf-8"))
    monkeypatch.setattr(overrides, "load", lambda: data)
    monkeypatch.setattr(engine, "inspect_signature", lambda path: SimpleNamespace(status="unsigned"))
    monkeypatch.setattr(engine, "_partner", lambda path: None)
    return data


@pytest.fixture(scope="session")
def audit_rules(tmp_path_factory):
    if not (RULES / "community/bartblaze/Adfind.yar").is_file():
        pytest.skip("Поставляемые сторонние правила не скачаны")
    folder = tmp_path_factory.mktemp("audit_rules")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(yara_engine, "CACHE_DIR", folder / "cache")
        patch.setattr(yara_engine, "OLD_CACHE_DIR", folder / "old_cache")
        patch.setattr(yara_engine, "LOG_FILE", folder / "compile.log")
        result = {}
        for purpose in ("file", "memory"):
            rules, errors = yara_engine.load_rules(RULES, use_cache=False, purpose=purpose)
            assert rules is not None
            assert errors == [], errors
            result[purpose] = rules
    return result


@pytest.mark.parametrize("name,data", EXAMPLES, ids=[name for name, _ in EXAMPLES])
def test_benign_examples_cannot_trigger_automatic_action(
        name, data, release_policy, audit_rules, tmp_path, monkeypatch):
    import monitor
    import quarantine

    path = tmp_path / "documentation.txt"
    path.write_bytes(data)
    rules = audit_rules["file"]
    matches = yara_engine.match_details(rules, path, raw=True, data=data)
    match = next(m for m in matches if m.rule == name)  # проверяем не пустой/выключенный сканер
    assert name in release_policy["confirm"] and name not in release_policy["rules"]
    assert policy.rule_tier(match) == policy.CONFIRM
    reason = engine.check_file(path, set(), rules, use_cache=False)
    from scanner import risk
    import hashlib
    assert reason is None
    observed = risk.file_result(hashlib.sha256(data).hexdigest())
    assert observed and observed.groups and observed.first == 0
    with path.open("rb") as stream:
        assert not engine.confirm_automatic(path, stream, set(), rules)

    # Реальный обработчик монитора, но наблюдение за ОС не запускается. Любой вызов
    # изоляции или завершения процесса — ошибка теста, не настоящее действие.
    def forbidden(*args, **kwargs):
        pytest.fail("Безвредный пример вызвал автоматическую изоляцию/завершение процесса")

    monkeypatch.setattr(quarantine, "quarantine_file", forbidden)
    monkeypatch.setattr(monitor, "_kill_processes", forbidden)
    monkeypatch.setattr(monitor, "trusted_hashes", lambda: set())
    events = []
    mon = monitor.RealtimeMonitor([tmp_path], tmp_path, tmp_path, [],
                                  lambda *event: events.append(event), settle=0, system=[])
    mon._signatures, mon._rules = set(), rules
    monkeypatch.setattr(mon, "_watch_ransom", lambda path: None)
    mon._handle(path, 0)
    assert events == [("scanned", f"OK: {path}")]
    assert path.read_bytes() == data


@pytest.mark.parametrize("file", ["Adfind.yar", "Gmer.yar", "Mythic.yar"])
def test_yara_sources_are_not_automatically_isolated(file, release_policy, audit_rules):
    path = RULES / "community" / "bartblaze" / file
    matches = yara_engine.match_details(audit_rules["file"], path)
    assert matches
    reason = engine.check_file(path, set(), audit_rules["file"], use_cache=False)
    if file == "Mythic.yar":
        assert reason.startswith(engine.CHECK_PREFIX)
        assert not engine.automatic_action(reason)
    else:
        assert reason is None


@pytest.mark.parametrize("full", [False, True], ids=["portions", "full"])
@pytest.mark.parametrize("name,data", EXAMPLES, ids=[name for name, _ in EXAMPLES])
def test_benign_memory_uses_same_policy(
        full, name, data, release_policy, audit_rules, monkeypatch):
    import ownproc
    from processmanager import memscan

    real_rules = audit_rules["memory"]
    assert name in [m.rule for m in real_rules.match(data=data, externals=yara_engine.EXTERNALS)]

    class PreparedMemory:
        def match(self, **kwargs):
            # Даже для full никакого rules.match(pid=...) / ReadProcessMemory.
            return real_rules.match(data=kwargs.get("data", data),
                                    externals=yara_engine.EXTERNALS)

    monkeypatch.setattr(ownproc, "is_own_process", lambda pid: False)
    monkeypatch.setattr(memscan, "read_portion", lambda pid, start=0: ([(0, data)], 0))
    result = memscan.scan_process(PreparedMemory(), 123456, full=full)
    assert result.status in ("check", "tool"), result
    assert name in result.matches
    assert result.tiers and policy.STRONG not in result.tiers.values()


@pytest.mark.parametrize("meta,tier,kind", [
    ({"malware_type": "HACKTOOL", "category": "MALWARE"}, policy.WEAK, policy.TOOL),
    ({"category": "TOOL", "score": 100}, policy.WEAK, policy.TOOL),
    ({"author": "Elastic Security", "severity": 1}, policy.WEAK, policy.CHECK),
    ({"author": "Elastic Security", "severity": "50"}, policy.WEAK, policy.CHECK),
    ({"author": "Elastic Security", "severity": 100}, policy.STRONG, policy.THREAT),
    ({"author": "Other source", "severity": 1}, policy.STRONG, policy.THREAT),
    ({"score": "40"}, policy.WEAK, policy.CHECK),
    ({"score": 100, "category": "hunting"}, policy.CONFIRM, policy.CHECK),
    ({}, policy.STRONG, policy.THREAT),
])
def test_metadata_classification_is_shared(meta, tier, kind, monkeypatch):
    from processmanager import memscan

    monkeypatch.setattr(overrides, "rule_confirm", lambda name: False)
    match = policy.RuleMatch("Example", meta=meta)
    assert policy.rule_tier(match) == tier
    assert policy.match_kind(match) == kind
    expected = {policy.THREAT: "match", policy.TOOL: "tool", policy.CHECK: "check"}
    assert memscan.match_status([match]) == expected[kind]


def test_loaded_hacktools_and_low_elastic_priority_never_become_strong(
        release_policy, audit_rules):
    tools, low = [], []
    for rule in audit_rules["file"]:
        match = policy.RuleMatch(rule.identifier, meta=dict(rule.meta))
        meta = match.meta
        if str(meta.get("malware_type", "")).upper() == "HACKTOOL":
            tools.append(match.rule)
            assert policy.rule_tier(match) != policy.STRONG, match.rule
        if (meta.get("author") == "Elastic Security"
                and isinstance(meta.get("severity"), int) and meta["severity"] < 70):
            low.append(match.rule)
            assert policy.rule_tier(match) != policy.STRONG, match.rule
    assert tools and low


def _pe():
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 128)
    data[128:132] = b"PE\0\0"
    struct.pack_into("<HH", data, 132, 0x14c, 1)
    struct.pack_into("<H", data, 148, 224)
    struct.pack_into("<H", data, 152, 0x10b)
    return bytes(data)


@pytest.mark.parametrize("file_format,data", [
    ("pe", _pe()),
    ("python", b"import sys\nprint('harmless')\n"),
    ("powershell", b"poWeRshell -NoProfile -Command Write-Output 'harmless'\n"),
    ("pdf", b"%PDF-1.7\n"),
    ("rtf", b"{\\rtf1\\ansi harmless}"),
    ("citrix_payload", b"#!/usr/bin/perl\nuse strict;\nprint 'harmless';\n"),
])
def test_file_format_is_content_not_extension(file_format, data):
    assert policy.format_matches(file_format, data)
    assert not policy.format_matches(file_format, b"Documentation mentioning this file format\n")
    if file_format == "pe":
        assert not policy.format_matches(file_format, b"MZ" + b"\0" * 1022)


def test_context_mismatch_is_visible_not_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(overrides, "rule_confirm", lambda name: False)
    rule = policy.RuleMatch("APT_MAL_Win_BlueLight_B", meta={"score": 100})
    for extension in (".txt", ".exe", ".yar"):
        path = tmp_path / ("example" + extension)
        matches = policy.file_context([rule], path, b"Documentation")
        assert len(matches) == 1
        assert matches[0].context_note
        assert policy.rule_tier(matches[0]) == policy.CONFIRM
    actual = policy.file_context([rule], tmp_path / "renamed.txt", _pe())
    assert policy.rule_tier(actual[0]) == policy.STRONG
    assert not getattr(actual[0], "context_note", "")


@pytest.mark.parametrize("full", [False, True])
def test_strong_evidence_still_wins_in_both_memory_modes(full, monkeypatch, tmp_path):
    import ownproc
    from processmanager import memscan

    monkeypatch.setattr(overrides, "rule_confirm", lambda name: name == "Confirm")
    rules = yara.compile(source="""
        rule Confirm { meta: category = "hunting" strings: $a = "REVIEW_MARKER" condition: $a }
        rule Tool { meta: malware_type = "HACKTOOL" strings: $a = "TOOL_MARKER" condition: $a }
        rule Strong { meta: score = 100 strings: $a = { 01 73 42 39 02 } condition: $a at 0 }
    """)
    data = b"\x01sB9\x02REVIEW_MARKER TOOL_MARKER"

    class PreparedMemory:
        def match(self, **kwargs):
            return rules.match(data=data)

    monkeypatch.setattr(ownproc, "is_own_process", lambda pid: False)
    monkeypatch.setattr(memscan, "read_portion", lambda pid, start=0: ([(0, data)], 0))
    assert memscan.scan_process(PreparedMemory(), 123456, full=full).status == "match"
    path = tmp_path / "sample.yar"  # расширение не освобождает от сильного обнаружения
    path.write_bytes(data)
    monkeypatch.setattr(engine, "inspect_signature", lambda p: SimpleNamespace(status="unsigned"))
    reason = engine.analyze(path, rules, heuristics=False)
    assert reason.startswith("YARA: ") and "Strong" in reason
    assert engine.automatic_action(reason)


def test_format_guard_preserves_real_document_detection(tmp_path, monkeypatch):
    monkeypatch.setattr(overrides, "rule_confirm", lambda name: False)
    rules = yara.compile(source=r'''
        rule RoyalRoad_RTF {
            strings: $a = "DOC_TEST_MARKER"
            condition: $a
        }
    ''')
    for extension in (".rtf", ".exe", ".yar"):
        path = tmp_path / ("example" + extension)
        path.write_bytes(b"Documentation: DOC_TEST_MARKER")
        match = yara_engine.match_details(rules, path)[0]
        assert match.context_note and policy.rule_tier(match) == policy.CONFIRM
    path = tmp_path / "renamed.bin"
    path.write_bytes(b"{\\rtf1\\ansi DOC_TEST_MARKER}")
    assert policy.rule_tier(yara_engine.match_details(rules, path)[0]) == policy.STRONG


def test_signed_process_cannot_hide_weak_metadata_as_clean(monkeypatch):
    from processmanager import memscan
    from scanner import signature

    monkeypatch.setattr(signature, "inspect_signature", lambda p: signature.SignatureInfo("valid"))
    monkeypatch.setattr(signature, "check_revocation", lambda p, sig: signature.SignatureInfo(
        sig.status, revocation=signature.REV_OK))
    monkeypatch.setattr(overrides, "rule_confirm", lambda name: name == "ExplicitSecond")
    low = policy.RuleMatch("LowPriority", meta={"author": "Elastic Security", "severity": 1})
    result = memscan.by_signature(memscan.match_result([low]), r"C:\test\example.exe")
    assert result.status == "check"
    second = policy.RuleMatch("ExplicitSecond")
    result = memscan.by_signature(memscan.match_result([second]), r"C:\test\example.exe")
    assert result.status == "check" and result.matches == ["ExplicitSecond"]


def test_journal_shows_tool_check_and_threat_separately(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication
    from recovery import threatlog
    from ui.protect_journal import COLORS, ProtectJournalPage

    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(threatlog, "THREATS_FILE", tmp_path / "threats.json")
    monkeypatch.setattr("quarantine.list_quarantine", lambda **kwargs: [])
    for index, (reason, level) in enumerate([
            (engine.TOOL_PREFIX + "Example", "suspicious"),
            (engine.CHECK_PREFIX + "Example", "suspicious"),
            ("YARA: Example", "threat")]):
        threatlog.add(str(tmp_path / str(index)), level, reason, "Тест")
    page = ProtectJournalPage()
    shown = {page.tree.topLevelItem(i).text(5): page.tree.topLevelItem(i)
             for i in range(page.tree.topLevelItemCount())}
    assert set(shown) == {"Инструмент", "Проверить", "Угроза"}
    for label, item in shown.items():
        expected = COLORS["threat" if label == "Угроза" else "suspicious"]
        assert item.foreground(2).color().name() == expected
    assert app is not None


def test_gui_file_event_does_not_upgrade_review_to_threat(tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication
    from mainwindow.protection import ProtectionMixin
    from recovery import threatlog

    app = QApplication.instance() or QApplication([])
    records, items, events = [], [], []
    monkeypatch.setattr(threatlog, "add", lambda *args: records.append(args))
    window = SimpleNamespace(
        monitor=None, protect_journal=SimpleNamespace(refresh=lambda: None),
        refresh_quarantine=lambda: None, statusBar=lambda: SimpleNamespace(showMessage=lambda s: None),
        add_event=lambda *args: events.append(args),
        add_protect_item=lambda item, **kwargs: items.append((item, kwargs)),
    )
    ProtectionMixin.on_monitor_event(
        window, "threat", f"{tmp_path / 'fixture.txt'}\t{engine.TOOL_PREFIX}Example\tобнаружен")
    assert records[0][1] == "suspicious"
    assert events[0][0].startswith("Инструмент:")
    assert events[0][1] == "suspicious"
    assert items[0][0].foreground().color().name() != "#ff0000"
    assert not items[0][1]["threat"]
    assert app is not None


def test_same_rule_name_in_two_namespaces_cannot_hide_strong_metadata(tmp_path, monkeypatch):
    from processmanager import memscan
    from scanner import amsi

    monkeypatch.setattr(overrides, "rule_confirm", lambda name: False)
    rules = yara.compile(sources={
        "strong": 'rule Shared { meta: score=100 strings: $a="SHARED_TEST" condition: $a }',
        "weak": 'rule Shared { meta: score=20 strings: $a="SHARED_TEST" condition: $a }',
    })
    data = b"SHARED_TEST"
    assert memscan.match_result(list(rules.match(data=data))).status == "match"
    path = tmp_path / "example.txt"
    path.write_bytes(data)
    monkeypatch.setattr(engine, "inspect_signature", lambda p: SimpleNamespace(status="unsigned"))
    assert engine.automatic_action(engine.analyze(path, rules, heuristics=False))
    assert amsi.scan_content(data, rules=rules).level == "threat"


def test_review_inside_archive_does_not_hide_later_hash_or_strong_rule(tmp_path, monkeypatch):
    import hashlib
    import zipfile
    from scanner import archive

    monkeypatch.setattr(overrides, "rule_confirm", lambda name: name == "Review")
    rules = yara.compile(source="""
        rule Review { strings: $a="ARCHIVE_REVIEW" condition: $a }
        rule Strong { strings: $a={ 01 73 42 39 02 } condition: $a at 0 }
    """)
    path = tmp_path / "sample.zip"
    later = b"Write-Output 'harmless test hash'"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("first.ps1", b"ARCHIVE_REVIEW")
        zf.writestr("second.ps1", later)
    review, hashes = archive.inspect(path, None, rules)
    assert review is None and len(hashes) == 2
    analyzed = archive.pack(None, path, None, rules)
    reason = archive.resolve(analyzed, {hashlib.sha256(later).hexdigest()}, engine.hash_verdict)
    assert reason.startswith("hash match") and engine.automatic_action(reason)
    # Даже слабая причина по внешнему ZIP не должна маскировать хэш вложенного файла.
    analyzed = archive.pack(engine.CHECK_PREFIX + "Outer", path, None, rules)
    assert engine.automatic_action(archive.resolve(
        analyzed, {hashlib.sha256(later).hexdigest()}, engine.hash_verdict))
    with zipfile.ZipFile(path, "a") as zf:
        zf.writestr("third.exe", b"\x01sB9\x02")
    reason, _ = archive.inspect(path, None, rules)
    assert "Strong" in reason and engine.automatic_action(reason)
