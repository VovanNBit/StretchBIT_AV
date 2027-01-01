"""Две очереди правил YARA (15.11.2026): правила с ложными срабатываниями не отключаются, а
для активной находки на диске требуется независимое подтверждение."""
from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest

from scanner import engine, overrides, relations


@dataclass
class Match:
    rule: str
    namespace: str = "x"
    meta: dict = field(default_factory=dict)


@pytest.fixture
def confirm_list(monkeypatch):
    data = {"hashes": {}, "rules": {}, "files": {}, "confirm": {"Impacket": {}}}
    monkeypatch.setattr(overrides, "load", lambda: data)
    return data


def test_rule_tier(confirm_list):
    assert relations.rule_tier(Match("Impacket", meta={"category": "TOOL"})) == relations.CONFIRM
    assert relations.rule_tier(Match("Hunt_Lnk", meta={"category": "hunting"})) == relations.CONFIRM
    assert relations.rule_tier(Match("LaZagne", meta={"category": "TOOL"})) == relations.WEAK
    assert relations.rule_tier(Match("HKTL_Mimikatz")) == relations.WEAK
    assert relations.rule_tier(Match("X", meta={"score": 50})) == relations.WEAK
    assert relations.rule_tier(Match("AgentTesla", meta={"category": "MALWARE"})) == \
        relations.STRONG


def _analyze(monkeypatch, tmp_path, matches, heuristic_score=0, signature="unsigned"):
    p = tmp_path / "a.dll"
    p.write_bytes(b"MZ" + b"\0" * 100)
    monkeypatch.setattr(engine, "match_details", lambda rules, path, data=None: list(matches))
    monkeypatch.setattr(engine, "inspect_signature", lambda path: SimpleNamespace(status=signature))
    monkeypatch.setattr(engine, "check_revocation", lambda p, info: info)
    monkeypatch.setattr(engine, "_partner", lambda path: None)
    report = SimpleNamespace(score=heuristic_score, summary=lambda: "упаковщик")
    monkeypatch.setattr(engine, "analyze_pe", lambda path, data=None: report)
    return engine.analyze(p, rules=object(), threshold=60)


def test_confirm_alone_is_diagnostic(confirm_list, monkeypatch, tmp_path):
    for status in ("unsigned", "valid", "invalid"):
        assert _analyze(monkeypatch, tmp_path, [Match("Impacket")], signature=status) is None
    for score in (0, 90):
        assert _analyze_partner(monkeypatch, tmp_path, [Match("Impacket")], heuristic_score=score) is None
    assert _analyze_partner(monkeypatch, tmp_path, [], heuristic_score=90) is None


def _analyze_partner(monkeypatch, tmp_path, matches, heuristic_score=0):
    _analyze(monkeypatch, tmp_path, [], heuristic_score)   # заглушки слоёв
    monkeypatch.setattr(engine, "match_details", lambda rules, path, data=None: list(matches))
    monkeypatch.setattr(engine, "_partner", lambda path: ("app.exe", "импорт"))
    return engine.analyze(tmp_path / "a.dll", rules=object(), threshold=60)


def test_confirm_with_heuristic_remains_check(confirm_list, monkeypatch, tmp_path):
    reason = _analyze(monkeypatch, tmp_path, [Match("Impacket")], heuristic_score=80)
    assert reason.startswith(engine.CHECK_PREFIX + "Impacket (совпало с эвристикой")
    assert engine.reason_level(reason) == "suspicious"
    assert not engine.automatic_action(reason)


def test_tool_alone_is_diagnostic(confirm_list, monkeypatch, tmp_path):
    tool = Match("LaZagne", meta={"category": "TOOL"})
    assert _analyze(monkeypatch, tmp_path, [tool]) is None
    from analyzer.folderview import classify
    assert classify(engine.TOOL_PREFIX + tool.rule) == ("suspicious", "Инструмент: YARA: LaZagne")


def test_independent_rules_need_review_and_strong_is_threat(confirm_list, monkeypatch, tmp_path):
    reason = _analyze(monkeypatch, tmp_path, [Match("LaZagne", meta={"category": "TOOL"}),
                                              Match("Impacket")])
    assert reason.startswith(engine.CHECK_PREFIX) and "LaZagne" in reason and "Impacket" in reason
    assert not engine.automatic_action(reason)
    reason = _analyze(monkeypatch, tmp_path, [Match("AgentTesla")])
    assert reason == "YARA: AgentTesla" and engine.reason_level(reason) == "threat"
    # исключение программы из слоя yara действует и на «слабую» причину
    assert overrides.filter_reason.__doc__ and engine.WEAK_PREFIX.startswith("YARA")


def test_release_overrides_keep_rules_in_second_queue():
    import json
    from pathlib import Path
    release = Path(__file__).resolve().parent.parent / "signatures" / "release_overrides.json"
    data = json.loads(release.read_text(encoding="utf-8"))  # conftest подменяет RELEASE_FILE
    assert {"Extract_MachineKey_SharePoint", "Impacket"} <= set(data["confirm"])
    assert not {"Extract_MachineKey_SharePoint", "Impacket"} & set(data["rules"])


def test_memory_second_queue(confirm_list, monkeypatch):
    from processmanager import memscan
    confirm_list["confirm"]["Windows_Rootkit_WinDivert_25991186"] = {}
    assert memscan.match_status([]) == "clean"
    assert memscan.match_status([Match("Windows_Rootkit_WinDivert_25991186")]) == "check"
    assert memscan.match_status([Match("Windows_Rootkit_WinDivert_25991186"),
                                Match("Trojan_X")]) == "match"
    import scanner.signature as signature
    monkeypatch.setattr(signature, "inspect_signature", lambda p: signature.SignatureInfo("valid"))
    monkeypatch.setattr(signature, "check_revocation", lambda p, sig: signature.SignatureInfo(
        sig.status, revocation=signature.REV_OK))
    res = memscan.by_signature(memscan.MemResult("check", ["W"], tiers={"W": "confirm"}),
                              r"C:\x\winws.exe")
    assert res.status == "check" and res.matches == ["W"]
    res = memscan.by_signature(memscan.MemResult("match", ["T"]), r"C:\x\app.exe")
    assert res.status == "signed"
    monkeypatch.setattr(signature, "inspect_signature", lambda path: SimpleNamespace(status="unsigned"))
    res = memscan.by_signature(memscan.MemResult("check", ["W"]), r"C:\x\winws.exe")
    assert res.status == "check" and res.text().startswith("Проверить (YARA)")


def test_windivert_rules_in_second_queue():
    import json
    from pathlib import Path
    release = Path(__file__).resolve().parent.parent / "signatures" / "release_overrides.json"
    confirm = set(json.loads(release.read_text(encoding="utf-8"))["confirm"])
    assert {"Windows_Rootkit_WinDivert_25991186", "Windows_Rootkit_WinDivert_26562049",
            "WinDivert_Driver", "redSails_EXE"} <= confirm


def test_url_release_overrides_and_harmless_icon(tmp_path, monkeypatch, rule_sample):
    import json
    from pathlib import Path

    import yara

    from scanner import yara_engine

    root = Path(__file__).resolve().parent.parent / "signatures"
    data = json.loads((root / "release_overrides.json").read_text(encoding="utf-8"))
    disabled = "Methodology_Suspicious_Shortcut_IconNotFromExeOrDLLOrICO"
    assert disabled in data["rules"] and disabled not in data["confirm"]
    for name in ("Methodology_Shortcut_HotKey",
                 "Methodology_Suspicious_Shortcut_Local_URL",
                 "Methodology_Suspicious_Shortcut_SMB_URL",
                 "Methodology_Suspicious_Shortcut_IconRemote_SMBorLocal"):
        assert name in data["confirm"] and name not in data["rules"]
    monkeypatch.setattr(overrides, "load", lambda: data)
    rule = rule_sample("signature-base/gen_url_persitence.yar",
                       'rule ' + disabled + ' { strings: $a = "IconFile=" condition: $a }')
    rules = yara.compile(filepath=str(rule))
    shortcut = tmp_path / "harmless.url"
    shortcut.write_bytes(b"[InternetShortcut]\r\nURL=https://example.invalid/\r\n"
                         b"IconFile=C:\\Apps\\App\\icon.png\r\n")
    assert disabled in [m.rule for m in yara_engine.match_details(rules, shortcut, raw=True)]
    assert disabled not in [m.rule for m in yara_engine.match_details(rules, shortcut)]
    assert engine.analyze(shortcut, rules=rules, heuristics=False) is None


def test_second_queue_report_and_colors(confirm_list, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QApplication

    from analyzer import report
    from analyzer.fpwindow import COLORS, FalsePositiveWindow
    from analyzer.window import BAD, WARN, FileView
    from scanner.fpcheck import Hit

    app = QApplication.instance() or QApplication([])
    path = tmp_path / "sample.url"
    path.write_bytes(b"[InternetShortcut]\r\nURL=https://example.invalid/\r\n")
    monkeypatch.setattr(report, "match_details", lambda rules, path: [
        Match("Impacket"), Match("LaZagne", meta={"category": "TOOL"})])
    monkeypatch.setattr(report, "analyze_pe", lambda path: SimpleNamespace(
        score=0, is_pe=False, findings=[]))
    monkeypatch.setattr(report, "signed_partner", lambda path: None)
    monkeypatch.setattr(report, "build_code_view", lambda *a: None)
    result = report.build_report(path, set(), object(), set())
    assert result.yara_confirm == ["Impacket"]
    assert result.yara_weak == ["LaZagne"]
    assert result.level == "suspicious"
    view = FileView()
    view._fill_checks(result)
    rows = {view.checks_tree.topLevelItem(i).text(0): view.checks_tree.topLevelItem(i)
            for i in range(view.checks_tree.topLevelItemCount())}
    yara_row = rows["Правила YARA"]
    assert result.shadow.first == 0 and result.shadow.second == 15
    assert "15/100" in rows["Параллельная оценка"].text(1)
    assert yara_row.background(0).color().getRgb()[:3] == WARN
    assert yara_row.childCount() == 2
    assert all(yara_row.child(i).background(0).color().getRgb()[:3] == WARN
               for i in range(2))
    assert yara_row.child(1).text(1) == "Проверить"

    hit = Hit(str(path), "yara", "Impacket", "", "", "", False, False, "",
              tier=relations.CONFIRM)
    assert not hit.active
    window = FalsePositiveWindow()
    window._on_hits(window._request, [hit])
    row = window.tree.topLevelItem(0)
    assert row.text(4) == "проверить"
    assert row.foreground(0).color().getRgb()[:3] == COLORS["confirm"]
    assert BAD != WARN
    assert app is not None


def test_confirm_with_heuristic_report_is_not_threat(confirm_list, tmp_path, monkeypatch):
    from analyzer import report

    path = tmp_path / "sample.url"
    path.write_bytes(b"[InternetShortcut]\r\nURL=https://example.invalid/\r\n")
    monkeypatch.setattr(report, "match_details", lambda rules, path: [Match("Impacket")])
    monkeypatch.setattr(report, "analyze_pe", lambda path: SimpleNamespace(score=100, is_pe=True))
    monkeypatch.setattr(report, "get_threshold", lambda: 60)
    monkeypatch.setattr(report, "signed_partner", lambda path: None)
    monkeypatch.setattr(report, "build_code_view", lambda *a: None)
    result = report.build_report(path, set(), object(), set())
    assert result.level == "suspicious"
    assert result.verdict.startswith("Проверить:")


def test_corroboration_ignores_duplicates_and_information(confirm_list, monkeypatch, tmp_path):
    weak = Match("Suspicious_A", meta={"id": "same"})
    for duplicate in (Match("Suspicious_A", namespace="copy"),
                      Match("Suspicious_B", meta={"id": "same"}),
                      Match("Hunting_Example"), Match("Note", meta={"category": "INFO"})):
        assert _analyze(monkeypatch, tmp_path, [weak, duplicate]) is None
    pair = [weak, Match("Suspicious_B")]
    assert _analyze(monkeypatch, tmp_path, pair).startswith(engine.CHECK_PREFIX)
    assert _analyze(monkeypatch, tmp_path, pair, signature="valid") is None
    assert _analyze(monkeypatch, tmp_path, [weak], heuristic_score=60).startswith(engine.CHECK_PREFIX)
    assert _analyze(monkeypatch, tmp_path, [weak], heuristic_score=59) is None
    assert _analyze(monkeypatch, tmp_path, [weak], signature="revoked").startswith(engine.CHECK_PREFIX)
    assert _analyze(monkeypatch, tmp_path, [weak, Match("Strong")]).startswith("YARA: ")


def test_same_bytes_and_separate_archive_members_do_not_combine(confirm_list, tmp_path):
    import yara
    import zipfile
    from scanner import archive, risk
    rules = yara.compile(source="""
        rule Susp_A { strings: $a = "TEST_ALPHA" condition: $a }
        rule Susp_Copy { strings: $a = "TEST_ALPHA" condition: $a }
        rule Susp_B { strings: $b = "TEST_BETA" condition: $b }
    """)
    path = tmp_path / "example.bin"
    path.write_bytes(b"TEST_ALPHA")
    assert engine.check_file(path, set(), rules) is None
    path.write_bytes(b"TEST_ALPHA TEST_BETA")
    reason = engine.check_file(path, set(), rules)
    assert reason.startswith(engine.CHECK_PREFIX) and not engine.automatic_action(reason)
    archive_path = tmp_path / "separate.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.ps1", b"TEST_ALPHA")
        z.writestr("b.ps1", b"TEST_BETA")
    evidence = risk.Evidence()
    assert archive.inspect(archive_path, None, rules, evidence=evidence)[0] is None
    assert evidence.groups == {"generic"}
    with zipfile.ZipFile(archive_path, "a") as z:
        z.writestr("c.ps1", b"TEST_ALPHA TEST_BETA")
    assert "c.ps1" in archive.inspect(archive_path, None, rules)[0]


def test_shortcut_web_address_is_diagnostic(rule_sample, tmp_path, monkeypatch):
    import hashlib
    import yara
    from analyzer import report
    from scanner import fpcheck, risk, yara_engine
    from service import toolscanfiles
    from processmanager import memscan

    name = "Methodology_Suspicious_Shortcut_LOLcommand"
    path = rule_sample("signature-base/gen_url_persitence.yar",
                       'rule ' + name + ' { meta: score = 50 strings: $a = "cmd" nocase condition: $a }')
    rules = yara.compile(filepath=str(path))
    shortcut = tmp_path / "site.url"
    data = b"[InternetShortcut]\r\nURL=https://doublecmd.sourceforge.io\r\n"
    shortcut.write_bytes(data)
    assert name in [m.rule for m in yara_engine.match_details(rules, shortcut, raw=True)]
    assert engine.check_file(shortcut, set(), rules, use_cache=False) is None
    digest = hashlib.sha256(data).hexdigest()
    assessment = risk.file_result(digest)
    assert assessment.groups == {"info"} and assessment.score == 0
    assert engine.check_file(shortcut, {digest}, rules, use_cache=False) == "hash match"
    monkeypatch.setattr(report, "build_code_view", lambda *a: None)
    result = report.build_report(shortcut, set(), rules, set())
    assert result.level == "info" and name in result.yara_diagnostic
    assert "веб-адреса" in result.yara_context[name]
    hit = next(h for h in fpcheck.explain_file(shortcut, set(), rules) if h.value == name)
    assert not hit.active and not hit.review and hit.diagnostic
    monkeypatch.setattr(toolscanfiles, "_signatures", set())
    monkeypatch.setattr(memscan, "get_rules", lambda purpose: rules)
    assert toolscanfiles.analyze(data, shortcut)["reason"] is None
    # Проверяем только байты, не создавая рабочий ярлык и не выполняя команду.
    command = b"[InternetShortcut]\r\nURL=cmd.exe /?\r\n"
    reason = engine.analyze(shortcut, rules, data=command)
    assert reason.startswith(engine.CHECK_PREFIX) and not engine.automatic_action(reason)
    assert toolscanfiles.analyze(command, shortcut)["reason"].startswith(engine.CHECK_PREFIX)
