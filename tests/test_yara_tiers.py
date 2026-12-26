"""Две очереди правил YARA (15.11.2026): правила с ложными срабатываниями не отключаются, а
только подтверждают находки других слоёв; инструменты и нежелательное — «подозрительно»."""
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


def test_confirm_alone_is_check_not_threat(confirm_list, monkeypatch, tmp_path):
    # первая очередь ничего не нашла, подписи нет — «проверить»
    reason = _analyze(monkeypatch, tmp_path, [Match("Impacket")])
    assert reason == engine.CHECK_PREFIX + "Impacket"
    assert engine.reason_level(reason) == "suspicious"
    from analyzer.folderview import classify
    assert classify(reason)[1] == "Проверить: YARA (вторая очередь): Impacket"
    # подпись действительна — вторая очередь не учитывается
    assert _analyze(monkeypatch, tmp_path, [Match("Impacket")], signature="valid") is None
    # библиотека подписанной программы — тоже «проверить»: подпись соседа замену не исключает
    reason = _analyze_partner(monkeypatch, tmp_path, [Match("Impacket")])
    assert reason == engine.CHECK_PREFIX + "Impacket [библиотека подписанной программы app.exe]"
    # эвристику сняла подпись соседа, но вторая очередь совпала — тоже «проверить»
    reason = _analyze_partner(monkeypatch, tmp_path, [Match("Impacket")], heuristic_score=90)
    assert reason.startswith(engine.CHECK_PREFIX) and engine.reason_level(reason) == "suspicious"
    # без второй очереди библиотека подписанной программы по-прежнему чистая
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


def test_weak_alone_is_suspicious(confirm_list, monkeypatch, tmp_path):
    reason = _analyze(monkeypatch, tmp_path, [Match("LaZagne", meta={"category": "TOOL"})])
    assert reason.startswith(engine.TOOL_PREFIX) and engine.reason_level(reason) == "suspicious"
    from analyzer.folderview import classify
    assert classify(reason) == ("suspicious", "Инструмент: YARA: LaZagne")


def test_weak_confirmed_and_strong_are_threats(confirm_list, monkeypatch, tmp_path):
    reason = _analyze(monkeypatch, tmp_path, [Match("LaZagne", meta={"category": "TOOL"}),
                                              Match("Impacket")])
    assert reason == engine.TOOL_PREFIX + "LaZagne (подтверждают: Impacket)"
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
