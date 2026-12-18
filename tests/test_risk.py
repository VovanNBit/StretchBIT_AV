"""Параллельное ядро. Все образцы инертны, сеть и системные действия не нужны."""
import ctypes
import hashlib
import sys
from collections import Counter, OrderedDict
from types import SimpleNamespace

import pytest

from scanner import engine, overrides, risk, signature as sig
from scanner.yara_policy import RuleMatch


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    monkeypatch.setattr(risk, "_files", OrderedDict())
    monkeypatch.setattr(risk, "_processes", OrderedDict())
    monkeypatch.setattr(risk, "_counts", Counter())
    for name in ("_rev_cache", "_cert_checked", "_images"):
        monkeypatch.setattr(sig, name, {})
    monkeypatch.setattr(overrides, "rule_confirm", lambda name: name == "Review")
    monkeypatch.setattr(overrides, "file_excluded", lambda *args: False)


def test_two_queues_caps_and_duplicates():
    evidence = risk.Evidence()
    evidence.rules([RuleMatch("ExampleA"), RuleMatch("ExampleB")] * 12)
    assert risk.evaluate(evidence).score == 60
    evidence.rules([RuleMatch("ExampleA", meta={"score": 40}),
                    RuleMatch("ExampleA"), RuleMatch("Generic_1")] * 2)
    assert risk.evaluate(evidence).second == 10
    evidence.rules([RuleMatch("LowScore", meta={"score": 40}), RuleMatch("PUA_Fake"),
                    RuleMatch("Review")])
    result = risk.evaluate(risk.Evidence.from_wire(evidence.wire()))
    assert (result.first, result.second, result.score) == (60, 25, 85)
    assert result.checked == ("YARA",)


@pytest.mark.parametrize("match,weight", [
    (RuleMatch("Weight", meta={"score": 69}), 15),
    (RuleMatch("Generic_Test"), 10), (RuleMatch("Review"), 10),
    (RuleMatch("HackTool_Test"), 5), (RuleMatch("Hunting_Sample"), 0),
    (RuleMatch("Header", meta={"category": "INFO"}), 0),
    (RuleMatch("NoFormat", context_note="нет контекста"), 0),
])
def test_second_queue_only(match, weight):
    result = risk.evaluate(risk.Evidence(groups=risk.yara_groups([match] * 5)))
    assert result.first == 0 and result.score == result.second == weight


def test_pe_and_hash():
    e = risk.Evidence(md5_hit=True)
    e.heuristics(SimpleNamespace(score=50, is_pe=True))
    e.heuristics(SimpleNamespace(score=50, is_pe=True))
    assert risk.evaluate(e).score == 85
    e.sha256_hit = True
    e.signed(sig.SignatureInfo(sig.VALID, revocation=sig.REV_OK, driver_policy=True))
    result = risk.evaluate(e)
    assert result.score == 100 and "MD5" not in dict(result.factors)
    assert not engine.observe_file("zip", risk.Evidence(), "hash match (в архиве: x)").score


@pytest.mark.parametrize("status,rev,driver,expected", [
    (sig.VALID, sig.REV_OK, True, 45), (sig.VALID, sig.REV_OK, False, 60),
    (sig.VALID, sig.REV_OK, None, 50), (sig.VALID, sig.REV_UNKNOWN, None, 60),
    (sig.REVOKED, sig.REV_REVOKED, None, 85), (sig.UNSIGNED, None, None, 60),
])
def test_trust_is_limited(status, rev, driver, expected):
    e = risk.Evidence(groups=frozenset({"strong"}))
    e.signed(sig.SignatureInfo(status, revocation=rev, driver_policy=driver))
    assert risk.evaluate(e).score == expected


def test_shadow_does_not_change_live_decision(tmp_path, monkeypatch):
    path = tmp_path / "demo.bin"
    path.write_bytes(b"fixture")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    monkeypatch.setattr(engine, "match_details", lambda *a, **k: [RuleMatch("Example")])
    monkeypatch.setattr(engine, "_trusted_signature", lambda *a: sig.SignatureInfo(sig.VALID))
    assert engine.check_file(path, set(), object(), heuristics=False, use_cache=False) is None
    assert risk.file_result(digest).first == 60
    assert risk.file_result(digest).active == "clean"
    monkeypatch.setattr(overrides, "file_excluded", lambda sha, layer: layer == "yara")
    assert engine.check_file(path, set(), object(), heuristics=False, use_cache=False) is None
    assert risk.file_result(digest).score == 0
    monkeypatch.setattr(risk, "evaluate", lambda *a: 1 / 0)
    assert engine.check_file(path, {digest}, use_cache=False) == "hash match"
    assert risk.statistics()["errors"] == 1


def test_cache_bounds_and_whitelist(tmp_path, monkeypatch):
    path = tmp_path / "demo.bin"
    path.write_bytes(b"fixture")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert engine.check_file(path, {digest}, whitelist={digest}, use_cache=False) is None
    assert risk.file_result(digest) is None
    monkeypatch.setattr(risk, "FILE_LIMIT", 1)
    risk.record_file("a", risk.Evidence(), "clean", version="a1")
    assert risk.file_result("a", "a2") is None
    risk.record_file("b", risk.Evidence(), "clean")
    assert risk.file_result("a") is None


def test_separate_instances_and_expiry(monkeypatch):
    clock = [10.0]
    monkeypatch.setattr(risk, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    image = risk.record_file("abc", risk.Evidence(groups=frozenset({"weak", "strong"})), "clean")
    risk.process(20, 1, image=image)
    hit = risk.process(20, 1, memory=("strong", "generic"))
    assert (hit.first, hit.second, hit.score) == (60, 25, 85)
    assert risk.process(20, 1, memory=("strong", "generic")) == hit
    assert risk.process(20, 2, network=15).score == 15
    assert risk.process(20, 0, behavior=15) is None
    assert risk.process(20, 1, behavior=40).score == 100
    assert risk.file_result("abc").score == 75
    clock[0] += risk.PROCESS_TTL
    assert risk.process_result(20, 1) is None
    assert risk.process(20, 1, network=15).score == 15


def test_disk_trust_cannot_reduce_memory_or_behavior():
    image = risk.evaluate(risk.Evidence(groups=frozenset({"strong"}), signature=sig.VALID,
                                        revocation=sig.REV_OK))
    assert risk.process(30, 1, image=image).score == 50
    assert risk.process(30, 1, memory=("strong",)).score == 60
    assert risk.process(30, 1, behavior=15, network=15).score == 90
    assert risk.process(30, 1, behavior=15, network=15).score == 90


@pytest.mark.skipif(sys.platform != "win32", reason="WinTrust")
@pytest.mark.parametrize("source", ["catalog", "embedded"])
def test_driver_policy_after_revocation(monkeypatch, tmp_path, source):
    path = tmp_path / "demo.sys"
    path.write_bytes(b"fixture")
    info = sig.SignatureInfo(sig.VALID, "Test", source, cert="abc")
    calls = []
    monkeypatch.setattr(sig, "_revocation_code", lambda *args: calls.append("rev") or 0)
    monkeypatch.setattr(sig, "_driver_code", lambda p, origin: calls.append(origin) or 0)
    checked = sig.trusted_fast(path, info)
    assert checked.revocation == sig.REV_OK and checked.driver_policy is True
    assert sig.trusted_fast(path, info) == checked
    assert calls == ["rev", source]
    path.write_bytes(b"changed fixture")
    monkeypatch.setattr(sig, "_revocation_code", lambda *args: sig.CRYPT_E_REVOKED)
    assert sig.trusted_fast(path, info).status == sig.REVOKED
    assert calls == ["rev", source]


@pytest.mark.skipif(sys.platform != "win32", reason="WinTrust")
def test_policy_actions_and_cleanup(monkeypatch, tmp_path):
    events, freed = [], []

    def verify(hwnd, action, ptr):
        data = ctypes.cast(ptr, ctypes.POINTER(sig.WINTRUST_DATA)).contents
        events.append((action._obj, data.dwStateAction, data.dwProvFlags, data.fdwRevocationChecks))
        if data.pPolicyCallbackData:
            policy = ctypes.cast(data.pPolicyCallbackData, ctypes.POINTER(sig.DRIVER_VER_INFO))
            policy.contents.pcSignerCertContext = 42
        return 0

    monkeypatch.setattr(sig._wintrust, "WinVerifyTrust", verify)
    monkeypatch.setattr(sig._crypt32, "CertFreeCertificateContext", freed.append)
    assert sig._verify_embedded(tmp_path / "demo.sys", online=True) == 0
    assert sig._verify_embedded(tmp_path / "demo.sys", driver=True) == 0
    flags = sig.WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
    assert events == [(action, stage, mask, sig.WTD_REVOKE_WHOLECHAIN)
                      for action, mask in [(sig._ACTION, flags),
                                           (sig._DRIVER, flags | sig.WTD_CACHE_ONLY_URL_RETRIEVAL)]
                      for stage in [sig.WTD_STATEACTION_VERIFY, sig.WTD_STATEACTION_CLOSE]]
    assert freed == [42]


@pytest.mark.skipif(sys.platform != "win32", reason="WinTrust")
def test_unknown_is_not_verified_and_does_not_silence_memory(monkeypatch, tmp_path):
    from processmanager import memscan
    path = tmp_path / "demo.exe"
    path.write_bytes(b"fixture")
    monkeypatch.setattr(sig, "inspect_signature", lambda p: sig.SignatureInfo(sig.VALID))
    monkeypatch.setattr(sig, "_revocation_code", lambda *args: None)
    assert not sig.verified_image(path)
    for status in ("match", "check", "tool"):
        assert memscan.by_signature(memscan.MemResult(status), str(path)).status == status
    monkeypatch.setattr(sig, "_revocation_code", lambda *args: 0)
    assert memscan.by_signature(memscan.MemResult("match"), str(path)).status == "signed"
    assert memscan.by_signature(memscan.MemResult("check"), str(path)).status == "check"


def test_amsi_is_separate_from_file_reputation(monkeypatch):
    from scanner import amsi, yara_engine
    data = b"print('inert')"
    digest = hashlib.sha256(data).hexdigest()
    monkeypatch.setattr(yara_engine, "match_details", lambda *a, **k: [RuleMatch("ExampleA")])
    assert amsi.scan_content(data, rules=object()).level == "threat"
    assert amsi.scan_content(data, signatures={digest}).level == "threat"
    assert risk.statistics()[("amsi", "threat", "Высокий")] == 1
    assert risk.statistics()[("amsi", "threat", "Критический")] == 1
    assert risk.file_result(digest) is None


def test_quiet_network_event_is_still_observed(tmp_path, monkeypatch):
    from networkmonitor.netmon import NetworkMonitor, QUIET_RULES
    events = []
    monitor = NetworkMonitor(tmp_path, tmp_path, tmp_path, lambda *args: events.append(args),
                             watch_dns=False, watch_tls=False)
    monkeypatch.setattr(monitor, "_own", {55})
    monkeypatch.setattr(monitor, "quiet_reason", lambda *a: "подписано")
    for pid in (44, 55):
        monitor._alert("warning", next(iter(QUIET_RULES)), pid, "", "", created=123.0000002)
    assert not events
    assert risk.process_result(44, 123.0).score == 15
    assert risk.process_result(55, 123.0) is None


def test_certificate_cache_ages_without_invalidating_other_files(tmp_path, monkeypatch):
    from scanner import verdict_cache as cache
    monkeypatch.setattr(cache, "_pending", {})
    monkeypatch.setattr(cache, "flush", lambda: None)
    monkeypatch.setattr(cache, "_mac", lambda *a: repr(a))
    clock = [86400]
    monkeypatch.setattr(cache, "time", SimpleNamespace(time=lambda: clock[0], monotonic=lambda: 0))
    signed, plain = tmp_path / "demo.exe", tmp_path / "other.txt"
    for path in (signed, plain):
        path.write_bytes(b"fixture")
        cache.put(path, path.stat(), "v", "sha", None, certificate=path == signed)
        assert cache.get(path, path.stat(), "v") == ("sha", None)
    clock[0] += 86400
    assert cache.get(signed, signed.stat(), "v") is None
    assert cache.get(plain, plain.stat(), "v") == ("sha", None)


def test_preexisting_process_gets_its_own_image(monkeypatch):
    from processmanager import ntsnap
    from scanner.launchguard import LaunchGuard
    guard = LaunchGuard(lambda *a: pytest.fail("оценка сама вызвала уведомление"))
    monkeypatch.setattr(guard, "_own", lambda *args: False)
    monkeypatch.setattr(ntsnap, "identity", lambda pid: ("demo.exe", None))
    monkeypatch.setattr(risk, "started", lambda pid, exe: 123 if pid == 10 else None)
    guard._observations["demo.exe"] = risk.evaluate(risk.Evidence(groups=frozenset({"strong"})))
    monkeypatch.setattr(guard, "_verdict", lambda paths: {"demo.exe": None})
    guard._check_existing([10, 11])
    assert risk.process_result(10, 123).first == 60
    assert risk.process_result(11, 123) is None


def test_unavailable_revocation_never_skips_rules(tmp_path, monkeypatch):
    path = tmp_path / "large.exe"
    path.write_bytes(b"MZ")
    monkeypatch.setattr(engine, "_large_program", lambda *a: True)
    monkeypatch.setattr(engine, "inspect_signature", lambda p: sig.SignatureInfo(sig.VALID))
    monkeypatch.setattr(engine, "trusted_fast", lambda *a: sig.SignatureInfo(sig.VALID,
                                                                             revocation=sig.REV_UNKNOWN))
    monkeypatch.setattr(engine, "match_details", lambda *a, **k: [RuleMatch("ExampleA")])
    facts = risk.Evidence()
    engine.analyze(path, object(), heuristics=False, evidence=facts)
    assert risk.evaluate(facts).score == 60


def test_wire_error_never_cancels_hash(tmp_path):
    from scanner import pool
    path = tmp_path / "fixture.bin"
    path.write_bytes(b"fixture")
    job = pool._Job(str(path), path, path.stat())
    job.parts["full"] = (("sha", "md5"), ("shadow", None, ()))
    assert pool._complete(job, {"sha"}, None, None)[1] == "hash match"
    assert risk.statistics()["errors"] == 1


@pytest.mark.skipif(sys.platform != "win32", reason="WinTrust")
def test_nonblocking_guard_deduplicates_revocation(tmp_path, monkeypatch):
    import threading
    ready, release = threading.Event(), threading.Event()
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(sig, "_rev_slots", slots)
    monkeypatch.setattr(sig, "inspect_signature", lambda p: sig.SignatureInfo(sig.VALID))
    path = tmp_path / "signed.exe"
    path.write_bytes(b"inert")
    calls = []

    def verify(*args):
        calls.append(args)
        ready.set()
        release.wait(3)
        return sig.CERT_E_REVOKED

    monkeypatch.setattr(sig, "_revocation_code", verify)
    try:
        assert sig.guard_signed(path) and ready.wait(2)
        assert sig.guard_signed(path)
    finally:
        release.set()
    assert slots.acquire(timeout=3)
    slots.release()
    assert not sig.guard_signed(path)
    assert len(calls) == 1


def test_signed_access_to_another_profile_is_observed_without_suspension(monkeypatch):
    import ownproc
    from toolbox import stealerguard
    guard = stealerguard.StealerGuard(lambda info: pytest.fail("оценка сама вызвала тревогу"))
    guard._trusted = set()
    monkeypatch.setattr(ownproc, "is_own_process", lambda *a: False)
    monkeypatch.setattr(stealerguard, "_signed", lambda exe: True)
    monkeypatch.setattr(risk, "started", lambda *args: 123)
    path = r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default\Login Data"
    assert guard.allowed(10, r"C:\Apps\backup.exe", path)
    assert risk.process_result(10, 123).score == 15
    assert guard.allowed(11, r"C:\Apps\chrome.exe", path)
    assert risk.process_result(11, 123) is None
