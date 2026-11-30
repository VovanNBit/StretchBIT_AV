"""Атрибуция DNS и shared services: mock, без настоящего DNS/ETW/сети."""
from types import SimpleNamespace as NS

import psutil
import pytest

from networkmonitor import dns_etw, domains
from networkmonitor.netmon import NetworkMonitor


def monitor(tmp_path):
    events = []
    mon = NetworkMonitor(tmp_path, tmp_path, tmp_path, lambda *args: events.append(args),
                         watch_dns=False, watch_tls=False)
    mon._domains = {"evil.example": "threatfox", "telegram.me": "threatfox"}
    return mon, events


@pytest.mark.parametrize("name", ["telegram.me", "TELEGRAM.ME.", "a.telegram.me", "telegram.dog", "t.me"])
def test_shared_telegram_domain_is_not_malware_by_itself(name):
    assert domains.lookup_level({"telegram.me": "threatfox", "telegram.dog": "threatfox",
                                 "t.me": "threatfox"}, name) is None
    import updater
    assert updater._host("https://" + name.rstrip(".") + "/specific-channel") is None


def test_lookalike_is_not_a_telegram_exception():
    for name in ("telegram.me.evil.example", "nottelegram.me", "telegram-me.example"):
        assert not domains.shared_service(name)
        assert domains.lookup_level({name: "threatfox"}, name)[2] == "critical"


def test_cache_alert_does_not_claim_a_request_or_unknown_program_is_malicious(tmp_path):
    mon, events = monitor(tmp_path)
    mon._on_dns(dns_etw.DnsQuery(100, 0, "evil.example", source="cache", identity_status="no_pid"))
    alert = next(value for kind, value in events if kind == "alert")
    assert alert.pid == 0 and alert.name != "?" and alert.level == "warning"
    assert "кэша DNS" in alert.detail and "PID в кэше отсутствует" in alert.detail
    assert mon._dns_batch[0].level == "warning"


def test_backend_captured_process_survives_ipc_delay_and_process_exit(tmp_path, monkeypatch):
    mon, events = monitor(tmp_path)
    query = dns_etw.DnsQuery(100, 12, "evil.example", source="etw",
                            process_name="short.exe", process_exe="", process_created=90,
                            identity_status="captured")
    monkeypatch.setattr(mon, "_process", lambda *a, **kw: pytest.fail("Не искать старый PID заново"))
    mon._on_dns(query)
    alert = next(value for kind, value in events if kind == "alert")
    assert (alert.pid, alert.name, alert.create_time) == (12, "short.exe", 90)


def test_reused_pid_is_not_attributed_to_new_process(monkeypatch):
    monkeypatch.setattr(psutil, "Process", lambda pid: NS(create_time=lambda: 200))
    result = dns_etw.capture_process(dns_etw.DnsQuery(100, 12, "evil.example", source="etw"))
    assert result.identity_status == "pid_reused" and not result.process_name


def test_unavailable_process_has_an_explicit_reason(tmp_path):
    mon, events = monitor(tmp_path)
    mon._on_dns(dns_etw.DnsQuery(100, 12, "evil.example", source="etw", identity_status="exited"))
    alert = next(value for kind, value in events if kind == "alert")
    assert "12" in alert.name and "процесс завершился" in alert.detail and not alert.exe


def test_failed_process_lookup_is_not_cached_forever(tmp_path, monkeypatch):
    mon, _ = monitor(tmp_path)
    def gone(pid):
        raise psutil.NoSuchProcess(pid)
    monkeypatch.setattr(psutil, "Process", gone)
    assert mon._process(12) == ("?", "", 0)
    monkeypatch.setattr(psutil, "Process", lambda pid: NS(
        create_time=lambda: 99, name=lambda: "new.exe", exe=lambda: ""))
    assert mon._process(12) == ("new.exe", "", 99)


def test_capture_snapshots_identity_and_checks_birth_time(monkeypatch):
    monkeypatch.setattr(psutil, "Process", lambda pid: NS(
        create_time=lambda: 90, name=lambda: "dns-client.exe", exe=lambda: ""))
    result = dns_etw.capture_process(dns_etw.DnsQuery(100, 12, "evil.example", source="etw"))
    assert (result.process_name, result.process_created, result.identity_status) == ("dns-client.exe", 90, "captured")


def test_threatfox_url_ioc_does_not_become_domain_ioc(tmp_path, monkeypatch):
    import updater
    monkeypatch.setattr(updater, "FEEDS_DIR", tmp_path / "hashes")
    monkeypatch.setattr(updater, "NETFEEDS_DIR", tmp_path / "net")
    monkeypatch.setattr(updater, "DOMAINS_DIR", tmp_path / "domains")
    monkeypatch.setattr(updater, "_get_key", lambda: "")
    monkeypatch.setattr(updater, "_threatfox_iocs", lambda key: ([
        {"ioc_type": "url", "ioc": "https://some-host.example/bad-path"},
        {"ioc_type": "domain", "ioc": "evil.example"},
        {"ioc_type": "domain", "ioc": "telegram.me"},
    ], "mock"))
    assert updater.update_threatfox()
    text = (tmp_path / "domains" / "threatfox.txt").read_text(encoding="utf-8")
    assert "evil.example" in text and "some-host.example" not in text and "telegram.me" not in text
