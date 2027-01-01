from unittest.mock import Mock

import pytest

from networkmonitor.connections import Conn, analyze, is_external
from networkmonitor.dns_etw import DnsQuery
from networkmonitor.ioc import load_ip_blocklist
from networkmonitor.tls import ClientHello, TlsEvent


def conn(**kw):
    base = dict(pid=1, name="app.exe", exe=r"C:\Program Files\App\app.exe",
                create_time=1.0, rip="8.8.8.8", rport=443, inbound=False)
    base.update(kw)
    return Conn(**base)


def test_is_external():
    assert is_external("8.8.8.8")
    assert is_external("::ffff:8.8.8.8")
    assert not is_external("192.168.1.10")
    assert not is_external("127.0.0.1")


def test_rules():
    assert analyze(conn(), set()) == []
    assert analyze(conn(), {"8.8.8.8"})[0][:2] == ("critical", "IOC")
    assert analyze(conn(name="PowerShell.exe"), set())[0][1] == "LOLBIN"
    temp = conn(exe=r"C:\Users\me\AppData\Local\Temp\x.exe")
    assert analyze(temp, set())[0][1] == "USERDIR"


def test_load_blocklist(tmp_path):
    (tmp_path / "f.txt").write_text("# comment\n1.2.3.4\nnot-an-ip\n\n5.6.7.8\n")
    assert load_ip_blocklist(tmp_path) == {"1.2.3.4", "5.6.7.8"}


def _monitor(tmp_path, events):
    from networkmonitor.netmon import NetworkMonitor
    return NetworkMonitor(tmp_path, tmp_path, tmp_path, lambda *args: events.append(args),
                          watch_dns=False, watch_tls=False)


def test_system_periodicity_is_not_a_suspicious_process(tmp_path):
    from networkmonitor.beacon import MIN_EVENTS
    events = []
    mon = _monitor(tmp_path, events)
    for i in range(MIN_EVENTS):
        found = mon.beacons.feed("System", "", "example.invalid", 100 + i * 60, "tcp", pid=4)
        if found:
            mon._on_beacon(found)
    assert any(kind == "beacon" for kind, _ in events)
    assert not any(kind == "alert" for kind, _ in events)
    assert mon.beacons.current()[0].pid == 4


def test_fake_system_name_does_not_suppress_beacon_warning(tmp_path):
    from networkmonitor.beacon import MIN_EVENTS
    events = []
    mon = _monitor(tmp_path, events)
    for i in range(MIN_EVENTS):
        found = mon.beacons.feed("System", "", "example.invalid", 100 + i * 60, "tcp", pid=12345)
        if found:
            mon._on_beacon(found)
    alert = next(payload for kind, payload in events if kind == "alert")
    assert alert.pid == 12345 and alert.rule == "BEACON" and alert.level == "warning"


def test_system_ioc_and_ja3_are_not_whitelisted(tmp_path):
    events = []
    mon = _monitor(tmp_path, events)
    c = conn(pid=4, name="System", exe="")
    assert analyze(c, {c.rip})[0][:2] == ("critical", "IOC")
    for rule in ("IOC", "DOMAIN", "SNI", "JA3"):
        mon._alert("critical", rule, 4, "example.invalid", "test", "System", "")
    assert {payload.rule for kind, payload in events if kind == "alert"} == {
        "IOC", "DOMAIN", "SNI", "JA3"}


# Синтетическая зона, метка воспроизводит все четыре признака из сообщения пользователя.
DGA_HOST = "sdmntprsouthcentralus.example"


@pytest.fixture
def host_monitor(tmp_path, monkeypatch):
    events = []
    mon = _monitor(tmp_path, events)
    observed = Mock()
    monkeypatch.setattr("scanner.risk.process", observed)
    monkeypatch.setattr("networkmonitor.netmon.STORY.contacted", Mock())
    monkeypatch.setattr(mon, "_process", lambda pid: ("System", "", 100.))
    monkeypatch.setattr(mon, "_signature", lambda exe: ("", False))
    monkeypatch.setattr(mon, "excluded", lambda exe: False)
    return mon, events, observed


def _observe_host(mon, pid=4, name="System", exe=""):
    mon._on_dns(DnsQuery(150., pid, DGA_HOST, source="etw", process_name=name,
                         process_exe=exe, process_created=100., identity_status="captured"))
    mon._on_tls(TlsEvent(151., pid, name, exe, "192.0.2.1:443", ClientHello(DGA_HOST, "abc", "")))
    mon._flush()


@pytest.mark.parametrize("file_reason", ["", "YARA (проверить): sample"])
def test_ja3_alone_warns_even_when_signed(host_monitor, monkeypatch, file_reason):
    mon, events, observed = host_monitor
    monkeypatch.setattr(mon, "_signature", lambda exe: ("NVIDIA Corporation", True))
    monkeypatch.setattr(mon, "_verdict", lambda exe: file_reason)
    mon._ja3["abc"] = "test-family"
    ev = TlsEvent(151., 17, "Helper.exe", "helper.exe", "192.0.2.1:443",
                  ClientHello("accounts.example.org", "abc", ""))
    mon._on_tls(ev)
    mon._flush()
    alert, record = events[0][1], events[1][1][0]
    assert alert.rule == "JA3" and alert.level == record.level == "warning"
    assert "NVIDIA Corporation" in alert.detail and "test-family" in record.verdict
    observed.assert_called_once_with(17, 100., network=15)


@pytest.mark.parametrize("proof", ["file", "ip", "domain", "broad"])
def test_ja3_reassessed_on_confirmation(host_monitor, monkeypatch, proof):
    mon, events, observed = host_monitor
    mon._ja3["abc"] = "test-family"
    ev = TlsEvent(151., 17, "app.exe", "app.exe", "192.0.2.1:443",
                  ClientHello("sub.example.org", "abc", ""))
    mon._on_tls(ev)
    if proof == "ip":
        mon._blocklist.add("192.0.2.1")
    elif proof == "file":
        monkeypatch.setattr(mon, "_verdict", lambda exe: "YARA: test")
    else:
        mon._domains["example.org" if proof == "broad" else ev.hello.sni] = "test-feed"
    mon._on_tls(ev)
    mon._flush()
    levels = [alert.level for kind, alert in events if kind == "alert"]
    if proof == "broad":
        assert levels == ["warning"] and events[-1][1][-1].level == "warning"
    else:
        assert levels == ["warning", "critical"] and events[-1][1][-1].level == "critical"
        observed.assert_called_with(17, 100., network=35)


@pytest.mark.parametrize("case", ["verified", "inbound", "unknown", "signed_app", "renamed", "uninstaller",
                                  "no_rules", "unreadable", "changed", "hash", "ioc", "domain"])
def test_userdir_requires_verified_outbound_installer(host_monitor, monkeypatch, tmp_path, case, caplog):
    mon, events, observed = host_monitor
    path = tmp_path / "Downloads" / "Example Installer.exe"
    path.parent.mkdir()
    path.write_bytes(b"fixture")
    c = conn(name=path.name, exe=str(path), inbound=case == "inbound")
    mon._signatures = {"test"}
    mon._rules = None if case == "no_rules" else object()
    monkeypatch.setattr(mon, "_signature", lambda exe: ("Microsoft Corporation", case != "unknown"))
    monkeypatch.setattr("networkmonitor.netmon.trusted_hashes", set)

    def check(*args):
        if case == "unreadable":
            raise PermissionError
        return "hash match (SHA-256)" if case == "hash" else None

    def metadata(exe, keys):
        if case == "changed":
            path.write_bytes(b"other content")
        if case == "uninstaller":
            return {"OriginalFilename": "Uninstaller.exe"}
        if case == "signed_app":
            return {"ProductName": "Example"}
        return {"OriginalFilename": "cmd.exe" if case == "renamed" else "StoreInstaller.exe",
                "FileDescription": "Application installer"}

    monkeypatch.setattr("networkmonitor.netmon.check_file", check)
    monkeypatch.setattr("vpn.apps.version_info", metadata)
    if case == "domain":
        mon._domains["store.example.org"] = "test-feed"
        monkeypatch.setattr(mon, "domain_of", lambda ip: "store.example.org")
        assert mon._host_verdict("store.example.org", c.pid, c.name, c.exe)[2] == "critical"
    with caplog.at_level("DEBUG", logger="sbit.network"):
        mon._connection_alerts([c], {c.rip} if case == "ioc" else set())
    alerts = {event.rule: event.level for kind, event in events if kind == "alert"}
    if case == "verified":
        assert not alerts and "USERDIR" in caplog.text and str(path) not in caplog.text
        observed.assert_not_called()
    else:
        assert alerts["USERDIR"] == ("critical" if case == "hash" else "warning")
        if case == "ioc":
            assert alerts["IOC"] == "critical"


def test_system_dga_is_only_a_host_observation(host_monitor):
    mon, events, observed = host_monitor
    _observe_host(mon)
    assert [kind for kind, _ in events] == ["dns", "tls"]
    for _, (row,) in events:
        assert row.pid == 4 and row.level == "info" and "DGA" in row.verdict
        assert "8 согласных подряд" in row.verdict
    observed.assert_not_called()


def test_system_dga_does_not_hide_later_feed_matches(host_monitor):
    mon, events, observed = host_monitor
    _observe_host(mon)
    mon._domains[DGA_HOST] = "test-feed"
    _observe_host(mon)
    mon._ja3["abc"] = "test-family"
    _observe_host(mon)
    alerts = [event for kind, event in events if kind == "alert"]
    assert [a.rule for a in alerts] == ["DOMAIN", "SNI", "JA3"]
    assert all(a.level == "critical" and a.pid == 4 for a in alerts)
    assert observed.call_count == 3


@pytest.mark.parametrize("pid,name", [(12345, "System"), (4, "other.exe")])
def test_dga_requires_system_identity_for_info(host_monitor, pid, name):
    mon, events, observed = host_monitor
    _observe_host(mon, pid, name)
    alerts = [event for kind, event in events if kind == "alert"]
    assert [(a.rule, a.level) for a in alerts] == [("DGA", "warning")] * 2
    assert observed.call_count == 2


def test_system_dga_never_overrides_file_detection(host_monitor, monkeypatch):
    mon, events, _ = host_monitor
    monkeypatch.setattr(mon, "_verdict", lambda exe: "test detection" if exe else "")
    _observe_host(mon, exe="sample.exe")
    alerts = [event for kind, event in events if kind == "alert"]
    assert len(alerts) == 2
    assert all(a.level == "critical" and "test detection" in a.detail for a in alerts)


def test_processes_without_exe_do_not_merge_by_name():
    from networkmonitor.beacon import BeaconDetector, MIN_EVENTS
    detector = BeaconDetector()
    # Вместе событий хватило бы на маячок, но это два разных процесса.
    for i in range(MIN_EVENTS):
        assert detector.feed("System", "", "example.invalid", 100 + i * 60, "dns",
                             pid=4 if i % 2 else 12345) is None
    assert detector.current() == []


def test_dns_pair_limit_and_expiry_keep_both_indexes_consistent(tmp_path, monkeypatch):
    from networkmonitor import netmon

    mon = netmon.NetworkMonitor(tmp_path, tmp_path, tmp_path, lambda *_: None,
                                watch_dns=False, watch_tls=False)
    clock = [1.0]
    monkeypatch.setattr(netmon, "MAX_NAMES", 32)
    monkeypatch.setattr(netmon.time, "monotonic", lambda: clock[0])
    ip = "192.0.2.1"

    def record(i):
        mon._on_dns(DnsQuery(100., 0, f"sample{i}.example", (ip,), final=False,
                             identity_status="no_pid"))

    for i in range(200):
        record(i)
    assert len(mon._dns_pairs) == len(mon._addresses) == 32
    assert mon.domain_of(ip) == "sample199.example"
    assert not mon.addresses_of("sample167.example")
    clock[0] += 1
    record(168)
    clock[0] += netmon.DNS_RETENTION - 1
    assert mon.addresses_of("SAMPLE168.example") == [ip] and len(mon._addresses) == 1
    assert mon.domain_of(ip) == "sample168.example"
    clock[0] += 1
    assert mon.domain_of(ip) == "" and not mon._addresses and not mon._dns_pairs


def test_tls_rechecks_port_owner_and_declines_uncertain_pid(monkeypatch):
    from types import SimpleNamespace
    from networkmonitor import tls

    clock = [1.]
    started = [0.]
    monkeypatch.setattr(tls.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(tls.time, "time", lambda: clock[0])
    peer = SimpleNamespace(ip="192.0.2.1", port=443)
    socket = SimpleNamespace(laddr=SimpleNamespace(port=40000), raddr=peer, pid=1)
    snapshot = [socket]
    monkeypatch.setattr(tls.psutil, "net_connections", lambda **kw: snapshot)
    monkeypatch.setattr(tls.psutil, "Process", lambda pid: SimpleNamespace(
        create_time=lambda: started[0], name=lambda: str(pid), exe=lambda: "test", is_running=lambda: True))
    ports = tls._PortMap()
    assert ports.process(40000, peer.ip, 443)[0] == 1
    assert not ports.process(40000, "192.0.2.2", 443)[0]
    assert not ports.process(40000, peer.ip, 8443)[0]
    clock[0] += 99
    socket.pid = 2
    assert ports.process(40000, peer.ip, 443)[0] == 2
    started[0] = clock[0] + .1
    assert not ports.process(40000, peer.ip, 443)[0]
    clock[0] += 1
    snapshot.append(SimpleNamespace(laddr=socket.laddr, raddr=peer, pid=3))
    assert not ports.process(40000, peer.ip, 443)[0]


def test_socket_events_expire_and_do_not_reuse_process_names(monkeypatch):
    from networkmonitor import tls

    clock = [0.]
    monkeypatch.setattr(tls.time, "monotonic", lambda: clock[0])
    sockets = tls.SocketMap()
    monkeypatch.setattr(sockets, "_name", lambda pid: (str(clock[0]), "test"))
    sockets.add(40000, 2, 443)
    assert sockets.get(40000, 443)[1] == "0.0" and not sockets.get(40000, 8443)
    clock[0] += sockets.TTL
    assert sockets.get(40000, 443) is None
    sockets.add(40000, 2, 443)
    assert sockets.get(40000, 443)[1] != "0.0"


def test_only_own_release_checks_are_quiet(tmp_path, monkeypatch):
    import os
    import sys
    from networkmonitor.beacon import Beacon, BeaconDetector, MIN_EVENTS
    events = []
    mon = _monitor(tmp_path, events)
    monkeypatch.setattr(mon, "_signature", lambda exe: ("", False))
    monkeypatch.setattr(mon, "_verdict", lambda exe: "")
    for source, period in (("dns", 300), ("tls", 600)):
        mon.beacons = BeaconDetector()
        for i in range(MIN_EVENTS):
            found = mon.beacons.feed("StretchBIT.exe", sys.executable, "api.github.com",
                                     100 + i * period, source,
                                     pid=os.getpid())
            if found:
                mon._on_beacon(found)
    assert [kind for kind, _ in events] == ["beacon", "beacon"]
    for pid, path, host in [(os.getpid() + 1, sys.executable, "api.github.com"),
                            (os.getpid(), "other.exe", "api.github.com"),
                            (os.getpid(), sys.executable, "api.github.com.example")]:
        mon._on_beacon(Beacon("StretchBIT.exe", path, host, 300, 0, 6, 100, "dns", pid))
    assert len([1 for kind, _ in events if kind == "alert"]) == 3
    monkeypatch.setattr(mon, "_verdict", lambda exe: "test threat")
    mon._on_beacon(Beacon("StretchBIT.exe", sys.executable, "api.github.com", 300, 0, 6,
                          100, "dns", os.getpid()))
    assert events[-1][0] == "alert" and events[-1][1].level == "critical"
