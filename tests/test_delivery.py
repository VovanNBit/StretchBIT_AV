"""Передача только на подставную сеть и во временный профиль."""
import io
import json
import ssl
import threading
import time
import zipfile
from email.message import Message
from types import SimpleNamespace

import pytest

from diag import consent, delivery, install_key, release, support, transport
from ui import settings as cfg


@pytest.fixture
def env(tmp_path, monkeypatch):
    url = "https://reports.example.org/api/v1/reports/"
    monkeypatch.setattr("appinfo.REPORTS_URL", url)
    monkeypatch.setattr(support, "REPORTS_URL", url)
    monkeypatch.setattr(support, "SENDING_AVAILABLE", True)
    for attr in ("EULA_FILE", "PRIVACY_FILE"):
        path = tmp_path / attr
        path.write_text(url, encoding="utf-8")
        monkeypatch.setattr(consent, attr, path)
    values = dict(cfg.DEFAULTS)
    original_get = cfg.get
    monkeypatch.setattr(cfg, "get", lambda k: original_get(k) if k.startswith("support/") else values.get(k))
    monkeypatch.setattr(cfg, "set_", values.__setitem__)
    monkeypatch.setattr(cfg, "_secure_data", lambda: {k: v for k, v in values.items() if cfg.secure(k)})
    monkeypatch.setattr(cfg, "_write_secure", values.update)
    monkeypatch.setattr(delivery.userdata, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(delivery.datadirs, "LOGS", tmp_path)
    monkeypatch.setattr(delivery.edition, "is_test", lambda: True)
    clock = [int(time.time())]
    monkeypatch.setattr(delivery, "time", SimpleNamespace(time=lambda: clock[0]))
    monkeypatch.setattr(consent, "time", delivery.time)
    monkeypatch.setattr(support, "time", delivery.time)
    calls = []
    monkeypatch.setattr(release, "current", lambda stopped: {"id": "c"*64})
    monkeypatch.setattr(install_key, "generate", lambda: {"seed": "1"*64, "public": "2"*64})
    monkeypatch.setattr(transport, "register", lambda *args: calls.append("register") or "b"*64)
    monkeypatch.setattr(transport, "revoke", lambda key: calls.append("revoke"))
    monkeypatch.setattr(transport, "upload", lambda key, kind, data, allowed: calls.append((kind, data)) or True)

    def add(kind="essential", level="ERROR", component="app", **fields):
        row = dict(time=clock[0], component=component, level=level, **fields)
        with (tmp_path / support.FILES[kind]).open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(row) + "\n")

    def advance(seconds=2):
        clock[0] += seconds

    return SimpleNamespace(values=values, calls=calls, add=add, advance=advance, root=tmp_path, clock=clock)


def test_agreement_enables_both_categories_from_next_second_only(env, monkeypatch):
    monkeypatch.setattr(cfg, "_write_secure", lambda *_: pytest.fail("Запись из мастера без сеанса"))
    env.add(code=1)
    env.add("extra", "INFO", "service", code=2)
    assert not delivery.grants()
    consent.accept()
    allowed = delivery.grants()
    assert set(allowed) == {"essential", "extra"}
    assert allowed["extra"] == allowed["essential"] == (consent.revision(), env.clock[0] + 1)
    env.advance()
    consent.accept()
    assert delivery.grants() == allowed
    env.add(code=3)
    env.add("extra", "INFO", "service", code=4)
    env.add("vpn", "INFO", "vpn", code=5)
    env.advance()
    assert delivery.process() == {"sent": 2}
    assert [kind for kind, _ in env.calls[1:]] == ["essential", "extra"]
    for expected, (_, payload) in enumerate(env.calls[1:], 3):
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            assert json.loads(archive.read("events.jsonl"))["code"] == expected


def test_install_without_reports_survives_reinstallation_and_policy_change(env, monkeypatch):
    consent.accept(automatic=False)
    assert consent.accepted() and not delivery.grants()
    consent.accept()
    monkeypatch.setattr(consent, "revision", lambda: "updated")
    consent.accept()
    env.advance()
    env.add()
    env.add("extra", "INFO", "service")
    env.advance()
    delivery.process()
    assert not delivery.grants() and not env.calls


def test_return_to_previous_revision_does_not_restore_old_grants(env, monkeypatch):
    original = consent.revision()
    consent.accept()
    cfg.set_diagnostics("vpn", True, original, env.clock[0] + 1)
    assert "vpn" in delivery.grants()
    for revision in ("updated", original):
        env.advance()
        monkeypatch.setattr(consent, "revision", lambda rev=revision: rev)
        consent.accept()
        assert "vpn" not in delivery.grants()
        assert delivery.grants()["extra"] == (revision, env.clock[0] + 1)


def test_policy_change_honors_each_choice_and_does_not_extend_vpn(env, monkeypatch):
    consent.accept()
    cfg.set_diagnostics("vpn", True, consent.revision(), env.clock[0] + 1)
    env.values["privacy/essential_disabled"] = True
    assert set(delivery.grants()) == {"extra", "vpn"}
    monkeypatch.setattr(consent, "revision", lambda: "new")
    assert not delivery.grants()
    consent.accept()
    assert set(delivery.grants()) == {"extra"}
    assert not cfg.get("support/vpn") and not cfg.get("support/vpn_since")
    consent.accept(automatic=False)
    assert not delivery.grants()


def test_network_agreement_choice_in_gui(app_instance, env, monkeypatch):
    from ui import eula
    monkeypatch.setattr("appinfo.REPORTS_HOST", "reports.example.org")
    dialog = eula.EulaDialog()
    assert dialog.reports.isChecked() and not dialog.accept_button.isEnabled()
    assert dialog.layout().indexOf(dialog.reports) == dialog.layout().indexOf(dialog.checkbox) + 1
    assert dialog.reports.text() == "Отправлять доп. сведения и диагностические сведения"
    assert "оборудования" in dialog.body.toPlainText()
    dialog.checkbox.click()
    assert dialog.accept_button.isEnabled()
    dialog.reports.click()
    assert dialog.accept_button.isEnabled() and not dialog.reports.isChecked()
    monkeypatch.setattr(dialog, "exec", lambda: dialog.DialogCode.Accepted)
    monkeypatch.setattr(eula, "EulaDialog", lambda _: dialog)
    assert eula.ensure_accepted() and not delivery.grants()
    dialog.close()


def test_only_new_error_after_consent_and_no_replays(env):
    env.add(code=1)
    delivery.process()
    assert not env.calls
    consent.accept()
    env.advance()
    cfg.set_diagnostics("extra", False, consent.revision(), 0)  # изолируем минимальную категорию
    env.add(level="INFO")
    env.add(component="vpn")
    env.add(code=7, message="SECRET", path="PRIVATE")
    env.advance()
    delivery.process()
    assert env.calls[0] == "register" and env.calls[1][0] == "essential"
    with zipfile.ZipFile(io.BytesIO(env.calls[1][1])) as z:
        event = json.loads(z.read("events.jsonl"))
        assert event["code"] == 7 and set(event) == {"component", "time", "level", "code"}
        assert set(z.namelist()) == {"manifest.json", "events.jsonl"}
    assert b"b"*64 not in delivery._path("client").read_bytes()
    env.advance(3600)
    delivery.process()
    assert len(env.calls) == 2
    env.values["privacy/essential_disabled"] = True
    consent.accept()
    delivery.process()
    assert env.calls[-1] == "revoke" and not delivery._path("client").exists()
    assert not delivery.grants()


def _read_events(payload, kind):
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        rows = [json.loads(line) for line in archive.read("events.jsonl").splitlines()]
    assert manifest["kind"] == kind and manifest["events"] == len(rows)
    return rows


def test_default_daily_packets_and_tails(env):
    consent.accept()
    env.advance()
    limits = {"essential": 900, "extra": 1200}
    for kind, limit in limits.items():
        with (env.root / support.FILES[kind]).open("a", encoding="utf-8") as stream:
            for code in range(limit + 3):
                row = dict(time=env.clock[0], component="app", code=code,
                           level="ERROR" if kind == "essential" else "INFO")
                stream.write(json.dumps(row) + "\n")
    env.advance()
    assert delivery.process() == {"sent": 2}
    assert [kind for kind, _ in env.calls[1:]] == list(limits)
    for kind, payload in env.calls[1:]:
        assert [r["code"] for r in _read_events(payload, kind)] == list(range(limits[kind]))
    env.advance(delivery.INTERVAL - 1)
    assert not delivery.process()
    env.advance(1)
    assert delivery.process() == {"sent": 2}
    for kind, payload in env.calls[-2:]:
        assert [r["code"] for r in _read_events(payload, kind)] == list(range(limits[kind], limits[kind] + 3))
        assert not delivery._read(kind)["pending"]


def test_vpn_separate_limit_with_opt_in_and_manual_delivery(env):
    consent.accept()
    cfg.set_diagnostics("vpn", True, consent.revision(), env.clock[0] + 1)
    env.advance()
    for code in range(601):
        env.add("vpn", "INFO" if code < 600 else "WARNING", "vpn", code=code)
    env.advance()
    assert delivery.process(manual=True) == {"sent": 1}
    rows = _read_events(env.calls[-1][1], "vpn")
    assert len(rows) == 600 and rows[0]["code"] == 600
    assert [r["code"] for r in delivery._read("vpn")["pending"]] == [599]
    env.advance(delivery.INTERVAL)
    assert delivery.process() == {"sent": 1}
    assert [r["code"] for r in _read_events(env.calls[-1][1], "vpn")] == [599]


def test_crash_limit_includes_exit_record_and_needs_user_action(env, monkeypatch):
    consent.accept(automatic=False)
    monkeypatch.setattr(support, "crash_frames", lambda *a, **kw: [])
    for code in range(805):
        env.add(code=code)
    (env.root / "crash.log").write_text("--- сторож 2027-01-02 12:00:00: PID=7 exit=42\n")
    assert not delivery.process() and not env.calls
    delivery.queue_crash(7)
    assert delivery.process() == {"sent": 1}
    assert env.calls[1][0] == "crash" and env.calls[2:] == ["revoke"]
    rows = _read_events(env.calls[1][1], "crash")
    assert len(rows) == 800 and rows[0]["event"] == "PROCESS_UNEXPECTED_EXIT"
    assert not delivery._path("crash").exists()
    env.advance(delivery.INTERVAL)
    assert not delivery.process() and len(env.calls) == 3


def test_large_extra_packet_and_bounded_encrypted_tail(env, monkeypatch):
    consent.accept()
    env.advance()
    hashes = [f"{i:064x}" for i in range(32)]
    rows = [dict(time=env.clock[0], component="app", level="INFO", event="UI_EVENT", code=i, sha256=hashes)
            for i in range(3300)]
    monkeypatch.setattr(support, "records", lambda folder, kind: rows if kind == "extra" else [])
    env.advance()
    packet = delivery._batch("extra", delivery.grants()["extra"], rows[0]["time"], env.clock[0])
    delivery._save("extra", packet)
    assert delivery._read("extra") == packet
    tail = packet["pending"]
    size = sum(len(json.dumps(row, separators=(",", ":"))) + 1 for row in tail)
    assert 2 * 2**20 < size <= delivery.MAX_PENDING == 4 * 2**20
    assert size + len(json.dumps(tail[-1], separators=(",", ":"))) + 1 > delivery.MAX_PENDING
    assert delivery.process() == {"sent": 1}
    payload = env.calls[-1][1]
    assert 2**20 < len(payload) <= delivery.MAX_PACKET
    assert len(_read_events(payload, "extra")) == 1200
    assert delivery._read("extra")["pending"] == tail and tail[0]["code"] == 1200


def test_gui_delay_is_local_and_debug_does_not_consume_batch(env):
    consent.accept()
    env.advance()
    for _ in range(1210):
        env.add("extra", "DEBUG", event="APP_ACTIVITY", module="protection")
    env.add("extra", "WARNING", "crash", event="GUI_FREEZE", duration_ms=525)
    env.add("extra", "WARNING", "crash", event="GUI_RECOVERED", duration_ms=686)
    env.advance()
    assert not delivery.process() and not env.calls
    env.add("extra", "INFO", event="RESOURCE_SAMPLE", system_cpu=54)
    env.add("extra", "INFO", "updater", event="DB_UPDATED")
    env.add("extra", "WARNING", event="ALERT_FILE")
    env.advance()
    assert delivery.process() == {"sent": 1}
    with zipfile.ZipFile(io.BytesIO(env.calls[-1][1])) as z:
        rows = [json.loads(line) for line in z.read("events.jsonl").splitlines()]
    # При одинаковой секунде порядок определяется приоритетом событий.
    assert sorted(r["event"] for r in rows) == ["ALERT_FILE", "DB_UPDATED", "RESOURCE_SAMPLE"]
    assert not delivery._read("extra")["pending"]


def test_long_freeze_only_in_error_packet(env):
    consent.accept()
    previous = 0
    for elapsed in (2, 5, 15, 17):
        env.advance(elapsed - previous)
        recovered = elapsed == 17
        env.add("extra", "ERROR" if elapsed >= 15 else "WARNING", "crash",
                event="GUI_RECOVERED" if recovered else "GUI_FREEZE", duration_ms=elapsed * 1000,
                screen="tools", system_cpu=100)
        previous = elapsed
    env.advance()
    assert delivery.process() == {"sent": 1}
    assert env.calls[-1][0] == "essential"
    with zipfile.ZipFile(io.BytesIO(env.calls[-1][1])) as z:
        row = json.loads(z.read("events.jsonl"))
    assert row["event"] == "GUI_RECOVERED" and row["duration_ms"] == 17000
    assert row["level"] == "ERROR" and row["result"] == "ok"
    assert "screen" not in row and "system_cpu" not in row


@pytest.mark.parametrize("mixed", [False, True])
def test_filter_prepared_extra_and_pending_before_retry(env, monkeypatch, mixed):
    consent.accept()
    env.advance()
    noise = dict(time=env.clock[0], component="app", level="DEBUG", event="APP_ACTIVITY", module="protection")
    pause = dict(noise, level="WARNING", event="GUI_RECOVERED", duration_ms=686)
    useful = dict(noise, event="RESOURCE_SAMPLE", level="INFO", system_cpu=12)
    env.advance()
    with monkeypatch.context() as legacy:
        legacy.setattr(delivery.diagnostics, "local_only", lambda _: False)
        rows = [noise, pause] + ([useful] if mixed else [])
        packet = delivery._packet("extra", rows, delivery.grants()["extra"], env.clock[0])
    packet.pop("filtered")
    packet.update(pending=[noise, pause], next=env.clock[0] + 120)
    delivery._save("extra", packet)
    assert delivery.process(manual=True) == {"waiting": 1}
    env.advance(120)
    if not mixed:
        assert not delivery.process() and not env.calls
        env.add("extra", "INFO", event="RESOURCE_SAMPLE", system_cpu=12)
        env.advance()
    assert delivery.process() == {"sent": 1}
    with zipfile.ZipFile(io.BytesIO(env.calls[-1][1])) as z:
        row = json.loads(z.read("events.jsonl"))
        assert json.loads(z.read("manifest.json"))["events"] == 1
    assert row["event"] == "RESOURCE_SAMPLE" and row["system_cpu"] == 12
    assert not delivery._read("extra")["pending"]


def test_no_empty_registration_limited_batch_and_expired_key(env):
    consent.accept()
    env.advance()
    delivery.process()
    assert not env.calls
    for code in range(905):
        env.add(code=code)
    env.advance()
    delivery.process()
    with zipfile.ZipFile(io.BytesIO(env.calls[1][1])) as z:
        rows = z.read("events.jsonl").splitlines()
        assert [json.loads(row)["code"] for row in rows] == list(range(900))
    assert [r["code"] for r in delivery._read("essential")["pending"]] == list(range(900, 905))
    env.advance(transport.LIFETIME)
    env.add(code=906)
    env.advance()
    delivery.process()
    assert env.calls[2] == "register" and env.calls[3][0] == "essential"
    with zipfile.ZipFile(io.BytesIO(env.calls[3][1])) as z:
        assert json.loads(z.read("events.jsonl"))["code"] == 906


def test_v3_shared_file_separate_grants_and_context(env, monkeypatch):
    from diag import specs
    monkeypatch.setattr(specs, "cached", lambda: {"cpu": {"Name": "Intel Core i5-12400F"}})
    consent.accept()
    env.advance()
    env.add("extra", "INFO", event="FEATURE_STEP")
    env.advance()
    env.values.update({"support/extra": True, "support/extra_since": env.clock[0],
                       "support/revision": consent.revision()})
    env.add("extra", "WARNING", event="ALERT_CREDENTIALS", path="SECRET")
    env.add("essential", "ERROR", event="COMMAND_FAILED", code=5, error="PermissionError")
    env.advance()
    delivery.process()
    packets = {}
    for kind, blob in env.calls[1:]:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            packets[kind] = [json.loads(line) for line in archive.read("events.jsonl").splitlines()]
    assert [row["event"] for row in packets["essential"]] == ["COMMAND_FAILED"]
    assert [row["event"] for row in packets["extra"]] == ["ALERT_CREDENTIALS", "ERROR_CONTEXT"]
    assert packets["extra"][1]["before"] == ["ALERT_CREDENTIALS"]
    assert packets["extra"][0]["cpu_model"] == "Intel-i5-12400F"
    assert "cpu_model" not in str(packets["essential"]) and "SECRET" not in str(packets)


def test_optional_scopes_revocation_and_reacceptance(env, monkeypatch):
    consent.accept()
    env.values.update({"privacy/technical_since": 0, "support/revision": "old",
                       "support/extra": True, "support/vpn": True})
    assert set(delivery.grants()) == {"essential"}
    env.values.update({"support/revision": consent.revision(), "support/extra_since": env.clock[0],
                       "support/vpn_since": env.clock[0]})
    env.add("extra", "INFO", "service")
    env.add("vpn", "INFO", "vpn")
    env.advance()
    delivery.process()
    assert [item[0] for item in env.calls[1:]] == ["extra", "vpn"]
    env.values["support/extra"] = False
    delivery.process()
    assert not delivery._path("extra").exists() and not delivery._path("vpn").exists()
    monkeypatch.setattr(consent, "revision", lambda: "new")
    assert not delivery.grants()
    consent.accept()
    assert set(delivery.grants()) == {"essential"}


def test_offline_backoff_retry_same_zip_and_duplicate(env, monkeypatch):
    consent.accept()
    env.advance()
    env.add()
    env.advance()
    attempts = []

    def upload(key, kind, data, allowed):
        attempts.append(data)
        if len(attempts) == 1:
            raise transport.DeliveryError(429, 600)
        return False

    monkeypatch.setattr(transport, "upload", upload)
    delivery.process()
    env.advance(599)
    assert delivery.process(manual=True) == {"waiting": 1}
    delivery.process()
    assert len(attempts) == 1
    env.advance()
    delivery.process()
    assert len(attempts) == 2 and attempts[0] == attempts[1]
    assert "zip" not in delivery._read("essential")
    assert env.calls == ["register"]


def test_revoke_during_registration_stops_upload(env, monkeypatch):
    consent.accept()
    env.advance()
    env.add()
    env.advance()

    def register(*args):
        consent.accept(automatic=False)
        return "a"*64

    monkeypatch.setattr(transport, "register", register)
    delivery.process()
    delivery.process()
    assert env.calls == ["revoke"]
    assert not delivery._path("essential").exists()


def test_stale_queue_and_denied_token_do_not_register_again(env, monkeypatch):
    consent.accept()
    env.advance()
    env.add()
    env.advance()

    def reject(*args):
        raise transport.DeliveryError(401)

    monkeypatch.setattr(transport, "upload", reject)
    delivery.process()
    env.advance(301)
    delivery.process()
    assert delivery._read("client")["blocked"] is True
    env.advance(delivery.MAX_AGE + 1)
    delivery.process()
    assert env.calls == ["register"] and not delivery._path("essential").exists()


def test_crash_requires_action_and_excludes_other_sessions(env, monkeypatch):
    from diag import sourceindex
    monkeypatch.setattr(sourceindex, "load", lambda: {})
    with pytest.raises(PermissionError):
        delivery.queue_crash(12)
    consent.accept(automatic=False)
    (env.root / "crash.log").write_text('--- запуск t PID 12 role=gui\nFile "PRIVATE", line 3\n'
                                       '--- запуск t PID 23 role=gui\nFile "OTHER", line 7\n', encoding="utf-8")
    delivery.process()
    assert not env.calls
    delivery.queue_crash(12)
    with pytest.raises(FileExistsError):
        delivery.queue_crash(12)
    delivery.process()
    assert env.calls[1][0] == "crash"
    with zipfile.ZipFile(io.BytesIO(env.calls[1][1])) as z:
        assert json.loads(z.read("crash.json"))["frames"] == [{"line": 3, "sha256": ""}]
        assert not z.read("events.jsonl")
    assert env.calls[-1] == "revoke" and not delivery._path("crash").exists()


@pytest.mark.parametrize(("status", "body", "expected"), [
    (201, b'{"accepted":true,"duplicate":false}', True),
    (200, b'{"accepted":true,"duplicate":true}', False),
    (200, b'{"accepted":false}', None),
    (200, b'{}', None),
    (302, b'', None),
    (503, b'', None),
    (200, b'x'*4100, None),
])
def test_transport_https_only_no_redirect(monkeypatch, status, body, expected):
    calls = []

    monkeypatch.setattr(transport, "REPORTS_URL", "https://reports.example.org/api/v1/reports/")

    class Fake:
        def __init__(self, host, timeout, context):
            assert host == "reports.example.org" and timeout <= 15
            assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname

        def request(self, method, path, payload, headers):
            assert (method, path) == ("POST", "/api/v1/reports/")
            assert headers["X-StretchBIT-Key"] == "b"*64
            assert b'extra+vpn' in payload and b'name="report"' in payload
            calls.append(method)

        def getresponse(self):
            headers = Message()
            headers["Content-Type"] = "application/json"
            return SimpleNamespace(status=status, headers=headers, getheader=lambda *args: "",
                                   read=lambda limit: body[:limit])

        def close(self):
            calls.append("close")

    monkeypatch.setattr(transport.http.client, "HTTPSConnection", Fake)
    monkeypatch.setattr(transport, "_proof", lambda *args: {})
    if expected is None:
        with pytest.raises(transport.DeliveryError):
            transport.upload({"token": "b"*64}, "vpn", b"ZIP", lambda: True)
    else:
        assert transport.upload({"token": "b"*64}, "vpn", b"ZIP", lambda: True) is expected
    assert calls == ["POST", "close"]


def test_settings_basic_disabled_by_user(app_instance, monkeypatch, env):
    from ui.pages import SettingsPage
    consent.accept()
    page = SettingsPage()
    page.set_debug(True)
    monkeypatch.setattr("ui.access.temporary", lambda key: key == "settings")
    assert page.chk_support_essential.isChecked() and page.chk_support_extra.isChecked()
    assert not page.chk_support_vpn.isChecked()
    page.chk_support_essential.click()
    assert set(delivery.grants()) == {"extra"}
    page.chk_support_extra.click()
    assert not delivery.grants() and not page.chk_support_essential.isChecked()
    page.close()


@pytest.fixture
def app_instance():
    from PySide6.QtWidgets import QApplication
    return QApplication.instance() or QApplication([])


def test_tamper_revokes_and_retries_without_upload(env, monkeypatch):
    consent.accept()
    env.advance()
    env.add()
    env.advance()
    delivery.process()
    env.advance(delivery.INTERVAL)
    env.add()
    env.advance()

    def tampered(stopped):
        raise ValueError

    def offline(client):
        raise transport.DeliveryError(503, 600)

    monkeypatch.setattr(release, "current", tampered)
    monkeypatch.setattr(transport, "revoke", offline)
    delivery.process()
    assert delivery._read("client")["revoking"]
    monkeypatch.setattr(transport, "revoke", lambda client: env.calls.append("retry revoke"))
    delivery.process()
    assert len(env.calls) == 2
    env.advance(601)
    delivery.process()
    delivery.process()
    assert env.calls[2:] == ["retry revoke"]
    assert not delivery._read("client")


def test_upgrade_keeps_install_key_and_replaces_legacy_token(env, monkeypatch):
    consent.accept()
    delivery._save("client", {"token": "a"*64, "expires": env.clock[0]+9000})
    env.advance()
    env.add()
    env.advance()
    delivery.process()
    old = delivery._read("client")
    assert old["token"] != "a"*64 and old["identity"]
    monkeypatch.setattr(release, "current", lambda stopped: {"id": "d"*64})
    monkeypatch.setattr(install_key, "generate", lambda: pytest.fail("смена ключа"))
    env.advance(delivery.INTERVAL)
    env.add()
    env.advance()
    delivery.process()
    assert env.calls.count("register") == 2
    new = delivery._read("client")
    assert new["identity"] == old["identity"] and new["release_id"] == "d"*64


def test_no_key_or_integrity_read_before_consent_or_without_events(env, monkeypatch):
    monkeypatch.setattr(release, "current", lambda stopped: pytest.fail("лишняя проверка"))
    monkeypatch.setattr(install_key, "generate", lambda: pytest.fail("создан ключ"))
    delivery.process()
    consent.accept()
    env.advance()
    delivery.process()
    assert not delivery._read("client")


def test_temporary_block_retries_same_identity_and_same_token(env, monkeypatch):
    consent.accept()
    env.advance()
    env.add()
    env.advance()
    attempts = []

    def upload(client, kind, data, allowed):
        attempts.append((client["identity"], client["token"], data))
        if len(attempts) == 1:
            raise transport.DeliveryError(403)
        return True

    monkeypatch.setattr(transport, "upload", upload)
    delivery.process()
    env.advance(119)
    delivery.process()
    assert len(attempts) == 1
    env.advance()
    delivery.process()
    assert len(attempts) == 2 and attempts[0] == attempts[1]
    assert env.calls == ["register"]


def test_interrupted_verification_never_revokes(env, monkeypatch):
    consent.accept()
    env.advance()
    env.add()
    env.advance()
    delivery.process()
    before = delivery._read("client")

    def interrupt(stopped):
        raise InterruptedError

    monkeypatch.setattr(release, "current", interrupt)
    env.advance(delivery.INTERVAL)
    env.add()
    env.advance()
    delivery.process()
    assert len(env.calls) == 2 and delivery._read("client") == before


@pytest.mark.parametrize("legacy", [True, False])
def test_daily_interval_survives_restart_and_old_checkpoint(env, legacy):
    consent.accept()
    env.advance()
    env.add(code=1)
    env.advance()
    assert delivery.process() == {"sent": 1}
    checkpoint = delivery._read("essential")
    assert checkpoint["next"] == env.clock[0] + 86400
    if legacy:
        checkpoint["next"] = checkpoint["until"] + 1800
        delivery._save("essential", checkpoint)
    env.add(code=2)
    env.advance(86399)
    assert not delivery.process()
    assert len(env.calls) == 2
    env.advance(1)
    assert delivery.process() == {"sent": 1}
    with zipfile.ZipFile(io.BytesIO(env.calls[-1][1])) as z:
        assert json.loads(z.read("events.jsonl"))["code"] == 2


def test_manual_only_new_permitted_summaries_and_separate_crash(env, monkeypatch):
    assert delivery.process(manual=True) == {"disabled": 1}
    consent.accept()
    env.advance()
    env.add(code=1)
    env.advance()
    delivery.process()
    env.advance(60)
    cfg.set_diagnostics("extra", False, consent.revision(), 0)
    env.add(code=2)
    env.add("vpn", "INFO", "vpn")
    env.add("extra", "INFO", "service")
    monkeypatch.setattr(support, "crash_frames", lambda *a, **kw: [])
    delivery.queue_crash(123)
    env.advance()
    assert delivery.process(manual=True) == {"sent": 1}
    assert delivery._read("essential")["next"] == env.clock[0] + 86400
    assert not delivery.process(manual=True)
    assert [row[0] for row in env.calls[1:]] == ["essential", "essential"]
    with zipfile.ZipFile(io.BytesIO(env.calls[-1][1])) as z:
        assert json.loads(z.read("events.jsonl"))["code"] == 2
    assert delivery._path("crash").is_file()
    assert delivery.process() == {"sent": 1}
    assert env.calls[-1][0] == "crash"


def test_manual_never_forces_release_or_disabled_scopes(env, monkeypatch):
    consent.accept()
    env.advance()
    env.add()
    env.advance()
    monkeypatch.setattr(delivery.edition, "is_test", lambda: False)
    assert not delivery.request_now(lambda result: None)
    assert delivery.process(manual=True) == {"disabled": 1}
    monkeypatch.setattr(delivery.edition, "is_test", lambda: True)
    consent.accept(automatic=False)
    assert delivery.process(manual=True) == {"disabled": 1}
    assert not env.calls


def test_manual_button_uses_delivery_thread_and_reports_result(app_instance, env, monkeypatch):
    from unittest.mock import Mock
    from diag import testpanel
    # (127.9 + 900) - 127.9 чуть больше 900. Кнопка не должна показывать 15:01.
    clock = [127.9]
    monkeypatch.setattr(testpanel, "time", Mock(wraps=time, monotonic=lambda: clock[0]))
    # При непустой истории панель форматирует дату последнего запуска.
    previous = {"db.update": {"time": env.clock[0], "ok": True}}
    monkeypatch.setattr(testpanel.features, "runs", lambda: previous)
    consent.accept()
    env.advance()
    env.add()
    env.advance()
    worker = delivery._Sender()
    monkeypatch.setattr(delivery, "_sender", worker)
    calls = []

    def upload(*args):
        calls.append(threading.current_thread())
        return True

    monkeypatch.setattr(transport, "upload", upload)
    page = testpanel.TestingPage()
    worker.start()
    try:
        page.send_button.click()
        assert not page.send_button.isEnabled()
        assert "15:00" in page.send_button.text()
        assert not delivery.request_now(lambda result: None)
        limit = time.monotonic() + 5
        while "Отправлено" not in page.send_status.text() and time.monotonic() < limit:
            app_instance.processEvents()
            time.sleep(0.01)
        assert calls == [worker]
        assert not page.send_button.isEnabled()
        assert "Отправлено" in page.send_status.text()
        assert not delivery.request_now(lambda result: None)
        env.advance(899)
        restored = testpanel.TestingPage()
        assert not restored.send_button.isEnabled() and "00:01" in restored.send_button.text()
        assert not delivery.request_now(lambda result: None)
        env.advance(1)
        clock[0] += 1
        restored._update_send_button()
        assert restored.send_button.isEnabled() and not restored._send_timer.isActive()
        assert delivery.manual_remaining() == 0
        restored.deleteLater()
    finally:
        worker.shutdown()
        worker.join(2)
        page.deleteLater()
    assert not worker.is_alive()


def test_manual_cooldown_starts_even_without_events_and_survives_restart(env, monkeypatch):
    consent.accept()
    env.advance()
    worker = delivery._Sender()
    monkeypatch.setattr(delivery, "_sender", worker)
    assert delivery.request_now(lambda result: None)
    assert delivery.manual_remaining() == 900
    worker.shutdown()
    monkeypatch.setattr(delivery, "_sender", delivery._Sender())
    env.advance(899)
    assert not delivery.request_now(lambda result: None)
    env.add()
    env.advance(1)
    assert delivery.process() == {"sent": 1}
    assert delivery.request_now(lambda result: None)


def test_manual_button_only_for_network_test_build(app_instance, env, monkeypatch):
    from diag import testpanel
    monkeypatch.setattr(support, "SENDING_AVAILABLE", False)
    local = testpanel.TestingPage()
    assert not local.send_button.isEnabled()
    local.deleteLater()
    monkeypatch.setattr(support, "SENDING_AVAILABLE", True)
    monkeypatch.setattr(delivery.edition, "is_test", lambda: False)
    page = testpanel.TestingPage()
    assert not hasattr(page, "send_button")
    page.deleteLater()
