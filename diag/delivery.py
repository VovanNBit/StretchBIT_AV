"""Отправка из GUI исходного пользователя. Один неизменный пакет на категорию."""
import base64
import hashlib
import json
import threading
import time

import datadirs
import privatefiles
import userdata
from diag import consent, edition, support, transport
from service.secretstore import crypt
from ui import settings as cfg

INTERVAL = 1800
MAX_AGE = 7 * 86400
MAX_PACKET = 1024 * 1024
_wake = threading.Event()


def changed():
    _wake.set()


def _profile():
    destination = hashlib.sha256(support.REPORTS_URL.encode("utf-8")).hexdigest()[:32]
    return ("test-" if edition.is_test() else "release-") + destination


def _folder():
    return userdata.CONFIG_DIR / ("diagnostics-" + _profile())


def _path(name):
    return _folder() / (name + ".bin")


def _purpose(name):
    return f"StretchBIT diagnostics v1 {_profile()} {name}".encode("ascii")


def _read(name):
    path = _path(name)
    privatefiles._check_path(path)
    if not path.exists():
        return {}
    if path.stat().st_size > 2 * MAX_PACKET:
        raise ValueError("Размер очереди")
    value = json.loads(crypt(path.read_bytes(), False, purpose_name=_purpose(name)))
    if not isinstance(value, dict):
        raise ValueError("Формат очереди")
    return value


def _save(name, data, *, create_only=False):
    raw = json.dumps(data, separators=(",", ":")).encode()
    if len(raw) > 2 * MAX_PACKET - 4096:
        raise ValueError("Превышен лимит очереди")
    privatefiles.write_bytes(_path(name), crypt(raw, True, purpose_name=_purpose(name)), create_only=create_only)


def _drop(name):
    path = _path(name)
    privatefiles._check_path(path)
    path.unlink(missing_ok=True)


def grants():
    """Только действующие разрешения для принятой редакции документов."""
    if not support.SENDING_AVAILABLE or not consent.accepted():
        return {}
    revision = consent.revision()
    allowed = {}
    basic = cfg.get("privacy/essential_since")
    if basic > 0 and not cfg.get("privacy/essential_disabled"):
        allowed["essential"] = (revision, basic)
    if cfg.get("support/revision") == revision:
        for kind in support.optional_scopes():
            since = cfg.get("support/extra_since") if kind == "extra" else cfg.get("support/vpn_since")
            if since > 0:
                allowed[kind] = (revision, since)
    return allowed


def _packet(kind, rows, grant, now, frames=()):
    payload, _ = support.archive(kind, rows, frames)
    if len(payload) > MAX_PACKET:
        raise ValueError("Сводка слишком велика")
    return {"grant": list(grant), "created": now, "until": now, "attempt": 0, "next": now,
            "zip": base64.b64encode(payload).decode("ascii")}


def queue_crash(pid: int):
    """Только после отдельного нажатия в процессе сторожа. Без архивов пользователя."""
    if not support.SENDING_AVAILABLE or not consent.accepted() or pid <= 0:
        raise PermissionError("Отправка отчёта о сбое не разрешена.")
    now = int(time.time())
    frames = support.crash_frames([datadirs.LOGS], pid=pid)
    rows = [e for e in support.records(datadirs.LOGS, "essential") if now - 600 <= e["time"] <= now]
    packet = _packet("crash", rows[-300:], (consent.revision(), now), now, frames)
    _save("crash", packet, create_only=True)


def _batch(kind, grant, since, now):
    # Только журнал этого пользователя. Не читать каталоги SYSTEM и прошлые профили.
    rows = [e for e in support.records(datadirs.LOGS, kind)
            if since <= e["time"] < now and (kind != "extra" or e["level"] not in ("ERROR", "CRITICAL"))]
    if not rows:
        return {}
    return _packet(kind, rows[-300:], grant, now)


def _eligible(kind, packet):
    if kind == "crash":
        return support.SENDING_AVAILABLE and consent.accepted() and packet["grant"][0] == consent.revision()
    return grants().get(kind) == tuple(packet["grant"])


def _resume(later, now, error):
    attempt = min(8, later.get("attempt", 0) + 1)
    later.update(attempt=attempt, next=now + max(error.retry_after, min(21600, 120 * 2**(attempt-1))))


def _revoke(client, now):
    if not client:
        return
    if client.get("token") and now < client["expires"]:
        if now < client.get("next", 0):
            return
        try:
            transport.revoke(client["token"])
        except transport.DeliveryError as error:
            if error.status not in (401, 403):
                _resume(client, now, error)
                _save("client", client)
                return
    _drop("client")


def _deliver(kind, packet, now, stopped):
    client = _read("client")
    if stopped() or not _eligible(kind, packet):
        return
    if client.get("blocked"):
        return
    if now < client.get("next", 0):
        return
    if not client or now >= client.get("expires", 0):
        try:
            token = transport.register()
        except transport.DeliveryError as error:
            _resume(client, now, error)
            _save("client", client)
            return
        client = {"token": token, "expires": now + transport.LIFETIME - 60}
        _save("client", client)
    if stopped() or not _eligible(kind, packet):
        return
    try:
        transport.upload(client["token"], kind, base64.b64decode(packet["zip"], validate=True))
    except transport.DeliveryError as error:
        if error.status in (401, 403):
            # Отзыв нельзя молча обходить повторной регистрацией.
            _save("client", {"blocked": True})
            return
        if error.status not in (400, 413, 415, 422):
            _resume(packet, now, error)
            _save(kind, packet)
            return
        # Невалидный пакет не блокирует более новые события.
    if kind == "crash":
        _drop(kind)
    else:
        _save(kind, {"grant": packet["grant"], "until": packet["until"], "next": now + INTERVAL})


def process(stopped=lambda: False):
    if not support.SENDING_AVAILABLE:
        return
    now = int(time.time())
    active = grants()
    if not active and not _folder().exists():
        return
    for kind in ("crash", *support.FILES):
        if stopped():
            return
        try:
            packet = _read(kind)
            if packet and not _eligible(kind, packet):
                _drop(kind)
                packet = {}
            if packet.get("zip") and now - packet["created"] >= MAX_AGE:
                _drop(kind)
                packet = {}
            if now < packet.get("next", 0):
                continue
            if not packet.get("zip"):
                if kind not in active:
                    continue
                grant = active[kind]
                since = max(grant[1], packet.get("until", 0), now - MAX_AGE)
                packet = _batch(kind, grant, since, now)
                if not packet or not _eligible(kind, packet):
                    continue
                _save(kind, packet)
            _deliver(kind, packet, now, stopped)
        except (OSError, ValueError, KeyError, TypeError):
            # Не добавлять собственные ошибки доставки в отправляемый журнал.
            continue
    if not stopped() and not grants() and not _path("crash").exists():
        _revoke(_read("client"), now)


def start(app):
    if not support.SENDING_AVAILABLE:
        return
    stop = threading.Event()

    def shutdown():
        stop.set()
        changed()

    def work():
        while not stop.is_set():
            _wake.wait(60)
            _wake.clear()
            if stop.is_set():
                return
            try:
                process(stop.is_set)
            except Exception:  # noqa: S110 — диагностика не должна влиять на защиту или порождать новые отчёты
                pass

    app.aboutToQuit.connect(shutdown)
    threading.Thread(target=work, name="report-delivery", daemon=True).start()
