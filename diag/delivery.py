"""Отправка из GUI исходного пользователя. Один неизменный пакет на категорию."""
import base64
from collections import Counter
from functools import cache
import hashlib
import io
import json
import threading
import time
import zipfile
from time import monotonic

import appinfo
import datadirs
import privatefiles
import userdata
from diag import consent, edition, install_key, release, support, transport
from service.secretstore import crypt
from ui import settings as cfg

from diag import events as diagnostics

INTERVAL = 24 * 60 * 60
MANUAL_INTERVAL = 15 * 60
MAX_AGE = 7 * 86400
MAX_PACKET = 5 * 2**20  # 1200 строк до 4096 байт плюс LF, манифест и обёртка ZIP
MAX_PENDING = 4 * 2**20  # отложенные события одной категории, без самого пакета
_sender = None


def changed():
    if _sender:
        _sender.notify()


def request_now(finished) -> bool:
    """В Test передать запрос тому же потоку, который обслуживает таймер."""
    if not edition.is_test() or not support.SENDING_AVAILABLE or _sender is None:
        return False
    try:
        return _sender.notify(finished)
    except (OSError, ValueError, TypeError):
        return False


def manual_remaining():
    """Пауза Test хранится отдельно от суточных отметок каждой категории."""
    try:
        until = _read("manual").get("next", 0)
        return max(0, min(MANUAL_INTERVAL, until - time.time()))
    except (OSError, ValueError, TypeError):
        return 0


def _profile():
    destination = hashlib.sha256(support.REPORTS_URL.encode("utf-8")).hexdigest()[:32]
    return ("test-" if edition.is_test() else "release-") + destination


def _folder():
    return userdata.CONFIG_DIR / ("diagnostics-" + _profile())


def _path(name):
    return _folder() / (name + ".bin")


def _purpose(name):
    return f"StretchBIT diagnostics v1 {_profile()} {name}".encode("ascii")


def _storage_limit(name):
    if name not in support.FILES and name != "crash":
        return 4 * 2**20  # прежняя граница для токена и отметки ручной отправки
    # ZIP хранится в Base64 рядом с остатком, метаданными и обёрткой DPAPI.
    return 4 * ((MAX_PACKET + 2) // 3) + (0 if name == "crash" else MAX_PENDING) + 8192


def _read(name):
    path = _path(name)
    privatefiles._check_path(path)
    if not path.exists():
        return {}
    if path.stat().st_size > _storage_limit(name):
        raise ValueError("Размер очереди")
    value = json.loads(crypt(path.read_bytes(), False, purpose_name=_purpose(name)))
    if not isinstance(value, dict):
        raise ValueError("Формат очереди")
    return value


def _save(name, data, *, create_only=False):
    raw = json.dumps(data, separators=(",", ":")).encode()
    if len(raw) > _storage_limit(name) - 4096:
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
    if len(rows) > diagnostics.EVENT_LIMITS[kind]:
        raise ValueError("Слишком много событий в сводке")
    payload, _ = support.archive(kind, rows, frames)
    if len(payload) > MAX_PACKET:
        raise ValueError("Сводка слишком велика")
    return {"version": appinfo.VERSION, "grant": list(grant), "created": now, "until": now, "attempt": 0, "next": now,
            "zip": base64.b64encode(payload).decode("ascii"), "filtered": True}


def _filter_extra_queue(packet):
    """Однократно убрать локальные записи из старой очереди с тем же согласием."""
    packet["pending"] = [row for row in packet.get("pending", ()) if not diagnostics.local_only(row)]
    if "zip" in packet:
        payload = base64.b64decode(packet["zip"], validate=True)
        with zipfile.ZipFile(io.BytesIO(payload)) as archive, archive.open("events.jsonl") as stream:
            data = stream.read(MAX_PACKET + 1)
        if len(data) > MAX_PACKET:
            raise ValueError("Сводка слишком велика")
        rows = [json.loads(line) for line in data.splitlines()]
        kept = [row for row in rows if not diagnostics.local_only(row)]
        if not kept:
            # Не отправляли и не начинаем суточную паузу. Граница чтения остаётся.
            del packet["zip"]
            packet["next"] = 0
        elif len(kept) != len(rows):
            packet["zip"] = _packet("extra", kept, packet["grant"], packet["created"])["zip"]
    packet["filtered"] = True
    _save("extra", packet)


def queue_crash(pid: int):
    """Только после отдельного нажатия в процессе сторожа. Без архивов пользователя."""
    if not support.SENDING_AVAILABLE or not consent.accepted() or pid <= 0:
        raise PermissionError("Отправка отчёта о сбое не разрешена.")
    now = int(time.time())
    frames = support.crash_frames([datadirs.LOGS], pid=pid)
    rows = [e for e in support.records(datadirs.LOGS, "essential") if now - 600 <= e["time"] <= now]
    exit_info = diagnostics.exit_event(datadirs.LOGS / "crash.log", pid, now)
    if exit_info:
        rows.insert(0, exit_info)
    selected, _ = diagnostics.partition(rows, kind="crash")
    packet = _packet("crash", selected, (consent.revision(), now), now, frames)
    _save("crash", packet, create_only=True)


def _batch(kind, grant, since, now, pending=()):
    # Только журнал этого пользователя. Не читать каталоги SYSTEM и прошлые профили.
    from diag import telemetry
    records = support.records(datadirs.LOGS, kind)
    rows = (list(telemetry.extended(records, since, now)) if kind == "extra" else
            [e for e in records if since <= e["time"] < now])
    # Отложенные события принадлежат тому же согласию и категории. Не дублируем хвост журнала.
    retained = [row for row in pending if max(grant[1], now - MAX_AGE) <= row["time"] < since]
    if not rows and not retained:
        return {}
    selected, tail = diagnostics.partition(retained + rows, kind=kind)
    packet = _packet(kind, selected, grant, now)
    # Ограниченная зашифрованная очередь. Сначала сохраняем ошибки и предупреждения.
    if tail:
        budget = MAX_PENDING
        packet["pending"] = []
        for row in tail:
            budget -= len(json.dumps(row, separators=(",", ":"))) + 1
            if budget < 0:
                break
            packet["pending"].append(row)
    return packet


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
    identity = client.get("identity")
    if identity and client.get("token") and now < client["expires"]:
        if client.get("revoking") and now < client.get("next", 0):
            return
        try:
            transport.revoke(client)
        except transport.DeliveryError as error:
            if error.status not in (401, 403, 410):
                _resume(client, now, error)
                client["revoking"] = True
                _save("client", client)
                return
    if identity:
        install_key.remove(identity)
    _drop("client")


def _deliver(kind, packet, now, stopped, verified):
    def allowed():
        return not stopped() and _eligible(kind, packet)

    client = _read("client")
    if not allowed():
        return "disabled"
    if client.get("blocked"):
        return "denied"
    if client.get("revoking") or now < client.get("next", 0):
        return "waiting"
    passport = verified()
    if not passport:
        if not stopped():
            _resume(packet, now, transport.DeliveryError())
            _save(kind, packet)
        return "integrity"
    if not allowed():
        return "disabled"
    if not client.get("identity"):
        # Старые токены без привязки к ключу больше не отправляем.
        client = {"identity": install_key.generate()}
        try:
            _save("client", client)
        except Exception:
            install_key.remove(client["identity"])
            raise
    if not allowed():
        return "disabled"
    if client.get("release_id") != passport["id"] or now >= client.get("expires", 0):
        pending = {"identity": client["identity"], "release_id": passport["id"]}
        try:
            token = transport.register(pending, passport, allowed)
        except transport.DeliveryError as error:
            _resume(client, now, error)
            _save("client", client)
            return "denied" if error.status in (401, 403) else "waiting"
        client = {**pending, "token": token, "expires": now + transport.LIFETIME - 60}
        _save("client", client)
    if not allowed():
        return "disabled"
    try:
        created = transport.upload(client, kind, base64.b64decode(packet["zip"], validate=True), allowed)
        outcome = "sent" if created else "duplicate"
    except transport.DeliveryError as error:
        if error.status == 401:
            # Отклонённый токен не заменяем новой регистрацией.
            client["blocked"] = True
            _save("client", client)
            return "denied"
        if error.status not in (400, 413, 415, 422):
            _resume(packet, now, error)
            _save(kind, packet)
            return "denied" if error.status == 403 else "waiting"
        # Невалидный пакет не блокирует более новые события.
        outcome = "rejected"
    if kind == "crash":
        _drop(kind)
    else:
        _save(kind, {"grant": packet["grant"], "until": packet["until"],
                     "pending": packet.get("pending", []), "next": int(time.time()) + INTERVAL,
                     "filtered": True})
    return outcome


def process(stopped=lambda: False, *, manual=False):
    results = Counter()
    if not support.SENDING_AVAILABLE or (manual and not edition.is_test()):
        return Counter(disabled=1)
    now = int(time.time())
    active = grants()
    if manual and not active:
        return Counter(disabled=1)
    if not active and not _folder().exists():
        return results
    if not stopped() and _path("client").exists():
        client = _read("client")
        if client.get("revoking"):
            _revoke(client, now)

    @cache
    def verified():
        # Один проход по поставке на непустую партию. При остановке не отзываем ключ.
        try:
            return release.current(stopped)
        except InterruptedError:
            return None
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            _revoke(_read("client"), now)
            return None

    kinds = support.FILES if manual else ("crash", *support.FILES)
    for kind in kinds:
        if stopped():
            return results
        try:
            packet = _read(kind)
            if packet and not _eligible(kind, packet):
                _drop(kind)
                packet = {}
            if packet.get("zip") and (now - packet["created"] >= MAX_AGE
                                      or packet.get("version") != appinfo.VERSION):
                _drop(kind)
                packet = {}
            # Повторы и Retry-After действуют и для кнопки.
            if packet.get("zip") and now < packet.get("next", 0):
                results["waiting"] += 1
                continue
            if kind == "extra" and packet and not packet.get("filtered"):
                _filter_extra_queue(packet)
            if not packet.get("zip"):
                if kind not in active:
                    continue
                # Учитываем также отметки прежней версии с получасовой паузой.
                if packet and packet.get("next") != 0 and not manual and now < max(
                        packet.get("next", 0), packet["until"] + INTERVAL):
                    continue
                grant = active[kind]
                since = max(grant[1], packet.get("until", 0), now - MAX_AGE)
                packet = _batch(kind, grant, since, now, packet.get("pending", ()))
                if not packet or not _eligible(kind, packet):
                    continue
                _save(kind, packet)
            results[_deliver(kind, packet, now, stopped, verified)] += 1
        except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile):
            # Не добавлять собственные ошибки доставки в отправляемый журнал.
            results["error"] += 1
    if not stopped() and not grants() and not _path("crash").exists():
        _revoke(_read("client"), now)
    return results


class _Sender(threading.Thread):
    """Один владелец очереди. Кнопка не сбивает автоматический опрос и отзыв согласия."""

    def __init__(self):
        super().__init__(name="report-delivery", daemon=True)
        self.condition = threading.Condition()
        self.stopped = threading.Event()
        self.settings_changed = False
        self.finished = None

    def notify(self, finished=None):
        with self.condition:
            if self.stopped.is_set():
                return False
            if finished is None:
                self.settings_changed = True
            elif self.finished is not None or manual_remaining():
                return False
            else:
                _save("manual", {"next": time.time() + MANUAL_INTERVAL})
                self.finished = finished
            self.condition.notify()
            return True

    def shutdown(self):
        with self.condition:
            self.stopped.set()
            self.condition.notify()

    def run(self):
        deadline = monotonic() + 60
        while True:
            with self.condition:
                self.condition.wait_for(
                    lambda: self.stopped.is_set() or self.settings_changed or self.finished is not None,
                    timeout=max(0, deadline - monotonic()))
                if self.stopped.is_set():
                    return
                finished = self.finished
                if finished is None:
                    self.settings_changed = False
            # Метки журнала целочисленные. Дождаться конца секунды нажатия,
            # чтобы учесть только что записанное событие без пропуска следующих.
            if finished is not None and self.stopped.wait(1 - time.time() % 1):
                return
            try:
                result = process(self.stopped.is_set, manual=finished is not None)
            except Exception:
                # Не писать сбои доставки в тот же журнал.
                result = Counter(error=1)
            if finished is None:
                deadline = monotonic() + 60
                continue
            with self.condition:
                self.finished = None
            if not self.stopped.is_set():
                finished(result)


def start(app):
    global _sender
    if not support.SENDING_AVAILABLE or (_sender is not None and _sender.is_alive()):
        return
    _sender = _Sender()
    app.aboutToQuit.connect(_sender.shutdown)
    _sender.start()
