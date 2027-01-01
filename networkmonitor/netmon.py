import logging
import os
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import psutil

import updatecheck

from networkmonitor.beacon import Beacon, BeaconDetector
from networkmonitor.connections import LOLBINS, Alert, Conn, analyze, snapshot
from networkmonitor.dns_etw import DnsQuery, DnsWatcher
from networkmonitor.domains import load_domains, load_ja3, looks_generated, lookup_level
from networkmonitor.ioc import load_ip_blocklist
from networkmonitor.tls import TlsEvent, TlsWatcher
from scanner import exclusions
from scanner.engine import automatic_action, check_file
from scanner.hashing import load_all_signatures
from scanner.whitelist import trusted_hashes
from processmanager.memscan import shared_rules
from scanner.signature import REV_OK, VALID, check_revocation, describe, inspect_signature
from processmanager.story import STORY

# Подпись может снизить шум эвристики, но не отменяет точный индикатор.
QUIET_RULES = {"DOMAIN", "SNI", "DGA"}
MAX_NAMES = 50000  # пары (адрес, домен), включая разные имена одного CDN
DNS_RETENTION = 30 * 60  # срок локальной истории, не TTL ответа сервера


def _file_key(path: Path) -> tuple:
    st = path.stat()
    return str(path), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _installer_metadata(exe: str) -> bool:
    from vpn.apps import version_info
    fields = ("OriginalFilename", "InternalName", "FileDescription", "ProductName")
    info = version_info(exe, fields)
    if os.path.basename(info.get("OriginalFilename", "")).casefold() in LOLBINS:
        return False
    labels = " ".join(info.values()).casefold()
    if "uninstall" in labels or "деинстал" in labels:
        return False
    return any(marker in labels for marker in ("installer", "setup", "установщик", "установка"))


def _domain_verdict(what: str, found: tuple[str, str, str]) -> tuple[str, str]:
    """Текст и уровень для совпадения со списком доменов (domains.lookup_level)."""
    domain, source, level = found
    text = f"{what} в списке вредоносных ({source}: {domain})"
    if level == "warning":
        text += "; в базе весь домен второго уровня — возможна ошибка базы"
    return text, level


DNS_STATUS = {0: "без адресов (другой тип записи)", 9003: "имя не существует",
              9501: "нет записей", 1460: "время ожидания истекло", 87: "отменён"}
BEACON_FORGET = 3 * 3600
UPDATE_HOST = urlsplit(updatecheck.API).hostname


@dataclass(frozen=True)
class DnsRecord:
    """Строка вкладки «DNS-запросы»."""
    time: str
    pid: int
    name: str           # процесс
    exe: str
    domain: str
    addresses: str
    verdict: str        # пусто — ничего не найдено
    level: str          # critical | warning | info | ""


@dataclass(frozen=True)
class TlsRecord:
    time: str
    pid: int
    name: str
    exe: str
    remote: str
    sni: str
    ja3: str
    alpn: str
    verdict: str
    level: str


# окно без прав со службой (service/remote.py RemoteSensors): DNS (ETW) и TLS (WinDivert)
# нужны права — события приходят от службы, разбор и оповещения остаются здесь
SENSORS = None


class NetworkMonitor:
    """Опрашивает соединения и сообщает о подозрительных; дополнительно смотрит DNS-запросы
    (ETW), начала TLS-соединений (WinDivert) и ищет маячки.

    on_event(kind, payload): kind = status | substatus | alert | dns | tls | beacon | error |
    stopped. dns и tls приходят пачками (списком) раз в interval.
    Вызывается из потоков монитора, поэтому GUI передаёт его через сигнал Qt.
    """

    def __init__(self, sig_dir: Path, rules_dir: Path, netfeeds_dir: Path,
                 on_event, interval: float = 2.0,
                 watch_dns: bool = True, watch_tls: bool = True):
        self.sig_dir = sig_dir
        self.rules_dir = rules_dir
        self.netfeeds_dir = netfeeds_dir
        self.on_event = on_event
        self.interval = interval

        self._stop = threading.Event()
        self._reload = threading.Event()
        self._thread: threading.Thread | None = None
        self._signatures = None
        self._rules = None
        self._reported: set[tuple] = set()
        self._verdicts: dict[tuple, str] = {}
        self._sigs: dict[tuple, tuple[str, bool, str | None, float]] = {}  # текст, доверие, издатель, срок
        self._digests: dict[tuple, str] = {}
        self._excl: tuple[float, dict] = (0.0, {})

        self._blocklist: set[str] = set()
        self._domains: dict[str, str] = {}
        self._ja3: dict[str, str] = {}
        self._names: dict[str, str] = {}          # адрес -> домен (из ответов DNS)
        self._addresses: dict[str, set[str]] = {}  # домен -> адреса из ответов DNS
        self._dns_pairs = OrderedDict()
        self._procs: dict[int, tuple[str, str, float]] = {}
        self._own: set[int] = {os.getpid()}       # сама программа и её рабочие процессы
        self._seen: set[tuple] = set()            # оповещения DNS/TLS: (pid, правило, значение)
        self._conns: set[tuple] = set()           # соединения прошлого снимка
        self._lock = threading.Lock()
        self._dns_batch: list[DnsRecord] = []
        self._tls_batch: list[TlsRecord] = []
        self.beacons = BeaconDetector()
        sensors = SENSORS
        dns_cls = sensors.dns if sensors is not None else DnsWatcher
        tls_cls = sensors.tls if sensors is not None else TlsWatcher
        self._dns = dns_cls(self._on_dns, self._substatus) if watch_dns else None
        self._tls = tls_cls(self._on_tls, self._substatus) if watch_tls else None

    def start(self):
        self._stop.clear()
        STORY.sources.add("net")
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        STORY.sources.discard("net")
        for watcher in (self._dns, self._tls):
            if watcher is not None:
                watcher.stop()
        if self._thread:
            self._thread.join(timeout=15)

    def reload_bases(self):
        """Базы обновились: перечитать их в потоке монитора."""
        self._reload.set()

    def _emit(self, kind: str, payload=""):
        try:
            self.on_event(kind, payload)
        except Exception:
            from diag.log import swallowed
            swallowed("netmon: обработчик события интерфейса")

    def _substatus(self, text: str) -> None:
        self._emit("substatus", text)

    def _expire_dns(self, now):
        while self._dns_pairs:
            if len(self._dns_pairs) <= MAX_NAMES and next(iter(self._dns_pairs.values())) > now - DNS_RETENTION:
                break
            (ip, domain), _ = self._dns_pairs.popitem(last=False)
            if self._names.get(ip) == domain:
                del self._names[ip]
            addresses = self._addresses[domain]
            addresses.discard(ip)
            if not addresses:
                del self._addresses[domain]

    def domain_of(self, ip: str) -> str:
        with self._lock:
            self._expire_dns(time.monotonic())
            return self._names.get(ip, "")

    def addresses_of(self, domain: str) -> list[str]:
        with self._lock:
            self._expire_dns(time.monotonic())
            return sorted(self._addresses.get(domain.lower(), ()))

    # ---------- файлы программ ----------
    def _verdict(self, exe: str) -> str:
        return self._scan_result(exe) or ""

    def _scan_result(self, exe: str) -> str | None:
        """Пустая строка — находок нет, None — файл не проверен."""
        if not exe or self._signatures is None:
            return None
        path = Path(exe)
        try:
            key = _file_key(path)
            if key in self._verdicts:
                return self._verdicts[key]
            reason = check_file(path, self._signatures, self._rules,
                                trusted_hashes()) or ""
        except OSError:
            return None
        self._verdicts[key] = reason
        return reason

    def _signature(self, exe: str) -> tuple[str, bool]:
        """(текст о подписи, подпись действительна)."""
        if not exe:
            return "", False
        path = Path(exe)
        try:
            key = _file_key(path)
        except OSError:
            return "", False
        if key not in self._sigs or time.monotonic() >= self._sigs[key][3]:
            if len(self._sigs) >= 4096:
                self._sigs.clear()
            expires = time.monotonic() + 300
            try:
                info = inspect_signature(path)
                info = check_revocation(path, info)
                valid = info.status == VALID and info.revocation == REV_OK
                self._sigs[key] = (describe(info), valid, info.publisher if valid else None, expires)
            except Exception:
                self._sigs[key] = ("", False, None, expires)
        return self._sigs[key][:2]

    def program_key(self, exe: str) -> str:
        """Ключ исключения программы (scanner.exclusions.program_key): издатель подписи
        или SHA-256 файла."""
        if not exe:
            return ""
        self._signature(exe)
        try:
            key = _file_key(Path(exe))
        except OSError:
            return ""
        publisher = self._sigs.get(key, ("", False, None))[2]
        if publisher:
            return exclusions.program_key(exe, publisher)
        if key not in self._digests:
            import hashlib
            digest = hashlib.sha256()
            try:
                with open(exe, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        digest.update(chunk)
            except OSError:
                return ""
            self._digests[key] = digest.hexdigest()
        return exclusions.program_key(exe, sha256=self._digests[key])

    def excluded(self, exe: str) -> bool:
        """Программа в исключениях мониторинга сети (перечитываются раз в 5 с)."""
        if not exe:
            return False
        stamp, data = self._excl
        if time.monotonic() - stamp > 5:
            data = exclusions.load().get("network", {})
            self._excl = (time.monotonic(), data)
        return bool(data) and self.program_key(exe) in data

    def _signature_text(self, exe: str) -> str:
        return self._signature(exe)[0]

    def _process(self, pid: int, *, at=None) -> tuple[str, str, float]:
        """Кэш привязан к PID + времени создания, не к одному повторно используемому PID."""
        try:
            proc = psutil.Process(pid)
            created = proc.create_time()
            if at is not None and created > at:
                return "?", "", 0.0
            info = self._procs.get(pid)
            if info is not None and info[2] == created:
                return info
            name = proc.name()
            try:
                exe = proc.exe()
            except psutil.AccessDenied:
                exe = ""
            if psutil.Process(pid).create_time() != created:
                return "?", "", 0.0
            info = (name, exe, created)
            if len(self._procs) > 5000:
                self._procs.clear()
            self._procs[pid] = info
            return info
        except psutil.Error:
            self._procs.pop(pid, None)
            return "?", "", 0.0

    def _refresh_own(self) -> None:
        try:
            me = psutil.Process()
            self._own = {me.pid} | {c.pid for c in me.children(recursive=True)}
        except psutil.Error:
            self._own = {os.getpid()}

    def quiet_reason(self, pid: int, name: str, exe: str) -> str:
        """Почему по этой программе не нужно оповещение (пусто — нужно): сама программа
        (обновление баз, проверка отзыва) или программа с действительной подписью, кроме
        системных утилит, которыми пользуются вредоносы (powershell, mshta, certutil...).
        Файл программы, распознанный как угроза, оповещение получает всегда."""
        if pid in self._own:
            return "это сама программа StretchBIT"
        if not exe or (name or os.path.basename(exe)).lower() in LOLBINS or self._verdict(exe):
            return ""
        text, valid = self._signature(exe)
        return f"программа подписана: {text}" if valid else ""

    def _alert(self, level: str, rule: str, pid: int, remote: str, detail: str,
               name: str = "", exe: str = "", *, created=None) -> None:
        if created is None:
            pname, pexe, created = self._process(pid) if pid else ("?", "", 0.0)
        else:
            pname, pexe = "", ""
        name, exe = name or pname, exe or pexe
        from scanner import risk
        verdict = self._verdict(exe)
        if verdict:
            if rule not in {"JA3", "USERDIR"} or automatic_action(verdict):
                level = "critical"
            detail += f"; результат проверки файла: {verdict}"
        if pid not in self._own:
            risk.process(pid, created, network=35 if level == "critical" else 15)
        if level != "critical" and rule in QUIET_RULES and self.quiet_reason(pid, name, exe):
            return
        if not verdict and self.excluded(exe):
            return  # исключена пользователем (кроме случая, когда файл распознан угрозой)
        sig_text = self._signature_text(exe)
        if sig_text:
            detail += f"; подпись: {sig_text}"
        self._emit("alert", Alert(time=time.strftime("%H:%M:%S"), level=level, rule=rule,
                                  pid=pid, name=name, exe=exe, create_time=created,
                                  remote=remote, detail=detail))

    def _once(self, *key) -> bool:
        """True, если такое оповещение ещё не выдавалось."""
        with self._lock:
            if key in self._seen:
                return False
            if len(self._seen) > 20000:
                self._seen.clear()
            self._seen.add(key)
            return True

    def _host_verdict(self, host: str, pid: int, name: str, exe: str, *,
                      tls: bool = False) -> tuple[str, str, str]:
        """Правило, пояснение и уровень для имени узла в DNS или TLS."""
        if not host:
            return "", "", ""
        found = lookup_level(self._domains, host)
        if found:
            rule = "SNI" if tls else "DOMAIN"
            verdict, level = _domain_verdict("сайт" if tls else "домен", found)
        else:
            verdict = looks_generated(host)
            if not verdict:
                return "", "", ""
            rule, level = "DGA", "warning"
            # Форма одного имени ничего не доказывает о системном процессе.
            # Сохраняем наблюдение без тревоги и без баллов процессу.
            if pid == 4 and name.casefold() == "system" and not self._verdict(exe):
                return rule, f"Эвристика DGA для домена — {verdict}.", "info"
        if not pid and not tls:
            # Общий кэш DNS не доказывает новый запрос или заражение процесса.
            return rule, verdict, "warning"
        quiet = self.quiet_reason(pid, name, exe) if level != "critical" else ""
        if quiet:
            return rule, f"{verdict}; оповещения нет: {quiet}", "info"
        return rule, verdict, level

    # ---------- DNS ----------
    def _on_dns(self, q: DnsQuery) -> None:
        if q.identity_status == "captured":
            name, exe, created = q.process_name, q.process_exe, q.process_created
        elif q.identity_status:
            name, exe, created = "?", "", 0.0
        else:  # Совместимость со старым backend: не приписывать событие более новому процессу.
            name, exe, created = self._process(q.pid, at=q.time) if q.pid else ("?", "", 0.0)
        if name == "?" or not name:
            name = f"Процесс PID {q.pid} не установлен" if q.pid else "Источник не установлен"
        provenance = {
            "cache": "Запись общего кэша DNS, не наблюдаемый запрос процесса; PID в кэше отсутствует",
            "etw": "DNS-событие ETW",
        }.get(q.source, "DNS-событие, источник не уточнён")
        if q.pid and not created:
            why = {"exited": "процесс завершился до получения его сведений",
                   "pid_reused": "PID уже относится к другому процессу",
                   "access_denied": "нет доступа к сведениям процесса",
                   "timestamp_unavailable": "не подтверждено время события"}.get(
                       q.identity_status, "имя и путь процесса не получены")
            provenance += f"; PID {q.pid}: {why}"
        if q.results:
            with self._lock:
                now = time.monotonic()
                domain = q.name.lower()
                for ip in q.results:
                    self._names[ip] = domain
                    self._addresses.setdefault(domain, set()).add(ip)
                    self._dns_pairs[ip, domain] = now
                    self._dns_pairs.move_to_end((ip, domain))
                self._expire_dns(now)
        rule, verdict, level = self._host_verdict(q.name, q.pid, name, exe)
        if level in ("warning", "critical") and self._once(q.pid, created, "dns", rule, q.name):
            self._alert(level, rule, q.pid, q.name, f"{provenance}: {verdict}", name, exe, created=created)
        if not q.final:  # начало запроса: одно обращение — одно событие для маячков
            beacon = self.beacons.feed(name, exe, q.name, q.time, "dns", pid=q.pid) if q.pid and created else None
            if beacon:
                self._on_beacon(beacon)
            return  # строка в список добавится с ответом (3008)
        answer = ", ".join(q.results) or DNS_STATUS.get(q.status, f"нет ответа (код {q.status})")
        if q.pid and created:
            STORY.contacted(q.pid, q.name, "dns", ", ".join(q.results[:3]), q.time)
        if not q.pid:
            answer = "из общего кэша DNS; процесс неизвестен" if q.source == "cache" else \
                "PID отсутствует в событии DNS"
        record = DnsRecord(time.strftime("%H:%M:%S", time.localtime(q.time)), q.pid,
                            name, exe, q.name, answer, verdict, level)
        with self._lock:
            self._dns_batch.append(record)

    # ---------- TLS ----------
    def _ja3_verdict(self, ev: TlsEvent, family: str) -> tuple[str, str]:
        text = f"отпечаток JA3 совпал с записью {family}"
        ip = ev.remote.rsplit(":", 1)[0].strip("[]")
        if ip in self._blocklist:
            return f"{text}. Адрес есть в списке C2", "critical"
        found = lookup_level(self._domains, ev.hello.sni) if ev.hello.sni else None
        if found and found[2] == "critical":
            return f"{text}. {_domain_verdict('Сайт', found)[0]}", "critical"
        if automatic_action(self._verdict(ev.exe)):
            return f"{text}. Проверка файла выявила угрозу", "critical"
        return f"{text}. По одному отпечатку нельзя подтвердить угрозу", "warning"

    def _on_tls(self, ev: TlsEvent) -> None:
        h = ev.hello
        family = self._ja3.get(h.ja3)
        if family:
            rule = "JA3"
            verdict, level = self._ja3_verdict(ev, family)
        else:
            rule, verdict, level = self._host_verdict(h.sni, ev.pid, ev.name, ev.exe, tls=True)
        if level in ("warning", "critical") and self._once(ev.pid, "tls", rule, level, h.ja3, h.sni):
            self._alert(level, rule, ev.pid, h.sni or ev.remote,
                        f"TLS: {verdict}; JA3 {h.ja3}", ev.name, ev.exe)
        beacon = self.beacons.feed(ev.name, ev.exe, h.sni or ev.remote.rsplit(":", 1)[0],
                                   ev.time, "tls", pid=ev.pid)
        if beacon:
            self._on_beacon(beacon)
        STORY.contacted(ev.pid, h.sni or ev.remote, "tls", ev.remote if h.sni else "", ev.time)
        record = TlsRecord(time.strftime("%H:%M:%S", time.localtime(ev.time)), ev.pid, ev.name,
                           ev.exe, ev.remote, h.sni, h.ja3, h.alpn, verdict, level)
        with self._lock:
            self._tls_batch.append(record)

    # ---------- маячки ----------
    def _on_beacon(self, b: Beacon) -> None:
        self._emit("beacon", b)
        if b.pid == 4:
            # PID 4 — ядро Windows: регулярный системный трафик сам по себе не угроза.
            # Это не исключение для IOC/DOMAIN/SNI/JA3 и не доверие одному имени System.
            return
        # Таймер обновлений GUI. Не доверяем имени EXE, дочерним процессам или всему GitHub.
        if (b.pid == os.getpid() and b.source in ("dns", "tls")
                and b.target.rstrip(".").casefold() == UPDATE_HOST
                and (not b.exe or os.path.normcase(b.exe) == os.path.normcase(sys.executable))
                and not self._verdict(b.exe or sys.executable)):
            return
        _, signed = self._signature(b.exe)
        if signed and not self._verdict(b.exe):
            return  # обновления и телеметрия подписанных программ: только в списке
        pid = b.pid or next((pid for pid, (_, exe, _) in list(self._procs.items())
                            if exe and exe.lower() == b.exe.lower()), 0)
        self._alert("warning", "BEACON", pid, b.target,
                    f"маячок: обращения к {b.target} каждые {b.period:.0f} с "
                    f"(разброс {b.cv:.0%}, событий {b.count}, источник {b.source})",
                    b.program, b.exe)

    def _flush(self) -> None:
        with self._lock:
            dns, tls = self._dns_batch, self._tls_batch
            self._dns_batch, self._tls_batch = [], []
        if dns:
            self._emit("dns", dns)
        if tls:
            self._emit("tls", tls)

    # ---------- основной цикл ----------
    def _load(self):
        blocklist = load_ip_blocklist(self.netfeeds_dir)
        self._signatures = load_all_signatures(self.sig_dir)
        self._rules = shared_rules(self.rules_dir)
        self._domains = load_domains(self.netfeeds_dir / "domains")
        self._ja3 = load_ja3(self.netfeeds_dir / "ja3")
        self._blocklist = blocklist
        return blocklist

    def _verified_installer(self, c: Conn, domain: str) -> bool:
        if c.inbound or not c.exe or self._rules is None:
            return False
        if domain and (lookup_level(self._domains, domain) or looks_generated(domain)):
            return False
        path = Path(c.exe)
        try:
            key = _file_key(path)
            if self._scan_result(c.exe) != "" or not self._signature(c.exe)[1]:
                return False
            return _installer_metadata(c.exe) and key == _file_key(path)
        except OSError:
            return False

    def _connection_alerts(self, conns, blocklist):
        current = set()
        for c in conns:
            findings = analyze(c, blocklist)
            for level, rule, detail in findings:
                key = (c.pid, c.create_time, c.rip, c.rport, c.inbound, rule)
                current.add(key)
                if key in self._reported:
                    continue
                self._reported.add(key)
                domain = self.domain_of(c.rip)
                if rule == "USERDIR" and len(findings) == 1 and self._verified_installer(c, domain):
                    logging.getLogger("sbit.network").debug(
                        "USERDIR: исходящее соединение проверенного установщика (PID %d)", c.pid)
                    continue
                if domain:
                    detail += f" (домен {domain})"
                self._alert(level, rule, c.pid, f"{c.rip}:{c.rport}", detail,
                            c.name, c.exe, created=c.create_time)
        # Повторное подключение после закрытия проверяем заново.
        self._reported &= current

    def _run(self):
        self._emit("status", "Загружаю базы...")
        try:
            blocklist = self._load()
        except Exception as e:
            self._emit("error", f"Не удалось загрузить базы: {e}")
            self._emit("stopped")
            return

        self._emit("status", f"Мониторинг сети включён. Адресов C2: {len(blocklist)}, "
                             f"доменов: {len(self._domains)}, отпечатков JA3: {len(self._ja3)}")
        for watcher in (self._dns, self._tls):
            if watcher is not None:
                watcher.start()
        last_forget = time.monotonic()
        try:
            while not self._stop.wait(self.interval):
                self._flush()
                if self._reload.is_set():
                    self._reload.clear()
                    try:
                        blocklist = self._load()
                        self._verdicts.clear()
                        self._reported.clear()  # переоценить в том числе тихие USERDIR
                    except Exception as e:
                        self._emit("error", f"Не удалось перечитать базы: {e}")
                if time.monotonic() - last_forget > 600:
                    self.beacons.forget_older(time.time() - BEACON_FORGET)
                    last_forget = time.monotonic()
                try:
                    conns = snapshot()
                except Exception as e:
                    self._emit("error", f"Ошибка чтения соединений: {e}")
                    continue

                now = time.time()
                self._refresh_own()
                current_conns = {(c.pid, c.rip, c.rport, c.lport) for c in conns}
                for c in conns:  # новые соединения — события для поиска маячков
                    if (c.pid, c.rip, c.rport, c.lport) not in self._conns and not c.inbound:
                        domain = self.domain_of(c.rip)
                        target = domain or c.rip
                        STORY.contacted(c.pid, f"{c.rip}:{c.rport}", "tcp",
                                        domain, now)
                        beacon = self.beacons.feed(c.name, c.exe, target, now, "tcp", pid=c.pid)
                        if beacon:
                            self._on_beacon(beacon)
                self._conns = current_conns

                self._connection_alerts(conns, blocklist)
        finally:
            self._flush()
            self._emit("stopped", "")
