"""Падения и зависания.

• Необработанные исключения главного потока и других потоков → журнал с трассировкой.
• Жёсткие падения (ошибка в C-модуле, Qt, нехватка памяти) — faulthandler пишет стеки
  всех потоков в logs/crash.log; он же по таймауту не срабатывает (только при падении).
• Сеанс: logs/session.json с PID и временем; если при запуске он остался от прошлого
  запуска, а процесса уже нет — «прошлый запуск завершился аварийно» (с последними строками
  crash.log). При обычном выходе файл удаляется (mark_clean_exit).
• Зависание интерфейса: таймер Qt раз в 0,1 с отмечается в главном потоке, сторожевой поток
  замечает паузу дольше FREEZE_SEC и пишет стек главного потока — место, где он стоит.
• Сообщения Qt (qWarning, qCritical) → журнал.
"""
import faulthandler
import json
import logging
import os
import sys
import threading
import time
import traceback

from diag.log import get
import datadirs

from diag import events

log = get("crash")
screen = "home"


def freeze_grade(ms):
    if ms >= 15000:
        return logging.ERROR, "critical"
    if ms >= 5000:
        return logging.WARNING, "serious"
    if ms >= events.GUI_WARNING_MS:
        return logging.WARNING, "warning"
    return logging.INFO, "delay"


def freeze_fields(ms, severity, frame=None):
    """Только счётчики GUI и известные категории. Qt из потока сторожа не вызываем."""
    import psutil
    from diag import features
    data = {"duration_ms": ms, "severity": severity, "screen": screen}
    if frame:
        data["line"] = frame.f_lineno
    try:
        # Не ждать блокировки главного потока при зависании.
        active = tuple(features._active)
        if active:
            feature = active[-1].feature.split(".")[0]
            data["operation"] = {"db": "update", "tools": "tool", "net": "network"}.get(feature, feature)
        proc = psutil.Process()
        data["ram_mb"] = proc.memory_info().rss // 1048576
        psutil.cpu_percent(None)
        data["cpu"] = min(100, int(proc.cpu_percent(0.05) / (os.cpu_count() or 1)))
        data["system_cpu"] = round(psutil.cpu_percent(None))
        data["system_ram"] = round(psutil.virtual_memory().percent)
    except (OSError, psutil.Error, RuntimeError, IndexError):
        pass
    return data


SESSION = datadirs.LOGS / "session.json"
CRASH_LOG = datadirs.LOGS / "crash.log"
FREEZE_SEC = 0.5
_crash_file = None


def install(*, log_path=None, role="gui") -> None:
    global _crash_file
    sys.excepthook = _excepthook
    threading.excepthook = _thread_excepthook
    try:
        from diag import sourceindex
        index = sourceindex.load()
        log.info("Диагностика role=%s build=%s Python=%s frozen=%s", role,
                 index.get("build_id", "unknown"), sys.version.split()[0], bool(getattr(sys, "frozen", False)))
        path = log_path or CRASH_LOG
        path.parent.mkdir(parents=True, exist_ok=True)
        _crash_file = open(path, "a", encoding="utf-8")
        _crash_file.write(f"\n--- запуск {time.strftime('%Y-%m-%d %H:%M:%S')} PID {os.getpid()} "
                          f"role={role} build={index.get('build_id', 'unknown')} "
                          f"Python={sys.version.split()[0]} frozen={bool(getattr(sys, 'frozen', False))}\n")
        _crash_file.flush()
        # С Python 3.14 faulthandler включает C-стек по умолчанию.
        faulthandler.enable(_crash_file, all_threads=True)
    except OSError:
        pass


def start_session() -> None:
    """После того как этот экземпляр стал единственным (SingleInstance.listen): иначе
    второй запуск, который сразу выходит, затёр бы метку первого."""
    _check_previous_session()
    _write_session()


def _excepthook(kind, value, tb):
    if issubclass(kind, KeyboardInterrupt):
        log.info("Получен KeyboardInterrupt: прерывание консолью/IDE, не доказанный краш GUI")
        return
    log.critical("Необработанная ошибка", exc_info=(kind, value, tb),
                 extra=events.extra("PROCESS_PYTHON_ERROR"))
    try:
        from diag import features
        features.on_exception(value)
    except Exception:  # noqa: S110 — обработчик сбоя не должен падать сам
        pass


def _thread_excepthook(args):
    if args.exc_type in (SystemExit, KeyboardInterrupt):
        return
    name = args.thread.name if args.thread else "?"
    log.critical("Необработанная ошибка в потоке %s", name,
                 exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
                 extra=events.extra("PROCESS_PYTHON_ERROR"))
    try:
        from diag import features
        features.on_exception(args.exc_value)
    except Exception:  # noqa: S110 — обработчик сбоя не должен падать сам
        pass


def _pid_alive(pid: int) -> bool:
    try:
        import psutil
        return psutil.pid_exists(pid)
    except Exception:
        return False


def _check_previous_session() -> None:
    try:
        old = json.loads(SESSION.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    pid = int(old.get("pid", 0))
    if old.get("role", "gui") != "gui" or old.get("phase") == "clean":
        return
    if pid and pid != os.getpid() and _pid_alive(pid):
        return  # другой экземпляр ещё работает (перезапуск с правами)
    started = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(old.get("started", 0)))
    if _closed_by_setup(float(old.get("started", 0) or 0)):
        log.info("Прошлый запуск (с %s, PID %s) закрыт установщиком или удалением программы",
                 started, pid, extra=events.extra("PROCESS_SETUP_EXIT"))
        return
    tail = ""
    try:
        lines = CRASH_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max((i for i, s in enumerate(lines[:-1]) if s.startswith("--- запуск")), default=0)
        tail = "\n".join(lines[start:-1][-40:])
    except OSError:
        pass
    log.error("Прошлый запуск (с %s, PID %s) завершился аварийно: не было обычного выхода "
              "(снятие задачи, сбой, выключение питания).%s", started, pid,
              f"\nПоследнее из crash.log:\n{tail}" if "Fatal" in tail or "Error" in tail else "",
              extra=events.extra("PROCESS_UNEXPECTED_EXIT"))


def _closed_by_setup(started: float) -> bool:
    """Установщик и удаление закрывают программу принудительно и перед этим ставят метку
    cache/no_restart (selfguard): метка новее начала сеанса — это не сбой."""
    try:
        import selfguard
        return selfguard.NO_RESTART.stat().st_mtime >= started > 0
    except (OSError, ImportError):
        return False


def _write_session() -> None:
    try:
        SESSION.write_text(json.dumps({"pid": os.getpid(), "started": time.time(),
                                      "role": "gui", "phase": "running"}),
                           encoding="utf-8")
    except OSError:
        pass


_exit_started: float | None = None  # время начала выхода: сторож зависаний молчит


def begin_exit() -> None:
    """Начался выход: остановка защиты и потоков ждёт их, это не зависание."""
    global _exit_started
    _exit_started = time.monotonic()
    log.info("Начат выход GUI: останавливаются локальные компоненты")
    try:
        data = json.loads(SESSION.read_text(encoding="utf-8"))
        if data.get("pid") == os.getpid():
            data["phase"] = "exiting"
            SESSION.write_text(json.dumps(data), encoding="utf-8")
    except (OSError, ValueError):
        pass


def mark_clean_exit() -> None:
    took = f" (остановка заняла {time.monotonic() - _exit_started:.1f} с)" if _exit_started else ""
    log.info("Обычный выход из программы%s", took, extra=events.extra("PROCESS_EXIT"))
    try:
        # Сначала durable clean marker; если unlink не удался, сторож всё равно видит штатный выход.
        data = json.loads(SESSION.read_text(encoding="utf-8"))
        if data.get("pid") != os.getpid():
            return
        data.update(role="gui", phase="clean", ended=time.time())
        SESSION.write_text(json.dumps(data), encoding="utf-8")
        SESSION.unlink()
    except (OSError, ValueError):
        pass


class FreezeWatch:
    """Сторож главного потока. Создавать после QApplication."""

    def __init__(self):
        from PySide6.QtCore import QTimer
        self._beat = time.monotonic()
        self._main = threading.main_thread().ident
        self._timer = QTimer()
        self._timer.timeout.connect(self._tick)
        self._timer.start(100)
        threading.Thread(target=self._watch, name="diag-freeze", daemon=True).start()

    def _tick(self):
        self._beat = time.monotonic()

    def _watch(self):
        started = reported = None
        last = time.monotonic()
        while True:
            time.sleep(0.1)
            if _exit_started is not None:
                return  # выход: ожидание потоков — не зависание
            now = time.monotonic()
            if now - last > 3.0:
                # сам сторож стоял: компьютер спал (или процесс был заморожен) — в журнале
                # это выглядело «зависанием на 72380 с»
                log.info("Пауза процесса %.0f с (сон компьютера) — не зависание", now - last)
                self._beat = now
                started = reported = None
            last = now
            beat = self._beat
            if started is not None and beat != started:
                # Измеряем до отметки Qt, без времени ожидания следующего опроса сторожа.
                ms = int((beat - started) * 1000)
                level, severity = freeze_grade(ms)
                meta = events.extra("GUI_RECOVERED", result="ok", **freeze_fields(ms, severity))
                log.log(level, "Интерфейс не отвечал %d мс, затем восстановился", ms,
                        extra=dict(meta, local_only=level == logging.INFO))
                started = reported = None
            if now - beat < FREEZE_SEC:
                continue
            ms = int((now - beat) * 1000)
            level, severity = freeze_grade(ms)
            if reported == severity:
                continue
            # Пишем при переходе порога, даже если окно так и не восстановится.
            started, reported = beat, severity
            frame = sys._current_frames().get(self._main)
            stack = "".join(traceback.format_stack(frame, limit=12)) if frame else ""
            meta = events.extra("GUI_FREEZE", **freeze_fields(ms, severity, frame))
            del frame
            log.log(level, "Интерфейс не отвечает %d мс, главный поток сейчас здесь:\n%s",
                    ms, stack.rstrip(), extra=dict(meta, local_only=level == logging.INFO))


class MainThreadGC:
    """Сборщик мусора Python — только в главном потоке, по таймеру Qt (как в calibre).

    Обычно циклический сборщик запускается при выделении памяти в любом потоке и в любой
    момент: посреди перерисовки или вызова метода Qt (стиль, фильтр событий) он удалял
    объекты Qt, собранные в циклы (окна и виджеты с лямбдами на self), — из чужого потока или
    пока Qt ещё работал с ними. Три вылета 15.11.2026 «Fatal Python error: Aborted» —
    главный поток внутри enum.__call__ (Qt вызывал метод Python), перед этим Qt писал
    «QWaitCondition: Destroyed while threads are still waiting». Здесь сборщик выключен и
    запускается раз в INTERVAL мс в главном потоке, когда цикл событий свободен."""
    INTERVAL = 1000
    FULL_EVERY = 60.0   # с

    def __init__(self):
        import gc
        from PySide6.QtCore import QTimer
        self._gc = gc
        self._full = time.monotonic()
        self.threshold = gc.get_threshold()
        gc.disable()
        self._timer = QTimer()
        self._timer.timeout.connect(self.check)
        self._timer.start(self.INTERVAL)

    def check(self) -> None:
        gc = self._gc
        l0, l1, l2 = gc.get_count()
        if l0 > self.threshold[0]:
            generation = 0
            if l1 > self.threshold[1]:
                generation = 1
                # полная сборка (все объекты программы) — не чаще FULL_EVERY: на слабом ПК
                # это десятки миллисекунд в главном потоке
                now = time.monotonic()
                if l2 > self.threshold[2] and now - self._full >= self.FULL_EVERY:
                    generation, self._full = 2, now
            gc.collect(generation)

    def stop(self) -> None:
        self._timer.stop()
        self._gc.enable()


def install_qt_messages() -> None:
    from PySide6.QtCore import QtMsgType, qInstallMessageHandler
    qt_log = get("qt")
    levels = {QtMsgType.QtDebugMsg: qt_log.debug, QtMsgType.QtInfoMsg: qt_log.info,
              QtMsgType.QtWarningMsg: qt_log.warning, QtMsgType.QtCriticalMsg: qt_log.error,
              QtMsgType.QtFatalMsg: qt_log.critical}

    def handler(kind, context, message):
        # после qFatal Qt сразу останавливает программу: текст — в crash.log первым делом
        # (15.11.2026 три вылета прошли без него — видно было только «Aborted»); туда же —
        # предупреждения Qt из фоновых потоков: так видно Qt-объекты не в своём потоке
        background = threading.current_thread() is not threading.main_thread()
        if _crash_file is not None and (kind == QtMsgType.QtFatalMsg or background):
            try:
                where = f" ({threading.current_thread().name})" if background else ""
                from diag.anon import scrub
                _crash_file.write(f"Qt {'fatal' if kind == QtMsgType.QtFatalMsg else 'warning'}"
                                  f"{scrub(where)}: {scrub(message)}\n")
                _crash_file.flush()
            except (OSError, ValueError):
                pass
        levels.get(kind, qt_log.warning)("%s", message)

    qInstallMessageHandler(handler)
