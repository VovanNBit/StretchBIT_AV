"""Нагрузка системы и окна, память дочерних процессов, число потоков."""
import os
import threading
import time

from diag.log import get

log = get("res")
INTERVAL = 300


def start() -> None:
    threading.Thread(target=_loop, name="diag-resources", daemon=True).start()


def _loop() -> None:
    try:
        import psutil
    except ImportError:
        return
    me = psutil.Process(os.getpid())
    from diag import events
    psutil.cpu_percent(None)
    me.cpu_percent(None)
    delay = 10  # короткий первый интервал для диагностики медленного запуска
    while True:
        time.sleep(delay)
        delay = INTERVAL
        try:
            kids = me.children(recursive=True)
            kid_rss = 0
            names = {}
            for k in kids:
                try:
                    kid_rss += k.memory_info().rss
                    names[k.name()] = names.get(k.name(), 0) + 1
                except psutil.Error:
                    pass
            cpu = me.cpu_percent(None) / (psutil.cpu_count() or 1)
            rss = me.memory_info().rss
            sample = events.extra("RESOURCE_SAMPLE", cpu=min(100, round(cpu)), ram_mb=round(rss / 2**20),
                                  system_cpu=round(psutil.cpu_percent(None)),
                                  system_ram=round(psutil.virtual_memory().percent),
                                  children=len(kids), tree_mb=round((rss + kid_rss) / 2**20))
            log.info("Ресурсы: ЦП %.1f%%, память %.0f МБ, потоков %d; дочерних %d (%.0f МБ): %s",
                     cpu, rss / 2 ** 20,
                     me.num_threads(), len(kids), kid_rss / 2 ** 20,
                     ", ".join(f"{n}×{c}" for n, c in names.items()) or "нет", extra=sample)
        except Exception:
            log.debug("Замер ресурсов не удался", exc_info=True)
