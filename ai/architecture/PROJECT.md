# Карта проекта

- `gui.py`, `mainwindow/`, `ui/`: вход, интерфейс, настройки и административный режим.
- `scanner/engine.py`: хэши, YARA, эвристика и вердикты.
- `scanner/yara_engine.py`: фильтрация/компиляция правил; community содержит сторонние
  правила, локальную политику хранить в release_overrides, не переписывать upstream.
- `scanner/pool.py`, `worker.py`: рабочие процессы проверки.
- `monitor.py`, `scanner/launchguard.py`: наблюдение за файлами/запуском.
- `quarantine.py`: копия, проверка ожидаемого SHA-256 и удаление по тому же HANDLE.
- `service/`: привилегированный движок и именованный канал; авторизация на сервере,
  файловые операции пользователя через переданный дескриптор.
- `recovery/`: журнал защиты и отменяемые действия.
- `vpn/`: ядра, маршрутизация, kill switch, возврат DNS/прокси после сбоя.
- `diag/`: локальные журналы, обезличивание, crash-report, диагностические архивы.
- `selfguard.py`: отдельный сторож, возврат сети и перезапуск после нештатного выхода.
- `updater.py`, `tools/feeds_mirror.py`: прямые базы и подписанное зеркало.
- `build_release.py`, `StretchBIT.spec`, `installer.iss`: ZIP/установщик.

Пути: userdata — конфигурация учётной записи, datadirs — журналы/кэш/отчёты.
Нельзя подменять рабочие данные реального пользователя тестовыми.
Основные проверки безопасности находятся в tests/test_audit_122.py,
test_service.py, test_yara_tiers.py, test_feeds_mirror.py.

## Проверки и обновления

- `analyzer/window.py` управляет отчётом по файлу. `analyzer/folderview.py` собирает результаты проверки папок. `scanner/fullscan.py` и `ui/scanresult.py` отвечают за полную и быструю проверки.
- `scanner/schedule.py` вычисляет время. `mainwindow/scans.py` показывает предупреждение и запускает задание.
- `service/core.py` хранит очередь событий. `service/client.py` получает страницы, `mainwindow/protection.py` сверяет состояние службы с окном.
- `mainwindow/databases.py` и `updater.py` обновляют базы. `updatecheck.py` сравнивает версии приложения. `recovery/activity.py` ведёт историю действий.

[Результаты проверки этих модулей](../audits/FIXES_2026-12-17.md) · [Указатель](../README.md)
