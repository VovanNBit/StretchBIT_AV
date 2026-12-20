# StretchBIT · указатель документации

Ветка `docs/ai-reference`. Исходники и тесты находятся в `myav`. Номер сборки задаёт `appinfo.VERSION`.

**Начать с [памяти агента](../AI_memory.md), [регламента](WORKFLOW.md) и [карты кода](architecture/PROJECT.md).**
В конце каждого набора правок выполнять [итоговые проверки](WORKFLOW.md#итоговые-проверки) — полный pytest, Ruff и `git diff --check`.

## Программа

| Задача | Материалы |
|---|---|
| Собрать приложение через `python dev_tools/build_release.py` | [Сборка редакций](architecture/PROJECT.md#сборка-редакций) · [SHA256SUMS](architecture/PROJECT.md#выбор-хэшей) |
| Проверить, какие правила попадут в обе редакции | [Общие и личные исключения](architecture/PROJECT.md#общие-и-личные-исключения) · [Сетевые маячки](architecture/PROJECT.md#сетевые-маячки) |
| Разобрать сетевое событие System с PID 4 | [Привязка DNS и TLS, DGA и фильтр событий](architecture/SECURITY.md#эвристика-dga-в-dns-и-tls) |
| Проверить версию драйвера и исправление уязвимости | [LOLDrivers, версии драйверов, сборки Windows и CVE](architecture/PROJECT.md#уязвимые-драйверы) · [Замена прежней базы](architecture/PROJECT.md#переход-на-новый-формат-loldrivers) |
| Найти код вкладок, темы и ссылку «Поддержать автора» | [Интерфейс вкладок](architecture/PROJECT.md#интерфейс-вкладок) |
| Найти настройки обычного GUI, dev_gui, Test и Release | [Профили конфигурации](architecture/PROJECT.md#профили-конфигурации) |
| Найти скрипт после переноса из `tools/` | [Структура dev_tools и команды](architecture/PROJECT.md#инструменты-разработки) |
| Проверить изменения через `python dev_tools/check.py` | [Итоговые проверки](WORKFLOW.md#итоговые-проверки) |
| Запустить GUI и ядро из IDE без сборки | [dev_tools/dev_gui.py, UAC и проверка канала](architecture/SERVICE.md#запуск-из-ide-с-локальным-ядром) |
| Понять границы GUI и службы | [Архитектура службы](architecture/SERVICE.md) · [Модель доступа](architecture/SECURITY.md) · [Разрешения инструментов](architecture/TOOL_PERMISSIONS.md) |
| Открыть «Автозапуск» или «Драйверы» при недоступном ядре | [Резервный запуск через UAC для установщика и ZIP](architecture/TOOL_PERMISSIONS.md#резервный-запуск-инструмента) |
| Выбрать общий срок доступа, создать, сменить или снять пароль | [Пароль, UAC, срок доступа и подтверждение выхода](architecture/SECURITY.md#пароль-администратора-программы) |
| Проверить обновление профиля и подтверждение через другого администратора | [Восстановление JSON и поведение после UAC](architecture/SECURITY.md#обновление-профиля-и-запрос-прав) |
| Сравнить оценку ядра и действующий вердикт | [Две очереди YARA, память, поведение, подписи и результаты тестов](audits/THREAT_RISK_SHADOW.md) |
| Проверить правила и обновление баз | [Политика YARA](architecture/YARA_POLICY.md) · [Подпись баз](operations/FEEDS_SIGNING.md) |
| Вернуться к отложенной приёмке панели разработчика | [Локальный стенд, тесты, API и перенос через SFTP](operations/DIAGNOSTICS_SERVER.md) |
| Разобраться в диагностике и согласии | [Диагностика](architecture/DIAGNOSTICS.md) · [EULA](https://github.com/VovanNBit/StretchBIT_AV/blob/main/docs/EULA.txt) · [Конфиденциальность](https://github.com/VovanNBit/StretchBIT_AV/blob/main/docs/PRIVACY.txt) · [Лицензия](https://github.com/VovanNBit/StretchBIT_AV/blob/main/LICENSE) |
| Посмотреть очередь идей и варианты источников | [Будущие реализации](../AI_memory.md#будущие-реализации) · [Репутация по SHA-256](architecture/REPUTATION.md) |
| Обновить документы или разобраться в рабочих копиях | [Ветки, каталоги и публикация](operations/DOCUMENTATION_BRANCH.md) |

## Декомпилятор

Этапы 1–7 закрыты. [Устройство и ограничения](native/README.md) · [Сборка и ручная проверка](native/BUILD.md) · [Результаты по этапам, замеры и архив](native/RESULTS.md)

## Аудиты и исправления

| Дата или версия | Область и результат |
|---|---|
| 18.12.2026 | [Исправления по девяти пунктам и замеры до и после](audits/FIXES_2.0.0-rc.2.md) · Память Ghidra, совпадение 174 результатов и проверки переноса |
| 18.12.2026 | [Аудит перед 2.0.0-rc.2](audits/AUDIT_2.0.0-rc.2.md) · Перенос между редакциями, память Qt и Ghidra, монитор, DNS и TLS |
| 18.12.2026 | [Перенос 1.2.3 → 2.0.0-rc.1](audits/UPGRADE_1.2.3_TO_2.0.0-rc.1.md) · Защита от потери данных, проверки и исправленные установщики |
| 17.12.2026 | [Переполнения watchdog и случайные имена ловушек](audits/WATCHDOG_2026-12-17.md) · [Сравнение GPU-Z и explorer.exe](native/RESULTS.md#проверка-gpu-z-и-explorerexe) |
| 17.12.2026 | [Аудит программы и non-FP пилота](audits/AUDIT_2026-12-17.md) · [Семь исправлений, проверки и границы приёмки](audits/FIXES_2026-12-17.md) |
| 11.12.2026 | [Сбой страницы «О программе»](audits/KNOWN_APPINFO_SUPERVISOR_2026-12-11.md) · [ESIL и проверка модели](native/RESULTS.md#этапы-15-основание-для-сравнения) |
| 1.2.2 | [Первичный аудит](audits/fable-5-2-audit.md) · [Исправления и ограничения](audits/AUDIT_FIXES_122.md) |
| 25.11.2026 | [Диагностика и первые проверки](operations/STATUS_2026-11-25.md) |

Датированные аудиты фиксируют состояние на момент проверки. Открытые вопросы следует сверять с последующими исправлениями.
