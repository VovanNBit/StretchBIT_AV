# StretchBIT · указатель документации

Рабочая ветка `docs/ai-reference` · обновлено 20 декабря 2026 года.
[Предрелизная проверка 2.0.0-rc.1 и замеры ОЗУ](audits/RC_2.0.0-rc.1.md). Код продукта находится в `myav`. Правки основной программы приняты. Этап 6 закрыт. [Этап 7 на ручной приёмке](native/current/NATIVE_GUI_STAGE7_REPORT.md) · [Как проверить сборку](native/current/NATIVE_GUI_ACCEPTANCE.md).

**Начать с [памяти агента](../AI_memory.md), [регламента](WORKFLOW.md) и [карты кода](architecture/PROJECT.md).**
В конце каждого набора правок выполнять [итоговые проверки](WORKFLOW.md#итоговые-проверки) — полный pytest, Ruff и `git diff --check`.
Для проверки изменений 17 декабря открыть [итоги исправлений](audits/FIXES_2026-12-17.md) и [исходный аудит](audits/AUDIT_2026-12-17.md).

## Программа

| Задача | Материалы |
|---|---|
| Собрать приложение через `python dev_tools/build_release.py` | [Сборка редакций](architecture/PROJECT.md#сборка-редакций) · [SHA256SUMS](architecture/PROJECT.md#выбор-хэшей) |
| Проверить, какие правила попадут в обе редакции | [Общие и личные исключения](architecture/PROJECT.md#общие-и-личные-исключения) · [Сетевые маячки](architecture/PROJECT.md#сетевые-маячки) |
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
| Найти прежние решения и отложенные идеи | [Будущие реализации](../AI_memory.md#будущие-реализации) · [Решения проекта](operations/PROJECT_DECISIONS.md) · [Состояние на 25 ноября](operations/STATUS_2026-11-25.md) |
| Обновить документы или разобраться в рабочих копиях | [Ветки, каталоги и публикация](operations/DOCUMENTATION_BRANCH.md) |

## Аудиты и исправления

| Дата или версия | Область и результат |
|---|---|
| 18.12.2026 | [Исправления по девяти пунктам и замеры до и после](audits/FIXES_2.0.0-rc.2.md) · Память Ghidra, совпадение 174 результатов и проверки переноса |
| 18.12.2026 | [Аудит перед 2.0.0-rc.2](audits/AUDIT_2.0.0-rc.2.md) · Перенос между редакциями, память Qt и Ghidra, монитор, DNS и TLS |
| 18.12.2026 | [Перенос 1.2.3 → 2.0.0-rc.1](audits/UPGRADE_1.2.3_TO_2.0.0-rc.1.md) · Защита от потери данных, проверки и исправленные установщики |
| 17.12.2026 | [Переполнения watchdog и случайные имена ловушек](audits/WATCHDOG_2026-12-17.md) · [Сравнение GPU-Z и explorer.exe](native/current/NATIVE_GUI_STAGE7_REPORT.md#проверка-gpu-z-и-explorerexe) |
| 17.12.2026 | [Аудит программы и non-FP пилота](audits/AUDIT_2026-12-17.md) · [Семь исправлений, проверки и границы приёмки](audits/FIXES_2026-12-17.md) |
| 11.12.2026 | [Сбой страницы «О программе»](audits/KNOWN_APPINFO_SUPERVISOR_2026-12-11.md) · [Аудит этапа 3](audits/NATIVE_STAGE3_2026-12-11.md) · [Исследование ESIL](audits/NATIVE_ESIL_2026-12-11.md) |
| 1.2.2 | [Первичный аудит](audits/fable-5-2-audit.md) · [Исправления и ограничения](audits/AUDIT_FIXES_122.md) |

Датированные аудиты фиксируют состояние на момент проверки. Открытые вопросы следует сверять с последующими исправлениями.

## Анализатор и декомпилятор

[Регламент семи этапов](native/current/NATIVE_DEVELOPMENT.md) · [Обзор архитектуры](architecture/NATIVE_ANALYSIS.md) · [Отчёт об итерациях 6.1–6.3](native/current/NATIVE_61_63_REPORT.md)

| Область | Рабочие документы |
|---|---|
| Движки и представление результатов | [Штатный режим](native/current/NATIVE_DECOMPILER.md) · [Модель](native/current/NATIVE_MODEL.md) · [ESIL](native/current/NATIVE_ESIL_2026-12-11.md) |
| C++23 | [План](native/current/NATIVE_CPP_CORE_PLAN.md) · [Первый worker](native/current/NATIVE_CPP_STAGE1.md) · [Оптимизация и IPC](native/current/NATIVE_CPP_OPTIMIZATION.md) · [Наблюдение за декодерами](native/current/NATIVE_DECODER_OBSERVER.md) |
| Этап 6 | [Интеграция](native/current/NATIVE_ENGINE_INTEGRATION.md) · [Вторая итерация](native/current/NATIVE_ENGINE_INTEGRATION_ITERATION2.md) · [Анализ моста](native/current/NATIVE_ENGINE_BRIDGE_RESEARCH.md) |
| Дополнительная итерация этапа 6 | [SDK и план моста](native/current/NATIVE_BRIDGE_SDK_PLAN.md) · [Доказательства сборки](native/reviews/2026-12-14-bridge-sdk-proof.json) · [Протокол non-FP](native/current/NATIVE_NONFP_PILOT_PROTOCOL.md) · [Отчёт](native/current/NATIVE_NONFP_PILOT_REPORT.md) · [Результаты 16 случаев](native/reviews/2026-12-15-nonfp-proof.json) |
| Итерации 6.1–6.3 | [Критерии](native/current/NATIVE_61_63_PROTOCOL.md) · [Четыре искажения, адресная подсказка и наблюдения C++23](native/current/NATIVE_61_63_REPORT.md) · [Хэши и 16 результатов](native/reviews/2026-12-17-nonfp-results.json) |
| Этап 7 на приёмке | [Восстановление Ghidra](native/current/NATIVE_GUI_STAGE7_REPORT.md#восстановление-ghidra) · [Единый листинг .c](native/current/NATIVE_GUI_ACCEPTANCE.md#единый-листинг) · [Проверка экспорта и пробной Ghidra](native/current/NATIVE_GUI_STAGE7_REPORT.md#экспорт-всех-функций) · [Отчёт и сборка от 17 декабря](native/current/NATIVE_GUI_STAGE7_REPORT.md) · [Ручная проверка](native/current/NATIVE_GUI_ACCEPTANCE.md) · [Прежняя сборка](native/current/NATIVE_GUI_STAGE7.md) |

## Архив воспроизводимости

Материалы ниже сохраняют исходные даты, пути, контрольные суммы и статус соответствующей итерации. Действующие указания находятся в начале этого документа.

- [Ранние планы C++](architecture/NATIVE_CPP_CORE_PLAN.md) · [Первый запуск](architecture/NATIVE_CPP_STAGE1.md) · [Оптимизация](architecture/NATIVE_CPP_OPTIMIZATION.md) · [Декодеры](architecture/NATIVE_DECODER_OBSERVER.md)
- [Указатель снимков и результатов](native/README.md) · [Вторая итерация](native/iterations/2026-12-13-iteration2/README.md) · [Мост](native/iterations/2026-12-13-bridge/README.md) · [Тестовый GUI](native/iterations/2026-12-13-gui/README.md)
- [Обзор этапа 7](native/reviews/2026-12-13-stage7.md) · [SDK](native/reviews/2026-12-14-bridge-sdk.md) · [Зафиксированный протокол](native/reviews/2026-12-15-nonfp-protocol.md) · [Пилот](native/reviews/2026-12-15-nonfp-pilot.md)
- Рабочая память на [13 декабря](native/OPENCODE.md), [14 декабря](native/checkpoints/OPENCODE-2026-12-14-sdk.md), [15 декабря](native/checkpoints/OPENCODE-2026-12-15-nonfp.md) и [перед переносом 17 декабря](native/checkpoints/OPENCODE-2026-12-17-pre-reorg.md).
