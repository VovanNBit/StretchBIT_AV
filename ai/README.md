# StretchBIT · указатель документации

Ветка `docs/ai-reference`. Исходники и тесты находятся в `myav`. Номер сборки задаёт `appinfo.VERSION`.

**Начать с [памяти агента](../AI_memory.md), [регламента](WORKFLOW.md) и [карты кода](architecture/PROJECT.md).**
Выбирать [итоговые проверки](WORKFLOW.md#итоговые-проверки) отдельно для приложения, PHP-сервера и документации. Для экспорта IDE см. [инспекции PyCharm](WORKFLOW.md#инспекции-pycharm).

## Программа

| Задача | Материалы |
|---|---|
| Собрать приложение через `python dev_tools/build_release.py` | [Сборка редакций](architecture/PROJECT.md#сборка-редакций) · [Настройка форка и --telemetry](architecture/PROJECT.md#профиль-издателя) · [Зеркало и ключи баз](operations/FEEDS_SIGNING.md) · [SHA256SUMS](architecture/PROJECT.md#выбор-хэшей) |
| Проверить безопасность выпуска и настройки издателя | [Подпись ZIP](architecture/SERVICE.md#подпись-zip) · [Проверка секретов](architecture/PROJECT.md#проверка-секретов) · [Декомпиляция собственного EXE](architecture/PROJECT.md#декомпиляция-собственного-exe) |
| Проверить, какие правила попадут в обе редакции | [Общие и личные исключения](architecture/PROJECT.md#общие-и-личные-исключения) · [Сетевые маячки](architecture/PROJECT.md#сетевые-маячки) |
| Разобрать предупреждение интерфейса, повторяющиеся DEBUG или нативный сбой | [Пороги задержек и фильтрация журнала защиты](architecture/DIAGNOSTICS.md#события-интерфейса-и-журнала-защиты) · [Подписи в панели](operations/DIAGNOSTICS_SERVER.md#подпись-задержки-интерфейса) · [Проверка сборки мусора](architecture/DIAGNOSTICS.md#разбор-сбоев) |
| Разобрать файловое совпадение | [Вердикт, диагностика и независимые признаки YARA](architecture/YARA_POLICY.md#решение-по-файлу) |
| Разобрать сетевое событие | [JA3, подпись и запуск установщика из временной папки](architecture/SECURITY.md#ja3-и-userdir) · [Привязка DNS и TLS, DGA и фильтр событий](architecture/SECURITY.md#эвристика-dga-в-dns-и-tls) |
| Проверить версию драйвера и исправление уязвимости | [LOLDrivers, версии драйверов, сборки Windows и CVE](architecture/PROJECT.md#уязвимые-драйверы) · [Замена прежней базы](architecture/PROJECT.md#переход-на-новый-формат-loldrivers) |
| Найти настройки, смену темы, просмотр кода, свойства процесса и «Поддержать автора» | [Интерфейс вкладок](architecture/PROJECT.md#интерфейс-вкладок) |
| Проверить действия с пропавшими файлами, оценки расширений и запуск мастера Windows | [Журнал и инструменты защиты](architecture/PROJECT.md#журнал-и-инструменты-защиты) |
| Найти настройки обычного GUI, dev_gui, Test и Release | [Профили конфигурации](architecture/PROJECT.md#профили-конфигурации) |
| Найти скрипт после переноса из `tools/` | [Структура dev_tools и команды](architecture/PROJECT.md#инструменты-разработки) |
| Проверить код StretchBIT через `python dev_tools/check.py` | [Итоговые проверки](WORKFLOW.md#итоговые-проверки) · [Окружение, группы тестов и пропуски](WORKFLOW.md#проверки-в-виртуальном-окружении-и-чистом-клоне) · [Очистка временных файлов](WORKFLOW.md#временные-папки-проверок) |
| Запустить GUI и ядро из IDE без сборки | [dev_tools/dev_gui.py, UAC и проверка канала](architecture/SERVICE.md#запуск-из-ide-с-локальным-ядром) |
| Понять границы GUI и службы | [Архитектура службы](architecture/SERVICE.md) · [Подготовка ZIP и замеры](architecture/SERVICE.md#подготовка-zip-и-замеры) · [Оформление мастеров](architecture/SERVICE.md#оформление-мастеров) · [Установка, восстановление и удаление ZIP](architecture/SERVICE.md#повторная-настройка-zip) · [Удаление ZIP через Windows](architecture/SERVICE.md#удаление-zip-через-параметры-windows) · [Конфликт ZIP и Installer](architecture/SERVICE.md#конфликт-zip-и-installer) · [Потеря связи с ядром ZIP](architecture/SERVICE.md#если-ядро-zip-не-подключено) · [Остановка защиты и потери ETW](architecture/SERVICE.md#остановка-защиты-и-потери-etw) · [Модель доступа](architecture/SECURITY.md) · [Разрешения инструментов](architecture/TOOL_PERMISSIONS.md) |
| Открыть «Автозапуск» или «Драйверы» при недоступном ядре | [Резервный запуск через UAC для установщика и ZIP](architecture/TOOL_PERMISSIONS.md#резервный-запуск-инструмента) |
| Выбрать общий срок доступа, создать, сменить или снять пароль | [Пароль, UAC, срок доступа и подтверждение выхода](architecture/SECURITY.md#пароль-администратора-программы) |
| Проверить обновление профиля и подтверждение через другого администратора | [Восстановление JSON и поведение после UAC](architecture/SECURITY.md#обновление-профиля-и-запрос-прав) |
| Сравнить оценку ядра и действующий вердикт | [Две очереди YARA, память, поведение, подписи и результаты тестов](audits/THREAT_RISK_SHADOW.md) |
| Проверить правила и обновление баз | [Частичное обновление](operations/FEEDS_SIGNING.md#частичное-обновление) · [Политика YARA](architecture/YARA_POLICY.md) · [Подпись баз](operations/FEEDS_SIGNING.md) |
| Проверить лимиты сводок и очередь | [Отбор событий и размер ZIP](architecture/DIAGNOSTICS.md#лимиты-сетевых-сводок) · [Лимиты API и перенос PHP](operations/DIAGNOSTICS_SERVER.md#лимиты-сетевых-отчётов) |
| Настроить панель разработчика и подключение к MariaDB | [Интерфейс, скриншоты и комплект deploy](operations/DIAGNOSTICS_SERVER.md#обновление-интерфейса-панели) · [Сводки v3 и перенос PHP](operations/DIAGNOSTICS_SERVER.md#сводки-третьей-версии) · [Миграция v2](operations/DIAGNOSTICS_SERVER.md#сводки-второй-версии) · [Очистка и скачивание](operations/DIAGNOSTICS_SERVER.md#очистка-и-скачивание-отчётов) · [Проверка очистки](operations/DIAGNOSTICS_SERVER.md#проверка-очистки-на-хостинге) · [Приёмка rc.5](operations/DIAGNOSTICS_SERVER.md#приёмка-rc5) · [Закрытый вход](operations/DIAGNOSTICS_SERVER.md#закрытый-вход-в-панель) · [Сессия и стили](operations/DIAGNOSTICS_SERVER.md#сессия-и-стили-после-входа-по-ключу) · [Проверка MariaDB](operations/DIAGNOSTICS_SERVER.md#проверка-mariadb-через-панель) · [Результаты загрузки](operations/DIAGNOSTICS_SERVER.md#приём-четырёх-отчётов-на-хостинге) · [Обновление через SFTP и коды ошибок](operations/DIAGNOSTICS_SERVER.md#обновление-через-sftp) · [Подписанные запросы и перенос API](operations/DIAGNOSTICS_SERVER.md#обновление-проверки-клиента) · [Проверка подписей и блокировок на домене](operations/DIAGNOSTICS_SERVER.md#проверка-api-на-хостинге) |
| Проверить согласия, состав сводки и автоматическую отправку | [Журналы и диагностика событий](architecture/DIAGNOSTICS.md#диагностика-событий) · [Выбор при установке](architecture/DIAGNOSTICS.md#сетевая-сборка) · [Расписание и кнопка Test](architecture/DIAGNOSTICS.md#расписание-и-ручная-отправка) · [Документы сборки](architecture/PROJECT.md#профиль-издателя) · [Лицензия](https://github.com/VovanNBit/StretchBIT_AV/blob/main/LICENSE) |
| Посмотреть очередь идей и варианты источников | [Будущие реализации](../AI_memory.md#будущие-реализации) · [Репутация по SHA-256](architecture/REPUTATION.md) · [Расширения браузеров](architecture/REPUTATION.md#репутация-расширений-браузеров) |
| Обновить документы или разобраться в рабочих копиях | [Ветки, каталоги и публикация](operations/DOCUMENTATION_BRANCH.md) |

## Декомпилятор

Этапы 1–7 закрыты. [Устройство и ограничения](native/README.md) · [NativeAOT в rc.5](native/README.md#net-nativeaot-в-rc5) · [Сборка и ручная проверка](native/BUILD.md) · [Результаты по этапам, замеры и архив](native/RESULTS.md) · [Память при чтении файлов стенда](native/RESULTS.md#чтение-файлов-стенда)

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
