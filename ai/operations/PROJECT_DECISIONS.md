# Сохранённые решения проекта

13.12.2026, main `7fe5685` + незакоммиченное рабочее дерево.
Конспект существенных решений из прежнего OPENCODE.md, а не новый список задач.
Промежуточные shell IDs, повторные списки тестов и устаревшие состояния «выполняется»
не переносились. Более поздние решения заменяют ранние, а не действуют вместе с ними.

Действующие [регламент](../WORKFLOW.md) и [правила ведения документов](DOCUMENTATION_BRANCH.md) обновлены 17.12.2026.

## Где сохранена профильная история

- Native baseline/модель: [NATIVE_ANALYSIS](../architecture/NATIVE_ANALYSIS.md),
  [исходный аудит модели](../audits/NATIVE_STAGE3_2026-12-11.md).
- C++ план/replay/оптимизация/Observer: отдельные документы в `ai/architecture/`.
  Исходные числа и ограничения — в [рабочих документах](../README.md),
  не переписывать исторический непройденный gate после принятия оптимизации.
- MOVDQU/F3: [ESIL](../audits/NATIVE_ESIL_2026-12-11.md); AboutPage:
  [устранённый SUPERVISOR defect](../audits/KNOWN_APPINFO_SUPERVISOR_2026-12-11.md).
  Удалённые персональные сведения не возвращать ради совместимости.
- Security/права: [модель доступа](../architecture/SECURITY.md) и [разрешения инструментов](../architecture/TOOL_PERMISSIONS.md),
  [исправления аудита](../audits/AUDIT_FIXES_122.md). Старый аудит — история,
  не автоматически список текущих открытых ошибок.
- Приватность/EULA: [DIAGNOSTICS](../architecture/DIAGNOSTICS.md),
  main `docs/PRIVACY.txt`, `EULA.txt`. Подпись баз:
  [FEEDS_SIGNING](FEEDS_SIGNING.md). YARA: [политика](../architecture/YARA_POLICY.md).
- Новые семь native-этапов, режим проверок, инвентаризация/кандидаты очистки
  и граф Python-эталона: [регламент](../native/current/NATIVE_DEVELOPMENT.md).
  Имена старых отчётов не являются дополнительными основными этапами.
- Этап5 принят, full pytest1411/ASan137 прошли; ограничения не заменять guesses.
  Этап6 разрешён только opt-in: реальные C/SSA изменения средствами Rizin/rz-ghidra,
  C++ planner/verifier и Python transport, baseline/default неизменны.
  Смена только C header без real input binding отвергается.
- Разрешены NATIVE sync/backup OPENCODE и commit/push только docs/ai-reference.
  Main и посторонние старые audits не stage/commit/push.
- Этап6 принят пользователем и закрыт в достигнутом объёме. Итерация2:
  floating-return filter не обязателен при сохранении точного engine return
  contract; memory/address observations — guard, не guessed pointee/layout.
  Leaf сохраняется после потери argument в blind callee-unlock пробе.
  x86 ABI drift (`cdecl`→`stdcall`) запрещает автоматическое применение.
- Source bridge audit: model-lock можно отделить от input/arity locks,
  но unconditional locking auto CC и setPieces(partial prototype) запрещены.
  Нужны matching plugin build и per-function evidence API; engine целиком
  переписывать не нужно. Непроверенный plugin patch не поставляется.
  V3 verifier использует строгий bounded bit-vector DAG; opaque/PHI/cycles
  не приравниваются только по совпавшим IDs.
- Этап7 разрешён в отдельной test/native-stage7: selector default baseline,
  fallback, SHA/mode-aware text cache, cancellable owned native processes,
  экспорт/навигация и тестовая frozen сборка. Main GUI не менять и не commit/push.
  Не использовать installed-state merges, installer/службы/реальные сканы
  для подготовки сборки. После подготовки остановиться на ручную приёмку;
  этап7 автоматически не закрывать. Новых engine features без практической причины нет.

## Контракты, которые нельзя потерять при рефакторинге

- Установка — admin, GUI/HKCU/AppData/VPN-профили/DPAPI — исходный пользователь.
  Общий runas GUI не возвращать. Автозапуск per-SID — LeastPrivilege.
  ZIP/защищённый перенос и служба — только согласованные фиксированные маршруты;
  legacy SYSTEM-window/неподписанный undo остаются fail-closed.
- Диагностика, USB repair/vaccination, управление разрешёнными чужими процессами
  и process.story после настройки backend не требуют повторного UAC.
  При NeedAdmin от старого ядра — несовместимая версия, не UAC fallback.
  Handles/owner SID/PID birth-time/reparse/лимиты/PPL/critical-process guards сохранены.
- Общий пароль проверяет backend: salted scrypt + user-scope DPAPI SYSTEM, не
  LocalMachine; повреждение не включает default. Grants привязаны к клиенту,
  300 секунд без автопродления. Общий пароль не означает общие личные данные.
- Default пароль не выдаёт grants: остаётся scoped UAC. VSS/загрузочные драйверы/
  защищённые откаты — пароль ядра; машинные политики браузера без пароля/UAC.
  Текущая матрица endpoint-прав — в TOOL_PERMISSIONS, не в старых заметках.
- Смена/сброс требуют свежий текущий пароль; verify не выдаёт grants.
  Recovery-код: secrets/CSPRNG, формат XXXX-XX-XXX-X, регистр значим, хранится
  только verifier под DPAPI. Однократный reset атомарно отзывает grants/код;
  обычная смена сохраняет код. Показ первого кода с реальным 7-секундным запретом
  закрытия; «Не помните пароль» не показывается в двух окнах смены.
- UI-разблокировка — одна конкретная scope на 5 минут, не широкие категории.
  Уже открытое окно не закрывается по TTL; новое открытие после TTL требует допуск.
- Не удалять fail-closed отказы, интерфейсные no-op `_NullGuard.stop/reload_trust`,
  `RemoteStealer.reload_trust`, callback/Qt overrides, регистрационные импорты
  `ui.handlers`/undo/autoruns/analyzer.fileops и ссылки, удерживающие Qt-объекты.
  Для замены нужен анализ динамических потребителей и отдельное согласование.
- Массовые проверки — `scanner.pool.check_files`, результаты GUI пачками.
  Параметры PowerShell — через окружение. Имена виджетов `.ui` не менять вслепую;
  wheel guard и недёргающий журнал защиты сохранять.
- Изменяющие систему обратимые действия — журнал с undo; необратимые операции
  не маскировать фиктивным откатом. Тестовые данные не заменяют пользовательские.
- Автокарантин — только подтверждённая сильная находка/вредоносный hash.
  Утилита/уязвимый драйвер/слабая YARA/непроверенная подпись сами по себе не основание.
  Upstream community rules не переписывать; собственная политика — overrides.

## Изменения 25–28.11 и ограничения

- Самодетект YARA собственных журналов прекращён независимыми запретами backend/
  quarantine; SID владельца обязателен. Own GUI/backend/workers проверяются по
  удостоверенным peers/PID birth, не общим исключением python.exe.
- Event-monitor: согласованный debounce400мс, bounded small2/large1 от8МиБ,
  один signature snapshot; changing-file retry1–5с без промежуточного кэша.
  После неудачного автокарантина пауза15с только для этого пути, MAX_TRIES сохранён.
- Minifilter только audit-only исходники/ABI: без enforcement, INF, подписи,
  загрузки или auto-connect. Не был собран WDK/проверен Verifier; следующая проверка
  только после подготовки WDK/VM. Это не готовая защита.
- Process palette: отдельный unknown #87EBC8, контраст текста ≥4.5:1;
  визуальные категории не меняют классификацию угроз.
- ThreatFox URL не поднимается до domain IOC; shared-service telegram.me/dog
  не означает доверия всем URL. DNS attribution хранит FILETIME/identity snapshot,
  не подменяет exited/reused PID. DNS cache без PID не является новым запросом.
- Dev venv redirector: сравнивать kernel image Python, не только sys.executable;
  dev pipe зависит от project root/edition, GUI требует STRETCHBIT_SERVICE_DEV=1.
  Console backend admin, не SYSTEM; frozen-проверки/approvals не обходить.
- Native GC access violation 28.11 не локализован. KeyboardInterrupt от IDE — INFO,
  не доказательство отсутствия native fault. System commit exhaustion/JVM OOM
  наблюдались, но утечка именно StretchBIT не доказана.
- Собственные восстановленные журналы лежат в `reports/recovered-logs/` с
  recovery-manifest-20261128-040259.json: копии, оригиналы/карантин не изменялись.
  Они не относятся к native cleanup. Присланные архивы — в `user_reports/`,
  обрабатывать ограниченным `tools/import_reports.py`.
- Реальные installed SYSTEM DPAPI/UAC другой учётной записи/драйверы/USB/VPN/
  crash и multi-user acceptance не заменяются mock/temp pytest.

## Отложенные идеи — не разрешение начать

Решение от 18.12.2026. Сначала направления 1, 2 и 3, затем 4 и 5. Для восстановления пароля уже используется одноразовый код. При просьбе «наши идеи» сначала перечислять этот список, затем отдельные новые.

По идее 1 согласована и реализована [локальная параллельная оценка](../audits/THREAT_RISK_SHADOW.md).
Цель — объединить локальные признаки и завершать оценку с учётом репутации.
Подключение сторонних источников, подбор весов на размеченных данных и переход
к решениям по баллам требуют отдельных решений.

1. Ручная SHA-256 репутация MetaDefender/OpenTIP/ReversingLabs/ANY.RUN/
   Hybrid Analysis/MalwareBazaar: исследовать OEM-лицензии, квоты и ключи.
   Lookup прозрачен, отправка самого файла требует отдельного согласия;
   unknown не safe, сервисы могут иметь общие источники. VirusTotal API удалён,
   не возвращать без нового решения.
2. Локальная PE ML (LightGBM/XGBoost) как дополнительный сигнал, не автокарантин.
3. GPU только после измерения bottleneck, CPU остаётся основным вариантом;
   предфильтр не должен терять совпадения.
4. Legacy Windows/x86 после VM пользователя; ARM/Server позже. Не обещать поддержку
   по одному запуску GUI.
5. Несколько Windows-сеансов с общим backend и раздельными личными данными —
   исследование, не завершённая функция.

Принимающего сервера диагностики нет: не включать передачу одним флагом.
Нужны endpoint, реализация, правила хранения и новое согласование/EULA.
Старый план автоматической отправки не отменяет этот запрет.

## Поставка и коммуникация

Автор публично VovanNBit, авторский код MIT; оригинал лицензии приоритетнее перевода,
лицензии сторонних компонентов проверяются отдельно. Не возвращать личное имя/контакт.
Release notes — только видимые изменения релиза, не test-only UI/feedback;
разделы «Исправлено», «Изменено», «Добавлено», SHA-256 из release/SHA256SUMS,
без test-редакции; installer и ZIP не объявлять функционально одинаковыми.
Предлагаемые commit messages: версия + заголовок, пункты изменений, затем
проведённые тесты/Ruff; ASCII-пунктуация, <<...>> вместо кавычек.
Ограничения проверок сообщать отдельно, не выдавать несколько целевых запусков
за один полный. Main-коммиты/push — только по явному запросу.
