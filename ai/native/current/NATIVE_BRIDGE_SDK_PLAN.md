# Дополнительная итерация 6: source SDK и план нативного моста

Продолжение после разрешения пользователя: [результат non-FP пилота](NATIVE_NONFP_PILOT_REPORT.md).
Ниже — исторический отчёт SDK; текущий пилот завершён и остановлен на приёмку, этап7 приостановлен.

14.12.2026. Прежняя приёмка ограниченного этапа6 сохраняется. Этап7 приостановлен:
ручная проверка не показала существенного общего улучшения; тестовая GUI-сборка сохранена.
Main `2f1401f` не commit/push; baseline и установленный plugin не заменяются.

## 1. Проверка возможности сборки

Изолированный каталог: `build/native-bridge-20261214`, собственные venv/src/build/prefix.
Выбраны Rizin0.9.1 (`c3a90e9226d977f58f4e9c75f78fa6b07afe13c7`),
rz-ghidra0.9.0 (`999df7b8e78919b75a330b4710acaf8f956f65cc`) и его Ghidra fork
(`3e5d774389b3c4ff1c089ddf822f071c10f548a8`). Это согласованная source-кандидатная
связка, **не доказанный source commit установленного DLL**.
Нужны C++ decompiler/Sleigh, не Java GUI Ghidra. Собираются x86/x64 Sleigh specs;
Cutter и отдельные Sleigh asm/analysis plugins отключены.

Рецепт: `python dev_tools/decompiler/build_native_bridge.py`; продолжение по `--phase configure/compile`.
MSVC/Windows SDK берутся из установленного toolchain, остальные инструменты —
только из локального venv: Meson1.9.1, Ninja1.13.2, CMake3.31.6, pkgconf3.0.7.post0,
PyYAML6.0.3, colorama0.4.6; wheel SHA закреплены в `dev_tools/decompiler/native_bridge_requirements.txt`.
Moving ref Capstone `v5` и tag libmspack `v1.11` заменены полными commit IDs
в двух локальных `.wrap`; алгоритмы Rizin/Ghidra и stale-subproject checks не меняются.
Для локализованного MSVC нужен `PYTHONUTF8=0`; принудительный UTF-8 ломал compiler detection.

**Результат: совместимая связка с SDK собрана.** MSVC14.52.37025 /Windows SDK10.0.26100.0.
Rizin и plugin compile/install завершились exit0; установлены headers, import `.lib`,
CMake/pkg-config metadata и2 Sleigh `.sla` в отдельный prefix.

| Проверка | Фактический результат |
|---|---|
| C++ SDK probe | Compile/link/run exit0; вызваны `rz_core_new/free`, связан export `rz_ghidra_decompile_annotated_code`; обе загруженные DLL проверены внутри нового prefix |
| Декомпиляция PE | x64 `deposit` (memory), `cascade` (calls), x86 `shade`:6 CLI запусков `pdg/pdgx`, все exit0; C непустой, XML валиден, WARNING0 |
| Clean rebuild plugin+Sleigh | Вторая полная сборка plugin в том же пути/toolchain: DLL и обе `.sla` побайтно совпали |
| Защита прежнего состояния | SHA baseline Rizin/DLL, принятого worker и stage7 EXE/ZIP до/после совпали |
| Рецепт/проверки | 3 unit tests: запрет вывода за build-root, immutable revisions, exact wheel hashes; Ruff/diff проверены отдельно |

Новый `core_ghidra.dll` SHA256:
`0a49388d1ea0b900a086287c1b487c85de6cd40c70f0ea0581cbd80b51f69dbf`.
Rizin SHA256:`1a1843c653e01c4182c90c2125bc3262e4cd49c978e1b284f2e2c34a1349aac3`.
Воспроизведение: `python dev_tools/decompiler/build_native_bridge.py`, затем `--phase reproduce`.
Rizin-библиотеки собраны один раз; их второй clean build и byte identity между разными
путями/toolchains не проверялись. Полные исходные pin IDs и команды — в рецепте/build manifest.
Генератор upstream также поменял LF→CRLF в двух command tables Rizin:
проверено побайтное равенство после нормализации переводов строк, логика не менялась.
Это успешная проверка **сборки/SDK**, не улучшения качества декомпиляции.

## 2. Что действительно может передать нынешнее C++23-ядро

| Сведения | Допустимое использование | Чего имеющихся данных недостаточно доказать |
|---|---|---|
| SHA образа, адреса/bytes, storage, ABI, provenance/conflicts | Привязка hints к образу/функции/профилю; проверка и отказ при расхождении | Совпадение SSA IDs между запусками; правильность исходного C по одному consensus |
| Scalar FP input/operation constraints | Проверенные FP storage/class hints; корректировка конфликтующих auto bindings | Полная source arity, varargs, скрытые параметры, signedness всех GPR |
| `constraint-supported` type candidates | Кандидаты с проверкой независимых proof ancestors, не безусловный typelock | Engine-derived candidate не становится независимой истиной. `declared_source_width` сейчас null |
| Entry-SP offsets, access width, intervals | Подтверждённые storage/use ranges при отсутствии overlap; фильтр ошибочных locals | Source local/lifetime; один объект вместо повторно используемого stack slot |
| Memory roots, constant/symbolic offsets | Адресные ограничения и verifier; известный внешний layout отдельно от observed accesses | Pointee/struct layout/extent/alias completeness/constness; список offsets не является готовой структурой |
| Прямые call links и callee contracts | Передача уже обоснованных ABI/prototype/storage до анализа caller | Частичные may-access summaries не являются pure/readonly/noalias; новых exact types через calls ранее получено0 |
| CFG/reachability, machine-to-P-code correspondence | Проверка lifting/границ/изменений; обнаружение противоречий | Переписывание CFG, удаление ветвей или замена indirect target без отдельного доказательства |

Доказательства в коде: `semantic_analysis.cpp:613–646` сохраняет ambiguous/conflict/source-width
unknown; `:548–565` явно отделяет usage от declaration constraint; `:570–610` ограничивает
восстановление ABI FP slots. Поэтому **новый мост сам по себе не создаст отсутствующих типов**.

## 3. Реальные точки расширения и границы API

- `RizinScope::registerFunction` формирует symbols/arguments из `fcn->vars`,
  фиксирует их types, вставляет placeholders и передаёт undefined return.
  `RizinTypeFactory::addRizinStruct` сейчас считает packed offsets/alignment=1:
  этот путь нельзя использовать для guessed layouts.
- Дополнительный проверяемый пробел: в SDK0.9.1 есть `RzTypeStructMember.offset`
  **в bytes**, `RzBaseType.size` **в bits** и `rz_type_db_struct_member_offset`
  (`librz/type/path.c:431–443`), но plugin их не использует для layout.
  Сохранение уже известного полного layout — отдельный небольшой кандидат;
  zero/unset offsets и неизвестный alignment нельзя считать достоверным описанием структуры.
- Ghidra имеет `FuncProto::setParam/setOutput/setModelLock`, symbol use ranges,
  `Override::insertProtoOverride`. Это подходящие механизмы **при корректном контракте**,
  а не готовый импорт нашего constraint graph.
- Встраивание: до `findFunction`/action pipeline в `core_ghidra.cpp:201–232`;
  неизменяемые per-request hints передаются в Architecture/Scope/TypeFactory.
  Callee evidence нужно подать до анализа caller, не переписать его C-header после анализа.
- `setPieces` фиксирует полный prototype; применять его к partial/unknown arity нельзя.
  Есть documented crash guards при overlap/неподходящем storage и input typelock=false.
  Снимать эти guards ради новых подсказок нельзя.

## 4. Предлагаемый план — реализация только после согласования

| Очередь / грубая трудоёмкость | Изменение и проверяемый результат | Основной риск |
|---|---|---|
| 0 /1–2 дня | Зафиксировать независимый corpus и проверить, есть ли в выводе текущего ядра полезный non-FP evidence для реальных ошибок baseline. При отсутствии — stop до согласования новых источников/анализа | Построить большой hint transport, которому нечего достоверно передавать |
| 1 /2–4 инженерных дня | Небольшой versioned hint contract: SHA/profile/address, storage, type candidates, proof IDs, explicit unknown/completeness. Ограничения на размер/число/depth; transaction commit и отказ без engine mutation | Устаревший/неполный/циклический evidence; command injection. Не передавать полный model dump или произвольные команды |
| 2 /2–4 дня | Разделить model lock и arity/type locks; передавать только подтверждённый CC/entry storage. Сначала leaf scalar x86/x64, затем расширение при отдельной проверке | ABI drift, потеря/добавление аргумента, varargs/sret. Нельзя превращать auto-guessed CC в истину |
| 3 /5–10 дней | Typed locals с доказанными use ranges; полный authoritative callee prototype/return через Scope/ProtoOverride до анализа caller; сохранение известного layout вместо packed-подмены. Partial prototypes остаются hints, не полными signatures | Stack reuse/overlap, ошибки return storage/layout, cache/lifetime, потеря argument при callee unlock |
| 4 /5–10+ дней, отдельный go/no-go | Memory/struct hints только для доказанного layout; межпроцедурные summaries — только в пределах доказанных эффектов. CFG сначала verifier-only | False layout/alias/purity меняет смысл C; текущих данных ядра для общей задачи недостаточно |
| Для каждой очереди | Новый строгий verifier под конкретные разрешённые изменения + regression corpus; baseline fallback | Нынешний verifier разрешает только узкий unlock. Отключение его guards не является решением |

Оценки — порядок работ при наличии готового evidence, не обещание сроков.
Новый alias/layout/source-type solver в эти оценки и в текущую итерацию не входит.
Ожидаемая польза: меньше ложных placeholders/ABI-conflicts, корректнее caller/callee return
и storage, меньше неверных stack locals/casts при наличии доказательств. Это потенциально
шире FP, но **существенный общий прирост не обещается**: нужен отдельный proof-of-benefit.
Кандидатный SDK не смешивать с установленными DLL; runtime/ABI/source hashes входят в профиль.
При поставке отдельно проверить LGPL/GPL/Apache notices и обязанность предоставить matching sources.

## 5. Независимая оценка C-псевдокода

Предлагаемые программы/версии: cJSON1.7.19 (`c859b25da029`), LZ4 1.10.0 (`ebb370ca83af`),
xxHash0.8.3 (`e626a72bc232`). CLI/test harness над настоящим кодом: JSON parsing/tree ownership,
compression/decompression buffers, streaming/hash state; функции с loops/branches/structs/calls,
не отбор только scalar FP. Состав и holdout-проект фиксируются **до** настройки нового моста.
MSVC x86/x64 O1/O2 + ограниченная Od-группа; primary binaries stripped/no-PDB.
Source/PDB доступны оценщику, но не planner; версии/флаги/bytes/адреса закрепляются.
Первый объём:8 заранее выбранных функций на проект,96 primary function/build pairs;
ещё24 Od-pairs для диагностики. cJSON/LZ4 — development, xxHash — holdout.
Проверять реальные parsing/printing/ownership, compression/streaming и hash-state
функции, а не только тонкие wrappers. Исчезнувшие/inlined/merged функции учитывать явно.

Три плеча: **A** установленный baseline; **B** новый source engine без hints;
**C** тот же engine с hints. B→C измеряет вклад моста, A→B — смену версии/сборки.
Все функции входят в знаменатель: accepted/abstained/error/incorrect/unknown отдельно.

- Корректность: ABI/arity/return, signedness/extensions, memory bounds/layout/side effects,
  call targets, branch/switch/loop behavior. Differential execution на допустимых source inputs,
  включая error paths, проверяет return и изменённую память; UB-inputs исключаются явно.
  Exact raw C recompilation — только где поддерживается, без ручного «исправления» C;
  compile failures/unsupported helpers считаются отдельно, не исчезают из отчёта.
- Читаемость: слепое парное сравнение одного и того же набора функций, rubric0–4;
  осмысленные expressions/control flow/types, лишние casts/temporaries/opaque operations.
  Counts — вторичные метрики; меньше warnings/goto не доказывает корректность.
- Go/no-go предложение: воспроизводимая польза минимум в двух non-FP семействах
  и двух проектах, без новых подтверждённых semantic/ABI регрессий. Порог значимого
  прироста согласовать до эксперимента; finite tests не доказывают общую эквивалентность.
  Старый98-case corpus остаётся regression, но не единственным acceptance corpus.

Сейчас код моста/ядра не расширялся и новая quality-серия не проводилась.
Smoke запускался с `-NN`, отключённой автозагрузкой сторонних plugins/PDB и явной загрузкой
нового DLL. Новый SDK не подключён к GUI; его production IPC/полная стабильность не приняты.
Полный pytest/ASan не повторялся без изменений приложения/алгоритмов; новые тесты рецепта:3 passed.
Следующий разрешаемый шаг — ограниченный contract/ABI proof-of-benefit, не сразу весь план.
**Вывод:** SDK/совместимая source-сборка больше не являются блокером на этой машине.
Главный риск — недостаточность evidence и его безопасный импорт. Следующий proof-of-benefit
должен показать non-FP пользу (например, callee return/storage или известный layout),
а не повторить только FP/model-lock улучшения.

## Документы и материалы проверки

- [Отчёт](NATIVE_BRIDGE_SDK_PLAN.md)
- [Регламент и статус этапов](NATIVE_DEVELOPMENT.md)
- [Статус GUI-итерации](NATIVE_GUI_STAGE7.md)
- [Доказательства сборки и проверок](../reviews/2026-12-14-bridge-sdk-proof.json)
- Контрольные SHA до сборки (`myav/reports/native/bridge-sdk-20261214/before.json`)
- [Рабочая память main](../../../AI_memory.md)
- Статус тестового worktree (`myav-native-stage7/OPENCODE.md`)
- [Docs-копия отчёта](../../../ai/native/reviews/2026-12-14-bridge-sdk.md)
- [Docs-копия доказательств](../../../ai/native/reviews/2026-12-14-bridge-sdk-proof.json)
- [Docs-индекс](../../../ai/native/README.md)
- [Docs-checkpoint](../../../ai/native/checkpoints/OPENCODE-2026-12-14-sdk.md)
