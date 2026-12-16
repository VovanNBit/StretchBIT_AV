# План собственного C++-ядра native-анализа после этапов 1–3

Дата: **11.12.2026**. Статус: **исследовано/предложено, НЕ реализовано**.
Подробный основной документ [NATIVE_CPP_CORE_PLAN.md](../native/current/NATIVE_CPP_CORE_PLAN.md).
Он, как и часть этапов 1–3, пока находится в незакоммиченном рабочем дереве
`myav` поверх HEAD `7fe5685`. В этой ветке нет исходников приложения.

Последующее решение пользователя: план одобрен, основной стандарт **C++23**,
разрешён первый replay-этап C1–C2. Текущая реализация вынесена в
[NATIVE_CPP_STAGE1](NATIVE_CPP_STAGE1.md). Описанная ниже первоначальная
рекомендация C++20 историческая; direct librz/rz-ghidra по-прежнему не внедрены.

Предварительное отдельное [исправление AboutPage](../audits/KNOWN_APPINFO_SUPERVISOR_2026-12-11.md)
завершено: полный pytest **1204 passed, 2 skipped**; Ruff/diff прошли.
Его документационный коммит — `b1fe510`, отдельно от этого плана.
Модель, декомпилятор и baseline не менялись.

## 1. Архитектурное решение на согласование

- **C++20** — обязательный минимум первой версии; C++23 — дополнительный профиль
  с feature checks, без обязательных modules/`std::expected`.
- Собственное ядро хранит факты/IR, сопоставляет данные, выполняет будущие
  семантические, стековые, межпроцедурные и типовые passes.
- librz/rz-ghidra остаются поставщиками данных/декомпиляции, Zydis/Capstone —
  декодерами. Не переписывать сразу lifter/SLEIGH/Ghidra optimizer/C renderer.
- Python сохраняет GUI, управление заданиями и процессами, отображение и
  пользовательский экспорт. C++-legacy export — только диагностическая модель
  для сравнительных тестов, не замена Python-экспорта.
- Отдельный **непривилегированный `analysis-worker.exe`**, не pybind11 в GUI/службе.
  Не смешивать с SYSTEM-backend `service/` или существующим C++17 `scanner._native`.
- Никакого UAC, driver/service API, process-memory scanning, VPN/DPAPI/карантина.
  EXE/DLL анализируются как данные, никогда не исполняются через `LoadLibrary`.

```text
Python GUI / supervisor / представление / экспорт
       | ограниченный типизированный IPC
       v
C++ worker: engine adapters → owned snapshots → FactStore → C++ passes

Отдельно сохраняется прежний Rizin-процесс standard baseline.
```

Сначала перенести язык при прежних JSON/XML входах, **потом** менять способ
получения данных. Не смешивать переход с исправлением ESIL/типов/layout.

## 2. Сохранённые результаты и контракт

Этап 1: `rizin-standard-v1`, `aa/aaa → pdg`, полная диагностика/лимиты/кэш.
Этап 2: corpus, готовые DLL/PDB, tool/source hashes и raw transcript.
Этап 3: Python `native-observation-v1` как **эталон**, не удалять/не перенаправлять
его импорты на C++. Снимки рабочего дерева важнее одного Git HEAD.

Контроль: 144 функции / 12 сессий, 67 216 фактов, 1 772 наблюдения инструкций,
1 942 P-code-операции, 5 282 соответствия; 194 расхождения, 2 ambiguous blocks,
132 unknown claims. Это golden compatibility, не семантический oracle.
Точность типов/CFG/границ остаётся `null`.

| Python | Предлагаемый C++-компонент |
|---|---|
| `native_model.py` | FactStore / Entity / Claim / Evidence / RevisionStore / validator |
| `native_normalize.py` | ReplayImporter → RizinSnapshotImporter |
| `native_pcode.py` | PdgxReplayImporter → GhidraSnapshotImporter |
| `native_correlate.py` | CorrelationPass / ConstraintChecks, позже индексированные |
| `bench/native_observe.py` | Остаётся Python reference/orchestration |

Предлагаемые исходники: `native/analysis/{model,adapters,passes,ipc,worker,tests}`,
отдельный CMake; сейчас такие компоненты не создавались.

Сохранить ID/provenance/basis/qualitative confidence/историю и все конфликты.
Не вводить implicit carry-forward. Различать missing/null/unknown/empty.
RzIL/ESIL/optimized P-code SSA раздельны; `empty` не NOP.
Byte ranges Rizin, instruction-address ranges Ghidra и symbol usepoints —
разные типы, не доказанные lifetimes.

Внутри — typed handles, interning/arenas/PMR и индексы, без JSON round-trip
для каждого факта. Публичные ID не зависят от pointer/handle/hash-map order.
Snapshot полностью владеет данными после уничтожения engine objects.

Канонизацию повторить по Python **побайтно**, не заменить на произвольный
«canonical JSON»/RFC 8785. Golden tests: Unicode/surrogates, floats/`-0.0`,
bool vs integer, uint64/signed stack/large JSON integers, escaping и sort.
Не использовать double для адресов; проверять арифметическое переполнение.
Улучшения якорей/схемы отдельно версионировать.

## 3. Что установлено по нативным API

### librz 0.9.1

Commit `c3a90e9226d977f58f4e9c75f78fa6b07afe13c7`.
Доступны `RzAnalysisFunction`, blocks/variables/types/xrefs,
`rz_analysis_op`/`rz_core_analysis_op`, `RzAnalysisOp::il_op`.
В 0.9.1 `opex` — **`RzStructuredData*`**, обход через
`rz_structured_data_iterate` без JSON. RzIL можно копировать visitor по op tags.

Для эквивалента `afij/afbj/aoj/afvlj/afsj/afxj` проверить логику printer:
size/realsize, masks/hints/disassembly, derived prototype и CC не подменять
«похожим» getter. `aa/aaa` вызывают `rz_core_perform_auto_analysis`
с SIMPLE/DEEP; один `rz_core_analysis_all` не объявлять эквивалентом.
Внутренние фиксированные `aa/aaa` временно допустимы; arbitrary command IPC — нет.

На каждую функцию составить ownership-таблицу (`RZ_OWN/RZ_BORROW`, refs, list/vector,
`rz_analysis_op_fini`, library-specific release). Нельзя хранить borrowed pointers
в модели. Для несовместимого с C++ заголовка — узкий C-wrapper, не ручной layout.

### rz-ghidra: ключевой риск

Тег v0.9.0: `999df7b8e78919b75a330b4710acaf8f956f65cc`.
Ghidra-submodule: `3e5d774389b3c4ff1c089ddf822f071c10f548a8`.

Публичный API `rz_ghidra_decompile_annotated_code` возвращает аннотированный C,
**не полный SSA**. `Decompile()` static, `RizinArchitecture` локален,
`Funcdata*` недействителен после вызова. API сам использует markup + `ParseCodeXML`:
одного подключения DLL недостаточно для устранения XML.

Есть global recursive mutex, init/refcount/SLEIGH state. Нельзя обещать
параллельные independent decompilers в потоках. Нужна штатная plugin/config init;
внутренний init не считать публичным SDK. Ошибка может возвращаться текстом
в `RzAnnotatedCode`; non-empty code не означает успех.
SLEIGH `PcodeEmit` даёт raw instruction P-code, не optimized SSA из `pdgx`.

Предпочтительно **позднее**, отдельно от baseline: source bridge в candidate
rz-ghidra, read-only visitor в фазе `func->encode` после action pipeline.
Скопировать blocks/operations/def-use/high variables/symbols/types/prototype/
jump tables/warnings, пока Funcdata/architecture/lock живы.
Подтверждённые методы: `Funcdata::getBasicBlocks`, `BlockBasic::beginOp/endOp`,
`Varnode::getDef/getHigh`, `getFuncProto`; `getInRevIndex` — outgoing slot
предшественника, не флаг разворота.

Граница bridge: versioned C interface, opaque handle, struct size, fixed-width
fields, capabilities и release; не STL/exceptions/Ghidra pointers.
Host pointers только в локальных resolution tables; space/op references —
содержательные. Это проектируемый API, не существующие exports.
Отдельный typed annotation emitter для отказа от markup требует ещё одной
проверки UTF-8 byte spans/текста. Пока он не готов, честный режим `hybrid`:
`RzAnnotatedCode` + `pdgx`, остаточный XML измеряется.

### Zydis / Capstone

Zydis: `ZydisDecoderInit/DecodeFull/GetVersion`, полные operands и prefix roles.
Rizin wrap указывает **4.1.0**, но фактическую patch/build версию статически
встроенного Zydis из DLL это не доказывает.
Capstone: `cs_open`, DETAIL ON, `cs_malloc/disasm_iter/regs_access/free/close`,
SKIPDATA OFF, проверка diet/reduce capabilities.
Локально Python Capstone 5.0.7 при `requirements.txt ~=5.0.9`;
ничего не обновлять молча, выбрать одинаковый pin перед опытом.

Сравнивать bytes/mode/VA, length, operand widths/access, register slices,
signed immediates/PC-relative targets/prefix roles, не assembler strings.
Разные длины — boundary divergence, не повод сместить сравнение без правила.
Rizin уже использует Zydis: это не три независимых голоса.
Две MOVDQU/mandatory F3 из ESIL-аудита — отдельные регрессии, не patch baseline.

### Реальный runtime bundle

PE read-only проверка: DLL x64; worker x64 может анализировать x86 и x64 цели.
В `tools/bin/rizin` **0 headers / 0 import libs**. Это не готовый SDK.
В `core_ghidra.dll` 5 exports, среди них annotated API, но не SSA visitor.
`rz_arch-0.9.dll` не экспортирует `Zydis*`.
Нужны соответствующие headers/generated config/import libs или собственная
candidate-сборка; import-lib generation не решает ABI layout.

SHA-256:

- `rz_core-0.9.dll`: `3ac2600add4070845574b1822ae3a9be7fb4f462953818e117e3b7115261e536`.
- `rz_arch-0.9.dll`: `93847c289e420a9d91463663a6c5745daa5b5d60234b090636b95463e8e5ece4`.
- `core_ghidra.dll`: `98abf3213feb7105cee733da539ade180406fdc36736caa293e06b8724f823e2`.

## 4. Процесс, IPC и security contract

Private inherited pipes с точным handle allowlist; без shell/TCP/system service.
Handshake проверяет protocol/schema/build/tool hashes/features/budgets.
Только typed jobs и pages результата: без eval/Rizin command strings/plugins.
Length-prefixed frames, request IDs, deadline/sequence/final markers.
Control JSON допустим, граф chunked binary (кандидат: ограниченный CBOR);
codec — отдельный ADR, не hash-канонизация.

Сохранить startup 20 с / command 30 с / analysis 120 с / response-frame 16 МиБ /
stderr 4 МиБ. Добавить session/queue/total-output budgets и backpressure.
Replay сохраняет 16 МиБ/artifact, depth128, JSON300k/XML150k/entities150k;
native обход тоже имеет node/fact/history/string/IR limits.

Job Object: kill-on-close, hard memory/CPU/process quotas, suspended launch →
assign → resume. Кооперативная отмена собственных passes, kill **своего**
worker/job при зависании библиотек. Не TerminateThread, не reuse после протокольной
ошибки/AV. Проверить вложенные Jobs; при отказе назначения не запускать без лимитов.
Один engine context последователен, pool ограничен общим commit.
Предварительный кандидат: 512 МиБ soft/1 ГиБ hard, 1 worker, pool≤2 ГиБ;
это проектные числа для калибровки, не замеры/изменения baseline.

Явные complete/partial/timeout/cancelled/resource-limit/engine-error/crash/protocol-error.
Stderr читается непрерывно, cumulative diagnostics не приписываются одной функции.

Job Object не убирает привилегии и не является sandbox/network blocker.
Исходный ordinary user, read-only input/TOCTOU/hash checks, безопасный DLL search,
fixed bundle allowlist, без user rizinrc/network/PDB autoload/user plugins.
Если GUI повышен, нужен проверенный unelevated launch в исходном контексте
либо отказ от candidate, не наследование admin и не другой UAC-пользователь.
Restricted token/low integrity/AppContainer — отдельный совместимый security spike.
Не передавать произвольные URI универсальному Rizin I/O.

## 5. Сборка и лицензии

Собственный CMake/C++20, MSVC x64 Release и отдельный sanitizer profile.
librz — Meson/Ninja; rz-ghidra — CMake/C++20/Ghidra/specs/pugixml/zlib.
Qt/Cutter GUI/Java runtime для worker не нужны.
Доступный MSVC19.51 не доказывает готовность Windows SDK/full build.
Закрепить commits/submodules/generated configs/specs/CRT/toolchain/flags;
подготовленные offline dependencies, без latest/autoinstall.

Rizin C API быстро меняется (это отмечает rz-ghidra README). Закреплять пару
версий, bridge строить тем же C++ ABI/toolset/CRT/iterator-debug режимом.
Не смешивать Debug/Release CRT и allocator ownership. Нет STL через DLL.
Candidate bundle/cache отдельно от baseline: input/profile/schema/engine/spec/
implementation/pass IDs. Clean-machine smoke, rollback и SBOM до выпуска.

Проверенные лицензии: собственный код MIT; изученные librz API LGPL-3.0-only;
rz-ghidra LGPL-3.0-or-later; Ghidra Apache-2.0; Zydis MIT;
Capstone BSD-3-Clause + отдельный LLVM UIUC/NCSA license.
Аудит Zycore/pugixml/zlib/generated/spec data/transitive обязателен.

**Не объявлять весь bundle LGPL-only:** Rizin 0.9.1 имеет `use_gpl=true` по
умолчанию и включает GPL plugins; флаги текущей поставки пока неизвестны.
Нужен file/link-level аудит статических объектов. LGPL-only пересборка —
отдельное изменение комплекта/парный опыт, не незаметная замена baseline.
Shared linking предпочтителен, но нужны notices/source modifications/замена
совместимой библиотеки; static — application objects/relink policy.
EULA не должна запрещать отладку модификаций LGPL-библиотеки.
MIT проекта и граница IPC автоматически эти обязательства не снимают.
Не ослаблять SYSTEM security ради relink; worker модифицируется отдельно.
Это техническое исследование, не юридическое заключение; release блокируется
до подтверждения состава лицензий, source/NOTICE/build recipe/EULA compatibility.

## 6. Проверки и измерения

1. **Replay parity:** тот же transcript → Python/C++. Exact v1 IDs/claims/basis/
   issues/unknown/history/digest, полная матрица и synthetic suite.
   Совпадение одних счётчиков недостаточно.
   Сохранять provenance; human parser messages входят в часть v1 hash:
   совместимый formatter или явное несовпадение, не вычёркивание поля.
2. **Collector parity:** text/native snapshots той же фазы, field inventory/
   units/annotations/warnings/status. Учесть side effects printers.
   Новое API evidence не притворяется raw pdgx; нужен versioned native extension
   и явная compatibility projection общих фактов. Не обещать равные v1/v2 hashes.
3. **Baseline regression:** прежние measure/compare, ошибки ESIL не скрываются.
   Параллельно независимые type/CFG/boundary/semantic evaluators; пока accuracy null.
4. **Robustness:** renumbering/heap constants/real constants/order/duplicates/
   history/missing channels/malformed/partial/Unicode/switch/edges,
   IPC timeout/EOF/overflow/cancel/crash, fuzz/property tests и sanitizer.

Производительность **ещё не измерена**: C++-прототип отсутствует.
Пары: Python↔C++ replay; C++ replay↔native/hybrid; standard↔candidate end-to-end.
По фазам: startup/I/O/parse/model/correlate/validate/hash/IPC/export.
Wall monotonic и user/kernel CPU; facts/s, IR ops/s, allocations/bytes.
Windows peak working set и private commit, Job aggregate memory;
Python tracemalloc не равен полной памяти, RSS sum удваивает shared pages.
Учитывать Python supervisor/reference и Rizin/worker, не только «C++ против heap».

Одинаковые inputs/tools/specs/config/budgets/threads/Release flags/hardware.
Cold/warm/file/engine/app cache различать. 3 warm-ups, ≥20 paired AB/BA,
median/p95/разброс/raw logs; failed trials не удалять.
Крупные доверенные корпуса отдельно, samples не исполнять.
Предлагаемый gate: exact correctness; end-to-end median/private peak не хуже
>10% без отдельно принятой причины. Это критерий, не полученный результат.
Не обещать 2×: выигрыш ограничен долей Python-нормализации в общей работе Ghidra.

## 7. Последующие C++ passes и этапы

Immutable snapshots → derived revision, prerequisites/invalidation, fixed-point/
operation/time/memory budgets и отчёт incomplete.
Bitvector/flags/endian/memory/exception semantics; raw P-code и optimized SSA
отдельно, unknown FP/SIMD без угадывания.
Stack abstract interpretation (entry-SP/frame/call-SP/shadow space/alloca/join/
widening), callgraph SCC summaries/recursion/indirect calls, conservative type
constraints/ABI/alignment/padding/alias uncertainty.
Python выбирает задание, не выполняет тяжёлый графовый алгоритм.
Сначала observation-only; feedback в движок и enhanced GUI — позднее отдельно.

| Этап | Gate |
|---|---|
| C0 — сейчас | UI fix + исследование + приёмка плана; C++ не реализован |
| C1 | Contract freeze, C++20 worker/FactStore/hash/IPC без движков |
| C2 | Все replay adapters/correlate, exact Python parity + perf/memory отчёт |
| C3 | Нативные независимые Zydis/Capstone observers, без правки baseline |
| C4 | Direct librz collector, hybrid rz-ghidra, ownership/ABI/field parity |
| C5 | Отдельный SSA bridge, затем annotation emitter, lossless snapshots |
| C6 | Независимые оценщики и C++ stack/type/interprocedural observation |
| C7 | Отдельно принятый enhanced GUI, legal/SBOM/clean-machine gates |

Первый implementation scope на согласование — **C1–C2**, не вся миграция разом.
Сроки до build/ABI probes ненадёжны. Python reference не удалять; не подменять
standard/ошибку candidate незаметным fallback с тем же ярлыком.

## Первичные источники (проверены 11.12.2026)

- [Rizin core API](https://github.com/rizinorg/rizin/blob/v0.9.1/librz/include/rz_core.h),
  [analysis](https://github.com/rizinorg/rizin/blob/v0.9.1/librz/include/rz_analysis.h),
  [structured operands](https://github.com/rizinorg/rizin/blob/v0.9.1/librz/include/rz_util/rz_structured_data.h),
  [aa/aaa printers](https://github.com/rizinorg/rizin/blob/v0.9.1/librz/core/cmd/cmd_analysis.c).
- [rz-ghidra public API](https://github.com/rizinorg/rz-ghidra/blob/v0.9.0/src/rz_ghidra.h),
  [implementation/mutex/XML/errors](https://github.com/rizinorg/rz-ghidra/blob/v0.9.0/src/core_ghidra.cpp),
  [compatibility/license](https://github.com/rizinorg/rz-ghidra/blob/v0.9.0/README.md).
- [Ghidra Funcdata](https://github.com/rizinorg/ghidra/blob/3e5d774389b3c4ff1c089ddf822f071c10f548a8/Ghidra/Features/Decompiler/src/decompile/cpp/funcdata.hh),
  [blocks](https://github.com/rizinorg/ghidra/blob/3e5d774389b3c4ff1c089ddf822f071c10f548a8/Ghidra/Features/Decompiler/src/decompile/cpp/block.hh),
  [license](https://github.com/rizinorg/ghidra/blob/3e5d774389b3c4ff1c089ddf822f071c10f548a8/LICENSE).
- [Zydis wrap](https://github.com/rizinorg/rizin/blob/v0.9.1/subprojects/zydis.wrap),
  [decoder](https://github.com/zyantific/zydis/blob/v4.1.0/include/Zydis/Decoder.h),
  [MIT](https://github.com/zyantific/zydis/blob/v4.1.0/LICENSE).
- [Capstone C API](https://github.com/capstone-engine/capstone/blob/5.0.7/include/capstone/capstone.h),
  [license](https://github.com/capstone-engine/capstone/blob/5.0.7/LICENSE.TXT),
  [LLVM license](https://github.com/capstone-engine/capstone/blob/5.0.7/LICENSE_LLVM.TXT).
- [Rizin build/Windows](https://github.com/rizinorg/rizin/blob/v0.9.1/BUILDING.md),
  [GPL default](https://github.com/rizinorg/rizin/blob/v0.9.1/meson_options.txt),
  [GPL plugins](https://github.com/rizinorg/rizin/blob/v0.9.1/librz/arch/meson.build),
  [rz-ghidra CMake](https://github.com/rizinorg/rz-ghidra/blob/v0.9.0/CMakeLists.txt).
