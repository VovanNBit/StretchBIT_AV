# Регламент native-разработки и ревизия хранения

17.12.2026 · [Итоги итераций 6.1–6.3](NATIVE_61_63_REPORT.md) · [Критерии](NATIVE_61_63_PROTOCOL.md) · [Результаты](../reviews/2026-12-17-nonfp-results.json)
Приняты 6.1 и диагностическая часть 6.3. Проверены отказы по четырём искажениям. Рост читаемости не подтверждён. Подсказка 6.2 остаётся выключенной. Наблюдения не меняют вывод. Этап 6 закрыт. [Этап 7 возобновлён и передан на ручную проверку](NATIVE_GUI_STAGE7_REPORT.md).

## История до 15 декабря

13.12.2026. Observer, очистка A/B и этап5 приняты пользователем.
Контрольная точка этапа5 пройдена; прежняя приёмка ограниченного этапа6 сохраняется.
14.12.2026 разрешена дополнительная итерация6: изолированная source-сборка SDK/моста,
оценка переноса evidence и план независимой проверки качества.
Этап7 приостановлен после ручного тестирования; ветка/сборка `test/native-stage7` сохранены.
Main `2f1401f`; основной GUI/default не переключается.
Текущий компактный отчёт и план: [source SDK и нативный мост](NATIVE_BRIDGE_SDK_PLAN.md).
Продолжение14–15.12: [non-FP пилот](NATIVE_NONFP_PILOT_REPORT.md):
2/16 accepted,14 отказов,1 локальное упрощение тела; заметная польза не подтверждена.
После пилота — остановка на приёмку, не возобновление этапа7.

## Семь основных этапов

| № | Этап | Состояние |
|---|---|---|
| 1 | Фиксация стандартного baseline | Завершён в согласованном объёме |
| 2 | Создание измерительного стенда | Завершён в согласованном объёме |
| 3 | Аналитическое ядро C++23, включая перенос и оптимизацию | Завершён в согласованном объёме |
| 4 | Сопоставление источников анализа | Завершён в согласованном объёме, Observer принят |
| 5 | Семантический и межпроцедурный анализ | Принят, контрольная точка пройдена, закрыт |
| 6 | Интеграция аналитического ядра с Rizin/rz-ghidra | Закрыт пользователем 17 декабря |
| 7 | Улучшенная декомпиляция и финальная приёмка | Тестовая сборка готова, ожидает ручной приёмки |

Внутренние задачи не становятся новыми основными этапами. Старые названия C1–C2,
«этап 3 модели», имена каталогов и поля исторических отчётов остаются историческими
идентификаторами; их не переименовывать и не переписывать принятые метрики.
Завершённость 1–4 не означает готовность семантического анализа или улучшенного C.

Активное аналитическое ядро — **только C++23**. Python сохраняет GUI, управление
процессами, отображение, экспорт и замороженный тестовый эталон. Новые semantic/
interprocedural passes не писать параллельно на Python. Использовать возможности
существующих движков; собственный аналог допустим лишь при доказанном пробеле.
Цель этапа 5 — точность типов, аргументов, стека, CFG и межфункционального
распространения, а не новое поколение инфраструктуры. Штатный C-псевдокод
пока не менять: его улучшение через интеграцию относится к этапу6.

## Проверки и отчётность

- Для каждого набора правок действуют [итоговые проверки](../../WORKFLOW.md#итоговые-проверки)
  с полным pytest, Ruff и `git diff --check`. Для документации также проверять ссылки и согласованность.
- Расширенный ASan запускать на крупной контрольной точке или при обоснованном
  риске (память/UB, парсеры, IPC, права, общие контракты). Объяснять причину запуска.
- Benchmark только при необходимости, обычно **3–5 повторов**, число задавать явно:
  Основные replay/observer CLI теперь имеют default5.
  Серия20 — только отдельная приёмка, не автоматический шаг каждой правки.
- Не повторять успешные проверки без изменения соответствующего кода/окружения
  или нового риска. Не смешивать тестовую нагрузку и performance-измерения.
- Сохранять correctness/security guards, provenance, историю, conflicts и unknown.
  Уменьшение числа запусков не означает ослабление проверок внутри программы.
- Одна краткая запись результата и ссылки на исходные данные вместо многократных
  пересказов, архивов и снимков одинакового кода. Не выводить огромные JSON в диалог.
- Дальнейшие модели хранить один раз по содержимому: SHA-256 + один canonical path,
  в отчётах — ссылка, метрики, источник/ревизия. Совпадение semantic digest не
  разрешает удалять разные full models с отличающимся provenance/history.
  Общий helper реализован в `bench/native_artifacts.py`, без новой СУБД.
  Python-эталон не менялся; адаптирован только транспорт артефактов bench/tools.
- Объёмные models/XML/transcript/diagnostic snapshots после завершения проверок
  автоматически сжимаются стандартным zipfile: ZIP_DEFLATED/compresslevel6.
  Replay/observer/decompiler CLI вызывают compact после завершения измерений,
  вне core timers и memory sampling. Для ручных результатов:
  `python dev_tools/benchmarks/native_artifacts.py --root reports/native`.
- `.native-artifacts.json` связывает logical path → SHA-256 → raw keeper или
  ZIP member. Reader проверяет размеры/CRC/SHA-256 и читает только нужный member,
  без extractall. Новые model writes не создают побайтный дубликат.
  Raw удаляется только после публикации проверенного ZIP и чтения через resolver.
  Summaries, manifests, documentation и небольшие файлы остаются обычными файлами.

## Ревизия и выполненная очистка `reports/native`

Снимок до добавления предложения: **9706 файлов, 3,151 ГиБ** логических данных.
SHA-256 выявил **1,757 ГиБ** избыточных побайтных копий (без учёта ZIP-содержимого).
Это исходная оценка ревизии, не сумма фактически удалённых файлов.

Точный список 402 model-кандидатов, их SHA-256, размеры и сохраняемые counterparts:
`reports/native/retention-plan.json` (около45КБ, не новый benchmark или архив).
Кандидаты ограничены `model.json`, `history-model.json`, `semantic.json`;
в таблице указаны только эти файлы внутри каталогов, **не каталоги целиком**.

| Группа | Путь относительно `reports/native` | Файлов | МиБ |
|---|---|---:|---:|
| A | `decoder-observer.zip` | 1 | 290,35 |
| A | `cpp-stage1/replay-smoke-01/parity/` | 72 | 305,65 |
| A | `decoder-observer/replay-performance/parity/` — прерванная серия | 72 | 305,65 |
| A | `decoder-observer/observer-smoke/parity/` — только совпавшие копии | 42 | 172,80 |
| B | `cpp-stage1/performance-final/parity/` | 72 | 305,65 |
| B | `cpp-optimization/performance-final/parity/` | 72 | 305,65 |
| B | `decoder-observer/replay-performance-final/parity/` | 72 | 305,65 |

**A: 1074,46 МиБ (1,049 ГиБ)** разрешена пользователем и очищена после SHA-проверки.
ZIP проверен без распаковки: все576 файлов совпали по SHA-256 с живым каталогом,
уникального содержимого нет. Все summaries/metrics и уникальные старые модели
в smoke/прерванных каталогах остаются.

**B: ещё916,96 МиБ (0,895 ГиБ)** очищена с общим resolver:
`decoder-observer/summarize.py` напрямую читает replay/observer parity paths
и делает `stat()` старых файлов. Простое удаление сломает воспроизведение сводки.
Исходные принятые summaries не переписаны. Reader `summarize.py` адаптирован
и воспроизвёл прежнюю сводку с теми же входными SHA-256 и метриками.

**Итого A+B: 1991,42 МиБ (1,945 ГиБ)** без потери уникальных bytes.
Это непересекающиеся наборы, а не сумма повторно учтённых дубликатов.
Реальное освобождение диска зависит от NTFS allocation/hardlinks; перед удалением
повторно проверяются файлы, ссылки и SHA-256. A/B уже подтверждены пользователем.

Факт:402 model duplicates + старый ZIP удалены (2 088 156 758 bytes).
После дедупликации194 объёмных raw artifacts (1 180 145 535 bytes) заменены
проверенным ZIP188 460 948 bytes. Все исходные logical artifacts доступны,
кроме намеренно удалённого дублирующего ZIP; summaries/manifests остались открытыми.
Физические файлы:3,151ГиБ → около290МиБ, освобождено около2,87ГиБ.
Сведения: `retention-result.json`, `storage-summary.json`, общий resolver index.

### Обязательное сохранение и зависимости

- `stage12-20261210/build/`: доверенный корпус, PE/PDB и build manifest.
  На PDB прямо ссылается `tests/test_native_decoders.py`; quality evaluator сверяет build.
- `stage12-20261210/{baseline-final,repeat-final}/`: raw transcript, implementation,
  engine/profile manifests и сравнения. `native_decoder_bench.py` читает baseline-final
  по фиксированному пути; `native_cpp.prepare_case()` читает raw команды и их SHA.
- `stage3-20261211/baseline-model-final/`: golden для replay parity.
  `fresh-model-final/`, `measurement-observe/`, ESIL investigation и остальные
  уникальные модели/ревизии сохранены, в том числе как ZIP members.
- `decoder-observer/observer-performance/parity/`: полный принятый extended r0/r1
  и decoder-free counterpart; это сохраняемые canonical копии в данном плане.
- Все итоговые summaries, raw timing samples, comparisons, quality/finite reports,
  manifests, source/build snapshots, accepted-before, storage/allocation результаты
  и уникальные diagnostics сохранить. Небольшие промежуточные JSON не стоят
  усложнения связей ради нескольких килобайт.
- Prepared inputs и implementation snapshots пока не трогать. На них опираются
  `native_cpp_ab.py`, memory/storage tools, воспроизводимость и проверки hash parity.
- Не удалять целиком `observer-smoke` или старые stage3 observations: там есть
  уникальные full models. Метка smoke/repeat сама по себе не доказывает ненужность.

## Python-эталон и релизная поставка

Проверены импорты собственного кода (включая локальные/относительные), динамические
упоминания, `StretchBIT.spec`, `build_release.py` и доступные старые Analysis TOC.
Приложение/сборка для этой проверки не запускались.

| Компонент | Зависимости и предложение |
|---|---|
| `analyzer/native_{model,normalize,pcode,correlate}.py` | 56 491 bytes исходников; GUI до них статически не доходит. Используются native bench/tools/tests, нормализатор вызывает pcode/correlate. Заморозить на месте как test-only reference; не удалять |
| `analyzer/native_profile.py` | GUI → decompile → rizin → `BASELINE`, `sha256_file`; model также использует `content_id`. Оставить runtime |
| `analyzer/native_worker.py` | Python orchestration/security/IPC; не импортирует четыре oracle-модуля. Оставить; сейчас worker не включён в GUI |
| `analyzer/rizin.py`, decompile/disasm/code/report и GUI | Работающий baseline/отображение/экспорт. Не заменены новым ядром в GUI, не удалять |
| `bench/native*.py`, native tools/tests | Dev/reference consumers. Но **весь `bench` исключать нельзя**: GUI использует `bench.resources` и `bench.reportwindow` |
| Python Capstone / pefile | Используются `analyzer/disasm.py`, `code.py`, `report.py`, `unpack.py`; native observer их runtime-потребителей не заменил |

Spec не добавляет oracle-модули через hiddenimports/datas и не копирует исходный
`analyzer` целиком. В статическом GUI-графе их нет: вероятно, они уже не попадают
в актуальную release-сборку. Доступные TOC тоже не содержат их, но **старее native
работ** и не являются доказательством для новой сборки.

Решение пользователя: при следующей плановой сборке проверить Analysis/PYZ inventory;
при необходимости добавить точечные excludes четырёх модулей (не пакетов).
Сейчас spec, исходники, requirements и пути эталона не изменены.
Перенос в `tests/reference/` возможен, но не нужен для исключения из релиза:
он затронет bench/tools/tests, пути snapshots, source hashes и старые команды,
не даст существенной экономии размера и создаст лишний migration-код.
Если перенос всё-таки понадобится — одна canonical frozen copy, без копий/шимов
на старом месте; только отдельным согласованным изменением с профильными тестами.

Эталон заморожен на прежних путях; четыре SHA-256 закреплены профильным тестом
`tests/test_native_reference_frozen.py`. Релиз сейчас не собирался.

## Начало этапа5: типы и аргументы

Явная команда `NativeWorker.analyze_semantics(revision="r0")` вызывает
`native/analysis/src/semantic_analysis.cpp`. Используется существующая нормализованная
информация Rizin/rz-ghidra: `prototype.rizin`, `prototype.ghidra`, pdgx symbols/types,
afvlj storage. Нет нового декомпилятора, исполнения PE, direct bridge или импорта oracle.
Транзакционные аддитивные facts `semantics.signature`/`semantics.variables` сохраняют
источники, conflicts и unknown; обычный normalize и штатный C не меняются.

Первая реализация: ограниченный словарь engine scalar/pointer types; отдельные
представления Rizin/Ghidra и консервативный consensus. При несовпадении числа/
порядка аргументов позиции не совмещаются. UndefinedN не становится uintN.
Stack-entry и frame-relative storage не перебазируются по догадке; lifetime неизвестен.
В этой первой версии data-flow/CFG solver и межпроцедурного распространения не было.
Продолжение этапа5 описано ниже; прежняя сводка сохранена без перезаписи.

Один профильный проход существующих144 функций/12 tracks, без benchmark:
`reports/native/semantic-analysis/quality.json`.

| Представление | Type slots: correct / incorrect / unknown из396 | Argument counts: correct / incorrect / unknown из144 |
|---|---:|---:|
| Rizin canonical view | 68 / 296 / 32 | 124 / 20 / 0 |
| Ghidra canonical view | 136 / 206 / 54 | 136 / 8 / 0 |
| Консервативный consensus | 66 / 194 / 136 | 120 / 2 / 22 |

Ghidra содержит дополнительную полезную информацию, но простое объединение
не улучшило strict type accuracy; consensus не применяется к декомпилятору.
Это метрики source-contract metadata, не семантическая точность итогового C.
Различие Rizin unknown/incorrect с прежним quality report связано с более широким
словарём spellings; число correct68 и знаменатель396 сохранились.
444 stack observations — две engine-поверхности и парные tracks, не444 уникальных slots.
Base facts/entities/sources/issues неизменны во всех12 cases.

Первым следующим приоритетом были SSA def-use/type constraints и ABI evidence;
продолжение ниже. Этап5 остаётся незавершённым.
Полный pytest/ASan/benchmark для этой работы не запускались; только профильные
тесты, проверка доступности/хэшей артефактов и Ruff/diff. Main/push не выполнялись.

## Продолжение этапа5: SSA/ABI/CFG constraints

Тот же явный `analyze_semantics` теперь выполняет ограниченный C++23-проход
`semantic-flow-v1` поверх уже импортированного optimized SSA. Новых движков,
форматов IPC, Python-анализа или прямого вызова Rizin не добавлено.
Прежние `semantics.signature` и отдельные Rizin/Ghidra views сохранены.

- `semantics.def_use`: определения/использования SSA, ограничения классов
  integer/float/pointer и размеров, кандидаты типов, отказы и цепочки доказательств.
  COPY/PHI связываются только при совместимых carrier widths. Арифметика float,
  conversions, memory addressing и PTRADD/PTRSUB дают ограничения, а не голоса.
  Разные знаковости остаются ambiguous; integer carrier шире source-типа
  не доказывает int64. CAST, layouts и constness по догадке не восстанавливаются.
- `semantics.refined_signature`: отдельный constraint-supported результат;
  исходные claims не удаляются. FLOAT_TRUNC/CEIL/FLOOR различаются по Ghidra
  opcode schema. Вывод обусловлен корректностью импортированного SSA, а не
  независимой проверкой lifting против PE bytes.
- ABI: проверяются Ghidra x86 register offsets и Windows x64 positional
  RCX/RDX/R8/R9/XMM0–3/stack, а также простые x86 cdecl/stdcall stack slots.
  Другие соглашения/неоднозначные позиции не выдумываются. Arity — поддержанная
  ABI engine symbol-list, не доказательство отсутствия unused/variadic параметров.
- `semantics.cfg`: достижимость при единственном entry и консервативный fixed-point
  live-in/live-out (PHI input union, не edge-exact lifetimes). Недостижимые по
  импортированному CFG операции не уточняют сигнатуру; прошлые ревизии блоков
  не попадают в текущий CFG. Path feasibility и branch pruning не заявляются.
- `semantics.stack`: entry-SP affine constant offsets, явные LOAD/STORE accesses,
  локальные stack regions и возможные пересечения, без объединения slots.
  Frame-relative Rizin storage остаётся отдельно в прежних observations.
  Dynamic offsets, lifetimes и rebasing — unknown; alias-sensitive propagation
  памяти через пересечения/вызовы не производится.
- `semantics.calls`: распространение ограничений actual/formal и return через
  однозначные прямые CALL в той же image, при совместимом ABI/позициях/размерах.
  Монотонный worklist допускает рекурсию. External/indirect calls остаются
  неразрешёнными; no-value RETURN не объявляется доказательством void.
- `semantics.flow_limitations` сохраняет malformed/unresolved operands;
  multiple SSA definitions дают conflict. Partial pdgx не используется как
  доказательство. Дедлайны, cancellation, лимиты и транзакционный rollback сохранены.

Worker по-прежнему default-off; штатный C, GUI и frozen Python не изменены.
Полный этап5 ещё не принят: полноценные layouts/callback types, alias-aware memory,
точные lifetimes, indirect-call resolution и доказательство качества C не заявляются.

Finite сравнение на тех же144 функциях/12 tracks, без oracle на входе pass:
`reports/native/semantic-analysis/flow-quality.json`. Полные модели не сохранялись;
32КиБ summary остаётся обычным JSON. Исходная `quality.json` не переписана.

| Представление | Types: correct / incorrect / unknown из396 | Arity: correct / incorrect / unknown из144 |
|---|---:|---:|
| Rizin | 68 / 296 / 32 | 124 / 20 / 0 |
| Ghidra | 136 / 206 / 54 | 136 / 8 / 0 |
| Прежний consensus | 66 / 194 / 136 | 120 / 2 / 22 |
| SSA/ABI constraints | 126 / 180 / 90 | 136 / 8 / 0 |

У constraints на26 меньше incorrect, но также на10 меньше correct, чем у Ghidra.
Это компромисс с unknown, **не доказанное превосходство по strict accuracy**.
2194 typed SSA observations и52 call observations включают парные tracks;
36 вызовов получили хотя бы одну совместимую связь распространения.
Это не числа уникальных source variables/call sites и не точность конечного C.
Во всех12 cases прежние facts/entities/sources/issues неизменны; отдельные
Rizin/Ghidra/consensus totals совпали с предыдущей сводкой.

Следующий приоритет качества — разбирать оставшиеся ambiguous/incorrect типы
и расширять только обоснованные constraints (в частности pointee/callback/layout
evidence), а не снижать unknown выбором Ghidra по умолчанию.

Финальный отдельный worker: `build/analysis-worker-flow/analysis-worker.exe`,
SHA-256 `1074caaa1320df1642a9639b30ba516240781870f338b84d422658afe7ef4c40`.
Профильные проверки semantic/frozen/4 IPC regressions: **38 passed**; Ruff,
diff/whitespace/links и build source hashes проверены. Полный pytest, ASan и
benchmark не запускались. Main не коммитился, push не выполнялся.

## Завершение этапа5: причины ошибок и границы результата

Промежуточный проход выше принят пользователем. Финальный объём этапа5 —
консервативные evidence/type/ABI/stack/CFG/direct-call views, проверенные на
существующем корпусе, **не замена Ghidra**. Этап6 не начинается; уточнения не
применяются к штатному C, worker остаётся default-off.

### Разделение причин

- **Наш анализатор:** прежняя проверка x64 принимала GPR/XMM независимо от
  класса известного параметра; x86 вычислял stack slots как `4 + 4*index`,
  не учитывая double/int64. Исправлена проверка классов/позиций и накопительного
  размера известных scalar/pointer параметров. Unknown size не угадывается.
  Не связанный с symbol XMM-вход диагностируется, но не присваивается GPR
  parameter по догадке; такая сигнатура не разрешает propagation.
- **Наш импорт/представление:** nested callback prototype раньше оставался
  unparsed; структуры/callback types не входили в ограниченный scalar vocabulary.
  C++ importer сохраняет prototype/returnsym/internallist/param и flags.
  Отдельное extended engine view поддерживает явно описанные named struct
  pointers и полные nonvariadic callback argument/return types. Отсутствующие
  typeref layouts, prototype lists или variadic flags остаются unknown.
  Это не новые сведения, добытые из машинного кода, и не прирост анализа движка.
- **Доступные данные:** в x64 pdgx многие параметры уже названы int64/uint64,
  хотя известны только carrier или low-part use; в floating-point случае
  встречаются GPR symbols без привязки XMM SSA inputs. В x86 встречаются пять
  stack words вместо трёх source parameters, а x87 carrier бывает 80-bit.
  Нельзя объявить low32-use доказательством source int32, x87 carrier — double,
  unsigned compare — unsigned declaration, field read `[base+4]` — структурой
  с известным именем, или CALLIND — полным callback prototype.
- **Оценщик:** прежний exact score сопоставлял позиции даже при разной arity
  (например split double stack words). Исторический score сохранён; дополнительно
  считается aligned score с тем же знаменателем, но unknown arguments при
  несовпадении arity. `ghidra_extended` отдельно показывает улучшение представления,
  а не алгоритма. Strict source constness/structure names не заменены более
  мягкой ABI-совместимостью. Категории mismatch в JSON — симптомы, не автоматический
  диагноз «ошибка нашего анализатора» или «ошибка Ghidra».

### Практическая польза и ограничения

`semantic-flow-v2` сохраняет carrier/low-part widths отдельно от неизвестного
declared source width; signed/unsigned operation evidence не переписывает тип
декларации. Утверждение int64 только по wide carrier и исключительно low-part
uses подавляется, но int32 вместо него не выдумывается.
Leaf void сохраняется как metadata-supported лишь при согласованных engine
claims, no-value returns и отсутствии opaque calls/indirect branches, а не
выводится из одного RETURN.

`semantics.memory_uses` даёт parameter-rooted read/write offsets и размеры,
полезные для проверки pointee/field accesses без выдуманного pointee/layout.
Stack view отделяет entry-SP offsets, размеры регионов, пересечения и accesses
от неизвестных lifetime/rebasing. Для propagation теперь сравниваются результаты
локальных и межпроцедурных constraints внутри одного запроса: считаются реально
изменившиеся slots, приобретённые/потерянные type values, а не только число links.
Корпус не содержит независимого полного stack/local oracle: число observations
само по себе не считается повышением точности; поведение проверяется синтетически.

Границы завершённого этапа5: metadata/SSA-conditioned evidence, conservative
constraints и диагностика. Alias-aware memory solver, точные lifetimes, полноценный
PDB/layout recovery, автоматическое исправление upstream ABI settings, indirect
target resolution и улучшенный C в этот объём не входят. Эти ограничения не
заменяются догадками и не требуют строить второй декомпилятор.

### Итог единственного сравнительного прохода

144 функции/12 прежних tracks, те же source contracts и input SHA-256:
`reports/native/semantic-analysis/stage5-quality.json`. Прежние summaries не
перезаписаны; новые полные модели/снимки не сохранялись. Новый summary107КБ
остаётся обычным JSON по политике хранения summaries.

| View | Historical exact types C / I / U, 396 | Aligned types C / I / U, 396 | Arity C / I / U, 144 |
|---|---:|---:|---:|
| Rizin | 68 / 296 / 32 | 64 / 282 / 50 | 124 / 20 / 0 |
| Ghidra | 136 / 206 / 54 | 128 / 198 / 70 | 136 / 8 / 0 |
| Ghidra extended representation | 136 / 212 / 48 | 128 / 204 / 64 | 136 / 8 / 0 |
| Final constraints | 138 / 140 / 118 | 124 / 138 / 134 | 126 / 4 / 14 |

Расширенное представление сделало6 x87 float80 carriers известными, но не
превратило их в source float64: это не повышение точности. Прежние Rizin/Ghidra/
consensus historical totals и все base facts/entities/sources/issues неизменны.
В x64 отдельно (198 type slots): Ghidra42/134/22, constraints42/78/78.
На56 меньше неверных деклараций, но correct42 не выросло; не объявлять это
восстановлением исходных x64 типов. Общий historical correct вырос до138, однако
aligned correct124 ниже Ghidra128 — общего превосходства не доказано.
Arity guards уменьшают false answers ценой unknown, не восстанавливают unused args.

Из52 call observations34 получили совместимые links; внутри одного запроса
межпроцедурный шаг изменил42 type/class signature slots, дал2 дополнительных
type values и не потерял известных values. Это не2 доказанно правильных source
декларации и не эквивалентность C. Stack:378 размерных observations и242 пар
пересечений (не уникальные locals/ошибки программы).

**Практическое ограничение:** на реальном корпусе восстановленных affine
stack accesses и parameter-rooted memory accesses —0. В просмотренных SSA
адреса проходят через CAST, который текущий проход намеренно не считает type
equality. Синтетически прямые COPY/PTRSUB paths работают, но их результат нельзя
выдать за подтверждённое улучшение stack/pointee recovery на корпусе.
Необходимое различение на будущее — bit-pattern address provenance через CAST
vs equality declared types; по текущему разрешению второй solver не строится.
Диагностика unsupported operands (включая iop/INDIRECT) также не означает
повреждение входа Ghidra. Callback/layout representations проверены синтетически;
существующие snapshots не дают полного независимого source/PDB layout evidence.

Итоговый worker: `build/analysis-worker-stage5/analysis-worker.exe`,
SHA-256 `293490f3c8533c0f367adf9ffd9345d0c54d1f0aafbaa6542e0602154e5ce798`.
Профильные semantic/evaluator/frozen/4 IPC regressions: **49 passed**.
Один сравнительный проход, без benchmark/full pytest/ASan. Проверены Ruff,
diff/links/whitespace, source/build hashes и сохранность исходных наблюдений.
Предлагалось завершить этап5 в указанном ограниченном объёме и передать на приёмку;
полноценный Ghidra replacement и качество конечного C не заявляются.
Этап6 не начат, штатный C/GUI default и frozen Python не изменены.
Main не коммитился, push не выполнялся.

## Продолжение после отклонения закрытия этапа5

Пользователь не принял закрытие этапа5. Этап остаётся открытым, этап6 не
начинается. Следующие итерации отделяют bit-pattern address provenance от
declared type equality; прежние snapshots/summaries и их метрики сохранены.

### Address provenance и optional Semantic Trace

`NativeWorker.analyze_semantics(trace=True)` возвращает в `flow.trace`
default-off диагностику: function/subject IDs, reason и короткий detail.
Лимит2048 событий, первое событие на subject/reason; превышение отражается в
`dropped_attempts`. Trace не меняет модель, claims или источники и не отключает
transaction/deadline/cancel/resource limits. Причины включают partial data,
type ambiguity/conflict, width change, PHI widening, opaque INDIRECT/CALL,
неподвязанные ABI inputs и потерю точности при переносе call summary.
События ссылаются на конкретные SSA operations/values; исходные facts остаются
доступны для проверки. `dev_tools/benchmarks/native_semantic_evaluate.py --trace` сохраняет
только counts и несколько примеров, не полные trace/model dumps.

Стек и parameter-rooted memory теперь используют один address worklist.
COPY и CAST сохраняют только address-width bit pattern, без type equality.
При сужении/расширении carrier переноса нет. INT_ADD/SUB, PTRADD/PTRSUB
сохраняют constant displacement и до8 symbolic index terms; checked arithmetic
и PHI widening не дают выдуманного точного offset. PHI с разными roots или
opaque входом остаётся unknown; рекурсивный induction с одним root теряет
точный displacement, но не известный stack/parameter root.
INDIRECT с iop — валидная engine operation, а не malformed XML; без сведений
об indirect effect она остаётся address barrier. Источники и type proposals
при этом не исправляются и не удаляются.

`semantics.address_coverage` отделяет исходные memory operations, resolved
stack/parameter roots, constant/symbolic/widened offsets и unresolved.
В `semantics.stack` и `semantics.memory_uses` хранятся expression, proof,
`type_equality_asserted=false` и неизвестные object bounds. Это static access
observations, не доказательство выполнения пути, lifetimes или точного C-типа.
В x86 исправлена наша ошибка register-bank mapping: Ghidra ESP offset16 при
32-bit context отличается от RSP offset32 в 64-bit context.

Прямые CALL используют callee ABI и явный ordered argument list; caller может
иметь другое calling convention или неполную собственную signature metadata.
Неизвестный/неподдержанный ABI callee и несовпадение argument list по-прежнему
не разрешают propagation. Дополнительный bounded worklist переносит только
may-access summaries от callee parameters к известным actual address roots.
Callee-private SP не превращается в caller SP; opaque actual не выдумывается.
При разных recursive displacements сохраняется root и теряется точный offset,
без unrolling call paths. Summary effects помечены `direct_observation=false`
и `via_calls`, считаются отдельно от реально присутствующих LOAD/STORE.
Это не alias-complete memory SSA и не разрешение переносить значения через
вызовы/пересечения. Переполнение лимитов4096 новых summary cells/200000 transfers
отменяет транзакцию, не публикует молча частичный результат.

### x64 scalar FP slots без переписывания symbols

Отдельное `semantics.abi_slots` использует Windows x64 positional ABI:
единственный живой XMM0–3 input размером4/8 с floating operation constraints
даёт тип наблюдаемого ABI slot. Если соответствующий GPR input тоже используется,
width неоднозначен или constraint conflict, уточнения нет. Символы Ghidra не
перепривязываются; `semantics.refined_signature.arguments` явно помечает binding
`windows-x64-abi-slot`, engine symbol ID и SSA proof. Arity остаётся unknown,
если прежняя проверка symbol-list не прошла; недостающие/unused параметры не
выдумываются. Все выводы обусловлены корректностью импортированного SSA и ABI,
не независимой верификацией lifting против PE bytes.

Исторический exact score и прежний count-aligned score сохранены. Дополнительный
`evidence_aligned_types` разрешает позиции с независимым ABI-slot evidence даже
при неизвестной общей arity; знаменатель тот же. Это отдельная политика оценки,
а не переписывание прежних принятых сводок или input source contracts.

### Результаты итераций и обоснование остановки

Три сравнительных прохода выполнялись **после значимых групп**, а не после
каждой правки, на тех же144 функциях/12 tracks:

1. `provenance-quality.json`: CAST/PHI/symbolic address worklist —138/150
   исходных memory operations, включая12 stack и126 parameter-rooted.
   Type score прежний138/140/118; потеря12 x86 roots привела к ESP/RSP diagnosis.
2. `trace-quality.json`: ESP mapping, call memory summaries, первые FP slot
   observations —150/150 roots и16 дополнительных may-access summaries.
   FP корректировка6 slots выявила неверный XMM bank stride.
3. `refinement-quality.json`: исправлена наша ABI table — XMMn overlay ZMMn
   имеет stride64, не16; это сверено с
   [Ghidra ia.sinc](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Processors/x86/data/languages/ia.sinc).
   Регрессии проверяют XMM1–3 и запрещают выдавать YMM0_H alias за XMM1.
   Также call-proof без нового class/candidate constraint больше не превращает
   неиспользуемый engine metadata slot в «восстановленный тип».

| Final view | Exact C / I / U, 396 | Count-aligned C / I / U, 396 | Evidence-aligned C / I / U, 396 |
|---|---:|---:|---:|
| Rizin | 68 / 296 / 32 | 64 / 282 / 50 | 64 / 282 / 50 |
| Ghidra | 136 / 206 / 54 | 128 / 198 / 70 | 128 / 198 / 70 |
| C++23 refinement | 150 / 140 / 106 | 124 / 138 / 134 | 136 / 138 / 122 |

Arity по-прежнему126/4/14, Ghidra136/8/0: **улучшение точного числа аргументов
не заявляется**. Независимые ABI позиции дают полезные known slots даже при
unknown arity, но count-aligned metric остаётся консервативнее. Дополнительная
evidence-aligned политика не заменяет историческую. На x64 exact54/78/66 против
Ghidra42/134/22; новые12 correct — scalar FP slots, без перепривязки GPR symbols.
Ошибки integer declarations, pointee/qualifiers и callback types сохраняются.
Помимо396 ожидаемых slots, отдельно учтены лишние known engine slots:
constraints4, Ghidra8; они не скрываются в основном знаменателе.

Практические данные финального прохода:

- **150/150** — известный root исходных memory operations:24 stack и126
  parameter-rooted. Из них74 constant и76 symbolic displacements; известный root
  не означает известный runtime index, valid bounds, source type или lifetime.
  Это observations с парными none/PDB tracks, не150 уникальных инструкций.
- **16** дополнительных parameter may-access summaries. Они отделены от
  исходных операций и содержат origin operation/via_calls; переноса callee-private
  SP в caller нет. Синтетически проверены caller stack pointer substitution,
  transit/recursion widening и отказ при opaque actual.
-34 из52 call observations получили совместимые type/class links.
  Межпроцедурный шаг меняет40 signature type/class slots, но **не даёт новых
  exact type values**. Прежние2 «gains» были extra engine arg4 у choose_min,
  а не правильными source declarations; новое правило сохраняет там unknown.
  Это исправление нашего критерия доказательности, не изменение oracle.
- Все прежние Rizin/Ghidra/consensus metrics и base facts/entities/sources/issues
  неизменны. Trace не усекалась на корпусе; полные trace/model payloads не
  сохранялись, только summaries/reason counts/examples обычными JSON.

**Почему текущая итерация остановлена, а этап5 не закрыт:**

- Low-part integer use не различает source int32 от int64 с явным cast;
  signed/unsigned machine operation и read-only access не доказывают declaration
  signedness/constness. Оставшиеся width/sign/qualifier guesses были бы подгонкой.
- Наблюдаемые field offsets/access sizes не восстанавливают имя/полный layout
  структуры, неиспользуемые поля и полный callback prototype. Надёжных debug/
  type-library сведений в этих snapshots нет; существующий PDB reader неполон.
- Opaque CALL return/INDIRECT и pointers, загружаемые из памяти, требуют
  дополнительных callee/alias/value сведения. Полный path-sensitive memory SSA,
  return/escape/lifetime solver существенно усложнит и рискнёт стабильным ядром;
  его создание ради этой серии не оправдано. Неизвестные call targets/ABI не
  заменяются предположениями.
- Дальнейшее исправление upstream prototype/binding settings и получение
  дополнительных engine/debug data относится к отдельно разрешаемой интеграции;
  этап6 без разрешения не начинается. Штатный C/GUI default не менялись.

Финальный worker этой итерации: `build/analysis-worker-semantic-final/analysis-worker.exe`,
SHA-256 `749457c1458bbbcb1a898568e67b58b6254c5511f7e6f0dbf7f9fbcdccd383e6`,
capability `ssa-address-provenance-v5`.
Профильная группаA:58 passed (включая frozen/4 IPC regressions);
финальная semantic/address/evaluator группа: **66 passed**. После исправления
ошибки synthetic fixture (перезапись root storage переменной цикла) затронутые
address tests проверены отдельно; эта ошибка не выдаётся за ошибку анализатора.
Полный pytest/ASan/benchmark не запускались. Ruff/diff и source/build/report
identities проверены. ZIP policy не менялась: новых полных payloads нет, summaries
остаются plain; старые payloads читаются через SHA/ZIP resolver.
Main не коммитился, push не выполнялся. Этап5 открыт; решение о дальнейшей работе
и этапе6 остаётся за пользователем.

## Принятие и контрольная точка этапа5 — 13.12.2026

Предыдущие разделы — история итераций, включая отклонённое первое закрытие.
Пользователь принял последнюю итерацию и разумный предел на доступных данных.
Итоговая версия: `ssa-address-provenance-v5`, Release SHA `749457c1…`;
финальные метрики — таблица `refinement-quality.json` выше, без переписывания
прежних summaries. Типы150/140/106, arity126/4/14, memory roots150/150;
общая source/C equivalence и восстановление точной source arity не заявляются.

Контрольная точка выполнена **до изменений этапа6**:

- Полный pytest на принятом Release: **1411 passed, 2 skipped, 163.83s**.
  Перед запуском StretchBIT не работал, процессы не завершались.
- Отдельный ASan на тех же source hashes: **137 passed, 1 deselected, 51.80s**.
  Проверены semantic/address/worker; исключён лишь искусственный32МиБ
  `job_memory_limit`, проверенный в Release. ASan SHA `b8db963a…`.
- Манифест: `reports/native/semantic-analysis/stage5-acceptance.json`.
  Release/ASan builds и их implementation snapshots не перезаписываются этапом6.

**Этап5 закрыт.** Ограничения width/sign/const/layout/callback/opaque effects
сохраняются; устранять их в интеграции только при новых данных или конкретной
практической необходимости. Повторять профиль этапа5 без причины
не нужно.

## Этап6 — экспериментальная интеграция

Первая интеграция этапа6 принята пользователем; этап6 остаётся открытым.
Описание реализации/API, обоснование engine action, проверки и пределы:
[NATIVE_ENGINE_INTEGRATION.md](NATIVE_ENGINE_INTEGRATION.md).
Продолжение: [независимая группа, return/memory guards, x86/API и overhead](NATIVE_ENGINE_INTEGRATION_ITERATION2.md).
[Ограниченный source bridge audit и строгие symbolic expression keys](NATIVE_ENGINE_BRIDGE_RESEARCH.md):
v3 добавляет одно проверенное memory-применение; engine ABI/prototype/local
расширения остановлены в достигнутом объёме. Пользователь затем принял и закрыл
этап6, разрешив этап7. Прежние snapshots/JSON checkpoints остаются историческими.
[Ручная проверка тестового GUI](NATIVE_GUI_ACCEPTANCE.md).
[Этап7: реализация, проверки и комплектация](NATIVE_GUI_STAGE7.md).
Baseline `rizin-standard-v1` и default GUI не меняются.
Текст C не переписывается; план/проверка — C++23, Python — ограниченный transport.
Порядок обновления документов и рабочей памяти описан в [регламенте ветки](../../operations/DOCUMENTATION_BRANCH.md).
**17 декабря пользователь возобновил этап 7.** [Текущий результат](NATIVE_GUI_STAGE7_REPORT.md). Не закрывать до решения пользователя.
