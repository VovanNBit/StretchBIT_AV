# Независимый C++23 Zydis/Capstone observer

Observer принят пользователем: основной этап4 завершён в согласованном объёме.
Дальнейшие работы и проверки — по [семиэтапному регламенту](NATIVE_DEVELOPMENT.md).

Дата этапа: 12.12.2026. Статус: реализация и проверки этапа завершены;
worker экспериментальный, default-off. Только наблюдение: нет уточнений типов/стека/CFG,
изменений C-псевдокода, direct librz/rz-ghidra или включения GUI worker по умолчанию.
Принятая [оптимизация](NATIVE_CPP_OPTIMIZATION.md) не переписывается.

## Зависимости и граница ABI

| Компонент | Версия/pin | Лицензия |
|---|---|---|
| Zydis | 4.1.1, `a2278f1d254e492f6a6b39f6cb5d1f5d515659dc` | MIT |
| Zycore | submodule `0b2432ced0884fd152b471d97ecf0258ff4d859f` | MIT |
| Capstone | 5.0.9, `022575848782a4801fd150fdbc927effcbca0864` | BSD-3-Clause + LLVM NCSA |

Capstone 6 Alpha11 не выбран: статус Alpha важнее пометки latest/prerelease API.
Исходники получаются отдельным `tools/fetch_native_decoders.py`, проверяются
Git blob SHA-1, archive/file SHA-256, закрепляются в `upstream.json`.
Сохранены copyright/license notices, включая `LICENSE_LLVM.TXT`.
См. `native/analysis/THIRD_PARTY.md`.

Build остаётся offline, не запускает setup/генераторы/GoogleTest/download scripts
upstream. Скомпилированы native C APIs с соответствующими vendored headers,
статическим CRT `/MT`, затем связаны с C++23 worker. Runtime/header feature checks
проверяют API/версию Zydis, Capstone API major/minor, x86 support и отсутствие DIET.
Patch-version Capstone закреплена source manifest, не выводится из API `cs_version`.
Нет C++ STL/ABI/engine pointers через IPC и нет подмены зависимостей Rizin/Python.

Zydis: decoder, AVX512/KNC, без encoder/formatter. Capstone: только x86-32/64,
DETAIL, без DIET/ATT printer/SKIPDATA. Другие Module.h нужны `cs.c`, реализации
других архитектур не связаны. Проверенный путь — MSVC helper; CMake layout
синхронизирован, но отдельная CMake/frozen/cross-platform поставка не подтверждена.
`/Brepro`: повторная Release-сборка в том же каталоге, с теми же исходниками и
toolchain дала побайтно одинаковый EXE. Это не проверка между разными машинами
или каталогами. SHA-256:
`3b5661dfb438380b2b29cc8ec3c07fabcba51cd268fb618e5bc2e200c74e616d`.
Отчёт: `reports/native/decoder-observer/reproducibility.json`.

## Включение только явной командой

`NativeWorker.observe_x86(address, revision="r0")` / IPC `observe_x86`.
Обычный `normalize` по-прежнему replay без observer facts. Запрос транзакционный:
owned copy модели → observer → cancel/deadline check → commit.
Прошлая ревизия immutable; history/claims/evidence/unknown сохраняются.

Наблюдатель читает только существующие byte claims `aoj`, принадлежащие функции
в указанной ревизии. Смежные **байты**, а не Rizin instruction sizes, собираются
в regions; оба декодера независимо проходят region собственными длинами.
Границы Rizin не используются как шаг декодирования. Gaps не заполняются.
Conflicting byte claims сохраняются, неоднозначные bytes исключаются с issue,
а не выбирается один источник. При decode failure region останавливается:
нет skipdata/автоматического resync на следующий байт.

**Независимы декодеры, но не глобальное покрытие:** byte sampling начинается с aoj.
Это не PE collector, не поиск всех функций и не доказательство отсутствия кода
в несобранных промежутках. Для контролируемой матрицы внешний evaluator отдельно
проверяет aoj bytes против файла PE, без загрузки/исполнения DLL.

Дополнительные внутренние budgets: ≤1 МиБ уникальных sampled bytes,
≤100k decoder records на команду. Штатные 500k facts/150k entities, work budget,
frame16MiB/result128MiB, deadlines/CPU/Job1GiB/processes1/ordinary token сохранены.
Worker не получает filesystem/PE-path command или SYSTEM; не является AppContainer.

## Модель и provenance

Схема `native-observation-v1` не изменена, новые данные аддитивны:

- Каналы `zydis`, `capstone`, `decoder-comparison`.
- `decoder.instruction`: length, mnemonic, typed explicit operands, widths,
  memory base/index/scale/disp/segment/dereference, targets, flow, prefixes,
  repeat/lock, reported register accesses. Zydis implicit/hidden operands
  сохраняются отдельно; Capstone printer token сохраняется вместе с исходным.
- `decoder.comparison` и `decoder.aoj-comparison`: классификация по полям,
  а не один флаг «дизассемблеры согласны».
- `decoder.availability`: byte coverage, input fact IDs, версии и ambiguity.
- `decoder.summary`: счётчики наблюдений, не calibrated accuracy.

Source хранит версии/pins, digest envelope с исходными byte regions и input fact
IDs. Selector указывает region/instruction address, basis — участвующие byte facts.
Comparison basis ссылается на decoder facts. ID инструкций остаются image-VA
anchors, не указателями библиотек. Новые факты проходят прежний canonical codec,
streaming export, Python schema restore/validate/semantic projection.

## Что является расхождением

- **Contradiction:** оба декодера дали сравнимые несовместимые длины, цели,
  реальные register/memory operands; одна boundary лежит внутри decoded instruction
  другого движка. Rizin size, отличающийся от обоих native, фиксируется отдельно.
- **Representation:** mnemonic aliases (`jz/je`), sign/encoded-vs-absolute immediate
  spelling, default segment exposure, implicit/synthesized operands, некоторые
  register-width aliases или различия access metadata. Это не semantic equality.
- **Unsupported/unknown:** invalid/truncated/new ISA, missing/comparable fields,
  неразрешимая косвенная цель, неподдержанная архитектура. Совместное отсутствие
  поддержки не становится доказательством NOP или корректности.

Для memory-address operands LEA отличён от dereference. Prefix byte inventory
не считается независимым голосованием: raw bytes общие. Zydis раскрывает
mandatory/ignored/effective роли, Capstone API не раскрывает все роли — это unknown,
не фиктивное противоречие. Agreement декодеров не считается эталоном точности.

### Сохранённые findings корпуса

`stage-summary.json`, r0, 12 треков (none/pdb — парные выборки, не независимые DLL):

- 1772 native/native comparisons: 528 agreement, 754 representation,
  490 unsupported, **0 contradiction**. Все 1772 length/repeat/lock сопоставления
  согласованы. Это не означает, что все инструкции семантически проверены:
  474 operand comparisons неполны, в том числе из-за access metadata; 28 mnemonic
  пар не покрыты текущей alias-нормализацией. Unknown сохраняется.
- 3544 aoj/native comparisons: top-level unsupported во всех случаях, поскольку
  aoj adapter не выдумывает repeat/lock/register metadata. Внутренние поля полезны:
  length3544 agreement, direct-target428 agreement, mnemonic3346 agreement/
  54 representation/144 unsupported. Нельзя выдавать unsupported за agreement.
- Четыре новых issue `mandatory-f3-repetition-claim`: два адреса MOVDQU
  `0x180001150`/`0x180001160` в двух x64-O2 none/pdb треках.
  Других новых contradiction issues на этой конечной матрице нет.
- Снимки r0: 67 216 → 74 592 facts; суммарный JSON 49 191 026 → 57 483 992 bytes.
  Старые facts/entities/sources/issues неизменны; новые данные не вырезались из gate.

### F3/MOVDQU

Регрессии `f3410f6f0480` и `f3410f6f0488`, 64-bit, и вариант x86:
F3 — mandatory, repeat=false, нет записи RCX/ECX в decoder metadata.
REP MOVSB/REPE CMPSB/REPNE SCASB, PAUSE, 66/MOVDQA, LOCK и 67 проверяются отдельно.

При MOVDQU, non-repeating по обоим декодерам, ESIL-текст с counter decrement/GOTO
фиксируется как `mandatory-f3-repetition-claim`. Basis включает decoder comparison
и старые ESIL facts. ESIL **не исполняется и не исправляется**; шаблон текста —
диагностическая проверка известного случая, не общий semantic evaluator.

## Начальные независимые evaluators

`bench/native_accuracy.py`, `bench/native_cases/decoder_oracles.json`,
`type_oracles.json`, `tools/native_decoder_evaluate.py`, `native_quality_report.py`.
Unknown остаётся в знаменателе; пустые precision/recall — null, не выдуманные100%.

1. **Instruction boundaries/lengths/selected operands/prefixes/targets:** ручные
   конечные byte fixtures, включая повторения, сегменты, RIP-relative, invalid input.
   Oracle не генерируется Zydis/Capstone и не равен consensus.
2. **CFG:** ручные conditional/direct-call/indirect-call fixtures, edges извлекаются
   из native flow/targets. Это finite edge extraction, не accuracy arbitrary CFG.
3. **Types/argument counts:** объявления в доверенном `corpus.c`, 33 type slots и
   12 argument counts на конфигурацию. Оценивается **afsj metadata**, не качество
   финального Ghidra C; qualifiers/order/opaque spellings ограничивают трактовку.
4. **Function boundaries:** PE exports + matching compiler PDB procedure extents,
   только exported roots. Это не global function-boundary precision/recall и не
   native function-discovery algorithm. Padding/extent discrepancies не объявляются
   автоматически семантической ошибкой функции.

`finite-accuracy.json`: все **20 fixtures** прошли на обоих декодерах:
18 положительных и 2 отрицательных (truncated/overlong). Boundaries, lengths,
mnemonics, заданные CFG edges/targets, memory fields и prefix assertions совпали
с ручными oracle; неизвестные отрицательные входы не превратились в инструкции.
Это конечные проверки, не процент точности произвольного машинного кода.

General semantic accuracy и native high-level type accuracy остаются null.
Численные finite metrics имеют отдельные имена/scope и не подменяют эти null.

## PDB: наличие данных и их отражение в baseline

`bench/native_pdb.py`: bounded offline MSF7 reader, TPI/IPI declarations,
LF_PROCEDURE/ARGLIST/POINTER/MODIFIER/STRUCTURE и DBI PROC/LOCAL.
PE/PDB GUID+age и procedure/export addresses сверяются; manifest hashes корпуса
проверены. Нет DIA DLL, symbol downloads, загрузки PE или автоматического type import.

На каждом из шести build variants reader сопоставил 32/33 source type slots,
12/12 argument counts. Оставшийся callback/function-pointer slot неизвестен
**нашему неполному reader**, а не обязательно отсутствует в PDB.
Оптимизированные location ranges, полные layout/fieldlist, templates/classes,
member functions и большие numeric leaves ещё не реализованы.

В сохранённой матрице `none/pdb` afsj types/counts идентичны во всех шести парах.
Наличие PDB явно богаче наблюдаемого afsj metadata. Это указывает на неполную
видимость/применение информации на этой поверхности; не доказывает, что PDB
полностью игнорируется всеми подсистемами. Причина binding/import/analysis/GUI
ещё не локализована и не исправляется в observation-only этапе.

`quality-release.json`, суммарно по 12 трекам:

| Узкая метрика | Correct | Incorrect | Unknown | Всего |
|---|---:|---:|---:|---:|
| Strict afsj type slots | 68 | 278 | 50 | 396 |
| afsj argument counts | 124 | 20 | 0 | 144 |
| Exported-root entry addresses | 144 | 0 | 0 | 144 |
| Exported-root ends против PDB extents | 140 | 4 | 0 | 144 |

Все **1772** собранные aoj byte rows совпали с соответствующими file-backed
диапазонами PE (0 mismatched, 0 unknown). Это проверяет именно сохранённые bytes,
не полноту code coverage и не корректность декомпиляции.

## Проверки и измерения

ASan: **116 passed, 1 deselected**; исключён только `job_memory_limit`
(конфликт ASan reserve с искусственным Job memory limit, проверяемым в Release).
Полный pytest с decoder Release: **1327 passed, 2 skipped**.
Replay без observer (`replay-performance-final/summary.json`): 20 repeats,
3 warm-ups, 240 пар; все full/semantic/history/stage3 comparisons true,
baseline checks true, implementation unchanged. Incremental private median:
Python **47,23 МиБ**, C++ **26,43 МиБ**, ratio **0,55946**, gate пройден.
Core матрицы median: Python **9,776 с**, C++ **4,438 с**.
Предыдущая незавершённая серия `replay-performance/` прервана tool timeout после
5 матриц; её partial samples сохранены, но в итоговый gate не включены.
Observer (`observer-performance/summary.json`): также 20 repeats, 3 warm-ups,
240 пар; base projection r0/r1, Python restore/semantic всего extended model,
baseline и implementation checks прошли. Incremental private median:
Python **47,36 МиБ**, observer **31,92 МиБ**, ratio **0,67408**, gate пройден
(на 32,59% ниже reference; порог ≤1,10).

| Показатель | Replay без observer | Replay + observer |
|---|---:|---:|
| Incremental parent+child private median | 26,43 МиБ | 31,92 МиБ |
| Incremental parent+child private p95 | 33,31 МиБ | 37,11 МиБ |
| Child peak working set median | 27,30 МиБ | 33,08 МиБ |
| Child peak pagefile median | 23,28 МиБ | 27,47 МиБ |
| Aggregate parent+child private median | 121,29 МиБ | 176,19 МиБ |
| Core матрицы median / p95 | 4,438 / 5,044 с | 6,193 / 6,512 с |
| IPC+client на case median | 187,45 мс | 268,24 мс |

**Описательный overhead:** incremental private +5,50 МиБ (+20,81%), core +39,54%.
Это две последовательные серии, не randomized worker-off/worker-on pairs;
Python control core тоже изменился на +3,39%. Не приписывать весь временной delta
исключительно декодерам: в него входят transaction/model/export/semantic costs.
Absolute aggregate private включает parent harness и оставшиеся parity/restore
objects; в observer-серии Python aggregate тоже вырос до191,19МиБ (с142,01МиБ).
Поэтому absolute cross-series delta не равен isolated native decoder footprint.
Gate по-прежнему incremental; методика и знаменатель не заменены.

Release EXE: 944 128 → 3 691 008 bytes (+2,62 МиБ статических decoder tables/code).
PE imports: только bcrypt, ADVAPI32, KERNEL32 и system synchronization API set;
нет decoder/engine/Python/Qt DLL imports. `binary-inspection.json`.
Сводка с SHA-256 исходных отчётов: `reports/native/decoder-observer/stage-summary.json`,
SHA `c6c3c07a22724625d01ad891b23f6b41d0c1ad1d32be5380ea6b51b0e0b48816`.

Ruff и `git diff --check` прошли. Whitespace/newline собственных untracked
sources/docs и локальные Markdown-ссылки проверены: ошибок нет.
`final-validation.json`: все 267 worker source hashes совпали с build manifest;
Python reference и `bench/native_cpp.py` совпадают с принятым optimization snapshot.
Исходные принятые бинарники и источники сохранены в
`reports/native/decoder-observer/accepted-before/`.

Методика memory gate прежняя: sampled incremental parent+child private commit,
5мс, к отдельному Python reference, 3 warm-ups/20 AB-BA матриц, 240 пар.
Replay без observer проверяется прежним неизменённым `bench/native_cpp.py`.
Observer серия использует **те же** sampler/reference/run_native workload и
материализует полный увеличенный diagnostic model; дополнительные facts не
вычёркиваются ради gate. Совместимость с Python проверяется аддитивной проекцией
r0/r1 и Python restore/semantic полного расширенного model, а не требованием
полного равенства расширенного output decoder-free Python.

Ограничения: x86-32/64, sampled aoj coverage, нет global code discovery,
неполный PDB reader/evaluators, не полноценный sandbox, CMake/frozen/cross-platform
приёмка не завершена. Worker остаётся экспериментальным, GUI default выключен.

### Команды воспроизведения

Новые output paths обязательны; готовые отчёты не перезаписывать.
Не запускать performance одновременно с тестами/ASan/сборками.

```powershell
python dev_tools/decompiler/build_analysis_worker.py --out build/analysis-worker-decoders
python dev_tools/benchmarks/native_decoder_evaluate.py --worker build/analysis-worker-decoders/analysis-worker.exe --out <new-finite.json>
python dev_tools/benchmarks/native_quality_report.py --build reports/native/stage12-20261210/build --measurement reports/native/stage12-20261210/baseline-final --out <new-quality.json>
python -m bench.native_cpp --measurement reports/native/stage12-20261210/baseline-final --golden reports/native/stage3-20261211/baseline-model-final --worker build/analysis-worker-decoders/analysis-worker.exe --out <new-replay-dir> --repeats 20 --warmups 3
python dev_tools/benchmarks/native_decoder_bench.py --input reports/native/cpp-optimization/performance-final/input --worker build/analysis-worker-decoders/analysis-worker.exe --out <new-observer-dir> --repeats 20 --warmups 3
```
