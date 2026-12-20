# Независимый C++23 Zydis/Capstone observer

12.12.2026, main HEAD `7fe5685` + незакоммиченные изменения рабочего дерева.
Это справка о реализации, не утверждение о наличии кода в этом коммите.
Исходники и лицензии поставки остаются в main; основной документ:
[NATIVE_DECODER_OBSERVER.md](../native/current/NATIVE_DECODER_OBSERVER.md).

## Граница этапа

Только opt-in observation: `NativeWorker.observe_x86(address, revision="r0")`
и одноимённая IPC-команда. Обычный normalize/replay не вызывает декодеры.
Нет автоматических типов/аргументов/CFG/стековых уточнений, изменений ESIL или
Ghidra C, direct librz/rz-ghidra и включения GUI worker по умолчанию.
Python reference и baseline сохранены независимо.

## Зависимости и build

- Zydis 4.1.1: `a2278f1d254e492f6a6b39f6cb5d1f5d515659dc`, MIT.
- Zycore: `0b2432ced0884fd152b471d97ecf0258ff4d859f`, MIT.
- Capstone 5.0.9: `022575848782a4801fd150fdbc927effcbca0864`,
  BSD-3-Clause и LLVM University of Illinois/NCSA.
- Capstone 6 Alpha11 не выбран: Alpha не заменяет выбранный stable ABI.
- Отдельный source-fetch helper проверяет archive/file SHA-256 и Git blob IDs;
  build offline, upstream source bytes и license/header notices сохранены.
- Native C API + matching vendored headers, static `/MT`, C++23 worker.
  Zydis decoder с AVX512/KNC, без encoder/formatter; Capstone только x86-32/64,
  DETAIL, без DIET/ATT/SKIPDATA. Есть runtime/header version/feature guards.
- `/Brepro`, повторный Release build побайтно одинаков в том же каталоге/toolchain:
  SHA `3b5661dfb438380b2b29cc8ec3c07fabcba51cd268fb618e5bc2e200c74e616d`.
  Межмашинная/межкаталожная воспроизводимость не проверена. Проверенный путь —
  MSVC Python helper; CMake layout синхронизирован, отдельно не принят.

## Независимость, provenance и сравнения

Декодеры проходят contiguous regions существующих aoj byte claims собственными
границами/длинами; Rizin sizes не являются шагом декодирования. Gaps не заполняются,
ambiguous bytes исключаются с диагностикой и сохранением claims, на failure
region останавливается без skipdata/resync.

**Независимы декодеры, но покрытие aoj-seeded:** нет global PE collector,
function discovery или доказательства отсутствия кода вне sampled regions.
Внешняя finite quality-проверка сравнила 1772 aoj rows с PE file bytes:
0 mismatched, 0 unknown. PE не загружался и не исполнялся.

Схема `native-observation-v1` прежняя; аддитивные каналы `zydis`, `capstone`,
`decoder-comparison`. Facts включают operands/widths, registers, memory addressing,
LEA-vs-dereference, targets, flow, prefixes, repeat/lock, availability и сравнения.
Сохраняются source versions/pins/digest, selectors, input fact basis, r0/r1 history,
unknown и конфликтующие claims. Старые facts не переписываются.

Сравнения разделяют contradiction (сравнимые несовместимые значения),
representation (aliases/default segments/implicit operands/API metadata)
и unsupported/unknown. Consensus двух декодеров не является accuracy oracle.

F3/MOVDQU `f3410f6f0480` / `f3410f6f0488`: mandatory, repeat=false,
нет записи RCX/ECX в decoder metadata. Старый ESIL counter/GOTO отмечается
`mandatory-f3-repetition-claim`, но не выполняется и не исправляется.

## Независимые evaluators и PDB

`bench/native_accuracy.py`, ручные `decoder_oracles.json` / `type_oracles.json`,
`dev_tools/benchmarks/native_decoder_evaluate.py`, `dev_tools/benchmarks/native_quality_report.py`.
20 byte fixtures (18 positive/2 negative) прошли на обоих декодерах; проверки
boundaries/lengths/mnemonics, заданных memory/prefix/target полей и finite CFG.
Это не arbitrary-binary accuracy. Unknown остаётся в знаменателе.

`bench/native_pdb.py`: bounded offline MSF7 TPI/IPI/DBI reader без DIA/downloads,
PE execution и auto type import. GUID/age и procedure/export addresses сверены.
В каждом из 6 variants: 32/33 source type slots, 12/12 argument counts.
Callback/function-pointer slot неизвестен **нашему неполному reader**, не обязательно
отсутствует в PDB. Нет полных layouts/fieldlists, optimized location ranges,
templates/member functions/сложных CodeView forms.

Сохранённые afsj types/counts идентичны в none/pdb во всех шести парах. Наличие
PDB богаче этой поверхности metadata, но причина import/binding/analysis/GUI
ещё не локализована. Нельзя утверждать полное игнорирование PDB всем конвейером.

По 12 трекам: strict afsj types 68 correct/278 incorrect/50 unknown из 396;
argument counts 124/144; exported-root entries 144/144, ends 140/144.
Это source-contract metadata и PDB extents, не точность конечного Ghidra C
и не global function-boundary precision/recall. General semantic accuracy и
native high-level type accuracy по-прежнему `null`.

## Проверки и память

ASan: 116 passed, 1 deselected (`job_memory_limit` проверяется в Release).
Полный pytest с decoder Release: 1327 passed, 2 skipped.
Replay-серия завершена: 20 repeats/3 warm-ups/240 пар; full/semantic/history/stage3
parity сохранена, baseline/implementation unchanged. Incremental private median
Python 47,23 МиБ / C++ 26,43 МиБ, ratio 0,55946, gate PASS; matrix core 9,776/4,438 с.
Observer-серия завершена отдельно. Первый replay-прогон прерван tool timeout
после 5 матриц, partial сохранён и не используется для финального gate.
Memory gate прежний: sampled incremental parent+child private commit, 5мс,
≤1.10 к отдельному Python reference, AB/BA. Полный увеличенный observer output
материализуется; facts не вырезаются ради gate. Отдельно проверяются base r0/r1
projection и Python restore/semantic всего extended model.

Observer: 20 repeats/3 warm-ups/240 пар; все 12 cases r0/r1 base projection неизменны,
full extended Python semantic совпал; baseline/implementation unchanged.
Incremental private median Python 47,36 МиБ / observer 31,92 МиБ, ratio 0,67408,
gate PASS (−32,59% к reference). Core matrix median 10,108/6,193 с.

| Показатель | Replay без observer | Replay + observer |
|---|---:|---:|
| Incremental private median | 26,43 МиБ | 31,92 МиБ |
| Child peak WS median | 27,30 МиБ | 33,08 МиБ |
| Child peak pagefile median | 23,28 МиБ | 27,47 МиБ |
| Aggregate parent+child private median | 121,29 МиБ | 176,19 МиБ |
| Matrix core median / p95 | 4,438 / 5,044 с | 6,193 / 6,512 с |
| IPC+client median/case | 187,45 мс | 268,24 мс |

Off/on описательно: incremental +5,50 МиБ (+20,81%), core +39,54%. Это две
последовательные серии, не randomized worker-off/worker-on pairs; Python control
core тоже +3,39%. Delta включает transaction/model/export/semantic, не только
decoder calls. Absolute aggregate включает parent harness/retained parity/restore
objects; Python aggregate тоже вырос 142,01 → 191,19 МиБ. Нельзя считать absolute
cross-series delta isolated native decoder footprint. Gate остаётся incremental.

Findings r0: 1772 native comparisons (528 agreement / 754 representation /
490 unsupported / 0 contradiction). Length/repeat/lock согласованы во всех 1772.
474 operand comparisons неполны (в том числе access metadata), 28 mnemonic пар
вне текущих alias rules. Все 3544 aoj/native comparisons top-level unsupported
из-за отсутствующих repeat/lock/register metadata, но length 3544 agreement
и direct-target 428 agreement видны по полям.
Четыре новых MOVDQU/ESIL issues: два адреса 0x180001150/0x180001160 × none/pdb x64-O2.
Нельзя выдавать unsupported или decoder agreement за semantic accuracy.

Facts 67 216 → 74 592; JSON r0 суммарно 49 191 026 → 57 483 992 bytes,
весь output измеряется. Release EXE 944 128 → 3 691 008 bytes (+2,62 МиБ),
imports только system DLLs. Ruff/diff, whitespace/newline и local links прошли;
267 worker source hashes совпали с manifest, Python reference и benchmark
не изменились против accepted optimization snapshot.
Сводка `stage-summary.json`, SHA-256
`c6c3c07a22724625d01ad891b23f6b41d0c1ad1d32be5380ea6b51b0e0b48816`.

Отчёты main: `reports/native/decoder-observer/`; accepted optimized binaries,
manifests/sources/client/benchmark сохранены в `accepted-before/`.
Worker остаётся экспериментальным и default-off независимо от gate.
