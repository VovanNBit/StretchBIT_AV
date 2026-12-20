# C++23: оптимизация памяти и IPC после принятого replay

Пользователь принял функциональное соответствие C1–C2, но не память (+12,54%).
Отдельно разрешены профилирование/оптимизация/повторная приёмка и synthetic scale
100k/500k/1M. Python reference и baseline остаются независимыми и неизменными.

Подробный документ [NATIVE_CPP_OPTIMIZATION.md](../native/current/NATIVE_CPP_OPTIMIZATION.md).
Исходный результат/коммит: [C1–C2](NATIVE_CPP_STAGE1.md), `f2a7793`.
Main-код по-прежнему не коммитится автоматически.

## Изменения

- Полный generic snapshot C++ заменён row-wise canonical streaming: буфер writer
  32 КиБ, IPC pages256 КиБ, incremental SHA-256, прежний output cap128 МиБ.
- Python освобождает transport buffer до JSON materialization; обычный dict/list
  API, полные snapshot contents, provenance/history/conflicts/unknown не удалены.
- Fact history — copy-on-write между транзакциями. Subject/source ID интернируются
  в model-owned shared pools; confidence — проверенные process-lifetime literals.
- Subject index — sorted vectors указателей на собственные стабильные map nodes.
  Transaction copy перестраивает индекс; validation проверяет принадлежность,
  покрытие и порядок. Указатели не выходят в wire IDs.
- Усилены corrupted-stream guards: decoded page length, Base64, sequence, typed
  count/bytes, digest и обязательные snapshot pages; ошибка закрывает сессию.

Private pipes, non-elevated/non-SYSTEM denial, integrity, suspended→Job→resume,
kill-on-close, hard1GiB/processes1/CPU120s, startup20s/default30s/max120s,
frame16MiB/result128MiB/stderr4MiB/queues не ослаблены.
Политика безопасности вынесена в общий process_security.cpp без изменения проверок.
Нет direct librz/rz-ghidra, GUI default не включён, worker не полноценный sandbox.

## Профилирование и методика

`dev_tools/benchmarks/native_memory_profile.py`: Python tracemalloc live/retained/phase peaks,
раздельные parent/child OS counters, top allocation lines.
`--allocation-profile`: отдельный C++ диагностический build со счётчиками global
new/delete и Expat malloc/realloc/free; attribution по фазе рождения allocation.
Requested bytes не равны OS commit; instrumented profiles не участвуют в gate.
ASan и allocation hooks не смешиваются.

На x64-O2-pdb (6 854 факта) C++ requested peak **45,61 → 20,16 МиБ**,
projection peak **20,81 → 0,67 МиБ**, serialization peak **9,42 → 1,08 МиБ**.
Transaction allocations **525 326 → 246 487**, requested bytes **44,14 → 22,45 МиБ**.
Python extra traced full decode **27,92 → 22,37 МиБ**, semantic decode
**19,16 → 15,49 МиБ**. Сами materialized модели остаются ~29,7 МиБ: их содержимое
не удалялось. Это диагностика, не gate; пики разных фаз не суммировать.

Streaming объединяет row projection/writer/hash в serialize_ms, исключая время
отправки страниц. Core сравнивается по прежней сумме compute+serialize.
Последняя depth-поправка учитывает полный документ (context depth1, rows depth2),
не повышая прежний output depth256; Release/ASan после неё пересобраны/перепроверены.

Артефакты: `reports/native/cpp-optimization/`. Исходные accepted binaries/sources/
client/benchmark сохранены в `accepted-before`; старый финальный summary не перезаписан.

Gate вычисляется прежним неизменённым `bench/native_cpp.py`: median sampled
incremental private parent+child peak относительно baseline parent, 5мс, к Python.
Absolute private и child WS — отдельные показатели, не замена metric.
3 warm-up матрицы, 20 AB/BA матриц, 240 пар. Весь прежний workload materialization/
canonical/hash сохраняется. Новый report helper отказывает при изменении benchmark
или reference hashes и проверяет именно ratio≤1.10.
`method-and-safety-lock.json` подтверждает побайтовое сохранение benchmark,
token checks, Job/pipe launcher, WorkerLimits и protocol/frame/result constants.

## Synthetic storage profile

Отдельный `--storage-experiment` executable без IPC dispatcher; client его отвергает.
Штатный worker fact budget500k не повышен; только standalone storage допускает1M.
Сохраняются ordinary-token/Job1GiB/CPU120s/общий deadline120s.
Это storage/validation/per-row-hash, не export>128MiB через стандартный IPC.

Модели содержат claims/evidence/basis, unknown, конфликты, diagnostics и r1
(changed/unchanged). Все отсортированные fact rows сравниваются с независимым
Python codec/ID oracle; малые cases oracle проверены через прежний ObservationModel.
Ресурсные отказы сохраняются и не исключаются из результатов.

Изолированный storage run (`storage-scale-isolated.json`):

| Фактов | Ingest+r1 | Validate | Fact-row hash | Всего | Private peak |
|---:|---:|---:|---:|---:|---:|
| 100k | 0,891 с | 0,574 с | 0,761 с | 2,227 с | 92,22 МиБ |
| 500k | 4,811 с | 4,213 с | 4,464 с | 13,488 с | 455,59 МиБ |
| 1M | 10,692 с | 9,929 с | 8,525 с | 29,146 с | 909,89 МиБ |

Все три размера завершены; все fact rows/history/evidence совпали с Python-oracle.
1M Job peak ~911,00 МиБ < прежнего1ГиБ. Это один trial/размер, не median/p95.
Промежуточный опыт до interning/index (уже после COW/streaming) также сохранён:
100k ~129,00 МиБ, 500k ~638,45 МиБ, 1M bounded resource-limit за800k.
Не приравнивать synthetic bytes/fact к сложным реальным IR.
Scale fingerprint — все fact rows, но не полный schema/issue oracle; diagnostic
issues сохраняются (25/123/245). Полный schema/issue/provenance parity относится
к прежней реальной матрице144 функций.

## Итог

**Memory gate пройден** по прежней методике: incremental private median
**26,03 МиБ C++ против 47,04 МиБ Python**, ratio0,553369, то есть −44,66% при
допустимых ≤+10%. До оптимизации было +12,54%. GUI default остаётся выключенным.
Ни одна из240 raw пар не превысила1,10; максимальный paired ratio0,64943.

Отчёт `cpp-optimization/performance-final/summary.json`, SHA-256
`f15f9a1fb1197d3aebcfc716f86f0a2b50ff87d35838ce7ad60c6947db08a9e5`,
status=complete; сравнение `cpp-optimization/comparison.json`.
3 прогрева, 20 AB/BA матриц,240 пар, без failed trials; 144/144 функций/67 216 фактов.
Все full/semantic/history/stage3 comparisons=True. Baseline checks=True,
baseline_modified=False, implementation_unchanged=True.

| Показатель | Python до / после | C++ до / после |
|---|---:|---:|
| Core матрицы median | 10,4985 / 6,8172 с | 4,8566 / 3,5971 с |
| Core матрицы p95 | 10,8799 / 7,4564 с | 5,4416 / 3,8464 с |
| Child peak WS median | 59,84 / 59,63 МиБ | 52,97 / 26,68 МиБ |
| Child peak pagefile median | 49,93 / 49,79 МиБ | 51,15 / 23,07 МиБ |
| Incremental parent+child private median | 47,17 / 47,04 МиБ | 53,08 / 26,03 МиБ |
| Absolute parent+child private median | 138,17 / 139,41 МиБ | 145,11 / 119,13 МиБ |

Не приписывать всю разницу времени оптимизации: неизменённый Python после reboot
тоже ускорился. Новый core speedup1,90× к Python (старый2,16×); это не end-to-end.
Дополнительный old-native/client vs new-native/client AB/BA control в одной сессии
выполнен и отделяет эффект кода от разницы окружения, не заменяя gate против Python.

IPC+client median219,52→150,67мс/конфигурацию. Ping median0B0,322→0,208мс,
4KiB0,353→0,274мс,256KiB6,606→4,150мс. Эти временные показатели также зависят
от окружения; p95 4KiB вырос0,372→0,501мс.

### Контроль native-before/after в одной сессии

`native-ab-control.json`, SHA-256
`203e7b6e521490fb7c37bd8da2e73ec45937d305e4f618223edfcea91350c598`.
3 прогрева,20 AB/BA матриц,240 дополнительных пар, без failures, full/semantic
digest совпали. Для before использованы старые client и worker из accepted-before.

| Показатель | Старые | Новые | Изменение |
|---|---:|---:|---:|
| Core матрицы median | 3,5673 с | 3,5977 с | +0,85% времени |
| Core матрицы p95 | 3,6214 с | 3,6980 с | +2,12% времени |
| IPC+client на case median | 146,82 мс | 149,57 мс | +1,87% времени |
| Incremental private peak median | 52,54 МиБ | 25,38 МиБ | −51,69% |
| Child peak pagefile median | 51,15 МиБ | 23,16 МиБ | −54,73% |
| Child peak WS median | 52,62 МиБ | 26,71 МиБ | −49,24% |

Ускорение кода/IPC не подтверждено: экономия памяти сопровождается небольшой
наблюдаемой прибавкой времени. Значимость различий 0,85/1,87% не устанавливалась.
Не выдавать историческое падение секунд после reboot за эффект оптимизации.
Gate пройден основной серией против Python, контроль подтверждает memory effect.

Финальные тесты после depth-поправки: **1295 passed, 2 skipped in 84.96s**.
ASan: **84 passed, 1 deselected in 22.32s**; исключён только искусственный
Job32MiB pressure, выполненный в Release. Ruff/diff и ссылки/whitespace чистые.

Release SHA `4ba156bbfa736fdcbd74f8a75910fc2d0eb4fb636d71d0b0717e4587ac480b75`,
build ID `ca280ec9e89b6995cee10cdd50f2335568afeeceb641065f8383b68faf13aede`.
ASan SHA `58421506636dcf5eece95a8565357d6afacaa7e44d983f75bc5a031390369f60`,
build ID `831b7eaa176ccd0a888226223baccdcc0adf6bdfc8b3e602b716e3227362dd4f`.
