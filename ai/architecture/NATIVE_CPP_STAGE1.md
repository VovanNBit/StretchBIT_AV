# C++23 replay-worker: реализация первого этапа

Статус: C1–C2, отдельный native-worker для модели этапа 3.
Это исходный результат; последующая отдельная
[оптимизация памяти/IPC](NATIVE_CPP_OPTIMIZATION.md) документируется отдельно.
Пользователь одобрил план, **заменил C++20 на обязательный C++23** и принял
отдельное исправление AboutPage. Код main по-прежнему содержит накопленные
незакоммиченные правки; этот docs-коммит не является коммитом исходников.
Совместимость на корпусе подтверждена, но порог `≤+10%` по инкрементальному
совокупному private commit **не пройден**. Worker остаётся экспериментальным.

Основной подробный документ: [NATIVE_CPP_STAGE1.md](../native/current/NATIVE_CPP_STAGE1.md).

## Реализовано

- `native/analysis/`: C++23 FactStore/Entity/Claim/Evidence/Version, canonical codec,
  JSON-importers, Expat `pdgx`, структурные сопоставления и противоречия.
- Перенос всех четырёх модулей: `native_model.py`, `native_normalize.py`,
  `native_pcode.py`, `native_correlate.py`.
- **Python-эталон сохранён неизменным и независимым.** C++ не вызывает его.
- `analyzer/native_worker.py`: непривилегированный supervisor/client.
- `dev_tools/decompiler/build_analysis_worker.py`: MSVC/SDK build с source/config ID, binary/
  compiler/library hashes, командами и исходными снимками.
- `bench/native_cpp.py` / `python -m bench.native_cpp`: replay parity и измерения.
- Новые native/security/benchmark-preparation тесты; GUI и стандартный baseline
  не переключаются на worker автоматически.

У worker нет Python/Qt/librz/Ghidra/Zydis/Capstone dependencies.
Нет исполнения анализируемых образов, system-service RPC или GUI elevation.
Expat 2.11.0 закреплён на `bbdb35e85b68284cb20ad8876c56e9b80175babb`,
MIT (+ CC0 siphash); исходники и license notices сохранены.

## Контракт модели

`native-observation-v1`, те же ID, raw hashes, selectors, claims/basis/confidence,
history, issues, unknown и semantic projection. Объектные деревья используют
owned copy-on-write, но значения/история имеют прежнюю семантику.
Нет pointers движка в ID, winner selection или implicit carry-forward.
RzIL/ESIL/optimized P-code отдельно; CFG byte ranges, instruction ranges и
symbol usepoints не смешиваются. Bigint metadata не проходят через double.

Нормализация транзакционная. При timeout/cancel/protocol failure client уничтожает
сессию и не пытается использовать потенциально неопределённое состояние коммита.
Это observation-only, не semantic solver и не повышение точности C.

## Процесс и IPC

- C++23 (`/std:c++23preview`, compile-time `_MSVC_LANG >= 202302`).
- Private inherited pipes; передаются только stdin/stdout/stderr handles.
- Создание suspended → Job Object → resume; нет fallback без Job.
- Client и сам worker запрещают elevated/SYSTEM; integrity не выше medium.
  Из admin GUI первая версия отказывает, не запрашивает UAC/другого пользователя.
- Job kill-on-close, hard process/job commit 1 ГиБ, active processes=1,
  user CPU≤120 с; default deadline 30 с, startup 20 с, максимум операции 120 с.
- Cooperative cancel с grace и завершением только собственного Job; без
  TerminateThread. Crash/timeout/limit выдаются как ошибки; partial artifacts
  сохраняются в availability/unknown/issues, а не подменяются полной моделью.
- Protocol 1: length-prefixed JSON, монотонные IDs, typed allowlist operations,
  chunk sequence/length/count/hash/final marker.
  Complete — завершение IPC-команды, не semantic success; неполные/неверные
  artifacts явно отмечаются в модели.
- Frame≤16 МиБ, output pages 256 КиБ, streamed result≤128 МиБ, stderr≤4 МиБ,
  bounded queues; base64 overhead ограничивает размер одного input envelope.
- JSON depth128/nodes300k; XML depth128/elements150k; entities150k/facts500k/
  revisions128 и дополнительные work/provenance budgets.
- DTD запрещены, external resolution не включён, команды/пути artifact —
  **evidence**, не инструкция выполнить файл/команду.

**Это не полноценный sandbox.** У процесса остаются ordinary-user права;
Job не блокирует чтение всех пользовательских файлов/сеть. AppContainer/restricted
token — отдельная будущая работа. SYSTEM/драйверы/защита не запускались.

## Проверки и измерения

Финальный полный replay: **144/144 функции в 12 конфигурациях**, 67 216 фактов.
Совпали full models (не только semantic hashes), sources/selectors/raw hashes,
все claims/basis/issues/unknown, повторная ревизия r1 и снимки этапа 3.
Матрица — x86/x64 × Od/O1/O2 × none/PDB, шесть прежних DLL, не 144 бинарника.

Финальный отчёт: `reports/native/cpp-stage1/performance-final/summary.json`,
`status=complete`. Полные модели/ревизии — `parity/<case>/{python,cpp}/`.
Набор включает полную parity, фазовое время, OS memory peaks, supervisor memory
sampling, отдельные IPC ping trials и snapshots исходников. Каждый timing trial
снова проверяет model hash; ошибки не выкидываются из результатов.
Все пять сравнений в каждой конфигурации — true; в 240 измеренных парах
расхождений нет. Baseline module/profile/engine checks — true,
`baseline_modified=false`, `implementation_unchanged=true`. При возобновлении
сессии хеши текущих модулей и обеих сборок совпали с сохранёнными снимками.

Методика: 3 warm-ups, 20 парных AB/BA матриц, свежие процессы, OS cache не сброшен.
Python — отдельный process с прежним normalizer; C++ измеряет core work отдельно
от encode/decode/IPC/Python materialization.
Private commit/peak working set/peak pagefile и Job counters приводятся раздельно.
Сумма private parent+child сэмплируется каждые 5 мс: это приближённый общий пик,
а не сумма «уникальных физических RSS».

Проверены malformed/partial, node/depth limits, DTD/XXE, invalid IPC, allocation
failure в 32-МиБ Job, crash/deadline/cancel, 1 000 float samples, bigint/Unicode,
UTF-16/32 JSON, детерминированные повреждения bytes и immutability истории.
AddressSanitizer выполняется отдельно от performance и полного pytest;
его искусственный 32-МиБ тест deselected из-за потребностей ASan, Release его запускает.
Финальный полный pytest: **1278 passed, 2 skipped in 114.48s**; Ruff пройден.
ASan: **67 passed, 1 deselected in 23.91s** (только Job32MiB pressure).

### Финальная производительность

3 warm-up матрицы, **20 измеренных AB/BA матриц, 240 пар**, без failed trials.

| Показатель | Python | C++23 |
|---|---:|---:|
| Core всей матрицы, median | 10,4985 с | 4,8566 с |
| Core всей матрицы, p95 | 10,8799 с | 5,4416 с |
| Core одной конфигурации, median | 871,29 мс | 419,02 мс |
| Child peak WS, median | 59,84 МиБ | 52,97 МиБ |
| Child peak WS, max | 68,45 МиБ | 64,33 МиБ |
| Child peak pagefile usage, median | 49,93 МиБ | 51,15 МиБ |
| Child peak pagefile usage, max | 60,30 МиБ | 63,39 МиБ |
| Sampled incremental parent+child private peak, median | 47,17 МиБ | 53,08 МиБ |
| Sampled absolute parent+child private peak, median | 138,17 МиБ | 145,11 МиБ |

Core replay быстрее примерно в **2,16×**, но это не ускорение Rizin/декомпиляции/
GUI end-to-end. Таймер включает normalize/validate/projections/canonical hash,
не весь запуск/транспорт/материализацию Python.

**Инкрементальная память связки выросла на 12,54%**, несмотря на меньший WS worker.
Incremental — сэмплируемый пик суммы private commit родителя и child минус private
commit parent перед прогоном. Absolute включает общий benchmark-parent и вырос
примерно на 5,0%; его нельзя подставить вместо incremental, чтобы объявить gate
пройденным. Пики связки приближённые (5 мс), не точные OS high-water counters.

Предварительный memory gate `≤+10%` по incremental не пройден. Не включать worker
по умолчанию: сначала отдельная оптимизация IPC/materialization и повторная
приёмка по памяти, без изменения baseline/эталона или ослабления лимитов.

| IPC ping payload | Median | p95 |
|---|---:|---:|
| 0 байт | 0,322 мс | 0,486 мс |
| 4 КиБ | 0,353 мс | 0,372 мс |
| 256 КиБ | 6,606 мс | 7,891 мс |

Медиана суммы IPC+client времени на конфигурацию — **219,52 мс** по 240 samples;
включает framing/codec/Python materialization, не только системный транспорт.
Не складывать медианы разных распределений для выдуманного end-to-end результата.
Промежуточный `replay-smoke-01` не использовать как финальные измерения.

## Границы этапа и сохранённый backlog

- Первый worker Windows x64/MSVC, не validated cross-platform/frozen release.
- CMake layout есть; проверенная сборка — Python/MSVC helper, без установки SDK.
- Boundary JSON/base64 и полный диагностический export имеют заметную цену;
  нельзя называть этот этап serialization-free или приравнивать core speed к `aaa`.
- Общего пула/memory broker ещё нет: hard limits действуют на один Job, benchmark
  запускает один worker за раз.
- Схемы/координаты/бюджеты ограничены. Редкие malformed Unicode/numeric/parser
  messages могут отличаться от Python; они не вычёркиваются из golden.
- Нет прямой librz интеграции, source bridge/изменения rz-ghidra или ESIL patch.
- Нет stack/type/interprocedural solver, IR evaluator, SMT и новых accuracy claims.
  Type/CFG/boundary/semantic accuracy остаются `null`.

Следующие задачи не потеряны: независимый Zydis/Capstone observer, отдельный
ESIL mandatory-F3/MOVDQU эксперимент и влияние на C; развитие PDB/типовых/границ
эталонов и объективных метрик на оптимизированном коде. Затем, отдельными этапами,
direct collectors/SSA bridge и тяжёлые C++ passes с политикой доверия.
Текущий PDB-трек проверяет совместимость переноса, не точность восстановления типов.

## Команды из main

```powershell
python dev_tools/decompiler/build_analysis_worker.py
python -m bench.native_cpp --measurement reports/native/stage12-20261210/baseline-final --golden reports/native/stage3-20261211/baseline-model-final --out reports/native/cpp-stage1/performance-final --warmups 3 --repeats 20
python dev_tools/decompiler/build_analysis_worker.py --out build/analysis-worker-asan --sanitize
```

Исправление AboutPage задокументировано отдельно в `b1fe510`. Порядок хранения результатов и рабочей памяти обновлён в [регламенте ветки](../operations/DOCUMENTATION_BRANCH.md).
