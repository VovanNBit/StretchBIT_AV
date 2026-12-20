# C++23: отдельная оптимизация памяти и IPC

Статус: оптимизация и основная приёмочная серия завершены. **Memory gate пройден**:
медиана sampled incremental parent+child private peak 26,03 МиБ против 47,04 МиБ
у Python (−44,66%, допустимо ≤+10%). Методика прежняя; GUI default не включается.
Исходный результат не перезаписывается: [этап C1–C2](NATIVE_CPP_STAGE1.md).

## Зафиксированное «до»

- `reports/native/cpp-stage1/performance-final/summary.json`,
  SHA-256 `13199d4997749644464a0cf2a410d3948747cd8edf37af1a7630ba57faa1ac42`.
- Резерв бинарников/manifest/исходников/client/benchmark:
  `reports/native/cpp-optimization/accepted-before/`.
- 144 функции, 67 216 фактов; exact full/semantic/history/stage3 parity.
- 240 измеренных пар, 3 warm-ups: core матрицы Python 10,4985 с /
  C++ 4,8566 с; incremental private 47,17 / 53,08 МиБ (+12,54%, gate не пройден).

## Отдельное профилирование

`tools/native_memory_profile.py` запускает Python tracemalloc (12 кадров), снимает
живые allocations/retained blocks/phase peaks и раздельные OS counters двух
процессов. Это диагностический запуск, не итоговая timing/gate-серия.
Данные tracemalloc не включают весь native heap Python и сами увеличивают память.

`--allocation-profile` создаёт отдельную C++-сборку: global new/delete requested
byte counters с атрибуцией фазы/времени выделения и Expat malloc/realloc/free hooks.
Counters учитывают освобождение на другом потоке и lifetime между фазами.
Это не точный OS commit: CRT/CNG/stack/allocator headers не равны requested bytes.
Хуки не включаются в Release/ASan; instrumented memory не используется для gate.
Сборки и исходники профиля закреплены manifest/hashes.
Профили закрепляют оптимизационную сборку; последующая финальная поправка depth
меняет только начальную глубину canonical traversal, не lifetime/структуру данных.
Release/ASan после неё пересобраны и заново проверены.

Профилируемый реальный case `x64-O2-pdb`: 6 854 факта, full JSON 5 081 507 байт,
semantic JSON 3 685 634 байта. Raw input 613 170 байт, Base64 817 732 байта.
JSON/XML и сами входные Base64-буферы не единственный и не главный источник пика.

### Обнаруженные источники

- До изменений полная C++ J-проекция снимка: peak requested 20,81 МиБ;
  полный canonical буфер: до 9,42 МиБ. Общий requested peak 45,61 МиБ.
- Transaction phase: 525 326 аллокаций / 44,1 МиБ суммарно запрошенных bytes,
  локальный пик живых allocations 17,23 МиБ. Это не «память только последней
  копии»: атрибуция идёт по фазе рождения, включая сохранённые после commit данные.
- JSON parsing phase: пик 3,41 МиБ; XML tree/Expat phase: пик 1,06 МиБ.
  XML hooks включают библиотеки; parser control allocations до parse относятся
  к внешней normalization phase. Постоянные value trees могут переживать parser.
- Base64 decode phase: пик 0,24 МиБ для данного case; wire-кодек добавляет ~1/3
  bytes и временные страницы, но не объясняет десятки МиБ диагностических деревьев.
- Python после full+semantic materialization удерживает около 29,7 МиБ traced
  объектов. Пик добавочной traced памяти full decode до 27,92 МиБ, semantic
  decode до 19,16 МиБ при удерживаемой full-модели.

### Результат профилирования после всех оптимизаций

| Диагностический показатель, тот же x64-O2-pdb | До | После |
|---|---:|---:|
| C++ total requested peak | 45,61 МиБ | 20,16 МиБ |
| C++ live requested после normalize | 15,93 МиБ | 14,53 МиБ |
| Аллокации transaction phase, накопленно | 525 326 | 246 487 |
| Requested bytes transaction phase, накопленно | 44,14 МиБ | 22,45 МиБ |
| Peak live transaction-attributed allocations | 17,23 МиБ | 8,63 МиБ |
| Peak projection-attributed allocations | 20,81 МиБ | 0,67 МиБ |
| Peak serialization-attributed allocations | 9,42 МиБ | 1,08 МиБ |
| Python extra traced peak full decode | 27,92 МиБ | 22,37 МиБ |
| Python extra traced peak semantic decode | 19,16 МиБ | 15,49 МиБ |
| Python live traced full+semantic | 29,69 МиБ | 29,68 МиБ |

C++ requested peak снизился примерно на 55,8%, но **это не формула memory gate**.
Пики разных фаз не складываются; это атрибуция по моменту выделения. В частности,
при потоковом выводе row projection и serialization чередуются, а outgoing
Base64/envelope allocations могут относиться к вызывающей фазе. Полные счётчики
сохранены в `profile-before-allocations.json` и `profile-after-allocations-final.json`.

В неинструментированном C++-worker (при диагностическом tracemalloc в Python)
private commit после full/semantic снизился примерно с 31,20 до 25,29 МиБ.
Private commit Python под tracemalloc не уменьшается пропорционально traced peak:
включает metadata самого tracer и allocator retention. Сохранение ~29,7 МиБ
материализованных моделей ожидаемо: эти модели и их содержимое **не удалялись**.
Повторная canonical-сериализация Python в исходном benchmark также оставлена.

Сериализация теперь учитывает row projection + writer/hash в `serialize_ms`;
время отправки страниц вычитается из этой фазы и остаётся IPC/client overhead.
Сопоставимая величина core по-прежнему сумма compute+serialize, а не одна
перемещённая подфаза. Внешний измерительный стенд не изменён.

## Изменения без потери данных

1. Canonical writer выдаёт JSON порциями 32 КиБ, snapshot проектируется по одной
   строке, SHA-256 считается инкрементально; IPC-страницы остаются 256 КиБ.
   Нет полной J-проекции/полного сериализованного буфера worker. Wire bytes,
   SHA-256, sequence/count/final marker и предел результата 128 МиБ сохранены.
2. Python освобождает проверенный bytearray до JSON materialization, а также
   завершённые временные input/output buffers. Возвращаемые модели остаются
   обычными полными Python dict/list: интерфейс и diagnostic contents не урезаны.
3. История факта разделяется между транзакционными копиями через owned COW.
   Запись отделяет только историю затронутого факта; прошлая ревизия неизменна.
4. Subject index использует отсортированные векторы указателей на собственные
   стабильные map nodes вместо отдельного RB-tree узла и копии ID на каждый факт.
   На транзакционной копии индекс перестраивается; validate проверяет coverage,
   порядок и принадлежность pointer этому Model. Wire ID не содержит указателей.
5. Усилена проверка corrupted streams в Python: Base64, decoded page length,
   type/count/sequence/hash, обязательные страницы снимка. Неверный поток закрывает
   сессию. Ограничения не повышались и не стали advisory.

### Рассмотренные варианты

- String interning: subject/source ID интернируются в model-owned pools и
  удерживаются shared ownership между транзакциями/history. Нет глобального
  unbounded pool; число ключей ограничено зарегистрированными entities/sources.
  Confidence хранится view на одну из четырёх проверенных process-lifetime literals.
  Уникальные fact ID, произвольные values/basis/selectors массово не интернируются:
  сильный pool для преимущественно уникальных строк увеличивал бы расходы.
- Flat/hash containers: могут сократить стоимость отдельных узлов, но требуют
  сохранения стабильного canonical порядка и регрессионной проверки индексов.
  Применён локальный compact vector index, а не массовая замена всех контейнеров.
- Binary IPC/отказ от Base64: не нужен для устранения главного измеренного пика.
  Protocol 1/JSON/XML остаются; бинарный transport не внедрён.
- Ленивый Python snapshot мог бы экономить больше, но изменил бы API/методику
  сравнения. Полная materialization и benchmark workload оставлены прежними.

## Сохранение безопасности и внешнего контракта

`reports/native/cpp-optimization/method-and-safety-lock.json` фиксирует:

- побайтово тот же `bench/native_cpp.py`;
- то же тело C++ token/integrity/Job/DLL self-check (вынесено в общий файл);
- побайтово те же Python token checks и класс Job/private-pipe process launcher;
- тот же WorkerLimits dataclass и protocol/frame/result constants.

Обычный handshake дополнительно сообщает max_facts=500000, что проверено тестом.
Новый код не открывает дополнительных файлов/команд/engine APIs.
Ни общий пул процессов, ни memory broker, ни AppContainer на этом этапе не добавлены.
Job по-прежнему не является полноценной песочницей ordinary-user файлов/сети.

## Масштабируемость: отдельный эксперимент

`--storage-experiment` собирает отдельный executable, не IPC-worker.
Штатный fact limit остаётся 500 000; experimental storage имеет 1 000 000.
В build profile нет worker dispatcher; обычный client отвергает такой manifest.
Проверки ordinary-token/integrity/Job общие и не ослаблены. Job commit 1 ГиБ,
CPU и общий wall deadline 120 с сохраняются. Work accounting — bounded batches,
не отключённый контроль. Стандартные frame/result/input limits не повышаются.

100k/500k/1M synthetic models содержат evidence/basis, unknown каждые 11 фактов,
второе конфликтующее утверждение каждые 97, diagnostic marker каждые 4 096,
r1 для каждого восьмого факта (changed и unchanged). Проверяется весь отсортированный
поток fact rows с history/claims/evidence независимым Python codec/ID oracle.
Oracle отдельно проверяется на неизменённом ObservationModel малыми pytest cases.

Это тест хранения/validation/per-row hashing, не обещание экспорта миллионной
модели через IPC: её полный JSON превосходит стандартный 128-МиБ предел.
Отказы по ресурсам сохраняются как результат, не исключаются из отчёта.

### Масштабирование после оптимизации, отдельный изолированный запуск

Отчёт `reports/native/cpp-optimization/storage-scale-isolated.json`; на время
нативных trials pytest/ASan/сборки/основной benchmark не запускались.
Каждый размер — свежий процесс; Python-oracle исполняется после его завершения.
Время ниже диагностическое (один trial на размер), не median/p95.

| Фактов | Ingest с r1 | Validate | Полный fact-row hash | Всего C++ | Private peak | Peak WS |
|---:|---:|---:|---:|---:|---:|---:|
| 100 000 | 0,891 с | 0,574 с | 0,761 с | 2,227 с | 92,22 МиБ | 93,53 МиБ |
| 500 000 | 4,811 с | 4,213 с | 4,464 с | 13,488 с | 455,59 МиБ | 446,21 МиБ |
| 1 000 000 | 10,692 с | 9,929 с | 8,525 с | 29,146 с | 909,89 МиБ | 886,73 МиБ |

Все три размера завершены, все fact-row SHA-256 совпали с Python-oracle.
Для 1M Job peak commit — 955 252 736 байт (~911,00 МиБ), ниже прежнего 1-ГиБ cap.
Память растёт почти линейно (около 954 bytes private commit на факт на 1M в этом
конкретном synthetic workload), время validation/index lookup — с log n составляющей.
Это не обещание тех же bytes/fact для сложных реальных P-code values.
Hash scale-oracle покрывает fact rows с history/claims/evidence, не весь schema
snapshot; diagnostic issues сохранены в storage-модели (25/123/245 по размерам),
но отдельного миллионного full-issues/schema oracle здесь нет. Полный schema/
issues/provenance parity проверяется прежней реальной матрицей 144 функций.

Сохранён промежуточный опыт `storage-scale-after.json` **до** interning/pointer
index (но уже после streaming/COW): 100k ~129,00 МиБ, 500k ~638,45 МиБ;
1M получил `resource-limit` при продвижении за 800k, не был выкинут из результатов.
Финальная модель с тем же наполнением помещается без поднятия Job-лимита.
`storage-scale-final.json` — дополнительный correctness-run при параллельных
проверках; для итогового времени используется именно isolated, не он.

## Финальная приёмка

Отчёт `reports/native/cpp-optimization/performance-final/summary.json`,
SHA-256 `f15f9a1fb1197d3aebcfc716f86f0a2b50ff87d35838ce7ad60c6947db08a9e5`,
`status=complete`. Сравнение со старым результатом — `comparison.json`.

**3 warm-up матрицы, 20 измеренных AB/BA матриц, 240 пар**, без failed trials.
144/144 функции, 67 216 фактов. Во всех 12 конфигурациях совпали full model,
semantic, full r1 history, history semantic и stage3 full model. Каждый timing
trial снова сравнил model hash; sources/selectors/raw hashes, basis, evidence,
claims, history, conflicts, unknown и diagnostic issues не вычёркивались.

`implementation_unchanged=true`, `baseline_modified=false`; все проверки
`rizin.py`, `native_profile.py`, engine bundle — true. Python reference и
`bench/native_cpp.py` побайтово прежние. Security/IPC/time/memory limits сохранены;
librz/rz-ghidra не интегрируются.
В streaming учитывается глубина полного документа (context depth1, rows depth2),
а не обнулённая глубина каждой строки; прежний output depth256 не повышен.

### Основная серия: Python против C++

| Показатель | Python до | C++ до | Python после | C++ после |
|---|---:|---:|---:|---:|
| Core всей матрицы, median | 10,4985 с | 4,8566 с | 6,8172 с | 3,5971 с |
| Core всей матрицы, p95 | 10,8799 с | 5,4416 с | 7,4564 с | 3,8464 с |
| Child peak WS, median | 59,84 МиБ | 52,97 МиБ | 59,63 МиБ | 26,68 МиБ |
| Child peak pagefile usage, median | 49,93 МиБ | 51,15 МиБ | 49,79 МиБ | 23,07 МиБ |
| Sampled incremental parent+child private peak, median | 47,17 МиБ | 53,08 МиБ | 47,04 МиБ | 26,03 МиБ |
| Sampled absolute parent+child private peak, median | 138,17 МиБ | 145,11 МиБ | 139,41 МиБ | 119,13 МиБ |

Memory gate: **26,0332 / 47,0449 = 0,553369 ≤ 1,10**, то есть −44,66% к
одновременно измеренному Python-эталону. До оптимизации было +12,54%.
Native incremental peak относительно своего сохранённого «до» снизился примерно
на 50,96%. Absolute и child WS не подставлялись вместо incremental metric.
Оценка aggregate peaks по-прежнему sampled каждые 5 мс, а не точный OS high-water.
Дополнительная проверка raw trials: **0 из 240 пар** превысили ratio1,10;
максимальное отношение incremental C++/Python в отдельной паре — 0,64943.
Это не меняет заранее выбранную формулу gate по отношению медиан.

В новой серии core C++ быстрее Python примерно в **1,90×**. Сравнение абсолютных
секунд между двумя датами **не доказывает**, что весь переход 4,8566→3,5971 с
получен оптимизацией: неизменённый Python тоже стал заметно быстрее
(10,4985→6,8172 с). Power plan/частоты/OS cache не контролируются полностью.
В старой серии отношение было 2,16×; этот относительный показатель не улучшился.
Это также не измерение ускорения `aaa → pdg`/GUI end-to-end.

Для отделения изменений кода от разницы окружения выполнена дополнительная
контрольная AB/BA-серия old native+old client против new native+new client в одной
сессии. Она не заменяет memory gate против Python и не меняет его методику.

| IPC ping | Median до / после | p95 до / после |
|---|---:|---:|
| 0 байт | 0,322 / 0,208 мс | 0,486 / 0,295 мс |
| 4 КиБ | 0,353 / 0,274 мс | 0,372 / 0,501 мс |
| 256 КиБ | 6,606 / 4,150 мс | 7,891 / 4,750 мс |

Медиана суммы IPC+client на конфигурацию: **219,52→150,67 мс**. Кодек/сборка/
материализация включены, системный transport отдельно не изолирован. Нельзя
приписывать всю разницу улучшению транспорта: ping и Python тоже зависят от
окружения; p95 4-КиБ ping в новой серии даже выше.

### Контрольное «до/после» в одном окружении

`tools/native_cpp_ab.py` загрузил сохранённые старые client и benchmark из
`accepted-before`, а не подставил новый клиент к старому worker. Сам benchmark
побайтово совпадает с текущим. Каждый trial выполнял прежние full/semantic
export/materialization/canonical/hash и сравнивал digest обеих версий.

Отчёт `native-ab-control.json`, SHA-256
`203e7b6e521490fb7c37bd8da2e73ec45937d305e4f618223edfcea91350c598`:
3 warm-up матрицы, **20 AB/BA матриц, 240 дополнительных пар**, status=complete.
Все full/semantic digest совпали; failed trials нет.

| Показатель контрольной серии | Старые worker+client | Новые worker+client | Изменение |
|---|---:|---:|---:|
| Core матрицы, median | 3,5673 с | 3,5977 с | +0,85% времени |
| Core матрицы, p95 | 3,6214 с | 3,6980 с | +2,12% времени |
| IPC+client на конфигурацию, median | 146,82 мс | 149,57 мс | +1,87% времени |
| Incremental private peak, median | 52,54 МиБ | 25,38 МиБ | −51,69% |
| Child peak pagefile usage, median | 51,15 МиБ | 23,16 МиБ | −54,73% |
| Child peak WS, median | 52,62 МиБ | 26,71 МиБ | −49,24% |

**Вывод по времени:** подтверждённого ускорения ядра/IPC от этой оптимизации нет.
Наблюдается небольшая прибавка времени при более чем двукратном снижении
инкрементальной памяти. Статистическая значимость различий 0,85/1,87% отдельно
не устанавливалась; это описательные значения, а не доказанная регрессия для
всех workloads. Уменьшение абсолютных секунд исторического «до» было бы неверно
полностью приписывать изменениям кода. Memory gate подтверждён независимо основной
серией против Python, а контроль подтверждает сам эффект экономии памяти.

### Проверки и идентичность сборок

- Финальный полный pytest после depth-поправки: **1295 passed, 2 skipped in 84.96s**.
- Финальный ASan (worker/scale-oracle/report tests): **84 passed, 1 deselected
  in 22.32s**. Исключён только искусственный Job32MiB memory-pressure из-за
  собственных расходов ASan; в Release полный suite этот тест выполняет.
- Ruff пройден; собственные новые файлы проверены на whitespace/final newline,
  локальные ссылки корректны. git diff --check не обнаружил ошибок.
- Release SHA-256 `4ba156bbfa736fdcbd74f8a75910fc2d0eb4fb636d71d0b0717e4587ac480b75`,
  build ID `ca280ec9e89b6995cee10cdd50f2335568afeeceb641065f8383b68faf13aede`.
- ASan SHA-256 `58421506636dcf5eece95a8565357d6afacaa7e44d983f75bc5a031390369f60`,
  build ID `831b7eaa176ccd0a888226223baccdcc0adf6bdfc8b3e602b716e3227362dd4f`.

PE audit финального Release: x64, DLL flags0xc160, imports только
bcrypt/ADVAPI32/KERNEL32/system synchronization; нет engine/Python/Qt imports.
Исходники после финальных проверок не меняются во время timing-серии.

### Оставшиеся ограничения

Worker остаётся экспериментальным и выключенным по умолчанию. Gate подтверждён
на зафиксированной матрице, не для всех произвольных PE/корпусов/нагрузок.
Миллионный standalone storage profile не отменяет штатные 500k facts / 128MiB
result limits и не является million-fact production IPC support.
Нет AppContainer, глобального memory broker, clean-machine/frozen/cross-platform
приёмки. Семантическая accuracy по-прежнему `null`: оптимизация не исправляет
ESIL/lifter/type recovery. Zydis/Capstone observer, ESIL MOVDQU/mandatory F3,
PDB/type/boundary oracles и объективные accuracy metrics остаются отдельным backlog.

Последующее состояние observer-части этого backlog описано в
[отдельном отчёте Zydis/Capstone](NATIVE_DECODER_OBSERVER.md). Это не меняет
исторические бинарники, методику или принятые результаты оптимизации выше.

### Команды

```powershell
python dev_tools/decompiler/build_analysis_worker.py
python dev_tools/decompiler/build_analysis_worker.py --out build/analysis-worker-profile-after --allocation-profile
python dev_tools/benchmarks/native_memory_profile.py --prepared reports/native/cpp-stage1/performance-final/input/x64-O2-pdb.json --worker build/analysis-worker-profile-after/analysis-worker.exe --out <new-profile.json>
python dev_tools/decompiler/build_analysis_worker.py --out build/analysis-storage-experiment --storage-experiment
python dev_tools/experiments/native_storage_scale.py --executable build/analysis-storage-experiment/analysis-storage-experiment.exe --out <new-scale.json>
python -m bench.native_cpp --measurement reports/native/stage12-20261210/baseline-final --golden reports/native/stage3-20261211/baseline-model-final --out reports/native/cpp-optimization/performance-final --repeats 20 --warmups 3
python dev_tools/benchmarks/native_optimization_report.py --before reports/native/cpp-stage1/performance-final/summary.json --after reports/native/cpp-optimization/performance-final/summary.json --out reports/native/cpp-optimization/comparison.json
python dev_tools/benchmarks/native_cpp_ab.py --accepted reports/native/cpp-optimization/accepted-before --input reports/native/cpp-stage1/performance-final/input --out reports/native/cpp-optimization/native-ab-control.json --repeats 20 --warmups 3
```

Финальные output paths нельзя перезаписывать при повторном эксперименте.
Профилирование/ASan/pytest/storage trials не запускать параллельно приёмочной
timing-серии. Эксперименты не выполняют исследуемые EXE/DLL.
