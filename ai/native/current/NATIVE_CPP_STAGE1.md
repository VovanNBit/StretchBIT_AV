# C++23 native-core: первый этап — replay модели

Состояние: C1–C2, отдельный экспериментальный worker. Это перенос аналитической
модели этапа 3, **не новый lifter и не улучшенная декомпиляция**.
Ниже сохранён исходный результат C1–C2; последующая отдельная оптимизация описана
в [NATIVE_CPP_OPTIMIZATION](NATIVE_CPP_OPTIMIZATION.md).
Python GUI, управление, отображение и пользовательский экспорт сохранены.
Python-эталон и baseline не переписывались; worker в GUI по умолчанию не включён.
Точная совместимость на контрольном корпусе подтверждена. Предварительный порог
роста памяти `не более +10%` **не пройден по инкрементальному совокупному private
commit**; это ограничение не компенсируется ускорением и требует отдельной работы.

## Архитектура

```text
Python benchmark/client                       analysis-worker.exe, C++23
  проверка transcript/hash                    вход только из private pipes
  versioned IPC, deadline/kill ──────────────→ Model / Importer
  bounded page assembly                       Expat pdgx / Rizin JSON adapters
  сравнение с Python reference ←───────────── CorrelationPass / validator
```

| Компонент | Назначение |
|---|---|
| `native/analysis/include/{value,model,importer}.hpp` | Bounded value/codec, Entity/Fact/Claim/Evidence/Version, интерфейс импортера |
| `native/analysis/src/model.cpp` | ID, provenance, качественная достоверность, ревизии, конфликты, semantic projection |
| `native/analysis/src/normalize.cpp` | `afij/afbj/aoj/afvlj/afsj/afxj/pdgj`, partial/unknown, source selectors |
| `native/analysis/src/pcode.cpp` | `pdgx`, отдельный CFG Ghidra, SSA, типы/символы/usepoints, dump-local resolution |
| `native/analysis/src/correlate.cpp` | Те же консервативные структурные связи/проверки этапа 3 |
| `native/analysis/src/worker.cpp` | Протокол, задачи/отмена, транзакционная смена модели, self-check токена |
| `analyzer/native_worker.py` | Python supervisor, private handles, Windows Job, лимиты и диагностика |
| `tools/build_analysis_worker.py` | Воспроизводимая локальная MSVC-сборка, хеши, команды, исходные снимки |
| `bench/native_cpp.py`, `tools/native_worker_bench.py` | Полное парное сравнение и фазовые измерения |

Независимые Python `native_model.py`, `native_normalize.py`, `native_pcode.py`,
`native_correlate.py`, `native_profile.py`, `rizin.py` остаются прежними.
Нативный процесс не импортирует Python и не вызывает Python-нормализатор.
Generic values в claims не являются обещанием полного семантического IR;
будущие решатели/typed IR и индексы — следующие отдельные этапы.

### Владение и идентичность

Модель хранит собственные данные. Объектные деревья используют copy-on-write:
копии ревизий/транзакций разделяют неизменяемые значения, а запись отделяет дерево.
Контекст, объекты, факты, основания, evidence и история не ссылаются на чужие
engine objects. Host pointers не становятся ID.

Сохранён `native-observation-v1`: те же SHA-256 ID и Python-совместимый canonical
codec, `ensure_ascii`, Unicode escapes, порядок ключей/claims/basis/evidence.
JSON integers хранятся десятичными числами без преобразования в double.
Машинные адреса/арифметика имеют проверяемый uint64-домен; generic bigint metadata
не обрезаются до 64 бит. RzIL/ESIL/optimized P-code остаются раздельными.
Наличие/неизвестность/конфликт не подменяют друг друга.

Нормализация выполняется на отдельной копии модели и коммитится после проверки
отмены. При отмене/таймауте/протокольной ошибке supervisor уничтожает сессию:
не предполагает, что поздний ответ однозначно сообщает о состоянии коммита.
Прошлая ревизия не перезаписывается; отсутствующий факт не переносится молча.

## Сборка и запуск

Требуются установленный MSVC и Windows SDK; установка/скачивание в build-команде
не выполняются:

```powershell
python dev_tools/decompiler/build_analysis_worker.py
python -m bench.native_cpp `
  --measurement reports/native/stage12-20261210/baseline-final `
  --golden reports/native/stage3-20261211/baseline-model-final `
  --out reports/native/cpp-stage1/performance-final `
  --warmups 3 --repeats 20
```

MSVC используется с **`/std:c++23preview`**; `_MSVC_LANG >= 202302` проверяется
компиляцией, а не только подписью в manifest. `/MT`, `/O2`, `/W4 /WX`, `/sdl`,
`/guard:cf`, ASLR/DEP. Этот профиль не означает, что MSVC реализует все ISO C++23
library features. CMake-описание структуры присутствует, но текущая проверенная
сборка — Python/MSVC helper; CMake-конвейер с manifest ещё отдельно не проверен.

`build.json` содержит source/config build ID, SHA-256 бинарника, compiler/toolset/
SDK/library identities, точные команды, upstream pins и снимки исходников.
Перед запуском client проверяет бинарник и handshake build ID.

XML: статически собран **Expat 2.11.0**, commit
`bbdb35e85b68284cb20ad8876c56e9b80175babb`, MIT; `siphash.h` — CC0.
Исходники неизменены, per-file hashes и notices сохранены.
См. `native/analysis/THIRD_PARTY.md`.
Ни librz, ни Ghidra, ни Zydis/Capstone на этом этапе в worker не подключены.

## IPC и границы безопасности

Протокол **1** независим от схемы модели. Frame:
4-байтовая little-endian длина + JSON envelope с `protocol/id/op/timeout_ms`.
Стандартные сообщения: ready, complete, chunk, error. ID монотонны;
стрим имеет sequence/count/length/SHA-256 и явное завершение.
`complete` в IPC означает завершение команды, **не** доказанную полноту/точность
анализа: partial/invalid artifacts отражаются в availability/unknown/issues модели.
Текущий boundary codec — JSON + base64 страниц. JSON/XML transcript сохраняется
побайтно. Это намеренный первый совместимый транспорт, не «без сериализации».

Разрешены begin/restore/normalize/validate/export/semantic, bounded ping/canonical/
memory; cancel — отдельное управляющее сообщение. Нет eval, shell, произвольных
команд Rizin, plugin loader, открытия анализируемого PE или системного endpoint.
Команда/locator из transcript — только provenance, не указание выполнить/открыть.

Лимиты:

- 20 с startup, 30 с операция по умолчанию, максимум 120 с;
- 16 МиБ frame; output-страница 256 КиБ исходных bytes, client проверяет её размер;
- 128 МиБ суммарного streamed результата, bounded write/read queues;
- 4 МиБ stderr; переполнение — ошибка, а не скрытая обрезка;
- 1 ГиБ hard process/job commit, один процесс в Job, 120 с user CPU на процесс;
- JSON depth 128 / 300 000 nodes, XML depth 128 / 150 000 элементов;
- 150 000 entities, 500 000 facts, 128 revisions, отдельные claim/evidence/source
  и work-unit budgets. Контроль deadline амортизирован, отмена проверяется часто.

Worker создаётся suspended, назначается Job, только затем resume.
Job kill-on-close обеспечивает завершение при смерти supervisor; ошибка Job
назначения не даёт fallback без лимитов. Cancel кооперативный с bounded grace,
после которого supervisor завершает только собственный Job. Нет TerminateThread.

Два независимых запрета elevated/SYSTEM: до запуска в client и внутри worker.
У worker проверяется integrity не выше medium. Никакого UAC/смены пользователя/
SYSTEM grants; из повышенного контекста первая версия **отказывает**.
Передаются только три pipe handles, окружение ограничено, DLL search сужен.

Это **не AppContainer и не полноценная песочница**: при компрометации процесса
остаются права обычного пользователя на его файлы/сеть. Job не снимает их.
Дальнейшее restricted-token/AppContainer усиление требует отдельного стенда.
Настоящий SYSTEM запуск не выполнялся и не нужен для этих тестов.

DTD запрещаются и raw-проверкой, и DOCTYPE handler, включая UTF-16/32;
external entity resolution не включён. Повреждение/переполнение не трактуется
как успешная пустая модель. Нет исполнения собранных DLL корпуса.

## Сравнительные проверки

Сравниваются **12 конфигураций / 144 функции**, а не 144 разных бинарных файла:
MSVC x86/x64 × Od/O1/O2 × none/PDB, шесть прежних DLL.

Финальный полный replay подтвердил:

- 144/144 функции, **67 216 фактов**;
- exact полные модели со всеми sources/selectors/raw hashes/claims/basis/issues;
- semantic digest и полная повторная ревизия r1 совпадают с независимым Python;
- r0-модели совпадают со снимками принятого этапа 3.

Проверки не вычёркивают provenance/unknown/конфликты ради совпадения.
Для timing-серии каждый trial повторно проверяет hash модели.
Финальные результаты и source fingerprints:
`reports/native/cpp-stage1/performance-final/summary.json`, `status=complete`.
В `parity/<case>/{python,cpp}/` сохранены full/semantic/history модели и metrics.
Измерительный стенд проверяет неизменность `rizin.py`, профиля и всего engine bundle.
Все проверки baseline дали `true`, `baseline_modified=false`;
`implementation_unchanged=true`. После возобновления сессии проверены также текущие
SHA-256 Python-модулей и исходников/бинарников обеих C++-сборок: снимки совпадают.

Полный pytest после финальной сборки: **1278 passed, 2 skipped in 114.48s**.
Ruff пройден; ранее принятый AboutPage fix остаётся зелёным.
AddressSanitizer: **67 passed, 1 deselected in 23.91s**; исключён только искусственный
32-МиБ memory-pressure тест, поскольку ASan требует собственной памяти.
В Release этот тест выполняется и проверяет bounded failure.
Проверены также 1 000 детерминированных float-значений, bigint/Unicode/UTF-16/32,
64 детерминированные мутации raw bytes, история, отсутствие winner/carry-forward,
DTD/XXE, invalid IPC, deadline/cancel, настройки CPU-limit и смерть собственного worker.
Существующий `test_pages_load` остаётся исправленным отдельной прошлой задачей.

## Методика времени, памяти и IPC

Фазы сравниваются отдельно: normalize, validate, full-model projection,
canonical serialization/hash и semantic projection/serialization/hash.
Python работает отдельным процессом и использует неизменённые модули.
C++-таймер измеряет работу ядра, а client отдельно фиксирует encode/decode,
количество bytes и round-trip.

Для IPC есть отдельная серия ping с payload 0 / 4 КиБ / 256 КиБ.
Это стоимость **всей границы**, включая framing/codec/scheduling, не только время
системного WriteFile. `ipc_and_client_ms` включает также сборку/разбор больших
диагностических моделей Python-клиентом.

Измеряются точные OS peak working set / peak pagefile отдельных процессов,
Job peak commit worker и текущая private memory. Дополнительно каждые 5 мс
сэмплируется сумма private commit supervisor+child и её рост над baseline parent.
Это приближённый совокупный пик; не выдавать его за точный process peak и не
складывать RSS как «уникальную физическую память».

3 warm-up матрицы, 20 парных AB/BA матриц, свежие процессы, OS cache не сбрасывается.
Ошибочные trials не удаляются; failure останавливает измерение с диагностикой.
Процессы других программ/power plan не меняются; их влияние полностью не исключено.
Замеры ASan и полного pytest не смешиваются с финальной performance-серией.
Скорость core replay не равна ускорению всего `aaa → pdg`.

### Итоговые числа

**240 измеренных пар** (20 матриц × 12 конфигураций), отдельно 3 прогревочных
матрицы. Неуспешных trials и расхождений в сравнении моделей не зафиксировано.
Значения ниже взяты из финального отчёта, а не промежуточного `replay-smoke-01`.

| Core replay | Python | C++23 |
|---|---:|---:|
| Вся матрица, медиана | 10,4985 с | 4,8566 с |
| Вся матрица, p95 | 10,8799 с | 5,4416 с |
| Одна конфигурация, медиана | 871,29 мс | 419,02 мс |

Отношение медиан времени матрицы — **2,16× в пользу C++**. Core здесь включает
нормализацию, validation, проекции и canonical serialization/hash; он не включает
весь транспорт/материализацию в Python, запуск процессов, анализ Rizin или GUI.
End-to-end ускорение `aaa → pdg` этим экспериментом **не установлено**.

| Память, МиБ | Python | C++23 |
|---|---:|---:|
| Медиана peak working set дочернего процесса | 59,84 | 52,97 |
| Максимум peak working set дочернего процесса | 68,45 | 64,33 |
| Медиана peak pagefile usage дочернего процесса | 49,93 | 51,15 |
| Максимум peak pagefile usage дочернего процесса | 60,30 | 63,39 |
| Медиана сэмплируемого incremental private peak, parent+child | 47,17 | 53,08 |
| Медиана сэмплируемого абсолютного private peak, parent+child | 138,17 | 145,11 |

Incremental — максимум суммы текущего private commit родителя и дочернего
процесса минус private commit родителя в начале прогона. Это оценка дополнительной
памяти связки над baseline benchmark-parent; абсолютная сумма зависит также от
состояния общего harness. Сэмплирование 5 мс может пропустить короткие пики.

**Incremental private peak вырос на 12,54%**, хотя working set самого worker
снизился. Поэтому снижение WS нельзя выдавать за общий выигрыш памяти:
предварительный memory gate `≤+10%` по инкрементальному показателю не пройден.
Абсолютный совокупный private peak вырос примерно на 5,0%; это другой показатель,
не основание скрыть инкрементальную регрессию. Следующий ограниченный шаг перед
включением по умолчанию — оптимизация IPC/materialization и повторная проверка
памяти с явно закреплённой методикой, без ослабления модели/лимитов.

| IPC ping payload | Медиана round-trip | p95 |
|---|---:|---:|
| 0 байт | 0,322 мс | 0,486 мс |
| 4 КиБ | 0,353 мс | 0,372 мс |
| 256 КиБ | 6,606 мс | 7,891 мс |

Медиана суммарного `IPC + client` времени на одну конфигурацию — **219,52 мс**.
Она вычислена по полным 240 samples, включает codec и сборку/разбор больших
диагностических моделей, а не только OS transport. Это не время обработки
одной машинной инструкции или функции. Полный end-to-end показатель нельзя
получить простым сложением медиан разных распределений.

Промежуточный механический перенос не дал автоматического выигрыша памяти;
immutable sharing/COW и амортизация QPC уменьшили накладные расходы при сохранении
parity, но текущая связка всё ещё не прошла обозначенный memory gate.

## Ограничения и следующие согласованные задачи

- Worker пока Windows x64, MSVC/SDK; других платформ/clean-machine/frozen поставки
  этот этап не подтверждает. GUI не переключается на native автоматически.
- Нет прямого librz collector, модификаций rz-ghidra или исправления ESIL.
- Нет SMT/IR interpreter/stack solver/interprocedural propagation/type solver.
- Схема произвольных внешних JSON/XML не считается полностью поддержанной.
  Проверена существующая матрица/fixtures и ограниченный повреждённый корпус.
  Редкие parser/Unicode/numeric error messages могут отличаться от Python;
  нельзя удалять такие различия из golden-проверки. Исходный raw сохраняется.
  В частности, весь набор Unicode decimal-digit spellings Python `int` и
  underflow/overflow произвольных JSON float literals ещё не являются совместимым
  контрактом. Ограничения parser проверяются до построения больших деревьев.
- Математические координаты вне uint64 или переполнение проверяются явно.
  Текстовый bigint metadata не выдаётся за адрес, который можно разыменовать.
- Base64/envelope даёт более строгий фактический предел одной normalize-посылки,
  чем отдельный 16-МиБ artifact budget; больших chunked input uploads пока нет.
- Экспорт строит диагностический снимок, а Python собирает его целиком:
  IPC/materialization и память supervisor — существенные накладные расходы.
- Пула процессов и глобального memory broker пока нет: ограничения относятся
  к одному Job/worker; benchmark использует один worker за раз.
- Число фактов/совпадение моделей **не измеряет точность декомпиляции**:
  type/CFG/boundary/semantic accuracy по-прежнему `null`.

Не потеряны следующие этапы:

1. Независимый Zydis/Capstone observer с operand/boundary/prefix comparisons —
   реализован [отдельным последующим этапом](NATIVE_DECODER_OBSERVER.md).
2. Отдельная работа по ESIL MOVDQU/mandatory F3 и оценке влияния на C,
   без подавления предупреждений или подмены baseline.
3. PDB/типовые и граничные эталоны; оба PDB-трека входят в текущую parity-матрицу,
   но это не полноценная оценка качества использования PDB.
4. Объективные type/CFG/boundary/semantic evaluators, оптимизированные корпуса.
5. Только затем direct librz/hybrid/source bridge и C++ тяжёлые passes,
   с отдельными версиями/регрессиями и политикой доверия.
