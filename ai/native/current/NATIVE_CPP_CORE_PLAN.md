# План C++-ядра native-декомпиляции после этапов 1–3

Дата исследования: **11.12.2026**. Статус: **предложение, не реализация**.
Python GUI, управление заданиями, представление и экспорт остаются на Python.
StretchBIT целиком не переписывается. Код анализатора, baseline, зависимости и
сборка в этой задаче не менялись; C++-прототип не собирался.

Уточнение после одобрения плана: пользователь выбрал **C++23 основным стандартом**
и разрешил C1–C2. Текущая replay-реализация и проверки описаны отдельно:
[NATIVE_CPP_STAGE1](NATIVE_CPP_STAGE1.md). Ниже сохранён исходный план; его
рекомендация C++20 заменена этим решением, прямые integrations остаются будущими.

Предварительное отдельное исправление AboutPage завершено:
[причина, история и проверки](../../audits/KNOWN_APPINFO_SUPERVISOR_2026-12-11.md).
Полный pytest после него: **1204 passed, 2 skipped**. Это исправление UI,
не изменение декомпиляции.

## 1. Рекомендуемое решение

Создавать **собственное аналитическое ядро на C++20** в отдельном непривилегированном
worker-процессе. C++23 — допустимый дополнительный профиль, а не обязательное
условие первой версии. Использовать librz/rz-ghidra как поставщиков анализа/IR,
Zydis/Capstone — как декодеры; собственными будут модель фактов, сопоставление,
индексы и будущие алгоритмы. На этом шаге не переписывать SLEIGH, lifter,
оптимизатор Ghidra или генератор C.

Миграция проходит по двум независимым осям:

1. **Перенос Python-модели на C++ с теми же входами.** Вначале читаем существующий
   JSON/XML transcript и добиваемся точного совпадения с Python.
2. **Замена получения данных на нативные API.** Только после первого пункта
   убираем промежуточный текст внутри candidate-процесса и отдельно доказываем,
   что адаптер не потерял/не переосмыслил данные.

Совмещать смену языка, сборки движка, формата, алгоритма и исправление ESIL в один
эксперимент нельзя: источник изменения результата станет неразличим.

```text
Python: GUI / задания / supervisor / диагностика / представление / экспорт
    |                         |
    | ограниченный IPC        +-- прежний Rizin-процесс: standard baseline
    v
analysis-worker.exe (обычный пользователь, отдельный Job Object)
    входной файл как данные, без исполнения
    librz adapter ---- rz-ghidra adapter ---- Zydis / Capstone adapters
                \       owned snapshots       /
                 собственная типизированная модель
                 индексы / сопоставление / C++ passes
                 ограниченные страницы результата
```

Это **не** привилегированное системное ядро StretchBIT из `service/`.
Новый worker не получает endpoints службы, пароли, grants, process-memory handles,
драйверы, VPN, доступ к карантину или возможность выполнять системные команды.
Не подключать библиотеки декомпилятора через pybind11 в GUI/службу.
Существующий `scanner._native` (C++17, `setup.py`) остаётся отдельным компонентом.

## 2. Что уже является опорой

| Этап | Что сохраняется |
|---|---|
| 1 | `rizin-standard-v1`, алгоритм `aa/aaa → pdg`, диагностика, SHA-256 кэша, сериализация операций, таймауты и лимиты |
| 2 | Корпус, готовые DLL/PDB, хеши комплекта и исходников, raw transcript, парные измерения |
| 3 | `native-observation-v1`, Python-нормализатор, стабильная проекция, происхождение/история, неизвестность и расхождения |

Baseline: `aaa` до 16 МиБ включительно, иначе `aa`; до 20 000 функций,
`pdb.autoload=0`, `ghidra.verbose=true`. Его комплект не заменять candidate-сборкой.
Не исправлять ESIL и не добавлять типовые уточнения под прежним ID профиля.

Контрольная матрица этапа 3: **144 функции / 12 сессий**, 67 216 фактов,
1 772 наблюдения инструкций, 1 942 P-code-операции, 5 282 соответствия.
Зафиксированы 194 расхождения, два неоднозначных блока, 132 unknown-утверждения.
Это golden-результаты воспроизводимости, **не ground truth семантики программы**.
Type/CFG/boundary accuracy остаются `null`.

Перед реализацией сохранить manifest и снимки всех Python-эталонов, тестов,
корпуса и candidate-toolchain. Одного HEAD `7fe5685` недостаточно:
значительная часть принятой реализации сейчас находится в рабочем дереве,
включая untracked-файлы. Не коммитить/удалять эти правки автоматически.
Python-эталон оставить рабочим, без перенаправления на C++ под тем же именем.
Исправления общей спецификации проводить отдельно в обеих реализациях.

## 3. Область переноса

Имена C++-компонентов ниже предлагаются, файлов ещё нет.

| Python | C++-ответственность | Требование первой версии |
|---|---|---|
| `native_model.py` | `ImageContext`, `FactStore`, `Entity`, `Claim`, `Evidence`, `RevisionStore`, validator | Тот же контракт ID, история, отсутствие implicit carry-forward |
| `native_normalize.py` | `ReplayImporter`, затем `RizinSnapshotImporter` | Все каналы, partial/unknown/invalid, без подстановки отсутствующих данных |
| `native_pcode.py` | `PdgxReplayImporter`, затем `GhidraSnapshotImporter` | SSA и CFG отдельно от RzIL; dump-local ссылки не попадают в ID |
| `native_correlate.py` | `CorrelationPass`, `ConstraintChecks` | Те же правила/основания/расхождения; сначала без «улучшения» эвристик |
| `bench/native_observe.py` | Остаётся Python-эталоном и orchestration; новый клиент worker добавляется позднее | Старый `observe` не меняет значения по умолчанию |

Предлагаемая будущая структура: `native/analysis/{model,adapters,passes,ipc,worker,tests}`
с отдельным CMake-проектом; Python-клиент — отдельный модуль в `analyzer/`.
Не объединять его с AMSI/minifilter/WinDivert и не менять `setup.py` ради worker.

### Представление данных

- Типизированные адреса: образ/пространство/разрядность/единица измерения,
  отдельно image VA, storage offset и смещение стека от entry SP.
- Раздельные типы для байтового диапазона Rizin, диапазона адресов инструкций
  Ghidra и usepoint range символа. `entry - 1` может быть служебным usepoint.
- `Unknown(reason)`, отсутствующее поле, `null`, пустая коллекция и конфликт —
  разные состояния. Достоверность qualitative, не вероятность.
- Факт содержит все утверждения, producer, основания и evidence. История append-only;
  отсутствие факта в новой ревизии не подставляет старое утверждение.
- RzIL AST, ESIL и оптимизированная P-code SSA — разные dialect/phase.
  `empty`/неподдержанный opcode не превращается в NOP.
- Compact handles внутри процесса, строковый interning и arena/PMR для снимков.
  Публичные стабильные ID не зависят от этих handles или порядка hash-map.
- Независимое владение снимками: ни `RzAnalysisOp*`, ни `Funcdata*`, ни строки
  библиотек не переживают владельца в собственной модели.

Первая C++-модель не обязана воспроизводить Python dict-структуру в памяти.
Generic value/DOM допустимы в replay/legacy-экспорте; центральная модель и
горячие алгоритмы не должны постоянно сериализовывать/парсить JSON.
Legacy-экспорт здесь — диагностический снимок для сравнения, не перенос
пользовательских форматов экспорта из Python в C++.
Типовые циклы и SSA-графы хранить через ссылки/handles, не рекурсивным копированием.

### Канонизация — отдельная совместимая спецификация

Нужно повторить **реальное** поведение `canonical()` и `content_id()`, а не выбрать
«похожий canonical JSON»: сортировка ключей, `ensure_ascii`, escaping, отсутствие
пробелов, типы чисел, порядок claims/evidence/basis, SHA-256.
Это не автоматически RFC 8785. Нужны byte-golden тесты, включая Unicode/non-BMP,
surrogate escapes, `-0.0`, float spelling, `true` против `1`, отрицательные и
предельные адреса, большие JSON integers. Не пропускать адреса через `double`.

Адреса — проверяемый `uint64_t`, стековые смещения — signed; legacy generic integers
должны сохраняться без потери точности либо явно отклоняться вне документированного
домена. Для будущей семантики нужны bitvectors с явной шириной, а не host signed
arithmetic с UB. Сложение адреса/размера проверяется на переполнение.
ID v1 и неоднозначные якоря сначала сохраняются точно; улучшение идентичности,
rebasing или новой типовой структуры требует отдельной версии/миграции схемы.

## 4. Исследование нативных интеграций

Изучены исходники закреплённых версий, а не предположительно совместимый `dev`.
Фактические DLL проверены как PE-данные через `pefile`, **без их загрузки**.

### 4.1. librz / Rizin 0.9.1

Исходник тега: `c3a90e9226d977f58f4e9c75f78fa6b07afe13c7`.
Публичные C-структуры/API доступны [S1–S4]:

| Канал transcript | Нативная опора | Ограничение |
|---|---|---|
| `afij` | `rz_analysis_function_list`, `RzAnalysisFunction`, getters размеров | Разные определения size/realsize/extent не взаимозаменяемы |
| `afbj` | `RzAnalysisFunction::bbs`, `RzAnalysisBlock`, successor API | Сохранить jump/fail/switch и единицы; это CFG Rizin |
| `aoj` | `rz_analysis_op` / `rz_core_analysis_op`, `RzAnalysisOp`, masks | Выбор mask, hints, disassembly и конфигурация влияют на поля |
| operands | `RzAnalysisOp::opex`, `rz_structured_data_iterate` | В 0.9.1 это `RzStructuredData*`, не обязательный JSON-string |
| RzIL/ESIL | `RzAnalysisOp::il_op`, `RzILOpEffect/Pure`, `esil` | Visitor всех используемых tags; неизвестный tag сохраняется явно |
| `afvlj` / `afsj` | `RzAnalysisVar`, storage, `RzType`, CC/prototype API | Повторить логику printer; derive-type не объявлять тождественным `afsj` |
| `afxj` | `rz_analysis_function_get_xrefs_from` и xref API | Косвенные цели неизвестны, если нет основания |
| `pdgj` | `RzAnnotatedCode` через rz-ghidra | Полный SSA там отсутствует |

`RzCore` создаётся/освобождается через API, файл открывается только как данные.
Начальный candidate может вызывать **фиксированные внутренние** `aa`/`aaa`,
пока не проверена полная последовательность init/config/load.
У обработчиков `aa`/`aaa` в 0.9.1 общий вызов
`rz_core_perform_auto_analysis(..., SIMPLE/DEEP)`; прямое обращение к
`rz_core_analysis_all` не следует автоматически считать эквивалентом [S1,S3].
Ни одна такая команда не принимается строкой от GUI/анализируемого файла.

Выделить таблицу ownership на каждую используемую функцию:
`RZ_OWN`/`RZ_BORROW`, list/vector ownership, block ref/unref, `rz_analysis_op_fini`,
`rz_annotated_code_free`. Копирование завершается до освобождения источника;
одного `extern "C"` недостаточно для безопасного владения.
Для C-only заголовков допустим узкий C-wrapper, а не изменение ABI вручную.

**Потенциал:** функции, CFG, xrefs, operands и RzIL можно читать без вывода и
повторного разбора JSON. **Не доказано:** идентичность всех полей printer,
производительность, полная сборочная совместимость текущих DLL с новым SDK.

### 4.2. rz-ghidra / P-code — главный технический риск

Тег `v0.9.0`: `999df7b8e78919b75a330b4710acaf8f956f65cc`;
Ghidra-submodule: `3e5d774389b3c4ff1c089ddf822f071c10f548a8`.
Публичный `rz_ghidra.h` объявляет
`rz_ghidra_decompile_annotated_code(RzCore*, ut64)` [S5].

Он возвращает C-код и аннотации, **не** `Funcdata`, блоки SSA или varnodes.
В `core_ghidra.cpp` `Decompile()` — static, `RizinArchitecture` локален,
`Funcdata*` живёт внутри этого вызова. Перед возвратом архитектура уничтожается.
Функция публичного API также получает markup и вызывает `ParseCodeXML`:
подключение этого API само по себе **не устраняет внутренний XML** [S6].

Дополнительные ограничения:

- Глобальный `recursive_mutex`, init-refcount и состояние SLEIGH.
  Несколько потоков в одном процессе не дают независимых decompiler instances.
- Нужна штатная инициализация plugin/config/language/spec paths.
  Вызов найденного export без неё небезопасен; внутренние init/fini не считать SDK.
- При `LowlevelError` annotated API может вернуть текст ошибки внутри
  `RzAnnotatedCode`, без полноценного structured error status.
  Непустая строка не означает успешную декомпиляцию.
- `pdgx` кодирует оптимизированный объект после action pipeline. `PcodeEmit`
  от SLEIGH даёт instruction-level raw P-code, не замену этой SSA.
- C++-классы Ghidra не являются стабильным DLL ABI.

**Предпочтительный отдельный подпроект после replay parity:** небольшой source-level
bridge в candidate-копии rz-ghidra. После текущего action pipeline, в той же фазе,
где производится `func->encode`, read-only visitor копирует данные в owned snapshot:
blocks/ranges, операции в порядке блока, входы/выходы, definitions/uses, high variables,
symbols, storage/usepoints, типы, прототип, jump tables и warnings.
Снимок завершить, пока архитектура и lock ещё живы.

Подтверждённые места обхода Ghidra [S8]: `Funcdata::getBasicBlocks`,
`BlockBasic::beginOp/endOp`, `Varnode::getDef/getHigh`, `getFuncProto`.
Для входящего ребра `getInRevIndex` — выходной слот предшественника.
Host pointers используются только в локальных таблицах разрешения; `<spaceid>`
и operation references передаются содержательно, не как числовой адрес объекта.

Внешняя граница bridge — собственный versioned C interface с opaque handle,
`struct_size`, фиксированными integer widths, capabilities и явным release.
Ни STL, ни исключения, ни Ghidra pointers не пересекают DLL/IPC.
Имена будущих bridge API не являются существующими upstream exports.

Убирать XML в генерации аннотаций — **ещё один** подпункт: typed emitter/collector,
который сохраняет текущие UTF-8 byte ranges и текст. Он может потребовать отдельного
изменения upstream emitter. Пока не доказана эквивалентность, оставить этот XML
внутри engine adapter и честно учитывать его время/память.

Fallback для первой live-версии: `RzAnnotatedCode` + `pdgx` replay.
Режим объявляется `hybrid`, не «serialization-free».
Если bridge окажется слишком нестабильным, этот fallback допустим;
базовый перенос своей модели на C++ всё равно не зависит от него.
Не менять бинарник baseline и не патчить layout/prototype transfer в той же задаче.

### 4.3. Zydis и Capstone

Оба подключаются C API непосредственно в worker, без Python-object на инструкцию:

- Zydis: `ZydisDecoderInit`, `ZydisDecoderDecodeFull`, `ZydisGetVersion`.
  Нужны полный decoder/operands, machine mode, stack/address/operand widths,
  explicit/implicit operands и классификация mandatory/effective/ignored prefixes [S9].
- Capstone: `cs_open`, `CS_OPT_DETAIL=ON`, `cs_malloc` + `cs_disasm_iter`,
  `cs_regs_access`, `cs_free`, `cs_close`. `SKIPDATA` выключен; отсутствие detail
  или diet/reduce build отражается capability, не пустыми «точными» операндами [S10].

Rizin 0.9.1 по wrap использует Zydis **4.1.0**, но это не доказывает patch/build
версию статически включённого декодера в поставленном DLL [S11].
Первый внешний observer закрепить на 4.1.0; обновления — отдельные пары.
Локальный Python Capstone — **5.0.7**, в `requirements.txt` записан `~=5.0.9`.
В этой задаче ничего не обновлялось. До сравнения выбрать явный одинаковый pin
для обоих путей и проверить реальный native binary, не только имя Python-пакета.

Сравнивать длины, байты, поля операндов, регистровые slices, immediate signedness,
PC-relative targets, access flags и prefix roles, а не строки assembler.
Одинаковые bytes/mode/VA должны подаваться каждому декодеру.
При разной длине отдельно фиксировать boundary divergence; не продолжать «попарно»
два разных instruction streams без явного правила ресинхронизации.
Два согласных декодера не доказывают семантику; Rizin x86 уже использует Zydis,
поэтому это не три независимых голоса.

Две проблемные `MOVDQU` из [исследования ESIL](NATIVE_ESIL_2026-12-11.md)
нужны как регрессия mandatory F3. Observer выявляет расхождение, но не чинит
baseline и не объявляет точную причину всех ошибок `/O2` по одному примеру.

### 4.4. Локальная поставка: факты и ограничения

| PE-файл | SHA-256 |
|---|---|
| `rz_core-0.9.dll` | `3ac2600add4070845574b1822ae3a9be7fb4f462953818e117e3b7115261e536` |
| `rz_arch-0.9.dll` | `93847c289e420a9d91463663a6c5745daa5b5d60234b090636b95463e8e5ece4` |
| `lib/rizin/plugins/core_ghidra.dll` | `98abf3213feb7105cee733da539ade180406fdc36736caa293e06b8724f823e2` |

Это x64 PE; x64-worker может анализировать и x86, и x64 цели.
Битность анализируемого файла не определяет битность worker.
У plugin найдено 5 exports, среди них `rizin_plugin` и
`rz_ghidra_decompile_annotated_code`; публичного SSA visitor нет.
`rz_arch-0.9.dll` не экспортирует `Zydis*`: нельзя считать встроенный decoder
готовой самостоятельной Zydis DLL.
В `tools/bin/rizin` **нет .h и .lib** — это runtime bundle, не SDK.
Нужны соответствующие headers/generated config/import libs либо отдельная
воспроизводимая candidate-сборка. Генерация import lib не решает layout mismatch.
Экспорты подтверждают наличие символов, но не проверяют их поведение/ownership.

## 5. IPC, изоляция и лимиты

Предлагаемый транспорт первой версии: private inherited pipes с точным списком
наследуемых handles. Worker запускает Python-supervisor, без shell и listening TCP.
Не выдавать IPC системной службы за транспорт анализа.

- Handshake: protocol/schema versions, worker build ID, tool hashes, features,
  режим `replay`/`hybrid`/`native`, budgets. Несовместимость — явный отказ.
- Только типизированные операции: открыть один вход, получить inventory/function/
  страницу графа, запустить разрешённый pass, отменить, закрыть.
  Никаких `eval`, shell, raw Rizin command, произвольных plugins/путей экспорта.
- Length-prefixed frames, request IDs, deadlines, sequence/final markers.
  JSON допускается для малого control envelope; граф — chunked binary schema,
  первоначально можно безопасный CBOR-поднабор с явной проверкой типов/размеров.
  Формат IPC выбирается отдельным ADR по профилированию; не зависит от hash-кодека v1.
- Сохраняются текущие потолки: startup 20 с, обычная операция 30 с,
  анализ 120 с, frame/ответ не более 16 МиБ, stderr не более 4 МиБ.
  Крупный граф запрашивается ограниченными страницами, не бесконечным «ответом».
  Нужны также session-total/queue/output caps и backpressure.
- Для replay сохраняются 16 МиБ/artifact, depth 128, 300 000 JSON nodes,
  150 000 XML elements и 150 000 entities. DTD/entities запрещены.
  Native-путь также считает nodes/depth/operations/facts/history/strings —
  обход без JSON не снимает бюджет.
- До запуска задаётся конечный memory budget. Стартовый **экспериментальный**
  кандидат: 512 МиБ soft / 1 ГиБ hard на worker, один worker по умолчанию,
  не более 2 ГиБ aggregate commit для пула; эти числа требуют калибровки.
  Они не являются измеренным потреблением или новым лимитом baseline.
- Windows Job Object: kill-on-close, hard process/job-memory и CPU/process-count
  policy; контроль wall-clock остаётся у supervisor. Working-set limit не считать
  эквивалентом ограничения commit. Запуск suspended → назначение Job → resume,
  без окна для порождения неучтённых потомков.
  Проверить вложенные Jobs/ограничения родителя; ошибка назначения не разрешает
  запуск без лимитов. Supervisor не должен зависеть от ответа worker для kill.
- Отмена в своих passes кооперативная. Если librz/Ghidra зависли/не отменяются —
  supervisor завершает **свой** worker/job; повреждённая сессия не используется снова.
  Не применять `TerminateThread` и не ловить access violation как обычный успех.
- Различать `complete`, `partial`, `timeout`, `cancelled`, `resource-limit`,
  `engine-error`, `worker-crash`, `protocol-error`. Частичный граф не complete.
  Stderr читается непрерывно; нет ложной привязки cumulative stderr к одной функции.

Один engine context обрабатывается последовательно. Параллельность — отдельные
процессы/образы; свои read-only passes можно распараллеливать после snapshot.
Детерминированное слияние результатов и общие memory quotas обязательны.

Непривилегированный процесс **не равен полной песочнице**. Минимально нужны:
обычный исходный пользователь без повышения, отсутствие лишних handles/secrets,
read-only input, безопасные DLL search paths и allowlist фиксированного комплекта.
Job Object сам по себе не отнимает права и не запрещает сеть/чтение всех файлов.
Restricted token / low integrity / AppContainer исследовать отдельно с проверкой
совместимости и необходимых файловых capabilities.
Если родитель повышен, нельзя молча наследовать elevated token:
нужен проверенный unelevated launch в исходном пользовательском контексте
либо отказ от candidate, без UAC и без запуска от другого администратора.

Открывать только локальный обычный файл/ограниченный read-only handle или snapshot.
Проверять SHA-256/размер/идентичность до и после; согласовать share modes/TOCTOU.
Не передавать пользовательский URI в универсальный Rizin I/O backend.
Образ DLL/EXE никогда не открывается через `LoadLibrary` как анализируемый модуль.
Автопоиск сети/PDB/user rizinrc/plugins из профиля исключить.
Диагностика хранит собственные артефакты, не raw process memory и не секреты.

## 6. API/ABI, сборка и поставка

1. Собственный worker — CMake, стандарт C++20, MSVC x64 Release + отдельный debug/
   sanitizer профиль. Доступный MSVC 19.51 ещё не является проверкой полной сборки
   librz/rz-ghidra и Windows SDK. C++23-фичи только через feature checks:
   первая версия не зависит от modules, `std::expected` или нестабильных library APIs.
2. librz собирается Meson/Ninja; rz-ghidra — CMake/C++20, Ghidra-submodule,
   SLEIGH specs и pugixml/zlib. Для worker не нужен Cutter GUI/Qt/Java runtime;
   standalone decompiler targets отключить, если не требуются.
   Наличие pre-generated parsers/compiled specs проверяется; Flex/Bison —
   build-time зависимости только при их генерации [S7,S12].
3. Закрепить repository commits/submodules, hashes download archives,
   compiler/linker/SDK, build flags, CRT, зависимости и generated sources.
   Никакого скачивания latest в runtime/build без manifest; сборка offline после
   явной подготовки зависимостей. Не устанавливать инструменты автоматически.
4. C API Rizin быстро развивается — это прямо отмечено rz-ghidra [S13].
   Закреплять совместимую **пару** версий, не сравнивать только номера.
   Для исходного bridge собирать ту же C++ ABI/toolset/CRT/iterator-debug конфигурацию;
   C exports не стабилизируют exposed C struct layout и enum values.
5. Не смешивать Debug/Release CRT и `/MT`/`/MD` там, где пересекается allocator.
   Память освобождает предоставившая её библиотека, собственный C ABI имеет release.
   Запретить исключения через границу и необработанный доступ к чужим объектам.
6. Candidate — отдельная папка tools/bundle, отдельный cache key:
   входной SHA, profile, implementation/schema/bridge IDs, engine+spec hashes,
   toolchain/options и pass config. Старый cache baseline не переиспользуется.
7. Перед поставкой: clean-machine smoke test, VC runtime policy, безопасная
   загрузка DLL/specs, SBOM, notices, reproducible build recipe, upgrade/rollback.
   Пересборка с теми же исходниками может менять результат: это отдельное измерение,
   а не основание объявить baseline «тем же самым».

## 7. Лицензирование — обязательный release gate

Это технический аудит исходных уведомлений, не юридическое заключение.
Текущий StretchBIT имеет MIT LICENSE; он не отменяет обязательства зависимостей.

| Компонент | Проверенные условия | Что предусмотреть |
|---|---|---|
| Собственные независимые C++-модель/алгоритмы | Код проекта MIT | Сохранить MIT; не переносить чужой код без его условий |
| librz core/header API | В изученных файлах `LGPL-3.0-only`; meson metadata совпадает | Notices, тексты, corresponding source изменений; корректный механизм relink/замены |
| rz-ghidra | `LGPL-3.0-or-later` | Source bridge под совместимыми условиями, source/build patches и notices |
| Ghidra decompiler/SLEIGH submodule | Apache-2.0 в изученных файлах/корневом LICENSE | LICENSE/NOTICE, изменения и аудит processor data/вложенных компонентов |
| Zydis | MIT | Copyright/license, также Zycore/включённые generated материалы |
| Capstone 5.0.7 | BSD-3-Clause и отдельный `LICENSE_LLVM.TXT` (UIUC/NCSA) | Оба комплекта notices и file-level аудит |
| pugixml / zlib / остальные transitive | Требуют фиксации конкретных исходников | SBOM, точные тексты лицензий и способ поставки |

**Важное ограничение:** нельзя на основании LGPL-заголовка `rz_core.h`
объявить весь поставленный набор LGPL-only.
В Rizin 0.9.1 `use_gpl` по умолчанию `true`, а `librz/arch/meson.build` добавляет
GPL plugins [S14]. Фактические флаги текущей поставки пока неизвестны.
Корневой `COPYING` также не заменяет file-level анализ. Нужен аудит реально
связанных модулей/статических объектов; при GPL-комбинации условия могут быть
строже. Отдельная LGPL-only candidate-сборка — возможный вариант, но это
**изменение комплекта**, которое нельзя незаметно перенести в baseline.

Shared linking предпочтителен для LGPL-зависимостей, но не снимает notices,
доступ к исходникам изменений и требование реальной возможности использовать
совместимую модифицированную библиотеку. Static linking требует отдельного решения
по application code/объектам и relink. Проверять также условия EULA.
Запрет reverse engineering не должен перекрывать отладку модификаций LGPL-библиотеки.
Разделение по IPC само по себе не гарантирует юридическую независимость программ.
Механизм модификации/rebuild непривилегированного worker не должен открывать
plugin-loading или ослабление проверки подписи в SYSTEM-backend.
До подтверждения состава лицензий и прав распространения новый bundle не выпускать.

## 8. Дифференциальная проверка

### A. Одинаковый transcript, разные реализации

- Python и C++ получают одни и те же проверенные артефакты этапов 2–3.
- Требование: 12/12 конфигураций, 144/144 функции, **точное равенство**
  нормализованных проекций/digest, ID, claims, basis, issues, unknown и ревизий.
  Одного совпадения счётчика 67 216 недостаточно.
- Проверять полный model/provenance после одинакового заполнения envelope:
  разницу formatter/путей/implementation metadata не путать с фактами.
  Raw hashes не удаляются ради совпадения; semantic digest исключает их по спецификации.
- Применить весь существующий synthetic suite: handle/block renumbering,
  heap-поля и настоящие константы, порядок входов, duplicate anchors, прошлые
  ревизии, исчезнувшие каналы, malformed/partial, Unicode, switch, incoming edges.
- Для повреждённого ввода сравнивать structured ошибки и сохраняемые факты.
  Parser message входит в некоторые v1 issues: при отличии C++-парсера нужен
  совместимый formatter либо явное несовпадение/новая версия, не вычёркивание поля
  из сравнения «для зелёного теста».
- Случайные/property-based и fuzz-тесты с фиксируемыми seed, минимизацией случая
  и budgets; sanitizer C++ отдельно от performance build.

### B. Текстовый collector против native collector

Сначала проверять **получение данных**, затем нормализацию:
в отдельной candidate-сессии сохранить paired text/native snapshots в одной фазе,
сверить field inventory, размеры, ссылки, units, annotations, warnings и status.
Следить за побочными эффектами printers; если они меняют состояние, использовать
контрольные отдельные сессии, а не считать снимки одновременными.

Для live-native provenance нужен реальный источник: API/snapshot schema,
producer и hash снимка. Нельзя выдумывать «raw pdgx» или JSON selector, когда
команда не вызывалась. Предусмотреть versioned extension (`v2` как кандидат)
и явную compatibility projection на общие v1-факты.
Новые typed поля/новые каналы сравнивать отдельно; их наличие не должно маскировать
пропажу старых. Отдельно проверять происхождение, которое закономерно различается.
Полный v1 digest и native-v2 digest не обязаны быть равны и не объявляются равными.

### C. Baseline и качество результата

Повторить существующие `measure`/`compare` на неизменном комплекте;
все прежние предупреждения/ошибки, включая ESIL, остаются видимыми.
Reference-replay equality — доказательство совместимости переноса, не точности C.
Разница native collector/новой сборки/нового solver — отдельный отчёт, не тихое
исправление golden. Типы/CFG/границы/семантика требуют независимых оценщиков.
До их появления значения accuracy остаются `null`.

## 9. Производительность и память

**Сейчас нет C++-реализации: соответствие и ускорение ещё не измерены.**
План измерений должен быть зафиксирован до оптимизации:

| Пара | Что сравниваем |
|---|---|
| Python replay ↔ C++ replay | I/O, parse, model build, correlate, validate, canonical hash, export по отдельности |
| C++ replay ↔ C++ native/hybrid | Цена serialization/extraction при одинаковых engine/pass/workload |
| Standard ↔ candidate live | End-to-end включая запуск, анализ, IPC, GUI materialization/export |

Wall time: monotonic clocks, отдельно cold start и steady-state.
CPU: user/kernel process times. Метрики объёма: entities/facts/IR ops,
facts/s и bytes/s, размеры IPC/raw/export, количество allocations при доступности.
Память на Windows: `GetProcessMemoryInfo`/psutil, peak working set **и**
private committed bytes; для группы — Job memory accounting/aggregate private
commit и временные ряды. Сумма RSS дважды учитывает shared pages;
`tracemalloc` не видит весь Python/native heap.
Для Python reference учитывать его процесс и дочерний Rizin, для candidate —
supervisor/worker и временные buffers. Показывать компоненты и общий пик,
а не сравнивать только Python heap с RSS C++.

Одинаковые DLL/PDB/transcript, hashes tools/specs, конфигурация/лимиты,
hardware/OS/power plan/thread count, compiler Release flags.
Разделять OS file cache, engine cache и application cache. ASLR не отключать.
Сначала 3 warm-ups и не менее 20 парных измерений AB/BA, median/p95 и разброс;
полный raw log, failed/timeout trials не выбрасывать.
На маленькой матрице startup может доминировать: добавить крупные **доверенные**
снимки/корпуса отдельно с bounded run; не запускать защиту/привилегированные сканы.
Измерять audit-capture on/off отдельными сериями, без неравного instrumentation.

Предлагаемые критерии: correctness gates обязательны; end-to-end median/peak
private commit не хуже reference более чем на 10% без отдельно принятой причины.
Это предварительный порог приёмки, не полученный результат.
Для переключения по производительности нужен воспроизводимый выигрыш на
заранее выбранной нагрузке. Не обещать 2×: если доминирует Ghidra, перенос
Python-нормализации ограничен долей её времени (закон Амдала).
Даже отсутствие ускорения — допустимый результат исследования, не повод менять тест.

## 10. Будущие тяжёлые алгоритмы — C++-ориентированные контракты

Все passes работают по immutable snapshot, создают новую ревизию/derived claims,
имеют prerequisites, invalidation dependencies, operation/time/memory budgets и
отчёт об incomplete/fixed-point. Python только выбирает/отменяет задание.

- **Семантика:** bitvectors с шириной, endian/flags/exception effects,
  explicit memory model. Для instruction equivalence предпочесть raw SLEIGH
  P-code, а optimized SSA оценивать отдельно; отдельный lowering к общему IR
  требует собственной верификации. Неподдержанные инструкции/FP/SIMD — unknown,
  не произвольное упрощение. SMT только как поздний ограниченный backend.
- **CFG/dataflow:** compact indexed adjacency/def-use, worklists, dominators,
  SCC, reachability с явными предположениями. Разница двух CFG не исправляется
  автоматически выбором «большего» графа.
- **Стек:** abstract interpretation SP-relative lattice, entry-SP vs frame/call
  SP, shadow space/alignment, динамический alloca, exceptional paths, join/widening.
  Не превращать `stackptr` в доказанный SP delta; сохранять потери точности.
- **Межпроцедурный анализ:** versioned summaries, call-graph SCC fixed point,
  bounded context sensitivity, recursion, invalidate по callee/context changes.
  Unknown indirect call консервативно портит известные эффекты, не становится pure.
- **Типы:** constraint propagation с ABI/layout/alignment/padding и widths,
  signedness отдельно от размера, рекурсивные типы, alias/escape uncertainty.
  Не считать несколько producer-claims доказанным типом и не строить packed-layout
  только по набору полей; доказательность и история остаются в модели.

Первый rollout этих алгоритмов — observation-only. Запись уточнений обратно
в librz/rz-ghidra — поздняя отдельная политика с independent evaluators,
парами standard/enhanced, доказательствами, ограниченными итерациями и rollback.

## 11. Последовательность и критерии перехода

| Шаг | Работа | Gate / результат |
|---|---|---|
| C0 — текущий | Отдельный UI fix, исследование API/лицензий, этот план | UI/full pytest/Ruff/diff зелёные; одобрение плана пользователем |
| C1 | Заморозить Python contract/fixtures; C++20 worker без движков, FactStore/codec | Golden bytes/ID/history + IPC crash/timeout/limit tests |
| C2 | Перенести replay adapters и correlate без новых эвристик | Exact parity всей матрицы и synthetic cases; первый perf/memory отчёт |
| C3 | Нативные Zydis/Capstone observers | Закреплённые версии, operand/boundary discrepancies без изменения baseline |
| C4 | Direct librz collector, hybrid rz-ghidra | Field-level parity, ownership/ABI probes, отдельный live perf отчёт |
| C5 | Source bridge к SSA, затем отдельный annotation emitter | Нет потерь/нового C, корректные ошибки, выигрыш/остаточный XML документированы |
| C6 | Независимые оценщики и C++ stack/type/interprocedural passes | Размеченные метрики, bounded convergence, observation-only rollout |
| C7 | Опциональный enhanced режим в Python GUI | Отдельная приёмка, лицензии/SBOM, clean-machine tests, baseline доступен |

Оценивать срок в рабочих днях до C2 и C4 build/ABI probes ненадёжно.
Первый следующий разрешаемый implementation milestone — **C1–C2, replay parity**,
не немедленное переписывание моста/включение улучшенного режима.
При отсутствии прямого SSA API C++ replay/hybrid остаётся поддержанным этапом.
Python-reference не удаляется после переключения; default standard возвращается
явно, с диагностикой, а не незаметным fallback с тем же ярлыком результата.

До начала нужны решения: принять C++20 как обязательный минимум; границу worker;
первый scope C1–C2; правила нового provenance/schema; candidate build/license policy.
C++23, конкретный binary codec и полная песочница могут остаться отложенными ADR.

## 12. Проверенные первичные источники

Ссылки изучены 11.12.2026; версии выше закреплены, latest/dev не подменяют baseline.

- **S1:** [rz_core.h](https://github.com/rizinorg/rizin/blob/v0.9.1/librz/include/rz_core.h),
  [rz_analysis.h](https://github.com/rizinorg/rizin/blob/v0.9.1/librz/include/rz_analysis.h).
- **S2:** [RzStructuredData API](https://github.com/rizinorg/rizin/blob/v0.9.1/librz/include/rz_util/rz_structured_data.h),
  [RzIL opcodes](https://github.com/rizinorg/rizin/blob/v0.9.1/librz/include/rz_il/rz_il_opcodes.h).
- **S3:** [Обработчики aa/aaa и printers](https://github.com/rizinorg/rizin/blob/v0.9.1/librz/core/cmd/cmd_analysis.c).
- **S4:** [RzAnnotatedCode](https://github.com/rizinorg/rizin/blob/v0.9.1/librz/include/rz_util/rz_annotated_code.h),
  [ownership conventions](https://github.com/rizinorg/rizin/blob/v0.9.1/DEVELOPERS.md).
- **S5:** [Публичный rz-ghidra API](https://github.com/rizinorg/rz-ghidra/blob/999df7b8e78919b75a330b4710acaf8f956f65cc/src/rz_ghidra.h).
- **S6:** [Decompile, mutex, XML, error handling](https://github.com/rizinorg/rz-ghidra/blob/999df7b8e78919b75a330b4710acaf8f956f65cc/src/core_ghidra.cpp).
- **S7:** [rz-ghidra CMake](https://github.com/rizinorg/rz-ghidra/blob/v0.9.0/CMakeLists.txt),
  [Ghidra targets/specs](https://github.com/rizinorg/rz-ghidra/blob/v0.9.0/ghidra/CMakeLists.txt).
- **S8:** [Funcdata](https://github.com/rizinorg/ghidra/blob/3e5d774389b3c4ff1c089ddf822f071c10f548a8/Ghidra/Features/Decompiler/src/decompile/cpp/funcdata.hh),
  [blocks](https://github.com/rizinorg/ghidra/blob/3e5d774389b3c4ff1c089ddf822f071c10f548a8/Ghidra/Features/Decompiler/src/decompile/cpp/block.hh),
  [varnodes](https://github.com/rizinorg/ghidra/blob/3e5d774389b3c4ff1c089ddf822f071c10f548a8/Ghidra/Features/Decompiler/src/decompile/cpp/varnode.hh).
- **S9:** [Zydis 4.1.0 Decoder](https://github.com/zyantific/zydis/blob/v4.1.0/include/Zydis/Decoder.h),
  [prefix/operand types](https://github.com/zyantific/zydis/blob/v4.1.0/include/Zydis/DecoderTypes.h),
  [MIT](https://github.com/zyantific/zydis/blob/v4.1.0/LICENSE).
- **S10:** [Capstone 5.0.7 C API](https://github.com/capstone-engine/capstone/blob/5.0.7/include/capstone/capstone.h),
  [license](https://github.com/capstone-engine/capstone/blob/5.0.7/LICENSE.TXT),
  [LLVM license](https://github.com/capstone-engine/capstone/blob/5.0.7/LICENSE_LLVM.TXT).
- **S11:** [Rizin Zydis wrap](https://github.com/rizinorg/rizin/blob/v0.9.1/subprojects/zydis.wrap).
- **S12:** [Rizin Windows build](https://github.com/rizinorg/rizin/blob/v0.9.1/BUILDING.md),
  [Meson dependencies/license](https://github.com/rizinorg/rizin/blob/v0.9.1/meson.build).
- **S13:** [rz-ghidra compatibility и LGPL](https://github.com/rizinorg/rz-ghidra/blob/v0.9.0/README.md),
  [COPYING](https://github.com/rizinorg/rz-ghidra/blob/v0.9.0/COPYING),
  [Ghidra Apache-2.0](https://github.com/rizinorg/ghidra/blob/3e5d774389b3c4ff1c089ddf822f071c10f548a8/LICENSE).
- **S14:** [use_gpl default](https://github.com/rizinorg/rizin/blob/v0.9.1/meson_options.txt),
  [GPL plugins](https://github.com/rizinorg/rizin/blob/v0.9.1/librz/arch/meson.build).

Локальные опоры: [этапы 1–2](NATIVE_DECOMPILER.md), [модель этапа 3](NATIVE_MODEL.md),
снимки/отчёты `reports/native/stage12-20261210/` и `stage3-20261211/`.
