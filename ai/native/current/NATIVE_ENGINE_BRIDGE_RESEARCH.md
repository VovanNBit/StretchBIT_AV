# Этап6: ограниченное исследование исходного моста

13.12.2026. Пользователь принял этап6 в достигнутом ограниченном объёме;
**этап6 закрыт, этап7 разрешён** в отдельной тестовой ветке.
Ниже — результаты завершённого исследования; старые checkpoints фиксируют
состояние до приёмки и не переписываются.
Baseline/default GUI/установленный `core_ghidra.dll` не менялись.

## Источники и предел доказательности

Прочитаны10 выбранных файлов rz-ghidra
[`999df7b8`](https://github.com/rizinorg/rz-ghidra/tree/999df7b8e78919b75a330b4710acaf8f956f65cc)
и6 файлов его Ghidra submodule
[`3e5d7743`](https://github.com/rizinorg/ghidra/tree/3e5d774389b3c4ff1c089ddf822f071c10f548a8).
URL/SHA и локальные snapshots — `reports/native/engine-integration/iteration3/upstream/`.
Это pinned reference source, **не доказанный точный source commit установленного DLL**.
Механизм согласуется с raw pdgx, сохранённым на установленной связке.
Источник и SHA DLL — `source-findings.json`; line references — `bridge-audit.json`.
Полный checkout/архив дерева движков не создавался.

## 1. Почему x86 меняет calling convention

- `RizinArchitecture.cpp:20–57` правильно отображает `cdecl → __cdecl`.
- `RizinScope.cpp:161–168,202–236,323–348,381–412` формирует prototype model
  и type-locked argument symbols, но не задаёт отдельный `modellock`.
- `FuncProto::decode`, `fspec.cc:4828–4830`, косвенно фиксирует model при
  `isInputLocked()`; при отсутствии параметров этот input lock исчезает
  (`fspec.cc:3906–3913`).
- `ActionPrototypeTypes`, `coreaction.cc:4660–4670`, заменяет **не locked**
  model на `evalfp_current`/default. Установленный `x86win.cspec:196–201`
  содержит resolver fastcall/thiscall/stdcall, без cdecl; stack-only выбор —
  stdcall. Это не изменение `fcn->cc` командой `afv-` и не ошибка `afc`.
- Реальные pdgx подтверждают: r0 `__cdecl, extrapop=4, modellock=true`;
  r1 `__stdcall, extrapop=4`, без model lock.

Точечный **кандидат**, не внедрённый plugin fix: фиксировать только model для
конкретного подтверждённого CC (`FuncProto::setModelLock(true)` либо XML
`modellock=true`), сохраняя неизвестные inputs/output незаблокированными.
Нельзя вместо этого ставить `voidlock`, фиксировать неизвестную arity или
безусловно доверять любому auto-guessed `fcn->cc`.

## 2. Callee prototypes и parameter storage

Возможности внутри Ghidra есть: `FuncProto::setParam`/`setOutput`
принимают `ParameterPieces` с физическим storage (`fspec.hh:1531–1537`).
Но пути существующего моста различаются:

- Обычная функция: `RizinScope::registerFunction` строит параметры из
  `fcn->vars`, проверяет storage через ProtoModel/ParamActive и заполняет gaps
  placeholders. Return всегда передаётся как `undefined` (`381–412`).
  Это не полноценный перенос RzCallable prototype вызываемой функции.
- Callable type: `RizinTypeFactory.cpp:260–308` передаёт types/CC через
  `PrototypePieces`, но не custom storage каждого параметра; vararg slot=-1.
- `FuncProto::setPieces` (`fspec.cc:3840–3851`) фиксирует сразу inputs,
  output и model. Для наших **частичных** сведений с unknown arity это
  некорректная замена: она превратит неполный набор параметров в полный.
- Scope кэширует функции (`RizinScope.cpp:633–647`); проверенный callee contract
  должен попасть в owned scope до анализа caller, а не только в его C header.

Нужен per-function bounded evidence channel: storage/type/ABI/provenance,
различение полного prototype и отдельных input hints, конфликтов/unknown,
проверка допустимости storage до установки locks. Plain `afs`/`afvr` этого
не предоставляют. Leaf guard остаётся; аргументы не выдумываются.

## 3. Stack, memory и type evidence внутри моста

Технически можно подавать подтверждённые storage/type/use ranges до action
pipeline (`core_ghidra.cpp:201–232`). Это не требует второго декомпилятора.
Но готового API импорта нашего C++ evidence/constraint graph сейчас нет:

- `RizinScope` доверяет размерам и type-locks variables; overlap/ProtoModel
  guards (`253–348`) защищают в том числе от decompiler crashes.
- Entry-SP offset и access width не доказывают source local, lifetime,
  pointee/constness или полный layout. Эти неизвестные нельзя «заполнить».
- В pinned `RizinTypeFactory::addRizinStruct` (`24–75`) offsets считаются
  последовательно, alignment=1: известное packed-layout ограничение.
  Нельзя напрямую превращать observed memory offsets в такую структуру.
- Нужны owned данные внутри жизни RizinArchitecture/Funcdata и штатного lock;
  публичный annotated-code API не является импортом SSA constraints.

Plugin **не пересобирался и не заменялся**: bundled installation не содержит
Rizin headers/CMake/pkg-config SDK; точный matching source build неизвестен.
Даже небольшой model-lock patch требует отдельной совместимой сборки,
изоляции candidate plugin, ABI tests и provenance-aware активации.
Для расширения callee/local transfer дополнительно нужен новый bridge contract.
Это следующий самостоятельный подпроект, а не безопасная CLI-правка в текущем scope.

## 4. Реализованное локальное улучшение: строгие expression keys

В нашем C++23 verifier реализован `bounded-bitvector-expression-v1`,
policy `rizin-parameter-unlock-v3`. Никакой замены C или новых engine mutations.

- Root/terms сравниваются как DAG чистых integer bit-vector операций, а не
  по изменившимся SSA IDs/unique temporaries. Entry cells привязаны к физическим
  register/entry-stack coordinates в той же функции/образе.
- Сохраняются opcode, widths, константы, порядок operands, signed/unsigned
  extension и memory access machine address. Вместе сравниваются прежние
  coverage/access sizes/root/constant offsets и остальные observation fields.
- Убираются только bit-preserving COPY/CAST одинаковой ширины; SUBPIECE
  entry cell сводится к точному byte slice **только для поддержанного LE context**.
  Это не equality source types.
- PHI, LOAD/CALL/opaque effects внутри index expression, multiple definitions,
  циклы, неизвестные storage и превышение32 уровней/256 visits дают отказ.
  Нет algebraic reassociation/commutation, SMT или нового value solver.
- Сравнивается полный reachable reduced DAG, не один hash. SHA используется
  как ключ узлов; несоответствующие descriptors не считаются равными.
  Равные opaque IDs сами по себе больше не являются разрешением применить plan.

Это **усиление проверки доказательства**, а не удаление symbolic guard:
раньше неизвестность IDs означала отказ, теперь допускается только положительно
проверенное равенство bit expressions. Return/ABI/bytes/name/locals/warnings,
ordinary-user IPC limits, private-session isolation и fallback сохраняются.
Эквивалентность lifting исходным bytes и всего C по-прежнему не доказана.

## Проверки и фактическая польза

Replay11 ранее мутировавших кандидатов: **10 accepted вместо9**.
Новое применение — `deposit`: `(int64_t)(low32(entry_R8)) * 8` совпало с
`(int64_t)(entry_R8_low32) * 8`; signed extension/scale не теряются.
Прежние9 принятых сохранены; x86 по-прежнему abstains.

Live API: deposit/scatter/weighted_value применены, x86 shade отказал.
Независимые baseline sessions и их variable metadata не изменились;
C SHA совпали с ранее сохранёнными engine candidates. Полная матрица не повторялась.

Проверки выполнялись профильными группами, а не повторным full pytest:
Release50 passed/8.70s, ASan50 passed/12.81s; дополнительные root/width/cycle/PHI
негативные проверки10 passed/4 deselected (4 новых), ASan4 passed/10 deselected.
После явного LE guard — отдельные проверки изменённой ветки; итоговые source/
binary identities и результаты запусков находятся в `iteration3/checkpoint.json`.
Новых performance-серий/оптимизации не выполнялось.

Сохранены compact summaries, raw hashes и небольшие live observations через
SHA resolver, без model dumps/архивов дерева. Следующие engine ABI/prototype/local
изменения требуют отдельного matching build/evidence API и неполных данных,
которые нельзя восполнить guesses. Дальнейшая интеграция в текущем scope
непропорциональна риску. После этой остановки пользователь явно принял этап6.
Этап7 не меняет engine guards и сам по себе не закрывается: нужна ручная приёмка GUI.
