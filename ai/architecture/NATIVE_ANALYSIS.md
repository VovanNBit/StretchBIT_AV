# Native-декомпиляция StretchBIT: baseline и наблюдение

[Текущий регламент семи этапов](../native/current/NATIVE_DEVELOPMENT.md) · [Указатель](../README.md)

Состояние на 17.12.2026. Этапы 1–5 и ограниченный результат этапа 6 приняты. [Дополнительный пилот](../native/current/NATIVE_NONFP_PILOT_REPORT.md) ожидает приёмки. Этап 7 приостановлен. Штатный GUI не подключает экспериментальный мост.

Нумерация «этап3 модели»
ниже историческая, не дополнительный основной этап. C++23 — единственное
активно развиваемое аналитическое ядро, Python-модель — frozen test reference.

Обновлено 13.12.2026 по рабочему дереву `myav`, main HEAD `7fe5685` с
незакоммиченными изменениями. Это состояние реализации, не утверждение, что код
этапа 3 уже входит в указанный коммит. Исходники остаются только в main.

## История этапов1–4 (текущее состояние5–6 ниже)

1. Baseline `rizin-standard-v1`: прежний `aa`/`aaa` → `pdg`.
2. Воспроизводимый стенд: MSVC x86/x64, `/Od`/`O1`/`O2`, с PDB/без PDB,
   снимки инструментов/исходников, raw stdout/stderr и парные сравнения.
3. Нормализованная модель `native-observation-v1`: **реализована в наблюдении**.

Улучшенная декомпиляция, принудительные типовые/стековые уточнения, межпроцедурный
solver и исправление нативного моста ещё не внедрены. Не выдавать модель за
повышение семантической точности.

Архитектурное уточнение после этапа 3: подготовлен
[план собственного C++20-ядра](NATIVE_CPP_CORE_PLAN.md) с Python GUI/orchestration/
экспортом и отдельным непривилегированным worker. Это план, не реализация;
первый предлагаемый scope — replay parity с сохранённым Python-эталоном.

Этот scope затем одобрен с обязательным C++23:
[первый replay-worker](NATIVE_CPP_STAGE1.md). Baseline и Python-модель
сохранены независимыми; direct engine integration остаётся отдельным этапом.
Подтверждена exact parity 144/144 функций; core replay быстрее примерно в 2,16×.
При этом incremental private peak связки вырос на 12,54%: memory gate не пройден,
поэтому worker остаётся экспериментальным и не включён по умолчанию.

Последующий отдельный этап [оптимизации C++23/IPC](NATIVE_CPP_OPTIMIZATION.md)
прошёл тот же memory gate: incremental private median26,03МиБ против47,04МиБ
Python (−44,66%), exact parity144/144 сохранена. Исходные числа выше — исторический
C1–C2; worker по умолчанию всё равно не включён. Accuracy по-прежнему `null`.

Добавлен отдельный [Zydis/Capstone observer](NATIVE_DECODER_OBSERVER.md):
явный `observe_x86`, аддитивные facts, независимые instruction decoders и начальные
finite/source/PDB evaluators. Декомпиляция не изменяется. Consensus не заменяет
oracle; общая semantic accuracy и native high-level type accuracy остаются `null`.

## Компоненты main

Четыре Python-модуля ниже — frozen test oracle, не активно развиваемый runtime
solver. Новая аналитика находится в `native/analysis/src/semantic_analysis.cpp`
и `engine_refinement.cpp`; `analyzer/native_worker.py` — ограниченный IPC,
`native_integration.py` — orchestration private Rizin session.

- `analyzer/native_model.py`: единый граф объектов и фактов с происхождением,
  качественной достоверностью, ревизиями и проверкой целостности.
- `analyzer/native_normalize.py`: адаптеры `afij`, `afbj`, `aoj`, `afvlj`,
  `afsj`, `afxj`, `pdgj`.
- `analyzer/native_pcode.py`: структурированный `pdgx`, CFG и оптимизированная SSA.
- `analyzer/native_correlate.py`: связи по машинным адресам, кандидаты соответствия
  переменных, проверки противоречий.
- `bench/native_observe.py`: обработка готового transcript, **без открытия Rizin**.
- `dev_tools/benchmarks/decompiler_bench.py`: `build`, `measure`, `compare`, `observe`,
  `compare-observations`; опция `measure --observe`.

Граф содержит функции, блоки, инструкции, переменные, типы, рёбра CFG, xrefs,
IR, операции/значения P-code, аннотированные диапазоны текста и соответствия.

## Идентичность и история

Объекты привязаны к SHA-256 образа/ISA/разрядности, машинным VA и структурным
якорям. Dump-local `ref`, `uniq`, `symref`, номера блоков, ID типов и C++-указатели
разрешаются временно, но не становятся идентификаторами модели.

SSA-значения идентифицируются по определяющей операции или месту хранения и
использованиям. Неиспользуемые varnode, в том числе AddrSpace*-константы,
остаются в raw-артефакте и счётчике; им не присваивается выдуманная семантика.
Используемые настоящие константы не маскируются по «похожести на указатель».

Факт: объект + свойство + канал. Каждое утверждение имеет источник
(команда/producer/raw SHA-256/путь/селектор), степень `reported` / `inferred` /
`derived` / `unknown`, основания и ревизию. Степень не является вероятностью.
История `added` / `unchanged` / `changed`; старые ревизии неизменяемы через API.
Отсутствие наблюдения не означает опровержения и не включает молчаливый carry-forward.
Конфликтующие утверждения сохраняются без выбора победителя.

`model.json` хранит полную историю. `semantic_sha256` — digest нормализованных
утверждений, исключающий raw-хеши/пути/историю; это НЕ proof of equivalence.
Полный JSON разных наблюдений законно различается.

## Принципиальные различия семантики

- CFG Rizin: полуоткрытые байтовые диапазоны.
- CFG Ghidra: диапазоны исходных адресов инструкций; последний адрес не равен
  автоматически последнему байту.
- `blockedge` перечисляет входящие рёбра; `rev` — выходной слот предшественника.
- Диапазоны символов — usepoint ranges, не доказанные времена жизни.
- RzIL/ESIL — раздельные эффекты инструкции. P-code — оптимизированная SSA:
  числа операций, флагов и блоков не обязаны совпадать.
- RzIL `empty` не считается NOP. Неизвестные P-code opcode numbers сохраняются.
- Смещения регистров SLEIGH не заменяются именами x86 по догадке.
- `stackptr` не интерпретируется безусловно как SP delta.
- Размеры типов, alignment и variadic без основания остаются неизвестными;
  layout структур не объявляется packed. Сложные неподдержанные формы отмечаются.

Связи по адресам и именам структурные, не семантические равенства. Разница размеров
функции или расположений аргументов — расхождение, не автоматически ошибка C.

## Запуск из основного рабочего дерева

```powershell
python dev_tools/benchmarks/decompiler_bench.py observe --measurement reports/native/stage12-20261210/baseline-final --out reports/native/observed
python dev_tools/benchmarks/decompiler_bench.py observe --measurement reports/native/stage12-20261210/repeat-final --out reports/native/observed-repeat --previous reports/native/observed
python dev_tools/benchmarks/decompiler_bench.py compare-observations --before reports/native/observed --after reports/native/observed-repeat
```

Для нового полного измерения: `measure --build <готовая-сборка> --out <новая-папка> --observe`.
Не выполнять эти команды в документационном дереве: здесь нет исходников приложения.

## Ограничения

Форматы проверены на Rizin 0.9.1 / rz-ghidra из Cutter 2.5.0. Полной стабильности
при rebasing, произвольной перестройке SSA или отсутствии структурного якоря нет;
неоднозначные блоки отмечаются, а не сливаются.

Нет интерпретатора/SMT, полного C type parser, доказательства алиасов
или точных исходных границ оптимизированных функций. Ограниченный C++23
SSA/type/address solver и call may-access summaries реализованы в этапе5.
Source width/sign/const/layout/callback prototypes и opaque effects остаются
частично unknown. `metric_readiness`
предоставляет адреса, графы, типовые утверждения, единицы, источники и покрытие.
Общая точность типов/CFG/границ остаётся `null`; начальные независимые finite
оценщики observer-этапа имеют отдельные ограниченные scope и метрики.

Результаты: [отчёт этапа 3](../audits/NATIVE_STAGE3_2026-12-11.md).
Отдельно: [ESIL](../audits/NATIVE_ESIL_2026-12-11.md),
[существующий сбой AboutPage](../audits/KNOWN_APPINFO_SUPERVISOR_2026-12-11.md).

## Актуальный семантический checkpoint и интеграция

Финальная семантика `ssa-address-provenance-v5`: types150/140/106 C/I/U из396,
Ghidra136/206/54; count-aligned124/138/134, evidence-aligned136/138/122.
Arity126/4/14 против Ghidra136/8/0 — точное число аргументов не улучшено.
150/150 memory roots (24stack/126parameter),74constant/76symbolic,
16 дополнительных CALL may-access summaries;34/52links и0 новых exact types
через calls. Это observations парных tracks, не unique source declarations.

Этап6 снимает только доказанно конфликтующие auto parameter bindings в private
session. Сам rz-ghidra заново выводит FP-параметры; C++ проверяет реальные
SSA bindings, bytes/имя/locals, Python исполняет guarded action list.
`afs` header-only путь отвергнут. Не доказательство полной эквивалентности C.

Точные копии документов/результатов:
[NATIVE snapshot](../native/README.md),
[регламент и принятие этапа5](../native/docs/NATIVE_DEVELOPMENT.md),
[этап6/API/guards](../native/docs/NATIVE_ENGINE_INTEGRATION.md).

Этап6 принят и закрыт в ограниченном объёме. В исторической
[итерации2](../native/iterations/2026-12-13-iteration2/README.md)
mandatory floating return заменён точным return contract + address/stack
observations verifier. Независимая группа дала6 новых применений/7 FP bindings;
3 прежние регрессии сохранены. Leaf остаётся: blind callee unlock теряет аргумент.
x86 остаётся вне runtime из-за `__cdecl`→`__stdcall` drift; guards не обходятся.

[Исследование исходного моста](../native/iterations/2026-12-13-bridge/README.md)
установило implicit model lock и разрыв обычного function/callable transfer.
В локальном C++ verifier добавлено строгое bounded bit-vector равенство address
expressions без SSA IDs; deposit проходит, прежние9 принятых сохранены.
Plugin не заменён, partial prototype/evidence API требует отдельного matching
build и данных. После этой остановки пользователь принял этап6.

[Тестовый GUI этапа7](../native/iterations/2026-12-13-gui/README.md):
baseline default, selector test-only, own reusable baseline/private disposable
candidate, bounded SHA/address/mode/profile text cache, cancellable processes,
stale generation guards и экспорт. Analysis/PYZ исключают четыре frozen oracle;
принятый Release C++23 worker поставляется с notices. Main GUI не изменён,
этап7 открыт и ждёт ручной приёмки.
