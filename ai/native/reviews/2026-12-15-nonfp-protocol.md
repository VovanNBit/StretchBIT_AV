# Non-FP пилот: предварительная фиксация

14.12.2026. Протокол фиксируется до получения A/B/C и чтения их псевдокода.
Этап7 приостановлен. Baseline/GUI/готовая тестовая сборка не меняются.

## Выборка и источник

- cJSON1.7.19, commit `c859b25da02955fef659d658b8f324b5cde87be3`:
  `cJSON_GetArraySize`, `cJSON_GetStringValue`, `cJSON_InsertItemInArray`,
  `cJSON_ReplaceItemViaPointer`.
- LZ4 1.10.0, commit `ebb370ca83af193212df4dcbadcc5d87bc0de2f0`:
  `LZ4_compressBound`, `LZ4_sizeofState`, `LZ4_freeStream`, `LZ4_attach_dictionary`.
- Все8 функций, MSVC x64/x86 `/O1`, без PDB/LTO:16 function/build pairs.
  Реальные implementation units upstream, не замена алгоритмов wrappers.
  Исчезновение/слияние/неподдержанность функций учитываются, не заменяются удобными случаями.
- `xxHash` не загружается и не оценивается как corpus; остаётся holdout.
  Source/contracts доступны только оценщику, planner получает bytes/engine observations.

## Проверяемая гипотеза и границы

Один кандидат: native bridge может не навязывать auto integer parameter binding,
когда существующее C++ address/SSA evidence обосновывает его использование как
pointer carrier. Это не доказательство исходного pointee/layout и не установка source type.
Конкретные guards определяются по имеющимся данным до патча; если evidence недостаточен,
фиксируется отказ/пробел, а не угадывается contract. Другие mutations не добавляются.
Приоритет — leaf x64, тот же ABI и исходная arity/return; x86/nonleaf/unknown — отрицательные случаи.
Снятие crash guards, изменение machine code/CFG и текстовая замена C запрещены.

## Сравнение

- **A:** установленный baseline. **B:** stock source SDK без hints.
  **C:** тот же SDK с одной candidate-доработкой и планом C++23-worker.
- A→B отделяет смену source/build; B→C — вклад моста.
  Все16 случаев остаются в таблице: applied/refused/rejected/error/unknown.
  Дополнительная проверка: C с отключённой подсказкой должен воспроизводить B.
- Функции можно одинаково переименовать штатной командой engine по именам PE exports
  в корректные C identifiers для проверки компилируемости; текст C не редактируется.

## Оценка, заранее заданная

- **Корректность:** arity/ABI/return storage и тип, machine bytes/CFG/call targets,
  memory read/write widths и адресные выражения, warnings/diagnostics не ухудшаются.
  Полная эквивалентность lifting/C по совпадению observations не заявляется.
- Raw C recompilation с общей заранее определённой средой typedef/helpers, без
  исправления тела. Неподдержанные helpers/compile failures учитываются отдельно.
  Где возможно — differential execution с source implementation на безопасных
  source-defined inputs: return и изменённая память; UB-inputs не используются.
- **Читаемость:** rubric0–4:0=непригодно,1=трудно,2=разбираемо,3=ясно,4=близко к
  source-level структуре. Отдельно casts, pointer arithmetic, opaque temporaries;
  меньше warnings/casts само по себе не считается доказательством улучшения.
  Оценка ассистентом — субъективная, не независимое слепое исследование.
- **Фактические изменения:** raw C SHA и diff, отдельно prototype/body.
- **Успех пилота:** хотя бы один воспроизводимый non-FP выигрыш B→C с пройденными
  доступными correctness checks, без подтверждённых новых регрессий.
  Это не достаточный критерий для принятия этапа7/общего улучшения.
- **Отрицательный итог:** отсутствие полезного evidence/отказы/регрессии не скрывать;
  определить конкретные недостающие доказательства ядра и способы их получения.

После пилота — остановка на приёмку; ни расширение выборки post-hoc, ни возврат к GUI.
