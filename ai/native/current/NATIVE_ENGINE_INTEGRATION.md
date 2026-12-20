# Этап6: opt-in Rizin/rz-ghidra integration

13.12.2026, main `7fe5685` + незакоммиченное рабочее дерево.
Этап5 принят и закрыт после контрольной точки; первая интеграция этапа6 принята.
Этап6 затем принят пользователем в достигнутом объёме и закрыт.
Этап7 открыт в отдельной тестовой ветке; main GUI/default сохраняется.
Семь основных этапов не изменяются. [Ручная проверка GUI](NATIVE_GUI_ACCEPTANCE.md).
Продолжение: [итерация2](NATIVE_ENGINE_INTEGRATION_ITERATION2.md),
[исследование source bridge и строгие symbolic keys](NATIVE_ENGINE_BRIDGE_RESEARCH.md).
Описанные ниже первоначальные floating-return ограничения — история v1;
v2 заменяет этот фильтр return/memory contract verification; v3 проверяет
bounded bit-vector DAG без SSA IDs. Leaf/x64 сохраняются.

## Что реально меняется

Baseline `rizin-standard-v1`, `aa/aaa → pdg`, default GUI и registry sessions
сохранены. Явный API `analyzer.rizin.decompile_experimental(path, address)`
создаёт **новую private Rizin session** без PDB autoload/user project и закрывает
её после результата, в том числе при отказе после частичной mutation.

На Windows x64 scalar FP inputs rz-ghidra иногда получает от Rizin sparse GPR
argument bindings и печатает `placeholder_*` с неподвязанными `in_XMM*`.
Независимые SSA operation constraints + Windows positional ABI в C++23
позволяют обнаружить конфликт. Ни имя функции, ни source oracle не выбирают action.

Отвергнуты два пути:

- `afs <signature>` меняет header/имя, но не подвязывает реальные XMM inputs;
- `afvr xmm*` создаёт `arg:false` locals, а не исправляет параметры.

Единственный разрешённый action: `afv- <safe_name> @ <uint64>` снимает только
недостоверный auto register parameter binding в изолированной сессии.
После этого **сам rz-ghidra заново выводит параметры и C**. Новые типы/arity
в Rizin вручную не задаются, текст не заменяется.

Например, x64-O2 `weighted_value`:

```c
// baseline
double f(undefined8 placeholder_0, undefined8 placeholder_1, int64_t arg3) {
    double in_XMM0_Qa, in_XMM1_Qa;
    return (in_XMM0_Qa + in_XMM1_Qa) * (double)(int32_t)arg3;
}
// engine result after guarded unlock, не текстовая замена
double f(double param_1, double param_2, int32_t param_3) {
    return (param_1 + param_2) * (double)param_3;
}
```

Для краткости здесь имя обозначено `f`; реальные engine outputs сохраняют
`sym.corpus.dll_weighted_value`.

## Guards и проверка результата

C++ `engine_refinement.cpp` планирует только PE/x86/64, Windows language,
CC=`ms`, свежий baseline без PDB, floating return, доказанные FP slots0–3,
leaf без CALL/CALLIND/CALLOTHER/indirect branch. Требуются complete pdgx,
default Rizin return metadata, не более4 уникальных ASCII-named auto integer64
GPR args и подтверждённый hash `afvlj`. Locals не удаляются.

Python проверяет **весь** структурированный action list до mutations,
точный live variable snapshot, image/context/address и safe identifiers.
Произвольные команды из worker не исполняются. Capture bounded по
байтам/блокам/инструкциям; IPC limits/deadlines/cancel/ordinary-user guards
не ослабляются. Input SHA сверяется до/после; изменение файла — явная ошибка,
а не выдача baseline от другого образа.

Verifier заново вычисляет исходный plan по immutable r0, отвергает tampering,
проверяет r1 FP storage/type и **SSA input → high variable → parameter**
binding, return, machine-byte observations, прежнее имя функции и Rizin locals.
Header-only изменение не проходит. Новые warnings или потеря diagnostics
отвергают candidate. Provenance/conflicts/unknown/history сохраняются
в модели; возвращаются plan, checks и raw observation envelopes, без model dump.

`result`/`code` возвращают candidate только при `applied=True`, иначе точный
исходный baseline. Отклонённый `candidate` оставлен для диагностики и не должен
отображаться как принятый результат.
Полный session stderr после заключительного capture возвращается отдельно
в `diagnostics` и сохраняется у candidate; baseline остаётся исходным.
Новая warning отвергается даже при неизменном общем количестве warnings.

## Сборка и явный запуск

```powershell
python dev_tools/decompiler/build_analysis_worker.py --out build/analysis-worker-stage6-bridge-final
```

```python
from analyzer.rizin import decompile_experimental
result = decompile_experimental("input.dll", 0x180001200)
print(result.result.display())
print(result.applied, result.verification)
```

Default worker `build/analysis-worker` не заменяется. Четыре frozen oracle-модуля
не импортируются новым runtime adapter и не меняются. Их отсутствие в release
Analysis/PYZ inventory проверяется только при следующей плановой сборке приложения.

## Результат ограниченной проверки

Один проход `tools/native_integration_evaluate.py` на всех **72** exported
function/variant pairs (x86/x64, Od/O1/O2, только no-PDB):
`reports/native/engine-integration/initial-r1/summary.json`.
Сначала оценщик остановился до первой функции: первый x86 export назван движком
`entry0`. Исправлен только выбор адреса по `iEj`, а не аналитика.

- **3 applied, 69 abstained, 0 failed/rejected**; изменены ровно3 C outputs.
- В x64 Od/O1/O2 у `weighted_value` проверены **6** FP SSA parameter bindings.
  В Od сохранены3 прежних stack locals; имя/bytes сохранены во всех случаях.
-36 x86 отказов по unsupported context,33 остальных x64 — без доказанного
  floating return. Их baseline outputs неизменны.
- Finite exact types: **68/103/27 → 77/100/21 C/I/U из198**. Прирост:
  6 scalar FP slots и3 `int32`, самостоятельно перевыведенные rz-ghidra;
  planner не передавал integer width. Это не новый вывод source int32 в C++.
- Arity **68/4/0 из72 → без изменений**. С прежней серией144/PDB tracks
  напрямую не суммировать; это отдельный no-PDB denominator.
- Worker Release SHA `2317f3ae…`, ASan SHA `3c76182d…`.
  Профиль integration/semantic/address/worker/frozen/decompiler:
  **194 passed, 41.00s**; новый integration ASan: **28 passed, 6.54s**.
  После ужесточения warning policy и сохранения post-capture diagnostics
  затронутые private-session/policy тесты: **6 passed, 24 deselected, 0.46s**.
  Полный pytest этапа5 повторно не запускался.

После последней transport-only правки отдельно проверены три изменяемых
варианта: SHA результата совпали с матрицей, независимая baseline session
до/после неизменна. Полная матрица не повторялась.
Финальные проверки/source hashes — `reports/native/engine-integration/checkpoint.json`.
Raw наблюдения/diagnostics и C сохранены SHA-resolver без полных моделей,
только для применённых actions — r0/r1 evidence. Summaries/manifests plain;
крупных новых payloads, требующих ZIP, нет. Отклонённый пустой output-каталог
первого выбора экспортов не содержит результатов и не удалялся.

## Ограничения

Это узкое исправление engine bindings, не доказательство source equivalence,
полноты арности или всех остальных типов. `source_equivalence_proven=false`,
`source_arity_asserted=false`; прочие integer/pointer/qualifier/layout/callback
проблемы этапа5 этим не решены. Неподдержанные ABI/архитектуры, PDB/user sessions,
неполные snapshots и non-leaf случаи сохраняют baseline.

Использован существующий CLI API Rizin/rz-ghidra, без fork движка/direct librz
ABI и нового аналога декомпилятора. GUI/автоматический режим и этап7 не включены.
