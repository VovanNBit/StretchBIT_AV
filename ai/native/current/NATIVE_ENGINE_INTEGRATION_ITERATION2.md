# Этап6, итерация2: границы применения и независимая проверка

13.12.2026. Первая интеграция принята. **Этап6 открыт, этап7 не начат.**
Baseline/default GUI/default replay-worker не меняются; новый API остаётся opt-in.

## Практическое изменение

`rizin-parameter-unlock-v2` больше не требует floating **return**.
Условие floating **input** не ослаблено: нужны прежние независимые SSA/Windows
x64 ABI evidence и реальный конфликт binding. Leaf/no-PDB/private session,
guarded commands, provenance, immutable history, bytes/имя/locals, warnings,
диагностика, fallback и все процессные ограничения сохранены.

Вместо return-фильтра проверяется точное сохранение исходного engine contract:
raw type description, return storage, prototype model и extrapop, даже если
старый scalar vocabulary показывает тип как unknown (например `bool`).
Новых source типов/arity в движок не передаётся.

Address provenance и stack observations теперь используются также для
**отбраковки результата**: сохраняются coverage, parameter/stack access rows,
roots, access sizes, constant offsets и symbolic terms. Убираются только audit
IDs операции/адресного значения/proof, а IDs symbolic terms остаются строгими.
При unresolved memory effects plan не применяется. Это fingerprint наблюдений,
не доказательство полной эквивалентности памяти/алиасов.

## Независимая группа

Новый `bench/native_cases/integration_independent.c`:13 небольших функций,
не копии прежнего weighted_value; x64/x86 MSVC `/O1`, без CRT/PDB, DLL не запускались.
Есть FP32/64, разные позиции аргументов, void/bool/integer/pointer carrier returns,
direct/indirect calls, integer/pointer/stack negative controls.
Source oracle не передавался ни planner, ни verifier.

Первичный проход29 пар:26 новых +3 прежних weighted_value-регрессии.
Пробный worker `6bcfb995…` включал экспериментальный x86 planner:
**9 accepted /18 abstained /2 rejected**, не29 успешных уточнений.

-6 новых x64 функций приняты: `above`, `advance`, `hinge`, `relay`, `scatter`,
  `shade`;7 подтверждённых FP parameter bindings, включая FP32 slots0/2.
  `above`/`advance`/`scatter` показывают пользу без floating return.
-3 прежних weighted_value приняты; всего13 FP bindings на9 applied pairs.
  Корпусные FP-гипотезы обобщились на другие выражения/позиции/результаты,
  но группа мала и не является общей accuracy оценкой.
- `deposit` отклонён: symbolic term IDs изменились. C выглядит правдоподобно,
  но существующая строгая проверка address observations не доказала сохранность.
  Guard не заменён сравнением только количества LOAD/STORE.
- x86 `shade` отклонён по prototype contract; подробности ниже.

После отказа от runtime x86 ветки финальный worker `eddb6ecd…` проверен
replay сохранённых r0/r1 всех11 мутировавших кандидатов: те же9 accepted,
`deposit` rejected, x86 abstained **до mutation**. Полный проход29 повторно не
запускался: это отдельный final-policy replay, не новая полная engine-матрица.
Без изменений сохранены3 начальных исходных C SHA.

## Накладные расходы

После значимых изменений: **3 повтора** ×3 сценария ×3 режима =27 trials.
Baseline/первый worker/финальный worker сравнивались в fresh Python process
с чередованием порядка. Первый worker запускался тем же актуальным transport,
а не старой копией Python. DLL/worker не менялись внутри серии; параллельных
сборок/pytest не было. Повторных полных corpus/performance серий не делали.

| Сценарий | Baseline API, с | Первый worker, с | Финальный, с |
|---|---:|---:|---:|
| hinge: FP-return refinement | 2,682 | 2,865 | 2,910 |
| above: новое non-FP-return refinement | 2,659 | 2,885 | 2,902 |
| walk: abstention | 2,895 | 2,955 | 2,850 |

У применяемых случаев overhead против baseline **+0,23–0,24с / +8–9%**.
Добавка к первому worker около0,017–0,045с; не приписывать всю разницу только
return/memory checks. На отказном сценарии отрицательная разница находится
в шуме серии, ускорение не заявляется.

Sampled aggregate private peak всей семьи Python/Rizin/worker (5мс):
финальный режим около178–179,5МиБ, baseline около172–173,5МиБ, добавка около6МиБ.
Это **не incremental peak C++ solver** и не performance gate GUI; короткие peaks
могут быть пропущены, caches не сбрасывались. Измерена небольшая локальная группа,
общего обещания для больших файлов нет. Каждый measured code SHA/applied verdict
проверен против ранее сохранённого результата. Raw trials: `overhead.json`.

## Почему другие ограничения пока остаются

| Направление | Наблюдение / решение |
|---|---|
| Non-leaf / interprocedural | Read-only модель relay/cascade/cascade_flag не дала безопасных caller FP slots или propagation links. Удаление caller bindings оставляет ложные GPR operands. Даже совместное blind unlock callee/caller на x64 потеряло `bias` argument. Leaf guard остаётся. Нужен надёжный engine API callee prototypes/storage, не второй solver. |
| x86 | Stack float inputs действительно могут улучшить C после unlock, включая split double words. Но rz-ghidra меняет `__cdecl` на `__stdcall` при пустых Rizin bindings; `afc cdecl` и `analysis.cc=cdecl` этого не исправили. Extrapop совпадает, но этого недостаточно для сохранности ABI. Пробный planner не оставлен в runtime. x87 float80 не объявляется source float/double. |
| Stack | `afva` не устраняет ложные int64 overlaps. Снятие locals убирает warnings, но создаёт массив из6 элементов вместо исходных4. `afvt … undefined4` фактически превращается в `unknown_t`, без обещанной width-семантики. Без надёжного local/layout/lifetime evidence новая mutation не добавлена. Stack observations работают как verifier guard. |
| Integer | Low-part use не доказывает source int32/sign. Unlock иногда упрощает casts, но не даёт нового доказательства исходной декларации. Ради количества applied отдельное integer правило не добавлено. |
| Pointer / address | Root/offset/access size полезны для проверки C, но не доказывают pointee/constness/layout. Проба `afvt … void*` меняет header, оставляя прежние byte arithmetic/casts. Source pointer типы не подставляются; address data применяются в verifier. |

Все API-пробы выполнялись в уничтожаемых private sessions и не являются
разрешёнными runtime actions. Старый baseline не мутировался.

## Проверки и воспроизведение

- Финальный integration профиль: **40 passed, 5.56s**.
- Финальный ASan того же C++ source set: **40 passed, 7.78s**.
- IPC/baseline/frozen regressions: **106 passed, 15.47s**; выполнялись до удаления
  пробного x86 planner, не выдаются за единый повторный full pytest.
- Final-policy replay:11 кандидатов,9 accepted; модель проходит validate.
- Полный pytest и принятый semantic corpus этапа5 повторно не запускались.

```powershell
python dev_tools/decompiler/build_analysis_worker.py --out build/analysis-worker-stage6-iteration2-final
python dev_tools/experiments/native_integration_build.py <новый-build-каталог>
python dev_tools/experiments/native_integration_independent_evaluate.py <build> <новый-output>
python dev_tools/experiments/native_integration_overhead.py --out <новый-json> --repeats 3
```

Default worker opt-in API — `build/analysis-worker-stage6-iteration2-final`.
Initial/provisional/final Release/ASan builds сохранены раздельно.
Первичная сборка trusted fixture без `_fltused` остановилась на linker error;
исправлен только CRT-free fixture, успешная сборка находится в `build-r1`.

Результаты в `reports/native/engine-integration/iteration2/`: `probe/summary.json`,
`engine-api/summary.json`, `interprocedural-readonly.json`, `evaluation/summary.json`,
`final-policy-replay.json`; source/build/проверки — `checkpoint.json`.
Полные модели не записывались; уникальные небольшие C/raw observations доступны
через SHA resolver. Summaries/manifests plain, архивов всего дерева нет.

Практический предел этой итерации достигнут: дальнейшее расширение требует
надёжных engine ABI/local APIs или независимого подтверждения symbolic expression
equivalence. Guard weakening и отдельный декомпилятор не оправданы.
Это остановка итерации, **не закрытие этапа6**.
