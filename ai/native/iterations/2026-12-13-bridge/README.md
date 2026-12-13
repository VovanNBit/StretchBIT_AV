# Этап6: source bridge audit и строгие symbolic keys

13.12.2026, main `7fe5685` + незакоммиченное рабочее дерево.
Итерации1–2 приняты. **Остановка на приёмку этапа6; этап не закрыт, этап7 не начат.**

- [Исходный мост, причины ABI drift, APIs и реализованная проверка](docs/NATIVE_ENGINE_BRIDGE_RESEARCH.md).
- [Актуальный регламент](docs/NATIVE_DEVELOPMENT.md).
- [API/история интеграции](docs/NATIVE_ENGINE_INTEGRATION.md).
- [Принятая итерация2](docs/NATIVE_ENGINE_INTEGRATION_ITERATION2.md).
- [Backup OPENCODE](OPENCODE.md).
- [Manifest переноса](manifest.json).
- [Checkpoint/source/test identities](reports/checkpoint.json).

## Результат

Механизм x86 drift: implicit input type lock держит CC, после снятия bindings
model lock исчезает и Windows eval_current resolver выбирает stdcall.
Обычные функции в Scope и callable types передаются разными путями; complete
prototype setters нельзя безопасно использовать для unknown arity.

Plugin не заменён: нет bundled matching SDK, точный source commit DLL не доказан.
Внедрение bounded per-function evidence/partial prototype API и совместимая
candidate сборка — отдельный подпроект, не повод ослабить leaf/x64 guards.

В C++23 verifier реализован bounded bit-vector DAG contract без SSA IDs:
root/width/sign/scale/operand order/memory site сохраняются; opaque effects,
PHI/cycles/resource overflow дают отказ. Не SMT/второй декомпилятор.

Replay11 кандидатов:10 accepted вместо9; новое применение — deposit.
Live baseline sessions/variables неизменны, C SHA совпали с прежними engine candidates.
55 distinct профильных тестов покрыты несколькими Release/ASan запусками,
не одним full pytest. После LE guard проверена изменённая ветка отдельно.
Performance-серии не повторялись.

## Хранение

Точные выбранные docs/JSON/backup копии и source URL/SHA manifests, без upstream
checkout, binaries, model dumps или архивов дерева. Сами16 выбранных reference
source files остаются в main reports; их точное соответствие установленному DLL
не объявляется. Небольшие raw live observations читаются в main через SHA resolver.
Уникальные deposit C-примеры переиспользуются в общем [examples](../../examples/).
Прежние snapshots/их manifests не переписывались; новая публикация независима.
