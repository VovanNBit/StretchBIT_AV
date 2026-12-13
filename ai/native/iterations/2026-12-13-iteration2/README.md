# Этап6, итерация2 — 13.12.2026

Первая интеграция принята. **Этап6 открыт; этап7 не начат.**
Источник: main `7fe5685` + незакоммиченное рабочее дерево.

- [Отчёт: изменения, независимая группа, ограничения и overhead](docs/NATIVE_ENGINE_INTEGRATION_ITERATION2.md).
- [Актуальный регламент](docs/NATIVE_DEVELOPMENT.md).
- [API и история первой интеграции](docs/NATIVE_ENGINE_INTEGRATION.md).
- [Backup OPENCODE](OPENCODE.md).
- [Manifest переноса/SHA](manifest.json).
- [Первый immutable snapshot](../../README.md) сохранён без переписывания его копий/manifest.

## Краткий итог

Floating return больше не обязателен: сохраняется точный return contract
и address/stack observation fingerprints. Guards leaf/x64/no-PDB/private session,
bytes/имя/locals, warnings/diagnostics/fallback не ослаблены.

Независимые13 функций ×x86/x64 дали **6 новых x64 применений /7 FP bindings**;
3 прежние регрессии сохранены. Primary29 matrix включала пробный x86 planner:
9 accepted/18 abstained/2 rejected. В финальном runtime x86 planner убран
после `cdecl`→`stdcall` drift; final replay11 кандидатов сохранил9 accepted,
memory-кандидат rejected, x86 отказал до mutation. Это не повторная full matrix.

Проверки: final integration40 passed, ASan40 passed, IPC/baseline/frozen106 passed.
Overhead:27 trials/3 повтора; применяемый API около2,90–2,91с против baseline
2,66–2,68с (+8–9%); sampled private peak всей семьи процессов около+6МиБ.
Не solver peak и не общий GUI performance gate.

## Хранение и воспроизведение

Docs/результаты/fixture — точные выбранные копии из main. Manifest указывает
source/destination SHA; raw C примеры хранятся один раз в общем
[examples](../../examples/) по content SHA, в том числе rejected candidates
с явной маркировкой verdict в manifest/summary.

Бинарники, полные model dumps, XML/transcript деревья и архивы дерева не копировались.
Logical raw paths внутри summaries относятся к main `reports/native` и доступны
там через SHA/ZIP resolver. Summaries/manifests plain JSON. Новые raw payloads
не превышают17КБ и не требуют ZIP. Сохранены также результаты неудачных проб;
их наличие не означает разрешённую runtime mutation.

Следующий шаг требует новых надёжных engine ABI/local APIs или доказательства
symbolic expression equivalence. Итерация остановлена по разумному пределу
пользы/риска; **этап6 не закрывается**.
