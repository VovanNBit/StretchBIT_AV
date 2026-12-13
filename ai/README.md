# Запасная база документации StretchBIT для нейросетей

Ветка: `docs/ai-reference`. Исходная точка: `168336a`.
Это справочная ветка, не ветка выпуска. Здесь хранится только папка ai/,
без исходников приложения. Документы могут отставать от main; не сливать
ветку обратно в main.

## Порядок чтения

1. [Правила работы](WORKFLOW.md).
2. [Карта проекта](architecture/PROJECT.md).
3. [Архитектура службы](architecture/SERVICE.md) — исторический план, сверять с кодом.
4. [Исправления аудита](audits/AUDIT_FIXES_122.md).
5. [Исходный аудит](audits/fable-5-2-audit.md) — не список открытых ошибок.
6. [Подпись баз](operations/FEEDS_SIGNING.md).
7. [Диагностика, приватность и EULA](architecture/DIAGNOSTICS.md).
8. [Сохранение и обновление ветки](operations/DOCUMENTATION_BRANCH.md).
9. [Состояние и границы проверки](operations/STATUS_2026-11-25.md).
10. [Native-декомпиляция: baseline и нормализованная модель](architecture/NATIVE_ANALYSIS.md) — состояние 13.12.2026, этап5 принят/закрыт, этап6 экспериментальный.
11. [Проверка этапа 3](audits/NATIVE_STAGE3_2026-12-11.md), [отдельное исследование ESIL](audits/NATIVE_ESIL_2026-12-11.md).
12. [Отдельное исправление AboutPage](audits/KNOWN_APPINFO_SUPERVISOR_2026-12-11.md) — причина, история и полный зелёный pytest; не регрессия модели.
13. [Исходный план C++-ядра](architecture/NATIVE_CPP_CORE_PLAN.md) — API/ABI/лицензии; последующим решением выбран C++23 и разрешён replay-этап.
14. [Первый C++23 replay-worker](architecture/NATIVE_CPP_STAGE1.md) — исходный replay, exact parity144/144 и первоначально непройденный memory gate.
15. [Оптимизация C++23/IPC](architecture/NATIVE_CPP_OPTIMIZATION.md) — memory gate пройден, exact parity сохранена; allocation profiles и scale100k/500k/1M.
16. [Независимый Zydis/Capstone observer](architecture/NATIVE_DECODER_OBSERVER.md) — opt-in observation, finite evaluators и PDB coverage; без изменения декомпиляции.
17. [Сохранённые решения проекта](operations/PROJECT_DECISIONS.md) — конспект прежней рабочей памяти; новый семиэтапный регламент и анализ очистки/эталона находятся в main `docs/NATIVE_DEVELOPMENT.md`.
18. [Копии NATIVE docs/результатов и backup OPENCODE](native/README.md) —
    точные выбранные копии из main, SHA/provenance, без model/archive tree dumps.
19. [Экспериментальная engine integration, этап6](native/docs/NATIVE_ENGINE_INTEGRATION.md) —
    реальные FP parameter bindings, guards, результаты и ограничения.
20. [Этап6, итерация2](native/iterations/2026-12-13-iteration2/README.md) —
    независимые функции, return/address guards, обоснование leaf/x64 и overhead.
21. [Source bridge audit и symbolic keys](native/iterations/2026-12-13-bridge/README.md) —
    RizinScope/TypeFactory/Ghidra, точная причина ABI drift, bounded C++ verifier;
    остановка на приёмку этапа6 без начала7.
22. [Тестовый GUI этапа7](native/iterations/2026-12-13-gui/README.md) —
    этап6 принят и закрыт; сравнение режимов, fallback/cancel/cache/export,
    конечный корпус, frozen inventory и сборка для ручной приёмки. Этап7 открыт.

Локальная память активного агента — игнорируемый OPENCODE.md в рабочем main.
Эта база её дополняет, но не заменяет. Не добавлять секреты, персональные данные,
выгрузки реальных журналов или закрытый FEEDS_SIGN_KEY.
