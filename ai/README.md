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
10. [Native-декомпиляция: baseline и нормализованная модель](architecture/NATIVE_ANALYSIS.md) — состояние 12.12.2026.
11. [Проверка этапа 3](audits/NATIVE_STAGE3_2026-12-11.md), [отдельное исследование ESIL](audits/NATIVE_ESIL_2026-12-11.md).
12. [Отдельное исправление AboutPage](audits/KNOWN_APPINFO_SUPERVISOR_2026-12-11.md) — причина, история и полный зелёный pytest; не регрессия модели.
13. [Исходный план C++-ядра](architecture/NATIVE_CPP_CORE_PLAN.md) — API/ABI/лицензии; последующим решением выбран C++23 и разрешён replay-этап.
14. [Первый C++23 replay-worker](architecture/NATIVE_CPP_STAGE1.md) — исходный replay, exact parity144/144 и первоначально непройденный memory gate.
15. [Оптимизация C++23/IPC](architecture/NATIVE_CPP_OPTIMIZATION.md) — memory gate пройден, exact parity сохранена; allocation profiles и scale100k/500k/1M.
16. [Независимый Zydis/Capstone observer](architecture/NATIVE_DECODER_OBSERVER.md) — opt-in observation, finite evaluators и PDB coverage; без изменения декомпиляции.

Локальная память активного агента — игнорируемый OPENCODE.md в рабочем main.
Эта база её дополняет, но не заменяет. Не добавлять секреты, персональные данные,
выгрузки реальных журналов или закрытый FEEDS_SIGN_KEY.
