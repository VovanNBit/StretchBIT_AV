# Этап7: GUI-сравнение и тестовая сборка

13.12.2026. **Этап6 принят в достигнутом объёме и закрыт.
Этап7 открыт; остановка на ручную приёмку пользователя.**
Main `7fe5685` не коммитился и не отправлялся, его GUI/application sources сохранены.
Реализация находится в отдельном worktree/ветке `test/native-stage7`,
поверх 385 точных Git-visible исходных файлов текущего main.

- [Отчёт, ограничения, проверки и комплектация](docs/NATIVE_GUI_STAGE7.md).
- [Инструкция ручной проверки](docs/NATIVE_GUI_ACCEPTANCE.md).
- [Регламент и закрытие этапа6](docs/NATIVE_DEVELOPMENT.md).
- [Принятый source bridge audit](docs/NATIVE_ENGINE_BRIDGE_RESEARCH.md).
- [Backup рабочей памяти](OPENCODE.md).
- [Manifest точных копий](manifest.json).
- [Корпус98](reports/corpus.json).
- [Производительность/ресурсы](reports/performance.json).
- [Проверки и прозрачная история input failures](reports/checks.json).
- [Final Analysis/PYZ/distribution inventory](reports/packaging.json).
- [Настоящий frozen smoke](reports/frozen-smoke.json).
- [ZIP CRC/SHA validation](reports/archive-validation.json).

## Результат и поставка

Test-only selector со стандартным режимом по умолчанию, автоматический baseline
fallback, per-image owned baseline/private candidate sessions, bounded text LRU,
generation guards, отмена процессов и экспорт. Никаких новых engine features,
пересборки plugin или изменения frozen Python oracle.

Финальные98 уникальных случаев:10 применений/88 abstentions,0 новых предупреждений,
baseline и ожидаемые C SHA сохранены. Finite original types68/103/27→77/100/21
из198; arity68/4/0 без изменения. Общая accuracy/source equivalence неизвестны.

Фактические Analysis/PYZ не включают четыре oracle; C++23 Release worker
be7917ae… поставлен с notices, runtime compiled code соответствует исходникам.
Frozen `deposit` улучшен, x86 `shade` возвращает baseline; оба exit0.

GUI perf:4cases×3repeats,24trials/720cache selections. После поиска функций
standard uncached0.118–0.149с, improved3.535–3.674с; cache hit2.08–2.46мс.
Полный sampled family private peak +11.2–21.3МиБ; handle delta0,
native children после disposal0. Это цена private capture/verification,
не обещание ускорения cold baseline и не общий solver memory/leak gate.

Локальная рабочая поставка: `dist/StretchBIT` в тестовом worktree.
Архив `StretchBIT-native-stage7-test.zip` (151.4МиБ), SHA-256:
`55a99f116377024e4bd0048929af4a665e785d7733c3ae11d13ebe3c0acd962c`.
647 members проверены CRC/SHA; архив/binaries в docs Git не включаются.
Для ручного сравнения запускать `Compare-decompilation.cmd`, не installer и
не полный штатный bootstrap со службами/обновлениями/сканированием.

## Что не объявляется

Не новый clean full pytest: единственный full дал1440pass/3inputfail/34skip;
после восстановления inputs профиль98passed, финальные GUI/decompiler48passed
и integration/expression55passed. История manifest/status failure сохранена.
ASan engine checks не повторялись без изменений C++.
Тестовая GUI-сборка не означает принятия этапа7 или переключения main.
Предыдущие immutable snapshots и их manifests не переписывались.
