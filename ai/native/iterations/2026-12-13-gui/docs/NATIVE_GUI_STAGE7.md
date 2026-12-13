# Этап 7: тестовая GUI-интеграция и остановка на ручную приёмку

13.12.2026. **Этап 6 принят и закрыт; этап 7 открыт.**
Ветка `test/native-stage7`, отдельное рабочее дерево `myav-native-stage7`.
Main остаётся на `7fe5685`: его GUI/приложение не изменялись, commit/push main не выполнялись.
Основой служит точная копия Git-visible текущих исходников main:
385 файлов / 29 300 751 bytes, SHA в `reports/native/stage7/source-snapshot.json`.
Накопленные исходники не включались в новые code commits.

## Поставка и проверка пользователем

Готовый полный StretchBIT: `dist/StretchBIT/StretchBIT.exe`.
Для сравнения без установки/служб/сканирования — `Compare-decompilation.cmd`
из той же папки. Это та же вкладка и тот же worker, а не отдельный mock UI.
Архив: `release/StretchBIT-native-stage7-test.zip`; контрольная сумма — `release/SHA256SUMS`.
[Инструкция приёмки](NATIVE_GUI_ACCEPTANCE.md).
Черновые каталоги `StretchBIT-initial-incomplete-inputs` и
`StretchBIT-before-session-reuse` не являются итоговой поставкой.

## Реализовано

- Test-only selector «Стандартный» / «Улучшенный (тест)»; baseline выбран изначально,
  настройка не меняет main и не сохраняется глобально.
- Baseline-сессия принадлежит контроллеру текущего файла и переиспользуется.
  Кандидат строится в отдельной disposable Rizin-сессии; planner/verifier — прежний C++23.
  Ни новых engine mutations, ни нового plugin, ни Python-анализа/подмены C.
- Unsupported context, verifier rejection, ошибки нового режима → baseline.
  Причина видима в пояснении; diagnostics/warnings сохраняются. Если недоступен и
  сам baseline, показывается ошибка/дизассемблер, а не выдуманный C.
- Текстовый LRU: 32 записи / 8 МиБ UTF-8 payload; SHA образа + адрес + режим +
  версия профиля. Изменение bytes не даёт старый cache hit; новый файл/повторный
  разбор/disposal очищают кэш. Полные модели/observations в GUI-кэше не хранятся.
- Single-worker native executor; предыдущая работа отменяется, queued Future
  отменяется при следующем выборе. Generation guards для кода и списка функций,
  смены файла/режима/разбора/закрытия.
- Отмена Rizin не ждёт command RLock; worker Job закрывается также между IPC requests.
  Закрытие pipes/readers/idle session идёт вне GUI. Отмена не вызывает новый fallback
  и не публикует/кэширует ответ.
- Экспорт показанного текста UTF-8 вместе с предупреждениями/diagnostics.
  Навигация по дереву сохраняет порядок entry/main/export functions.

## Проверки и обнаруженные входные проблемы

Предварительно StretchBIT-процессы отсутствовали; чужие процессы не завершались.
Milestone full pytest запущен один раз: **1440 passed / 3 failed / 34 skipped**,
146.25s. Три отказа — отсутствующие YARA inputs нового worktree, не GUI-регрессии.
Восстановлены неизменяемые rule fixtures, `_native.cp312-win_amd64.pyd` и controlled PDB.
Затронутая группа, включая ранее skipped проверки: **98 passed**, 24.32s.
Весь зелёный full suite повторно не запускался.

После переиспользования owned baseline: GUI/decompiler проверки **48 passed**;
28 integration setup errors обнаружили пропущенное поле `status` в сокращённом
redistributable worker manifest. Поле восстановлено, guards не ослаблены;
real handshake/ping и профиль **55 passed**, 8.75s. Публикуемый manifest complete.
Новый GUI-модуль содержит 12 тестов: fallback, cache SHA/mode/LRU/byte budget,
clear during flight, reuse без idle cancellation, реальные startup cancel/reaping,
display/export/stale reply, навигация/30 быстрых переключений/stop/generation.
Ruff и CRLF-aware diff check прошли.

ASan/C++ не пересобирались: native engine sources не менялись, принят Release-worker.
Это не объявление нового clean full pytest; все исходные отказы и исправленные
профильные проверки перечислены в `reports/native/stage7/checks.json`.

## Итоговый корпус и ресурсы

Результаты — `reports/native/stage7/corpus.json` и `performance.json`.
**98 уникальных случаев**:72 исходных x86/x64 Od/O1/O2 +26 независимых;
10 применений,88 abstentions,0 ошибок/новых warnings. Все baseline raw SHA и
ожидаемые result SHA (включая ранее сохранённый candidate `deposit`) совпали.
В original finite track из198 type slots: **68/103/27→77/100/21 C/I/U**,
arity **68/4/0** без изменения. Независимые новые source contracts не выдумывались.
Общая high-level/source accuracy остаётся неизвестной.

В начале прохода35 случаев получили baseline из-за неполного status в manifest:
их metadata не считались валидным результатом оценщика. После исправления
повторены только эти35, остальные63 не пересчитывались; первая неполная сводка
сохранена отдельно как `corpus-incomplete-manifest.json`.

Изолированная GUI-серия:4 характерных случая существующего корпуса
(`above`, `deposit`, `walk`, x86 `shade`), явно3 повтора,24 fresh Python/Qt trials,
30 cache selections в каждом. Это не timing всех98 функций и не solver-only gate.
Численные итоги performance/resource серии приведены в `performance.json`.

| Случай | Выбор без text cache, standard / improved, с | Family private peak, standard / improved, МиБ |
|---|---:|---:|
| x64 above | 0.138 / 3.674 | 207.25 / 228.59 |
| x64 deposit | 0.149 / 3.563 | 211.97 / 224.29 |
| x64 walk (fallback) | 0.136 / 3.535 | 211.66 / 222.88 |
| x86 shade (fallback) | 0.118 / 3.573 | 198.54 / 217.19 |

Cold selection отсчитывается **после** общего поиска функций. Улучшенный режим
платит за свежую private-сессию и capture/verification, в том числе при отказе:
примерно +3.4–3.5с, это явная цена изоляции, не ускорение baseline.
После cache hit с SHA-проверкой и Qt display медианы **2.08–2.46мс** для двух режимов.
За720 cached selections во всех24 trials handle delta=0; после disposal
native children=0. Sampled full-family private peak приблизителен и включает
Python/Qt/discovery/обе Rizin-сессии/worker, не incremental solver peak;
разница медиан +11.2–21.3МиБ. Это ограниченная серия, не доказательство отсутствия
утечек во всех долгоживущих сценариях. Тестов/сборок/корпусного прохода параллельно не было.

## Релизная комплектация

Release C++23 `/MT` worker SHA:
`be7917ae914f2f1a17e09399ef50c581fcac9504d48557f6b091c98e3814ea46`.
Его `build_id`/source hashes сохранены, developer commands/absolute paths
не включены в redistributable manifest. ASan runtime не поставляется.
Лицензии Expat, Zydis, Zycore, Capstone/LLVM и CC0 notice сохранены.

В свежих Analysis module/data records и в фактическом embedded PYZ отсутствуют:
`analyzer.native_model`, `analyzer.native_normalize`, `analyzer.native_pcode`,
`analyzer.native_correlate`. Эталонные исходники не менялись.
`bench.resources` сохранён как GUI dependency; весь bench не исключался.
Native-модуль сканера тоже включён. Восемь изменённых runtime-модулей
побайтно эквивалентны текущим исходникам на уровне compiled code object
(нормализован только `co_filename`); SHA исходников — в packaging.json.

Frozen smoke на настоящем EXE: x64 `deposit` — разные baseline/improved C и
принятие verifier; x86 `shade` — точный fallback к baseline. Оба exit 0.
Нормальный GUI bootstrap, installer, службы, драйверы и реальные сканы не запускались.
Все 647 ZIP members проверены CRC и SHA против реальной distribution inventory;
ZIP_DEFLATED level 6 выполнен вне измерений.

## Ограничения и решение

Не устранены принятые leaf/x64/no-PDB, ABI/callee/storage ограничения этапа6.
Не все функции улучшатся; x86 остаётся baseline. Впервые выбранная функция
улучшенного режима требует свежего анализа, в отличие от reusable baseline.
Кэш не является постоянным дисковым хранилищем, его лимит относится к payload,
а не ко всему Python/Qt/Rizin working set.

Полный стандартный bootstrap установленной версии не проверялся запуском:
он имеет согласованные ранее побочные эффекты; для автоматической проверки
использованы Qt вкладка и отдельный frozen test role.
**Остановка на ручную приёмку; этап 7 не закрыт, main не переключён.**
