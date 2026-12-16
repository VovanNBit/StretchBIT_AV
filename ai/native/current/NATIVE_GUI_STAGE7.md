# Этап 7: изменения и результаты проверок

Статус14.12.2026: этап7 приостановлен после ручной проверки, не принят.
GUI-интеграция и сборка сохранены; ниже — результаты их подготовки.
Продолжение: [дополнительная итерация6 — SDK и план моста](NATIVE_BRIDGE_SDK_PLAN.md).

Ветка `test/native-stage7`, база main `7fe5685`. Main GUI/код не изменён.
Этап 6 принят; этап 7 ждёт ручной приёмки. Новых возможностей C++/Rizin не добавлялось.

## Изменения кода

| Файлы | Конкретное изменение |
|---|---|
| `analyzer/decompview.py` | Test-only переключатель standard/improved, default=standard; экспорт показанного UTF-8 текста; отбрасывание устаревших ответов после смены файла/функции/режима/отмены. |
| `analyzer/native_controller.py` | Одна переиспользуемая baseline-сессия; отдельная candidate-сессия. При unsupported/verifier rejection/ошибке — baseline. LRU:32 записи/8МиБ текста, ключ SHA файла+адрес+режим+профиль. |
| `analyzer/native_tasks.py`, `rizin.py`, `native_worker.py` | Отмена owned Rizin без ожидания command lock; завершение worker Job; отменённый ответ не публикуется и не кэшируется. |
| `analyzer/native_integration.py` | Отмена в experimental API и поиск worker в frozen-поставке. Planner/verifier/engine guards прежние. |
| `analyzer/native_stage7.py`, `bootstrap.py` | Отдельный запуск той же вкладки без служб/сканов; автоматический frozen smoke. |
| `StretchBIT.spec`, `tools/build_native_stage7.py` | Worker+лицензии в тестовой поставке; исключение четырёх oracle; сборка без installed-data merge/установки. |
| `tests/test_native_gui.py`, `tools/native_stage7_{evaluate,performance}.py` | GUI/controller тесты, конечный corpus replay, парное измерение времени/памяти. |

## Конкретные GUI/controller тесты

`tests/test_native_gui.py`:12 cases, включая три варианта fallback.
Большинство — mock/unit Qt; реальный процесс используется в startup cancellation.

| Тест | Проверяемое условие |
|---|---|
| `test_cancel_before_bind_and_after_unbind` | Отмена до подписки отклоняет работу; после отписки не вызывает старый callback. |
| `test_cancel_does_not_wait_for_engine_lock` | Abort вызывается из другого потока, пока command lock занят. |
| `test_modes_cache_hash_invalidation_and_lru` | Режимы не смешиваются; повторный выбор — cache hit; новые bytes — cache miss; eviction/clear работают. |
| `test_fallback` ×3 | Unsupported context, verifier rejection, worker error возвращают baseline с пояснением. |
| `test_cancel_never_falls_back_or_caches` | При отмене не запускается baseline заново и не сохраняется результат. |
| `test_byte_budget_and_clear_during_inflight` | Слишком большой текст не кэшируется; clear во время расчёта запрещает позднюю запись. |
| `test_baseline_owned_session_reused_not_cancelled_when_idle` | Baseline-сессия переиспользуется; отмена завершённого запроса не убивает idle session. |
| `test_real_rizin_startup_cancellation_reaps_process` | Реальная отмена startup: поток завершается, новый Rizin-процесс не остаётся. |
| `test_gui_default_display_export_and_stale_reply` | Default=standard; экспорт равен показанному тексту с WARNING; старый ответ после смены файла игнорируется. |
| `test_gui_switch_navigation_stop_and_generations` | Выбор функции,30 смен режима, stop; старые code/functions replies не применяются. |

## Фактические запуски и найденные ошибки

| Запуск | Результат / исправление |
|---|---|
| `python -m pytest -q` | 1440 passed,3 failed,34 skipped. Три отказа: отсутствующие YARA fixtures нового worktree. Восстановлены inputs, native `.pyd` и PDB. |
| Затронутые YARA/native/PDB+GUI тесты | 98 passed /24.32с. Повторный полный pytest не запускался; новый clean full suite не заявляется. |
| `pytest tests/test_native_gui.py tests/test_native_integration.py tests/test_decompiler.py` | 48 passed +28 setup errors: сокращённый worker manifest потерял `status=complete`. Поле восстановлено, loader guards не менялись. |
| `pytest tests/test_native_integration.py tests/test_native_expression_contract.py` после исправления manifest | 55 passed /8.75с; real worker handshake/ping успешен. |
| Реальный frozen EXE, x64 `deposit` | Exit0: baseline/improved C различаются, verifier принимает уточнение. |
| Реальный frozen EXE, x86 `shade` | Exit0: improved возвращает тот же baseline C. |
| Ruff /CRLF-aware `git diff --check` | Passed. C++ не менялся, ASan повторно не запускался. |

## Качество и производительность

Корпус:98 уникальных случаев (72 исходных x86/x64 Od/O1/O2 +26 независимых).
**10 applied /88 abstained /0 ошибок /0 новых warnings**; все baseline/result SHA совпали
с ожидаемыми сохранёнными C. Из198 исходных type slots:
correct/incorrect/unknown **68/103/27→77/100/21**; arity **68/4/0**, без изменений.
35 captures с неполным manifest были повторены после исправления; остальные63 не повторялись.
Общая source/type accuracy вне этого finite track неизвестна.

3 парных повтора на случай;24 отдельных Python/Qt запуска. Медианы:

| Случай | Без text cache, standard /improved, с | Family private peak, standard /improved, МиБ |
|---|---:|---:|
| x64 above | 0.138 /3.674 | 207.25 /228.59 |
| x64 deposit | 0.149 /3.563 | 211.97 /224.29 |
| x64 walk, fallback | 0.136 /3.535 | 211.66 /222.88 |
| x86 shade, fallback | 0.118 /3.573 | 198.54 /217.19 |

Время отсчитывается **после поиска функций**. Improved дороже примерно на3.4–3.5с,
включая fallback: создаётся свежая private-сессия. Cache hit+SHA+Qt display:2.08–2.46мс.
720 cached selections:handle delta=0; после disposal native children=0 во всех24 trials.
Память — sampled peak всей Python/Qt/Rizin/worker семьи, не отдельного solver;
это не длительный leak test. Performance не измерялся параллельно с тестами/сборкой.

## Проверки поставки и оставшиеся ограничения

- Реальные Analysis/PYZ: отсутствуют `analyzer.native_{model,normalize,pcode,correlate}`;
  `bench.resources` и native-модуль сканера сохранены; compiled code восьми runtime-модулей соответствует исходникам.
- Принятый Release `/MT` worker SHA256:`be7917ae914f2f1a17e09399ef50c581fcac9504d48557f6b091c98e3814ea46`.
  Лицензии приложены; ASan runtime отсутствует.647 ZIP members проверены CRC/SHA.
- Ограничения leaf/x64/no-PDB сохранены; x86 не улучшается. Полная эквивалентность C не доказана.
- Полный обычный bootstrap/службы/драйверы/сканы не запускались. Проверены Qt-вкладка и frozen test role;
  длительное ручное использование ещё не принято. Этап 7 не закрыт.

Сборка:`release/StretchBIT-native-stage7-test.zip`; запуск сравнения:`Compare-decompilation.cmd`.
Первичные данные при необходимости:`reports/native/stage7/{checks,corpus,performance,packaging,frozen-smoke}.json`.
