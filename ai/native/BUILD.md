# Сборка и проверка декомпилятора

[Устройство](README.md) · [Контрольные примеры](RESULTS.md) · [Сборка редакций и хэши](../architecture/PROJECT.md#сборка-редакций)

## Обычная сборка

Запуск из корня `myav` в подготовленном окружении Windows x64. Для обеих редакций и обоих форматов используется `python dev_tools/build_release.py --zip --installer`. Для одной редакции добавить `--release` или `--test`. Версия берётся из `appinfo.VERSION`. Результаты находятся в `dist/` и `release/`.

`dev_tools/decompiler/package_decompiler.py` проверяет ревизии SDK и SHA-256 патча, готовит движок и worker, проверяет комплект в каждой редакции. Подготовленный комплект используется повторно, если совпадают входы и манифесты.

| Компонент | Где искать и что сверять |
|---|---|
| SDK Rizin, rz-ghidra и исходники Ghidra | `build/native-bridge-20261214/build.json`, `src/` и `prefix/`. Закреплённые ревизии и инструментальная среда заданы в `dev_tools/decompiler/build_native_bridge.py`. |
| Переносимый движок | `dev_tools/decompiler/build_release_engine.py` собирает из локального SDK в `build/rc2-native/`. Проверять `runtime.json` и `plugin/core_ghidra.dll`. Рабочий патч — `dev_tools/decompiler/ghidra_recovery.patch` с окончаниями строк LF. |
| Анализатор C++23 | `dev_tools/decompiler/build_analysis_worker.py`. Для поставки используется `build/rc1-native/worker/`. Для отдельной сборки скрипта по умолчанию используется `build/analysis-worker/`. |
| Пакет приложения | `app/tools/bin/rizin/bin/rizin.exe`, `app/tools/bin/rizin/lib/rizin/plugins/core_ghidra.dll`, таблицы SLEIGH, лицензии и `app/tools/bin/native-analysis/analysis-worker.exe`. Одна копия движка на редакцию. |

Имена `rc1-native`, `rc2-native` и дата в пути SDK закреплены в коде. Они не определяют номер выпуска. При изменении входных файлов сохранить прежний комплект отдельно и пересобрать затронутый компонент. Не подгонять хэши правкой манифеста.

## Если SDK отсутствует

После согласования загрузок и тяжёлой сборки подготовить Git, Python 3.12 и MSVC x64 с Windows SDK. Запуск `python dev_tools/decompiler/build_native_bridge.py` создаёт изолированное окружение, получает закреплённые исходники и инструменты и собирает SDK. Для диагностики отдельных шагов см. `--help` и `--phase`. Для сборки приложения также нужны штатные компоненты `tools/bin`, для установщика — Inno Setup 6.

Из IDE `analyzer/rizin.py` ищет SDK и плагин в каталогах разработки. При отсутствии основного плагина проверяется `build/ghidra-recovery/obj/core_ghidra.dll`. Если комплект восстановления недоступен, локальный GUI может использовать обычный Rizin. `analyzer/native_integration.py` предпочитает собранный worker поставки при его наличии. При сравнении результатов фиксировать реальные пути, хэши и редакцию.

Архив исходников изменённого движка создаётся отдельно командой `python dev_tools/build_release.py --riz_source`. Ключ подготавливает исходники из локального SDK и обновляет `SHA256SUMS`. Обычная упаковка Test или Release этот архив не создаёт. Состав уведомлений и исходников проверяется отдельно перед публикацией.

## Проверка

- Для регрессий использовать `tests/test_native_gui.py`, `tests/test_native_export.py`, `tests/test_native_reference_frozen.py`, `tests/test_ghidra_partial_flow.py`, `tests/test_ghidra_recovery.py` и `tests/test_native_bridge_build.py`. Итоговый прогон выполняется по [регламенту](../WORKFLOW.md#итоговые-проверки).
- С разрешения на запуск готовой сборки в Test доступно отдельное окно `StretchBIT.exe --native-stage7-view`. Имя ключа оставлено для совместимости. В обеих редакциях есть `StretchBIT.exe --decompiler-check "<образ>" <адреса> "<новый-файл.json>"`. Указать от 1 до 256 разных адресов через запятую. Выходной файл не должен существовать.
- Проверить открытие PE, переход к функции, отмену, смену образа, предупреждения и экспорт. Сверить текст и статусы с вкладкой. Для пути с кириллицей проверить доступность SLEIGH. Проверка отдельной вкладки не покрывает установку и системные службы.
