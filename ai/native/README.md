# NATIVE snapshots — 13.12.2026

Источник: main `7fe5685` + **незакоммиченное** рабочее дерево `myav`.
Документационная ветка не содержит исходников приложения и не заменяет main.

Актуальное продолжение:
[non-FP пилот: итог и конкретные пробелы ядра](reviews/2026-12-15-nonfp-pilot.md);
[предварительно зафиксированный протокол](reviews/2026-12-15-nonfp-protocol.md);
[дополнительная итерация6: SDK и план моста](reviews/2026-12-14-bridge-sdk.md);
[один компактный отчёт для разбора нейросетью](reviews/2026-12-13-stage7.md);
[GUI-сравнение и тестовая сборка этапа7](iterations/2026-12-13-gui/README.md);
[source bridge audit и строгие symbolic keys](iterations/2026-12-13-bridge/README.md);
[принятая итерация2](iterations/2026-12-13-iteration2/README.md).
Прежняя приёмка ограниченного этапа6 сохраняется;14.12 открыта дополнительная итерация
source SDK/evidence bridge. Этап7 приостановлен после ручной проверки, не принят;
тестовая ветка `test/native-stage7` и сборка сохранены.
15.12 non-FP пилот завершён:2/16 accepted,14 отказов,1 локальное упрощение тела,
0 улучшений readability rubric; заметная польза не подтверждена. Остановка на приёмку.
Новый default-off plugin/worker не подключён к GUI; baseline/stock SDK сохранены.
Ниже — сохранённый первый snapshot; его manifest/исходные копии не переписываются.

- [Полный регламент, история и принятие этапа5](docs/NATIVE_DEVELOPMENT.md).
- [Этап6: API, реальные engine bindings, результаты и ограничения](docs/NATIVE_ENGINE_INTEGRATION.md).
- [Backup рабочей памяти OPENCODE](OPENCODE.md), не дополнительный список задач.
- [Manifest переноса](manifest.json): source/destination SHA-256, вид копии,
  связи C-примеров с logical artifact paths.

## Контрольные точки

Этапы1–5 приняты; full pytest этапа5 **1411 passed / 2 skipped**,
ASan **137 passed / 1 deselected**. Итоговые types **150/140/106 из396**,
arity **126/4/14**, memory roots **150/150**; ограничения сохранены.

Первый исторический проход этапа6: один no-PDB проход72 пар дал
3 applied /69 abstained /0 errors,6 подтверждённых FP SSA bindings.
Engine type score68/103/27→77/100/21 из198; arity68/4/0 без изменения.
Профиль194 passed; ASan integration28 passed; после transport-only guards
6 policy tests и3 live API checks. Baseline/default GUI не меняются.
Этап6 закрыт. Этап7 не закрывать автоматически. Main не коммитился и не отправлялся.

## Что перенесено

- Все `docs/NATIVE*.md` — точные копии, включая исторические разделы.
- Семантические finite reports всех итераций и принятие этапа5.
- Итоговые comparison/quality summaries этапов1–4, storage/retention results.
- Итог этапа6, checkpoint/source hashes и API checks — точные JSON.
- Уникальные C-примеры применённых уточнений — по SHA в `examples/`;
  O1/O2 побайтные совпадения не дублируются. Связи см. manifest.
- Большие performance summaries представлены отдельными
  `summary-public.json`: верхнеуровневые метрики/проверки без trials,
  повторных case rows, environment/implementation/build command payloads.
  Это **проекции**, не побайтные копии; manifest содержит SHA исходной сводки.
  Новые benchmarks при переносе не запускались.

Все summaries/manifests остаются plain JSON. Бинарники/PDB, model dumps,
полные XML/transcript trees, старые ZIP и `.native-artifacts.json` всего main
не копировались. Исходные logical artifact references внутри summaries относятся
к `myav/reports/native` и читаются там через SHA/ZIP resolver, без extractall.
Наличие такой ссылки не означает наличие соответствующего payload в этой ветке.
Локальный `.gitattributes` запрещает newline-конверсию снимков; SHA проверяются
также по staged Git blobs, а не только по файлам рабочего дерева.

Markdown-ссылки между скопированными NATIVE-документами сохранены.
Старая отсутствующая в main ссылка `known_issues/APPINFO_SUPERVISOR.md`
снабжена локальным указателем на уже существовавший профильный аудит; новый
посторонний аудит не создавался. Другие старые untracked audits не включены.
