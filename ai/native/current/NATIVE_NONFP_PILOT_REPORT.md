# Non-FP пилот этапа 6: результат и границы

14–15.12.2026. **Заметная non-FP польза не подтверждена.** Реализован один
работающий opt-in native bridge change: передача доказанного адресного использования
как ослабления auto integer class с сохранением размера/storage параметра.
Изменились 2/16 функций-сборок, но только одна — по телу C: исчезла временная переменная.
Pointer/layout не восстановлены, оценки читаемости не выросли. Это технический
proof-of-path, **не убедительное выполнение качественного критерия успеха пилота**.
Прежняя ограниченная приёмка этапа6 сохраняется; этап7 приостановлен. Остановка на приёмку.

## Условия и воспроизводимость

До получения результатов зафиксированы функции, гипотеза, rubric0–4 и критерии
в `NATIVE_NONFP_PILOT_PROTOCOL.md`; freeze UTC `2026-12-14T14:55:21.022581+00:00`,
SHA256 `b50c47938ea70709eb41bed9a927402a2fdafd181c356058575a2a13d2b56bb0`.
Реальные upstream implementation units, не заменяющие алгоритмы wrappers:
cJSON1.7.19 `c859b25da029…`, LZ4 1.10.0 `ebb370ca83af…`; MSVC14.52.37025,
Windows SDK10.0.26100.0, x64/x86 `/O1 /MD`, без PDB/LTO, `/OPT:NOICF`.
Все 8×2 случая сохранены; xxHash как corpus не загружался и остаётся holdout.

**A:** установленный baseline. **B:** stock изолированный SDK Rizin0.9.1/rz-ghidra0.9.0.
**C:** отдельная копия исходников plugin с одним патчем и отдельный C++23 worker.
При отказе C остаётся B; отклонённый результат не должен применяться.
Автозагрузка сторонних plugins/PDB отключена, функции одинаково переименованы штатным
`afn` по PE exports. Текст C не исправлялся. Source/layout доступны только оценщику.
Рецепт: `python tools/nonfp_pilot.py prepare`, `A`, `B`;
`python tools/build_analysis_worker.py --out build/nonfp-pilot-20261214/worker`,
затем фазы `build-candidate`, `plan`, `C`, `C-off`, `verify`, `evaluate`.
SDK B предварительно собирается по прежнему `tools/build_native_bridge.py`.

## Ровно одна доработка и её доказательства

В `RizinScope::registerFunction` выбранный auto integer argument получает
`TYPE_UNKNOWN` прежнего размера 8 вместо `TYPE_INT/UINT`.
Ghidra `Symbol::checkSizeTypeLock` штатно трактует `TYPE_UNKNOWN + typelock=true`
как **size_typelock**: тип может выводиться, но размер остаётся фиксированным.
Не удаляются параметры, не снимаются typelock/overlap/ProtoModel crash guards.
Два default-zero config-поля передают только адрес функции и маску entry GPR;
source pointer/pointee/struct/return/prototype движку не передаются.
Патч хранится в `tools/native_nonfp_size_lock.patch`; stock SDK не патчился/не переустанавливался.

Отдельная C++ policy `native-nonfp-size-lock-v1` требует fresh PE/x64/ms, SHA снимка
`afvlj`, полного `pdgx`, leaf/no opaque effects, unresolved memory=0,
точных direct address-use roots и однозначной связи параметр↔8-byte entry SSA/GPR.
Используются существующие `semantics.memory_uses/address_coverage`, а не source types.
Verifier заново вычисляет исходный план; сохраняет machine bytes/CFG, Rizin metadata,
arity/storage, return contract, неподсказанные типы и bounded memory-expression contract.
Отказ/новые warnings означают fallback. FP-policy не ослаблялась; GUI не подключён.
Это ограниченная проверка observations, **не доказательство общей эквивалентности C**.

## A/B/C: весь знаменатель

| Функция | C x64 | C x86 | Фактическое B→C |
|---|---|---|---|
| `cJSON_GetArraySize` | отказ: unresolved memory | отказ: x86 вне policy | без изменений |
| `cJSON_GetStringValue` | accepted | отказ: x86 вне policy | только тип в prototype, тело одинаково |
| `cJSON_InsertItemInArray` | отказ: unresolved memory | отказ: x86 вне policy | без изменений |
| `cJSON_ReplaceItemViaPointer` | отказ: nonleaf | отказ: x86 вне policy | без изменений |
| `LZ4_compressBound` | отказ: нет address-use | отказ: x86 вне policy | без изменений |
| `LZ4_sizeofState` | отказ: нет address-use | отказ: x86 вне policy | без изменений |
| `LZ4_freeStream` | отказ: nonleaf | отказ: x86 вне policy | без изменений |
| `LZ4_attach_dictionary` | accepted | отказ: x86 вне policy | prototype + тело, одна temporary меньше |

- **A=B raw C:16/16; C-off=B:16/16.** C:2 accepted,14 abstained,0 verifier rejection.
  Оба изменённых raw C SHA повторены в свежих процессах; warnings не увеличились.
- `GetStringValue`: `long long unsigned int arg1` → `int64_t arg1`; тот же
  `*(char *)(arg1+0x18)` и `*(undefined8 *)(arg1+0x20)`. Это **не улучшение pointer typing**.
- `attach_dictionary`: два адресных carriers становятся `int64_t/uint64_t`,
  удалён `uint64_t uVar1`, его значение хранится в `arg2` и записывается по тому же
  адресу `arg1+0x4008`. C:15 строк против17 у B. Число аргументов остаётся3,
  хотя у source их2: старый дефект сохранён, а не исправлен.
- Субъективный rubric A/B/C одинаков: array/string/compressBound/attach=2,
  insert/replace=1, sizeofState=3, freeStream=0 на обеих архитектурах.
  Улучшений rubric:0/16. Это оценка ассистента, не независимое слепое исследование;
  сокращение одной temporary отдельно не выдаётся за доказанный качественный выигрыш.

## Корректность, отказы и регрессии

На каждое плечо: **11/16 raw C compile+link**, **10/16 differential cases прошли**,
24 432 assertions,0 failures; один скомпилированный `InsertItemInArray` x64 не покрыт
differential harness. Оба изменённых случая проверены: string2049 assertions,
attach24 сравнения изменяемого stream state. Другие проверки: array131,
compressBound10010, sizeofState2 на поддержанных архитектурах.
Это число проверок, не число независимых программ/ветвей и не benchmark.

Общая typedef-среда и evaluator сохранены с SHA. Пять compile/link failures:
x64 replace/free; x86 insert/replace/free — неподдержанный call/helper syntax либо
unbound locals; тела не «ремонтировались». A/B/C имеют одинаковые исходы.
Первый evaluator ошибочно вызывал upstream cJSON x86 stdcall как cdecl и падал.
Этот невалидный прогон сохранён отдельно; v2 исправил **только source-side ABI
оценщика**, затем все48 arm/case проверок повторены. Ни C, ни протокол/движки не менялись.

Адаптер отдельно вызывает source stdcall и raw-C cdecl, сравнивает определённые
результаты/память. Поэтому успешное выполнение **не оправдывает неверный source ABI**:
у x86 cJSON остаётся cdecl вместо stdcall; у x64 compressBound лишний аргумент,
у attach лишний третий; сохраняются int64/undefined return вместо точного source type.
Новых подтверждённых регрессий нет в доступных проверках; часть случаев остаётся unknown,
а signed-carrier C arithmetic и все допустимые inputs общей эквивалентностью не доказаны.

Профильные проверки: **114 уникальных тестов passed** (40 integration,13 non-FP policy,
61 semantics/expression/frozen-reference/build-recipe), Ruff passed.
Full pytest/ASan/масштабные benchmarks не повторялись.
SHA установленных движков, принятого worker, stock SDK B, stage7 EXE/ZIP сохранены;
main HEAD `2f1401f` и staging не менялись. Код main не commit/push.

## Конкретные пробелы ядра и следующий go/no-go

1. **Address-use не даёт pointer class/pointee.** Size-lock оставил integer C.
   Нужен отдельный проверяемый engine-level address-use contract и анализ того,
   почему type propagation выбирает integer; не превращать use в source declaration.
2. **Загруженные указатели/циклы.** Array:1/2 memory ops unresolved; insert:8/21,
   replace:4/17. Нужны bounded dereference access paths и SCC/PHI fixed-point
   с явным unknown/alias widening, без угадывания struct layout из offsets.
3. **Arity/CC/return width.** Нужны независимые entry-register liveness/stack-pop
   и return-bit/extension constraints C++ observer; partial signature не фиксировать
   как полный prototype и не удалять «лишние» параметры по одному engine consensus.
4. **Nonleaf и layout.** Нужны проверенные callee effects/ABI и полноценные
   provenance-bound contracts; offsets без bounds/alignment/lifetime недостаточны.
   Достоверные внешние debug contracts — отдельный режим, не source oracle пилота.

Рекомендация: не расширять этот патч и не возвращаться к GUI автоматически.
После приёмки выбрать **один** пробел с измеримым контрактом; прежде реализации
согласовать цель/guards. xxHash сохранить нетронутым до независимой проверки.

## Документы и материалы проверки

- [Этот отчёт](NATIVE_NONFP_PILOT_REPORT.md)
- [Протокол](NATIVE_NONFP_PILOT_PROTOCOL.md) · [фиксированная копия](../reviews/2026-12-15-nonfp-protocol.md)
- [Доказательства и все16 случаев](../reviews/2026-12-15-nonfp-proof.json) · freeze/SHA (`myav/reports/native/nonfp-pilot-20261214/freeze.json`)
- Четыре точных C-примера B/C (`myav/reports/native/nonfp-pilot-20261214/`)
- [Регламент и статус](NATIVE_DEVELOPMENT.md) · [SDK-план с указателем продолжения](NATIVE_BRIDGE_SDK_PLAN.md)
- [Статус GUI-этапа](NATIVE_GUI_STAGE7.md) · [рабочая память](../../../AI_memory.md)
- [Docs-копия отчёта](../../../ai/native/reviews/2026-12-15-nonfp-pilot.md)
- [Docs-протокол](../../../ai/native/reviews/2026-12-15-nonfp-protocol.md) · [Docs-доказательства](../../../ai/native/reviews/2026-12-15-nonfp-proof.json)
- [Docs-индекс](../../../ai/native/README.md) · [Docs-checkpoint](../../../ai/native/checkpoints/OPENCODE-2026-12-15-nonfp.md)
