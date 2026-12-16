# StretchBIT — рабочая память

Windows, Python3.12/PySide6; ответы, UI и комментарии по-русски.
Учебный антивирус-мультитул, публичный автор VovanNBit, авторский код MIT.
Это краткий актуальный checkpoint, не журнал всех выполненных действий.

## Текущая задача и границы (15.12.2026)

Observer/регламент, очистка A/B, ZIP и промежуточный этап5 приняты.
Пользователь принял последнюю итерацию этапа5 и разрешил контрольную точку/этап6.
Итоговый full pytest1411passed/2skipped, профильный ASan137passed/1deselected
(только job_memory_limit, проверен в Release). Этап5 закрыт с известными ограничениями.
Прежняя приёмка этапа6 в ограниченном объёме сохраняется.
Разрешена дополнительная итерация6: изолированная воспроизводимая source-сборка
Rizin/rz-ghidra/Ghidra либо конкретный блокер; оценка evidence transfer существующего
C++23-ядра, план моста/риски/польза и независимый correctness/readability corpus.
Non-FP пилот завершён: 8 заранее выбранных cJSON/LZ4 функций, x64/x86 O1,
A/B/C, одна evidence-backed доработка native bridge; xxHash остаётся holdout.
Протокол docs/NATIVE_NONFP_PILOT_PROTOCOL.md зафиксирован до результатов.
Итог docs/NATIVE_NONFP_PILOT_REPORT.md: 2 accepted/14 отказов, 1 упрощение тела,
0 улучшений rubric; заметная non-FP польза не подтверждена.
Остановка на приёмку; масштабную переработку/новый solver не начинать.
Baseline/installed engines и stock SDK B не заменять.
Этап7 приостановлен после ручной проверки: существенного общего улучшения не видно.
Сохранить test/native-stage7 worktree и готовую тестовую сборку; GUI main не менять.
Итог — один компактный самодостаточный отчёт, не новые model dumps/деревья в docs.
Вне подтверждённых A/B и проверенных ZIP raw copies ничего не удалять.
Main не коммитить/push не выполнять. В docs/ai-reference разрешены commit/push:
синхронизировать NATIVE docs/результаты reports и backup OPENCODE.md в myav-ai-docs.
Не включать прежние посторонние untracked audits. Фоновых задач нет.
Накопленные чужие/пользовательские изменения не сбрасывать и не включать в свои коммиты.
Main HEAD `2f1401f` (пользователь закоммитил прошлые изменения); агент main не commit/push.
Docs/ai-reference коммит `ea2b830` отправлен в origin.
Первый snapshot fb80fbe в ai/native:43копии/проекции, ~1.4МБ,
4unique C examples; ссылки/SHA/staged blobs проверены, старые audits не staged.
Backup OPENCODE — точный checkpoint перед docs commit; эту запись о публикации
добавили в main после commit, immutable snapshot/manifest повторно не переписывать.
Итерация2 сохранена отдельно ai/native/iterations/2026-12-13-iteration2:
33копии/переиспользованных payloads (~1.15МБ), общий C-SHA store, backup OPENCODE.
Старый snapshot неизменён; staged SHA/links/secret scan/diff проверены.
Main не stage/commit/push, docs синхронизирован с origin; фоновых задач нет.
Bridge snapshot: ai/native/iterations/2026-12-13-bridge,15copied/reused files
(~200КБ), source URL/SHA manifests безthird-party code redistribution.
Прежние snapshots неизменны; stagedSHA/links/diff/secret scan прошли.
Принятие ограниченного этапа6 не отменяется; теперь дополнительная итерация6, этап7 приостановлен.
В `../myav-ai-docs` не трогать прежние untracked audit_since_1.2.2.md и
audits/AUDIT_2026-11-27_crash_and_service.md.

## Ровно семь основных этапов

1. Фиксация стандартного baseline — завершён.
2. Создание измерительного стенда — завершён.
3. Аналитическое ядро C++23, включая перенос и оптимизацию — завершён.
4. Сопоставление источников анализа — завершён, Observer принят.
5. Семантический и межпроцедурный анализ — принят, checkpoint пройден, закрыт.
6. Интеграция аналитического ядра с Rizin/rz-ghidra — принят в ограниченном объёме; дополнительная итерация открыта.
7. Улучшенная декомпиляция и финальная приёмка — приостановлен, тестовая сборка сохранена, не принят.

1–4 завершены в согласованном объёме. Внутренние задачи не выделять в новые этапы.
Старые stage3/C1–C2 в файлах/отчётах — исторические имена, не текущая нумерация.
Цель — точность декомпиляции, не бесконечная инфраструктура или аналоги движков.

## Архитектурные решения

- C++23 — единственное активно развиваемое аналитическое ядро. Новые semantic/
  type/stack/CFG/interprocedural passes на Python не дублировать.
- Python: GUI, процессное управление, отображение/экспорт, frozen test reference.
  Четыре oracle-модуля native_model/normalize/pcode/correlate пока на месте:
   SHA закреплены test_native_reference_frozen.py; эталоны не менялись.
   В тестовой spec этапа7 oracle исключены; проверены Analysis и фактический PYZ.
- native_profile нужен runtime Rizin; native_worker — Python orchestration/security.
  Python Capstone/pefile и bench.resources/reportwindow ещё работают в GUI.
  Не удалять рабочие компоненты без замены C++ и проверки потребителей.
- Baseline `rizin-standard-v1`, `aa/aaa → pdg` сохранён; worker default-off,
   direct librz/rz-ghidra и автоматические уточнения main не включены.
   Test GUI этапа7: opt-in selector, отдельная candidate session, C++ guards сохранены.
- Схема native-observation-v1: provenance, raw hashes/selectors, claims/conflicts,
  immutable history, unknown и диагностика сохраняются. Consensus не accuracy oracle.
- Ordinary-user worker, private inherited pipes/Job/deadlines/cancel/лимиты и
  отказ elevated/SYSTEM не ослаблять. Job не равен полноценному sandbox.
- Общая semantic/native high-level type accuracy остаётся null. PDB reader неполный;
  одинаковые afsj none/pdb не доказывают полного игнорирования PDB.

## Краткое принятое состояние

### Non-FP пилот,14–15.12.2026: завершён, ждёт приёмки

- Freeze b50c4793… до A/B/C; реальные cJSON/LZ4 upstream units, x86/x64 O1,
  no-PDB/LTO. Все16случаев сохранены. xxHash не загружен как corpus.
- Build/nonfp-pilot-20261214: отдельные corpus/candidate-source/candidate-build/worker.
  Один native патч: TYPE_UNKNOWN8 + mandatory typelock=true => Ghidra size_typelock;
  два default-zero configполя address/mask. Параметры/storage/arity не удаляются,
  исходные pointer/layout не передаются. FP policy не менялась.
- C++policy native-nonfp-size-lock-v1: exact direct address-use/entry SSA proof,
  leaf x64/ms, SHAcontext, unresolved0; отдельный строгий verifier+fallback.
  A=B16/16, C-off=B16/16,2accepted/14abstained,0newwarnings/regressions confirmed.
  GetStringValue: только integer spelling; attach_dictionary: минус1temporary,
  тело17→15строк; оба повторены freshprocess. Pointer typing не восстановлен,
  rubric unchanged16/16: качественный критерий убедительно НЕ выполнен.
- На плечо11/16raw compile/link;10/16differential cases,24432assertions,0failures.
  5compilefails и1compiled/untested не скрыты. Evaluatorv1 ошибочно вызывал
  source cJSON x86stdcall какcdecl; сохранён, v2 меняет только source-side вызов,
  все48arm/case повторены. SourceABI defects baseline остаются, адаптер их не оправдывает.
- Профильные114unique tests passed (40integration+13nonFP+61semantics/expression/
  frozen/recipe), Ruffpassed; fullpytest/ASan/benchmarks не повторялись.
  Baseline, stockSDK B, acceptedworker, stage7EXE/ZIP SHAunchanged; mainHEAD/stagingunchanged.
- Конкретные gaps: address-use!=pointer class; loaded-pointer/PHI cycles unresolved;
  arity/CC/returnbit constraints; nonleaf effects/layout/lifetimes. Не обходить guards.
  Этап7 не возобновлять, ждать пользователя. Итог+малыйproof в reports/native/nonfp-pilot-20261214.
- Docs ea2b830 pushed: отчёт/исходный protocol/proof/precommit checkpoint+индекс,
  exactbody/SHA/ссылки/старыеsnapshots/targetedsecrets/diff проверены.
  Публичные копии без персональных путей; полный набор абсолютных ссылок в локальном отчёте.
  Main не stage/commit/push, фоновых задач нет. Остановка на приёмку.

### Дополнительная итерация6: SDK/план,14.12.2026

- Изолированно build/native-bridge-20261214/prefix собраны Rizin0.9.1 c3a90e92…,
  rz-ghidra0.9.0 999df7b8…/Ghidra3e5d7743…, MSVC14.52.37025/SDK10.0.26100.0.
  Headers/importlibs/CMake/pkg-config metadata и2x86/x64Sleigh присутствуют.
  Build tools6 pinned wheels в localvenv; алгоритмы engine не патчились:
  два wraprefs pinned; две generated commandtables отличаются лишьLF/CRLF.
- C++SDKcompile/link/run passed, обаDLL loaded из isolatedprefix; PE C/XML smokes
  x64deposit/cascade+x86shade,6CLIexit0. Autoplugins/PDB disabled, DLL загружен явно.
  Plugin/Sleigh cleanrebuild byte-identical в томжепути/toolchain.
  DLLSHA0a49388d…; RizinSHA1a1843c6…. Rizinlibs builtonce, crosspath/toolchainidentityне заявляется.
- BaselineRizin/DLL/acceptedworker/stage7EXE+ZIP SHAunchanged. GUI/mainengine не подключались
  к SDK. Tests recipe3passed, Ruff/diff; полныйpytest/ASan не повторялся.
  Последний mainfull по запросупользователя:1466passed/2skipped,133.54s(до этой итерации).
- Итог docs/NATIVE_BRIDGE_SDK_PLAN.md: evidence matrix, API/provenance limits,
  staged plan и independent96primary+24Od pairs(cJSON/LZ4,xxHashholdout).
  Ширинаcarriers !=sourceCtype; partialcontracts !=completearity/layout/purity.
  Масштабная bridgeреализация НЕ разрешена автоматически, этап7 приостановлен.
  Baseline/default/testbuild сохранены. Фоновых задач нет.
- Docs299203d pushed: один компактный review, малый proofJSON, precommit checkpoint
  и currentnativeREADME. Body/proof/checkpoint/старыеsnapshots/links/secrets/diff проверены.
  Локальный отчёт дополнен абсолютными ссылками; персональные пути в docsGit не включены.

### Тестовая GUI-интеграция этапа7

- Отдельный worktree `../myav-native-stage7`, ветка test/native-stage7, base7fe5685.
  Overlay385files/29300751bytes, provenance reports/native/stage7/source-snapshot.json.
  Main application/GUI identities сохранены; code commits не делались.
- Test-only selector default standard; own reusable baseline session,
  disposable candidate session/C++ planner+verifier прежние. Mode/SHA/address/profile
  LRU32/8MiB UTF8payload. Single native executor/cancel Job/Rizin без command lock,
  generation guards/code+functions/file/mode/dispose, export shown UTF8.
- Isolated `Compare-decompilation.cmd` запускает ту же вкладку без обычного
  bootstrap/служб/сканов; полный GUI тоже содержит selector. Worker Releasebe7917ae…
  не пересобирался,271sourceSHA прежние; sanitized runtime manifest complete.
- Single fullpytest1440passed/3failed/34skipped (146.25s): missingworktree YARAinputs.
  Restored immutable rules/_native.pyd/PDB; affected98passed(24.32s).
  OwnedbaselineGUI/decompiler48passed,28setup errors manifeststatus; fixed manifest,
  secure handshake/ping +integration/expression55passed(8.75s). Нет claim новогоcleanfull.
  НовыхGUItests12, realstartupcancel/reap, fallback/cache/export/30switches covered.
- Final frozen build: runtimePYZ соответствует8current modules,4oracle absent
  Analysis/PYZ, scanner_native/bench.resources присутствуют; notices supplied.
  Frozen x64deposit applied /x86shade exactbaseline,2exit0.
- Existingcorpus98unique(72original+26independent):10applied/88abstain,
  0newwarnings,baseline/resultSHA прежние; finite68/103/27→77/100/21 of198,
  arity68/4/0. Genericaccuracy/sourceequivalenceunknown. Из-за manifeststatus
  повторены только35invalid captures,63не повторялись; historicalpartialsummary сохранена.
- Finaltestbuild dist/StretchBIT; ZIP release/StretchBIT-native-stage7-test.zip,
  647members CRC/SHAverified,151.4MiB,SHA55a99f116377024e4bd0048929af4a665e785d7733c3ae11d13ebe3c0acd962c.
  Черновыеdist каталоги не поставка. Installeddata merge/install/services/scans не выполнялись.
- GUIperf4existingcases×3pairedrepeats=24trials,720cachedselections:
  afterdiscovery standarduncached0.118–0.149s/improved3.535–3.674s;
  cachedboth2.08–2.46ms. Sampledfamilyprivate198.5–212.0MiBstandard/
  217.2–228.6MiBimproved (+11.2–21.3MiB); notincrementalsolverpeak.
  Handledelta0alltrials;0nativechildrenafterdispose. Не универсальный leak proof.
  Performance отдельно отtests/build/corpus; enginefeaturesне расширялись.
- Docs: docs/NATIVE_GUI_STAGE7.md, NATIVE_GUI_ACCEPTANCE.md; reports/native/stage7.
  Этап6закрыт,7открыт; не закрывать7/не переключатьmain без ручнойприёмки.
- Published docs185d8cd: immutable ai/native/iterations/2026-12-13-gui,
  19exactcopies/927047bytes +README/manifest и5currentnavigationdocs.
  StagedSHA/old3snapshots/links/diff/selectedsecrets/privatepaths проверены.
  Два старых untracked audit исключены. Фоновых задач нет.

### История этапов1–6

- Observer: pytest1327 passed/2 skipped; ASan116 passed/1 deselected.
  20 ручных fixtures на обоих декодерах;1772 aoj rows совпали с PE bytes.
- Incremental private median: observer31,92МиБ/Python47,36МиБ, gate ratio0,67408.
  Replay без observer26,43МиБ/Python47,23МиБ, ratio0,55946. Не повторять приёмку.
- Описательный observer overhead +5,50МиБ/+39,54% core в последовательных сериях,
  не изолированный paired off/on эффект. F3/MOVDQU issues фиксируются, ESIL не патчится.
- Decoder Release SHA `3b5661dfb438380b2b29cc8ec3c07fabcba51cd268fb618e5bc2e200c74e616d`;
  /Brepro same-dir/toolchain byte-identical. Default build/analysis-worker остаётся
  accepted optimized `4ba156bb…`, decoder build отдельный.
- Принятый worker этапа5 build/analysis-worker-semantic-final, SHA749457c1…,
  capability ssa-address-provenance-v5. Analyze_semantics явный/default-off.
  Base entities/facts/sources/issues/r0/r1 и штатный C неизменны.
- Общий address worklist: CAST/COPY сохраняют pointer-width bits, не типы;
  checked constant/symbolic offsets, PHI widening, unknown при разных roots/
  opaque effects. Исправлены ESP16/RSP32 и XMM bank stride64 (ZMM aliases), не16.
  Call memory summaries частичные may-access, не alias-complete/value forwarding.
  Caller own ABI metadata не блокирует явные operands при известном callee ABI.
- Optional trace=True: flow.trace,2048 first-subject/reason events, dropped attempts
  явные; off по умолчанию, trace on/off не меняет модель. CLI --trace сохраняет
  лишь reason counts/examples; большие trace/model payloads не записывались.
- refinement-quality.json:150/140/106 types vsGH136/206/54, Rizin68/296/32.
  Count-aligned124/138/134 vsGH128/198/70; отдельный evidence-aligned136/138/122.
  x64 exact54/78/66 vsGH42/134/22:12 новых FP slots с независимым SSA/ABI evidence,
  GPR symbols не перепривязаны; source arity не угадана. Arity126/4/14 vsGH136/8/0.
- Practical:150/150 memory observations roots (24stack+126parameter;74constant,
  76symbolic),16дополнительных CALL may-access summaries. Это парные tracks,
  не unique source slots/инструкции.34/52calls linked,40type/class slots changed,
  **0 новых exact type values через calls**; прежние2gains были лишним engine arg4
  и теперь сохраняютсяunknown без нового constraint. Не выдавать proof edge затип.
- Исторические quality/flow-quality/stage5-quality/provenance-quality/trace-quality
  сохранены без переписывания.3полных прохода после значимых групп, не каждой правки.
  Подробности причин/ограничений/метрик в docs/NATIVE_DEVELOPMENT.md.
- Этап6: build/analysis-worker-stage6 SHA2317f3ae…, capability
  rizin-parameter-unlock-v1; ASan3c76182d… отдельно. C++ plan/verify,
  analyzer/native_integration.py — private session/guarded afv-/fallback.
  API rizin.decompile_experimental явный; baseline/default worker не заменён.
  `afs` header-only и `afvr xmm*` locals отвергнуты. Не задаются source types/arity.
- Corpus72no-PDB:3applied/69abstained/0errors,6реальных FP SSA bindings,
  ровно3изменённых C. Finite types68/103/27→77/100/21 из198; arity68/4/0
  неизменна.6FP+3engine-derived int32, не C++ source-width inference.
  Result reports/native/engine-integration/initial-r1/summary.json; полных моделей нет.
- Stage6 focused194passed/41.00s; ASan integration28passed/6.54s.
  После transport warning/diagnostics guards6policy tests passed/24deselected.
  Final API smoke3/3: C SHA прежние, независимые baseline sessions неизменны.
  Первая интеграция принята; этап6 открыт, этап7 не начат.
- Итерация2: final worker build/analysis-worker-stage6-iteration2-final,
  SHAeddb6ecd…, ASan7b50af79…, policy rizin-parameter-unlock-v2.
  Mandatory floating return снят; exact raw return/prototype/storage/extrapop
  и address/stack observation fingerprints обязательны. Leaf/x64/no-PDB сохранены.
- Независимые13функций x86/x64 O1:6новых x64applied/7FP bindings;
  3старыхweighted_value сохранены (всего9applied/13bindings).
  Первичная29matrix9/18/2 на provisional6bcfb995…; final replay11mutated:
  те же9accepted, deposit rejected(memory symbolicIDs), x86shade abstained.
  Полную29matrix повторно не запускали; все данные reports/native/engine-integration/iteration2.
- Nonleaf blind caller+callee unlock теряетbiasarg, safe links0; leafguardне ослаблен.
  x86 послеunlock меняетcdecl→stdcall вопрекиafc/analysis.cc; provisionalx86planner
  убран изruntime, данные/сборка сохранены. Stack unknown4→unknown_t/arrayextent6
  вместо4 и pointervoid* header не оправдали новые mutations. Source types не угадывать.
- Final integration40passed/5.56s; ASan40passed/7.78s; regress106passed/15.47s
  до удаленияprovisionalx86. Overhead27trials/3repeats безtests/builds:
  применяемыеAPI2.90–2.91s vsbaseline2.66–2.68s (+8–9%/+0.23–0.24s),
  sampled full-familyprivate +~6MiB. Не solverpeak/не общийGUIgate.
  Итерация остановлена по пределу engineABI/local APIs/проверкиsymbolic выражений;
  это НЕ закрытиеэтапа6. Новыхfullpytest/modeldumps/treeZIPнет.
- Source bridge audit:10rz-ghidra files999df7b8… +6Ghidra3e5d7743…;
  точныйsourcecommit installedDLL98abf321… не доказан. Scope не ставитmodellock,
  inputtypelocks косвенно держатCC; послеunlock eval_current excludescdecl
  и выбираетstdcall. Calleeобычныеvars/undefinedreturn !=CallableTypefactory.
  setPieces фиксируетcompletearity; setParam/storage APIs требуютновогоevidence
  channel/matchingpluginbuild. BundledSDKнет, plugin/baselineне менялись.
- V3 build/analysis-worker-stage6-bridge-final SHAbe7917ae…;
  ASande38ecde…; Pythonopt-in defaultworkerуказаннаv3, standardworker4ba156bb…не заменён.
  BoundedbitvectorDAG(depth32/visits256), LEentrycells/COPY/CAST/slices иpureintegerops,
  widths/sign/root/site сохранены. Unknown/PHI/load/call/cycle/limits→отказ.
  Неalgebra/SMT/декомпилятор; полныйreachableDAG сравнивается, не одниhash/SSA IDs.
- Replay11→10accepted(было9):depositдобавленстрогимexpressionproof, x86abstains.
  Live4(3applied+1x86refusal), finaldepositrecheck; прежниеC SHAиbaselinevars неизменны.
  ProfileRelease50/ASan50 +4новыхnegative +1LEguard:55distincttests покрыты
  несколькимипрофильнымизапусками, неfullpytest. Finalbranch3Release/3ASanpassed.
  Результаты reports/native/engine-integration/iteration3; отчёт
  docs/NATIVE_ENGINE_BRIDGE_RESEARCH.md. Performanceне повторялся.

## Проверки и экономия

- Формат отчётов уточнён пользователем: один компактный самодостаточный файл
  для передачи другой нейросети — конкретные code changes, тесты/assertions,
  команды/результаты, выявленные ошибки и ограничения. Без повторов истории,
  гигантских inventories и списков всех копий/документов в ответе.
  Основной файл этапа7: docs/NATIVE_GUI_STAGE7.md. Raw JSON отдельно по необходимости.
  Компактный report опубликован ai/native/reviews/2026-12-13-stage7.md (f11b703).

- Обычные правки: профильные тесты, `python -m ruff check .`, `git diff --check`.
  Docs-only: ссылки/согласованность, Ruff/diff; pytest не повторять без причины.
- Полный pytest/расширенный ASan — крупный контрольный этап или соответствующий риск.
  Перед полным pytest проверить запущенный StretchBIT; не завершать его без разрешения.
- Benchmark только по необходимости: явно3–5 повторов;20 — отдельная приёмка.
  Не полагаться на исторический default20 CLI, не измерять под тестовой нагрузкой.
- Не повторять зелёные проверки без изменения кода/окружения/риска.
  Не ослаблять защитные и correctness checks ради сокращения проверок.
- Общий bench/native_artifacts.py: SHA paths/objects в .native-artifacts.json;
  ZIP_DEFLATED/level6 после тестирования, вне аналитических timers/sampling.
  Читать read_bytes/size/exists/sha256_file через resolver, без extractall.
  Новые model writes дедуплицируются; raw удаляется после CRC/SHA и resolver проверки.
  Summaries/manifests/docs остаются plain; один writer на root, lock fail-closed.
- A/B:402дубликата+старыйZIP удалены;194raw payloads заменены ZIP188.46MB.
  reports/native3.151GiB→~290MiB, освобождено~2.87GiB; всеlogicalартефакты доступны.
  Принятая Observer summary воспроизведена с теми же SHA/метриками.
- Проверки: группаA58passed (frozen/4IPC тоже); финальная address/semantic/evaluator66passed.
  Финальный corpus144functions/12tracks, без сохранения полных моделей/trace payloads.
  Storage после принятой очистки не менялся и повторно не тестировался.
  Ruff/diff и own links/whitespace чисты, worker source hashes совпали с manifest.
  Это историческая итерация до checkpoint: тогда fullpytest/ASan не запускались.
  Актуальные контрольные проверки этапов5/6 указаны выше. Main не коммитился/push.
- A/B/сжатие приняты; повторять очистку не нужно. Фоновых задач нет.
  Продолжать итерациями причина→исправление→профильные проверки→польза.
   Останавливаться при недоступных данных, малом приросте относительно сложности
   или риске стабильным компонентам. Этап7 теперь разрешён только в тестовой ветке.
- Текущая итерация остановлена: дальнейшие source widths/sign/const/layout/
  callback/opaque-return уточнения требуют новых данных или сложного memory/
  return/alias solver. Эти ограничения в этапе6 трогать только при новых данных/
  конкретной практической необходимости. Фоновых задач нет.

## Обязательные общепроектные правила

- GUI/HKCU/DPAPI исходного пользователя; не возвращать общий runas/SYSTEM GUI,
  произвольные backend-команды или обход PPL/owner/handles/PID birth-time.
  Права/пароль/TTL/recovery: `docs/SECURITY.md`, `docs/TOOL_PERMISSIONS.md`.
- Не удалять fail-closed отказы, контрактные no-op, Qt/WinAPI callbacks,
  регистрационные импорты и ссылки, удерживающие Qt-объекты, по отсутствию прямых вызовов.
  Перед чисткой искать динамических потребителей; guards заменять только с согласованием.
- Тесты — mock/temp/подставная сеть. Реальные UAC/SCM/сканы/драйверы/USB/VPN/установка
  и системные изменения без отдельного согласия не выполнять.
- Не подменять реальные пользовательские данные. Секреты, журналы, reports, локальные
  базы/исключения/whitelist и ключи в Git не добавлять; присланное — user_reports/.
- Автокарантин только по сильной подтверждённой находке/hash; слабая YARA/утилита/
  уязвимый драйвер сами по себе недостаточны. Upstream rules не переписывать.
- Телеметрия без отдельного согласования не включается. Native GC crash не объявлять
  исправленным без доказательства. Удалённые личные сведения/SUPERVISOR не возвращать.

## Где читать подробности, только по теме задачи

- Новый регламент/анализ хранения и Python-зависимостей: `docs/NATIVE_DEVELOPMENT.md`.
- Принятые native результаты: `docs/NATIVE_DECOMPILER.md`, `NATIVE_MODEL.md`,
  `NATIVE_CPP_STAGE1.md`, `NATIVE_CPP_OPTIMIZATION.md`, `NATIVE_DECODER_OBSERVER.md`.
- Существенная история/отложенные идеи/правила поставки:
  `../myav-ai-docs/ai/operations/PROJECT_DECISIONS.md`; это конспект, не новые задачи.
- Карта проекта/прочие аудиты: `../myav-ai-docs/ai/README.md`.
  При просьбе «наши идеи» сначала читать PROJECT_DECISIONS, не придумывать новый список.
- Вход приложения `python gui.py`; сборка `build_release.py`/StretchBIT.spec,
  этап7 разрешает изолированную тестовую сборку. Не запускать установленный GUI/
  installer/службу и merge_test_*; ручной запуск пользователем после подготовки.
