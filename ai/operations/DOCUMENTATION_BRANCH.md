# Как сохранить и обновлять эту ветку

Основное рабочее дерево — `myav` (main).
Вспомогательное рабочее дерево — `myav-ai-docs` (docs/ai-reference).
Изменения в обоих деревьях независимы. По разрешению от13.12.2026 агент
коммитит/push только NATIVE-документацию в docs/ai-reference; main не коммитить/push.

Сначала сохранить подготовленную документацию:

```powershell
git -C ..\myav-ai-docs status
git -C ..\myav-ai-docs add -- ai/native ai/README.md ai/WORKFLOW.md ai/architecture/NATIVE_ANALYSIS.md ai/operations/DOCUMENTATION_BRANCH.md ai/operations/PROJECT_DECISIONS.md
git -C ..\myav-ai-docs commit -m "Документация для нейросетей: архитектура, аудиты и инструкции"
git -C ..\myav-ai-docs push -u origin docs/ai-reference
```

Изменения программы в main остаются незакоммиченными до отдельного разрешения.
Не stage старые `ai/audit_since_1.2.2.md` и
`ai/audits/AUDIT_2026-11-27_crash_and_service.md`.
Не переносить временные отчёты пользователей, логи, конфигурации или секреты.
Обновлять справочную базу явно по новым изменениям main. В этой ветке хранится
только ai/, исходники приложения остаются в main. Старые аудиты — исторические, не актуальный
список неисправленных уязвимостей.
