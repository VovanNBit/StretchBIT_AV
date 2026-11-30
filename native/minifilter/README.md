# StretchBITFilter — первый исходный audit-only прототип

**Не готов к установке. Не собран и не испытан в ядре Windows.**
Это начало отдельного этапа, не готовый механизм блокировки до запуска файла.
В обычной программе используется ускоренный watchdog-monitor; его поведение этот
каталог не меняет. Ни GUI, ни SYSTEM-backend автоматически к этому порту не подключаются.

## Что реализовано в исходниках

- Регистрация FltMgr и наблюдение успешного create/open в safe post callback.
- Дополнительная подсказка при cleanup writable handle; имя только из кэша FltMgr.
  Это не доказывает, что весь файл дописан/закрыт. Rename, paging/mapped writes,
  file-ID binding и вердикты по generation ещё не реализованы.
- Нет чтения/парсинга содержимого в ядре, YARA, удаления, карантина, завершения процессов,
  ожидания ответа сканера или изменения результата I/O.
- Порт `\StretchBITAuditPort`: явная ACL только LocalSystem, одно соединение.
  GUI и dev-backend администратора подключиться не должны. Подключённый процесс
  удерживается по referenced EPROCESS, не исключается по имени или переиспользуемому PID.
- Ограниченное кольцо 128 записей, имя до 1024 UTF-16 code units. Переполнение
  учитывается счётчиком; пути не обрезаются. Длинные/недоступные имена могут отсутствовать:
  это неполная диагностическая телеметрия, не полная файловая защита.
- Единственная команда — чтение до 16 записей фиксированным пакетом. User buffers
  копируются с SEH и вне spin lock. Не возвращаются адреса ядра или содержимое файла.
- `service/filterprotocol.py` проверяет wire ABI в памяти. Он не открывает NT-пути
  из события и не считает PID/имя полномочиями для операций.

## Сборка и ограничения текущей проверки

Проект: `StretchBITFilter.vcxproj`, x64 Debug/Release, Visual Studio C++ + WDK,
toolset `WindowsKernelModeDriver10.0`, `FltMgr.lib`. Из WDK developer shell:

```powershell
msbuild StretchBITFilter.vcxproj /p:Configuration=Debug /p:Platform=x64
```

В текущем окружении не найден `Windows Kits/10/Include/*/km/fltkernel.h`;
компиляция WDK, Code Analysis и проверка драйвера **не выполнялись**.
Проект также требует проверки под конкретной версией установленного WDK.
INF, altitude, подпись и команды установки намеренно пока не добавлены:
прототип не должен случайно попасть в рабочую систему/установщик.

## Следующие обязательные этапы

1. Собрать WDK, исправить compiler/static analysis warnings; проверить lifecycle,
   reconnect/disconnect/unload и конкуренцию с callbacks.
2. В отдельной VM со snapshot подготовить тестовый INF (demand-start, не boot-start),
   тестовую подпись и altitude без конфликтов. Для публичного выпуска получить altitude
   Microsoft и production-подпись. Не отключать Secure Boot/защиту на рабочем компьютере.
3. Driver Verifier только в VM: отсутствие consumer, flood, overflow, плохие буферы,
   low-memory, длинные/Unicode-пути, detach/unload под нагрузкой, Defender coexistence.
4. Явно включаемый SYSTEM-consumer с overlapped I/O и проверкой deployment identity;
   bounded очередь, метрики потерь/задержек, преобразование volume/file-ID без доверия
   к присланному пути. При потере телеметрии watchdog остаётся fallback.
5. Только затем отдельный дизайн enforcement: generation-bound вердикты на объект файла,
   pending I/O с конечными deadlines и безопасной отменой, scan-induced I/O recursion,
   paging/section synchronization, reparse/rename/ADS, защиты от deadlock.
   Политика timeout/fail-open/fail-closed требует явного согласования. GUI-решение
   пользователя и 15-секундная пауза не должны удерживать файловую операцию в ядре.

Наличие minifilter не гарантирует, что StretchBIT опередит Defender.
В первом прототипе нет ни такого обещания, ни перехвата исполнения.

Документация Microsoft:
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/communication-between-user-mode-and-kernel-mode
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/allocated-altitudes
