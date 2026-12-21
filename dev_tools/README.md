# Как собрать свою версию StretchBIT

**Для обновления баз личный API-ключ не нужен.** По умолчанию приложение использует подписанное зеркало StretchBIT на GitHub и прямые источники. В чистом форке отчёты сохраняются локально, проверка выпусков приложения отключена.

## Сборка под Windows x64

Выполняйте команды из корня проекта в PowerShell. Нужны Git, Python 3.12 x64, MSVC с Windows SDK и .NET SDK 10. Для установщика нужен Inno Setup 6.

1. Создайте виртуальное окружение и установите зависимости.

   ```powershell
   py -3.12 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements-dev.txt pyinstaller
   ```

2. Подготовьте [инструменты декомпилятора](../tools/bin/THIRD_PARTY.md) и SDK. Первый запуск скачивает компоненты и компилирует их.

   ```powershell
   python dev_tools/decompiler/build_tools.py
   python dev_tools/decompiler/build_native_bridge.py
   ```

3. Добавьте [компоненты VPN](../vpn/bin/THIRD_PARTY.md) в `vpn/bin/` и [WinDivert](../native/windivert/THIRD_PARTY.md) в `native/windivert/`. Для сборки без перехвата TLS можно пропустить WinDivert и добавить `--no-windivert`.
4. Проверьте версию в [appinfo.py](../appinfo.py), при необходимости настройте профиль ниже. Запустите проверки и сборку.

   ```powershell
   python dev_tools/check.py
   python dev_tools/build_release.py --release --zip --installer
   ```

Готовые пакеты и `SHA256SUMS` находятся в `release/`, распакованная программа — в `dist/`. Для одного ZIP уберите `--installer`. Для Test замените `--release` на `--test`, для обеих редакций уберите выбор редакции. Все параметры показывает `python dev_tools/build_release.py --help`.

> В Windows некоторые виртуальные окружения запускают системный Python через перенаправление. Если в тестах AMSI и второго экземпляра приложения пути к `python.exe` различаются, повторите упавшие проверки из корня проекта командой `py -3.12 dev_tools/check.py --failed`. Выберите системный Python 3.12 с установленными зависимостями из `requirements-dev.txt`.

## Личный профиль сборки

Скопируйте [шаблоны](../docs/templates/) один раз. Если профиль уже существует, команда оставит его без изменений.

```powershell
if (-not (Test-Path -LiteralPath .\myav-private)) { Copy-Item -LiteralPath .\docs\templates -Destination .\myav-private -Recurse }
```

Редактируйте `myav-private/distribution.json`. Ненужные поля оставьте пустыми. **Настройки можно извлечь из EXE.** Не записывайте в JSON пароли, токены, API-ключи или закрытые ключи.

| Что изменить | Что указать |
|---|---|
| Издатель и поддержка | `publisher`, `project_note` и HTTPS-ссылка `support_url` |
| Выпуски приложения | `repository` вида `https://github.com/owner/repository`. На обновление баз это поле не влияет. |
| Диагностика | `reports_url` вида `https://reports.example.org/api/v1/reports/` для своего совместимого сервера. Отправка требует согласия. Пустая строка или флаг `--telemetry` оставляют только локальный ZIP. |
| Зеркало баз | Оставьте `feeds_repository` и `feeds_public_key` пустыми для публичного зеркала. Для собственного заполните оба поля. |

Для сетевой диагностики замените заготовки `myav-private/EULA.txt` и `myav-private/PRIVACY.txt` своими документами. Укажите полный `reports_url` в каждом и уберите все поля `[[...]]`. Для локального режима можно положить отдельную пару в `myav-private/local/`. Без неё отображается [MIT](../LICENSE). Сохраните исходную лицензию и уведомления сторонних компонентов.

Пересоберите приложение после изменения профиля. Запуск из исходников профиль не читает. У форка остаются общие со StretchBIT идентификаторы установки, поэтому проверяйте установщик на отдельной системе.

## Личный ключ для прямых запросов

Для MalwareBazaar, ThreatFox и URLhaus получите свой [Auth-Key в abuse.ch](https://auth.abuse.ch/). Выберите один способ.

- Задайте переменную окружения `ABUSECH_AUTH_KEY` в процессе, который обновляет базы. Для запуска из IDE это можно сделать в локальной конфигурации запуска. Уже работающая служба не наследует переменные открытого терминала.
- При запуске из исходников сохраните только ключ одной строкой в `signatures/.abusech_key`. Файл хранится открытым текстом. Ограничьте доступ к нему. Git и сборщик его исключают.

Переменная окружения имеет приоритет. С ключом клиент сначала обращается к этим источникам напрямую, при ошибке пробует зеркало. Без ключа использует зеркало. Личный ключ с компьютера разработчика в установщик и ZIP не переносится.

## Собственное зеркало и подпись

1. Выполните локально `python dev_tools/feeds/feeds_keygen.py`. Не публикуйте вывод.
2. В настройках своего репозитория откройте **Settings → Secrets and variables → Actions**. Добавьте закрытый `FEEDS_SIGN_KEY` для подписи и `ABUSECH_AUTH_KEY` для получения баз abuse.ch.
3. Запустите [«Зеркало баз»](../.github/workflows/feeds-mirror.yml) в Actions. Задание перезаписывает ветку `feeds`. Проверьте наличие `manifest.json` и нужных баз.
4. В `feeds_repository` укажите адрес репозитория GitHub без имени ветки. В `feeds_public_key` вставьте **открытый** `FEEDS_PUBLIC_KEY` из шага 1. Пересоберите приложение.

Для подписи исполняемых файлов и установщика используется отдельный флаг `--sign` и SignTool из Windows SDK. Задайте `SBIT_SIGN_THUMBPRINT` для сертификата из хранилища Windows либо `SBIT_SIGN_PFX` и `SBIT_SIGN_PASSWORD` для файла сертификата.
