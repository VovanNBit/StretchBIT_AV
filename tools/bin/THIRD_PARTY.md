# Сторонние инструменты вкладки «Декомпилятор»

Программы лежат в `tools/bin` (вне Git, кладутся в релиз `dev_tools/build_release.py`). Собрать или
скачать заново: `python dev_tools/decompiler/build_tools.py`. Все инструменты только читают файл, ничего не
запускают.

| Папка | Программа | Версия | Лицензия | Исходники |
|---|---|---|---|---|
| `upx/` | UPX — распаковка `upx -d` | 5.3.0 (win64) | GPL-2.0+ с исключением UPX (`LICENSE-upx.txt`) | https://github.com/upx/upx |
| `pycdc/` | Decompyle++ (`pycdc.exe`, `pycdas.exe`) — .pyc → Python / байт-код | master b4289760 (07.04.2026), собран MSVC /MT | GPL-3.0 (`LICENSE-pycdc.txt`) | https://github.com/zrax/pycdc |
| `cfr/` | CFR — .class → Java (нужна Java) | 0.152 | MIT | https://github.com/leibnitz27/cfr |
| `rizin/` | Rizin и модифицированный rz-ghidra. Ревизии и сведения об изменениях находятся в `rizin/notices/versions.txt`. Данные ARM, AArch64 и sigdb из Cutter 2.5.0. Сборка содержит распространяемые библиотеки Visual C++. | См. `rizin/notices` | Лицензии Rizin, rz-ghidra, Ghidra и pugixml входят в поставку. Для исходников движка предусмотрен отдельный архив `*-rizin-source.zip`. | https://github.com/rizinorg/rizin, https://github.com/rizinorg/rz-ghidra, https://github.com/rizinorg/ghidra, https://github.com/rizinorg/cutter |
| `dotnet/` | `sbit-dotnet.exe` — свой помощник (исходники `dev_tools/decompiler/dotnet`) на ICSharpCode.Decompiler (ILSpy) | ICSharpCode.Decompiler 11.2.0.10050, .NET 10 self-contained | MIT | https://github.com/icsharpcode/ILSpy |
