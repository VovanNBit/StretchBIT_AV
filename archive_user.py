"""Часть мастера, работающая от имени исходного пользователя, включая UAC с другой учётной записью."""
import hashlib
import json
import os
import subprocess
import sys
import uuid

import archive_setup
import archive_windows as windows
import deployment
import programfiles
import syscmd
import winacl
from service import winapi

SETUP = "StretchBIT-Setup.exe"


def links():
    from diag import edition
    from usercontext import known_folder
    name = "StretchBIT Test (ZIP).lnk" if edition.is_test() else "StretchBIT (ZIP).lnk"
    return [known_folder(guid) / name for guid in ("B4BFCC3A-DB2C-424C-B029-7FE99A87C641",
                                                 "A77F5D77-2E2B-44C3-A6A2-ABA601054A51")]


def shortcuts(root, flags):
    for bit, path in zip((2, 4), links()):
        wanted = bool(flags & bit)
        if not wanted and not path.exists():
            continue
        if wanted:
            path.parent.mkdir(parents=True, exist_ok=True)
        result = syscmd.powershell(
            "$p=$env:SBIT_LINK;$e=$env:SBIT_TARGET;"
            "$w=New-Object -ComObject WScript.Shell;$s=$w.CreateShortcut($p);"
            "if([IO.File]::Exists($p) -and $s.TargetPath -ne $e){throw 'Shortcut conflict'};"
            "if($env:SBIT_CREATE -eq '1'){$s.TargetPath=$e;$s.Arguments='';"
            "$s.WorkingDirectory=[IO.Path]::GetDirectoryName($e);$s.Save()}"
            "elseif([IO.File]::Exists($p)){[IO.File]::Delete($p)}",
            {"SBIT_LINK": str(path), "SBIT_TARGET": str(root / windows.EXE),
             "SBIT_CREATE": str(int(wanted))})
        if result.returncode:
            raise OSError(f"Не удалось изменить ярлык {path.name}. Проверьте, кому он принадлежит.")


def defaults(data):
    from archive_install import roots
    from ui import settings
    desktop, menu = links()
    if not any((root / deployment.READY_FILE).exists() for root in roots(data)) and not (
            desktop.exists() or menu.exists()):
        return 6
    chosen = settings.autostart_gui_enabled()
    for root in roots(data):
        entry = preferences(root)
        if entry:
            chosen = bool(entry["flags"] & 1)
            break
    return int(chosen) | (int(desktop.exists()) << 1) | (int(menu.exists()) << 2)


def preferences(root=None):
    from ui import settings
    if not getattr(sys, "frozen", False):
        return None
    path = (root or deployment.package_root()) / "archive-options.json"
    try:
        if path.is_file() and winacl.admin_only(path)[0]:
            entry = json.loads(path.read_bytes())
            if (entry["sid"] == winapi.current_sid()
                    and settings.store().value("startup/changed_after_zip") != entry["id"]):
                return entry
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def finish_install(root, options):
    from ui import settings
    from diag import consent
    entry_path = root / "archive-options.json"
    if not winacl.admin_only(entry_path)[0]:
        raise PermissionError("Не удалось подтвердить выбор пользователя.")
    entry = json.loads(entry_path.read_bytes())
    if (entry["sid"] != winapi.current_sid() or entry["flags"] != options
            or not consent.accept_from_installer(entry["revision"])):
        raise PermissionError("Согласие не соответствует пользователю или документам.")
    shortcuts(root, options)
    if not settings.autostart_current():
        settings.set_autostart(True)


def finish_remove(root, options):
    from archive_install import remove_directory
    import datadirs
    import userdata
    from ui import settings
    from toolbox import decoys
    if decoys.MANIFEST.is_file():
        decoys.remove_all()
    shortcuts(root, 0)
    settings.remove_install_autostart()
    if settings.explorer_current():
        settings.set_explorer_menu(False)
    if not options & 2:
        for directory in (datadirs.LOGS, datadirs.REPORTS):
            remove_directory(directory)
    if not options & 1:
        remove_directory(userdata.CONFIG_DIR)


def verify_setup(source, data, launch):
    if source.name != "package" or not data.get("setup"):
        raise ValueError("Распакуйте новый ZIP целиком и запустите StretchBIT-Setup.exe.")
    path = source.parent / SETUP
    with programfiles.locked_input(path, source.parent) as (stream, _):
        if hashlib.file_digest(stream, "sha256").hexdigest() != data["setup"]:
            raise ValueError("Нарушена целостность StretchBIT-Setup.exe.")
        if launch:
            subprocess.Popen([str(path)], cwd=source.parent, close_fds=True)


def begin(source, data, argv, removing=False):
    from archive_install import roots
    from service import elevate
    from trustseal import is_admin
    if is_admin():
        raise PermissionError("Запустите мастер обычным двойным щелчком. Он сам запросит UAC.")
    candidates = roots(data)
    if removing:
        if source not in candidates or not deployment.ready(source) or not winacl.admin_only(sys.executable)[0]:
            raise PermissionError("Удаление доступно только из защищённой установки.")
    else:
        direct = argv[1:] != ["--zip-wizard"]
        verify_setup(source, data, direct)
        if direct:
            return 0
    nonce = uuid.uuid4().hex
    stage = deployment.program_files() / ("StretchBIT-maint-" + nonce)
    with windows.exclusive(r"Local\StretchBIT-ZIP-Wizard"), windows.probe_event(nonce) as event:
        mode = "remove" if removing else "install"
        handle = archive_setup._start_provisioner(source, data, nonce, mode, 3 if removing else defaults(data))
        if handle is None:
            return 1
        probed = False
        try:
            while winapi.k32().WaitForSingleObject(handle, 200) == 258:
                if not removing:
                    request = stage / "probe-user"
                    if not probed and request.is_file() and winacl.admin_only(request)[0]:
                        index = int(request.read_text(encoding="ascii"))
                        if index not in range(len(candidates)):
                            raise ValueError("Неверный каталог проверки.")
                        candidate = candidates[index]
                        if (not winacl.admin_only(candidate / windows.EXE)[0]
                                or deployment.read_manifest(candidate) != data):
                            raise PermissionError("Не удалось подтвердить программу для проверки.")
                        windows.probe(candidate)
                        windows.signal_probe(event)
                        probed = True
                    continue
                request = stage / "remove-user"
                if request.exists() and winacl.admin_only(request)[0]:
                    options = int(request.read_text(encoding="ascii"))
                    if options not in range(4):
                        raise ValueError("Неверные параметры удаления")
                    finish_remove(source, options)
                    return 0
            code = elevate.exit_code(handle)
            handle = None
        finally:
            if handle:
                winapi.close(handle)
        if removing or not probed or code is None or not 32 <= code < 56:
            return 1
        target = candidates[(code - 32) // 8]
        if (not deployment.ready(target) or deployment.read_manifest(target) != data
                or not winacl.admin_only(target / windows.EXE)[0]):
            raise PermissionError("Не удалось подтвердить новую установку.")
        from diag import consent
        import appinfo
        text = consent.text(target / "app", reports_url=appinfo.REPORTS_URL)
        if consent.revision() != hashlib.sha256(text.encode()).hexdigest():
            raise OSError("Во время установки изменились документы.")
        subprocess.Popen([str(target / windows.EXE), "--archive-resume", str(source),
                          str(os.getpid()), "--", str(code % 8)], cwd=target, close_fds=True)
        return 0


def remove():
    try:
        source = deployment.package_root()
        return begin(source, deployment.read_manifest(source), sys.argv, True)
    except (OSError, ValueError, RuntimeError) as error:
        archive_setup._message(f"Удаление не завершено.\n{error}", 0x10)
        return 1
