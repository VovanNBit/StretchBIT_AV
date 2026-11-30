"""Windows-файлы относительно закреплённого handle: без обхода junction и строковых целей."""
import ctypes
import os
import struct
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path

from service import winapi

READ = 0x80000000
WRITE = 0x40000000
ATTR = 0x80
DELETE = 0x10000
DIRECTORY = 0x10
REPARSE = 0x400


def name_ok(name):
    if not isinstance(name, str) or not name or len(name) > 255 or name in (".", "..") or \
            name[-1] in ". " or any(ord(c) < 32 or c in '\\/:*?"<>|' for c in name):
        raise ValueError("Неверное имя внутри выбранного каталога")
    return name


def info(handle, *, directory=None, single=False):
    k = winapi.k32()
    if k.GetFileType(handle) != winapi.FILE_TYPE_DISK:
        raise PermissionError("Нужен обычный локальный файловый объект")
    value = winapi.BY_HANDLE_FILE_INFORMATION()
    if not k.GetFileInformationByHandle(handle, ctypes.byref(value)):
        raise winapi.os_error()
    if value.dwFileAttributes & REPARSE or directory is not None and \
            bool(value.dwFileAttributes & DIRECTORY) != directory:
        raise PermissionError("Ссылки и другой тип объекта не допускаются")
    if single and value.nNumberOfLinks != 1:
        raise PermissionError("Изменение объекта с жёсткими ссылками запрещено")
    return value


def identity(handle):
    i = info(handle)
    return [i.dwVolumeSerialNumber, i.nFileIndexHigh, i.nFileIndexLow]


def stamp(handle):
    i = info(handle)
    return [*identity(handle), i.nFileSizeHigh, i.nFileSizeLow,
            i.ftLastWriteTime.dwHighDateTime, i.ftLastWriteTime.dwLowDateTime]


def local_path(handle, *, removable=False):
    path = Path(winapi.final_path(handle))
    if not path.is_absolute() or len(path.drive) != 2 or path.drive[1] != ":" or \
            any(":" in part for part in path.parts[1:]):
        raise PermissionError("Удалённые пути, устройства и ADS не допускаются")
    k = winapi.k32()
    k.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    kind = k.GetDriveTypeW(path.anchor)
    if kind not in ((2,) if removable else (2, 3)):
        raise PermissionError("Нужен съёмный носитель" if removable else "Нужен локальный диск")
    return path


def duplicate(handle):
    k = winapi.k32()
    out = wintypes.HANDLE()
    if not k.DuplicateHandle(k.GetCurrentProcess(), handle, k.GetCurrentProcess(),
                             ctypes.byref(out), 0, False, winapi.DUPLICATE_SAME_ACCESS):
        raise winapi.os_error()
    return out.value


@contextmanager
def owned(handle):
    try:
        yield handle
    finally:
        winapi.close(handle)


def open_directory(path):
    """Выбор GUI своим токеном; путь никогда не передаётся как привилегированная команда."""
    k = winapi.k32()
    handle = k.CreateFileW(str(path), ATTR, 7, None, winapi.OPEN_EXISTING, 0x02200000, None)
    if not handle or handle == winapi.INVALID_HANDLE:
        raise winapi.os_error()
    try:
        info(handle, directory=True)
        local_path(handle)
    except BaseException:
        winapi.close(handle)
        raise
    return handle


def reopen(handle, access, *, directory=False):
    # ReOpenFile не поддерживает каталоги. Пустое относительное имя NT открывает
    # сам закреплённый объект, а не заново разрешает его строковый путь.
    out = child(handle, "", access, directory=directory, _self=True)
    try:
        info(out, directory=directory)
        if identity(out) != identity(handle):
            raise ValueError("Файловый объект изменился")
    except BaseException:
        winapi.close(out)
        raise
    return out


class _Unicode(ctypes.Structure):
    _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT),
                ("Buffer", wintypes.LPWSTR)]


class _Attributes(ctypes.Structure):
    _fields_ = [("Length", wintypes.ULONG), ("RootDirectory", wintypes.HANDLE),
                ("ObjectName", ctypes.POINTER(_Unicode)), ("Attributes", wintypes.ULONG),
                ("SecurityDescriptor", ctypes.c_void_p), ("SecurityQualityOfService", ctypes.c_void_p)]


class _Status(ctypes.Structure):
    _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_size_t)]


def _nt_error(status):
    n = ctypes.WinDLL("ntdll")
    n.RtlNtStatusToDosError.argtypes = [wintypes.LONG]
    n.RtlNtStatusToDosError.restype = wintypes.ULONG
    raise ctypes.WinError(n.RtlNtStatusToDosError(status))


def child(parent, name, access=READ, *, directory=False, create=False, _self=False, owner_sid=None):
    if not (_self and name == "" and not create):
        name_ok(name)
    encoded = name.encode("utf-16-le")
    text = ctypes.create_string_buffer(encoded + b"\0\0")
    size = len(encoded)
    unicode = _Unicode(size, size + 2, ctypes.cast(text, wintypes.LPWSTR))
    attributes = _Attributes(ctypes.sizeof(_Attributes), parent, ctypes.pointer(unicode),
                             0x40 | 0x1000, None, None)  # CASE_INSENSITIVE | DONT_REPARSE
    descriptor = None
    if owner_sid is not None:
        import re
        if not create or not re.fullmatch(r"S-\d+(?:-\d+){2,}", owner_sid, re.ASCII):
            raise ValueError("Неверный владелец нового файла")
        _restore_privilege()
        flags = "OICI" if directory else ""
        _sa, descriptor = winapi.security_attributes(
            f"O:{owner_sid}D:P(A;{flags};FA;;;{owner_sid})(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)")
        attributes.SecurityDescriptor = descriptor
    out, ios = wintypes.HANDLE(), _Status()
    n = ctypes.WinDLL("ntdll")
    n.NtCreateFile.argtypes = [ctypes.POINTER(wintypes.HANDLE), wintypes.ULONG,
        ctypes.POINTER(_Attributes), ctypes.POINTER(_Status), ctypes.c_void_p, wintypes.ULONG,
        wintypes.ULONG, wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG]
    n.NtCreateFile.restype = wintypes.LONG
    try:
        status = n.NtCreateFile(ctypes.byref(out), access | ATTR | 0x100000,
                               ctypes.byref(attributes), ctypes.byref(ios), None, 0x80,
                               7 if directory else 1, 2 if create else 1,
                               0x00200000 | 0x4000 | 0x20 | (1 if directory else 0x40), None, 0)
    finally:
        if descriptor:
            winapi.k32().LocalFree(descriptor)
    if status < 0:
        _nt_error(status)
    try:
        info(out.value, directory=directory, single=create)
    except BaseException:
        winapi.close(out.value)
        raise
    return out.value


def _restore_privilege():
    """SYSTEM создаёт личную восстановленную копию с исходным SID, не владельцем SYSTEM."""
    if winapi.current_sid() != "S-1-5-18":
        return
    class Luid(ctypes.Structure):
        _fields_ = [("low", wintypes.DWORD), ("high", wintypes.LONG)]
    class Privileges(ctypes.Structure):
        _fields_ = [("count", wintypes.DWORD), ("luid", Luid), ("attributes", wintypes.DWORD)]
    a, token = winapi.advapi(), wintypes.HANDLE()
    a.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    a.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(Luid)]
    a.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL, ctypes.POINTER(Privileges),
                                       wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
    if not a.OpenProcessToken(winapi.k32().GetCurrentProcess(), 0x28, ctypes.byref(token)):
        raise winapi.os_error()
    with owned(token.value):
        for name in ("SeBackupPrivilege", "SeRestorePrivilege"):
            value = Privileges(1, Luid(), 2)
            if not a.LookupPrivilegeValueW(None, name, ctypes.byref(value.luid)):
                raise winapi.os_error()
            ctypes.set_last_error(0)
            if not a.AdjustTokenPrivileges(token, False, ctypes.byref(value), 0, None, None) or \
                    ctypes.get_last_error():
                raise winapi.os_error()


def backup_privileges():
    """Только уже SYSTEM backend; личный GUI и его дескрипторы не повышаются."""
    _restore_privilege()


def entries(handle):
    """Поток FILE_DIRECTORY_INFORMATION; имена не разрешаются заново через Win32-путь."""
    n = ctypes.WinDLL("ntdll")
    n.NtQueryDirectoryFile.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.POINTER(_Status), ctypes.c_void_p, wintypes.ULONG,
        wintypes.ULONG, ctypes.c_ubyte, ctypes.c_void_p, ctypes.c_ubyte]
    n.NtQueryDirectoryFile.restype = wintypes.LONG
    buffer, ios, first = ctypes.create_string_buffer(65536), _Status(), True
    while True:
        status = n.NtQueryDirectoryFile(handle, None, None, None, ctypes.byref(ios),
                                        buffer, len(buffer), 1, False, None, first)
        first = False
        if status & 0xFFFFFFFF == 0x80000006:  # STATUS_NO_MORE_FILES
            return
        if status < 0:
            _nt_error(status)
        raw, offset = buffer.raw[:ios.Information], 0
        if not raw:
            raise OSError("Windows вернула пустой блок каталога")
        while True:
            if offset + 64 > len(raw):
                raise OSError("Повреждённый ответ каталога")
            next_offset = struct.unpack_from("<I", raw, offset)[0]
            size = struct.unpack_from("<q", raw, offset + 40)[0]
            attrs, length = struct.unpack_from("<II", raw, offset + 56)
            if length % 2 or offset + 64 + length > len(raw):
                raise OSError("Повреждённое имя каталога")
            name = raw[offset + 64:offset + 64 + length].decode("utf-16-le")
            if name not in (".", ".."):
                name_ok(name)
                yield {"name": name, "size": size, "attrs": attrs}
            if not next_offset:
                break
            if next_offset < 64 + length or next_offset % 8:
                raise OSError("Повреждённое смещение каталога")
            offset += next_offset


def read(handle, maximum):
    copied = duplicate(handle)
    try:
        fd = winapi.fd_from_handle(copied, False)
    except BaseException:
        winapi.close(copied)
        raise
    with os.fdopen(fd, "rb") as stream:
        stream.seek(0)
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise OSError("Файл превышает лимит операции")
    return data


def attributes(handle, value):
    class Basic(ctypes.Structure):
        _fields_ = [("creation", ctypes.c_longlong), ("access", ctypes.c_longlong),
                    ("write", ctypes.c_longlong), ("change", ctypes.c_longlong), ("attrs", wintypes.DWORD)]
    data = Basic(0, 0, 0, 0, value or 0x80)
    if not winapi.k32().SetFileInformationByHandle(handle, 0, ctypes.byref(data), ctypes.sizeof(data)):
        raise winapi.os_error()


def delete(handle):
    """Только закреплённый объект; readonly не снимается отдельным изменением файла."""
    flags = wintypes.DWORD(0x1 | 0x10)  # DELETE | IGNORE_READONLY_ATTRIBUTE (Windows 10+)
    if not winapi.k32().SetFileInformationByHandle(handle, 21, ctypes.byref(flags), ctypes.sizeof(flags)):
        winapi.delete_by_handle(handle)


def rename(handle, parent, name):
    name_ok(name)
    if identity(handle)[0] != identity(parent)[0]:
        raise PermissionError("Перенос между томами запрещён")
    class Rename(ctypes.Structure):
        _fields_ = [("replace", ctypes.c_ubyte), ("root", wintypes.HANDLE),
                    ("length", wintypes.DWORD), ("name", wintypes.WCHAR * 1)]
    text = name.encode("utf-16-le")
    buffer = ctypes.create_string_buffer(Rename.name.offset + len(text))
    value = Rename.from_buffer(buffer) if len(buffer) >= ctypes.sizeof(Rename) else None
    if value is None:
        buffer = ctypes.create_string_buffer(ctypes.sizeof(Rename))
        value = Rename.from_buffer(buffer)
    value.replace, value.root, value.length = False, parent, len(text)
    ctypes.memmove(ctypes.addressof(buffer) + Rename.name.offset, text, len(text))
    n, ios = ctypes.WinDLL("ntdll"), _Status()
    n.NtSetInformationFile.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Status), ctypes.c_void_p,
                                      wintypes.ULONG, wintypes.ULONG]
    n.NtSetInformationFile.restype = wintypes.LONG
    status = n.NtSetInformationFile(handle, ctypes.byref(ios), buffer, len(buffer), 10)
    if status < 0:
        _nt_error(status)
