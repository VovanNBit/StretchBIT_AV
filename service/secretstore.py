"""User-scope Windows DPAPI, без GUI, пользовательских профилей приложения и fallback."""
import ctypes
import sys
from ctypes import wintypes


class _Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]


def crypt(data: bytes, protect: bool, *, purpose_name=b"StretchBIT administrator access v1") -> bytes:
    if sys.platform != "win32":
        raise OSError("Хранилище администратора требует Windows DPAPI")
    api = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    pointer = ctypes.POINTER(_Blob)
    api.CryptProtectData.argtypes = [
        pointer, wintypes.LPCWSTR, pointer, ctypes.c_void_p, ctypes.c_void_p,
        wintypes.DWORD, pointer]
    api.CryptUnprotectData.argtypes = [
        pointer, ctypes.c_void_p, pointer, ctypes.c_void_p, ctypes.c_void_p,
        wintypes.DWORD, pointer]
    api.CryptProtectData.restype = api.CryptUnprotectData.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    buffer = ctypes.create_string_buffer(data)
    source, output = _Blob(len(data), ctypes.addressof(buffer)), _Blob()
    # Несекретная привязка к назначению: не принимать другие DPAPI-объекты приложения.
    purpose = ctypes.create_string_buffer(purpose_name)
    entropy = _Blob(len(purpose.raw), ctypes.addressof(purpose))
    try:
        function = api.CryptProtectData if protect else api.CryptUnprotectData
        description = purpose_name.decode("ascii") if protect else None
        if not function(ctypes.byref(source), description, ctypes.byref(entropy),
                        None, None, 1, ctypes.byref(output)):  # UI_FORBIDDEN, не LOCAL_MACHINE
            raise OSError("DPAPI: не удалось обработать защищённые данные администратора")
        return ctypes.string_at(output.data, output.size)
    finally:
        ctypes.memset(ctypes.addressof(buffer), 0, len(buffer))
        if output.data:
            ctypes.memset(output.data, 0, output.size)
            kernel.LocalFree(output.data)
