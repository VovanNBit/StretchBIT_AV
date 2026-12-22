"""Ключ профиля диагностики. Windows Platform Crypto Provider или Ed25519 внутри DPAPI."""
from contextlib import contextmanager
import ctypes as c
import hashlib
import re
import secrets

import ed25519

_SILENT = 0x40
_NAME = "StretchBIT-reports-"


def _check(code):
    if code:
        raise OSError(code & 0xffffffff, "Ошибка ключа диагностики Windows")


@contextmanager
def _handle(name: str, *, create=False):
    if not re.fullmatch(_NAME + "[0-9a-f]{32}", name):
        raise ValueError("Неверный идентификатор ключа")
    api = c.WinDLL("ncrypt.dll", winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    provider, key = c.c_void_p(), c.c_void_p()
    _check(api.NCryptOpenStorageProvider(c.byref(provider), "Microsoft Platform Crypto Provider", 0))
    try:
        if create:
            _check(api.NCryptCreatePersistedKey(provider, c.byref(key), "ECDSA_P256", name, 0, 0))
            _check(api.NCryptFinalizeKey(key, _SILENT))
        else:
            _check(api.NCryptOpenKey(provider, c.byref(key), name, 0, _SILENT))
        try:
            yield api, key
        except Exception:
            if create and not api.NCryptDeleteKey(key, 0):
                key.value = None
            raise
    finally:
        if key.value:
            api.NCryptFreeObject(key)
        api.NCryptFreeObject(provider)


def _hardware():
    name = _NAME + secrets.token_hex(16)
    with _handle(name, create=True) as (api, key):
        blob, size = c.create_string_buffer(72), c.c_ulong()
        _check(api.NCryptExportKey(key, None, "ECCPUBLICBLOB", None, blob, len(blob), c.byref(size), _SILENT))
        if size.value != 72 or blob.raw[:8] != b"ECS1\x20\x00\x00\x00":
            raise OSError("Неверный формат открытого ключа Windows")
        return {"name": name, "public": blob.raw[8:].hex()}


def generate() -> dict:
    try:
        return _hardware()
    except OSError:
        seed = secrets.token_bytes(32)
        return {"seed": seed.hex(), "public": ed25519.public_key(seed).hex()}


def sign(identity: dict, message: bytes) -> str:
    if "name" not in identity:
        return ed25519.sign(bytes.fromhex(identity["seed"]), message).hex()
    # Существующий аппаратный ключ никогда не заменяем при ошибке подписи.
    with _handle(identity["name"]) as (api, key):
        digest = hashlib.sha256(message).digest()
        signature, size = c.create_string_buffer(64), c.c_ulong()
        _check(api.NCryptSignHash(key, None, digest, len(digest), signature, len(signature), c.byref(size), _SILENT))
        if size.value != 64:
            raise OSError("Неверный размер подписи Windows")
        return signature.raw.hex()


def remove(identity: dict):
    if "name" in identity:
        with _handle(identity["name"]) as (api, key):
            _check(api.NCryptDeleteKey(key, 0))
            key.value = None  # NCryptDeleteKey уже освободил дескриптор
