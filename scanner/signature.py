import ctypes
import os
import sys
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path

VALID = "valid"              # подпись действительна
UNSIGNED = "unsigned"        # подписи нет
INVALID = "invalid"          # подпись есть, но файл изменён или издатель не доверенный
UNAVAILABLE = "unavailable"  # проверка не удалась (не Windows, ошибка вызова)
REVOKED = "revoked"          # подпись была бы действительна, но сертификат отозван

# результат проверки отзыва (SignatureInfo.revocation)
REV_OK, REV_REVOKED, REV_UNKNOWN = "ok", "revoked", "unknown"
REVOCATION_TIMEOUT = 15      # секунд на обращение к серверам CRL/OCSP
REVOCATION_CACHE = 24 * 3600  # ответ о неотозванном сертификате хранится сутки

WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_CHOICE_FILE = 1
WTD_CHOICE_CATALOG = 2
WTD_STATEACTION_VERIFY = 1
WTD_STATEACTION_CLOSE = 2
WTD_REVOKE_WHOLECHAIN = 1
WTD_REVOCATION_CHECK_NONE = 0x10
WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x80
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000  # без обращений в сеть

CERT_E_REVOKED = 0x800B010C
CRYPT_E_REVOKED = 0x80092010
REVOKED_CODES = {CERT_E_REVOKED, CRYPT_E_REVOKED}

# TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN
UNSIGNED_CODES = {0x800B0100, 0x800B0001, 0x800B0003}

CERT_QUERY_OBJECT_FILE = 1
CERT_QUERY_CONTENT_FLAGS = 0x400 | 0x100  # PKCS7_SIGNED_EMBED | PKCS7_SIGNED
CERT_QUERY_FORMAT_FLAG_BINARY = 2
CMSG_SIGNER_INFO_PARAM = 6
CERT_FIND_SUBJECT_CERT = 0x000B0007
CERT_NAME_SIMPLE_DISPLAY_TYPE = 4


@dataclass(frozen=True)
class SignatureInfo:
    status: str
    publisher: str | None = None
    source: str | None = None  # "embedded" | "catalog"
    revocation: str | None = None  # None — отзыв не проверялся; ok | revoked | unknown
    cert: str | None = None  # отпечаток SHA-1 сертификата подписанта (один на все его файлы)
    driver_policy: bool | None = None  # отдельная проверка DRIVER_ACTION_VERIFY для драйверов


def describe(info: SignatureInfo) -> str:
    """Короткий текст для интерфейса. Для неизвестного состояния пустая строка."""
    label = {VALID: "Действительна", UNSIGNED: "Нет подписи",
             INVALID: "Недействительна", REVOKED: "Сертификат отозван"}.get(info.status)
    if label is None:
        return ""
    if info.publisher:
        label += f" ({info.publisher})"
    if info.source == "catalog":
        label += ", каталог"
    if info.revocation == REV_OK:
        label += ", не отозван"
    elif info.revocation == REV_UNKNOWN:
        label += ", статус отзыва неизвестен"
    if info.driver_policy is True:
        label += ", политика подписи драйверов Windows подтверждена"
    elif info.driver_policy is False:
        label += ", политика подписи драйверов Windows не подтверждена"
    return label


if sys.platform == "win32":
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    class ALGORITHM_ID(ctypes.Structure):
        _fields_ = [("pszObjId", ctypes.c_char_p), ("Parameters", DATA_BLOB)]

    # начало CMSG_SIGNER_INFO: нам нужны только издатель и серийный номер
    class SIGNER_INFO_HEAD(ctypes.Structure):
        _fields_ = [("dwVersion", wintypes.DWORD), ("Issuer", DATA_BLOB),
                    ("SerialNumber", DATA_BLOB)]

    # начало CERT_INFO: для поиска сертификата используются Issuer и SerialNumber
    class CERT_INFO_HEAD(ctypes.Structure):
        _fields_ = [("dwVersion", wintypes.DWORD), ("SerialNumber", DATA_BLOB),
                    ("SignatureAlgorithm", ALGORITHM_ID), ("Issuer", DATA_BLOB)]

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD),
                    ("pcwszFilePath", wintypes.LPCWSTR),
                    ("hFile", wintypes.HANDLE),
                    ("pgKnownSubject", ctypes.c_void_p)]

    class WINTRUST_CATALOG_INFO(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD),
                    ("dwCatalogVersion", wintypes.DWORD),
                    ("pcwszCatalogFilePath", wintypes.LPCWSTR),
                    ("pcwszMemberTag", wintypes.LPCWSTR),
                    ("pcwszMemberFilePath", wintypes.LPCWSTR),
                    ("hMemberFile", wintypes.HANDLE),
                    ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)),
                    ("cbCalculatedFileHash", wintypes.DWORD),
                    ("pcCatalogContext", ctypes.c_void_p),
                    ("hCatAdmin", ctypes.c_void_p)]

    class CATALOG_INFO(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD),
                    ("wszCatalogFile", ctypes.c_wchar * 260)]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD),
                    ("pPolicyCallbackData", ctypes.c_void_p),
                    ("pSIPClientData", ctypes.c_void_p),
                    ("dwUIChoice", wintypes.DWORD),
                    ("fdwRevocationChecks", wintypes.DWORD),
                    ("dwUnionChoice", wintypes.DWORD),
                    ("pUnion", ctypes.c_void_p),  # указатель на FILE_INFO или CATALOG_INFO
                    ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", wintypes.HANDLE),
                    ("pwszURLReference", wintypes.LPCWSTR),
                    ("dwProvFlags", wintypes.DWORD),
                    ("dwUIContext", wintypes.DWORD),
                    ("pSignatureSettings", ctypes.c_void_p)]

    # WINTRUST_ACTION_GENERIC_VERIFY_V2
    _ACTION = GUID(0x00AAC56B, 0xCD44, 0x11D0,
                   (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
    _DRIVER = GUID(0xF750E6C3, 0x38EE, 0x11D1,
                   (ctypes.c_ubyte * 8)(0x85, 0xE5, 0, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))

    class DRIVER_VER_INFO(ctypes.Structure):
        # Softpub.h. Проверяем подпись, совместимость с диапазоном версий ОС не запрашиваем.
        _fields_ = [("cbStruct", wintypes.DWORD), ("reserved", ctypes.c_size_t * 2),
                    ("dwPlatform", wintypes.DWORD), ("dwVersion", wintypes.DWORD),
                    ("wszVersion", ctypes.c_wchar * 260), ("wszSignedBy", ctypes.c_wchar * 260),
                    ("pcSignerCertContext", ctypes.c_void_p), ("versions", wintypes.DWORD * 6)]

    _wintrust = ctypes.WinDLL("wintrust")
    _crypt32 = ctypes.WinDLL("crypt32")
    _kernel32 = ctypes.WinDLL("kernel32")

    _wintrust.WinVerifyTrust.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.c_void_p]
    _wintrust.WinVerifyTrust.restype = ctypes.c_long
    _wintrust.CryptCATAdminAcquireContext2.argtypes = [
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, wintypes.LPCWSTR,
        ctypes.c_void_p, wintypes.DWORD]
    _wintrust.CryptCATAdminAcquireContext2.restype = wintypes.BOOL
    _wintrust.CryptCATAdminCalcHashFromFileHandle2.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p, wintypes.DWORD]
    _wintrust.CryptCATAdminCalcHashFromFileHandle2.restype = wintypes.BOOL
    _wintrust.CryptCATAdminEnumCatalogFromHash.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p)]
    _wintrust.CryptCATAdminEnumCatalogFromHash.restype = ctypes.c_void_p
    _wintrust.CryptCATCatalogInfoFromContext.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(CATALOG_INFO), wintypes.DWORD]
    _wintrust.CryptCATCatalogInfoFromContext.restype = wintypes.BOOL
    _wintrust.CryptCATAdminReleaseCatalogContext.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD]
    _wintrust.CryptCATAdminReleaseCatalogContext.restype = wintypes.BOOL
    _wintrust.CryptCATAdminReleaseContext.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    _wintrust.CryptCATAdminReleaseContext.restype = wintypes.BOOL

    _crypt32.CryptQueryObject.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    _crypt32.CryptQueryObject.restype = wintypes.BOOL
    _crypt32.CryptMsgGetParam.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD)]
    _crypt32.CryptMsgGetParam.restype = wintypes.BOOL
    _crypt32.CryptMsgClose.argtypes = [ctypes.c_void_p]
    _crypt32.CryptMsgClose.restype = wintypes.BOOL
    _crypt32.CertFindCertificateInStore.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        ctypes.c_void_p, ctypes.c_void_p]
    _crypt32.CertFindCertificateInStore.restype = ctypes.c_void_p
    _crypt32.CertGetNameStringW.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.LPWSTR, wintypes.DWORD]
    _crypt32.CertGetNameStringW.restype = wintypes.DWORD
    _crypt32.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
    _crypt32.CertFreeCertificateContext.restype = wintypes.BOOL
    _crypt32.CertCloseStore.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    _crypt32.CertCloseStore.restype = wintypes.BOOL

    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
    _kernel32.CreateFileW.restype = ctypes.c_void_p
    _kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _INVALID_HANDLE = ctypes.c_void_p(-1).value

    def _win_verify(choice: int, info_struct, online: bool = False, *, driver=False) -> int:
        """Вызывает WinVerifyTrust для файла или каталога, возвращает код результата.
        online: проверить отзыв сертификатов всей цепочки (кроме корневого) через сеть:
        Windows скачивает списки отзыва (CRL) или спрашивает сервер OCSP и кэширует ответ."""
        data = WINTRUST_DATA()
        data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
        data.dwUIChoice = WTD_UI_NONE
        data.dwUnionChoice = choice
        data.pUnion = ctypes.addressof(info_struct)
        data.dwStateAction = WTD_STATEACTION_VERIFY
        if online or driver:
            data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN
            data.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
            if not online:
                data.dwProvFlags |= WTD_CACHE_ONLY_URL_RETRIEVAL
        else:
            data.fdwRevocationChecks = WTD_REVOKE_NONE
            data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL

        hwnd = wintypes.HWND(-1)  # INVALID_HANDLE_VALUE: без окон и диалогов
        action = _DRIVER if driver else _ACTION
        if driver:
            policy = DRIVER_VER_INFO(ctypes.sizeof(DRIVER_VER_INFO))
            data.pPolicyCallbackData = ctypes.addressof(policy)
        try:
            status = _wintrust.WinVerifyTrust(hwnd, ctypes.byref(action), ctypes.byref(data))
            return status & 0xFFFFFFFF
        finally:
            signer = policy.pcSignerCertContext if driver else None
            data.dwStateAction = WTD_STATEACTION_CLOSE
            _wintrust.WinVerifyTrust(hwnd, ctypes.byref(action), ctypes.byref(data))
            if signer:
                _crypt32.CertFreeCertificateContext(signer)

    def _verify_embedded(path: Path, online: bool = False, *, driver=False) -> int:
        info = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), str(path), None, None)
        return _win_verify(WTD_CHOICE_FILE, info, online, driver=driver)

    def _catalog_lookup(path: Path, online: bool = False, *, driver=False):
        """Ищет файл в каталогах Windows по хэшу.
        Возвращает (код проверки, путь к .cat) или None, если файла нет ни в одном."""
        handle = _kernel32.CreateFileW(str(path), 0x80000000, 0x3, None, 3, 0x80, None)
        if handle in (None, _INVALID_HANDLE):
            return None
        try:
            for algorithm in ("SHA256", "SHA1"):
                admin = ctypes.c_void_p()
                if not _wintrust.CryptCATAdminAcquireContext2(
                        ctypes.byref(admin), None, algorithm, None, 0):
                    continue
                try:
                    size = wintypes.DWORD(0)
                    # первый вызов только сообщает нужный размер хэша
                    _wintrust.CryptCATAdminCalcHashFromFileHandle2(
                        admin, handle, ctypes.byref(size), None, 0)
                    if size.value == 0:
                        continue
                    digest = (ctypes.c_ubyte * size.value)()
                    if not _wintrust.CryptCATAdminCalcHashFromFileHandle2(
                            admin, handle, ctypes.byref(size), digest, 0):
                        continue
                    cat = _wintrust.CryptCATAdminEnumCatalogFromHash(
                        admin, digest, size.value, 0, None)
                    if not cat:
                        continue
                    try:
                        cat_info = CATALOG_INFO()
                        cat_info.cbStruct = ctypes.sizeof(CATALOG_INFO)
                        if not _wintrust.CryptCATCatalogInfoFromContext(
                                cat, ctypes.byref(cat_info), 0):
                            continue
                        member = WINTRUST_CATALOG_INFO()
                        member.cbStruct = ctypes.sizeof(WINTRUST_CATALOG_INFO)
                        member.pcwszCatalogFilePath = cat_info.wszCatalogFile
                        member.pcwszMemberTag = "".join(f"{b:02X}" for b in digest)
                        member.pcwszMemberFilePath = str(path)
                        member.pbCalculatedFileHash = ctypes.cast(
                            digest, ctypes.POINTER(ctypes.c_ubyte))
                        member.cbCalculatedFileHash = size.value
                        member.hCatAdmin = admin
                        status = _win_verify(WTD_CHOICE_CATALOG, member, online, driver=driver)
                        return status, cat_info.wszCatalogFile
                    finally:
                        _wintrust.CryptCATAdminReleaseCatalogContext(admin, cat, 0)
                finally:
                    _wintrust.CryptCATAdminReleaseContext(admin, 0)
        finally:
            _kernel32.CloseHandle(handle)
        return None

    def get_publisher(path: Path) -> str | None:
        """Имя издателя из сертификата подписанта (для файла или .cat-каталога)."""
        encoding = wintypes.DWORD()
        content = wintypes.DWORD()
        fmt = wintypes.DWORD()
        store = ctypes.c_void_p()
        msg = ctypes.c_void_p()
        if not _crypt32.CryptQueryObject(
                CERT_QUERY_OBJECT_FILE, str(path), CERT_QUERY_CONTENT_FLAGS,
                CERT_QUERY_FORMAT_FLAG_BINARY, 0, ctypes.byref(encoding),
                ctypes.byref(content), ctypes.byref(fmt), ctypes.byref(store),
                ctypes.byref(msg), None):
            return None
        cert = None
        try:
            size = wintypes.DWORD(0)
            if not _crypt32.CryptMsgGetParam(
                    msg, CMSG_SIGNER_INFO_PARAM, 0, None, ctypes.byref(size)):
                return None
            buf = ctypes.create_string_buffer(size.value)
            if not _crypt32.CryptMsgGetParam(
                    msg, CMSG_SIGNER_INFO_PARAM, 0, buf, ctypes.byref(size)):
                return None
            signer = ctypes.cast(buf, ctypes.POINTER(SIGNER_INFO_HEAD)).contents

            probe = CERT_INFO_HEAD()
            probe.SerialNumber = signer.SerialNumber
            probe.Issuer = signer.Issuer
            cert = _crypt32.CertFindCertificateInStore(
                store, encoding.value, 0, CERT_FIND_SUBJECT_CERT,
                ctypes.addressof(probe), None)
            if not cert:
                return None
            thumb = ctypes.create_string_buffer(20)
            thumb_size = wintypes.DWORD(20)
            prop = _crypt32.CertGetCertificateContextProperty
            prop.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                             ctypes.POINTER(wintypes.DWORD)]
            prop.restype = wintypes.BOOL
            if prop(cert, 3, thumb, ctypes.byref(thumb_size)):  # CERT_SHA1_HASH_PROP_ID
                _signer.cert = thumb.raw[:thumb_size.value].hex()
            name = ctypes.create_unicode_buffer(256)
            if _crypt32.CertGetNameStringW(
                    cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, name, 256) <= 1:
                return None
            return name.value
        finally:
            if cert:
                _crypt32.CertFreeCertificateContext(cert)
            if store.value:
                _crypt32.CertCloseStore(store, 0)
            if msg.value:
                _crypt32.CryptMsgClose(msg)


_signer = threading.local()  # .cert — отпечаток сертификата из последнего get_publisher


def _publisher(path: Path) -> tuple[str | None, str | None]:
    """(издатель, отпечаток сертификата подписанта)."""
    _signer.cert = None
    name = get_publisher(path)
    return name, getattr(_signer, "cert", None)


def inspect_signature(path: Path) -> SignatureInfo:
    """Проверяет подпись: сначала встроенную, затем по каталогам Windows."""
    if sys.platform != "win32":
        return SignatureInfo(UNAVAILABLE)
    try:
        status = _verify_embedded(path)
        if status == 0:
            name, cert = _publisher(path)
            return SignatureInfo(VALID, name, "embedded", cert=cert)
        if status in UNSIGNED_CODES:
            found = _catalog_lookup(path)
            if found is None:
                return SignatureInfo(UNSIGNED)
            cat_status, cat_path = found
            name, cert = _publisher(Path(cat_path))
            if cat_status in REVOKED_CODES:
                return SignatureInfo(REVOKED, name, "catalog", REV_REVOKED, cert)
            return SignatureInfo(VALID if cat_status == 0 else INVALID, name, "catalog",
                                 cert=cert)
        name, cert = _publisher(path)
        if status in REVOKED_CODES:
            return SignatureInfo(REVOKED, name, "embedded", REV_REVOKED, cert)
        return SignatureInfo(INVALID, name, "embedded", cert=cert)
    except (OSError, ValueError, ctypes.ArgumentError):
        return SignatureInfo(UNAVAILABLE)


CERT_OK_SECONDS = 3600        # сертификат не отозван: час не спрашиваем снова
CERT_UNKNOWN_SECONDS = 300    # нет связи: не ждать по 15 с на каждом файле
_cert_lock = threading.Lock()
_cert_checked: dict[str, tuple[float, str]] = {}  # отпечаток -> (время, ok | unknown)


def trusted_fast(path: Path, info: SignatureInfo) -> SignatureInfo:
    """Подпись для быстрого пути движка (крупный подписанный файл — без YARA).

    Отзыв — свойство сертификата, а не файла: проверяем его один раз на отпечаток, а не на
    каждый файл (проверка с отзывом стоит как сама YARA, без связи — до 15 с на файл).
    Отозванный сертификат не запоминается: такой файл всегда идёт обычным путём."""
    if info.status != VALID:
        return info
    if path.suffix.lower() in (".sys", ".drv"):
        return check_revocation(path, info)  # политика драйвера зависит от конкретного файла
    now = time.time()
    if info.cert:
        with _cert_lock:
            seen = _cert_checked.get(info.cert)
        if seen and now - seen[0] < (CERT_OK_SECONDS if seen[1] == REV_OK
                                     else CERT_UNKNOWN_SECONDS):
            return replace(info, revocation=seen[1])
    checked = check_revocation(path, info)
    if info.cert and checked.status == VALID:
        with _cert_lock:
            if len(_cert_checked) >= 4096:
                _cert_checked.clear()
            _cert_checked[info.cert] = (now, checked.revocation or REV_UNKNOWN)
    return checked


_rev_lock = threading.Lock()
_rev_cache: dict[tuple, tuple[float, str, bool | None]] = {}
_rev_slots = threading.BoundedSemaphore(4)  # зависшие сетевые вызовы не размножают потоки
_images: dict[tuple, tuple[float, bool]] = {}
_pending: set[tuple] = set()


def verified_image(path: Path) -> bool:
    """Короткий кэш для часто проверяемых процессов и соседних библиотек."""
    try:
        st = path.stat()
    except OSError:
        return False
    key = (os.path.normcase(str(path)), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    now = time.monotonic()
    with _rev_lock:
        cached = _images.get(key)
        if cached and now - cached[0] < CERT_UNKNOWN_SECONDS:
            return cached[1]
    info = trusted_fast(path, inspect_signature(path))
    valid = info.status == VALID and info.revocation == REV_OK and info.driver_policy is not False
    with _rev_lock:
        if len(_images) >= 4096:
            _images.clear()
        _images[key] = (now, valid)
    return valid


def _driver_code(path: Path, source: str | None) -> int | None:
    if source == "catalog":
        found = _catalog_lookup(path, driver=True)
        return None if found is None else found[0]
    return _verify_embedded(path, driver=True)


def _revocation_code(path: Path, source: str | None) -> int | None:
    if source == "catalog":
        found = _catalog_lookup(path, online=True)
        return None if found is None else found[0]
    return _verify_embedded(path, online=True)


def guard_signed(path: Path) -> bool:
    """В обработчике системных событий не ждём сети. Пока нет ответа,
    сам тайм-аут не даёт разрешения приостанавливать подписанный процесс."""
    return check_revocation(path, inspect_signature(path), timeout=0).status == VALID


def _remember_revocation(key, result, driver):
    with _rev_lock:
        if result == REV_OK and _rev_cache.get(key, (0, None))[1] == REV_REVOKED:
            return REV_REVOKED, None
        if len(_rev_cache) >= 8192:
            _rev_cache.clear()
        _rev_cache[key] = (time.time(), result, driver)
        if result == REV_REVOKED:
            _images.clear()
            cert = key[-2]
            if cert:
                # Не оставляем в кэше прежние положительные ответы для других файлов.
                for other in list(_rev_cache):
                    if other[-2] == cert and _rev_cache[other][1] == REV_OK:
                        del _rev_cache[other]
                with _cert_lock:
                    _cert_checked.pop(cert, None)
        return result, driver


def check_revocation(path: Path, info: SignatureInfo | None = None,
                     timeout: float = REVOCATION_TIMEOUT) -> SignatureInfo:
    """Проверяет, не отозван ли сертификат подписи (нужен интернет).
    Имеет смысл только для действительной подписи; остальное возвращается как есть.
    Нет ответа за timeout секунд или сервер недоступен — revocation = unknown, статус
    подписи не меняется: «не удалось проверить» не значит «отозван»."""
    info = info or inspect_signature(path)
    if info.status != VALID or sys.platform != "win32":
        return info
    try:
        st = path.stat()
    except OSError:
        return SignatureInfo(VALID, info.publisher, info.source, REV_UNKNOWN, info.cert)
    key = (os.path.normcase(str(path)), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns,
           info.cert, info.source)
    with _rev_lock:
        cached = _rev_cache.get(key)
    if cached and (cached[1] == REV_REVOKED or time.time() - cached[0] < REVOCATION_CACHE):
        result, driver = cached[1:]
    else:
        box = []
        if timeout == 0:
            with _rev_lock:
                if key in _pending:
                    return replace(info, revocation=REV_UNKNOWN, driver_policy=None)
                _pending.add(key)

        def finish():
            if timeout == 0:
                with _rev_lock:
                    _pending.discard(key)

        def verify():
            try:
                code = _revocation_code(path, info.source)
                driver = None
                if code == 0 and path.suffix.lower() in (".sys", ".drv"):
                    driver_code = _driver_code(path, info.source)
                    if driver_code in REVOKED_CODES:
                        code = driver_code
                    driver = driver_code == 0
                if code == 0 or code in REVOKED_CODES:
                    verdict = REV_OK if code == 0 else REV_REVOKED
                    box.append(_remember_revocation(key, verdict, driver))
            except (OSError, ValueError, ctypes.ArgumentError):
                pass
            finally:
                finish()
                _rev_slots.release()

        # WinVerifyTrust нельзя прервать: ждём ответ в отдельном потоке не дольше timeout
        deadline = time.monotonic() + timeout
        if _rev_slots.acquire(timeout=timeout):
            worker = threading.Thread(target=verify, daemon=True)
            try:
                worker.start()
            except RuntimeError:
                finish()
                _rev_slots.release()
            else:
                worker.join(max(0, deadline - time.monotonic()))
        else:
            finish()
        result, driver = box[0] if box else (REV_UNKNOWN, None)
    if result == REV_REVOKED:
        return replace(info, status=REVOKED, revocation=REV_REVOKED, driver_policy=None)
    return replace(info, revocation=result, driver_policy=driver)


def verify_signature(path: Path) -> str:
    return inspect_signature(path).status


if __name__ == "__main__":
    # python -m scanner.signature путь1 путь2 ...
    for arg in sys.argv[1:]:
        info = check_revocation(Path(arg))
        print(f"{arg}\n  {info.status}  издатель: {info.publisher}  источник: {info.source}"
              f"  отзыв: {info.revocation}")
