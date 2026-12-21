"""HTTPS-приёмник StretchBIT. Без перенаправлений, прокси окружения и общих ключей."""
import http.client
import json
import re
import secrets
import ssl
from urllib.parse import urlsplit

from diag.support import REPORTS_URL

SCOPES = {"essential": "essential", "extra": "extra", "vpn": "extra+vpn", "crash": "crash"}
LIFETIME = 30 * 86400


class DeliveryError(Exception):
    def __init__(self, status=0, retry_after=0):
        super().__init__(status)
        self.status = status
        self.retry_after = retry_after


def _post(payload: bytes, content_type: str, token=""):
    target = urlsplit(REPORTS_URL)
    if (not target.hostname or target.scheme != "https" or target.netloc != target.hostname
            or target.path != "/api/v1/reports/" or target.query or target.fragment):
        raise DeliveryError()
    headers = {"Content-Type": content_type, "Accept": "application/json"}
    if token:
        if not re.fullmatch("[a-f0-9]{64}", token):
            raise DeliveryError(401)
        headers["X-StretchBIT-Key"] = token
    connection = http.client.HTTPSConnection(target.hostname, timeout=12, context=ssl.create_default_context())
    try:
        connection.request("POST", target.path, payload, headers)
        response = connection.getresponse()
        if response.status == 204:
            return 204, {}
        if response.status not in (200, 201):
            delay = response.getheader("Retry-After", "")
            raise DeliveryError(response.status, min(int(delay), 86400) if re.fullmatch("[0-9]{1,8}", delay) else 0)
        raw = response.read(4097)
        if len(raw) > 4096 or response.headers.get_content_type() != "application/json":
            raise DeliveryError()
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise DeliveryError()
        return response.status, result
    except (OSError, http.client.HTTPException, ValueError, RecursionError) as exc:
        raise DeliveryError() from exc
    finally:
        connection.close()


def register() -> str:
    status, result = _post(b"action=register", "application/x-www-form-urlencoded")
    key = result.get("token")
    if (status != 201 or not isinstance(key, str) or not re.fullmatch("[a-f0-9]{64}", key)
            or result.get("expires_in") != LIFETIME):
        raise DeliveryError()
    return key


def revoke(token: str):
    status, _ = _post(b"action=revoke", "application/x-www-form-urlencoded", token)
    if status != 204:
        raise DeliveryError()


def upload(token: str, kind: str, data: bytes) -> bool:
    """True для нового отчёта, False только для подтверждённого дубликата."""
    if not token or not 0 < len(data) <= 8 * 2**20:
        raise DeliveryError(413)
    boundary = secrets.token_hex(24)
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="scope"\r\n\r\n'
            f'{SCOPES[kind]}\r\n--{boundary}\r\n'
            'Content-Disposition: form-data; name="report"; filename="report.zip"\r\n'
            'Content-Type: application/zip\r\n\r\n').encode() + data + f"\r\n--{boundary}--\r\n".encode()
    status, result = _post(body, f"multipart/form-data; boundary={boundary}", token)
    if result.get("accepted") is not True or result.get("duplicate") is not (status == 200):
        raise DeliveryError()
    return status == 201
