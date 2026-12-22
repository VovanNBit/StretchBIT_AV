"""HTTPS-приёмник StretchBIT. Без перенаправлений, прокси окружения и общих ключей."""
import http.client
import json
import re
import secrets
import ssl
from urllib.parse import urlencode, urlsplit

from diag import install_key, release

from diag.support import REPORTS_URL

SCOPES = {"essential": "essential", "extra": "extra", "vpn": "extra+vpn", "crash": "crash"}
LIFETIME = 30 * 86400


class DeliveryError(Exception):
    def __init__(self, status=0, retry_after=0):
        super().__init__(status)
        self.status = status
        self.retry_after = retry_after


def _post(payload: bytes, content_type: str, token="", proof=None):
    target = urlsplit(REPORTS_URL)
    if (not target.hostname or target.scheme != "https" or target.netloc != target.hostname
            or target.path != "/api/v1/reports/" or target.query or target.fragment):
        raise DeliveryError()
    headers = {"Content-Type": content_type, "Accept": "application/json"}
    if proof:
        headers.update(proof)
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


FORM = "application/x-www-form-urlencoded"


def _proof(client, action, scope="", data=b""):
    status, result = _post(b"action=challenge", FORM)
    nonce = result.get("nonce")
    if status != 200 or not isinstance(nonce, str) or not re.fullmatch("[a-f0-9]{64}", nonce):
        raise DeliveryError()
    identity = client["identity"]
    token = "" if action == "register" else client["token"]
    message = "\n".join(("StretchBIT proof v2", "POST", "/api/v1/reports/", action, client["release_id"],
                         identity["public"], release.digest(token.encode()), nonce, scope, release.digest(data)))
    signature = install_key.sign(identity, message.encode("ascii"))
    return {"X-StretchBIT-Nonce": nonce, "X-StretchBIT-Proof": signature}


def register(client: dict, passport: dict, allowed) -> str:
    proof = _proof(client, "register")
    if not allowed():
        raise DeliveryError()
    body = urlencode({"action": "register", "public": client["identity"]["public"],
                      "release": passport["release"], "signature": passport["signature"]}).encode()
    status, result = _post(body, FORM, proof=proof)
    key = result.get("token")
    if (status != 201 or not isinstance(key, str) or not re.fullmatch("[a-f0-9]{64}", key)
            or result.get("expires_in") != LIFETIME):
        raise DeliveryError()
    return key


def revoke(client: dict):
    status, _ = _post(b"action=revoke", FORM, client["token"], _proof(client, "revoke"))
    if status != 204:
        raise DeliveryError()


def upload(client: dict, kind: str, data: bytes, allowed) -> bool:
    """True для нового отчёта, False только для подтверждённого дубликата."""
    token = client["token"]
    if not token or not 0 < len(data) <= 8 * 2**20:
        raise DeliveryError(413)
    proof = _proof(client, "upload", SCOPES[kind], data)
    if not allowed():
        raise DeliveryError()
    boundary = secrets.token_hex(24)
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="scope"\r\n\r\n'
            f'{SCOPES[kind]}\r\n--{boundary}\r\n'
            'Content-Disposition: form-data; name="report"; filename="report.zip"\r\n'
            'Content-Type: application/zip\r\n\r\n').encode() + data + f"\r\n--{boundary}--\r\n".encode()
    status, result = _post(body, f"multipart/form-data; boundary={boundary}", token, proof)
    if result.get("accepted") is not True or result.get("duplicate") is not (status == 200):
        raise DeliveryError()
    return status == 201
