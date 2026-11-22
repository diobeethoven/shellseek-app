"""
Signed authorization decision.

Setiap ALLOW membawa tanda tangan HMAC-SHA256 yang mengikat:
request_id, tool, action, target, parameters, policy_version, dan masa berlaku.

- Secret terpisah dari API_SECRET (SIGNING_SECRET).
- Kanonikalisasi tanpa ambiguitas: setiap field dikodekan "panjang:isi".
- Fail-closed: gagal menandatangani -> exception terkontrol (pemanggil menurunkan
  ke DENY); verifikasi tidak pernah melempar exception dan mengembalikan False.
"""

import hashlib
import hmac
import json
import time
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.core.config import get_settings

ALGORITHM = "HMAC-SHA256"
VERSION = "v1"
CLOCK_SKEW_SECONDS = 5


class SigningError(Exception):
    """Tanda tangan tidak dapat dibuat."""


class AuthorizationToken(BaseModel):
    model_config = ConfigDict(extra="forbid")

    issued_at: int
    expires_at: int
    algorithm: str = ALGORITHM
    signature: str


def _field(value: str) -> str:
    return f"{len(value)}:{value}"


def canonical_string(
    request_id: str,
    tool: str,
    action: str,
    target: str,
    parameters: list[str],
    policy_version: str,
    issued_at: int,
    expires_at: int,
) -> str:
    params_json = json.dumps(list(parameters), ensure_ascii=True, separators=(",", ":"))
    parts = [
        VERSION,
        request_id,
        tool,
        action,
        target,
        params_json,
        policy_version,
        str(issued_at),
        str(expires_at),
    ]
    return "|".join(_field(p) for p in parts)


def _sign(message: str, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def create_authorization(
    request_id: str,
    tool: str,
    action: str,
    target: str,
    parameters: list[str],
    policy_version: str,
    now: int | None = None,
    ttl_seconds: int | None = None,
    secret: str | None = None,
) -> AuthorizationToken:
    """Membuat otorisasi bertanda tangan. Gagal -> SigningError."""
    try:
        settings = get_settings() if (secret is None or ttl_seconds is None) else None
        key = secret if secret is not None else settings.signing_secret.get_secret_value()
        ttl = ttl_seconds if ttl_seconds is not None else settings.auth_ttl_seconds
        if not key or ttl <= 0:
            raise ValueError("konfigurasi tanda tangan tidak valid")
        issued = int(time.time()) if now is None else int(now)
        expires = issued + int(ttl)
        message = canonical_string(
            request_id, tool, action, target, parameters, policy_version, issued, expires
        )
        return AuthorizationToken(
            issued_at=issued, expires_at=expires, signature=_sign(message, key)
        )
    except Exception as exc:
        raise SigningError("gagal membuat otorisasi") from exc


def verify_authorization(
    token: Any,
    request_id: str,
    tool: str,
    action: str,
    target: str,
    parameters: list[str],
    policy_version: str,
    now: int | None = None,
    secret: str | None = None,
) -> bool:
    """Memverifikasi tanda tangan, kecocokan field, dan masa berlaku. Tidak pernah melempar."""
    try:
        if isinstance(token, dict):
            token = AuthorizationToken.model_validate(token)
        if not isinstance(token, AuthorizationToken) or token.algorithm != ALGORITHM:
            return False
        key = secret if secret is not None else get_settings().signing_secret.get_secret_value()
        if not key:
            return False

        current = int(time.time()) if now is None else int(now)
        if token.expires_at <= token.issued_at:
            return False
        if current >= token.expires_at:
            return False
        if token.issued_at > current + CLOCK_SKEW_SECONDS:
            return False

        message = canonical_string(
            request_id, tool, action, target, parameters, policy_version,
            token.issued_at, token.expires_at,
        )
        expected = _sign(message, key)
        return hmac.compare_digest(expected.encode("ascii"), token.signature.encode("ascii", "replace"))
    except Exception:
        return False
