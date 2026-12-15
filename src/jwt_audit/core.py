"""Decode JWT tokens and report risk findings without contacting a network."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
HMAC_ALGORITHMS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}
DEFAULT_SECRETS: tuple[str, ...] = (
    "secret",
    "password",
    "123456",
    "qwerty",
    "admin",
    "jwt",
    "changeme",
    "secretkey",
    "supersecret",
    "your-256-bit-secret",
)
PRIVILEGED_FLAG_CLAIMS = ("admin", "is_admin", "superuser", "root")
PRIVILEGED_ROLE_CLAIMS = ("role", "roles", "groups", "group")
PRIVILEGED_VALUES = {
    "admin",
    "administrator",
    "root",
    "superuser",
    "domain admins",
    "domain_admin",
    "*",
}
DEFAULT_MAX_LIFETIME = 30 * 24 * 60 * 60


class TokenError(ValueError):
    """The token cannot be decoded or is not a JWT."""


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "severity": self.severity, "message": self.message}


@dataclass(frozen=True)
class TokenReport:
    index: int
    alg: str | None
    kid: str | None
    findings: tuple[Finding, ...]
    weak_secret: str | None = None

    @property
    def blocking(self) -> bool:
        return any(finding.severity in ("critical", "high") for finding in self.findings)

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "alg": self.alg,
            "kid": self.kid,
            "weak_secret": self.weak_secret,
            "blocking": self.blocking,
            "findings": [finding.to_dict() for finding in self.findings],
        }


def _b64url_decode(segment: str, label: str) -> bytes:
    if not segment:
        raise TokenError(f"{label} is empty")
    try:
        raw = segment.encode("ascii")
        padded = raw + b"=" * (-len(raw) % 4)
        return base64.b64decode(padded, altchars=b"-_", validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise TokenError(f"{label} is not valid base64url") from exc


def _decode_json_object(segment: str, label: str) -> dict[str, Any]:
    data = _b64url_decode(segment, label)
    try:
        value = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise TokenError(f"{label} is not valid JSON") from exc
    if not isinstance(value, dict):
        raise TokenError(f"{label} must be a JSON object")
    return value


def decode_token(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes]:
    """Return (header, payload, signature) without verifying the signature."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise TokenError("a JWT must have three dot separated segments")
    header = _decode_json_object(parts[0], "header")
    payload = _decode_json_object(parts[1], "payload")
    signature = b"" if parts[2] == "" else _b64url_decode(parts[2], "signature")
    return header, payload, signature


def privileged_claims(payload: dict[str, Any]) -> tuple[str, ...]:
    """Names of claims that look privileged."""
    hits: list[str] = []
    for name in PRIVILEGED_FLAG_CLAIMS:
        value = payload.get(name)
        if (
            value is True
            or isinstance(value, str)
            and value.strip().lower() in {"true", "1", "yes"}
        ):
            hits.append(name)
    for name in PRIVILEGED_ROLE_CLAIMS:
        value = payload.get(name)
        candidates: list[str] = []
        if isinstance(value, str):
            candidates = [value]
        elif isinstance(value, list):
            candidates = [item for item in value if isinstance(item, str)]
        elif isinstance(value, dict):
            candidates = [str(key) for key, flag in value.items() if flag]
        if any(item.strip().lower() in PRIVILEGED_VALUES for item in candidates):
            hits.append(name)
    return tuple(hits)


def find_weak_secret(
    token: str, alg: str, signature: bytes, secrets: tuple[str, ...] | list[str]
) -> str | None:
    """Return the first secret whose HMAC matches the signature, if any."""
    digest = HMAC_ALGORITHMS.get(alg)
    if digest is None or not signature or not secrets:
        return None
    parts = token.strip().split(".")
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    for secret in secrets:
        candidate = hmac.new(secret.encode(), signing_input, digest).digest()
        if hmac.compare_digest(candidate, signature):
            return secret
    return None


def _timestamp(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def inspect_token(
    token: str,
    *,
    index: int = 1,
    secrets: tuple[str, ...] | list[str] = DEFAULT_SECRETS,
    now: float | None = None,
    max_lifetime: int = DEFAULT_MAX_LIFETIME,
) -> TokenReport:
    """Inspect one token and return all findings in severity order."""
    header, payload, signature = decode_token(token)
    now_ts = time.time() if now is None else now
    findings: list[Finding] = []
    alg_raw = header.get("alg")
    alg = alg_raw.strip() if isinstance(alg_raw, str) else None
    kid = header.get("kid") if isinstance(header.get("kid"), str) else None
    if alg is None or not alg:
        findings.append(Finding("alg_missing", "critical", "token header has no alg field"))
    elif alg.lower() == "none":
        findings.append(Finding("alg_none", "critical", "token uses alg none; it is unsigned"))
    for key in ("jku", "x5u"):
        url = header.get(key)
        if isinstance(url, str) and url.strip():
            findings.append(
                Finding(
                    "untrusted_key_url",
                    "high",
                    f"header {key} points to remote key material: {url.strip()}",
                )
            )
    weak_secret: str | None = None
    if alg in HMAC_ALGORITHMS:
        if not signature:
            findings.append(
                Finding("missing_signature", "high", f"{alg} token has an empty signature")
            )
        else:
            weak_secret = find_weak_secret(token, alg, signature, secrets)
            if weak_secret is not None:
                findings.append(
                    Finding(
                        "weak_secret",
                        "critical",
                        f"HMAC signature matches weak secret {weak_secret!r}",
                    )
                )
    raw_exp = payload.get("exp")
    exp = _timestamp(raw_exp)
    if raw_exp is None:
        findings.append(
            Finding("missing_exp", "medium", "payload has no exp claim; token does not expire")
        )
    elif exp is None:
        findings.append(Finding("invalid_exp", "high", "exp claim is not a number"))
    else:
        if exp <= now_ts:
            findings.append(Finding("expired", "high", f"token expired at {int(exp)}"))
        iat = _timestamp(payload.get("iat"))
        if iat is not None and exp - iat > max_lifetime:
            findings.append(
                Finding(
                    "long_lifetime",
                    "low",
                    f"token lifetime is {int(exp - iat)} seconds, above {max_lifetime}",
                )
            )
    nbf = _timestamp(payload.get("nbf"))
    if nbf is not None and nbf > now_ts:
        findings.append(Finding("not_yet_valid", "medium", f"token is not valid before {int(nbf)}"))
    hits = privileged_claims(payload)
    if hits:
        findings.append(
            Finding(
                "privileged_claim",
                "medium",
                "token grants privileged claim(s): " + ", ".join(hits),
            )
        )
    findings.sort(key=lambda finding: (SEVERITY_RANK[finding.severity], finding.code))
    return TokenReport(
        index=index, alg=alg, kid=kid, findings=tuple(findings), weak_secret=weak_secret
    )


def load_secrets(path: str) -> tuple[str, ...]:
    """Read a wordlist of candidate secrets, one per line."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"wordlist {path} is not valid UTF-8") from exc
    secrets = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not secrets:
        raise ValueError(f"wordlist {path} has no secrets")
    return tuple(secrets)
