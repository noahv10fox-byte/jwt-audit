"""Tests for jwt-audit decoding, findings and CLI output."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from jwt_audit import __version__
from jwt_audit.cli import main
from jwt_audit.core import (
    DEFAULT_SECRETS,
    TokenError,
    decode_token,
    find_weak_secret,
    inspect_token,
    load_secrets,
    privileged_claims,
)

NOW = 1_700_000_000


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_token(
    header: dict[str, Any],
    payload: dict[str, Any],
    secret: str | None = "secret",
    alg: str = "HS256",
) -> str:
    head = b64(json.dumps(header).encode())
    body = b64(json.dumps(payload).encode())
    signing_input = f"{head}.{body}".encode()
    if secret is None:
        sig = ""
    else:
        digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
        sig = b64(hmac.new(secret.encode(), signing_input, digest).digest())
    return f"{head}.{body}.{sig}"


def clean_payload() -> dict[str, Any]:
    return {"sub": "alice", "role": "viewer", "iat": NOW, "exp": NOW + 3600}


def codes(report: Any) -> list[str]:
    return [finding.code for finding in report.findings]


def test_alg_none_is_critical() -> None:
    token = make_token({"alg": "none", "typ": "JWT"}, clean_payload(), secret=None)
    report = inspect_token(token, now=NOW)
    assert codes(report) == ["alg_none"]
    assert report.findings[0].severity == "critical"
    assert report.blocking is True
    assert report.alg == "none"


def test_missing_alg_is_critical() -> None:
    token = make_token({"typ": "JWT"}, clean_payload())
    report = inspect_token(token, now=NOW)
    assert codes(report) == ["alg_missing"]
    assert report.alg is None
    assert report.findings[0].severity == "critical"


def test_weak_secret_found_in_default_list() -> None:
    token = make_token({"alg": "HS256", "kid": "k1"}, clean_payload(), secret="secret")
    report = inspect_token(token, now=NOW)
    assert codes(report) == ["weak_secret"]
    assert report.weak_secret == "secret"
    assert report.findings[0].severity == "critical"
    assert report.kid == "k1"
    assert report.blocking is True


@pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512"])
def test_weak_secret_works_for_all_hmac_algorithms(alg: str) -> None:
    token = make_token({"alg": alg}, clean_payload(), secret="qwerty", alg=alg)
    report = inspect_token(token, now=NOW)
    assert report.weak_secret == "qwerty"
    assert "weak_secret" in codes(report)


def test_strong_secret_has_no_weak_secret_finding() -> None:
    token = make_token({"alg": "HS256"}, clean_payload(), secret="x" * 40)
    report = inspect_token(token, now=NOW)
    assert report.findings == ()
    assert report.weak_secret is None
    assert report.blocking is False


def test_custom_secret_list() -> None:
    token = make_token({"alg": "HS256"}, clean_payload(), secret="company-2024")
    assert inspect_token(token, now=NOW, secrets=["company-2024"]).weak_secret == "company-2024"
    assert inspect_token(token, now=NOW, secrets=["other"]).weak_secret is None
    assert find_weak_secret(token, "RS256", b"sig", ["x"]) is None
    assert find_weak_secret(token, "HS256", b"", ["secret"]) is None


def test_empty_signature_on_hmac_token() -> None:
    token = make_token({"alg": "HS256"}, clean_payload(), secret=None)
    report = inspect_token(token, now=NOW)
    assert codes(report) == ["missing_signature"]
    assert report.findings[0].severity == "high"


def test_missing_exp_is_medium() -> None:
    token = make_token({"alg": "HS256"}, {"sub": "alice"}, secret="x" * 40)
    report = inspect_token(token, now=NOW)
    assert codes(report) == ["missing_exp"]
    assert report.findings[0].severity == "medium"
    assert report.blocking is False


def test_expired_token_is_high() -> None:
    payload = clean_payload()
    payload["exp"] = NOW - 1
    token = make_token({"alg": "HS256"}, payload, secret="x" * 40)
    report = inspect_token(token, now=NOW)
    assert codes(report) == ["expired"]
    assert report.findings[0].severity == "high"
    assert "1699999999" in report.findings[0].message


def test_invalid_exp_is_high() -> None:
    payload = {"sub": "alice", "exp": "tomorrow"}
    token = make_token({"alg": "HS256"}, payload, secret="x" * 40)
    report = inspect_token(token, now=NOW)
    assert codes(report) == ["invalid_exp"]
    assert report.findings[0].severity == "high"


def test_long_lifetime_is_low_and_respects_max_lifetime() -> None:
    payload = {"sub": "alice", "iat": NOW, "exp": NOW + 40 * 86400}
    token = make_token({"alg": "HS256"}, payload, secret="x" * 40)
    report = inspect_token(token, now=NOW)
    assert codes(report) == ["long_lifetime"]
    assert report.findings[0].severity == "low"
    assert "3456000 seconds" in report.findings[0].message
    custom = inspect_token(token, now=NOW, max_lifetime=60 * 86400)
    assert custom.findings == ()


def test_not_yet_valid_token() -> None:
    payload = clean_payload()
    payload["nbf"] = NOW + 300
    token = make_token({"alg": "HS256"}, payload, secret="x" * 40)
    report = inspect_token(token, now=NOW)
    assert codes(report) == ["not_yet_valid"]
    assert report.findings[0].severity == "medium"


@pytest.mark.parametrize("key", ["jku", "x5u"])
def test_remote_key_url_header(key: str) -> None:
    token = make_token({"alg": "RS256", key: "https://attacker.example/jwks.json"}, clean_payload())
    report = inspect_token(token, now=NOW)
    assert codes(report) == ["untrusted_key_url"]
    assert report.findings[0].severity == "high"
    assert "attacker.example" in report.findings[0].message


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({"admin": True}, ("admin",)),
        ({"is_admin": "true"}, ("is_admin",)),
        ({"role": "Admin"}, ("role",)),
        ({"roles": ["viewer", "root"]}, ("roles",)),
        ({"groups": {"Domain Admins": True, "Users": True}}, ("groups",)),
        ({"role": "viewer"}, ()),
        ({"admin": False}, ()),
        ({"roles": "editor"}, ()),
    ],
)
def test_privileged_claims(payload: dict[str, Any], expected: tuple[str, ...]) -> None:
    assert privileged_claims(payload) == expected


def test_privileged_claim_finding() -> None:
    payload = clean_payload()
    payload["admin"] = True
    token = make_token({"alg": "HS256"}, payload, secret="x" * 40)
    report = inspect_token(token, now=NOW)
    assert codes(report) == ["privileged_claim"]
    assert report.findings[0].severity == "medium"
    assert "admin" in report.findings[0].message


def test_full_findings_are_sorted_by_severity() -> None:
    payload = {"role": "admin", "iat": NOW, "exp": NOW - 10}
    token = make_token(
        {"alg": "HS256", "jku": "https://keys.example/jwks"}, payload, secret="secret"
    )
    report = inspect_token(token, now=NOW)
    assert codes(report) == [
        "weak_secret",
        "expired",
        "untrusted_key_url",
        "privileged_claim",
    ]
    assert [finding.severity for finding in report.findings] == [
        "critical",
        "high",
        "high",
        "medium",
    ]


@pytest.mark.parametrize(
    ("token", "message"),
    [
        ("abc", "three dot separated segments"),
        ("a.b.c.d", "three dot separated segments"),
        ("!!!.e30.", "header is not valid base64url"),
        ("e30.!!!.", "payload is not valid base64url"),
        (f"{b64(b'[]')}.e30.", "header must be a JSON object"),
        (f"{b64(b'not json')}.e30.", "header is not valid JSON"),
        (f"{b64(b'{}')}.e30.!!!", "signature is not valid base64url"),
        (".e30.", "header is empty"),
    ],
)
def test_decode_errors(token: str, message: str) -> None:
    with pytest.raises(TokenError, match=message):
        decode_token(token)


def test_decode_token_returns_parts() -> None:
    token = make_token({"alg": "HS256", "kid": "k"}, {"sub": "alice"})
    header, payload, signature = decode_token(token)
    assert header == {"alg": "HS256", "kid": "k"}
    assert payload == {"sub": "alice"}
    assert len(signature) == 32


def test_load_secrets_skips_comments_and_blanks(tmp_path: Path) -> None:
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("# candidates\n\nfirst\n  second  \n", encoding="utf-8")
    assert load_secrets(str(wordlist)) == ("first", "second")


def test_load_secrets_errors(tmp_path: Path) -> None:
    empty = tmp_path / "empty.txt"
    empty.write_text("# only a comment\n", encoding="utf-8")
    with pytest.raises(ValueError, match="has no secrets"):
        load_secrets(str(empty))
    bad = tmp_path / "bad.txt"
    bad.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(ValueError, match="not valid UTF-8"):
        load_secrets(str(bad))


def test_cli_text_output_and_exit_one(capsys: pytest.CaptureFixture[str]) -> None:
    payload = {"role": "admin", "iat": NOW - 10, "exp": NOW - 1}
    token = make_token({"alg": "HS256", "kid": "demo"}, payload, secret="secret")
    assert main([token]) == 1
    out = capsys.readouterr().out
    assert "Token 1 (alg HS256, kid demo): 3 finding(s)" in out
    assert "[critical] weak_secret: HMAC signature matches weak secret 'secret'" in out
    assert "[high] expired: token expired at 1699999999" in out
    assert "[medium] privileged_claim: token grants privileged claim(s): role" in out
    assert "Summary: 1 critical, 1 high, 1 medium, 0 low - 3 finding(s)" in out


def test_cli_json_output_schema(capsys: pytest.CaptureFixture[str]) -> None:
    token = make_token({"alg": "none"}, {"sub": "alice", "exp": 2_000_003_600}, secret=None)
    assert main([token, "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert payload["tokens"][0]["alg"] == "none"
    assert payload["tokens"][0]["blocking"] is True
    assert payload["tokens"][0]["findings"][0]["code"] == "alg_none"
    assert payload["summary"] == {
        "critical": 1,
        "high": 0,
        "medium": 0,
        "low": 0,
        "total": 1,
    }


def test_cli_clean_token_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    payload = {"sub": "alice", "iat": 2_000_000_000, "exp": 2_000_003_600}
    token = make_token({"alg": "HS256"}, payload, secret="x" * 40)
    assert main([token]) == 0
    assert "no findings" in capsys.readouterr().out
    assert main([token, "--format", "json"]) == 0
    payload_out = json.loads(capsys.readouterr().out)
    assert payload_out["summary"]["total"] == 0


def test_cli_file_wordlist_and_max_lifetime(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    token = make_token({"alg": "HS256"}, {"sub": "alice"}, secret="company-2024")
    tokens_file = tmp_path / "tokens.txt"
    tokens_file.write_text(f"# one token\n\n{token}\n", encoding="utf-8")
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("other\ncompany-2024\n", encoding="utf-8")
    assert main(["--file", str(tokens_file), "--wordlist", str(wordlist)]) == 1
    out = capsys.readouterr().out
    assert "weak_secret" in out
    assert "missing_exp" in out
    assert main(["--file", str(tokens_file)]) == 0
    assert "weak_secret" not in capsys.readouterr().out


def test_cli_invalid_token_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["not-a-jwt"]) == 2
    err = capsys.readouterr().err
    assert "token 1: invalid token" in err
    assert "three dot separated segments" in err


def test_cli_mixed_valid_and_invalid_tokens(capsys: pytest.CaptureFixture[str]) -> None:
    token = make_token({"alg": "none"}, {"sub": "alice"}, secret=None)
    assert main([token, "bad"]) == 2
    captured = capsys.readouterr()
    assert "alg_none" in captured.out
    assert "token 2: invalid token" in captured.err


def test_cli_argument_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 2
    assert "provide at least one token or --file" in capsys.readouterr().err
    assert main(["--file", str(tmp_path / "missing.txt")]) == 2
    assert "error:" in capsys.readouterr().err
    token = make_token({"alg": "none"}, {"sub": "alice"}, secret=None)
    assert main([token, "--max-lifetime", "0"]) == 2
    assert "--max-lifetime must be 1 or more" in capsys.readouterr().err
    empty = tmp_path / "empty.txt"
    empty.write_text("", encoding="utf-8")
    assert main([token, "--file", str(empty)]) == 1
    capsys.readouterr()
    empty_words = tmp_path / "empty_words.txt"
    empty_words.write_text("\n", encoding="utf-8")
    assert main([token, "--wordlist", str(empty_words)]) == 2
    assert "has no secrets" in capsys.readouterr().err


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ == "0.1.0"
    assert "jwt-audit 0.1.0" in capsys.readouterr().out


def test_module_entry_point() -> None:
    root = Path(__file__).resolve().parent.parent
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    completed = subprocess.run(
        [sys.executable, "-m", "jwt_audit", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert completed.returncode == 0
    assert "jwt-audit 0.1.0" in completed.stdout


def test_default_secrets_are_loaded() -> None:
    assert "secret" in DEFAULT_SECRETS
    assert len(DEFAULT_SECRETS) >= 5
