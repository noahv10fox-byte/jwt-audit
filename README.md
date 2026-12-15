# jwt-audit

Inspect JWT tokens offline and report risky settings: `alg: none`, weak HMAC
secrets tested against a dictionary, remote key headers, privileged claims and
expiration problems.

It is a defensive analysis tool. It reads tokens from the command line or a
file, never sends network requests and never tries a live service.

## Install

```console
$ python -m pip install -e .
$ jwt-audit --version
jwt-audit 0.1.0
```

Python 3.10 or newer. Runtime uses only the standard library.

## Usage

```console
$ jwt-audit [TOKEN ...] [--file PATH] [--wordlist PATH] [--format text|json]
```

Example with the included token (HMAC secret `secret`, expired, role `admin`):

```console
$ jwt-audit --file examples/sample.jwt
Token 1 (alg HS256, kid demo-1): 3 finding(s)
  [critical] weak_secret: HMAC signature matches weak secret 'secret'
  [high] expired: token expired at 1700003600
  [medium] privileged_claim: token grants privileged claim(s): role

Summary: 1 critical, 1 high, 1 medium, 0 low - 3 finding(s)
```

The command exits with 1 because it found critical or high findings.

Options:

- `--file PATH` reads one token per line; blank lines and lines starting with
  `#` are skipped.
- `--wordlist PATH` tests candidate HMAC secrets from a file, one per line,
  instead of the built-in list.
- `--max-lifetime SECONDS` sets the longest accepted `exp - iat` lifetime
  (default 2592000, 30 days).
- `--format json` prints the same result as JSON with `schema_version` 1.

JSON output shape:

```json
{
  "schema_version": 1,
  "tokens": [
    {
      "index": 1,
      "alg": "HS256",
      "kid": "demo-1",
      "weak_secret": "secret",
      "blocking": true,
      "findings": [
        {"code": "weak_secret", "severity": "critical", "message": "..."}
      ]
    }
  ],
  "summary": {"critical": 1, "high": 1, "medium": 1, "low": 0, "total": 3}
}
```

## Checks

| Code | Severity | What it reports |
| --- | --- | --- |
| `alg_none` | critical | Header says `alg: none`; the token is unsigned. |
| `alg_missing` | critical | Header has no usable `alg` string. |
| `weak_secret` | critical | HMAC signature matches a secret from the dictionary (reported in `weak_secret`). |
| `missing_signature` | high | HS* token has an empty signature segment. |
| `untrusted_key_url` | high | Header has a non-empty `jku` or `x5u` URL. |
| `expired` | high | `exp` is in the past. |
| `invalid_exp` | high | `exp` is not a number. |
| `missing_exp` | medium | Payload has no `exp` claim. |
| `privileged_claim` | medium | `admin`/`is_admin`/`superuser`/`root` is true, or `role`/`roles`/`groups`/`group` contains a privileged value (`admin`, `administrator`, `root`, `superuser`, `domain admins`, `*`). |
| `not_yet_valid` | medium | `nbf` is in the future. |
| `long_lifetime` | low | `exp - iat` is above `--max-lifetime`. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All tokens were inspected and none has a critical or high finding. |
| `1` | At least one token has a critical or high finding. |
| `2` | Bad arguments, unreadable file, empty wordlist, or at least one malformed token. |

When some tokens are malformed, valid tokens are still printed and the exit
code is 2.

## Limits

- Signatures for RS*, ES*, PS* and other asymmetric algorithms are not
  verified. The tool never fetches keys. Only exact `HS256`, `HS384` and
  `HS512` tokens are tested against the dictionary.
- The built-in dictionary has 10 common secrets. Use `--wordlist` for real
  testing; the check is offline and bounded by the size of that file.
- Secret matching is case-sensitive and uses the token string as given.
- The privileged-claim check is a heuristic on claim names and values. Custom
  claims that mean privilege are not detected.
- Timestamps are Unix seconds. There is no clock leeway, and `exp` is read as
  is even when a server might use a different rule.
- Tokens with extra dots or non-object header/payload JSON are rejected as
  malformed.
- JSON output is additive: new keys may appear, existing keys keep their names
  and meaning in `schema_version` 1.

## Development

```console
$ python -m pip install -e ".[dev]"
$ ruff check .
$ ruff format --check .
$ mypy src
$ pytest --cov=jwt_audit --cov-fail-under=85
```

CI runs these checks with Python 3.10, 3.11 and 3.12. The `Release` workflow
checks the tag against `pyproject.toml`, builds the wheel and sdist, and
creates the GitHub release.

## License

MIT. See [LICENSE](LICENSE).
