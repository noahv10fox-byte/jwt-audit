# Changelog

## [0.1.0] - 2026-12-15

### Added
- `jwt-audit` command to inspect JWT tokens offline, from arguments or a file.
- Checks for `alg: none` or missing `alg`, weak HMAC secrets (built-in list or
  `--wordlist`), remote key headers (`jku`, `x5u`), expiration (`exp`, `nbf`,
  lifetime), and privileged claims.
- Text and JSON output with `schema_version` 1.
