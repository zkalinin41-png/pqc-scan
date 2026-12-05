# Changelog

## Unreleased

- Clone failures now say which of DNS, the network, authentication, or a missing repository (a bad URL, or a private repo that answers "not found") went wrong, and what to do. A missing `git` binary is its own error.
- Domain probes distinguish DNS failure, DNS timeout, connection timeout, connection refused, an IPv6 address with no route, an invalid port, and a TLS handshake that did not complete. `error_kind` is set on the JSON target.
- Certificate chains that include an ECDSA P-256 CA key are flagged. From 15 March 2027, Chrome 164+ rejects chains to a Chrome Root Store root that include such a CA. Leaf P-256 keys are not flagged for that policy. Sources: the Chrome Root Program notice and the Chrome Security blog, both 3 Dec 2026.
- Removed emoji from the README and from text and Markdown reports.
- A Windows "actively refused" connect error is reported as a refused connection, and a connection aborted during the handshake is reported as TLS, not a generic network failure. The repository's own SARIF upload skips `*_test.go`, which intentionally contains the patterns the scanner detects.

## v0.2.0 (2026-12-04)

Accuracy and CI fixes from an external code review.

- New: `--format cbom` (CycloneDX 1.6 cryptography bill of materials), `--baseline` to only fail on new findings
  (line-insensitive matching; also an Action input), `--include-tests`, `-j/--concurrency`, gitignore-style `**` excludes.
- Fixed a data race that could drop dependency findings when several repos were scanned at once.
- Scoring: a critical finding outside tests now always grades F; a committed fixture key caps the score at 89.
- The plan ranks real code above test fixtures, and a step's severity comes from real code when there is any.
- Fewer false positives: comments are skipped, `EVP_PKEY_derive` (also used for HKDF) is no longer flagged as ECDH,
  ECDH in a package that also uses ML-KEM is treated as the classical half of a hybrid (low).
- `go` directive below 1.24: high only for modules that build TLS/HTTP binaries (GODEBUG defaults keep hybrid TLS off);
  libraries and `//go:build ignore` generators get a low note. Go's CurvePreferences order is ignored, and the fix text now says so.
- Legacy TLS 1.0/1.1 are only reported when the server actually negotiates them.
- SARIF always has `results`/`rules` arrays; test findings are `note` level; baselined findings are `unchanged`.
- Missing local paths and `.git` URLs that don't exist exit 1 with a clear error instead of a clean report.
- `install.sh` no longer needs sudo and picks a bin directory that is on your PATH.

## v0.1.0 (2026-12-03)

First release.

- Domain mode: browser-like TLS handshake plus one probe per RFC 10024 hybrid group
  (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), TLS 1.3 / legacy version checks, certificate details.
- Repo mode: quantum-vulnerable crypto in Go, Python, JS/TS, Java/Kotlin, C#, Rust, C/C++, Ruby, PHP and Swift;
  TLS/SSH configs that disable PQ; committed keys and certificates; dependency and runtime versions; container base images.
- Prioritized "fix this first" plan, readiness scores and grades.
- Output as terminal text, JSON, SARIF 2.1.0 and Markdown; `--fail-on` for CI.
- GitHub Action, install script, Docker image, release binaries for Linux, macOS, Windows and FreeBSD.
