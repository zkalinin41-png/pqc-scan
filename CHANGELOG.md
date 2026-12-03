# Changelog

## v0.1.0 (2026-12-03)

First release.

- Domain mode: browser-like TLS handshake plus one probe per RFC 10024 hybrid group
  (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), TLS 1.3 / legacy version checks, certificate details.
- Repo mode: quantum-vulnerable crypto in Go, Python, JS/TS, Java/Kotlin, C#, Rust, C/C++, Ruby, PHP and Swift;
  TLS/SSH configs that disable PQ; committed keys and certificates; dependency and runtime versions; container base images.
- Prioritized "fix this first" plan, readiness scores and grades.
- Output as terminal text, JSON, SARIF 2.1.0 and Markdown; `--fail-on` for CI.
- GitHub Action, install script, Docker image, release binaries for Linux, macOS, Windows and FreeBSD.
