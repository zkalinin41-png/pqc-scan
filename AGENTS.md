# AGENTS.md

`pqc-scan` is a single static Go binary that checks post-quantum readiness of a domain (TLS) or a repository (static scan). No third-party modules. Module path: `github.com/zkalinin41-png/pqc-scan`. Go version is in `go.mod` (1.26).

## Architecture

`main.go` parses flags, expands stdin targets, scans with bounded concurrency, applies `--baseline`, renders, and sets the exit code (0 ok, 1 usage or a target that could not be scanned, 2 `--fail-on`).

| Package | Role |
|---|---|
| `internal/tlsprobe` | `ParseTarget`, one browser-like handshake, then one TLS 1.3 handshake per RFC 10024 group, plus TLS 1.0/1.1. `simplifyErr` sets `error_kind`. `Analyze` turns a `TLSResult` into checks and findings, including `cert-chrome-p256-ca`. |
| `internal/repo` | Walk, skip junk dirs and files over `MaxFileBytes` (2 MiB). Rules in `rules.go`, manifests in `deps.go`, PEM in `pem.go`. NUL in the first 8000 bytes skips a file as binary. An unreadable root is an error; one locked subdirectory is skipped. |
| `internal/plan` | Groups findings by `FixKey`. Real code ranks above tests. Severity, then threat (`exploitable-today`, `harvest-now-decrypt-later`, `migration-blocker`, `future-forgery`). |
| `internal/model` | Types, score, grade, verdict. Critical outside tests caps at 39. A fixture private key caps at 89. No hybrid key exchange caps a domain at 59. |
| `internal/report` | `text`, `json`, `sarif` (2.1.0), `md`, `cbom` (CycloneDX 1.6). |
| `internal/ui` | Colour and glyphs. `NO_COLOR`, `--no-color`, `--ascii`. |

A `github.com/org/repo` style target is a shallow `git clone` (`GIT_TERMINAL_PROMPT=0`). `explainClone` in `main.go` separates missing git, DNS, network, auth, and not-found (GitHub and GitLab use "not found" for a private repo).

## Conventions

- `gofmt` and `go vet`. Do not add dependencies.
- A new code rule is one regex in `internal/repo/rules.go`, a line in `internal/repo/testdata/sample`, and an ID in `TestSampleFindsExpectedRules`. See `CONTRIBUTING.md`.
- Version claims about libraries need a primary source in the PR. Do not invent dates or policy.
- Findings in tests are marked `Test` and do not trip `--fail-on` unless `--include-tests`.
- Windows dial errors differ: "actively refused" is `refused`; "connection was aborted" / `wsarecv` during a handshake is `tls`.
- No emoji in the README or in text/Markdown reports. Terminal status marks stay in `internal/ui`, with an ASCII fallback.
- The self-scan SARIF excludes `internal/repo/testdata/**` and `**/*_test.go`. Those files contain the patterns on purpose.

## Commands

```sh
go test ./...                         # setup check; Go 1.26+, no other deps
go test -race ./...                   # CI test
test -z "$(gofmt -l .)" && go vet ./...   # lint; there is no separate typecheck
go build ./...                        # compile / typecheck
go run . internal/repo/testdata/sample    # demo, no network and no credentials
go run . cloudflare.com               # live TLS demo
```

Release: tag `vX.Y.Z` or run the Release workflow with that version. `.github/workflows/release.yml` and `.goreleaser.yaml` publish archives and `ghcr.io/zkalinin41-png/pqc-scan`. `install.sh` verifies SHA-256. CI is `.github/workflows/ci.yml` (gofmt on Linux, vet, race tests on three OS, live probes, SARIF).

## Memory

Keep these current at each milestone and before ending a turn:

- `docs/agent-memory/WORKLOG.md` — what changed, why, what is next, open issues
- `docs/agent-memory/DECISIONS.md` — short ADR-style decisions

Stay under about 150 lines each. Link the commit or PR. Do not paste secrets.
