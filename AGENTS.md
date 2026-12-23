# AGENTS.md

`pqc-scan` is one static Go binary: TLS probe for a domain, static scan for a repo. No third-party modules. Module `github.com/zkalinin41-png/pqc-scan`. Go version is in `go.mod` (1.26).

## Load this first

After a compaction, read only this file and the head of `docs/agent-memory/WORKLOG.md`. Open `DECISIONS.md`, the archive, or source only when the task needs them.

Memory budget:

- This file stays about 100 lines or less.
- `WORKLOG.md` is the last 3 to 5 milestones, about 60 lines or less. Brief diffs only, at milestones.
- Move older work-log entries to `docs/agent-memory/archive/`. That directory is never auto-loaded.
- `DECISIONS.md` is short ADR notes. Add one only when a choice would be relitigated.
- Never put logs, transcripts, or code in these files. No secrets.

Update the work log and, if a decision changed, `DECISIONS.md` at a milestone and before ending a turn.

## Architecture

`main.go` parses flags, expands stdin, scans with a concurrency limit, applies `--baseline`, renders, and exits 0 (ok), 1 (usage or an unscanned target), or 2 (`--fail-on`).

| Package | Role |
|---|---|
| `internal/tlsprobe` | Parse host/port. Browser-like handshake, then one TLS 1.3 handshake per RFC 10024 group, plus TLS 1.0/1.1. `simplifyErr` sets `error_kind`. `Analyze` emits checks and findings, including `cert-chrome-p256-ca`. |
| `internal/sshprobe` | Parse `ssh://host[:port]` (or `--ssh`, default `:22`). Raw TCP RFC 4253 banner + `SSH_MSG_KEXINIT` parser (no auth, no deps). Checks ML-KEM/`sntrup761` PQ KEX, SHA-1 KEX, and `ssh-dss`/classical host keys. |
| `internal/repo` | Walk. Skip junk dirs and files over 2 MiB. Rules in `rules.go`, manifests in `deps.go`, PEM in `pem.go`. A NUL in the first 8000 bytes marks a file binary. An unreadable root is an error; one locked subdirectory is skipped. |
| `internal/plan` | Group by `FixKey`. Real code before tests. Then severity, then threat. |
| `internal/model` | Score and grade. Non-test critical caps at 39. A fixture private key caps at 89. No hybrid key exchange caps a domain at 59. |
| `internal/report` | `text`, `json`, `sarif` 2.1.0, `md`, `cbom` (CycloneDX 1.6). |
| `internal/ui` | Colour. `NO_COLOR`, `--no-color`, `--ascii`. |

A `github.com/org/repo` target is a shallow clone (`GIT_TERMINAL_PROMPT=0`). `explainClone` separates missing git, DNS, network, auth, and not-found. GitHub and GitLab say "not found" for a private repo.

## Conventions

- `gofmt` and `go vet`. No new dependencies (`CONTRIBUTING.md`).
- A new rule is one regex in `rules.go`, a sample line, and an ID in `TestSampleFindsExpectedRules`.
- Library version claims need a primary source. Do not invent dates or policy.
- Test findings do not trip `--fail-on` unless `--include-tests`.
- Windows: "actively refused" is `refused`; a handshake abort (`wsarecv`) is `tls`.
- No emoji in the README or text/Markdown reports.
- CI SARIF skips `internal/repo/testdata/**` and `**/*_test.go`.

## Commands

```sh
go test ./...                              # setup; Go 1.26+, no other deps
go test -race ./...                        # CI test
test -z "$(gofmt -l .)" && go vet ./...    # lint; no separate typecheck
go build ./...                             # compile / typecheck
go run . internal/repo/testdata/sample     # demo, no network, no credentials
go run . cloudflare.com                    # live TLS demo
```

Release: tag `vX.Y.Z` or run the Release workflow. `.github/workflows/release.yml` and `.goreleaser.yaml` publish archives and `ghcr.io/zkalinin41-png/pqc-scan`. `install.sh` checks SHA-256. CI is `.github/workflows/ci.yml` (gofmt on Linux, vet, race tests on three OS, live probes, SARIF).
