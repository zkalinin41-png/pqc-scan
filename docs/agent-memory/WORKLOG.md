# Work log

Newest first. Last 3 to 5 milestones only, about 60 lines. Older entries move to `archive/` (never auto-loaded). Brief diffs at milestones. No logs, no code.

## 2026-12-23 — Live SSH PQC probing (`internal/sshprobe`)

- Added zero-dependency RFC 4253 banner + `SSH_MSG_KEXINIT` prober in `internal/sshprobe` (handles pre-banner lines, coalesced/fragmented packets, and disconnects before auth).
- Routed `ssh://host[:port]` and `--ssh` targets in `main.go` (`Kind: "ssh"`, score capped at 59 without PQ KEX) without changing existing TLS or repo behavior.
- Wired `model.SSHResult` into Text, JSON, SARIF, Markdown, and CycloneDX 1.6 CBOM reports, plus `ssh-weak-kex` / `ssh-host-keys` plan steps and offline loopback tests.
- Added Apache-2.0 (`LICENSE-APACHE`) alongside existing MIT `LICENSE` (dual-licensed `MIT OR Apache-2.0`), updated `README.md` and `.goreleaser.yaml`.
- Security hardening: added `--` and restrictive `-c` git clone flags + leading-hyphen host rejection; added `ui.SanitizeLine` and Markdown cell escaping against ANSI/HTML injection; enforced `MaxFileBytes` + bounded reads on manifests/baselines and skipped symlinks in `goModuleInfo`; switched `tlsprobe` to `conn.RemoteAddr()`; hardened `action.yml`, Dockerfiles (non-root `USER`), and `install.sh`.

## 2026-12-05 — Polish, then memory

- Clone and DNS failures are distinct (`explainClone`, `error_kind`), including Windows refused and handshake-abort wording.
- `cert-chrome-p256-ca` flags ECDSA P-256 CA keys only. Chrome 164+, 15 Mar 2027. Leaf keys are not flagged.
- SARIF upload skips testdata and `*_test.go`. Emoji removed from README and reports.
- Merged `9f33c03` (PR #1). CI run 47566352430 green.
- Next: release only if asked (`CHANGELOG.md` is still Unreleased). Topics were not set (no admin token).
- Open: local trust store is not the Chrome Root Store. Repo scan is patterns, not data flow. Domain mode needs direct TCP.
