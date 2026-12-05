# Work log

Newest first. Last 3 to 5 milestones only, about 60 lines. Older entries move to `archive/` (never auto-loaded). Brief diffs at milestones. No logs, no code.

## 2026-12-05 — Polish, then memory

- Clone and DNS failures are distinct (`explainClone`, `error_kind`), including Windows refused and handshake-abort wording.
- `cert-chrome-p256-ca` flags ECDSA P-256 CA keys only. Chrome 164+, 15 Mar 2027. Leaf keys are not flagged.
- SARIF upload skips testdata and `*_test.go`. Emoji removed from README and reports.
- Merged `9f33c03` (PR #1). CI run 47566352430 green.
- Next: release only if asked (`CHANGELOG.md` is still Unreleased). Topics were not set (no admin token).
- Open: local trust store is not the Chrome Root Store. Repo scan is patterns, not data flow. Domain mode needs direct TCP.
