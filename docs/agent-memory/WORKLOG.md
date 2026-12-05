# Work log

Newest first. One entry per milestone. Update this before ending a turn.

## 2026-12-05 — Polish pass

**Done.** Merged to `main` as `9f33c03` ([PR #1](https://github.com/zkalinin41-png/pqc-scan/pull/1)). CI on that commit is green: [run 47566352430](https://github.com/zkalinin41-png/pqc-scan/actions/runs/47566352430). This follow-up adds `AGENTS.md`, this log, and `DECISIONS.md`.

- Clone failures name the cause: missing `git`, DNS, network, authentication, or repository not found. The not-found text says GitHub and GitLab use that same message for a private repo. `explainClone` in `main.go`.
- Domain probes set `error_kind`: `dns`, `dns-timeout`, `timeout`, `refused`, `ipv6`, `network`, `port`, `tls`. DNS is classified before a generic timeout. Windows "actively refused" is `refused`. A handshake abort (`wsarecv`, connection aborted) is `tls`.
- `cert-chrome-p256-ca` flags an ECDSA P-256 CA in the served chain or in a chain that verifies locally. Leaf P-256 keys are not flagged. Sources: Chrome Root Program notice and Chrome Security blog, both 3 Dec 2026. Enforcement 00:00 UTC 15 March 2027, Chrome 164+.
- Unreadable scan root is an error. Tests cover binary files, oversized files, fifos, bad ports, NXDOMAIN, and an unwritable `-o` path.
- Emoji removed from the README and from text and Markdown reports.
- Self-scan SARIF skips `**/*_test.go` so fixture patterns do not fail the `pqc-scan` code-scanning check.

**Why.** An external stress test found install, demo, tests, and CI already green, but clone and DNS errors were misleading, and the Chrome CA deadline is a real near-term break.

**Next.** Cut a release when the owner wants one (`v0.3.0` is the natural tag; `CHANGELOG.md` still says Unreleased). Someone with repo-admin rights can add topics: `post-quantum`, `pqc`, `cryptography`, `tls`, `security`, `ml-kem`, `quantum-safe`.

**Open.**

- GitHub topics were not set. This agent's GitHub token cannot change repository settings.
- The local trust store is not the Chrome Root Store, so a P-256 CA that verifies here is a strong signal, not a byte-for-byte Chrome decision. Private CAs are called out in the finding text.
- Repo mode is pattern matching, not data flow. Domain mode needs direct TCP (no HTTP proxy).
