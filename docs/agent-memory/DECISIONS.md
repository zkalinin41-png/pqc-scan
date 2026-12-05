# Decisions

Short ADR-style notes. Add one when a choice would otherwise be relitigated. Update this before ending a turn that makes or reverses a decision.

## D1. One static binary, no third-party modules

The tool is `crypto/tls` and the standard library on Go 1.26, which implements the RFC 10024 hybrids. A new dependency needs an explicit discussion (`CONTRIBUTING.md`).

## D2. Key exchange before signatures

Harvest-now-decrypt-later outranks future forgery. The plan orders threats: exploitable today, HNDL, migration blocker, future forgery. A domain with no hybrid key exchange cannot score above 59.

## D3. Critical findings cap the grade

A non-test critical finding caps the score at 39 (F). A private key in a test fixture still caps at 89, so the repo cannot be "quantum-ready". Test findings do not trip `--fail-on` unless `--include-tests`.

## D4. Chrome blocks P-256 CA keys, not leaf keys

From 00:00 UTC on 15 March 2027, Chrome 164+ rejects a chain to a Chrome Root Store root if any CA certificate uses ECDSA P-256. Subscriber keys are not part of that block. Confirmed from the Chrome Root Program notice and the Chrome Security blog (both 3 Dec 2026). The check is `cert-chrome-p256-ca` only. Do not claim P-256 is broken.

## D5. Clone errors must say which failure it was

GitHub and GitLab return "not found" for a private repository when the client is not authenticated. That case is `clone-not-found` and the hint says it may be private. DNS, network, auth, and a missing `git` are separate kinds. The tool does not prompt and does not read credentials.

## D6. DNS is not a connection timeout

`*net.DNSError` is classified before `net.Error.Timeout`. A resolver timeout is `dns-timeout`, not "connection timed out".

## D7. SARIF upload skips tests and fixtures

`internal/repo/testdata/**` and `**/*_test.go` are excluded from the CI SARIF upload. They contain the patterns the scanner is supposed to find. Production findings still upload. The upload step is `continue-on-error` so a code-scanning outage does not fail the workflow.

## D8. No emoji in docs or rendered reports

The README title and text/Markdown reports do not use emoji. Terminal glyphs in `internal/ui` stay, with `--ascii` / `TERM=dumb` fallbacks.

## D9. Demo needs no credentials

`go run . internal/repo/testdata/sample` is the offline demo. Live domain probes are optional and use only the TLS handshakes the user asked for.

## D10. Memory stays small

`AGENTS.md` is about 100 lines. `WORKLOG.md` keeps the last 3 to 5 milestones, about 60 lines, as brief diffs. Older entries move to `archive/`, which is never auto-loaded. After compaction, read `AGENTS.md` and the head of the work log first. No logs or code in these files.
