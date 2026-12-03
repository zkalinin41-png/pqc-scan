# Contributing to pqc-scan

Thanks for helping the internet get ready for post-quantum crypto.

## Dev setup

```sh
git clone https://github.com/zkalinin41-png/pqc-scan && cd pqc-scan
go test ./...          # Go 1.26+; no other dependencies
go run . cloudflare.com
go run . internal/repo/testdata/sample
```

## Adding a code or config rule

1. Add a `Rule` to `internal/repo/rules.go`: an ID, the languages it applies to, a single-line regex,
   the algorithm, usage (`kex`, `sig`, `keygen`, `lib`, `config`), severity, a title and a concrete fix.
   Reuse an existing `FixKey` when the remedy is the same, so the plan groups them.
2. Use `Unless` to suppress lines that are already fine (for example a curve list that includes ML-KEM).
3. Add a line that should match, and ideally one that should not, to `internal/repo/testdata/sample`,
   then add the rule ID to `TestSampleFindsExpectedRules`.

## Adding a dependency check

Manifest parsers live in `internal/repo/deps.go`. Version thresholds must cite a primary source
(release notes, changelog) in the PR description. Facts about PQ support move fast; please double-check.

## Severity guidelines

| Severity | Use for |
|---|---|
| critical | Exploitable today (committed private keys). |
| high | Harvest-now-decrypt-later exposure: classical key exchange or RSA encryption in real code, TLS without hybrid PQ, configs or runtimes that disable it. |
| medium | Blockers and keys that will be long-lived; PQ present but not preferred. |
| low | Signatures, JWTs, classical-only libraries. |
| info | Context with nothing to do yet. |

## Style

`gofmt`, `go vet`, no new third-party dependencies without discussion: a single, auditable binary is a feature.
