<div align="center">

# pqc-scan

**A one-command post-quantum readiness check for domains and code.**

Point it at a domain or a repo. It tells you whether your TLS uses hybrid post-quantum key exchange,
where your code relies on RSA, ECDSA and (EC)DH, which dependencies block the upgrade,
and ends with a plain **"fix this first"** plan.

[![CI](https://github.com/zkalinin41-png/pqc-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/zkalinin41-png/pqc-scan/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/zkalinin41-png/pqc-scan?sort=semver)](https://github.com/zkalinin41-png/pqc-scan/releases)
[![Go](https://img.shields.io/badge/go-1.26-00ADD8?logo=go)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

<img src="docs/demo-domain.png" alt="pqc-scan probing domains for X25519MLKEM768" width="820">

</div>

```sh
pqc-scan cloudflare.com          # does this site negotiate X25519MLKEM768?
pqc-scan ssh://github.com        # does this SSH server advertise PQ key exchange?
pqc-scan .                       # where does my code use quantum-vulnerable crypto?
pqc-scan github.com/org/repo     # scan any public repo without cloning it yourself
```

Single static binary. No dependencies, no account, no telemetry. Nothing leaves your machine except the TLS handshakes you ask for.

---

## Why now

On **2 December 2026** the U.S. Office of the National Cyber Director, NSA and CISA issued a
[joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
urging an accelerated migration to post-quantum cryptography, and Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle
[backed it the same day](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography). Germany's BSI has published its national
migration guideline, and [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) sets the clock: quantum-vulnerable
public-key crypto is **deprecated after 2030 and disallowed after 2035**. U.S. federal systems have tighter dates:
PQ key establishment by the end of 2030 and PQ signatures by the end of 2031.

The advice everyone agrees on: **inventory your crypto, turn on hybrid key exchange first, then plan signatures.**
Key exchange comes first because of *harvest now, decrypt later*: traffic recorded today can be decrypted once a
cryptographically relevant quantum computer exists. Signatures can only be forged at the time of attack, so they can wait a little.

`pqc-scan` does that inventory for you and puts the steps in that order.

## Install

```sh
# macOS / Linux / FreeBSD (verifies the SHA-256 checksum)
curl -fsSL https://raw.githubusercontent.com/zkalinin41-png/pqc-scan/main/install.sh | sh

# With Go 1.26+
go install github.com/zkalinin41-png/pqc-scan@latest

# Docker
docker run --rm ghcr.io/zkalinin41-png/pqc-scan example.com
docker run --rm -v "$PWD:/src" ghcr.io/zkalinin41-png/pqc-scan .
```

The script installs to `/usr/local/bin` when that's writable, otherwise to a bin directory in your home that's already on your `PATH`
(`~/.local/bin`, `~/bin` or `~/go/bin`), and tells you exactly what to run if none is. No `sudo` needed.
Windows: grab the `.zip` from [Releases](https://github.com/zkalinin41-png/pqc-scan/releases).

## What it checks

### TLS mode: `pqc-scan example.com`

| Check | How |
|---|---|
| **Hybrid PQ key exchange negotiated** | Handshakes like a modern browser (X25519MLKEM768 offered first) and reports the group the server picked. |
| Support for each hybrid group | One TLS 1.3 handshake per group: **X25519MLKEM768** (`0x11EC`), **SecP256r1MLKEM768** (`0x11EB`), **SecP384r1MLKEM1024** (`0x11ED`), the codepoints registered by [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html). |
| "Supported but not preferred" | Flags servers that accept ML-KEM only when forced but pick classical X25519 for real clients. |
| TLS 1.3 available | Hybrid groups only exist in TLS 1.3. |
| Legacy TLS 1.0 / 1.1 | Deprecated by RFC 8996. |
| Certificate | Key type and size, signature algorithm, issuer, expiry, chain trust. |
| **ECDSA P-256 CA chain** | Flags a CA certificate (not the leaf) in the served chain, or in a chain that verifies to a local trust anchor, when that CA key is ECDSA P-256. From 00:00 UTC on 15 March 2027, Chrome 164 and later reject TLS certificates that chain to a Chrome Root Store root if any CA in the chain uses P-256. Leaf keys are not part of the block. [Chrome Root Program notice](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) (3 Dec 2026) and the [Chrome Security blog](https://blog.google/security/keeping-https-connections-safe-in-chrome/). |

Accepts `host`, `host:port` and `https://` URLs; scan many at once, or pipe a list with `-`.

A failed probe names the cause: DNS (including a resolver timeout), a connection timeout, a refused port, an IPv6 address this machine cannot route, a port outside 1-65535, or a TLS handshake that did not complete. Each message includes a hint. JSON reports the same distinction as `error_kind` on the target and under `tls`.

A `github.com/org/repo` target that cannot be cloned is reported separately for a missing `git`, a DNS failure, a network failure, an authentication request, or a repository that was not found. GitHub and GitLab use "not found" for a private repository when you are not authenticated, and the message says so. Pass a local checkout to scan a private repo. Nothing is prompted for and no credential is read.

### SSH mode: `pqc-scan ssh://example.com`

| Check | How |
|---|---|
| **Hybrid PQ key exchange advertised** | Connects over TCP, exchanges the RFC 4253 version banner, parses `SSH_MSG_KEXINIT`, and disconnects without authenticating. |
| Support for each PQ KEX algorithm | Checks `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, and `sntrup761x25519-sha512` (including `@openssh.com`). |
| Legacy SHA-1 KEX | Flags weak SHA-1 Diffie-Hellman KEX (`diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`). |
| Host key algorithms | Flags deprecated `ssh-dss` and reports classical host key signature algorithms. |

Accepts `ssh://host`, `ssh://host:port` (default `:22`), or bare `host[:port]` targets when `--ssh` is passed. An SSH server without PQ key exchange is capped at 59.

### Repo mode: `pqc-scan ./path`

<img src="docs/demo-repo.png" alt="pqc-scan scanning a repository" width="820">

| Area | What it finds |
|---|---|
| **Code** | RSA encryption, (EC)DH / X25519 key agreement, RSA/ECDSA/EdDSA signatures and key generation in **Go, Python, JavaScript/TypeScript, Java/Kotlin, C#, Rust, C/C++, Ruby, PHP, Swift**. Encryption and key agreement are ranked above signatures. |
| **TLS config that disables PQ** | `tls.Config.CurvePreferences` without ML-KEM, `GODEBUG=tlsmlkem=0`, Node `ecdhCurve`, OpenSSL `SSL_CTX_set1_groups_list`, nginx `ssl_ecdh_curve` / `ssl_protocols`, Apache, HAProxy, Caddy, Envoy, `openssl.cnf`, `jdk.tls.namedGroups`. |
| **SSH** | `KexAlgorithms` without `mlkem768x25519-sha256` / `sntrup761x25519-sha512`, `ssh-dss`. |
| **Key material** | Committed private keys (critical, exploitable today), certificates and long-lived CAs, DH params, SSH public keys. A committed CA certificate with an ECDSA P-256 key is flagged for the Chrome policy above. |
| **Dependencies & runtimes** | a `go` directive below 1.24 in modules that build TLS/HTTP binaries (Go's GODEBUG defaults then keep hybrid TLS off even with a new toolchain; libraries only get a low note), Node.js < 24.5, pyca/cryptography < 48, PyCrypto, Bouncy Castle < 1.79, JDK < 24, the `rsa` crate, rustls with `ring` only, classical-only libraries (`node-rsa`, `jsrsasign`, `elliptic`, `python-rsa`, `ecdsa`...). |
| **Containers** | Base images whose system OpenSSL predates 3.5 (Debian bookworm, Ubuntu ≤ 24.04, Alpine < 3.22, EL 7/8) and old `golang`/`node` images. |
| **Infra as code** | Terraform `tls_private_key`, cloud KMS asymmetric key specs, cert-manager key algorithms, JWT `RS256`/`ES256`. |
| **Good signs** | ML-KEM / ML-DSA usage, PQ libraries (`@noble/post-quantum`, `liboqs`, `circl`, `ml-kem`), a Go toolchain that is PQ by default. ECDH in a file or package that also uses ML-KEM is treated as the classical half of a likely hybrid and drops to low. |

`vendor/`, `node_modules/`, build output and similar directories are skipped, and so are comments. Findings in tests, fixtures and examples are marked `[test]`,
weigh much less, are ranked after real code in the plan, and don't trip `--fail-on` unless you pass `--include-tests`.

## The "fix this first" plan

Every finding has a fix and a *threat class*. The plan groups findings by fix and orders them:

1. **Exploitable today**: committed private keys, weak or expired certs.
2. **Harvest now, decrypt later**: no hybrid TLS, RSA encryption, custom ECDH, runtimes that cannot do ML-KEM.
3. **Migration blockers**: configs that pin classical groups, libraries with no PQ path.
4. **Future forgery**: RSA/ECDSA signatures, certificates, JWTs. Real, but it comes last.

Each step says *why*, *what to do* (with exact config lines and versions), *effort*, and *where*.

## Scores

Each target gets a 0-100 readiness score and a grade:
**A** ≥ 90 *quantum-ready*, **B** ≥ 75, **C** ≥ 60 *partial*, **D** ≥ 40, **F** *not ready*.
The first finding of each severity costs the most and repeats cost less, so a thousand low-severity hits don't sink you but one critical does:
any critical finding outside tests caps the score at 39 (**F**). A private key committed even as a test fixture caps it at 89, so it can't be *quantum-ready*.
A domain without hybrid key exchange is capped at 59: it cannot be "ready".

## Use it in CI

**GitHub Action**: scores the repo, writes a Markdown job summary, can upload SARIF to code scanning and gate on severity:

```yaml
- uses: actions/checkout@v4
- uses: zkalinin41-png/pqc-scan@v0
  with:
    targets: ". api.example.com"
    fail-on: high          # fail on any high/critical finding outside tests
    # baseline: pqc-baseline.json   # ...or only on findings that aren't in this earlier --json report
    sarif: pqc.sarif
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: pqc.sarif }
```

**Anywhere else**:

```sh
pqc-scan . --fail-on high            # exit 2 when a non-test finding is high or worse; exit 1 if a target can't be scanned
pqc-scan . --format sarif -o pqc.sarif
pqc-scan . --format md >> "$GITHUB_STEP_SUMMARY"
pqc-scan . --format cbom -o crypto.cdx.json   # CycloneDX 1.6 cryptography bill of materials
```

**Adopting it on a big codebase**: save today's findings once and only fail on new ones.
Matching ignores line numbers, so moving code around doesn't break the baseline.

```sh
pqc-scan . --json -o pqc-baseline.json        # commit this
pqc-scan . --baseline pqc-baseline.json --fail-on high
```

## Output formats

| Flag | Use |
|---|---|
| *(default)* | Colour terminal report. Honors `NO_COLOR`; `--ascii` for plain terminals. |
| `--json` | Everything: TLS details, every finding with file/line/evidence, the plan, scores. |
| `--format sarif` | SARIF 2.1.0 for GitHub code scanning, GitLab, Azure DevOps, IDEs. |
| `--format md` | Markdown for PR comments and job summaries. |
| `--format cbom` | CycloneDX 1.6 CBOM: every algorithm found, its NIST quantum security level and where it occurs. |

<details>
<summary>All flags</summary>

```
  -f, --format string    text | json | sarif | md | cbom   (default "text")
      --json             shorthand for --format json
  -o, --output file      write the report to a file instead of stdout
      --fail-on level    exit 2 if any non-test finding is at least this
                         severe: critical | high | medium | low
      --include-tests    let findings in tests/fixtures trip --fail-on
      --baseline file    mark findings already in this --json report as
                         known; they don't trip --fail-on
      --timeout dur      per-handshake timeout              (default 8s)
      --exclude glob     skip paths matching glob, gitignore-style, ** works
                         (repeatable, e.g. --exclude 'internal/**/testdata/**')
  -j, --concurrency n    targets scanned in parallel       (default 8)
      --max-steps n      steps in the fix plan             (default 8)
      --ssh              probe bare host[:port] targets as SSH (default :22)
      --insecure         don't fail on untrusted certificate chains
  -v, --verbose          list every location
  -q, --quiet            only show the plan and score
      --no-color         disable colour
      --ascii            ASCII-only output
      --version          print version
```
</details>

## How it works

* **Domain mode** uses Go 1.26's `crypto/tls`, which implements all three RFC 10024 hybrid groups. It makes one browser-like handshake, then one TLS 1.3 handshake restricted to each hybrid group, plus TLS 1.0/1.1 probes, in parallel. Certificates are parsed with `crypto/x509`.
* **Repo mode** is a fast, parallel static scan: language-aware patterns for code, structured parsing for manifests (`go.mod`, `package.json`, `requirements*.txt`, `pyproject.toml`, `pom.xml`, `build.gradle`, `Cargo.toml`, Dockerfiles, `.nvmrc`, `.tool-versions`), and real PEM/X.509 parsing for key material.

### Limitations

* Repo mode matches patterns; it does not trace data flow. It can't tell whether an RSA key protects a 10-minute session or 30-year archives. That part of triage is still yours.
* Domain mode needs direct outbound TCP to the target. It does not tunnel through HTTP proxies, because an intercepting proxy would make it report the proxy's TLS instead of the server's.
* Pre-standard `X25519Kyber768Draft00` (`0x6399`) is not probed. Browsers have removed it.
* No PQ certificates exist in the Web PKI yet, so a classical certificate is reported as low severity by design.

## FAQ

**My site is behind Cloudflare and scores A. My origin isn't PQ. Am I done?**
Clients talk PQ to Cloudflare, but the Cloudflare-to-origin hop is a separate TLS connection. Scan your origin hostname too.

**Why is an RSA certificate only "low"?**
Forging a signature needs a quantum computer *at the time of the attack*, and no CA issues ML-DSA certificates yet. Key exchange is where recorded traffic is at risk today, so it comes first.

**Does it send my code anywhere?**
No. Repo scans run locally. A `github.com/org/repo` target is shallow-cloned to a temp dir with your `git`, scanned, then deleted.

## References

* [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html): PQ/T hybrid key agreement for TLS 1.3 (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)
* [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) ML-KEM · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) ML-DSA · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) SLH-DSA
* [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf): transition to post-quantum cryptography standards
* [Joint statement from ONCD, NSA and CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities) (Dec 2026)
* [BSI: quantum technologies and post-quantum cryptography](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Informationen-und-Empfehlungen/Quantentechnologien-und-Post-Quanten-Kryptografie/quantentechnologien-und-post-quanten-kryptografie.html)
* [OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes) (ML-KEM, X25519MLKEM768 default keyshare)
* [Chrome Root Program notice](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) (3 Dec 2026): Chrome 164+ will reject chains to a Chrome Root Store root that include an ECDSA P-256 CA key, from 15 March 2027. [Chrome Security blog](https://blog.google/security/keeping-https-connections-safe-in-chrome/) (same day).

## Contributing

Rules live in [`internal/repo/rules.go`](internal/repo/rules.go) (one regex per line of code, with a fix) and
[`internal/repo/deps.go`](internal/repo/deps.go) (manifests). A new rule plus a line in the test fixture is a great first PR.
See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
