---
name: pqc-audit
description: Audit an app, codebase, domain or server for post-quantum readiness. Finds every pre-quantum (RSA, ECC, DH) use in code, deps, keys and config; checks TLS/SSH stacks; probes endpoints for hybrid ML-KEM. Use for PQC, quantum-safe, CBOM or crypto-inventory requests.
---

# PQC audit

Answer one question per connection: **is the data on this connection protected against harvest-now-decrypt-later today, and if not, what exactly blocks it?** A codebase is not "PQ" or "not PQ". Each hop is (client stack, server stack, config) and is only PQ if both ends support a hybrid ML-KEM group and nothing in between pins it away.

The code audit is done **by you, reading the code**. The scanner only generates leads. Regex scanning covers every file but understands nothing. Your reading understands wrappers, data flow and what a key protects, but only covers the files you open. Use the scanner so that nothing is silently skipped, then let the reading make the decisions.

Bundled tools (pure Python stdlib, no installs):

- `scripts/scan_code.py PATH`: lead generator. It outputs four things:
  - runtime, TLS stack and base image versions, each with a PQ verdict
  - crypto dependencies from manifests and lockfiles (8 ecosystems), marked direct or transitive
  - every key, cert, CSR, SSH key and keystore in the tree, with algorithm, size, CA flag and expiry
  - pattern hits across Go, JS/TS, Python, JVM, Rust, .NET, PHP, C/OpenSSL, Swift, Elixir, Terraform and server configs
- `scripts/tls_probe.py host[:port] ...`: hand-built TLS 1.3 ClientHellos. Reports TLS 1.3 support, the group a browser-like client actually gets, per-group support, and the cert algorithms
- `scripts/ssh_probe.py host[:port] ...`: reads the server's KEXINIT pre-auth. Reports PQ KEX offered and preferred, plus host key types

`references/support-matrix.md` has the version thresholds, distro table, override list and timelines. Read it before giving verdicts.

## Severity model

- **HIGH**: classical key agreement or public-key encryption protecting real data (TLS without a hybrid group, ECDH/RSA-OAEP/ECIES/HPKE/NaCl box in app code), configs that disable PQ, TLS capped below 1.3, committed private keys. Recorded traffic is exposed now.
- **MEDIUM**: classical signatures and authentication (certs, JWT, SSH host keys, code signing). Past traffic isn't at risk, but since the Dec 2026 ONCD/NSA/CISA statement on AI-driven cryptanalysis, authentication can't be treated as "someday". US federal deadline: 31 Dec 2031 (EO 14412); Cloudflare targets end of 2027. Where it's blocked on ecosystem support, call it "track" with that horizon and make the algorithm configurable now. Raise to HIGH for long-lived trust anchors (root/intermediate CAs, firmware and code signing keys).
- **LOW**: symmetric sizing (AES-128 is fine per NIST, CNSA 2.0 wants AES-256) and legacy ciphers.
- **INFO**: PQ already in use.

Rank by data sensitivity times exposure. A HIGH on a payment or PII path beats a HIGH on a health check.

## Workflow

### 1. Scope

Work out what you have: a repo path, public hostnames, origin or internal hosts, SSH hosts. Start with whatever is available and don't block on a complete list. Ask only if nothing is given. If the user names just a domain, do steps 4 and 5 only.

### 2. Code audit (you read; the scanner points)

If the code is on GitHub and not local, clone it (`git clone --depth 1`). Then:

**2a. Generate leads.**
```bash
python3 scripts/scan_code.py /path/to/repo --json > /tmp/pqc-leads.json   # full detail
python3 scripts/scan_code.py /path/to/repo                                 # readable summary
```
Add `--include-tests` only if test code ships or the user wants it.

**2b. Find the crypto entry points the regex can't see.** Start from the dependency list. For each crypto library, grep its import path (`from jose import`, `"github.com/golang-jwt/jwt`, `require('node-forge')`, `import org.bouncycastle`, and so on) and open the importing files. These are usually wrapper modules (`crypto.ts`, `security/`, `auth/`, `keys/`, `signing/`, `tokens/`). Then trace their callers: one wrapper often fronts dozens of call sites. Also look for these, whatever the scanner said:
- **TLS clients:** HTTP clients, DB drivers, gRPC credentials, message queues, SMTP. These decide the client half of every outbound hop. Look for custom `tls.Config`, `ssl.SSLContext`, `https.Agent`, `SSLContext`, `rustls::ClientConfig`.
- **At-rest and envelope encryption:** KMS usage, data-key wrapping, encrypted columns, backups, client-side encryption of uploads.
- **Tokens and sessions:** JWT/JWS/JWE, PASETO (`v1/v3.public` are RSA/P-384, `v2/v4.public` are Ed25519), signed cookies, signed URLs (CloudFront signed URLs are RSA; HMAC-signed URLs are fine).
- **Identity:** SAML, OIDC (the IdP's signing key and `alg`), WebAuthn/passkeys (ES256/RS256; the authenticator decides, so it's out of your control).
- **Custom protocols:** anything that does its own handshake, key exchange or E2E encryption. These are the highest-value finds because nobody else will patch them for you.
- **Algorithm names built at runtime** (config, env, DB) and crypto done through reflection or FFI. Grep config and env templates for `RS256`, `ES256`, `RSA`, `P-256`, `secp`, `x25519`.

**2c. Triage each scanner hit by opening it.** Discard comments, docs, test vectors, vendored copies and dead code. Keep test fixtures out of the findings, but mention them if they contain real-looking private keys. Committed private keys are a secret leak first: say so and tell the user to rotate.

**2d. Classify every confirmed use.** For each one, record:
- **Location:** `file:line`, and the wrapper or entry point it goes through.
- **Primitive:** key agreement / public-key encryption, signature, or symmetric/hash. Only the first two are quantum-vulnerable.
- **Algorithm and size:** e.g. RSA-2048, P-256 ECDH, X25519, Ed25519, secp256k1.
- **What it protects:** which data or asset, and **how long that must stay secret**. Data that must stay secret for 10+ years and travels over classical key exchange is the top risk.
- **Who controls the choice:** your code, a library default, a protocol or standard (WebAuthn, blockchain, a payment network), or a third party. A choice you don't control is "track and pressure the vendor", not "fix".
- **Fix and blocker:** the concrete change, or what's missing in the ecosystem.

**2e. Coverage statement.** Say which directories and entry points you actually read, and which you only saw through scanner hits. On a large repo, prioritise: dependency importers, then auth/security/crypto/keys directories, then network setup, then the remaining scanner hits. Don't read the whole tree. Never claim "no other uses" for areas you didn't read.

### 3. Pin down the real stack versions

Manifest versions are floors, not facts (`go 1.22` in go.mod can be built with 1.25; `engines: >=20` may run on 24). Where you can, check what actually runs:

```bash
go version -m ./binary | head -3                    # toolchain that built it
node -p process.versions.openssl
python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"
java -version
docker run --rm IMAGE sh -c 'openssl version || true'
nginx -V 2>&1 | grep -o 'OpenSSL [0-9.]*'
ssh -V; ssh -Q kex | grep -E 'mlkem|sntrup'
```

If you can't run them, list them for the user as the verification step. Compare against the support matrix, and grep for every override listed there (the scanner catches most of them, but env vars set in deploy tooling, Helm values or the CI pipeline may live outside the repo).

### 4. Map the connection surface

Build the hop list from the code, infra config and the user's answers. Typical hops:

1. Browser/app → edge (CDN, load balancer, ingress)
2. Edge → origin
3. Service → service (HTTP, gRPC, mesh mTLS)
4. Service → datastores (Postgres, MySQL, Redis, Kafka, object storage)
5. Service → third parties (payment providers, email, auth, LLM APIs). The app's **client** stack decides its half here
6. Admin paths: SSH, VPN, bastion, CI deploy keys

For each hop, record who terminates TLS and with which stack and version. Managed edges (Cloudflare, AWS, GCP) are decided provider-side, so probe them rather than guessing.

### 5. Live probes

```bash
python3 scripts/tls_probe.py example.com api.example.com:443 origin.example.com:8443
python3 scripts/tls_probe.py 203.0.113.10:443 --sni example.com    # hit an origin directly, bypassing the CDN
python3 scripts/tls_probe.py api.stripe.com api.openai.com           # third parties the app calls
python3 scripts/ssh_probe.py bastion.example.com git.example.com:2222
```

Read the output this way:
- `Browser-like hello: server picked X25519MLKEM768` means real browsers get PQ on this hop. This is the headline.
- `X25519MLKEM768: supported` but the browser-like test picked x25519: the server supports PQ but prefers classical. That's unusual; check the server's group order.
- `TLS 1.3: NO` means PQ is impossible until TLS 1.3 is on.
- A CDN result says nothing about the origin hop. Probe the origin directly (by IP with `--sni`) when it's reachable.
- Certificates will show `[classical]`. That's expected; see the support matrix on WebPKI.
- The probes connect directly and ignore HTTP proxies. In a sandbox without direct egress, they will fail to connect. Give the user the exact commands to run locally and ask them to paste the output.
- The TLS probe speaks plain TLS only. STARTTLS protocols (Postgres SSLRequest, SMTP, LDAP StartTLS) need the server's own logs or `openssl s_client -starttls ... -groups X25519MLKEM768` from an OpenSSL 3.5 client.
- Exit codes: 0 means all targets are PQ, 1 means at least one isn't. This makes the probes usable as CI gates.

### 6. Report

Lead with the verdict, then the evidence. Structure:

```
## Verdict
One paragraph: which hops are PQ today, which are not, the single biggest gap.

## Connection map
| Hop | Client stack | Server stack | PQ today? | Evidence | Fix |
(Evidence = probe output, version check, or file:line.)

## Crypto inventory (from the code audit)
| Location | Primitive | Algorithm | Protects (secrecy lifetime) | Controlled by | Severity | Fix / blocker |
One row per distinct use (group identical call sites behind one wrapper). This doubles as a CBOM the user can keep.

## Coverage
What was read, what was only scanned, what was out of reach (binaries, private submodules, runtime config).

## Findings
HIGH, then MEDIUM, then LOW. Each one: file:line or host, what it protects, why it matters, the concrete fix (config line or version bump), effort.

## Not fixable yet (track)
WebPKI certs, JWT signatures, SSH host keys: what is blocking each, and what to watch for.

## Verification
Commands to re-run after fixes. Suggest wiring tls_probe.py into CI.
```

Fix recipes to draw on:
- **Go:** bump the toolchain to 1.24+, delete `CurvePreferences` (or put `tls.X25519MLKEM768` first), remove `tlsmlkem=0`.
- **Node:** move to 22.20+ or 24.5+; remove `ecdhCurve` pins.
- **OpenSSL-based** (Python, nginx, Ruby, PHP, curl): move the base image to Debian 13 / Ubuntu 26.04 / Alpine 3.22+. Then remove group pins, or set `X25519MLKEM768:X25519:prime256v1`.
- **Java on < 27:** JDK 27, or terminate TLS in a PQ-capable sidecar or proxy in front of the JVM.
- **rustls:** 0.23.27+ with aws-lc-rs.
- **SSH:** OpenSSH 10.x; drop custom `KexAlgorithms`, or put `mlkem768x25519-sha256` first.
- **App-level encryption** (ECIES, HPKE, NaCl box): plan a hybrid KEM (X25519 + ML-KEM-768, e.g. X-Wing). Data already encrypted at rest under classical keys stays exposed until it's re-encrypted.

Be explicit about uncertainty: say "verified by probe" vs "inferred from manifest" in the Evidence column.
