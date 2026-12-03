# PQ support matrix (verified December 2026)

Use this to turn the inventory into verdicts. "Default" means the stack offers
and prefers a hybrid ML-KEM group with no configuration. A version that is
"default" can still be disabled by an override (see the overrides section).
Re-verify anything that looks stale: this area moves monthly.

## Standards and names

| Thing | Name(s) | Status |
|---|---|---|
| KEM | ML-KEM (Kyber), FIPS 203 | Final (Aug 2024) |
| Signatures | ML-DSA (Dilithium) FIPS 204, SLH-DSA (SPHINCS+) FIPS 205, FN-DSA (Falcon) pending | Final / pending |
| TLS 1.3 hybrid groups | `X25519MLKEM768` (0x11EC), `SecP256r1MLKEM768` (0x11EB), `SecP384r1MLKEM1024` (0x11ED) | RFC 10024 |
| Obsolete TLS group | `X25519Kyber768Draft00` (0x6399) | Pre-standard; counts as legacy, should be replaced |
| SSH hybrid KEX | `mlkem768x25519-sha256`, `sntrup761x25519-sha512` (and the `@openssh.com` alias) | Both accepted as PQ by OpenSSH |

Hybrid ML-KEM groups only exist in **TLS 1.3**. Anything capped at TLS 1.2 cannot be PQ.

## TLS libraries

| Stack | PQ key agreement | Notes |
|---|---|---|
| OpenSSL | Default from **3.5.0** (Apr 2025, LTS until Apr 2030) | 3.0 to 3.4: none (oqs-provider is a non-production workaround). ML-DSA / SLH-DSA from 3.5 |
| BoringSSL, AWS-LC | Yes | Chrome, Cloudflare, AWS use these |
| GnuTLS | 3.8.9+ with leancrypto | Distro builds vary |
| NSS | Yes in current releases (RHEL 10.1 enables it) | Firefox |
| Go `crypto/tls` | Default from **1.24** | Off via `GODEBUG=tlsmlkem=0` or an explicit `CurvePreferences` without `X25519MLKEM768`. `SecP256r1MLKEM768` server support arrived later than 1.24 |
| Node.js | Default from **22.20.0** and **24.5.0** (bundled OpenSSL 3.5) | Node 20 and older: none. Node bundles its own OpenSSL, so the base image distro does not matter |
| Java (SunJSSE) | Default from **JDK 27** (JEP 527) | JDK 25 LTS and older: none in TLS. ML-KEM/ML-DSA APIs exist from JDK 24 but not in TLS. Alternatives: BouncyCastle JSSE (check release notes) or terminate TLS in a PQ-capable proxy |
| rustls | Default from **0.23.27** with the aws-lc-rs provider | ring provider: no ML-KEM. `prefer-post-quantum` feature changes ordering |
| Python, Ruby, PHP, Perl, curl, libpq, nginx, Apache, HAProxy, Postfix | Inherit the linked OpenSSL | Verify with the runtime's own OpenSSL version string, not the OS package |
| .NET | Linux: inherits system OpenSSL. Windows: SChannel | .NET 10 adds ML-KEM / ML-DSA APIs |
| Caddy | Default from 2.10.0 | Go-based |
| Traefik | Default from 3.4.2 / 2.11.26 | Go-based |

## Distros (system OpenSSL)

| Distro | OpenSSL | PQ default |
|---|---|---|
| Debian 12 bookworm | 3.0 | No |
| Debian 13 trixie | 3.5 | Yes |
| Ubuntu 22.04 / 24.04 | 3.0 | No |
| Ubuntu 25.10 / 26.04 LTS | 3.5 | Yes (26.10 moves to 4.0) |
| Alpine 3.21 and older | < 3.5 | No |
| Alpine 3.22+ | 3.5 | Yes |
| RHEL 10.1+ | 3.5 | Yes, via DEFAULT crypto-policy |
| RHEL 9.7+ | 3.x | Opt-in: `update-crypto-policies --set DEFAULT:PQ` |

Official language images (`python:3.12-slim`, `nginx:x`, `ruby:x`) without a distro suffix track the current Debian default. Pin `-trixie` to make it explicit, and verify inside the image.

## SSH

| Implementation | PQ KEX |
|---|---|
| OpenSSH 9.0+ | `sntrup761x25519-sha512` default |
| OpenSSH 9.9+ | adds `mlkem768x25519-sha256` |
| OpenSSH 10.0+ | `mlkem768x25519-sha256` default; 10.1+ warns when a server lacks PQ KEX |
| golang.org/x/crypto/ssh | `mlkem768x25519-sha256` (needs Go 1.24+) |
| Paramiko 5.x | offers `mlkem768x25519-sha256` first |
| libssh | RHEL 10.2 era and later |

Host keys and user keys are still classical everywhere (no deployed PQ SSH key standard). Report them as "track", not "fix".

## Browsers (client side of the edge hop)

Chrome / Edge 131+, Firefox 132+ (Android 145+), Safari 26+ send `X25519MLKEM768` by default. If the edge supports it, browser traffic is PQ.

## Authentication (signatures): what is actually possible today

- **Public WebPKI certificates:** no public CA issues PQ certificates yet. Chrome and Cloudflare are pursuing Merkle Tree Certificates (Cloudflare plans first issuance in early 2027). Verdict: classical, expected, track.
- **Private PKI / mTLS:** ML-DSA certificates work with OpenSSL 3.5+ on both ends. Feasible now for internal service mesh if every peer is on 3.5+.
- **JWT / JOSE:** ML-DSA for JOSE is still at the IETF draft stage, with sparse library support. Verdict: inventory and plan; make the algorithm configurable.
- **Code signing, package signing:** depends on the ecosystem; Sigstore and distro tooling are moving. Track.

## Overrides that silently disable PQ (check these even on a "default" stack)

- Go: `GODEBUG=tlsmlkem=0` (env, `go.mod` `godebug`, `//go:debug`), or `tls.Config.CurvePreferences` without `X25519MLKEM768`
- OpenSSL apps: `Groups` / `Curves` in openssl.cnf, nginx `ssl_ecdh_curve`, Apache `SSLOpenSSLConfCmd Groups`, HAProxy `curves`, ingress-nginx `ssl-ecdh-curve`
- Node: `ecdhCurve` option, `--tls-max-v1.2`
- Python: `SSLContext.set_ecdh_curve()` (pins a single classical curve)
- Java: `jdk.tls.namedGroups`
- RHEL: `NO-PQ` crypto sub-policy; FIPS mode on older releases
- Any `maxVersion` / `ssl_protocols` that excludes TLS 1.3
- SSH: `KexAlgorithms` lists without an mlkem or sntrup entry

## Regulatory timelines and threat picture (for the "why now" line in reports)

The threat model changed in 2026: the push is no longer only "a quantum computer someday". Re-check this section before every report.

- **2 Dec 2026, ONCD/NSA/CISA joint statement:** US frontier AI labs disclosed discoveries affecting the security of *some* cryptography in use. The agencies' assessment is "no immediate and widespread threat", but industry and government should "expeditiously upgrade". No algorithms are named, and no new dates are set.
- **2 Dec 2026, NSA advisory for National Security Systems:** "immediately accelerate" the PQC transition. CNSA 2.0 compliance applies to new acquisitions from 2027, and the earlier 2030 date for phasing out non-compliant legacy systems is being pulled forward (no revised date published yet).
- **EO 14412 (22 Jun 2026), US federal:**
  - 31 Dec 2030: PQ encryption/key establishment for the most sensitive systems
  - 31 Dec 2031: PQ authentication
  - Federal contractors must meet the PQC FIPS by end of 2030
- **Industry pace-setter:** Cloudflare moved its full-PQ target (encryption *and* authentication) from 2029 to end of 2027, citing AI-accelerated research.
- **UK NCSC:** highest-priority migrations due by 2031 (unchanged after the December statements).
- **Older baselines, now treated as outer limits:** NIST IR 8547 (RSA/ECC deprecated after 2030, disallowed after 2035), CNSA 2.0 (all NSS quantum-resistant by 2035), EU coordinated roadmap (start by end of 2026, high-risk systems by end of 2030).

Consequences for verdicts:
- Unpatched classical key agreement on sensitive data is HIGH regardless of quantum timelines.
- Authentication is no longer safely "later". Treat classical signatures with no available fix as **track with a 2027 to 2031 horizon**, not "someday".
- Keep hybrids (classical + ML-KEM). The undisclosed AI findings are a reason to keep the hedge.
