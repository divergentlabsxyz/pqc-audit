#!/usr/bin/env python3
"""Static scan of a codebase for quantum-vulnerable cryptography and PQ readiness.

Two outputs:
  inventory  runtimes, TLS stacks and base images with versions, each tagged
             with whether that version does hybrid ML-KEM key agreement by default
  findings   code/config locations grouped by category and severity

Severity model (harvest-now-decrypt-later drives the ranking):
  HIGH    classical key agreement / encryption protecting data in transit or at
          rest, configs that disable or pin away from PQ, TLS capped below 1.3,
          committed private keys
  MEDIUM  classical signatures / authentication (JWT, keygen, signing): must
          migrate before a quantum computer exists, not urgent for past traffic
  LOW     symmetric sizing notes and legacy algorithms
  INFO    PQ algorithms already in use

Pure standard library. Usage:
  scan_code.py PATH [--json] [--max-per-rule N] [--include-tests]
"""
import argparse
import json
import os
import re
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import derutil  # noqa: E402
import deps as depscan  # noqa: E402

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "target", ".venv", "venv",
             "__pycache__", ".next", ".nuxt", "coverage", ".terraform", ".gradle", ".idea",
             "Pods", "DerivedData", ".cache", "bower_components", "third_party"}
TEST_HINT = re.compile(r"(^|/)(tests?|__tests__|spec|testdata|fixtures?|mocks?)(/|$)|[._-](test|spec)\.\w+$", re.I)
CODE_EXT = {".go", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".rb", ".php", ".java",
            ".kt", ".kts", ".scala", ".cs", ".rs", ".swift", ".m", ".c", ".cc", ".cpp", ".h",
            ".hpp", ".ex", ".exs", ".erl", ".dart", ".lua", ".sh", ".bash", ".zsh", ".ps1"}
CONF_EXT = {".conf", ".cnf", ".cfg", ".ini", ".toml", ".yaml", ".yml", ".json", ".xml",
            ".properties", ".tf", ".hcl", ".env", ".gradle", ".config", ".tpl", ".j2"}
CONF_NAMES = {"dockerfile", "caddyfile", "sshd_config", "ssh_config", "nginx.conf",
              "haproxy.cfg", "go.mod", "cargo.toml", "cargo.lock", "package.json", ".nvmrc",
              ".node-version", ".python-version", ".tool-versions", "pom.xml", "gemfile",
              "requirements.txt", "pyproject.toml", "docker-compose.yml", "docker-compose.yaml",
              "compose.yml", "compose.yaml", "openssl.cnf", "jvm.config", "java.security"}
MAX_BYTES = 1_000_000

PQ_TOKEN = re.compile(r"mlkem|ml-kem|ml_kem|kyber", re.I)

# (id, severity, category, regex, absent_regex, window, message)
# absent_regex: only report if it does NOT occur on the match line + `window` following lines.
RULES = [
    # --- TLS configuration --------------------------------------------------
    ("tls-groups-pinned", "HIGH", "tls-config",
     r"ssl[-_]ecdh[-_]curve|SSLOpenSSLConfCmd\s+(Curves|Groups)|(?-i:^\s*(Groups|Curves)\s*=\s*[\w:?*/ -]+$)|"
     r"ssl-default-(bind|server)-curves|^\s*curves\s+[\w-]|\"curves\"\s*:\s*\[|"
     r"CurvePreferences\s*(:|=)\s*(\[\]tls\.CurveID\s*\{|\[|$)|ecdhCurve\s*[:=]|ecdh_curves|"
     r"jdk\.tls\.namedGroups|setNamedGroups|kx_groups|--tls-groups|tls[-_]groups",
     PQ_TOKEN, 4,
     "TLS key-exchange groups are pinned and the list has no hybrid ML-KEM group. This "
     "overrides the library default and disables PQ even on a PQ-capable stack. Add "
     "X25519MLKEM768 first, or remove the override."),
    ("py-set-ecdh-curve", "HIGH", "tls-config", r"set_ecdh_curve\s*\(", None, 0,
     "Python ssl.set_ecdh_curve pins a single classical curve and disables the OpenSSL 3.5 "
     "hybrid default. Remove it."),
    ("tls-max-below-13", "HIGH", "tls-config",
     r"MaxVersion\s*:\s*tls\.VersionTLS1[0-2]\b|maxVersion\s*:\s*['\"]TLSv1(\.[0-2])?['\"]|"
     r"secureProtocol\s*:\s*['\"]TLSv1(_[0-2])?_method|PROTOCOL_TLSv1(_[0-2])?\b|"
     r"maximum_version\s*=\s*ssl\.TLSVersion\.TLSv1(_[0-2])?\b|SSLContext\.getInstance\(\s*\"TLSv1(\.[0-2])?\"|"
     r"TLSv1_2_(client_|server_)?method",
     None, 0,
     "TLS is capped below 1.3. Hybrid ML-KEM exists only in TLS 1.3, so this connection "
     "can never be PQ."),
    ("nginx-protocols-no-13", "HIGH", "tls-config", r"^\s*ssl_protocols\s+[^;]*;", r"TLSv1\.3", 0,
     "nginx ssl_protocols omits TLSv1.3, so PQ key agreement is impossible."),
    ("go-godebug-pq-off", "HIGH", "tls-config", r"tlsmlkem\s*=\s*0|tlskyber\s*=\s*0|tlssecpmlkem\s*=\s*0",
     None, 0, "A GODEBUG setting turns off Go's default hybrid ML-KEM key exchange."),
    ("rustls-ring-provider", "HIGH", "tls-config",
     r"rustls::crypto::ring\b|rustls\s*=.*features\s*=\s*\[[^\]]*\"ring\"", None, 0,
     "rustls with the ring provider has no ML-KEM. Use the aws-lc-rs provider (default in "
     "0.23) to get X25519MLKEM768."),
    # --- SSH ----------------------------------------------------------------
    ("ssh-kex-pinned", "HIGH", "ssh-config", r"^\s*KexAlgorithms\s+|KeyExchanges\s*:", r"mlkem|sntrup", 3,
     "SSH KexAlgorithms is pinned without mlkem768x25519-sha256 or sntrup761x25519-sha512."),
    ("ssh-keygen-classical", "MEDIUM", "signature",
     r"ssh-keygen\b[^\n]*-t\s*(rsa|ecdsa|ed25519|dsa)\b", None, 0,
     "Generates a classical SSH key (authentication). There is no PQ SSH host/user key "
     "standard deployed yet, so track this rather than fix it now."),
    # --- application-level key agreement / public-key encryption -------------
    ("kex-js", "HIGH", "key-exchange",
     r"\b(createECDH|createDiffieHellman(Group)?|diffieHellman|publicEncrypt|privateDecrypt)\s*\(|"
     r"name\s*:\s*['\"](ECDH|X25519|RSA-OAEP)['\"]",
     None, 0, "Classical key agreement or RSA encryption (Node crypto / WebCrypto)."),
    ("kex-go", "HIGH", "key-exchange",
     r"\"crypto/ecdh\"|ecdh\.(X25519|P256|P384|P521)\(\)|rsa\.(Encrypt|Decrypt)(OAEP|PKCS1v15)|"
     r"curve25519\.X25519|golang\.org/x/crypto/nacl/box|\bbox\.(Seal|Open)(Anonymous)?\(",
     None, 0, "Classical key agreement or RSA encryption (Go)."),
    ("kex-python", "HIGH", "key-exchange",
     r"\bec\.ECDH\(|X25519PrivateKey|X448PrivateKey|padding\.OAEP|PKCS1_OAEP|PKCS1_v1_5\.new|"
     r"nacl\.public\.(Box|SealedBox)|dh\.generate_parameters",
     None, 0, "Classical key agreement or RSA encryption (Python)."),
    ("kex-jvm", "HIGH", "key-exchange",
     r"KeyAgreement\.getInstance|Cipher\.getInstance\(\s*\"(RSA|ECIES)", None, 0,
     "Classical key agreement or RSA encryption (JVM)."),
    ("kex-rust", "HIGH", "key-exchange",
     r"x25519_dalek|p256::ecdh|p384::ecdh|rsa::Oaep|Pkcs1v15Encrypt|crypto_box::|ring::agreement",
     None, 0, "Classical key agreement or RSA encryption (Rust)."),
    ("kex-dotnet", "HIGH", "key-exchange", r"ECDiffieHellman|RSAEncryptionPadding|\.Encrypt\([^)]*RSA",
     None, 0, "Classical key agreement or RSA encryption (.NET)."),
    ("kex-sodium-php", "HIGH", "key-exchange",
     r"crypto_box(_seal)?\b|crypto_kx_|crypto_scalarmult|openssl_public_encrypt|openssl_private_decrypt|"
     r"sodium_crypto_box|sodium_crypto_kx",
     None, 0, "Classical key agreement or RSA encryption (libsodium / PHP)."),
    ("kex-hpke-ecies", "HIGH", "key-exchange", r"\bECIES\b|DHKEM\s*\(\s*(X25519|X448|P-?256|P-?384|P-?521)|DHKEM_(X25519|X448|P256|P384|P521)|"
     r"KEM_(X25519|X448|P256|P384|P521)_HKDF",
     PQ_TOKEN, 1, "ECIES/HPKE with a classical KEM (also used by TLS ECH). Recorded ciphertext is exposed to harvest-now-decrypt-later; move to an ML-KEM based KEM (e.g. X-Wing / ML-KEM-768 HPKE) when your library offers it."),
    ("kex-c-openssl", "HIGH", "key-exchange",
     r"EVP_PKEY_derive\b|ECDH_compute_key|DH_(generate_key|compute_key)\b|RSA_(public_encrypt|private_decrypt)\b|"
     r"EVP_PKEY_(encrypt|decrypt)\b|EVP_PKEY_(X25519|X448)\b|NID_X25519",
     None, 0, "Classical key agreement or RSA encryption (C/C++ OpenSSL). Verify the EVP key type: EVP_PKEY_* calls can also carry ML-KEM on OpenSSL 3.5+."),
    ("kex-swift", "HIGH", "key-exchange",
     r"(Curve25519|P256|P384|P521)\.KeyAgreement|sharedSecretFromKeyAgreement|SecKeyCreateEncryptedData|"
     r"SecKeyCopyKeyExchangeResult|kSecKeyAlgorithmECDH|kSecKeyAlgorithmRSAEncryption",
     None, 0, "Classical key agreement or RSA encryption (Apple CryptoKit / Security.framework). CryptoKit has ML-KEM / X-Wing on current OS versions."),
    ("kex-elixir", "HIGH", "key-exchange",
     r":crypto\.compute_key|:crypto\.generate_key\(\s*:(ecdh|dh)|:public_key\.(encrypt_public|decrypt_private)",
     None, 0, "Classical key agreement or RSA encryption (Erlang/Elixir)."),
    ("kms-asymmetric", "MEDIUM", "kms",
     r"(KeySpec|key_spec|customer_master_key_spec)\s*[:=]\s*['\"]?(RSA_\d+|ECC_\w+)|"
     r"['\"](RSA_DECRYPT_OAEP_\w+|RSA_SIGN_\w+|EC_SIGN_\w+)['\"]",
     None, 0, "Asymmetric cloud KMS key (classical). HIGH if its usage is ENCRYPT_DECRYPT / KEY_AGREEMENT / RSA_DECRYPT; MEDIUM if signing only."),
    # --- signatures / authentication ------------------------------------------
    ("jwt-asymmetric", "MEDIUM", "signature",
     r"['\"](RS|PS|ES)(256|384|512)['\"]|SigningMethod(RS|PS|ES)(256|384|512)|SigningMethodEdDSA|"
     r"['\"]EdDSA['\"]|(JWSAlgorithm|Algorithm|SignatureAlgorithm)\.(RS|PS|ES)(256|384|512)",
     None, 0, "JWT/JWS signed with a classical algorithm. Plan ML-DSA once your JOSE library supports it."),
    ("keygen-classical", "MEDIUM", "signature",
     r"(rsa|ecdsa|ed25519)\.GenerateKey|rsa\.generate_private_key|ec\.generate_private_key|"
     r"Ed25519PrivateKey\.generate|RSA\.generate\(|generateKeyPair(Sync)?\(\s*['\"](rsa|rsa-pss|ec|ed25519|ed448)['\"]|"
     r"KeyPairGenerator\.getInstance\(\s*\"(RSA|EC|Ed25519)\"|RSA\.Create\(|ECDsa\.Create\(|"
     r"openssl\s+(genrsa|ecparam\s+-genkey|req\b[^\n]*-newkey\s+(rsa|ec))|"
     r"RSA_generate_key(_ex)?\b|EC_KEY_generate_key|EVP_PKEY_CTX_new_id\(\s*EVP_PKEY_(RSA|EC|ED25519|ED448)|"
     r"KeyProperties\.KEY_ALGORITHM_(RSA|EC)\b|kSecAttrKeyType(RSA|ECSECPrimeRandom)\b|"
     r":crypto\.generate_key\(\s*:(rsa|eddsa)|JOSE\.JWK\.generate_key",
     None, 0, "Classical key pair generation."),
    ("sign-classical", "MEDIUM", "signature",
     r"(ecdsa|ed25519)\.Sign(ASN1)?\(|rsa\.Sign(PKCS1v15|PSS)\(|\bcreateSign\(|\bcrypto\.sign\(|"
     r"Signature\.getInstance\(\s*\"\w*with(RSA|ECDSA)|Signature\.getInstance\(\s*\"Ed25519|"
     r"\.SignData\(|\.SignHash\(|EVP_DigestSign(Init|Final)?\b|ECDSA_(do_)?sign\b|\bRSA_sign\b|"
     r"(Curve25519|P256|P384|P521)\.Signing|SecKeyCreateSignature|:public_key\.sign\b|\bv[1-4]\.public\b",
     None, 0, "Classical digital signature."),
    # --- symmetric / legacy ---------------------------------------------------
    ("aes-128", "LOW", "symmetric", r"\baes[-_]?128\b|AES_128_|aes128gcm|aes-128-gcm", None, 0,
     "AES-128 is still considered safe against Grover by NIST; CNSA 2.0 requires AES-256. Note only."),
    ("legacy-cipher", "LOW", "symmetric", r"\b(DESede|TripleDES|3DES|des-ede3|RC4|ARCFOUR)\b", None, 0,
     "Legacy cipher, already broken classically (not a PQ issue, but fix it first)."),
    # --- positives ------------------------------------------------------------
    ("pq-in-use", "INFO", "pq-positive",
     r"ML[-_]?KEM|\bmlkem|ML[-_]?DSA|\bmldsa|SLH[-_]?DSA|\bkyber|dilithium|sphincs|liboqs|oqs[-_]provider|"
     r"X25519MLKEM768|X-?Wing\b|crypto/mlkem",
     r"tls(mlkem|kyber|secpmlkem)\s*=\s*0", 0, "Post-quantum algorithm referenced."),
]
COMPILED = [(i, sev, cat, re.compile(rx, re.I | re.M), absent, win, msg)
            for i, sev, cat, rx, absent, win, msg in RULES]
SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}


def wanted(path):
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    if name.endswith((".min.js", ".map", "-lock.json", ".lock")) and name != "cargo.lock":
        return False
    return ext in CODE_EXT or ext in CONF_EXT or name in CONF_NAMES or name.startswith("dockerfile")


def walk(root, include_tests):
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not x.startswith(".terraform")]
        for f in files:
            p = os.path.join(d, f)
            rel = os.path.relpath(p, root)
            if not include_tests and TEST_HINT.search(rel):
                continue
            try:
                if os.path.getsize(p) <= MAX_BYTES:
                    yield p, rel
            except OSError:
                pass


KEY_EXT = {".pem", ".crt", ".cer", ".key", ".pub", ".der", ".p8", ".csr", ".cert", ".ca-bundle"}
KEYSTORE_EXT = {".p12", ".pfx", ".jks", ".keystore", ".bks", ".jceks"}
KEY_NAME = re.compile(r"^(id_(rsa|dsa|ecdsa|ed25519|ecdsa_sk|ed25519_sk)(\.pub)?|ssh_host_\w+_key(\.pub)?|authorized_keys2?)$")


def is_key_file(path):
    n = os.path.basename(path).lower()
    return os.path.splitext(n)[1] in KEY_EXT or bool(KEY_NAME.match(n))


def scan_keys(files):
    """Parse keys/certs in key files and PEM blocks embedded in code/config."""
    out = []
    for p, rel in files:
        ext = os.path.splitext(p)[1].lower()
        if ext in KEYSTORE_EXT:
            out.append({"rule": "keystore", "severity": "MEDIUM", "category": "key-material", "file": rel, "line": 1,
                        "snippet": "binary keystore",
                        "message": "Binary keystore: list its entries (keytool -list -v / openssl pkcs12 -info -nokeys) "
                                   "and classify each key. If it holds private keys it is also a committed secret."})
            continue
        if not (is_key_file(p) or wanted(p)):
            continue
        try:
            with open(p, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        if not is_key_file(p) and b"-----BEGIN" not in data and b"ssh-" not in data and b"ecdsa-sha2" not in data:
            continue
        for d in derutil.scan_key_blob(data):
            key = d.get("key", "?")
            pq = derutil.is_pq(key)
            kind = d["kind"]
            if pq:
                sev, cat, msg = "INFO", "pq-positive", "Post-quantum key/certificate."
            elif kind == "private-key":
                enc = d.get("encrypted")
                sev, cat = "HIGH", "key-material"
                msg = ("Private key committed to the repo. A secret-handling problem first, and classical. "
                       "Rotate it (deleting it from the tree does not remove it from git history).")
                key = "%s, %s" % (key, "encrypted" if enc else "UNENCRYPTED" if enc is False else "encryption unknown")
            elif kind == "certificate":
                anchor = d.get("is_ca") or d.get("self_signed")
                sev = "HIGH" if anchor else "MEDIUM"
                cat = "certificate"
                kind = "ca-or-self-signed-cert" if anchor else "leaf-cert"
                msg = ("CA or self-signed certificate with a classical key. Long-lived trust anchors get replaced first "
                       "(ML-DSA on OpenSSL 3.5+ for private PKI); check whether it's a test fixture." if anchor else
                       "Leaf certificate with a classical key. Public WebPKI has no PQ certs yet; private PKI can move "
                       "to ML-DSA on OpenSSL 3.5+.")
            elif kind == "dh-params":
                sev, cat, msg = "HIGH", "key-exchange", "Finite-field DH parameters: classical key agreement."
            elif key.startswith(("X25519", "X448")):
                sev, cat, msg = "HIGH", "key-exchange", "Classical key-agreement public key."
            else:
                sev, cat = "MEDIUM", "signature"
                msg = "Classical public key / CSR. If an RSA key is used for encryption (not signing), treat as HIGH."
            desc = key if "cert" not in kind else "%s, signed %s, until %s%s" % (
                key, d.get("signature"), d.get("not_after"), ", CA" if d.get("is_ca") else "")
            out.append({"rule": "key-file:" + kind, "severity": sev, "category": cat, "file": rel,
                        "line": data.count(b"\n", 0, d.get("offset", 0)) + 1,
                        "snippet": "%s: %s" % (kind, desc), "message": msg})
    return out


def read(p):
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def statement(text, start, lines, ln, win):
    """Text of the statement that starts at `start`: the rest of the line, plus
    following lines while brackets stay open (Go/JS/JSON) or while YAML list
    items continue, capped at `win` extra lines."""
    first = text[start: text.find("\n", start) if "\n" in text[start:] else len(text)]
    parts, bal = [first], 0
    bal += sum(first.count(c) for c in "{[(") - sum(first.count(c) for c in "}])")
    yaml_list = first.rstrip().endswith(":")
    for nxt in lines[ln + 1: ln + 1 + win]:
        if bal > 0:
            parts.append(nxt)
            bal += sum(nxt.count(c) for c in "{[(") - sum(nxt.count(c) for c in "}])")
        elif yaml_list and nxt.strip().startswith("-"):
            parts.append(nxt)
        else:
            break
    return "\n".join(parts)


def scan_findings(files):
    out = []
    for p, rel in files:
        if os.path.basename(p).lower() == "cargo.lock":
            continue
        text = read(p)
        lines = text.splitlines()
        for rid, sev, cat, rx, absent, win, msg in COMPILED:
            for m in rx.finditer(text):
                ln = text.count("\n", 0, m.start())
                if absent is not None:
                    ctx = (lines[ln] if ln < len(lines) else "") + "\n" + statement(text, m.start(), lines, ln, win)
                    if (absent.search(ctx) if hasattr(absent, "search") else re.search(absent, ctx, re.I)):
                        continue
                snippet = lines[ln].strip() if ln < len(lines) else ""
                if cat == "key-material":
                    snippet = "[redacted private key header]"
                out.append({"rule": rid, "severity": sev, "category": cat, "file": rel,
                            "line": ln + 1, "snippet": snippet[:200], "message": msg})
    # one finding per (rule, file, line)
    seen, dedup = set(), []
    for f in out:
        k = (f["rule"], f["file"], f["line"])
        if k not in seen:
            seen.add(k)
            dedup.append(f)
    return dedup


# ---------------------------------------------------------------- inventory ----
def vtuple(s):
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3]) or (0,)


def verdict_go(v):
    return ("yes", "Go >= 1.24 uses X25519MLKEM768 by default") if vtuple(v) >= (1, 24) else \
           ("no", "Go < 1.24: upgrade to 1.24+")


def verdict_node(v):
    t = vtuple(v)
    major_only = len(t) == 1
    if t[0] >= 25:
        return ("yes", "Node 25+ bundles OpenSSL 3.5+")
    if t[0] in (24, 22):
        cut = (24, 5) if t[0] == 24 else (22, 20)
        if major_only:
            return ("likely", "Node %d: only %d.%d+ has the hybrid default; a floating tag resolves to a recent patch" % (t[0], *cut))
        return ("yes", "Node %d.%d+ bundles OpenSSL 3.5" % cut) if t >= cut else ("no", "Node %s < %d.%d: upgrade" % (v, *cut))
    return ("no", "Node %d bundles OpenSSL without ML-KEM: move to 22.20+ or 24.5+" % t[0])


def verdict_java(v):
    t = vtuple(v)
    return ("yes", "JDK 27+ (JEP 527) default") if t[0] >= 27 else \
           ("no", "JDK < 27 has no hybrid TLS in SunJSSE (25 LTS included); use JDK 27+ or a PQ JSSE provider, or terminate TLS in front")


def verdict_rustls(v, has_awslc, has_ring_only):
    if vtuple(v) < (0, 23, 27):
        return ("no", "rustls < 0.23.27: upgrade")
    if has_ring_only:
        return ("no", "rustls >= 0.23.27 but only the ring provider is present (no ML-KEM)")
    return ("yes" if has_awslc else "likely", "rustls >= 0.23.27 with aws-lc-rs enables X25519MLKEM768 by default")


def verdict_image(img):
    i = img.lower()
    tag = i.split(":", 1)[1] if ":" in i else "latest"
    base = i.split(":")[0].split("/")[-1]
    if "bookworm" in tag or "bullseye" in tag or "buster" in tag:
        return ("no", "Debian %s ships OpenSSL < 3.5" % ("12" if "bookworm" in tag else "11 or older"))
    if "trixie" in tag or "forky" in tag:
        return ("yes", "Debian 13+ ships OpenSSL 3.5")
    m = re.search(r"alpine:?(\d+)\.(\d+)", i) or re.search(r"alpine(\d+)\.(\d+)", tag)
    if m:
        ok = (int(m.group(1)), int(m.group(2))) >= (3, 22)
        return ("yes", "Alpine 3.22+ ships OpenSSL 3.5") if ok else ("no", "Alpine < 3.22 ships OpenSSL < 3.5")
    if base == "ubuntu":
        t = vtuple(tag)
        if tag in ("latest", "rolling") or t >= (25, 10):
            return ("yes", "Ubuntu 25.10/26.04+ ships OpenSSL 3.5")
        return ("no", "Ubuntu %s ships OpenSSL 3.0" % tag)
    if base == "debian":
        t = vtuple(tag)
        return ("yes", "Debian 13+") if (tag == "latest" or t >= (13,)) else ("no", "Debian <= 12: OpenSSL 3.0")
    if re.search(r"(ubi|rhel|rockylinux|almalinux)", base):
        return ("check", "RHEL family: 10.1+ enables hybrid ML-KEM by default; 9.x needs crypto-policy DEFAULT:PQ")
    if "distroless" in i or base in ("scratch",):
        return ("check", "distroless/scratch: TLS comes from the app's own stack (Go/Rust static) or the bundled libssl")
    if base in ("python", "ruby", "php", "nginx", "httpd", "haproxy", "perl") and "alpine" not in tag:
        return ("check", "untagged distro: current official images are Debian-based; trixie (3.5) only if built "
                         "after the switch. Pin '-trixie' or verify with `openssl version` inside the image")
    return ("check", "verify the libssl version inside the image")


def inventory(root, files):
    inv = []
    cargo_lock = None
    for p, rel in files:
        name = os.path.basename(p).lower()
        text = read(p)
        if name == "go.mod":
            m = re.search(r"^go\s+(\d+\.\d+(\.\d+)?)", text, re.M)
            tc = re.search(r"^toolchain\s+go(\S+)", text, re.M)
            v = tc.group(1) if tc else (m.group(1) if m else None)
            if v:
                ok, why = verdict_go(v)
                inv.append({"component": "Go", "version": v, "source": rel, "pq_default": ok, "note": why +
                            " (go directive is a minimum; the actual toolchain that builds the binary decides)"})
        elif name == "package.json":
            try:
                eng = json.loads(text).get("engines", {}).get("node")
            except Exception:
                eng = None
            if eng:
                ok, why = verdict_node(re.sub(r"^[^\d]*", "", eng))
                why += " (engines is a minimum; check what actually runs in production)"
                inv.append({"component": "Node.js (engines)", "version": eng, "source": rel, "pq_default": ok, "note": why})
        elif name in (".nvmrc", ".node-version"):
            v = text.strip().lstrip("v")
            if v and v[0].isdigit():
                ok, why = verdict_node(v)
                inv.append({"component": "Node.js", "version": v, "source": rel, "pq_default": ok, "note": why})
        elif name == ".tool-versions":
            for tool, v in re.findall(r"^(nodejs|golang|java|python)\s+(\S+)", text, re.M):
                fn = {"nodejs": verdict_node, "golang": verdict_go, "java": lambda x: verdict_java(re.sub(r"^\D+", "", x))}.get(tool)
                ok, why = fn(v) if fn else ("check", "Python TLS follows the linked OpenSSL")
                inv.append({"component": tool, "version": v, "source": rel, "pq_default": ok, "note": why})
        elif name.startswith("dockerfile") or name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            for img in re.findall(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", text, re.M | re.I) + \
                       re.findall(r"^\s*image:\s*['\"]?([^\s'\"]+)", text, re.M):
                if img.lower() == "scratch" or img.startswith("$"):
                    continue
                low = img.lower()
                base = low.split(":")[0].split("/")[-1]
                tag = low.split(":", 1)[1] if ":" in low else ""
                vtag = tag.split("-")[0]
                if base == "node" and vtag[:1].isdigit():
                    ok, why = verdict_node(vtag)
                elif base == "golang" and vtag[:1].isdigit():
                    ok, why = verdict_go(vtag)
                elif base in ("eclipse-temurin", "openjdk", "amazoncorretto", "azul/zulu-openjdk", "maven", "gradle") and tag:
                    jv = re.search(r"(?:jdk|java)?-?(\d+)", tag.split("-jdk")[-1] if base in ("maven", "gradle") else tag)
                    ok, why = verdict_java(jv.group(1)) if jv else ("check", "could not read JDK version")
                else:
                    ok, why = verdict_image(img)
                inv.append({"component": "image", "version": img, "source": rel, "pq_default": ok, "note": why})
        elif name == "cargo.lock":
            cargo_lock = (rel, text)
        elif name == "pom.xml":
            m = re.search(r"<(java\.version|maven\.compiler\.release|maven\.compiler\.target|release)>\s*(\d+)", text)
            if m:
                ok, why = verdict_java(m.group(2))
                inv.append({"component": "Java", "version": m.group(2), "source": rel, "pq_default": ok, "note": why})
            for art, v in re.findall(r"<artifactId>(bctls-\w+|bcprov-\w+)</artifactId>\s*<version>([^<]+)", text):
                inv.append({"component": art, "version": v, "source": rel, "pq_default": "check",
                            "note": "BouncyCastle: check its release notes for ML-KEM TLS groups at this version"})
        elif name.endswith((".gradle", ".gradle.kts")):
            m = re.search(r"JavaLanguageVersion\.of\(\s*(\d+)|sourceCompatibility\s*=\s*['\"]?(?:JavaVersion\.VERSION_)?(\d+)", text)
            if m:
                v = m.group(1) or m.group(2)
                ok, why = verdict_java(v)
                inv.append({"component": "Java", "version": v, "source": rel, "pq_default": ok, "note": why})
        elif name.endswith(".csproj"):
            for tf in re.findall(r"<TargetFrameworks?>([^<]+)<", text):
                inv.append({"component": ".NET", "version": tf, "source": rel, "pq_default": "check",
                            "note": "On Linux .NET TLS follows the system OpenSSL (3.5 => hybrid default); on Windows it follows SChannel. "
                                    ".NET 10 adds ML-KEM/ML-DSA APIs for app-level use"})
        elif name in (".python-version",) or (name == "pyproject.toml" and "requires-python" in text):
            v = text.strip() if name == ".python-version" else re.search(r"requires-python\s*=\s*['\"]([^'\"]+)", text).group(1)
            inv.append({"component": "Python", "version": v, "source": rel, "pq_default": "check",
                        "note": "Python's ssl module uses the OpenSSL it is linked against: 3.5+ => hybrid default. "
                                "Check `python -c 'import ssl;print(ssl.OPENSSL_VERSION)'` in the deployed image"})
        elif name.endswith(".tf"):
            for pol in re.findall(r"ssl_policy\s*=\s*\"([^\"]+)\"", text):
                inv.append({"component": "AWS load balancer TLS policy", "version": pol, "source": rel,
                            "pq_default": "yes" if "pq" in pol.lower() else "check",
                            "note": "Look up whether this ELB security policy includes ML-KEM groups; probe the live endpoint"})
            for v in re.findall(r"minimum_protocol_version\s*=\s*\"([^\"]+)\"", text):
                inv.append({"component": "CloudFront min protocol", "version": v, "source": rel, "pq_default": "check",
                            "note": "Edge PQ support is provider-side; probe the live endpoint"})
    if cargo_lock:
        rel, text = cargo_lock
        pk = dict(re.findall(r'name = "([^"]+)"\nversion = "([^"]+)"', text))
        if "rustls" in pk:
            ok, why = verdict_rustls(pk["rustls"], "aws-lc-rs" in pk, "ring" in pk and "aws-lc-rs" not in pk)
            inv.append({"component": "rustls", "version": pk["rustls"], "source": rel, "pq_default": ok, "note": why})
        if "openssl" in pk or "openssl-sys" in pk:
            inv.append({"component": "rust-openssl", "version": pk.get("openssl", pk.get("openssl-sys")), "source": rel,
                        "pq_default": "check", "note": "follows the linked system OpenSSL (3.5+ => hybrid default)"})
    return inv


# ------------------------------------------------------------------- output ----
def render(inv, dep_list, findings, max_per_rule, root):
    out = ["# PQC static scan: %s" % os.path.abspath(root), ""]
    out.append("## Inventory (TLS stacks and runtimes)")
    if not inv:
        out.append("No runtime/version manifests recognised.")
    for i in inv:
        out.append("- [%s] %s %s  (%s)  %s" % (i["pq_default"].upper(), i["component"], i["version"], i["source"], i["note"]))
    out.append("")
    out.append("## Crypto dependencies (leads: find where each is imported and what it protects)")
    if not dep_list:
        out.append("None recognised.")
    for d in dep_list:
        out.append("- [%s] %s %s (%s)  %s  [%s]" % (
            d["role"].upper(), d["ecosystem"], d["name"],
            "direct" if d["direct"] else "transitive" if d["direct"] is False else "lockfile",
            d["note"], ", ".join(d["sources"][:3])))
    out.append("")
    counts = defaultdict(int)
    for f in findings:
        counts[f["severity"]] += 1
    out.append("## Findings: " + ", ".join("%s %d" % (s, counts[s]) for s in ("HIGH", "MEDIUM", "LOW", "INFO")))
    by_rule = defaultdict(list)
    for f in findings:
        by_rule[(SEV_ORDER[f["severity"]], f["category"], f["rule"])].append(f)
    for (sev_i, cat, rule), items in sorted(by_rule.items()):
        sev = items[0]["severity"]
        out.append("")
        out.append("### [%s] %s / %s (%d)" % (sev, cat, rule, len(items)))
        out.append(items[0]["message"])
        for f in items[:max_per_rule]:
            out.append("  - %s:%d  %s" % (f["file"], f["line"], f["snippet"]))
        if len(items) > max_per_rule:
            out.append("  - ... %d more" % (len(items) - max_per_rule))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--max-per-rule", type=int, default=15)
    ap.add_argument("--include-tests", action="store_true", help="also scan test/fixture paths")
    a = ap.parse_args()
    if not os.path.isdir(a.path):
        print("not a directory: %s" % a.path, file=sys.stderr)
        sys.exit(2)
    all_files = list(walk(a.path, a.include_tests))
    files = [f for f in all_files if wanted(f[0])]
    inv_files = [f for f in all_files if wanted(f[0]) or f[0].lower().endswith((".csproj", ".fsproj"))]
    inv = inventory(a.path, inv_files)
    dep_list = depscan.scan_deps(f for f in all_files if depscan.is_dep_file(os.path.basename(f[0])))
    findings = scan_findings(files) + scan_keys(all_files)
    if a.json:
        print(json.dumps({"files_scanned": len(files), "inventory": inv, "dependencies": dep_list,
                          "findings": findings}, indent=2))
    else:
        print(render(inv, dep_list, findings, a.max_per_rule, a.path))
        print("\n(%d code/config files scanned, %d files walked)" % (len(files), len(all_files)))


if __name__ == "__main__":
    main()
