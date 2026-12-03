"""Crypto dependency inventory from manifests and lockfiles (stdlib only).

Presence of a library is a lead, not a finding: the auditor still has to find
where it is imported and what it protects.

Roles:
  kex   key agreement / public-key encryption (harvest-now-decrypt-later exposure)
  sig   signatures / authentication only
  both  can do either; check which APIs are used
  tls   TLS or SSH stack: PQ status depends on version and config
  pq    post-quantum capable
"""
import json
import os
import re

C = {  # (ecosystem, name) -> (role, note)
    # npm
    ("npm", "node-forge"): ("both", "pure-JS RSA/X.509/TLS; no PQ"),
    ("npm", "elliptic"): ("both", "ECDH/ECDSA/EdDSA"),
    ("npm", "jsonwebtoken"): ("sig", "JWT RS/PS/ES algorithms"),
    ("npm", "jws"): ("sig", "JWS"), ("npm", "jwa"): ("sig", "JWA primitives"),
    ("npm", "jose"): ("both", "JWS/JWE incl. ECDH-ES and RSA-OAEP"),
    ("npm", "node-jose"): ("both", "JWS/JWE"),
    ("npm", "tweetnacl"): ("both", "X25519 box / Ed25519"),
    ("npm", "libsodium-wrappers"): ("both", "X25519 box / Ed25519"),
    ("npm", "sodium-native"): ("both", "X25519 box / Ed25519"),
    ("npm", "@noble/curves"): ("both", "ECDH/ECDSA/EdDSA"),
    ("npm", "@noble/ed25519"): ("sig", "Ed25519"), ("npm", "@noble/secp256k1"): ("sig", "secp256k1"),
    ("npm", "node-rsa"): ("both", "RSA"), ("npm", "openpgp"): ("both", "OpenPGP"),
    ("npm", "ssh2"): ("tls", "SSH implementation: check KEX list"),
    ("npm", "pkijs"): ("sig", "X.509/CMS"), ("npm", "@peculiar/x509"): ("sig", "X.509"),
    ("npm", "@node-saml/node-saml"): ("sig", "SAML XML signatures"), ("npm", "samlify"): ("sig", "SAML"),
    ("npm", "passport-saml"): ("sig", "SAML"),
    ("npm", "@simplewebauthn/server"): ("sig", "WebAuthn (ES256/RS256): authenticator-bound"),
    ("npm", "ethers"): ("sig", "secp256k1: protocol-fixed"), ("npm", "web3"): ("sig", "secp256k1: protocol-fixed"),
    ("npm", "bitcoinjs-lib"): ("sig", "secp256k1: protocol-fixed"),
    ("npm", "@noble/post-quantum"): ("pq", "ML-KEM / ML-DSA / SLH-DSA"),
    # Go
    ("go", "github.com/golang-jwt/jwt"): ("sig", "JWT"), ("go", "github.com/dgrijalva/jwt-go"): ("sig", "JWT (unmaintained)"),
    ("go", "github.com/lestrrat-go/jwx"): ("both", "JWS/JWE"), ("go", "github.com/go-jose/go-jose"): ("both", "JWS/JWE"),
    ("go", "gopkg.in/square/go-jose.v2"): ("both", "JWS/JWE (deprecated)"),
    ("go", "golang.org/x/crypto"): ("both", "check subpackages: nacl, ssh, curve25519, openpgp"),
    ("go", "github.com/ProtonMail/go-crypto"): ("both", "OpenPGP"),
    ("go", "github.com/cloudflare/circl"): ("pq", "has ML-KEM/ML-DSA/X-Wing plus classical; check which"),
    ("go", "github.com/ethereum/go-ethereum"): ("sig", "secp256k1: protocol-fixed"),
    ("go", "github.com/crewjam/saml"): ("sig", "SAML"), ("go", "github.com/russellhaering/goxmldsig"): ("sig", "XML-DSig"),
    ("go", "github.com/go-webauthn/webauthn"): ("sig", "WebAuthn"),
    # Python
    ("py", "cryptography"): ("both", "check imports: hazmat.asymmetric.*"),
    ("py", "pycryptodome"): ("both", "RSA/ECC/DH"), ("py", "pycryptodomex"): ("both", "RSA/ECC/DH"),
    ("py", "pycrypto"): ("both", "unmaintained"), ("py", "pyjwt"): ("sig", "JWT"),
    ("py", "python-jose"): ("both", "JWS/JWE"), ("py", "jwcrypto"): ("both", "JWS/JWE"),
    ("py", "authlib"): ("both", "JOSE/OAuth"), ("py", "josepy"): ("sig", "ACME JOSE"),
    ("py", "pynacl"): ("both", "X25519 box / Ed25519"), ("py", "rsa"): ("both", "pure-Python RSA"),
    ("py", "ecdsa"): ("sig", "pure-Python ECDSA"), ("py", "paramiko"): ("tls", "SSH: 5.x offers mlkem768x25519"),
    ("py", "asyncssh"): ("tls", "SSH: check KEX list"), ("py", "pyopenssl"): ("tls", "follows linked OpenSSL"),
    ("py", "python3-saml"): ("sig", "SAML"), ("py", "pysaml2"): ("sig", "SAML"), ("py", "signxml"): ("sig", "XML-DSig"),
    ("py", "webauthn"): ("sig", "WebAuthn"), ("py", "pgpy"): ("both", "OpenPGP"), ("py", "python-gnupg"): ("both", "OpenPGP"),
    ("py", "coincurve"): ("sig", "secp256k1"), ("py", "eth-keys"): ("sig", "secp256k1"),
    ("py", "liboqs-python"): ("pq", "liboqs bindings"), ("py", "oqs"): ("pq", "liboqs bindings"),
    ("py", "pqcrypto"): ("pq", "PQ primitives"), ("py", "kyber-py"): ("pq", "ML-KEM (reference, not for prod)"),
    # Rust
    ("rust", "rsa"): ("both", "RSA"), ("rust", "p256"): ("both", "ECDH/ECDSA"), ("rust", "p384"): ("both", "ECDH/ECDSA"),
    ("rust", "p521"): ("both", "ECDH/ECDSA"), ("rust", "k256"): ("sig", "secp256k1"),
    ("rust", "ed25519-dalek"): ("sig", "Ed25519"), ("rust", "x25519-dalek"): ("kex", "X25519"),
    ("rust", "ring"): ("both", "classical only; as rustls provider = no PQ TLS"),
    ("rust", "jsonwebtoken"): ("sig", "JWT"), ("rust", "josekit"): ("both", "JWS/JWE"),
    ("rust", "openssl"): ("tls", "follows linked OpenSSL"), ("rust", "sequoia-openpgp"): ("both", "OpenPGP"),
    ("rust", "pgp"): ("both", "OpenPGP"), ("rust", "russh"): ("tls", "SSH: check KEX list"),
    ("rust", "crypto_box"): ("kex", "X25519 box"), ("rust", "hpke"): ("kex", "HPKE: check KEM"),
    ("rust", "ml-kem"): ("pq", "ML-KEM"), ("rust", "ml-dsa"): ("pq", "ML-DSA"), ("rust", "libcrux-ml-kem"): ("pq", "ML-KEM"),
    ("rust", "pqcrypto"): ("pq", "PQ primitives"), ("rust", "oqs"): ("pq", "liboqs"),
    ("rust", "aws-lc-rs"): ("tls", "has ML-KEM; rustls PQ provider"),
    # JVM (artifactId)
    ("jvm", "bcprov"): ("both", "BouncyCastle: classical and (recent versions) ML-KEM/ML-DSA"),
    ("jvm", "bcpkix"): ("sig", "BouncyCastle PKIX"), ("jvm", "bctls"): ("tls", "BouncyCastle JSSE: check ML-KEM group support"),
    ("jvm", "nimbus-jose-jwt"): ("both", "JWS/JWE"), ("jvm", "jjwt"): ("sig", "JWT"), ("jvm", "jjwt-api"): ("sig", "JWT"),
    ("jvm", "java-jwt"): ("sig", "JWT (auth0)"), ("jvm", "tink"): ("both", "Tink: hybrid encryption/signatures"),
    ("jvm", "jsch"): ("tls", "SSH: check KEX list"), ("jvm", "sshj"): ("tls", "SSH"), ("jvm", "sshd-core"): ("tls", "Apache MINA SSHD"),
    ("jvm", "opensaml-core"): ("sig", "SAML"), ("jvm", "webauthn4j-core"): ("sig", "WebAuthn"),
    ("jvm", "webauthn-server-core"): ("sig", "WebAuthn"), ("jvm", "core"): None,  # placeholder, ignored
    # Ruby
    ("ruby", "jwt"): ("sig", "JWT"), ("ruby", "json-jwt"): ("sig", "JWT"), ("ruby", "rbnacl"): ("both", "libsodium"),
    ("ruby", "net-ssh"): ("tls", "SSH: check KEX list"), ("ruby", "ruby-saml"): ("sig", "SAML"),
    ("ruby", "webauthn"): ("sig", "WebAuthn"), ("ruby", "ed25519"): ("sig", "Ed25519"),
    # PHP (composer)
    ("php", "firebase/php-jwt"): ("sig", "JWT"), ("php", "lcobucci/jwt"): ("sig", "JWT"),
    ("php", "web-token/jwt-framework"): ("both", "JWS/JWE"), ("php", "phpseclib/phpseclib"): ("both", "RSA/EC/SSH"),
    ("php", "paragonie/sodium_compat"): ("both", "libsodium"), ("php", "onelogin/php-saml"): ("sig", "SAML"),
    ("php", "web-auth/webauthn-lib"): ("sig", "WebAuthn"), ("php", "paragonie/paseto"): ("sig", "PASETO public = Ed25519/ECDSA"),
    # .NET (NuGet)
    ("nuget", "system.identitymodel.tokens.jwt"): ("sig", "JWT"), ("nuget", "microsoft.identitymodel.tokens"): ("sig", "JWT/JWS"),
    ("nuget", "bouncycastle.cryptography"): ("both", "BouncyCastle"), ("nuget", "portable.bouncycastle"): ("both", "BouncyCastle (old)"),
    ("nuget", "nsec.cryptography"): ("both", "libsodium"), ("nuget", "jose-jwt"): ("both", "JWS/JWE"),
    ("nuget", "ssh.net"): ("tls", "SSH: check KEX list"), ("nuget", "fido2"): ("sig", "WebAuthn"),
    ("nuget", "sustainsys.saml2"): ("sig", "SAML"),
}
C = {k: v for k, v in C.items() if v}
PQ_NAME_HINT = re.compile(r"kyber|mlkem|ml-kem|dilithium|ml-dsa|mldsa|slh-dsa|post-quantum|liboqs", re.I)


def _read(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _norm_py(n):
    return re.sub(r"[-_.]+", "-", n).lower()


def extract(path):
    """Return (ecosystem, {name: direct_bool_or_None}) for a manifest/lockfile, else None."""
    name = os.path.basename(path).lower()
    text = _read(path)
    out = {}
    if name == "package.json":
        try:
            j = json.loads(text)
        except Exception:
            return None
        for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            for n in (j.get(sec) or {}):
                out[n] = True
        return "npm", out
    if name == "package-lock.json" or name == "npm-shrinkwrap.json":
        try:
            j = json.loads(text)
        except Exception:
            return None
        for k in (j.get("packages") or {}):
            if "node_modules/" in k:
                out[k.rsplit("node_modules/", 1)[1]] = None
        for k in (j.get("dependencies") or {}):
            out.setdefault(k, None)
        return "npm", out
    if name == "yarn.lock":
        for m in re.finditer(r'(?m)^"?(@?[^@\s",]+)@', text):
            out[m.group(1)] = None
        return "npm", out
    if name == "pnpm-lock.yaml":
        for m in re.finditer(r"(?m)^\s{2,4}'?/?(@?[^@\s':/]+(?:/[^@\s':]+)?)@\d", text):
            out[m.group(1)] = None
        return "npm", out
    if name == "go.mod":
        for m in re.finditer(r"(?m)^\s*(?:require\s+)?([a-z0-9.\-]+\.[a-z]+/[^\s]+)\s+v[^\s]+(\s*//\s*indirect)?", text):
            out[m.group(1)] = not bool(m.group(2))
        return "go", out
    if name.startswith("requirements") and name.endswith(".txt"):
        for m in re.finditer(r"(?m)^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", text):
            out[_norm_py(m.group(1))] = True
        return "py", out
    if name == "pyproject.toml":
        for m in re.finditer(r"""['"]([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;].*?)?['"]""", text):
            out[_norm_py(m.group(1))] = True
        for m in re.finditer(r"(?m)^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*[\"{]", text):
            out.setdefault(_norm_py(m.group(1)), True)
        return "py", out
    if name in ("poetry.lock", "uv.lock", "pdm.lock"):
        for m in re.finditer(r'(?m)^name\s*=\s*"([^"]+)"', text):
            out[_norm_py(m.group(1))] = None
        return "py", out
    if name == "pipfile.lock":
        try:
            j = json.loads(text)
            for sec in ("default", "develop"):
                for n in (j.get(sec) or {}):
                    out[_norm_py(n)] = None
        except Exception:
            return None
        return "py", out
    if name == "cargo.lock":
        for m in re.finditer(r'(?m)^name = "([^"]+)"', text):
            out[m.group(1)] = None
        return "rust", out
    if name == "cargo.toml":
        sec = None
        for line in text.splitlines():
            h = re.match(r"\s*\[([^\]]+)\]", line)
            if h:
                sec = h.group(1)
                continue
            if sec and "dependencies" in sec:
                m = re.match(r"\s*([A-Za-z0-9_-]+)\s*=", line)
                if m:
                    out[m.group(1)] = True
        return "rust", out
    if name == "pom.xml" or name.endswith((".gradle", ".gradle.kts")) or name == "gradle.lockfile":
        for m in re.finditer(r"<artifactId>([^<]+)</artifactId>", text):
            out[m.group(1)] = True
        for m in re.finditer(r"""['"]?[\w.\-]+:([\w.\-]+)(?::[\w.\-${}]+)?['"]?""", text):
            out.setdefault(m.group(1), True)
        return "jvm", out
    if name == "gemfile.lock":
        for m in re.finditer(r"(?m)^ {4}([a-z0-9_\-]+) \(", text):
            out[m.group(1)] = None
        return "ruby", out
    if name == "gemfile":
        for m in re.finditer(r"""(?m)^\s*gem\s+['"]([^'"]+)""", text):
            out[m.group(1)] = True
        return "ruby", out
    if name in ("composer.json", "composer.lock"):
        try:
            j = json.loads(text)
        except Exception:
            return None
        if name == "composer.json":
            for sec in ("require", "require-dev"):
                for n in (j.get(sec) or {}):
                    out[n.lower()] = True
        else:
            for sec in ("packages", "packages-dev"):
                for p in (j.get(sec) or []):
                    out[p.get("name", "").lower()] = None
        return "php", out
    if name.endswith((".csproj", ".fsproj", ".vbproj")) or name in ("packages.config", "directory.packages.props"):
        for m in re.finditer(r"""(?:PackageReference|PackageVersion|package)\s+(?:Include|id)\s*=\s*["']([^"']+)""", text, re.I):
            out[m.group(1).lower()] = True
        return "nuget", out
    return None


def lookup(eco, dep):
    if (eco, dep) in C:
        return C[(eco, dep)]
    if eco == "go":  # module paths carry /vN suffixes and subpaths
        for (e, n), v in C.items():
            if e == "go" and (dep == n or re.fullmatch(re.escape(n) + r"/v\d+", dep)):
                return v
    if eco == "jvm":  # bcprov-jdk18on, jjwt-impl, etc.
        for (e, n), v in C.items():
            if e == "jvm" and (dep == n or dep.startswith(n + "-")):
                return v
    if PQ_NAME_HINT.search(dep):
        return ("pq", "name suggests PQ; verify")
    return None


def scan_deps(files):
    """files: iterable of (abs_path, rel_path). Returns list of crypto dependency dicts."""
    agg = {}
    for p, rel in files:
        r = extract(p)
        if not r:
            continue
        eco, deps = r
        for dep, direct in deps.items():
            hit = lookup(eco, dep)
            if not hit:
                continue
            key = (eco, dep)
            e = agg.setdefault(key, {"ecosystem": eco, "name": dep, "role": hit[0], "note": hit[1],
                                     "direct": None, "sources": []})
            if direct:
                e["direct"] = True
            elif e["direct"] is None and direct is False:
                e["direct"] = False
            if rel not in e["sources"]:
                e["sources"].append(rel)
    order = {"kex": 0, "both": 1, "sig": 2, "tls": 3, "pq": 4}
    return sorted(agg.values(), key=lambda d: (order[d["role"]], not d["direct"], d["ecosystem"], d["name"]))


DEP_FILES = {"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
             "go.mod", "pyproject.toml", "poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock",
             "cargo.lock", "cargo.toml", "pom.xml", "gradle.lockfile", "gemfile", "gemfile.lock",
             "composer.json", "composer.lock", "packages.config", "directory.packages.props"}


def is_dep_file(name):
    n = name.lower()
    return (n in DEP_FILES or (n.startswith("requirements") and n.endswith(".txt"))
            or n.endswith((".gradle", ".gradle.kts", ".csproj", ".fsproj", ".vbproj")))
