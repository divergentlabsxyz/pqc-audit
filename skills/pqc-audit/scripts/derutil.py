"""Minimal DER / PEM / OpenSSH key parsing (stdlib only), shared by the scripts.

Only reads algorithm identifiers, key sizes, validity and the CA flag. Never
returns or prints key material.
"""
import base64
import re
import struct

OIDS = {
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.3.101.110": "X25519",
    "1.3.101.111": "X448", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "1.2.840.113549.1.1.10": "RSASSA-PSS", "1.2.840.10040.4.1": "DSA", "1.2.840.113549.1.3.1": "DH",
    "1.2.840.113549.1.1.4": "md5WithRSA", "1.2.840.113549.1.1.5": "sha1WithRSA", "1.2.840.113549.1.1.11": "sha256WithRSA",
    "1.2.840.113549.1.1.12": "sha384WithRSA", "1.2.840.113549.1.1.13": "sha512WithRSA",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512", "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}
PQ_NAMES = ("ML-DSA", "ML-KEM", "SLH-DSA")


def der_read(b, i):
    tag = b[i]; i += 1
    ln = b[i]; i += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[i:i + n], "big"); i += n
    return tag, b[i:i + ln], i + ln


def der_children(b):
    out, i = [], 0
    while i < len(b):
        tag, val, i = der_read(b, i)
        out.append((tag, val))
    return out


def oid_str(v):
    parts = [v[0] // 40, v[0] % 40]
    n = 0
    for byte in v[1:]:
        n = (n << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(n); n = 0
    return ".".join(map(str, parts))


def oid_name(v):
    s = oid_str(v)
    if s.startswith("2.16.840.1.101.3.4.3.") and int(s.rsplit(".", 1)[1]) in range(20, 32):
        return "SLH-DSA"
    return OIDS.get(s, s)


def alg_name(algid_val):
    kids = der_children(algid_val)
    name = oid_name(kids[0][1])
    if name == "EC" and len(kids) > 1 and kids[1][0] == 0x06:
        name += "/" + oid_name(kids[1][1])
    return name


def rsa_bits_from_modulus(mod):
    return len(mod.lstrip(b"\x00")) * 8


def describe_spki(spki_val):
    kids = der_children(spki_val)
    name = alg_name(kids[0][1])
    if name == "RSA":
        rsapub = der_children(der_children(kids[1][1][1:])[0][1])
        name += "-%d" % rsa_bits_from_modulus(rsapub[0][1])
    return name


def is_pq(name):
    return any(name.startswith(p) for p in PQ_NAMES)


def _time(tag, val):
    s = val.decode(errors="replace")
    if tag == 0x17:  # UTCTime YYMMDD...
        yy = int(s[:2])
        return "%d-%s-%s" % (2000 + yy if yy < 50 else 1900 + yy, s[2:4], s[4:6])
    return "%s-%s-%s" % (s[:4], s[4:6], s[6:8])


def parse_cert(der):
    _, cert, _ = der_read(der, 0)
    top = der_children(cert)
    tbs = der_children(top[0][1])
    idx = 1 if tbs[0][0] == 0xA0 else 0
    issuer, validity, subject = tbs[idx + 2][1], tbs[idx + 3][1], tbs[idx + 4][1]
    not_after = _time(*der_children(validity)[1])
    is_ca = False
    for tag, val in tbs[idx + 6:]:
        if tag == 0xA3:
            for _, ext in der_children(der_children(val)[0][1]):
                parts = der_children(ext)
                if oid_str(parts[0][1]) == "2.5.29.19":
                    bc = der_children(der_children(parts[-1][1])[0][1])
                    is_ca = bool(bc) and bc[0][0] == 0x01 and bc[0][1] != b"\x00"
    return {"key": describe_spki(tbs[idx + 5][1]), "signature": alg_name(top[1][1]),
            "not_after": not_after, "is_ca": is_ca, "self_signed": issuer == subject}


def parse_csr(der):
    _, csr, _ = der_read(der, 0)
    info = der_children(der_children(csr)[0][1])
    return {"key": describe_spki(info[2][1])}


def parse_private_der(pem_type, der):
    _, body, _ = der_read(der, 0)
    kids = der_children(body)
    if pem_type == "RSA PRIVATE KEY":
        return "RSA-%d" % rsa_bits_from_modulus(kids[1][1])
    if pem_type == "EC PRIVATE KEY":
        for tag, val in kids:
            if tag == 0xA0:
                return "EC/" + oid_name(der_children(val)[0][1])
        return "EC"
    if pem_type == "DSA PRIVATE KEY":
        return "DSA"
    # PKCS#8 PrivateKeyInfo / OneAsymmetricKey
    name = alg_name(kids[1][1])
    if name == "RSA":
        inner = der_children(der_read(kids[2][1], 0)[1])
        name += "-%d" % rsa_bits_from_modulus(inner[1][1])
    return name


def _ssh_str(b, i):
    n = struct.unpack("!I", b[i:i + 4])[0]
    return b[i + 4:i + 4 + n], i + 4 + n


def describe_ssh_pubblob(blob):
    ktype, i = _ssh_str(blob, 0)
    ktype = ktype.decode(errors="replace")
    if ktype == "ssh-rsa":
        _, i = _ssh_str(blob, i)          # e
        n, _ = _ssh_str(blob, i)          # n
        return "ssh-rsa-%d" % rsa_bits_from_modulus(n)
    return ktype


def parse_openssh_private(b64):
    raw = base64.b64decode(b64)
    magic = b"openssh-key-v1\x00"
    if not raw.startswith(magic):
        return {"key": "OpenSSH (unrecognised)", "encrypted": None}
    i = len(magic)
    cipher, i = _ssh_str(raw, i)
    _, i = _ssh_str(raw, i)  # kdfname
    _, i = _ssh_str(raw, i)  # kdfoptions
    i += 4                   # nkeys
    pub, _ = _ssh_str(raw, i)
    return {"key": describe_ssh_pubblob(pub), "encrypted": cipher != b"none"}


PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\s+(.*?)-----END \1-----", re.S)
SSH_PUB_RE = re.compile(rb"(?<![\w-])(ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp\d+|"
                        rb"sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+(AAAA[A-Za-z0-9+/=]{36,})")


def scan_key_blob(data):
    """Yield dicts describing each key/cert found in a file's bytes."""
    found = False
    for m in PEM_RE.finditer(data):
        found = True
        ptype = m.group(1).decode()
        b64 = re.sub(rb"[^A-Za-z0-9+/=]", b"", m.group(2).split(b"\n\n")[-1])
        try:
            der = base64.b64decode(b64)
            if ptype in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
                d = parse_cert(der); d["kind"] = "certificate"
            elif ptype in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
                d = parse_csr(der); d["kind"] = "csr"
            elif ptype == "OPENSSH PRIVATE KEY":
                d = parse_openssh_private(b64); d["kind"] = "private-key"
            elif ptype == "ENCRYPTED PRIVATE KEY":
                d = {"kind": "private-key", "key": "unknown (encrypted PKCS#8)", "encrypted": True}
            elif ptype.endswith("PRIVATE KEY"):
                d = {"kind": "private-key", "key": parse_private_der(ptype, der),
                     "encrypted": b"Proc-Type: 4,ENCRYPTED" in m.group(2)}
            elif ptype == "PUBLIC KEY":
                d = {"kind": "public-key", "key": describe_spki(der_read(der, 0)[1])}
            elif ptype == "RSA PUBLIC KEY":
                d = {"kind": "public-key", "key": "RSA-%d" % rsa_bits_from_modulus(der_children(der_read(der, 0)[1])[0][1])}
            elif ptype in ("DH PARAMETERS", "X9.42 DH PARAMETERS"):
                d = {"kind": "dh-params", "key": "DH"}
            else:
                d = {"kind": ptype.lower(), "key": "?"}
        except Exception as e:  # malformed or truncated: still report presence
            d = {"kind": "pem:" + ptype.lower(), "key": "unparsed (%s)" % type(e).__name__}
        d["offset"] = m.start()
        yield d
    for m in SSH_PUB_RE.finditer(data):
        found = True
        try:
            yield {"kind": "ssh-public-key", "key": describe_ssh_pubblob(base64.b64decode(m.group(2))), "offset": m.start()}
        except Exception:
            yield {"kind": "ssh-public-key", "key": m.group(1).decode(), "offset": m.start()}
    if not found and data[:1] == b"\x30":  # bare DER certificate
        try:
            d = parse_cert(data); d["kind"] = "certificate"
            yield d
        except Exception:
            pass
