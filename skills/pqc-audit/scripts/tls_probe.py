#!/usr/bin/env python3
"""Probe a TLS endpoint for post-quantum (hybrid ML-KEM) key agreement support.

Pure standard library: no OpenSSL 3.5 or third-party packages needed on the
machine running it. It hand-builds TLS 1.3 ClientHellos and reads only the
server's first reply (ServerHello / HelloRetryRequest / alert), so it never
completes a handshake and needs no ML-KEM implementation.

Tests per endpoint:
  tls13        does the server speak TLS 1.3 at all (PQ requires it)
  browser_like Chrome-style hello offering X25519MLKEM768 + X25519 key shares:
               which group does the server actually pick?
  groups       per-group support check: offer only that group, no key share;
               a HelloRetryRequest selecting it means supported
  cert         leaf certificate key and signature algorithm (stdlib ssl)

Usage:
  tls_probe.py host[:port] [host[:port] ...] [--json] [--sni NAME] [--timeout S]

Exit code: 0 if every endpoint negotiates a PQ hybrid in the browser_like
test, 1 if any does not, 2 on usage error.
"""
import argparse
import json
import os
import socket
import ssl
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import derutil  # noqa: E402

GROUPS = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",  # obsolete pre-standard draft
    0x001D: "x25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001E: "x448",
    0x0100: "ffdhe2048",
}
PQ_GROUPS = [0x11EC, 0x11EB, 0x11ED, 0x6399]
STANDARD_PQ = {0x11EC, 0x11EB, 0x11ED}

HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

ALERTS = {40: "handshake_failure", 47: "illegal_parameter", 70: "protocol_version",
          71: "insufficient_security", 80: "internal_error", 112: "unrecognized_name",
          109: "missing_extension", 50: "decode_error"}


def u8(n): return struct.pack("!B", n)
def u16(n): return struct.pack("!H", n)
def u24(n): return struct.pack("!I", n)[1:]
def vec8(b): return u8(len(b)) + b
def vec16(b): return u16(len(b)) + b


def ext(t, body): return u16(t) + vec16(body)


def key_share_for(group):
    if group == 0x001D:
        return os.urandom(32)
    if group == 0x11EC:
        # ML-KEM-768 encapsulation key (1184 bytes) || X25519 share (32).
        # An all-zero t vector passes the FIPS 203 modulus check, so the
        # server can encapsulate to it. Insecure by design: probe only.
        return bytes(1152) + os.urandom(32) + os.urandom(32)
    raise ValueError("no share generator for group %#x" % group)


def client_hello(sni, groups, shares):
    sigalgs = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
               0x0401, 0x0501, 0x0601, 0x0807, 0x0905, 0x0906, 0x0904]
    exts = b""
    if sni:
        name = sni.encode("idna")
        exts += ext(0x0000, vec16(u8(0) + vec16(name)))
    exts += ext(0x000A, vec16(b"".join(u16(g) for g in groups)))
    exts += ext(0x000D, vec16(b"".join(u16(s) for s in sigalgs)))
    exts += ext(0x0010, vec16(vec8(b"h2") + vec8(b"http/1.1")))
    exts += ext(0x002B, vec8(u16(0x0304)))
    exts += ext(0x002D, vec8(u8(1)))
    ks = b"".join(u16(g) + vec16(key_share_for(g)) for g in shares)
    exts += ext(0x0033, vec16(ks))
    suites = [0x1301, 0x1302, 0x1303]
    body = (u16(0x0303) + os.urandom(32) + vec8(os.urandom(32))
            + vec16(b"".join(u16(s) for s in suites)) + vec8(b"\x00") + vec16(exts))
    hs = u8(1) + u24(len(body)) + body
    return b"\x16\x03\x01" + vec16(hs)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def first_server_message(host, port, sni, groups, shares, timeout):
    """Return dict describing the server's first reply to our ClientHello."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(client_hello(sni, groups, shares))
        hdr = recv_exact(s, 5)
        ctype, _ver, length = hdr[0], hdr[1:3], struct.unpack("!H", hdr[3:5])[0]
        payload = recv_exact(s, length)
        if ctype == 0x15:
            desc = payload[1] if len(payload) > 1 else -1
            return {"type": "alert", "alert": ALERTS.get(desc, str(desc))}
        if ctype != 0x16:
            return {"type": "unexpected", "detail": "record type %d" % ctype}
        # A ServerHello may in theory span records; read more if needed.
        while len(payload) < 4 or len(payload) < 4 + int.from_bytes(payload[1:4], "big"):
            hdr = recv_exact(s, 5)
            payload += recv_exact(s, struct.unpack("!H", hdr[3:5])[0])
    if payload[0] != 2:
        return {"type": "unexpected", "detail": "handshake type %d" % payload[0]}
    p = payload[4:]
    rnd = p[2:34]
    i = 34
    sid_len = p[i]; i += 1 + sid_len
    cipher = struct.unpack("!H", p[i:i + 2])[0]; i += 2
    i += 1  # compression
    ext_total = struct.unpack("!H", p[i:i + 2])[0]; i += 2
    end = i + ext_total
    version, group = 0x0303, None
    while i + 4 <= end:
        et, el = struct.unpack("!HH", p[i:i + 4]); i += 4
        data = p[i:i + el]; i += el
        if et == 0x002B and len(data) >= 2:
            version = struct.unpack("!H", data[:2])[0]
        elif et == 0x0033 and len(data) >= 2:
            group = struct.unpack("!H", data[:2])[0]
    return {"type": "hrr" if rnd == HRR_RANDOM else "server_hello",
            "version": {0x0304: "TLS1.3", 0x0303: "TLS1.2"}.get(version, hex(version)),
            "group": GROUPS.get(group, hex(group)) if group is not None else None,
            "group_id": group, "cipher": hex(cipher)}


def describe_error(e):
    return "%s: %s" % (type(e).__name__, e)


def cert_info(host, port, sni, timeout):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # inspecting, not trusting
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni or None) as s:
            der = s.getpeercert(binary_form=True)
            proto = s.version()
    c = derutil.parse_cert(der)
    return {"key": c["key"], "signature": c["signature"], "not_after": c["not_after"],
            "negotiated_protocol": proto, "pq_authenticated": derutil.is_pq(c["key"])}


def probe(target, sni_override, timeout):
    host, _, port = target.rpartition(":") if target.count(":") == 1 else (target, "", "")
    if not host:
        host, port = target, ""
    port = int(port or 443)
    sni = sni_override or (None if host.replace(".", "").isdigit() else host)
    res = {"target": "%s:%d" % (host, port), "sni": sni}

    try:
        r = first_server_message(host, port, sni, [0x001D, 0x0017, 0x0018], [], timeout)
        res["tls13"] = r["type"] == "hrr"
        if not res["tls13"]:
            res["tls13_detail"] = r
    except Exception as e:
        res["error"] = describe_error(e)
        return res

    try:
        r = first_server_message(host, port, sni, [0x11EC, 0x001D, 0x0017], [0x11EC, 0x001D], timeout)
        res["browser_like"] = r
        res["pq_negotiated"] = r.get("group_id") in STANDARD_PQ
    except Exception as e:
        res["browser_like"] = {"type": "error", "detail": describe_error(e)}
        res["pq_negotiated"] = False

    res["groups"] = {}
    for g in PQ_GROUPS:
        try:
            r = first_server_message(host, port, sni, [g], [], timeout)
            ok = r["type"] == "hrr" and r.get("group_id") == g
            res["groups"][GROUPS[g]] = "supported" if ok else (r.get("alert") or r["type"])
        except Exception as e:
            res["groups"][GROUPS[g]] = "no (%s)" % type(e).__name__

    try:
        res["cert"] = cert_info(host, port, sni, timeout)
    except Exception as e:
        res["cert"] = {"error": describe_error(e)}
    return res


def render(r):
    lines = ["== %s (SNI %s)" % (r["target"], r["sni"])]
    if "error" in r:
        lines.append("  ERROR: %s" % r["error"])
        return "\n".join(lines)
    lines.append("  TLS 1.3:               %s" % ("yes" if r["tls13"] else "NO (PQ key agreement impossible)"))
    bl = r.get("browser_like", {})
    if bl.get("type") in ("server_hello", "hrr"):
        lines.append("  Browser-like hello:    server picked %s%s" % (
            bl.get("group"), "" if bl["type"] == "server_hello" else " (via HelloRetryRequest)"))
    else:
        lines.append("  Browser-like hello:    %s" % (bl.get("alert") or bl.get("detail") or bl.get("type")))
    for name, status in r.get("groups", {}).items():
        lines.append("  %-22s %s" % (name + ":", status))
    c = r.get("cert", {})
    if "error" in c:
        lines.append("  Certificate:           could not read (%s)" % c["error"])
    else:
        lines.append("  Certificate:           key %s, signed with %s%s" % (
            c["key"], c["signature"], "" if c["pq_authenticated"] else "  [classical]"))
    verdict = "PQ key agreement: YES" if r.get("pq_negotiated") else "PQ key agreement: NO"
    lines.append("  => " + verdict)
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="+", help="host[:port], default port 443")
    ap.add_argument("--sni", help="override SNI (default: the host name)")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if any(os.environ.get(v) for v in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY")):
        print("note: an HTTPS proxy is configured; this probe connects directly and ignores it. "
              "If direct egress is blocked, run it from a machine that has it.", file=sys.stderr)
    results = [probe(t, a.sni, a.timeout) for t in a.targets]
    if a.json:
        print(json.dumps(results, indent=2))
    else:
        print("\n\n".join(render(r) for r in results))
    sys.exit(0 if all(r.get("pq_negotiated") for r in results) else 1)


if __name__ == "__main__":
    main()
