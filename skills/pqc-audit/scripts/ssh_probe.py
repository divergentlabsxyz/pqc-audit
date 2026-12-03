#!/usr/bin/env python3
"""Probe an SSH server's advertised key exchange and host key algorithms.

Pure standard library. Connects, swaps version banners, reads the server's
SSH_MSG_KEXINIT (sent before any authentication) and disconnects. No
credentials are used or needed.

Usage:
  ssh_probe.py host[:port] [host[:port] ...] [--json] [--timeout S]

Exit code: 0 if every server offers a PQ hybrid KEX, 1 otherwise.
"""
import argparse
import json
import socket
import struct
import sys

PQ_KEX = {
    "mlkem768x25519-sha256": "ML-KEM-768 + X25519 (OpenSSH 9.9+, default 10.0+)",
    "sntrup761x25519-sha512": "NTRU Prime + X25519 (OpenSSH 9.0+)",
    "sntrup761x25519-sha512@openssh.com": "NTRU Prime + X25519 (OpenSSH 8.5+)",
    "mlkem768nistp256-sha256": "ML-KEM-768 + P-256",
    "mlkem1024nistp384-sha384": "ML-KEM-1024 + P-384",
}
PQ_HOSTKEY_HINTS = ("mldsa", "ml-dsa", "slh-dsa", "sphincs", "falcon")


def recv_exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise ConnectionError("connection closed by server")
        b += c
    return b


def name_list(buf, i):
    n = struct.unpack("!I", buf[i:i + 4])[0]
    i += 4
    return [x for x in buf[i:i + n].decode().split(",") if x], i + n


def probe(target, timeout):
    host, _, port = target.partition(":")
    port = int(port or 22)
    res = {"target": "%s:%d" % (host, port)}
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            f = s.makefile("rb")
            banner = None
            for _ in range(50):  # servers may send pre-banner lines
                line = f.readline(512)
                if not line:
                    raise ConnectionError("no SSH banner")
                if line.startswith(b"SSH-"):
                    banner = line.strip().decode(errors="replace")
                    break
            res["banner"] = banner
            s.sendall(b"SSH-2.0-pqc_probe_0.1\r\n")
            hdr = f.read(5)
            plen, pad = struct.unpack("!IB", hdr)
            payload = f.read(plen - 1)[: plen - 1 - pad]
    except Exception as e:
        res["error"] = "%s: %s" % (type(e).__name__, e)
        return res
    if not payload or payload[0] != 20:
        res["error"] = "expected KEXINIT, got message %s" % (payload[0] if payload else None)
        return res
    i = 17  # msg byte + 16-byte cookie
    kex, i = name_list(payload, i)
    hostkeys, i = name_list(payload, i)
    res["kex"] = kex
    res["hostkey"] = hostkeys
    res["pq_kex"] = [k for k in kex if k in PQ_KEX]
    res["first_kex"] = kex[0] if kex else None
    res["pq_hostkey"] = [h for h in hostkeys if any(t in h.lower() for t in PQ_HOSTKEY_HINTS)]
    return res


def render(r):
    out = ["== %s" % r["target"]]
    if "error" in r:
        out.append("  ERROR: %s" % r["error"])
        return "\n".join(out)
    out.append("  Banner:        %s" % r["banner"])
    if r["pq_kex"]:
        for k in r["pq_kex"]:
            out.append("  PQ KEX:        %s  (%s)" % (k, PQ_KEX[k]))
    else:
        out.append("  PQ KEX:        none offered")
    out.append("  Server prefers: %s" % r["first_kex"])
    out.append("  All KEX:       %s" % ", ".join(r["kex"]))
    out.append("  Host keys:     %s%s" % (", ".join(r["hostkey"]),
               "" if r["pq_hostkey"] else "  [classical]"))
    out.append("  => PQ key agreement: %s" % ("YES" if r["pq_kex"] else "NO"))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="+")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    results = [probe(t, a.timeout) for t in a.targets]
    print(json.dumps(results, indent=2) if a.json else "\n\n".join(render(r) for r in results))
    sys.exit(0 if all(r.get("pq_kex") for r in results) else 1)


if __name__ == "__main__":
    main()
