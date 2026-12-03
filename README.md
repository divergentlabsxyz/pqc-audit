# pqc-audit

An agent skill for auditing apps, codebases, domains and servers for **post-quantum cryptography (PQC)** readiness. Built by [Divergent Labs](https://www.tryelliot.app).

It finds classical (RSA, ECC, DH) cryptography across code, dependencies, keys and config, verifies TLS and SSH runtime stacks, probes live endpoints for hybrid ML-KEM (`X25519MLKEM768`), and outputs a prioritized migration plan and cryptographic bill of materials (CBOM).

## Install

### Using the Skills CLI (Claude Code, Cursor, Codex, OpenCode, etc.)

```bash
npx skills add divergentlabsxyz/pqc-audit
```

### Inside Claude Code (Plugin Marketplace)

```text
/plugin marketplace add divergentlabsxyz/pqc-audit
/plugin install pqc-audit@pqc-audit
```

### Manual install

```bash
git clone https://github.com/divergentlabsxyz/pqc-audit.git
cp -R pqc-audit/skills/pqc-audit ~/.claude/skills/pqc-audit
```

## Usage

Once installed, ask your agent to run a post-quantum audit on a repository, domain or server:

- *"Run a PQC audit on this repo and probe `example.com` and `api.example.com`."*
- *"Check whether our TLS endpoints and SSH bastions support hybrid ML-KEM."*
- *"Build a crypto inventory (CBOM) of every RSA and elliptic curve use in this codebase."*

## What's included

All bundled scripts use **Python 3 standard library only** — no extra packages or OpenSSL 3.5 required on the machine running them:

- `skills/pqc-audit/SKILL.md` — full audit workflow, severity model, connection-surface mapping and fix recipes
- `skills/pqc-audit/references/support-matrix.md` — verified version thresholds across OpenSSL, Go, Node.js, Java, rustls, distros, OpenSSH, browsers and silent-disable overrides
- `skills/pqc-audit/scripts/scan_code.py` — scans runtimes, base images, crypto dependencies (8 ecosystems), keys/certs/keystores and code/config hits
- `skills/pqc-audit/scripts/tls_probe.py` — hand-built TLS 1.3 ClientHellos that test real `X25519MLKEM768` negotiation and cert algorithms (exit code `0` if all targets are PQ, `1` otherwise — ready for CI)
- `skills/pqc-audit/scripts/ssh_probe.py` — pre-auth SSH `KEXINIT` probe for `mlkem768x25519-sha256` / `sntrup761x25519-sha512` and host keys

## Standalone CLI

You can also run the bundled probes directly (for example, as a CI check):

```bash
python3 skills/pqc-audit/scripts/scan_code.py /path/to/repo
python3 skills/pqc-audit/scripts/tls_probe.py example.com api.example.com
python3 skills/pqc-audit/scripts/ssh_probe.py bastion.example.com
```

## Background

Read the accompanying post on the Elliot blog: [Post-quantum encryption: what just changed and what to do](https://www.tryelliot.app/blog/post-quantum-encryption/).

## License

MIT
