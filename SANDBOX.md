# ELEPAY-IPN Open Sandbox

An open, self-contained sandbox of the **ELEPAY-IPN** instant payment switch pre-configured with **100,000,000,000.0000 GHS (100 billion GHS)** of cryptographically signed test liquidity so **financial institutions, engineers, and security researchers** can test end-to-end clearing, ISO 20022 / ISO 8583 interoperability, and security invariants without touching production.

> **Security Notice:** Zero secrets, private keys, or `.env` files are committed to this repository. Every keypair (ML-DSA-65 + ECDSA P-384), TLS 1.3 mTLS certificate, database password, and funding instruction is generated fresh on boot inside `sandbox-data/` (gitignored). All funds in this sandbox are test-only.

## Quickstart (Ubuntu 24.04 / 2 vCPU / 4 GB RAM VPS or Local)

Prerequisites: **JDK 25**, **Maven 3.9+**, **PostgreSQL 18**, **Node.js 22** (for portal tests).

```bash
# 1. Copy and optionally customize the config (zero hard-coded settings)
cp sandbox/sandbox.env.example sandbox/sandbox.env

# 2. Boot the full sandbox with 100B GHS signed liquidity across 4 test institutions
./sandbox/bootstrap-sandbox.sh --env sandbox/sandbox.env
```

To run in the background (daemon mode) or wipe & re-seed:
```bash
./sandbox/bootstrap-sandbox.sh --env sandbox/sandbox.env --reset --daemon
```

## Default Test Institutions (100,000,000,000.0000 GHS Total)

Configured via `SANDBOX_PARTICIPANTS` in `sandbox/sandbox.env`:

| Participant ID | Institution Type | Default Test Liquidity | Default mTLS Gateway |
|---|---|---|---|
| `BANK-ALPHA` | `BANK` | `25,000,000,000.0000 GHS` | `https://localhost:19443` |
| `BANK-BETA` | `BANK` | `25,000,000,000.0000 GHS` | `https://localhost:19444` |
| `WALLET-GAMMA` | `MOBILE_MONEY` | `25,000,000,000.0000 GHS` | `https://localhost:19445` |
| `SL-DELTA` | `SAVINGS_AND_LOANS` | `25,000,000,000.0000 GHS` | `https://localhost:19446` |

Every cedi is injected through real `settlement-agent fund` cryptographic instructions verified by `ipn_apply_funding()` and monitored by the independent `witness` process. After boot, inspect `sandbox-data/sandbox-manifest.json` for all gateway URLs and ephemeral client keystore/signing key paths.

## For Institutions & Engineers

- **ISO 20022 native operations on `/v1/messages`:** `pacs.008`, `pacs.002`, `pacs.004`, `pacs.028`, `camt.056`, `camt.029`, `pain.013`, `pain.014`.
- **ISO 8583 ↔ ISO 20022 translation CLI:** `java -jar ipn-app/target/ipn-app.jar iso8583-translate` (supports `0200`↔`pacs.008`, `0210`↔`pacs.002`, `0420`/`0400`↔`pacs.004`, `0100`↔`pacs.028`).
- **Institutional portal frontend tests:** `node --test portals/portal-model.test.mjs`.
- **VPS Sizing (2 vCPU / 4 GB RAM / 50 GB NVMe):** Default `SANDBOX_JVM_XMX=256m` fits PostgreSQL 18 + `authority` + `witness` + 4 `clearing` + 4 `gateway` processes comfortably within 4 GB RAM.

## For Security Researchers & Red Teams

Run the built-in verification & red-team harness against your running sandbox:

```bash
# Baseline audit, witness verification, mTLS rejection, ISO translation
./sandbox/security-challenge.sh

# Include live rogue-DBA phantom-liquidity tamper drill (pauses first participant via witness)
./sandbox/security-challenge.sh --run-tamper-drill
```

### Invariants to Attack
1. **Double-entry conservation:** Can you create or destroy even `0.0001 GHS` without `operator audit` or `witness` flagging it?
2. **mTLS + Hybrid Signature Binding:** Every participant call requires TLS 1.3 mTLS (`SAN=URI:urn:elepay:participant:<ID>`) **and** dual ML-DSA-65 + ECDSA P-384 payload signatures attested by the scheme authority.
3. **Cross-participant isolation:** Can `BANK-ALPHA` read, debit, or impersonate `BANK-BETA` or `WALLET-GAMMA`?
4. **Replay & Idempotency:** Can a captured signed `pacs.008` or funding instruction be replayed to double-spend?
5. **Portal XSS / Scope Escape:** The browser portal (`portals/`) has zero third-party dependencies, strict CSP, zero `innerHTML`, and zero `localStorage`/`sessionStorage`.
