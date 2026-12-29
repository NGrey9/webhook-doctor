# `webhook-doctor` — Zero-Dependency Local Webhook Security Probe

> **MIT License** · **Node.js `>= 20` (ESM)** · **`0` External npm Dependencies**

A lightweight CLI and ESM library to red-team your local webhook and license verification endpoints against **6 real production attacks** before you deploy:

1. **Stale Timestamp Replay (`±300s`):** Sends a 10-minute-old Standard Webhooks / Stripe timestamp and verifies the server rejects it (`400`/`401`/`403`).
2. **Forged HMAC-SHA256 Signature:** Sends valid-format forged `webhook-signature`, `Stripe-Signature`, and `X-Hub-Signature-256` headers and verifies `401`/`403`.
3. **Duplicate Stripe `t=` Timestamp Smuggling:** Sends conflicting `t=<now>,t=<now-900>,v1=...` headers and verifies `400`/`401`/`403`.
4. **`{"token":{"toString":"boom"}}` Remote Crash DoS:** Sends a valid JSON object that throws `TypeError: Cannot convert object to primitive value` inside naive `String(val)` coercions, and verifies the server stays alive (`4xx`, optional `/health` `200`).
5. **`Content-Type: text/plain` Bypass:** Verifies the endpoint enforces strict `application/json` with HTTP `415 Unsupported Media Type`.
6. **Oversized Streaming Body (`> maxBytes`, default `64 KB`):** Verifies the server returns a clean HTTP `413 Payload Too Large` without prematurely resetting the TCP socket (`0` `ECONNRESET`).

## Safety Lock

By default, `webhook-doctor` **only probes loopback targets** (`127.0.0.1`, `localhost`, `[::1]`) so you cannot accidentally scan production or third-party hosts. Pass `--allow-remote` only for staging infrastructure you own; Cloud IMDS (`169.254.169.254`, IPv4-mapped/translated/compatible IPv6, AWS `fd00:ec2::254`, Alibaba `100.100.100.200`, `metadata.google.internal`, `metadata.goog`), unspecified (`0.0.0.0`), ULA (`fc00::/7`), CGNAT (`100.64.0.0/10`), and NAT64 (`64:ff9b::`) remain blocked at all times.

## Quick Start (`0` `npm install` Needed)

```bash
# Run built-in test suite
npm test

# Probe a local webhook & license server
node webhook-doctor.mjs \
  --url http://127.0.0.1:8790/webhooks/standard \
  --stripe-url http://127.0.0.1:8790/webhooks/stripe \
  --license-url http://127.0.0.1:8790/licenses/verify \
  --health-url http://127.0.0.1:8790/health

# Machine-readable CI output (exit 0 = all pass, exit 1 = findings, exit 2 = CLI error)
node webhook-doctor.mjs --url http://127.0.0.1:8790/webhooks/standard --json
```

## Example Output

```text
webhook-doctor v1.0.0 — Target: http://127.0.0.1:8790/webhooks/standard
────────────────────────────────────────────────────────────────────────
[PASS] 1. Stale Timestamp Replay Guard (±300s)
       Rejected 10-minute-old webhook cleanly with HTTP 401.
[PASS] 2. Forged HMAC-SHA256 Signature Rejection
       Rejected forged signature cleanly with HTTP 401.
[PASS] 3. Duplicate Stripe t= Timestamp Rejection
       Rejected conflicting duplicate t= header with HTTP 401.
[PASS] 4. {"token":{"toString":"boom"}} Crash DoS Guard
       Survived non-string toString object cleanly with HTTP 401 · health 200 OK.
[PASS] 5. Strict application/json Content-Type (HTTP 415)
       Rejected text/plain payload cleanly with HTTP 415 Unsupported Media Type.
[PASS] 6. Oversized Body (>65536 B) Clean HTTP 413 (0 RST)
       Returned clean HTTP 413 on 73738-byte payload without ECONNRESET.
────────────────────────────────────────────────────────────────────────
RESULT: 6/6 CHECKS PASSED
```

## Want the Pre-Hardened Server or Drop-In AI Coding Agent Skills?

`webhook-doctor` is free and MIT-licensed. If you want drop-in offline **AI Coding Agent Skills (`SKILL.md` for Claude Code, Cursor, Codex, Antigravity)** or our complete zero-dependency Node.js 20+ **Webhook & SaaS Entitlement Engine** (Standard Webhooks for Polar/Svix/Clerk/Resend, Stripe multi-`v1`, GitHub, retry-safe replay guard, native Ed25519 offline licenses, token-bucket/seat quotas, and serialized SHA-256 billing ledger — `12/12` unit + `39/39` adversarial tests passing):

- **Agent Skill — Node.js 20 Security & Webhook Hardener (`$19` one-time):** https://buy.polar.sh/polar_cl_9TbaDDUEnKmcyPo0uA4CeBXohVeT9X7JMDyee21nswe
- **3-Skill Agent Bundle — EU Compliance + MCP Firewall + Node Security (`$49` one-time):** https://buy.polar.sh/polar_cl_Td1WtmKVToRjIFQQI0XTD8LRk4rgYmHoTFnj212hpuy
- **Webhook & SaaS Entitlement Engine v1 (`$79` one-time):** https://buy.polar.sh/polar_cl_bMP4vRGXqSzNbqycK51WN9j3GtiO715zL8iKq3UzOlZ
- **Complete 5-Kit Studio Bundle (`$229` one-time — all 5 zero-dep kits):** https://buy.polar.sh/polar_cl_XTUO5vLX8zNvI6GV689cEbZl8ZfvKdPWxYOHB2GVFe3
- **All Live Engineering Demos & Zero-Dep Production Kits:** https://ngrey9.github.io/nhannt-studio/#kits

## Sibling Zero-Dependency MIT Security CLIs

- [`NGrey9/mcp-firewall-check`](https://github.com/NGrey9/mcp-firewall-check) — Offline MCP 2025-03-26 tool-poisoning & transport security auditor with OASIS SARIF 2.1.0 CI output (`0` deps).
- [`NGrey9/gha-ai-guard`](https://github.com/NGrey9/gha-ai-guard) — Offline GitHub Actions & AI-agent workflow security auditor with OASIS SARIF 2.1.0 CI output (`0` deps).
