#!/usr/bin/env node
// webhook-doctor — Zero-dependency Node.js 20+ CLI to red-team local webhook & license endpoints
// against 6 real production attacks (MIT License · NhanNT Studio).

import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { pathToFileURL } from 'node:url';

const DEFAULT_MAX_BYTES = 65_536;
const DEFAULT_TIMEOUT_MS = 5_000;
const MAX_RESPONSE_SNIPPET_BYTES = 8_192;

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);
const BLOCKED_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  'instance-data.ec2.internal',
]);

function normalizeHostname(rawHost) {
  const lower = String(rawHost ?? '').trim().toLowerCase();
  const unwrapped = lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
  return unwrapped.replace(/\.+$/, '');
}

function isBlockedIpv4Octets(a, b) {
  if (a === 0 || a >= 224) return true;               // Unspecified, multicast, reserved
  if (a === 169 && b === 254) return true;            // Cloud IPv4 IMDS / link-local
  if (a === 100 && b >= 64 && b <= 127) return true;  // CGNAT (RFC 6598) incl. Alibaba IMDS 100.100.100.200
  return false;
}

function isAlwaysBlockedRemoteHost(host) {
  const h = normalizeHostname(host);
  if (BLOCKED_METADATA_HOSTS.has(h) || h.endsWith('.metadata.google.internal') || h.endsWith('.metadata.goog')) {
    return true;
  }
  if (h === '0.0.0.0' || h === '::') return true;
  if (net.isIPv4(h)) {
    const [a, b] = h.split('.').map(Number);
    return isBlockedIpv4Octets(a, b);
  }
  if (net.isIPv6(h)) {
    // Handle IPv4-mapped (::ffff:a:b), RFC 2765 translated (::ffff:0:a:b) & IPv4-compatible (::a:b) forms
    const hexEmbedded = /^::(?:ffff(?::0)?:)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(h);
    if (hexEmbedded) {
      const hi = parseInt(hexEmbedded[1], 16);
      return isBlockedIpv4Octets((hi >> 8) & 0xff, hi & 0xff);
    }
    const dotEmbedded = /^::(?:ffff(?::0)?:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/i.exec(h);
    if (dotEmbedded) {
      return isBlockedIpv4Octets(Number(dotEmbedded[1]), Number(dotEmbedded[2]));
    }
    if (h.startsWith('64:ff9b:') || h.startsWith('0064:ff9b:')) return true;
    // Block ULA fc00::/7 (incl. AWS EC2 IPv6 IMDS fd00:ec2::254), link-local fe80::/10, multicast ff00::/8, 6to4, Teredo
    if (/^(f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]?:|ff[0-9a-f]{2}:|2002:|2001:0?:)/i.test(h)) return true;
    return false;
  }
  return false;
}

/**
 * Validate a target HTTP(S) URL. By default, strictly restricted to loopback
 * (`127.0.0.1`, `localhost`, `[::1]`) so engineers cannot accidentally probe external hosts.
 */
export function validateTargetUrl(rawUrl, { allowRemote = false } = {}) {
  if (typeof rawUrl !== 'string') {
    return { ok: false, reason: 'Target URL must be a non-empty string.' };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\x00-\x1f\x7f\s]/.test(trimmed)) {
    return { ok: false, reason: 'Target URL is empty or contains whitespace/control characters.' };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: `Malformed URL: "${trimmed}"` };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, reason: `Unsupported protocol "${parsed.protocol}": only http: and https: are allowed.` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'URLs containing embedded credentials are rejected.' };
  }
  const host = normalizeHostname(parsed.hostname);
  if (!host) {
    return { ok: false, reason: 'Target URL is missing a hostname.' };
  }
  if (isAlwaysBlockedRemoteHost(host)) {
    return { ok: false, reason: `Target host "${host}" is blocked (IMDS/ULA/CGNAT/NAT64/metadata safety lock).` };
  }
  const isLoopback = LOOPBACK_HOSTS.has(host) || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
  if (!allowRemote && !isLoopback) {
    return {
      ok: false,
      reason: `Refusing to probe non-loopback host "${host}" without --allow-remote (safety lock).`,
    };
  }
  return { ok: true, url: parsed };
}

/**
 * Low-level bounded HTTP(S) probe that cleanly distinguishes an HTTP 413 response
 * from an abrupt TCP ECONNRESET tear-down before response headers arrive.
 */
function sendProbeRequest(targetUrl, { method = 'POST', headers = {}, body = Buffer.alloc(0), timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  return new Promise((resolve) => {
    const parsed = targetUrl instanceof URL ? targetUrl : new URL(targetUrl);
    const mod = parsed.protocol === 'https:' ? https : http;
    const bodyBuf = Buffer.isBuffer(body) ? body : Buffer.from(String(body ?? ''), 'utf8');

    const reqHeaders = {
      'User-Agent': 'webhook-doctor/1.0.0',
      ...headers,
    };
    if (method !== 'GET' && method !== 'HEAD' && reqHeaders['Content-Length'] === undefined && reqHeaders['content-length'] === undefined) {
      reqHeaders['Content-Length'] = bodyBuf.length;
    }

    let settled = false;
    let gotResponse = false;
    let statusCode = null;
    let respHeaders = {};
    const chunks = [];
    let collected = 0;

    const finish = (outcome) => {
      if (settled) return;
      settled = true;
      resolve(outcome);
    };

    const req = mod.request(
      {
        protocol: parsed.protocol,
        hostname: normalizeHostname(parsed.hostname),
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method,
        headers: reqHeaders,
        timeout: timeoutMs,
      },
      (res) => {
        gotResponse = true;
        statusCode = res.statusCode ?? 0;
        respHeaders = res.headers || {};
        res.on('data', (chunk) => {
          if (collected < MAX_RESPONSE_SNIPPET_BYTES) {
            const take = Math.min(chunk.length, MAX_RESPONSE_SNIPPET_BYTES - collected);
            chunks.push(chunk.subarray(0, take));
            collected += take;
          }
          if (collected >= MAX_RESPONSE_SNIPPET_BYTES) {
            finish({
              ok: true,
              status: statusCode,
              headers: respHeaders,
              bodyText: Buffer.concat(chunks).toString('utf8'),
              errorCode: null,
              errorMessage: null,
            });
            res.destroy();
          }
        });
        res.on('end', () => {
          finish({
            ok: true,
            status: statusCode,
            headers: respHeaders,
            bodyText: Buffer.concat(chunks).toString('utf8'),
            errorCode: null,
            errorMessage: null,
          });
        });
        res.on('error', (err) => {
          finish({
            ok: gotResponse && statusCode !== null,
            status: statusCode,
            headers: respHeaders,
            bodyText: Buffer.concat(chunks).toString('utf8'),
            errorCode: err?.code || 'RESPONSE_ERROR',
            errorMessage: err?.message || 'Response stream error',
          });
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(Object.assign(new Error(`Request timed out after ${timeoutMs}ms`), { code: 'ETIMEDOUT' }));
    });

    req.on('error', (err) => {
      // If a server cleanly sent HTTP 413 + Connection: close while the client was still
      // writing a large body, the write half may emit EPIPE/ECONNRESET AFTER response started.
      if (gotResponse && statusCode !== null) {
        finish({
          ok: true,
          status: statusCode,
          headers: respHeaders,
          bodyText: Buffer.concat(chunks).toString('utf8'),
          errorCode: null,
          errorMessage: null,
        });
        return;
      }
      finish({
        ok: false,
        status: null,
        headers: {},
        bodyText: '',
        errorCode: err?.code || 'NETWORK_ERROR',
        errorMessage: err?.message || 'Connection failed',
      });
    });

    if (bodyBuf.length > 0 && method !== 'GET' && method !== 'HEAD') {
      req.end(bodyBuf);
    } else {
      req.end();
    }
  });
}

function buildFakeStandardHeaders(rawBody, { webhookId, timestampSec, secret = 'whsec_' + Buffer.alloc(32, 9).toString('base64') }) {
  const key = Buffer.from(secret.slice('whsec_'.length), 'base64');
  const signed = Buffer.concat([Buffer.from(`${webhookId}.${timestampSec}.`, 'utf8'), rawBody]);
  const b64 = crypto.createHmac('sha256', key).update(signed).digest('base64');
  return {
    'webhook-id': webhookId,
    'webhook-timestamp': String(timestampSec),
    'webhook-signature': `v1,${b64}`,
  };
}

function isRejected4xx(status) {
  return status === 400 || status === 401 || status === 403 || status === 422;
}

/**
 * Run all 6 production webhook & entitlement security checks against a target server.
 */
export async function runWebhookDoctor({
  url,
  stripeUrl = null,
  licenseUrl = null,
  healthUrl = null,
  maxBytes = DEFAULT_MAX_BYTES,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  allowRemote = false,
} = {}) {
  const parsedMaxBytes = Number(maxBytes);
  if (!Number.isInteger(parsedMaxBytes) || parsedMaxBytes < 256 || parsedMaxBytes > 10_485_760) {
    throw new RangeError('maxBytes must be an integer between 256 and 10485760.');
  }
  const parsedTimeout = Number(timeoutMs);
  if (!Number.isInteger(parsedTimeout) || parsedTimeout < 200 || parsedTimeout > 30_000) {
    throw new RangeError('timeoutMs must be an integer between 200 and 30000.');
  }

  const primaryCheck = validateTargetUrl(url, { allowRemote });
  if (!primaryCheck.ok) throw new Error(primaryCheck.reason);

  const stripeTarget = stripeUrl ? validateTargetUrl(stripeUrl, { allowRemote }) : primaryCheck;
  if (!stripeTarget.ok) throw new Error(`Invalid stripeUrl: ${stripeTarget.reason}`);

  const licenseTarget = licenseUrl ? validateTargetUrl(licenseUrl, { allowRemote }) : primaryCheck;
  if (!licenseTarget.ok) throw new Error(`Invalid licenseUrl: ${licenseTarget.reason}`);

  let healthTarget = null;
  if (healthUrl) {
    const hc = validateTargetUrl(healthUrl, { allowRemote });
    if (!hc.ok) throw new Error(`Invalid healthUrl: ${hc.reason}`);
    healthTarget = hc.url;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const checks = [];

  // 1. Stale Timestamp Replay (> ±300s window)
  {
    const staleTs = nowSec - 600;
    const body = Buffer.from(JSON.stringify({ id: 'evt_doctor_stale', type: 'order.paid' }), 'utf8');
    const stdHdr = buildFakeStandardHeaders(body, { webhookId: 'msg_doctor_stale', timestampSec: staleTs });
    const fakeHex = crypto.createHmac('sha256', 'doctor_wrong_secret').update(`${staleTs}.${body.toString('utf8')}`).digest('hex');
    const res = await sendProbeRequest(primaryCheck.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...stdHdr,
        'Stripe-Signature': `t=${staleTs},v1=${fakeHex}`,
      },
      body,
      timeoutMs: parsedTimeout,
    });
    const passed = res.ok && isRejected4xx(res.status);
    checks.push({
      id: 'stale_timestamp_replay',
      title: 'Stale Timestamp Replay Guard (±300s)',
      target: primaryCheck.url.toString(),
      passed,
      status: res.status,
      detail: passed
        ? `Rejected 10-minute-old webhook cleanly with HTTP ${res.status}.`
        : res.ok
          ? `VULNERABLE: Expected 400/401/403 on stale timestamp, got HTTP ${res.status}.`
          : `Probe error (${res.errorCode}): ${res.errorMessage}`,
    });
  }

  // 2. Invalid / Forged HMAC Signature
  {
    const body = Buffer.from(JSON.stringify({ id: 'evt_doctor_bad_sig', type: 'order.paid' }), 'utf8');
    const badB64 = Buffer.alloc(32, 0xaa).toString('base64');
    const badHex = 'a'.repeat(64);
    const res = await sendProbeRequest(primaryCheck.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'webhook-id': 'msg_doctor_bad_sig',
        'webhook-timestamp': String(nowSec),
        'webhook-signature': `v1,${badB64}`,
        'Stripe-Signature': `t=${nowSec},v1=${badHex}`,
        'X-Hub-Signature-256': `sha256=${badHex}`,
      },
      body,
      timeoutMs: parsedTimeout,
    });
    const passed = res.ok && (res.status === 401 || res.status === 403);
    checks.push({
      id: 'invalid_hmac_signature',
      title: 'Forged HMAC-SHA256 Signature Rejection',
      target: primaryCheck.url.toString(),
      passed,
      status: res.status,
      detail: passed
        ? `Rejected forged signature cleanly with HTTP ${res.status}.`
        : res.ok
          ? `VULNERABLE: Expected HTTP 401/403 on forged HMAC, got HTTP ${res.status}.`
          : `Probe error (${res.errorCode}): ${res.errorMessage}`,
    });
  }

  // 3. Duplicate Stripe `t=` Timestamp Smuggling
  {
    const body = Buffer.from(JSON.stringify({ id: 'evt_doctor_dup_t', type: 'checkout.session.completed' }), 'utf8');
    const fakeHex = 'b'.repeat(64);
    const res = await sendProbeRequest(stripeTarget.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Stripe-Signature': `t=${nowSec},t=${nowSec - 900},v1=${fakeHex}`,
      },
      body,
      timeoutMs: parsedTimeout,
    });
    const passed = res.ok && isRejected4xx(res.status);
    checks.push({
      id: 'stripe_duplicate_t_smuggling',
      title: 'Duplicate Stripe t= Timestamp Rejection',
      target: stripeTarget.url.toString(),
      passed,
      status: res.status,
      detail: passed
        ? `Rejected conflicting duplicate t= header with HTTP ${res.status}.`
        : res.ok
          ? `VULNERABLE: Expected HTTP 400/401/403 on duplicate t=, got HTTP ${res.status}.`
          : `Probe error (${res.errorCode}): ${res.errorMessage}`,
    });
  }

  // 4. Non-String `{ "toString": "boom" }` JSON Crash DoS + Liveness Check
  {
    const dosObj = licenseUrl
      ? { token: { toString: 'boom' } }
      : { token: { toString: 'boom' }, id: { toString: 'boom' }, type: { toString: 'boom' } };
    const payload = Buffer.from(JSON.stringify(dosObj), 'utf8');
    const res = await sendProbeRequest(licenseTarget.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: payload,
      timeoutMs: parsedTimeout,
    });
    let healthOk = true;
    let healthNote = '';
    if (healthTarget) {
      const hRes = await sendProbeRequest(healthTarget, { method: 'GET', timeoutMs: parsedTimeout });
      healthOk = hRes.ok && hRes.status === 200;
      healthNote = healthOk ? ' · health 200 OK' : ` · health failed (${hRes.status ?? hRes.errorCode})`;
    }
    const passed = res.ok && isRejected4xx(res.status) && healthOk;
    checks.push({
      id: 'tostring_dos_crash',
      title: '{"token":{"toString":"boom"}} Crash DoS Guard',
      target: licenseTarget.url.toString(),
      passed,
      status: res.status,
      detail: passed
        ? `Survived non-string toString object cleanly with HTTP ${res.status}${healthNote}.`
        : !res.ok
          ? `CRASH/RESET: Server dropped connection (${res.errorCode}: ${res.errorMessage})${healthNote}.`
          : `VULNERABLE: Expected 4xx without crash, got HTTP ${res.status}${healthNote}.`,
    });
  }

  // 5. Wrong Content-Type (`text/plain`) -> Strict HTTP 415
  {
    const res = await sendProbeRequest(primaryCheck.url, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: Buffer.from('{}', 'utf8'),
      timeoutMs: parsedTimeout,
    });
    const passed = res.ok && res.status === 415;
    checks.push({
      id: 'content_type_415_bypass',
      title: 'Strict application/json Content-Type (HTTP 415)',
      target: primaryCheck.url.toString(),
      passed,
      status: res.status,
      detail: passed
        ? 'Rejected text/plain payload cleanly with HTTP 415 Unsupported Media Type.'
        : res.ok
          ? `VULNERABLE: Expected HTTP 415 on text/plain, got HTTP ${res.status}.`
          : `Probe error (${res.errorCode}): ${res.errorMessage}`,
    });
  }

  // 6. Oversized Streaming Body (> maxBytes) -> Clean HTTP 413 Without Premature ECONNRESET
  {
    const overLen = parsedMaxBytes + 8_192;
    const bigBody = Buffer.from(`{"pad":"${'A'.repeat(overLen)}"}`, 'utf8');
    const res = await sendProbeRequest(primaryCheck.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: bigBody,
      timeoutMs: parsedTimeout,
    });
    const passed = res.ok && res.status === 413;
    checks.push({
      id: 'oversized_body_clean_413',
      title: `Oversized Body (>${parsedMaxBytes} B) Clean HTTP 413 (0 RST)`,
      target: primaryCheck.url.toString(),
      passed,
      status: res.status,
      detail: passed
        ? `Returned clean HTTP 413 on ${bigBody.length}-byte payload without ECONNRESET.`
        : !res.ok
          ? `SOCKET RESET: Received ${res.errorCode} (${res.errorMessage}) before HTTP 413 response completed.`
          : `VULNERABLE: Expected HTTP 413 on ${bigBody.length}-byte payload, got HTTP ${res.status}.`,
    });
  }

  const passedCount = checks.filter((c) => c.passed).length;
  const failedCount = checks.length - passedCount;
  return {
    ok: failedCount === 0,
    total: checks.length,
    passed: passedCount,
    failed: failedCount,
    targetUrl: primaryCheck.url.toString(),
    checkedAt: new Date().toISOString(),
    checks,
  };
}

export function parseCliArgs(argv) {
  const opts = {
    url: '',
    stripeUrl: null,
    licenseUrl: null,
    healthUrl: null,
    maxBytes: DEFAULT_MAX_BYTES,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    allowRemote: false,
    json: false,
    color: true,
    help: false,
  };

  const args = Array.isArray(argv) ? argv : [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--json') {
      opts.json = true;
    } else if (a === '--allow-remote') {
      opts.allowRemote = true;
    } else if (a === '--no-color') {
      opts.color = false;
    } else if (a === '--url' || a === '--stripe-url' || a === '--license-url' || a === '--health-url' || a === '--max-bytes' || a === '--timeout-ms') {
      const val = args[i + 1];
      if (val === undefined || val.startsWith('--')) {
        throw new Error(`Missing value for flag ${a}`);
      }
      i++;
      if (a === '--url') opts.url = val;
      else if (a === '--stripe-url') opts.stripeUrl = val;
      else if (a === '--license-url') opts.licenseUrl = val;
      else if (a === '--health-url') opts.healthUrl = val;
      else if (a === '--max-bytes') {
        if (!/^\d+$/.test(val)) throw new Error(`Invalid --max-bytes "${val}": must be an integer.`);
        opts.maxBytes = Number(val);
      } else if (a === '--timeout-ms') {
        if (!/^\d+$/.test(val)) throw new Error(`Invalid --timeout-ms "${val}": must be an integer.`);
        opts.timeoutMs = Number(val);
      }
    } else {
      throw new Error(`Unknown CLI argument: "${a}". Run with --help for usage.`);
    }
  }
  return opts;
}

export function formatTextReport(report, { color = false } = {}) {
  const green = (s) => (color ? `\x1b[32m${s}\x1b[0m` : s);
  const red = (s) => (color ? `\x1b[31m${s}\x1b[0m` : s);
  const cyan = (s) => (color ? `\x1b[36m${s}\x1b[0m` : s);
  const dim = (s) => (color ? `\x1b[2m${s}\x1b[0m` : s);

  const lines = [
    `${cyan('webhook-doctor v1.0.0')} — Target: ${report.targetUrl}`,
    '─'.repeat(72),
  ];
  for (let i = 0; i < report.checks.length; i++) {
    const c = report.checks[i];
    const tag = c.passed ? green('[PASS]') : red('[FAIL]');
    lines.push(`${tag} ${i + 1}. ${c.title}`);
    lines.push(`       ${dim(c.detail)}`);
  }
  lines.push('─'.repeat(72));
  const summary = report.ok
    ? green(`RESULT: ${report.passed}/${report.total} CHECKS PASSED`)
    : red(`RESULT: ${report.passed}/${report.total} PASSED · ${report.failed} FAILED`);
  lines.push(summary);
  lines.push('');
  lines.push(dim('Need the pre-hardened zero-dep webhook & Ed25519 entitlement server (12/12 + 39/39 PASS)?'));
  lines.push(dim('https://ngrey9.github.io/nhannt-studio/#kits'));
  return lines.join('\n');
}

export function getHelpText() {
  return [
    'webhook-doctor — Zero-dependency Node.js 20+ webhook & license security probe (MIT)',
    '',
    'Usage:',
    '  node webhook-doctor.mjs --url http://127.0.0.1:8790/webhooks/standard [options]',
    '',
    'Options:',
    '  --url <url>           Primary webhook endpoint (loopback-only unless --allow-remote)',
    '  --stripe-url <url>    Optional dedicated Stripe webhook route for duplicate t= test',
    '  --license-url <url>   Optional license verify route for {"token":{"toString":"boom"}} test',
    '  --health-url <url>    Optional GET health route verified after crash-DoS probe',
    '  --max-bytes <n>       Expected payload limit in bytes (default: 65536)',
    '  --timeout-ms <n>      Per-probe timeout in milliseconds (default: 5000)',
    '  --allow-remote        Allow probing non-loopback hosts (IMDS/NAT64 stay blocked)',
    '  --json                Emit machine-readable JSON report',
    '  --no-color            Disable ANSI colors in terminal output',
    '  -h, --help            Show this help message',
  ].join('\n');
}

async function main() {
  let opts;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exitCode = 2;
    return;
  }

  if (opts.help) {
    console.log(getHelpText());
    process.exitCode = 0;
    return;
  }

  if (!opts.url) {
    console.error('Error: --url is required.\n\n' + getHelpText());
    process.exitCode = 2;
    return;
  }

  try {
    const report = await runWebhookDoctor(opts);
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      const useColor = opts.color && Boolean(process.stdout.isTTY);
      console.log(formatTextReport(report, { color: useColor }));
    }
    process.exitCode = report.ok ? 0 : 1;
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exitCode = 2;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
