import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import {
  parseCliArgs,
  validateTargetUrl,
  runWebhookDoctor,
  formatTextReport,
} from '../webhook-doctor.mjs';

const execFileAsync = promisify(execFile);
const CLI_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'webhook-doctor.mjs');

function startServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, port: server.address().port });
    });
  });
}

function stopServer(server) {
  return new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(resolve);
  });
}

test('1. parseCliArgs parses valid flags and rejects unknown flags or invalid integers', () => {
  const opts = parseCliArgs([
    '--url', 'http://127.0.0.1:8790/webhooks/standard',
    '--stripe-url', 'http://127.0.0.1:8790/webhooks/stripe',
    '--license-url', 'http://127.0.0.1:8790/licenses/verify',
    '--health-url', 'http://127.0.0.1:8790/health',
    '--max-bytes', '4096',
    '--timeout-ms', '2000',
    '--json',
    '--no-color',
  ]);
  assert.equal(opts.url, 'http://127.0.0.1:8790/webhooks/standard');
  assert.equal(opts.maxBytes, 4096);
  assert.equal(opts.timeoutMs, 2000);
  assert.equal(opts.json, true);
  assert.equal(opts.color, false);

  assert.throws(() => parseCliArgs(['--bogus']));
  assert.throws(() => parseCliArgs(['--url']));
  assert.throws(() => parseCliArgs(['--max-bytes', 'abc']));
  assert.throws(() => parseCliArgs(['--timeout-ms', '-5']));
});

test('2. validateTargetUrl enforces loopback safety lock and blocks IMDS, NAT64, creds & non-HTTP schemes', () => {
  assert.equal(validateTargetUrl('http://127.0.0.1:8790/webhooks/standard').ok, true);
  assert.equal(validateTargetUrl('http://localhost:3000/hook').ok, true);
  assert.equal(validateTargetUrl('http://[::1]:8790/hook').ok, true);

  assert.equal(validateTargetUrl('https://api.example.com/hook').ok, false);
  assert.equal(validateTargetUrl('https://api.example.com/hook', { allowRemote: true }).ok, true);

  // Always blocked even with allowRemote: true (all IPv4/IPv6 IMDS, RFC 2765, ULA, CGNAT & cloud metadata hosts!)
  assert.equal(validateTargetUrl('http://169.254.169.254/latest/meta-data/', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://[::ffff:169.254.169.254]/latest/meta-data/', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://[::ffff:a9fe:a9fe]/latest/meta-data/', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://[::169.254.169.254]/latest/meta-data/', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://[0:0:0:0:0:0:a9fe:a9fe]/latest/meta-data/', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://[::ffff:0:a9fe:a9fe]/latest/meta-data/', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://[fd00:ec2::254]/latest/meta-data/', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://100.100.100.200/latest/meta-data/', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://[::ffff:100.100.100.200]/latest/meta-data/', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://metadata.google.internal/computeMetadata/v1/', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://metadata.goog/computeMetadata/v1/', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://0xa9fea9fe/latest/meta-data/', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://[64:ff9b::169.254.169.254]/meta', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://0.0.0.0:8080/hook', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://[::ffff:0.0.0.0]:8080/hook', { allowRemote: true }).ok, false);
  assert.equal(validateTargetUrl('http://user:pass@127.0.0.1:8790/hook').ok, false);
  assert.equal(validateTargetUrl('file:///etc/passwd').ok, false);
  assert.equal(validateTargetUrl(null).ok, false);
});

test('3. runWebhookDoctor detects ALL 6 vulnerabilities against a naive/vulnerable mock server', async () => {
  const { server, port } = await startServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (raw.includes('"toString":"boom"')) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'TypeError: Cannot convert object to primitive value' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });

  try {
    const report = await runWebhookDoctor({
      url: `http://127.0.0.1:${port}/webhooks/standard`,
      maxBytes: 2048,
      timeoutMs: 3000,
    });
    assert.equal(report.ok, false);
    assert.equal(report.total, 6);
    assert.equal(report.passed, 0);
    assert.equal(report.failed, 6);
  } finally {
    await stopServer(server);
  }
});

test('4. runWebhookDoctor passes ALL 6 checks against a hardened webhook & license server', async () => {
  const MAX = 2048;
  const { server, port } = await startServer((req, res) => {
    if (req.method === 'GET' && req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    const ct = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (ct !== 'application/json') {
      req.resume();
      res.writeHead(415, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Content-Type must be application/json' }));
      return;
    }
    let total = 0;
    let aborted = false;
    req.on('data', (c) => {
      if (aborted) return;
      total += c.length;
      if (total > MAX) {
        aborted = true;
        res.writeHead(413, { 'Content-Type': 'application/json', Connection: 'close' });
        res.end(JSON.stringify({ error: 'Payload too large' }));
        req.resume();
        res.on('finish', () => {
          try { req.socket?.end(); } catch {}
        });
      }
    });
    req.on('end', () => {
      if (aborted) return;
      // Unsigned / forged / stale / non-string probes are rejected cleanly with 401
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, code: 'UNAUTHORIZED' }));
    });
  });

  try {
    const report = await runWebhookDoctor({
      url: `http://127.0.0.1:${port}/webhooks/standard`,
      stripeUrl: `http://127.0.0.1:${port}/webhooks/stripe`,
      licenseUrl: `http://127.0.0.1:${port}/licenses/verify`,
      healthUrl: `http://127.0.0.1:${port}/health`,
      maxBytes: MAX,
      timeoutMs: 3000,
    });
    assert.equal(report.ok, true);
    assert.equal(report.passed, 6);
    assert.equal(report.failed, 0);

    const text = formatTextReport(report, { color: false });
    assert.ok(!text.includes('\x1b['), 'no ANSI escape codes when color=false');
    assert.ok(text.includes('6/6 CHECKS PASSED'));
    assert.ok(text.includes('https://ngrey9.github.io/nhannt-studio/#kits'));
  } finally {
    await stopServer(server);
  }
});

test('5. oversized_body_clean_413 catches premature socket.destroy() ECONNRESET bug', async () => {
  const { server, port } = await startServer((req, res) => {
    let total = 0;
    req.on('data', (c) => {
      total += c.length;
      if (total > 2048) {
        // Buggy server tears down TCP socket before writing 413 response!
        req.socket.destroy();
      }
    });
    req.on('end', () => {
      res.writeHead(401);
      res.end();
    });
  });

  try {
    const report = await runWebhookDoctor({
      url: `http://127.0.0.1:${port}/webhooks/standard`,
      maxBytes: 2048,
      timeoutMs: 3000,
    });
    const check413 = report.checks.find((c) => c.id === 'oversized_body_clean_413');
    assert.equal(check413.passed, false);
    assert.match(check413.detail, /SOCKET RESET/i);
  } finally {
    await stopServer(server);
  }
});

test('6. CLI binary returns exit 0 on --help, exit 2 on blocked remote host, and valid JSON on --json', async () => {
  const helpRes = await execFileAsync(process.execPath, [CLI_PATH, '--help']);
  assert.match(helpRes.stdout, /webhook-doctor/);

  let errExit = null;
  try {
    await execFileAsync(process.execPath, [CLI_PATH, '--url', 'https://example.com/hook']);
  } catch (err) {
    errExit = err;
  }
  assert.equal(errExit.code, 2);
  assert.match(errExit.stderr, /non-loopback/i);

  const { server, port } = await startServer((req, res) => {
    req.resume();
    res.writeHead(200);
    res.end('ok');
  });
  try {
    let failExec = null;
    try {
      await execFileAsync(process.execPath, [CLI_PATH, '--url', `http://127.0.0.1:${port}/hook`, '--max-bytes', '1024', '--json']);
    } catch (err) {
      failExec = err;
    }
    assert.equal(failExec.code, 1);
    const parsed = JSON.parse(failExec.stdout);
    assert.equal(parsed.ok, false);
    assert.equal(parsed.total, 6);
  } finally {
    await stopServer(server);
  }
});
