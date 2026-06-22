import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { check, inspectCertificate, normalizeTarget, readTargets } from '../src/check.js';
import { serve } from './helpers.js';

const cli = join(dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'uptime-ssl-check.js');
const hasOpenssl = spawnSync('openssl', ['version']).status === 0;
let dir;
let server;
let port;

before(async () => {
  if (!hasOpenssl) return;
  // Throwaway self-signed certificate for "localhost", valid 10 days.
  dir = mkdtempSync(join(tmpdir(), 'uptime-ssl-'));
  spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '10', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
    '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem')]);
  server = https.createServer({ key: readFileSync(join(dir, 'key.pem')), cert: readFileSync(join(dir, 'cert.pem')) }, (req, res) => res.end('ok'));
  await new Promise((r) => server.listen(0, r)); // all interfaces: Node 18 resolves localhost to ::1 first
  port = server.address().port;
});

after(() => {
  server?.close();
  if (dir) rmSync(dir, { recursive: true, force: true });
});

test('normalizes domains and URLs', () => {
  assert.deepEqual(normalizeTarget('example.com'), { url: 'https://example.com/', host: 'example.com', port: 443, https: true });
  assert.equal(normalizeTarget('http://localhost:3000/health').port, 3000);
});

test('reads a sites file with comments', () => {
  const d = mkdtempSync(join(tmpdir(), 'sites-'));
  writeFileSync(join(d, 'sites.txt'), '# my sites\nexample.com\n\nhttps://app.example.com  # app\n');
  assert.deepEqual(readTargets(join(d, 'sites.txt')), ['example.com', 'https://app.example.com']);
  rmSync(d, { recursive: true, force: true });
});

test('reads certificate details and flags self-signed, soon-expiring certs', { skip: !hasOpenssl && 'openssl not installed' }, async () => {
  const cert = await inspectCertificate('localhost', port);
  assert.equal(cert.authorized, false);
  assert.match(cert.error, /SELF_SIGNED/);
  assert.deepEqual(cert.altNames, ['localhost']);

  const r = await check([`https://localhost:${port}/`], { skipHttp: true });
  assert.deepEqual(r.findings.map((f) => `${f.id}:${f.severity}`).sort(), ['SSL002:medium', 'SSL004:high']);
  assert.ok(r.results[0].daysLeft >= 9 && r.results[0].daysLeft <= 10);
});

test('flags expired and hostname-mismatched certificates', { skip: !hasOpenssl && 'openssl not installed' }, async () => {
  const later = Date.now() + 30 * 86400000;
  const expired = await check([`https://localhost:${port}/`], { skipHttp: true, now: later });
  assert.ok(expired.findings.some((f) => f.id === 'SSL001'));
  const mismatch = await check([`https://127.0.0.1:${port}/`], { skipHttp: true });
  assert.ok(mismatch.findings.some((f) => f.id === 'SSL003'));
});

test('HTTP status, slowness and downtime', async () => {
  const s = await serve((req, res) => {
    if (req.url === '/slow') return setTimeout(() => res.end('ok'), 300);
    if (req.url === '/broken') {
      res.statusCode = 503;
      return res.end();
    }
    res.end('ok');
  });
  try {
    const r = await check([`${s.url}/`, `${s.url}/slow`, `${s.url}/broken`, 'http://127.0.0.1:1/'], { slowMs: 200, timeoutMs: 3000 });
    assert.deepEqual(r.rows.map((x) => x.label), ['UP', 'WARN', 'DOWN/BAD', 'DOWN/BAD']);
    assert.deepEqual(r.findings.map((f) => f.id).sort(), ['UP001', 'UP002', 'UP003']);
  } finally {
    await s.close();
  }
});

test('CLI without sites is a usage error', () => {
  const r = spawnSync(process.execPath, [cli], { encoding: 'utf8' });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /at least one site/);
});
