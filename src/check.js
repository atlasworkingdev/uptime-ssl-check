import tls from 'node:tls';
import { readFileSync } from 'node:fs';
import { finalize } from './report.js';

const DAY = 86400000;

/** Opens a TLS connection and returns certificate details, without trusting it blindly. */
export function inspectCertificate(host, port = 443, { timeoutMs = 10000, ca } = {}) {
  return new Promise((done, fail) => {
    const socket = tls.connect({ host, port, servername: /^[\d.]+$/.test(host) ? undefined : host, rejectUnauthorized: false, ca, timeout: timeoutMs }, () => {
      const cert = socket.getPeerCertificate();
      const info = {
        authorized: socket.authorized,
        error: socket.authorizationError ? String(socket.authorizationError) : null,
        protocol: socket.getProtocol(),
        validTo: cert.valid_to ? new Date(cert.valid_to) : null,
        validFrom: cert.valid_from ? new Date(cert.valid_from) : null,
        issuer: cert.issuer?.O ?? cert.issuer?.CN ?? null,
        subject: cert.subject?.CN ?? null,
        hostnameError: tls.checkServerIdentity(host, cert)?.message ?? null,
        altNames: (cert.subjectaltname ?? '').split(',').map((s) => s.trim().replace(/^DNS:/, '')).filter(Boolean),
      };
      socket.end();
      done(info);
    });
    socket.on('timeout', () => {
      socket.destroy();
      fail(new Error('TLS timeout'));
    });
    socket.on('error', (err) => fail(err));
  });
}

async function timedGet(url, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const started = performance.now();
  try {
    const res = await fetch(url, { redirect: 'follow', signal: controller.signal, headers: { 'User-Agent': 'uptime-ssl-check' } });
    await res.body?.cancel();
    return { status: res.status, ms: Math.round(performance.now() - started) };
  } catch (err) {
    return { status: 0, ms: Math.round(performance.now() - started), error: err.cause?.code ?? err.name };
  } finally {
    clearTimeout(timer);
  }
}

export function normalizeTarget(t) {
  const url = /^https?:\/\//.test(t) ? t : `https://${t}`;
  const u = new URL(url);
  return { url: u.href, host: u.hostname, port: Number(u.port) || (u.protocol === 'https:' ? 443 : 80), https: u.protocol === 'https:' };
}

export async function check(targets, { timeoutMs = 10000, warnDays = 21, slowMs = 2000, ca, now = Date.now(), skipHttp = false } = {}) {
  const findings = [];
  const rows = [];
  const results = [];

  for (const raw of targets) {
    const t = normalizeTarget(raw);
    const result = { target: t.url };
    const notes = [];
    let tone = 'ok';
    const flag = (sev, f) => {
      findings.push({ location: t.url, severity: sev, ...f });
      if (sev === 'high') tone = 'bad';
      else if (tone !== 'bad') tone = 'warn';
    };

    if (t.https) {
      try {
        const cert = await inspectCertificate(t.host, t.port, { timeoutMs, ca });
        result.cert = cert;
        const days = cert.validTo ? Math.floor((cert.validTo.getTime() - now) / DAY) : null;
        result.daysLeft = days;
        notes.push(days === null ? 'no expiry date' : days < 0 ? `expired ${-days} day(s) ago` : `cert ${days} day(s) left`, cert.issuer ?? '', cert.protocol ?? '');
        if (days !== null && days < 0) flag('high', { id: 'SSL001', title: `Certificate expired on ${cert.validTo.toISOString().slice(0, 10)}`, detail: 'Browsers show a full-page security warning; most visitors leave.', fix: 'Renew it now. On Vercel, Netlify or Cloudflare, check that the domain still points to them so automatic renewal works.' });
        else if (days !== null && days < 7) flag('high', { id: 'SSL002', title: `Certificate expires in ${days} day(s)`, detail: `Expires on ${cert.validTo.toISOString().slice(0, 10)}. Automatic renewal usually happens 30 days before: if it has not, it is probably failing.`, fix: 'Renew it, and check the renewal logs or the DNS records of the domain.' });
        else if (days !== null && days < warnDays) flag('medium', { id: 'SSL002', title: `Certificate expires in ${days} day(s)`, detail: `Expires on ${cert.validTo.toISOString().slice(0, 10)}.`, fix: 'Make sure automatic renewal is set up, or renew it manually.' });
        if (cert.hostnameError) flag('high', { id: 'SSL003', title: 'The certificate does not cover this hostname', detail: `${cert.hostnameError} It covers: ${cert.altNames.join(', ') || cert.subject}.`, fix: `Issue a certificate that includes ${t.host} (often the www. or apex version is missing).` });
        if (cert.error && /SELF_SIGNED|UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER/.test(cert.error)) flag('high', { id: 'SSL004', title: 'The certificate is not trusted', detail: `${cert.error}. Browsers will refuse the connection.`, fix: "Use a certificate from a public authority (Let's Encrypt is free), and serve the full chain including intermediates." });
        else if (cert.error && !/CERT_HAS_EXPIRED|HOSTNAME|ALTNAME/.test(cert.error)) flag('high', { id: 'SSL004', title: 'Certificate problem', detail: cert.error, fix: 'Check the certificate chain with your host.' });
        if (cert.protocol && /TLSv1(\.1)?$/.test(cert.protocol)) flag('medium', { id: 'SSL005', title: `Old TLS version negotiated (${cert.protocol})`, detail: 'TLS 1.0 and 1.1 are deprecated and blocked by modern browsers.', fix: 'Enable TLS 1.2 and 1.3 only.' });
      } catch (err) {
        flag('high', { id: 'UP001', title: `TLS connection failed: ${err.code ?? err.message}`, detail: `Could not open a secure connection to ${t.host}:${t.port}.`, fix: 'Check that the server is running, listening on 443, and that DNS points to it.' });
      }
    }

    if (!skipHttp) {
      const get = await timedGet(t.url, timeoutMs);
      result.http = get;
      const certRefused = !get.status && /CERT|SELF_SIGNED|UNABLE_TO|ALTNAME/.test(get.error ?? '') && result.cert;
      notes.unshift(get.status ? `HTTP ${get.status} in ${get.ms} ms` : certRefused ? 'up, but HTTPS refused by clients' : `down (${get.error})`);
      if (certRefused) {
        // already reported by the certificate checks
      } else if (!get.status && !findings.some((f) => f.location === t.url && f.id === 'UP001')) flag('high', { id: 'UP001', title: `Site unreachable (${get.error})`, detail: `No HTTP answer after ${get.ms} ms.`, fix: 'Check the server, the DNS records and your hosting status page.' });
      else if (get.status >= 500) flag('high', { id: 'UP002', title: `Server error HTTP ${get.status}`, detail: 'The site is up but crashing.', fix: 'Check the server or function logs.' });
      else if (get.status >= 400) flag('medium', { id: 'UP002', title: `HTTP ${get.status} on the checked URL`, detail: 'The URL you monitor returns an error page.', fix: 'Monitor a URL that should answer 200, or fix this one.' });
      else if (get.ms > slowMs) flag('low', { id: 'UP003', title: `Slow response: ${get.ms} ms`, detail: `Slower than ${slowMs} ms for the first byte of the page.`, fix: 'Check for a cold start (serverless), a slow database query, or missing caching.' });
    }

    rows.push({ label: tone === 'ok' ? 'UP' : tone === 'bad' ? 'DOWN/BAD' : 'WARN', tone, text: t.url, note: notes.filter(Boolean).join(' | ') });
    results.push(result);
  }

  return finalize({ tool: 'uptime-ssl-check', header: [`${targets.length} site(s) checked, certificate warning at ${warnDays} days`], rows, results, findings, okMessage: 'All sites are up with valid certificates.' });
}

export function readTargets(file) {
  return readFileSync(file, 'utf8').split('\n').map((l) => l.replace(/#.*/, '').trim()).filter(Boolean);
}
