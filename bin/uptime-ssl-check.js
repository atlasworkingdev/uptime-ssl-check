#!/usr/bin/env node
import { main } from '../src/cli.js';
import { check, readTargets } from '../src/check.js';

await main({
  name: 'uptime-ssl-check',
  usage: 'uptime-ssl-check <site> [more sites] [options]',
  description: 'Checks that each site answers, how fast, and that its SSL certificate is valid and not about\nto expire. Sites can be domains (example.com) or URLs.',
  flags: {
    '--file': { key: 'file', value: true, metavar: 'sites.txt', help: 'Read sites from a file, one per line (# comments allowed)' },
    '--warn-days': { key: 'warnDays', value: true, metavar: 'n', parse: Number, help: 'Warn when the certificate expires within n days (default: 21)' },
    '--slow': { key: 'slow', value: true, metavar: 'ms', parse: Number, help: 'Flag responses slower than this (default: 2000)' },
    '--timeout': { key: 'timeout', value: true, metavar: 'seconds', parse: Number, help: 'Timeout per site (default: 10)' },
  },
  run: (o) => {
    const targets = [...o._, ...(o.file ? readTargets(o.file) : [])];
    if (!targets.length) throw new Error('Give at least one site, for example: uptime-ssl-check example.com');
    return check(targets, { warnDays: o.warnDays ?? 21, slowMs: o.slow ?? 2000, timeoutMs: (o.timeout ?? 10) * 1000 });
  },
});
