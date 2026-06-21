# uptime-ssl-check

[![test](https://github.com/atlasworkingdev/uptime-ssl-check/actions/workflows/test.yml/badge.svg)](https://github.com/atlasworkingdev/uptime-ssl-check/actions/workflows/test.yml)
![node](https://img.shields.io/badge/node-%3E%3D18-brightgreen)
![dependencies](https://img.shields.io/badge/dependencies-0-blue)
[![license](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

An expired SSL certificate takes a site down as surely as a crashed server: browsers show a full-page warning and nobody clicks through. Automatic renewal fails quietly more often than you would think (a DNS change, a moved domain, a disabled cron job).

`uptime-ssl-check` checks a list of sites in one command: is it up, how fast, and is the certificate valid, trusted, covering the right hostname and far enough from its expiry date.

![uptime-ssl-check output](docs/screenshot.png)

## What it checks

| ID | Severity | Problem |
| --- | --- | --- |
| `SSL001` | high | The certificate has expired |
| `SSL002` | high / medium | The certificate expires within 7 days (high) or within the warning window, 21 days by default (medium) |
| `SSL003` | high | The certificate does not cover the hostname (classic `www.` vs apex mistake) |
| `SSL004` | high | The certificate is not trusted (self-signed, incomplete chain) |
| `SSL005` | medium | TLS 1.0 or 1.1 negotiated |
| `UP001` | high | The site does not answer at all |
| `UP002` | high / medium | The site answers 5xx (high) or 4xx (medium) |
| `UP003` | low | The response is slower than 2 seconds |

The certificate is read straight from the TLS handshake with Node's `tls` module: expiry date, issuer, names covered and protocol, even when it is invalid.

## Installation

No install needed and no dependencies. You need Node.js 18 or newer.

```bash
npx github:atlasworkingdev/uptime-ssl-check your-site.com
```

Or clone it and run it directly:

```bash
git clone https://github.com/atlasworkingdev/uptime-ssl-check.git
node uptime-ssl-check/bin/uptime-ssl-check.js your-site.com
```

## Usage

```bash
npx github:atlasworkingdev/uptime-ssl-check your-site.com app.your-site.com https://api.your-site.com/health

# from a file, one site per line
npx github:atlasworkingdev/uptime-ssl-check --file sites.txt --warn-days 30
```

| Option | Description |
| --- | --- |
| `--file <sites.txt>` | Read sites from a file (one per line, `#` comments allowed) |
| `--warn-days <n>` | Warn when a certificate expires within n days (default 21) |
| `--slow <ms>` | Flag responses slower than this (default 2000) |
| `--timeout <seconds>` | Timeout per site (default 10) |

Every command also accepts `--json` for machine-readable output and `--fail-on <high|medium|low|none>` to choose when the exit code is 1 (default: `high`). Exit code 2 means a usage error.

## Run it every morning

With GitHub Actions, in any repository (it fails, and GitHub emails you, when something is wrong):

```yaml
name: uptime
on:
  schedule:
    - cron: '17 6 * * *'
  workflow_dispatch:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npx -y github:atlasworkingdev/uptime-ssl-check your-site.com app.your-site.com --fail-on medium
```

Or a plain cron job on any server:

```
17 6 * * * npx -y github:atlasworkingdev/uptime-ssl-check --file /etc/sites.txt --json >> /var/log/uptime.json
```

## Limits

One check per run, from wherever you run it: it is not a distributed monitoring service and will not catch a 3-minute outage between two runs. Pair it with your host's alerts for that.

## Development

```bash
npm test
```

The tests use the built-in Node test runner, with a small local HTTP server instead of real websites.

## Contact

If it finds something and you'd rather have someone fix it, I'm on X: [@rivesandev](https://x.com/rivesandev).

## License

[MIT](LICENSE)
