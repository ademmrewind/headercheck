# headercheck

**Grade a website's HTTPS setup, TLS certificate, security headers and cookies, from your terminal or your CI pipeline.** headercheck is a zero-dependency Python tool. It gives each site a letter grade from A+ to F, explains every problem it finds and tells you the exact header or setting that fixes it.

[![CI](https://github.com/ademmrewind/headercheck/actions/workflows/ci.yml/badge.svg)](https://github.com/ademmrewind/headercheck/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

```console
$ headercheck shop.example.com
https://shop.example.com/  Grade C  (72/100)
  Final URL  https://www.shop.example.com/  (1 redirect)
  TLS        TLSv1.3, TLS_AES_256_GCM_SHA384, expires 2027-02-11, Let's Encrypt
  Server     nginx/1.18.0 (Ubuntu)

  MEDIUM   Content-Security-Policy is missing  -20
           A CSP is the main defence that limits the damage of an XSS bug.
           fix: Start with: Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'
  LOW      Server header reveals the software version  -3
           Server: nginx/1.18.0 (Ubuntu)
           fix: Hide the version (nginx: server_tokens off; Apache: ServerTokens Prod).
  LOW      Referrer-Policy is missing  -3
           Modern browsers default to strict-origin-when-cross-origin; older ones leak full URLs.
           fix: Referrer-Policy: strict-origin-when-cross-origin
  LOW      Cookies readable by JavaScript (no HttpOnly)  -2
           cart_id
           fix: Add HttpOnly to session and authentication cookies so XSS cannot steal them.
  8 checks passed and 2 informational notes (use -v to list them)
```

<sub>Illustrative output for a made-up site.</sub>

## Installation

```bash
pip install git+https://github.com/ademmrewind/headercheck.git
```

It needs Python 3.9+ and works on Linux, macOS and Windows. On Windows it also installs [certifi](https://pypi.org/project/certifi/), because Windows only adds root certificates to its store when a browser first needs them, so Python would otherwise reject some valid certificates.

## What it checks

| Area | Checks |
| --- | --- |
| **HTTPS** | The site is served over HTTPS; plain HTTP redirects to HTTPS with a permanent redirect; no redirect in the chain falls back to `http://` |
| **TLS** | The certificate is trusted and matches the host name; days until it expires; the negotiated protocol version (TLS 1.2+) |
| **Headers** | `Strict-Transport-Security` (present, long enough, subdomains); `Content-Security-Policy` (present, enforced, no `'unsafe-inline'`, `'unsafe-eval'` or wildcard script sources); clickjacking protection (`frame-ancestors` or `X-Frame-Options`); `X-Content-Type-Options`; `Referrer-Policy`; `Permissions-Policy`; legacy `X-XSS-Protection`; CORS `*` with credentials |
| **Cookies** | `Secure`, `HttpOnly` and `SameSite` on every cookie set along the redirect chain |
| **Content** | Scripts, styles, frames and images loaded over plain HTTP (mixed content) |
| **Disclosure** | Version numbers in `Server`, and `X-Powered-By` / `X-AspNet-Version` headers; a published, unexpired `/.well-known/security.txt` |
| **Exposed files** (`--probe`) | `/.git/HEAD`, `/.git/config`, `/.env`, `/.DS_Store`, `/server-status`, `/phpinfo.php`, `/.htpasswd`, WordPress config backups and SQL dumps |

The exposed-file probes look at what comes back, not just the status code. A site that answers every path with a "200 OK" page will not set them off: a `.env` must contain `KEY=value` lines, a `.git/HEAD` must point to a ref, and so on.

> **Only use `--probe` on sites you own or have permission to test.** It requests 11 well-known paths. The default scan makes the same requests as a browser visiting the home page, plus `/.well-known/security.txt`.

## Grading

Every site starts at 100 points. Each problem subtracts the penalty shown next to it (`-20`). The letter grade follows from the score:

| A+ | A | B | C | D | F |
| --- | --- | --- | --- | --- | --- |
| 95+ and no warnings | 90+ | 80+ | 70+ | 60+ | below 60 |

A **critical** problem (no HTTPS, an untrusted or expired certificate) means F whatever the score. Notes marked `INFO` never cost points; add `-v` to see them, along with every check that passed.

## Options

| Option | |
| --- | --- |
| `headercheck a.com b.com c.com` | Check several sites at once (in parallel) |
| `-f json` / `-f markdown` | Machine-readable output, or a Markdown table for pull requests and job summaries |
| `--fail-under B` | Exit with code 1 if any site grades worse than B |
| `--probe` | Also look for exposed files (see above) |
| `--skip csp --skip cookies.samesite` | Ignore findings by id or id prefix |
| `--save report.json --save summary.md` | Also save copies; the format is chosen by the file extension |
| `-o FILE` | Write the main report to a file instead of the terminal |
| `--timeout 20` | Seconds to wait for each request (default 10) |
| `-v` | List passed checks and informational notes too |

**Exit codes:** `0` all good, `1` a site graded below `--fail-under`, `2` a site could not be reached.

Finding ids are shown in the JSON output, for example `hsts.missing`, `csp.weak`, `cookies.secure`, `tls.expiring` or `exposed:/.env`.

## Use it in GitHub Actions

Check your site after every deploy, or every night, and fail the job when the grade drops:

```yaml
name: Security headers
on:
  schedule:
    - cron: "0 6 * * *"
  workflow_dispatch:

jobs:
  headercheck:
    runs-on: ubuntu-latest
    steps:
      - uses: ademmrewind/headercheck@main
        with:
          urls: example.com www.example.com
          fail-under: B
          # probe: true      # only for sites you own
          # args: --skip csp
```

The action writes a Markdown report to the job summary and exposes the path of the JSON report as `steps.<id>.outputs.report`.

You can also run the CLI in any other CI system:

```bash
pip install git+https://github.com/ademmrewind/headercheck.git
headercheck staging.example.com --fail-under B --save headercheck.json
```

## Use it as a library

```python
from headercheck.checks import run_all
from headercheck.grade import grade
from headercheck.scanner import scan

result = scan("example.com", probe=False)
findings = run_all(result)
print(grade(findings).letter)
for f in findings:
    if f.severity not in ("pass", "info"):
        print(f.severity, f.id, f.title)
```

## Development

```bash
git clone https://github.com/ademmrewind/headercheck.git && cd headercheck
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q
ruff check . && ruff format --check .
```

Each check is a pure function that takes the collected responses and returns findings, so most tests need no network. The end-to-end tests start a small local HTTP server with redirects, cookies, a leaked `.git/HEAD` and a catch-all page, and run the CLI against it.

## Limitations

- headercheck grades the response to one URL. Other pages on the same site may send different headers, so check the pages that matter (login, checkout, API) as well.
- It reports the TLS version that was negotiated, not every version the server accepts. For a full TLS audit (old protocols, weak ciphers), use a dedicated scanner such as `testssl.sh`.
- It reads HTML with simple patterns, so mixed content added by JavaScript at run time is not seen.

## License

[MIT](LICENSE) © Adem
