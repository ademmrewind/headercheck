"""The checks. Every function here is pure: it reads a Scan and returns findings."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .fetch import Response
from .probes import PROBES
from .scanner import Scan

SEVERITIES = ("pass", "info", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class Finding:
    id: str
    category: str
    severity: str
    title: str
    detail: str = ""
    fix: str = ""
    penalty: int = 0

    @property
    def rank(self) -> int:
        return SEVERITIES.index(self.severity)


def _ok(id: str, category: str, title: str, detail: str = "") -> Finding:
    return Finding(id, category, "pass", title, detail)


# --------------------------------------------------------------------------- HTTPS


def check_https(scan: Scan) -> list[Finding]:
    out: list[Finding] = []
    if not scan.final_is_https:
        detail = f"HTTPS failed: {scan.https_error}" if scan.https_error else ""
        out.append(
            Finding(
                "https.missing",
                "https",
                "critical",
                "The site is not served over HTTPS",
                detail,
                "Get a free certificate (for example from Let's Encrypt) and redirect HTTP to "
                "HTTPS.",
                40,
            )
        )
        return out

    out.append(_ok("https.available", "https", "Served over HTTPS"))
    downgraded = [r.url for r in scan.chain if r.url.startswith("http://")]
    if downgraded:
        out.append(
            Finding(
                "https.downgrade",
                "https",
                "medium",
                "A redirect passes through plain HTTP",
                downgraded[0],
                "Make every redirect point straight to an https:// URL.",
                10,
            )
        )

    if scan.http_chain is not None:
        final = scan.http_chain[-1]
        if final.url.startswith("https://"):
            first = scan.http_chain[0]
            if first.status in (301, 308):
                out.append(_ok("https.redirect", "https", "HTTP redirects to HTTPS"))
            else:
                out.append(
                    Finding(
                        "https.redirect-temporary",
                        "https",
                        "info",
                        f"HTTP redirects to HTTPS with a temporary {first.status} redirect",
                        fix="Use a permanent 301 or 308 redirect.",
                    )
                )
        else:
            out.append(
                Finding(
                    "https.no-redirect",
                    "https",
                    "medium",
                    "HTTP does not redirect to HTTPS",
                    f"http:// answered {final.status} without sending visitors to https://",
                    "Redirect all plain-HTTP requests to HTTPS with a 301.",
                    15,
                )
            )
    elif scan.http_error:
        out.append(
            Finding(
                "https.http-closed",
                "https",
                "info",
                "Plain HTTP is not reachable",
                scan.http_error,
                "That is fine, but browsers typing the bare domain may fail before HSTS is cached.",
            )
        )
    return out


# --------------------------------------------------------------------------- TLS


def check_tls(scan: Scan, now: datetime | None = None) -> list[Finding]:
    if not scan.final_is_https:
        return []
    out: list[Finding] = []
    if scan.cert_error:
        out.append(
            Finding(
                "tls.invalid",
                "tls",
                "critical",
                "The TLS certificate is not trusted",
                scan.cert_error,
                "Serve a certificate for this exact host name from a public CA, including the "
                "intermediate chain.",
                40,
            )
        )

    tls = scan.final.tls
    if tls is None:
        return out

    if tls.version in ("TLSv1.3", "TLSv1.2"):
        out.append(_ok("tls.version", "tls", f"Modern protocol ({tls.version})"))
    elif tls.version:
        out.append(
            Finding(
                "tls.version",
                "tls",
                "high",
                f"Outdated protocol negotiated ({tls.version})",
                fix="Disable TLS 1.0 and 1.1; enable TLS 1.2 and 1.3.",
                penalty=30,
            )
        )

    if tls.not_after is not None:
        now = now or datetime.now(timezone.utc)
        days = (tls.not_after - now).total_seconds() / 86400
        issuer = f" (issued by {tls.issuer})" if tls.issuer else ""
        if days < 0:
            out.append(
                Finding(
                    "tls.expired",
                    "tls",
                    "critical",
                    "The certificate has expired",
                    f"Expired on {tls.not_after:%Y-%m-%d}{issuer}",
                    "Renew it now, and automate renewal.",
                    40,
                )
            )
        elif days < 14:
            out.append(
                Finding(
                    "tls.expiring",
                    "tls",
                    "high",
                    f"The certificate expires in {int(days)} days",
                    f"Expires on {tls.not_after:%Y-%m-%d}{issuer}",
                    "Renew it, and check why automatic renewal has not run.",
                    15,
                )
            )
        elif days < 30:
            out.append(
                Finding(
                    "tls.expiring",
                    "tls",
                    "low",
                    f"The certificate expires in {int(days)} days",
                    f"Expires on {tls.not_after:%Y-%m-%d}{issuer}",
                    "Make sure renewal is automated.",
                    5,
                )
            )
        else:
            out.append(
                _ok(
                    "tls.expiry",
                    "tls",
                    f"Certificate valid for {int(days)} more days{issuer}",
                )
            )
    return out


# --------------------------------------------------------------------------- headers


def _hsts(resp: Response) -> list[Finding]:
    value = resp.get("strict-transport-security")
    if not value:
        return [
            Finding(
                "hsts.missing",
                "headers",
                "medium",
                "Strict-Transport-Security (HSTS) is missing",
                "Without it, the first visit and every typed http:// link can be intercepted.",
                "Strict-Transport-Security: max-age=31536000; includeSubDomains",
                20,
            )
        ]
    params = {}
    for part in value.split(";"):
        key, _, val = part.strip().partition("=")
        params[key.strip().lower()] = val.strip().strip('"')
    try:
        max_age = int(params.get("max-age", "0"))
    except ValueError:
        max_age = 0
    if max_age <= 0:
        return [
            Finding(
                "hsts.invalid",
                "headers",
                "medium",
                "HSTS max-age is missing or zero",
                value,
                "Strict-Transport-Security: max-age=31536000; includeSubDomains",
                20,
            )
        ]
    out = []
    if max_age < 15552000:
        out.append(
            Finding(
                "hsts.short",
                "headers",
                "low",
                f"HSTS max-age is short ({max_age // 86400} days)",
                value,
                "Use at least 180 days; one year (31536000) is common.",
                5,
            )
        )
    else:
        out.append(_ok("hsts", "headers", "HSTS is enabled", value))
    if "includesubdomains" not in params:
        out.append(
            Finding(
                "hsts.subdomains",
                "headers",
                "info",
                "HSTS does not cover subdomains",
                fix="Add includeSubDomains once every subdomain supports HTTPS.",
            )
        )
    return out


def parse_csp(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.split()
        if tokens:
            name = tokens[0].lower()
            directives.setdefault(name, [t for t in tokens[1:]])
    return directives


def _csp(resp: Response) -> list[Finding]:
    value = resp.get("content-security-policy")
    if not value:
        if resp.get("content-security-policy-report-only"):
            return [
                Finding(
                    "csp.report-only",
                    "headers",
                    "low",
                    "Content-Security-Policy is only in report-only mode",
                    "It reports violations but blocks nothing.",
                    "Switch to an enforced Content-Security-Policy header once reports are clean.",
                    10,
                )
            ]
        return [
            Finding(
                "csp.missing",
                "headers",
                "medium",
                "Content-Security-Policy is missing",
                "A CSP is the main defence that limits the damage of an XSS bug.",
                "Start with: Content-Security-Policy: default-src 'self'; object-src 'none'; "
                "frame-ancestors 'self'; base-uri 'self'",
                20,
            )
        ]

    csp = parse_csp(value)
    script = csp.get("script-src", csp.get("default-src"))
    out = []
    if script is None:
        out.append(
            Finding(
                "csp.no-script-src",
                "headers",
                "low",
                "CSP does not restrict scripts",
                "Neither script-src nor default-src is set.",
                "Add default-src 'self' (or a script-src).",
                10,
            )
        )
        return out

    lowered = [t.lower() for t in script]
    has_nonce_or_hash = any(
        t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in lowered
    )
    strict_dynamic = "'strict-dynamic'" in lowered
    weak = []
    if "'unsafe-inline'" in lowered and not has_nonce_or_hash:
        weak.append("'unsafe-inline'")
    if "'unsafe-eval'" in lowered:
        weak.append("'unsafe-eval'")
    if not strict_dynamic:
        weak += [t for t in lowered if t in ("*", "http:", "https:", "data:")]
    if weak:
        out.append(
            Finding(
                "csp.weak",
                "headers",
                "low",
                "CSP allows unsafe script sources",
                "script-src allows " + ", ".join(weak),
                "Replace inline scripts with nonces or hashes and list exact script hosts.",
                5,
            )
        )
    else:
        out.append(_ok("csp", "headers", "Content-Security-Policy restricts scripts"))
    return out


def _clickjacking(resp: Response) -> list[Finding]:
    csp = parse_csp(resp.get("content-security-policy") or "")
    if "frame-ancestors" in csp:
        return [_ok("framing", "headers", "Framing is controlled by CSP frame-ancestors")]
    xfo = (resp.get("x-frame-options") or "").strip().upper()
    if xfo in ("DENY", "SAMEORIGIN"):
        return [_ok("framing", "headers", f"X-Frame-Options: {xfo}")]
    return [
        Finding(
            "framing.missing",
            "headers",
            "medium",
            "The page can be framed by any site (clickjacking)",
            "Neither X-Frame-Options nor CSP frame-ancestors is set."
            if not xfo
            else f"X-Frame-Options has an unsupported value: {xfo}",
            "Add CSP frame-ancestors 'self' (and X-Frame-Options: SAMEORIGIN for old browsers).",
            10,
        )
    ]


def _simple_headers(resp: Response) -> list[Finding]:
    out = []
    if (resp.get("x-content-type-options") or "").strip().lower() == "nosniff":
        out.append(_ok("nosniff", "headers", "X-Content-Type-Options: nosniff"))
    else:
        out.append(
            Finding(
                "nosniff.missing",
                "headers",
                "low",
                "X-Content-Type-Options: nosniff is missing",
                "Browsers may guess content types and run an uploaded file as a script.",
                "X-Content-Type-Options: nosniff",
                5,
            )
        )

    referrer = (resp.get("referrer-policy") or "").strip().lower()
    last = referrer.split(",")[-1].strip() if referrer else ""
    if not referrer:
        out.append(
            Finding(
                "referrer.missing",
                "headers",
                "low",
                "Referrer-Policy is missing",
                "Modern browsers default to strict-origin-when-cross-origin; older ones leak "
                "full URLs.",
                "Referrer-Policy: strict-origin-when-cross-origin",
                3,
            )
        )
    elif last in ("unsafe-url", "no-referrer-when-downgrade"):
        out.append(
            Finding(
                "referrer.leaky",
                "headers",
                "low",
                f"Referrer-Policy '{last}' leaks full URLs to other sites",
                fix="Referrer-Policy: strict-origin-when-cross-origin",
                penalty=5,
            )
        )
    else:
        out.append(_ok("referrer", "headers", f"Referrer-Policy: {last}"))

    if resp.get("permissions-policy"):
        out.append(_ok("permissions", "headers", "Permissions-Policy is set"))
    else:
        out.append(
            Finding(
                "permissions.missing",
                "headers",
                "info",
                "Permissions-Policy is not set",
                fix="Turn off features you do not use, e.g. Permissions-Policy: camera=(), "
                "microphone=(), geolocation=()",
            )
        )

    xss = (resp.get("x-xss-protection") or "").strip()
    if xss and not xss.startswith("0"):
        out.append(
            Finding(
                "xss-protection.legacy",
                "headers",
                "info",
                "X-XSS-Protection is enabled",
                f"X-XSS-Protection: {xss}. Modern browsers removed this filter; in old ones it "
                "could be abused.",
                "Remove it or set X-XSS-Protection: 0, and rely on a CSP.",
            )
        )
    return out


def _cors(resp: Response) -> list[Finding]:
    origin = (resp.get("access-control-allow-origin") or "").strip()
    creds = (resp.get("access-control-allow-credentials") or "").strip().lower() == "true"
    if origin == "*" and creds:
        return [
            Finding(
                "cors.credentials",
                "headers",
                "high",
                "CORS allows any origin together with credentials",
                "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
                "Only reflect origins from an allow-list when credentials are needed.",
                25,
            )
        ]
    if origin == "*":
        return [
            Finding(
                "cors.wildcard",
                "headers",
                "info",
                "CORS allows any origin to read this page",
                "Access-Control-Allow-Origin: *",
                "Fine for public resources; avoid it on pages that show private data.",
            )
        ]
    return []


def check_headers(scan: Scan) -> list[Finding]:
    resp = scan.final
    out: list[Finding] = []
    if scan.final_is_https:
        out += _hsts(resp)
    out += _csp(resp)
    out += _clickjacking(resp)
    out += _simple_headers(resp)
    out += _cors(resp)
    return out


# --------------------------------------------------------------------------- disclosure

_VERSION = re.compile(r"\d+\.\d+")


def check_disclosure(scan: Scan) -> list[Finding]:
    resp = scan.final
    out = []
    server = resp.get("server")
    if server and _VERSION.search(server):
        out.append(
            Finding(
                "disclosure.server",
                "disclosure",
                "low",
                "Server header reveals the software version",
                f"Server: {server}",
                "Hide the version (nginx: server_tokens off; Apache: ServerTokens Prod).",
                3,
            )
        )
    for name in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"):
        value = resp.get(name)
        if value:
            out.append(
                Finding(
                    f"disclosure.{name.lower()}",
                    "disclosure",
                    "low",
                    f"{name} header reveals the technology stack",
                    f"{name}: {value}",
                    f"Remove the {name} header.",
                    3,
                )
            )
    return out


# --------------------------------------------------------------------------- cookies


@dataclass
class Cookie:
    name: str
    attrs: dict[str, str]

    @classmethod
    def parse(cls, header: str) -> Cookie:
        first, *rest = header.split(";")
        name = first.split("=", 1)[0].strip()
        attrs = {}
        for part in rest:
            key, _, val = part.strip().partition("=")
            attrs[key.strip().lower()] = val.strip()
        return cls(name, attrs)


def check_cookies(scan: Scan) -> list[Finding]:
    cookies = []
    for resp in scan.chain:
        cookies += [Cookie.parse(h) for h in resp.get_all("set-cookie")]
    if not cookies:
        return []

    insecure, script_readable, no_samesite, none_insecure = [], [], [], []
    for c in cookies:
        secure = "secure" in c.attrs
        samesite = c.attrs.get("samesite", "").lower()
        if not secure:
            insecure.append(c.name)
        if "httponly" not in c.attrs:
            script_readable.append(c.name)
        if not samesite:
            no_samesite.append(c.name)
        elif samesite == "none" and not secure:
            none_insecure.append(c.name)

    def names(items: list[str]) -> str:
        unique = sorted(set(items))
        shown = ", ".join(unique[:6])
        return shown + (f" and {len(unique) - 6} more" if len(unique) > 6 else "")

    out = []
    if insecure and scan.final_is_https:
        out.append(
            Finding(
                "cookies.secure",
                "cookies",
                "medium",
                "Cookies without the Secure flag",
                names(insecure),
                "Add Secure so cookies are never sent over plain HTTP.",
                min(15, 5 * len(set(insecure))),
            )
        )
    if none_insecure:
        out.append(
            Finding(
                "cookies.samesite-none",
                "cookies",
                "medium",
                "SameSite=None cookies without Secure (browsers reject them)",
                names(none_insecure),
                "SameSite=None requires Secure.",
                5,
            )
        )
    if script_readable:
        out.append(
            Finding(
                "cookies.httponly",
                "cookies",
                "low",
                "Cookies readable by JavaScript (no HttpOnly)",
                names(script_readable),
                "Add HttpOnly to session and authentication cookies so XSS cannot steal them.",
                min(10, 2 * len(set(script_readable))),
            )
        )
    if no_samesite:
        out.append(
            Finding(
                "cookies.samesite",
                "cookies",
                "info",
                "Cookies without an explicit SameSite attribute",
                names(no_samesite),
                "Set SameSite=Lax (or Strict) explicitly.",
            )
        )
    if not out:
        out.append(_ok("cookies", "cookies", f"All {len(cookies)} cookies are set securely"))
    return out


# --------------------------------------------------------------------------- content

_TAG = re.compile(r"<(script|iframe|embed|object|link|img|audio|video|source)\b([^>]*)>", re.I)
_ACTIVE = {"script", "iframe", "embed", "object", "link"}


def check_mixed_content(scan: Scan) -> list[Finding]:
    resp = scan.final
    if not scan.final_is_https or not resp.is_html:
        return []
    active, passive = [], []
    for match in _TAG.finditer(resp.text()):
        tag, attrs = match.group(1).lower(), match.group(2)
        if tag == "link" and not re.search(r"rel\s*=\s*[\"']?[^\"'>]*stylesheet", attrs, re.I):
            continue
        url = re.search(r"\b(?:src|href|data)\s*=\s*[\"']?(http://[^\"'\s>]+)", attrs, re.I)
        if url:
            (active if tag in _ACTIVE else passive).append(url.group(1))
    out = []
    if active:
        out.append(
            Finding(
                "content.mixed-active",
                "content",
                "medium",
                f"{len(active)} script/style/frame loaded over plain HTTP",
                active[0] + (f" (+{len(active) - 1} more)" if len(active) > 1 else ""),
                "Load every resource over https://. Browsers block these, which breaks the page.",
                15,
            )
        )
    if passive:
        out.append(
            Finding(
                "content.mixed-passive",
                "content",
                "low",
                f"{len(passive)} image/media file(s) loaded over plain HTTP",
                passive[0] + (f" (+{len(passive) - 1} more)" if len(passive) > 1 else ""),
                "Load every resource over https://.",
                5,
            )
        )
    return out


# --------------------------------------------------------------------------- security.txt


def check_security_txt(scan: Scan, now: datetime | None = None) -> list[Finding]:
    resp = scan.security_txt
    text = resp.text() if resp is not None and resp.status == 200 and not resp.is_html else ""
    if not re.search(r"(?im)^contact:", text):
        return [
            Finding(
                "security-txt.missing",
                "disclosure",
                "info",
                "No security.txt",
                "/.well-known/security.txt tells researchers how to report a vulnerability.",
                "Publish one (see securitytxt.org) with at least Contact: and Expires: lines.",
            )
        ]
    expires = re.search(r"(?im)^expires:\s*(\S+)", text)
    if expires:
        try:
            when = datetime.fromisoformat(expires.group(1).replace("Z", "+00:00"))
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            if when < (now or datetime.now(timezone.utc)):
                return [
                    Finding(
                        "security-txt.expired",
                        "disclosure",
                        "low",
                        "security.txt has expired",
                        f"Expires: {expires.group(1)}",
                        "Update the Expires: date.",
                        2,
                    )
                ]
        except ValueError:
            pass
    return [_ok("security-txt", "disclosure", "security.txt is published")]


# --------------------------------------------------------------------------- exposed files


def check_exposed_files(scan: Scan) -> list[Finding]:
    if not scan.probed:
        return []
    out = []
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(scan.final.url))
    for probe in PROBES:
        resp = scan.probes.get(probe.path)
        if resp is not None and resp.status == 200 and probe.matches(resp.body):
            out.append(
                Finding(
                    "exposed:" + probe.path,
                    "exposure",
                    "high",
                    probe.title,
                    origin + probe.path,
                    "Block this path on the web server and treat anything in it as leaked.",
                    30,
                )
            )
    if not out:
        out.append(
            _ok("exposed", "exposure", f"None of {len(PROBES)} commonly leaked files are exposed")
        )
    return out


def run_all(scan: Scan, now: datetime | None = None) -> list[Finding]:
    findings = (
        check_https(scan)
        + check_tls(scan, now)
        + check_headers(scan)
        + check_cookies(scan)
        + check_mixed_content(scan)
        + check_disclosure(scan)
        + check_security_txt(scan, now)
        + check_exposed_files(scan)
    )
    if scan.final.is_redirect:
        findings.append(
            Finding(
                "redirects.too-many",
                "https",
                "low",
                "Too many redirects; the final page was not reached",
                scan.final.url,
                penalty=5,
            )
        )
    return findings
