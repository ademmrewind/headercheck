from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from headercheck import checks
from headercheck.cli import main
from headercheck.fetch import Response, TLSInfo
from headercheck.grade import at_least, grade
from headercheck.probes import PROBES
from headercheck.scanner import Scan, ScanError, normalize

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)

GOOD_HEADERS = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"),
    (
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'nonce-abc'; object-src 'none'; "
        "frame-ancestors 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=()"),
    ("Content-Type", "text/html; charset=utf-8"),
]


def tls(days: int = 60, version: str = "TLSv1.3") -> TLSInfo:
    return TLSInfo(version=version, not_after=NOW + timedelta(days=days), issuer="Test CA")


def make_scan(headers=None, body=b"<html></html>", url="https://example.test/", **kw) -> Scan:
    final = Response(
        url=url,
        status=200,
        headers=list(GOOD_HEADERS if headers is None else headers),
        body=body,
        tls=tls() if url.startswith("https") else None,
    )
    kw.setdefault(
        "http_chain",
        [
            Response("http://example.test/", 301, [("Location", "https://example.test/")]),
            final,
        ],
    )
    kw.setdefault(
        "security_txt",
        Response(
            "https://example.test/.well-known/security.txt",
            200,
            [("Content-Type", "text/plain")],
            b"Contact: mailto:security@example.test\nExpires: 2030-01-01T00:00:00Z\n",
        ),
    )
    return Scan(target=url, chain=kw.pop("chain", [final]), **kw)


def ids(findings, severity=None):
    return {f.id for f in findings if severity is None or f.severity == severity}


def issues(findings):
    return {f.id for f in findings if f.severity not in ("pass", "info")}


# --------------------------------------------------------------------------- grading


def test_well_configured_site_gets_a_plus():
    findings = checks.run_all(make_scan(), NOW)
    assert issues(findings) == set()
    assert grade(findings).letter == "A+"
    assert grade(findings).score == 100


def test_bare_site_fails():
    findings = checks.run_all(make_scan(headers=[("Content-Type", "text/html")]), NOW)
    assert {"hsts.missing", "csp.missing", "framing.missing", "nosniff.missing"} <= ids(findings)
    assert grade(findings).letter == "F"


def test_critical_finding_caps_grade_at_f():
    findings = checks.run_all(make_scan(cert_error="certificate has expired"), NOW)
    assert "tls.invalid" in ids(findings, "critical")
    g = grade(findings)
    assert g.letter == "F" and g.capped


def test_at_least():
    assert at_least("A+", "B")
    assert at_least("B", "B")
    assert not at_least("C", "B")


# --------------------------------------------------------------------------- HTTPS / TLS


def test_plain_http_site_is_critical():
    scan = make_scan(url="http://example.test/", http_chain=None, https_error="refused")
    findings = checks.run_all(scan, NOW)
    assert "https.missing" in ids(findings, "critical")
    assert "hsts.missing" not in ids(findings)  # HSTS means nothing over HTTP


def test_http_not_redirecting():
    scan = make_scan(http_chain=[Response("http://example.test/", 200, [])])
    assert "https.no-redirect" in ids(checks.check_https(scan))


def test_temporary_redirect_is_only_a_note():
    scan = make_scan(
        http_chain=[
            Response("http://example.test/", 302, [("Location", "https://example.test/")]),
            Response("https://example.test/", 200, []),
        ]
    )
    assert "https.redirect-temporary" in ids(checks.check_https(scan), "info")


def test_redirect_through_http_is_flagged():
    hop = Response("https://example.test/", 301, [("Location", "http://www.example.test/")])
    hop2 = Response("http://www.example.test/", 301, [("Location", "https://www.example.test/")])
    final = Response("https://www.example.test/", 200, GOOD_HEADERS, tls=tls())
    scan = make_scan(chain=[hop, hop2, final])
    assert "https.downgrade" in ids(checks.check_https(scan))


@pytest.mark.parametrize(
    ("days", "expected", "severity"),
    [(-1, "tls.expired", "critical"), (5, "tls.expiring", "high"), (20, "tls.expiring", "low")],
)
def test_certificate_expiry(days, expected, severity):
    scan = make_scan()
    scan.final.tls = tls(days)
    assert expected in ids(checks.check_tls(scan, NOW), severity)


def test_old_tls_version():
    scan = make_scan()
    scan.final.tls = tls(version="TLSv1")
    assert "tls.version" in ids(checks.check_tls(scan, NOW), "high")


# --------------------------------------------------------------------------- headers


def test_short_hsts():
    headers = [h for h in GOOD_HEADERS if h[0] != "Strict-Transport-Security"]
    headers.append(("Strict-Transport-Security", "max-age=86400"))
    found = ids(checks.check_headers(make_scan(headers=headers)))
    assert {"hsts.short", "hsts.subdomains"} <= found


def test_hsts_zero_max_age():
    headers = [h for h in GOOD_HEADERS if h[0] != "Strict-Transport-Security"]
    headers.append(("Strict-Transport-Security", "max-age=0"))
    assert "hsts.invalid" in ids(checks.check_headers(make_scan(headers=headers)))


@pytest.mark.parametrize(
    ("csp", "weak"),
    [
        ("default-src 'self'", False),
        ("script-src 'self' 'unsafe-inline'", True),
        ("script-src 'self' 'unsafe-inline' 'nonce-r4nd0m'", False),  # ignored by CSP2 browsers
        ("script-src 'self' 'unsafe-eval'", True),
        ("default-src *", True),
        ("script-src 'nonce-x' 'strict-dynamic' https:", False),
    ],
)
def test_csp_strength(csp, weak):
    headers = [h for h in GOOD_HEADERS if h[0] != "Content-Security-Policy"]
    headers.append(("Content-Security-Policy", csp + "; frame-ancestors 'self'"))
    found = ids(checks.check_headers(make_scan(headers=headers)))
    assert ("csp.weak" in found) is weak


def test_csp_report_only():
    headers = [h for h in GOOD_HEADERS if h[0] != "Content-Security-Policy"]
    headers.append(("Content-Security-Policy-Report-Only", "default-src 'self'"))
    assert "csp.report-only" in ids(checks.check_headers(make_scan(headers=headers)))


def test_x_frame_options_counts_for_framing():
    headers = [h for h in GOOD_HEADERS if h[0] != "Content-Security-Policy"]
    headers += [("Content-Security-Policy", "default-src 'self'"), ("X-Frame-Options", "DENY")]
    assert "framing" in ids(checks.check_headers(make_scan(headers=headers)), "pass")


def test_cors_wildcard_with_credentials():
    headers = GOOD_HEADERS + [
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Allow-Credentials", "true"),
    ]
    assert "cors.credentials" in ids(checks.check_headers(make_scan(headers=headers)), "high")


def test_leaky_referrer_policy():
    headers = [h for h in GOOD_HEADERS if h[0] != "Referrer-Policy"]
    headers.append(("Referrer-Policy", "no-referrer, unsafe-url"))
    assert "referrer.leaky" in ids(checks.check_headers(make_scan(headers=headers)))


def test_version_disclosure():
    headers = GOOD_HEADERS + [("Server", "nginx/1.18.0 (Ubuntu)"), ("X-Powered-By", "PHP/8.1")]
    found = ids(checks.check_disclosure(make_scan(headers=headers)))
    assert found == {"disclosure.server", "disclosure.x-powered-by"}


def test_server_without_version_is_fine():
    headers = GOOD_HEADERS + [("Server", "nginx")]
    assert checks.check_disclosure(make_scan(headers=headers)) == []


# --------------------------------------------------------------------------- cookies


def test_cookie_flags():
    headers = GOOD_HEADERS + [
        ("Set-Cookie", "session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"),
        ("Set-Cookie", "theme=dark; Path=/"),
        ("Set-Cookie", "tracker=1; SameSite=None"),
    ]
    findings = checks.check_cookies(make_scan(headers=headers))
    found = {f.id: f for f in findings}
    assert set(found) == {
        "cookies.secure",
        "cookies.samesite-none",
        "cookies.httponly",
        "cookies.samesite",
    }
    assert "session" not in found["cookies.secure"].detail
    assert "theme" in found["cookies.secure"].detail


def test_good_cookies_pass():
    headers = GOOD_HEADERS + [("Set-Cookie", "id=1; Secure; HttpOnly; SameSite=Strict")]
    assert ids(checks.check_cookies(make_scan(headers=headers))) == {"cookies"}


def test_cookie_parse():
    c = checks.Cookie.parse("a=b=c; Max-Age=10; secure")
    assert c.name == "a"
    assert c.attrs == {"max-age": "10", "secure": ""}


# --------------------------------------------------------------------------- content


def test_mixed_content():
    body = b"""<html><head>
      <link rel="stylesheet" href="http://cdn.example.test/site.css">
      <link rel="canonical" href="http://example.test/">
      <script src='http://cdn.example.test/app.js'></script>
      <script src="https://cdn.example.test/ok.js"></script>
    </head><body><img src=http://img.example.test/a.png></body></html>"""
    findings = {f.id: f for f in checks.check_mixed_content(make_scan(body=body))}
    assert set(findings) == {"content.mixed-active", "content.mixed-passive"}
    assert findings["content.mixed-active"].title.startswith("2 ")


def test_no_mixed_content_check_for_non_html():
    headers = [h for h in GOOD_HEADERS if h[0] != "Content-Type"] + [
        ("Content-Type", "application/json")
    ]
    scan = make_scan(headers=headers, body=b'{"src": "<script src=http://x>"}')
    assert checks.check_mixed_content(scan) == []


# --------------------------------------------------------------------------- security.txt


def test_security_txt_missing_and_expired():
    assert "security-txt.missing" in ids(checks.check_security_txt(make_scan(security_txt=None)))
    html_404 = Response(
        "https://example.test/.well-known/security.txt",
        200,
        [("Content-Type", "text/html")],
        b"<html>Contact: us</html>",
    )
    assert "security-txt.missing" in ids(
        checks.check_security_txt(make_scan(security_txt=html_404))
    )
    old = Response(
        "https://example.test/.well-known/security.txt",
        200,
        [("Content-Type", "text/plain")],
        b"Contact: x@y\nExpires: 2020-01-01T00:00:00Z",
    )
    assert "security-txt.expired" in ids(
        checks.check_security_txt(make_scan(security_txt=old), NOW)
    )


# --------------------------------------------------------------------------- probes

LEAKS = {
    "/.git/HEAD": b"ref: refs/heads/main\n",
    "/.git/config": b"[core]\n\trepositoryformatversion = 0\n",
    "/.env": b"APP_KEY=base64:xyz\nDB_PASSWORD=hunter2\n",
    "/.DS_Store": b"\x00\x00\x00\x01Bud1\x00\x00",
    "/server-status": b"<html><h1>Apache Server Status for example</h1></html>",
    "/phpinfo.php": b"<html><title>phpinfo()</title>PHP Version 8.2</html>",
    "/.htpasswd": b"admin:$apr1$abc$def\n",
    "/wp-config.php.bak": b"<?php define('DB_PASSWORD', 'x');",
    "/wp-config.php~": b"<?php define('DB_PASSWORD', 'x');",
    "/backup.sql": b"-- dump\nCREATE TABLE users (id int);",
    "/dump.sql": b"INSERT INTO users VALUES (1);",
}


def test_every_probe_has_a_positive_sample():
    assert set(LEAKS) == {p.path for p in PROBES}
    for probe in PROBES:
        assert probe.matches(LEAKS[probe.path]), probe.path


def test_probes_ignore_soft_404_pages():
    page = b"<!doctype html><html><body>Not found. DB_PASSWORD CREATE TABLE [core] A=1\nB=2</body>"
    for probe in PROBES:
        assert not probe.matches(page), probe.path


def test_exposed_files_check():
    scan = make_scan(probed=True)
    scan.probes = {
        "/.env": Response("https://example.test/.env", 200, [], LEAKS["/.env"]),
        "/.git/HEAD": Response("https://example.test/.git/HEAD", 404, [], LEAKS["/.git/HEAD"]),
    }
    found = checks.check_exposed_files(scan)
    assert ids(found) == {"exposed:/.env"}
    assert grade(found).score == 70


# --------------------------------------------------------------------------- scanner


def test_normalize():
    assert normalize("example.com") == "https://example.com/"
    assert normalize("http://example.com/a?b=1#frag") == "http://example.com/a?b=1"
    with pytest.raises(ScanError):
        normalize("ftp://example.com")


# --------------------------------------------------------------------------- end to end


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        routes = {
            "/": (302, [("Location", "/home")], b""),
            "/home": (
                200,
                [
                    ("Content-Type", "text/html"),
                    ("Server", "Apache/2.4.1"),
                    ("Set-Cookie", "sid=1; HttpOnly"),
                ],
                b"<html>hi</html>",
            ),
            "/.git/HEAD": (200, [("Content-Type", "text/plain")], b"ref: refs/heads/main\n"),
        }
        status, headers, body = routes.get(
            self.path, (200, [("Content-Type", "text/html")], b"<html>catch-all</html>")
        )
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}/"
    httpd.shutdown()


def test_cli_end_to_end(server, capsys):
    code = main([server, "--probe", "-f", "json"])
    data = json.loads(capsys.readouterr().out)
    result = data["results"][0]
    assert code == 0
    assert result["grade"] == "F"
    assert result["final_url"].endswith("/home")
    assert result["redirects"] == [server]
    found = {f["id"] for f in result["findings"]}
    assert {"https.missing", "disclosure.server", "exposed:/.git/HEAD"} <= found
    assert "exposed:/.env" not in found  # the catch-all HTML page is not a leak


def test_cli_fail_under_and_skip(server, capsys):
    assert main([server, "--fail-under", "D", "--no-color"]) == 1
    out = capsys.readouterr().out
    assert "not served over HTTPS" in out
    assert main([server, "--skip", "disclosure", "-f", "json"]) == 0
    assert "disclosure.server" not in capsys.readouterr().out


def test_cli_unreachable_target(capsys):
    assert main(["http://127.0.0.1:1/", "--timeout", "2"]) == 2
    assert "ERROR" in capsys.readouterr().out


def test_markdown_output(server, capsys):
    main([server, "-f", "markdown"])
    out = capsys.readouterr().out
    assert out.startswith("## headercheck")
    assert "| **F** |" in out


def test_save_copies(server, tmp_path, capsys):
    report, summary = tmp_path / "r.json", tmp_path / "s.md"
    main([server, "--no-color", "--save", str(report), "--save", str(summary)])
    assert "Grade F" in capsys.readouterr().out
    assert json.loads(report.read_text(encoding="utf-8"))["results"][0]["grade"] == "F"
    assert summary.read_text(encoding="utf-8").startswith("## headercheck")
