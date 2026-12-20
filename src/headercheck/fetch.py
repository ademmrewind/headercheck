"""Minimal HTTP(S) client built on the standard library.

It never follows redirects on its own, so every hop can be inspected, and it
records the TLS details of the connection it used.
"""

from __future__ import annotations

import http.client
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

from . import __version__

USER_AGENT = f"headercheck/{__version__} (+https://github.com/ademmrewind/headercheck)"
MAX_BODY = 512 * 1024
REDIRECT_CODES = {301, 302, 303, 307, 308}


def _context(verify: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    # Windows fills its root store on demand, so Python often lacks roots that
    # browsers trust. certifi (installed with headercheck on Windows) fills the gap.
    try:
        import certifi
    except ImportError:
        return ctx
    ctx.load_verify_locations(certifi.where())
    return ctx


class FetchError(Exception):
    """The request could not be completed (DNS, connection, timeout, protocol)."""


class CertificateError(FetchError):
    """The server's TLS certificate failed verification."""


@dataclass
class TLSInfo:
    version: str | None = None
    cipher: str | None = None
    verified: bool = True
    error: str | None = None
    not_after: datetime | None = None
    issuer: str | None = None
    subject: str | None = None


@dataclass
class Response:
    url: str
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    tls: TLSInfo | None = None

    def get(self, name: str) -> str | None:
        """First value of a header (case-insensitive), or None."""
        name = name.lower()
        for key, value in self.headers:
            if key.lower() == name:
                return value
        return None

    def get_all(self, name: str) -> list[str]:
        name = name.lower()
        return [value for key, value in self.headers if key.lower() == name]

    @property
    def is_redirect(self) -> bool:
        return self.status in REDIRECT_CODES and self.get("location") is not None

    @property
    def is_html(self) -> bool:
        return "html" in (self.get("content-type") or "").lower()

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


def _name(rdn: tuple, *keys: str) -> str | None:
    attrs = {k: v for part in rdn for (k, v) in part}
    for key in keys:
        if key in attrs:
            return attrs[key]
    return None


def _tls_info(sock: ssl.SSLSocket, verified: bool) -> TLSInfo:
    info = TLSInfo(version=sock.version(), verified=verified)
    cipher = sock.cipher()
    if cipher:
        info.cipher = cipher[0]
    cert = sock.getpeercert() if verified else None
    if cert:
        if "notAfter" in cert:
            seconds = ssl.cert_time_to_seconds(cert["notAfter"])
            info.not_after = datetime.fromtimestamp(seconds, timezone.utc)
        info.issuer = _name(cert.get("issuer", ()), "organizationName", "commonName")
        info.subject = _name(cert.get("subject", ()), "commonName")
    return info


def fetch(
    url: str,
    *,
    timeout: float = 10.0,
    verify: bool = True,
    max_body: int = MAX_BODY,
) -> Response:
    """Send one GET request and return the response without following redirects."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise FetchError(f"not an http(s) URL: {url}")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    conn: http.client.HTTPConnection
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(
            parts.hostname, parts.port, timeout=timeout, context=_context(verify)
        )
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)

    try:
        conn.request(
            "GET",
            path,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        # Read the TLS details now: getresponse() closes the socket on "Connection: close".
        tls = None
        if isinstance(conn.sock, ssl.SSLSocket):
            tls = _tls_info(conn.sock, verified=verify)
        resp = conn.getresponse()
        body = resp.read(max_body)
        return Response(url=url, status=resp.status, headers=resp.getheaders(), body=body, tls=tls)
    except ssl.SSLCertVerificationError as exc:
        raise CertificateError(exc.verify_message or str(exc)) from exc
    except (OSError, http.client.HTTPException) as exc:
        message = str(exc) or type(exc).__name__
        raise FetchError(message) from exc
    finally:
        conn.close()


def follow(
    url: str,
    *,
    timeout: float = 10.0,
    verify: bool = True,
    max_redirects: int = 10,
) -> list[Response]:
    """Fetch a URL and every redirect after it. The last item is the final response."""
    chain: list[Response] = []
    seen: set[str] = set()
    while True:
        if url in seen:
            raise FetchError(f"redirect loop at {url}")
        seen.add(url)
        resp = fetch(url, timeout=timeout, verify=verify)
        chain.append(resp)
        if not resp.is_redirect or len(chain) > max_redirects:
            return chain
        url = urljoin(url, resp.get("location") or "")
