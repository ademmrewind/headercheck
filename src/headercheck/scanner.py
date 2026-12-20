"""Collect everything the checks need about one target."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from .fetch import CertificateError, FetchError, Response, fetch, follow
from .probes import PROBES


class ScanError(Exception):
    """The target could not be reached at all."""


@dataclass
class Scan:
    target: str
    chain: list[Response]
    http_chain: list[Response] | None = None
    http_error: str | None = None
    https_error: str | None = None
    cert_error: str | None = None
    security_txt: Response | None = None
    probes: dict[str, Response] = field(default_factory=dict)
    probed: bool = False

    @property
    def final(self) -> Response:
        return self.chain[-1]

    @property
    def final_is_https(self) -> bool:
        return self.final.url.startswith("https://")


def normalize(target: str) -> str:
    """Turn 'example.com' or 'example.com/path' into a full https:// URL."""
    target = target.strip()
    if "://" not in target:
        target = "https://" + target
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ScanError(f"not a valid http(s) target: {target}")
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def scan(target: str, *, timeout: float = 10.0, probe: bool = False) -> Scan:
    url = normalize(target)
    parts = urlsplit(url)
    verify = True
    cert_error = https_error = None

    try:
        try:
            chain = follow(url, timeout=timeout)
        except CertificateError as exc:
            # Keep going without verification so the headers can still be graded.
            cert_error = str(exc)
            verify = False
            chain = follow(url, timeout=timeout, verify=False)
    except FetchError as exc:
        if parts.scheme != "https":
            raise ScanError(f"{url}: {exc}") from exc
        https_error = str(exc)
        http_url = urlunsplit(("http", parts.netloc, parts.path, parts.query, ""))
        try:
            chain = follow(http_url, timeout=timeout)
        except FetchError as exc2:
            raise ScanError(f"{url}: {exc}") from exc2

    result = Scan(target=url, chain=chain, https_error=https_error, cert_error=cert_error)

    # Does the plain-HTTP version of the site send visitors to HTTPS?
    if parts.scheme == "https" and https_error is None:
        http_url = urlunsplit(("http", parts.hostname or "", "/", "", ""))
        try:
            result.http_chain = follow(http_url, timeout=timeout, verify=verify)
        except FetchError as exc:
            result.http_error = str(exc)

    origin = _origin(result.final.url)

    try:
        sec = follow(origin + "/.well-known/security.txt", timeout=timeout, verify=verify)[-1]
        result.security_txt = sec
    except FetchError:
        result.security_txt = None

    if probe:
        result.probed = True

        def run(path: str) -> tuple[str, Response | None]:
            try:
                return path, fetch(origin + path, timeout=timeout, verify=verify, max_body=65536)
            except FetchError:
                return path, None

        with ThreadPoolExecutor(max_workers=4) as pool:
            for path, resp in pool.map(run, [p.path for p in PROBES]):
                if resp is not None:
                    result.probes[path] = resp

    return result
