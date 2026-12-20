"""Well-known files that should never be publicly reachable.

Each probe checks the *content* of the response, not just the status code, so
sites that answer every path with a 200 page do not cause false alarms.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

_HTML = re.compile(rb"<\s*(html|!doctype|head|body)\b", re.I)


def _not_html(body: bytes) -> bool:
    return not _HTML.search(body[:2048])


def _git_head(body: bytes) -> bool:
    return body.startswith(b"ref: refs/") or bool(re.fullmatch(rb"[0-9a-f]{40}\s*", body))


def _git_config(body: bytes) -> bool:
    return b"[core]" in body and _not_html(body)


def _dotenv(body: bytes) -> bool:
    return _not_html(body) and len(re.findall(rb"(?m)^[A-Z][A-Z0-9_]*\s*=", body)) >= 2


def _ds_store(body: bytes) -> bool:
    return body[:8] == b"\x00\x00\x00\x01Bud1"


def _server_status(body: bytes) -> bool:
    return b"Apache Server Status" in body or b"Active connections:" in body[:200]


def _phpinfo(body: bytes) -> bool:
    return b"phpinfo()" in body and b"PHP Version" in body


def _htpasswd(body: bytes) -> bool:
    return _not_html(body) and bool(
        re.search(rb"(?m)^[\w.@-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$[56]\$)", body)
    )


def _wp_config(body: bytes) -> bool:
    return b"DB_PASSWORD" in body and _not_html(body)


def _sql_dump(body: bytes) -> bool:
    return _not_html(body) and bool(re.search(rb"CREATE TABLE|INSERT INTO", body[:65536]))


@dataclass(frozen=True)
class Probe:
    path: str
    title: str
    matches: Callable[[bytes], bool]


PROBES: tuple[Probe, ...] = (
    Probe("/.git/HEAD", "Git repository is publicly readable", _git_head),
    Probe("/.git/config", "Git config is publicly readable", _git_config),
    Probe("/.env", "Environment file (.env) is publicly readable", _dotenv),
    Probe("/.DS_Store", "macOS .DS_Store file lists directory contents", _ds_store),
    Probe("/server-status", "Web server status page is public", _server_status),
    Probe("/phpinfo.php", "phpinfo() page is public", _phpinfo),
    Probe("/.htpasswd", "Password file (.htpasswd) is publicly readable", _htpasswd),
    Probe("/wp-config.php.bak", "WordPress config backup is publicly readable", _wp_config),
    Probe("/wp-config.php~", "WordPress config backup is publicly readable", _wp_config),
    Probe("/backup.sql", "Database dump is publicly readable", _sql_dump),
    Probe("/dump.sql", "Database dump is publicly readable", _sql_dump),
)
