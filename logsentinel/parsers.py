"""Parsers for sshd auth logs and combined-format HTTP access logs.

Unparseable lines are skipped, never fatal: real logs are messy.
"""

import re
from datetime import datetime
from typing import Iterable, List, Optional, Tuple
from urllib.parse import unquote_plus

from logsentinel.models import AuthEvent, HttpEvent

# "Dec 17 03:12:45 web-01 sshd[1234]: Failed password for root from 203.0.113.9 port 51122 ssh2"
_SYSLOG = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) sshd\[\d+\]: (?P<msg>.*)$")
# ISO-8601 prefix used by rsyslog's high-precision format and journald exports.
_ISO = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?) (?P<host>\S+) sshd\[\d+\]: (?P<msg>.*)$")

_FAILED = re.compile(r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
_ACCEPTED = re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)")
_INVALID = re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)")

# '203.0.113.9 - - [17/Dec/2026:03:12:45 +0000] "GET /index.php?id=1 HTTP/1.1" 200 512 "-" "curl/8.0"'
_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\d+|-) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)


def _parse_syslog_ts(text: str, year: int) -> datetime:
    return datetime.strptime(f"{year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S")


def parse_auth_line(line: str, year: int) -> Optional[AuthEvent]:
    line = line.rstrip("\n")
    m = _SYSLOG.match(line)
    if m:
        ts = _parse_syslog_ts(m["ts"], year)
    else:
        m = _ISO.match(line)
        if not m:
            return None
        ts = datetime.fromisoformat(m["ts"].replace("Z", "+00:00")).replace(tzinfo=None)

    msg = m["msg"]
    for action, pattern in (("failed", _FAILED), ("accepted", _ACCEPTED), ("invalid_user", _INVALID)):
        hit = pattern.match(msg)
        if hit:
            return AuthEvent(
                timestamp=ts,
                host=m["host"],
                action=action,
                user=hit["user"] or "<empty>",
                ip=hit["ip"],
                method=hit.groupdict().get("method"),
                raw=line,
            )
    return None


def parse_http_line(line: str) -> Optional[HttpEvent]:
    line = line.rstrip("\n")
    m = _COMBINED.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    except ValueError:
        return None
    return HttpEvent(
        timestamp=ts,
        ip=m["ip"],
        method=m["method"],
        path=unquote_plus(m["path"]),
        status=int(m["status"]),
        size=0 if m["size"] == "-" else int(m["size"]),
        referrer=m["ref"],
        user_agent=m["ua"],
        raw=line,
    )


def detect_log_type(lines: List[str]) -> str:
    sample = [ln for ln in lines[:50] if ln.strip()]
    auth = sum(1 for ln in sample if "sshd[" in ln)
    http = sum(1 for ln in sample if _COMBINED.match(ln))
    if not auth and not http:
        raise ValueError("could not recognise log format (expected sshd auth log or combined access log)")
    return "auth" if auth >= http else "http"


def parse_lines(lines: Iterable[str], log_type: str, year: Optional[int] = None) -> Tuple[list, int]:
    """Return (events, total_line_count)."""
    year = year or datetime.now().year
    events, total = [], 0
    for line in lines:
        if not line.strip():
            continue
        total += 1
        event = parse_auth_line(line, year) if log_type == "auth" else parse_http_line(line)
        if event:
            events.append(event)
    return events, total
