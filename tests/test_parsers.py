from datetime import datetime

import pytest

from logsentinel.parsers import detect_log_type, parse_auth_line, parse_http_line


def test_failed_password():
    e = parse_auth_line(
        "Dec 17 03:12:45 web-01 sshd[1234]: Failed password for root from 203.0.113.9 port 51122 ssh2", 2026
    )
    assert e.action == "failed" and e.user == "root" and e.ip == "203.0.113.9" and e.method == "password"
    assert e.timestamp == datetime(2026, 12, 17, 3, 12, 45)


def test_failed_password_for_invalid_user():
    e = parse_auth_line("Dec  7 03:12:45 h sshd[1]: Failed password for invalid user bob from 198.51.100.1 port 1 ssh2",
                        2026)
    assert e.action == "failed" and e.user == "bob"
    assert e.timestamp.day == 7


def test_accepted_publickey_iso_timestamp():
    e = parse_auth_line(
        "2026-12-17T03:12:45.123456+00:00 web-01 sshd[9]: Accepted publickey for deploy from 192.0.2.10 port 2 ssh2",
        2026,
    )
    assert e.action == "accepted" and e.method == "publickey" and e.user == "deploy"


def test_invalid_user_with_empty_name():
    e = parse_auth_line("Dec 17 03:12:45 h sshd[1]: Invalid user  from 198.51.100.1 port 22", 2026)
    assert e.action == "invalid_user" and e.user == "<empty>"


@pytest.mark.parametrize(
    "line",
    [
        "Dec 17 03:12:45 h CRON[1]: session opened for user root",
        "Dec 17 03:12:45 h sshd[1]: Connection closed by 203.0.113.9 port 22",
        "garbage",
    ],
)
def test_irrelevant_auth_lines_are_skipped(line):
    assert parse_auth_line(line, 2026) is None


def test_http_line_decodes_path():
    e = parse_http_line(
        '203.0.113.77 - - [17/Dec/2026:03:00:45 +0000] "GET /p?id=1%27%20OR%201%3D1-- HTTP/1.1" 200 320 "-" "sqlmap/1.8"'
    )
    assert e.ip == "203.0.113.77" and e.status == 200 and e.path == "/p?id=1' OR 1=1--"
    assert e.timestamp == datetime(2026, 12, 17, 3, 0, 45)


def test_http_line_dash_size_and_bad_lines():
    e = parse_http_line('192.0.2.1 - - [17/Dec/2026:03:00:45 +0000] "HEAD / HTTP/1.1" 304 - "-" "curl/8"')
    assert e.size == 0
    assert parse_http_line("not an access log line") is None


def test_detect_log_type():
    assert detect_log_type(["Dec 17 03:12:45 h sshd[1]: Failed password for x from 1.2.3.4 port 1 ssh2"]) == "auth"
    assert detect_log_type(['1.2.3.4 - - [17/Dec/2026:03:00:45 +0000] "GET / HTTP/1.1" 200 1 "-" "x"']) == "http"
    with pytest.raises(ValueError):
        detect_log_type(["hello world"])
