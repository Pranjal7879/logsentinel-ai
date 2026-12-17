from datetime import datetime, timedelta

from logsentinel.detectors import (
    Thresholds,
    _max_in_window,
    detect_http_error_spike,
    detect_login_after_failures,
    detect_scanners,
    detect_ssh_brute_force,
    detect_user_enumeration,
    detect_web_attacks,
    run_detectors,
)
from logsentinel.models import AuthEvent, HttpEvent, Severity

T0 = datetime(2026, 12, 17, 3, 0, 0)
TH = Thresholds(brute_force_failures=10, enumeration_users=3, http_errors_per_ip=5)


def auth(action, ip, user="root", seconds=0):
    return AuthEvent(timestamp=T0 + timedelta(seconds=seconds), host="h", action=action, user=user, ip=ip,
                     method="password", raw=f"{action} {user} {ip}")


def req(path, ip="203.0.113.77", status=200, ua="Mozilla/5.0", seconds=0):
    return HttpEvent(timestamp=T0 + timedelta(seconds=seconds), ip=ip, method="GET", path=path, status=status,
                     size=1, referrer="-", user_agent=ua, raw=f"{ip} {path}")


def test_max_in_window():
    times = [T0 + timedelta(minutes=m) for m in (0, 1, 2, 10, 11)]
    assert _max_in_window(times, timedelta(minutes=5)) == 3
    assert _max_in_window([], timedelta(minutes=5)) == 0


def test_brute_force_needs_failures_inside_window():
    fast = [auth("failed", "203.0.113.1", seconds=i * 2) for i in range(12)]
    slow = [auth("failed", "203.0.113.2", seconds=i * 120) for i in range(12)]  # one every 2 minutes
    findings = detect_ssh_brute_force(fast + slow, TH)
    assert [f.source_ip for f in findings] == ["203.0.113.1"]
    assert findings[0].severity == Severity.medium
    assert findings[0].mitre_technique == "T1110.001"


def test_heavy_brute_force_is_high_severity():
    evs = [auth("failed", "203.0.113.1", seconds=i) for i in range(60)]
    assert detect_ssh_brute_force(evs, TH)[0].severity == Severity.high


def test_login_after_failures_is_critical():
    evs = [auth("failed", "203.0.113.1", seconds=i) for i in range(10)] + [auth("accepted", "203.0.113.1", seconds=20)]
    findings = detect_login_after_failures(evs, TH)
    assert len(findings) == 1
    assert findings[0].severity == Severity.critical
    assert findings[0].details["prior_failures"] == 10


def test_normal_login_is_not_flagged():
    evs = [auth("failed", "192.0.2.10"), auth("accepted", "192.0.2.10", seconds=5)]
    assert detect_login_after_failures(evs, TH) == []
    assert detect_ssh_brute_force(evs, TH) == []


def test_user_enumeration():
    evs = [auth("invalid_user", "198.51.100.23", user=u) for u in ("admin", "test", "oracle")]
    findings = detect_user_enumeration(evs, TH)
    assert findings and findings[0].details["usernames"] == ["admin", "oracle", "test"]


def test_web_attacks_by_type():
    evs = [
        req("/p?id=1 UNION SELECT user,pass FROM users", status=500),
        req("/dl?f=../../etc/passwd", status=403),
        req("/s?q=<script>alert(1)</script>"),
        req("/ping?h=1;cat /etc/shadow", status=500),
        req("/.env", status=404),
        req("/products?id=12"),  # benign
    ]
    detectors = {f.detector for f in detect_web_attacks(evs, TH)}
    assert detectors == {
        "web_sql_injection",
        "web_path_traversal",
        "web_xss",
        "web_command_injection",
        "web_sensitive_file_probe",
    }


def test_successful_attack_response_raises_severity():
    blocked = detect_web_attacks([req("/s?q=<script>x</script>", status=403)], TH)[0]
    served = detect_web_attacks([req("/s?q=<script>x</script>", status=200)], TH)[0]
    assert blocked.severity == Severity.medium
    assert served.severity == Severity.high


def test_scanner_and_error_spike():
    evs = [req(f"/dir{i}", status=404, ua="gobuster/3.6", seconds=i) for i in range(6)]
    assert detect_scanners(evs, TH)[0].details["tools"] == ["gobuster"]
    assert detect_http_error_spike(evs, TH)[0].count == 6
    assert detect_http_error_spike(evs[:4], TH) == []


def test_run_detectors_sorts_by_severity():
    evs = [auth("failed", "203.0.113.1", seconds=i) for i in range(10)] + [auth("accepted", "203.0.113.1", seconds=20)]
    findings = run_detectors(evs, "auth", TH)
    assert findings[0].severity == Severity.critical
    assert [f.severity.rank for f in findings] == sorted((f.severity.rank for f in findings), reverse=True)
