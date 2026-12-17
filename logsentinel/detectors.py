"""Deterministic detection rules.

Rules do the detecting; the LLM only explains and prioritises what they found.
That keeps detection reproducible and testable, and stops the model from
inventing incidents.
"""

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Dict, List, Sequence

from logsentinel.models import AuthEvent, Finding, HttpEvent, Severity


@dataclass(frozen=True)
class Thresholds:
    brute_force_failures: int = 10
    brute_force_window: timedelta = timedelta(minutes=5)
    enumeration_users: int = 5
    http_errors_per_ip: int = 30
    evidence_lines: int = 3


def _max_in_window(times: Sequence[datetime], window: timedelta) -> int:
    """Largest number of timestamps inside any sliding window of length ``window``."""
    times = sorted(times)
    best, start = 0, 0
    for end, t in enumerate(times):
        while t - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def _by_ip(events):
    groups: Dict[str, list] = defaultdict(list)
    for e in events:
        groups[e.ip].append(e)
    return groups


# --------------------------------------------------------------------------- auth


def detect_ssh_brute_force(events: List[AuthEvent], th: Thresholds) -> List[Finding]:
    findings = []
    failures = [e for e in events if e.action in ("failed", "invalid_user")]
    for ip, evs in _by_ip(failures).items():
        peak = _max_in_window([e.timestamp for e in evs], th.brute_force_window)
        if peak < th.brute_force_failures:
            continue
        users = sorted({e.user for e in evs})
        severity = Severity.high if peak >= th.brute_force_failures * 5 else Severity.medium
        findings.append(
            Finding(
                detector="ssh_brute_force",
                title=f"SSH brute force from {ip}",
                severity=severity,
                source_ip=ip,
                mitre_technique="T1110.001",
                first_seen=min(e.timestamp for e in evs),
                last_seen=max(e.timestamp for e in evs),
                count=len(evs),
                details={"peak_failures_in_window": peak, "window_minutes": th.brute_force_window.seconds // 60,
                         "targeted_users": users[:20]},
                evidence=[e.raw for e in evs[: th.evidence_lines]],
            )
        )
    return findings


def detect_login_after_failures(events: List[AuthEvent], th: Thresholds) -> List[Finding]:
    """A successful login from an IP that first failed many times: likely a guessed password."""
    findings = []
    for ip, evs in _by_ip(events).items():
        evs = sorted(evs, key=lambda e: e.timestamp)
        failed = 0
        for e in evs:
            if e.action in ("failed", "invalid_user"):
                failed += 1
            elif e.action == "accepted" and failed >= th.brute_force_failures:
                findings.append(
                    Finding(
                        detector="login_after_failures",
                        title=f"Successful login as '{e.user}' from {ip} after {failed} failures",
                        severity=Severity.critical,
                        source_ip=ip,
                        mitre_technique="T1078",
                        first_seen=evs[0].timestamp,
                        last_seen=e.timestamp,
                        count=failed + 1,
                        details={"user": e.user, "method": e.method, "prior_failures": failed},
                        evidence=[e.raw],
                    )
                )
                break
    return findings


def detect_user_enumeration(events: List[AuthEvent], th: Thresholds) -> List[Finding]:
    findings = []
    invalid = [e for e in events if e.action == "invalid_user"]
    for ip, evs in _by_ip(invalid).items():
        users = sorted({e.user for e in evs})
        if len(users) < th.enumeration_users:
            continue
        findings.append(
            Finding(
                detector="user_enumeration",
                title=f"Username enumeration from {ip} ({len(users)} invalid users)",
                severity=Severity.medium,
                source_ip=ip,
                mitre_technique="T1087",
                first_seen=min(e.timestamp for e in evs),
                last_seen=max(e.timestamp for e in evs),
                count=len(evs),
                details={"usernames": users[:25]},
                evidence=[e.raw for e in evs[: th.evidence_lines]],
            )
        )
    return findings


# --------------------------------------------------------------------------- http

WEB_ATTACK_PATTERNS = {
    "sql_injection": (
        re.compile(r"(\bunion\b.+\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|sleep\(\d+\)|benchmark\(|"
                   r"information_schema|'\s*--|;\s*drop\s+table)", re.I),
        "T1190",
        Severity.high,
    ),
    "xss": (re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+=)", re.I), "T1189", Severity.medium),
    "path_traversal": (re.compile(r"(\.\./|\.\.\\|/etc/passwd|/proc/self/environ|win\.ini)", re.I), "T1083",
                       Severity.high),
    "command_injection": (re.compile(r"(;|\||`|\$\()\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh)\b", re.I), "T1059",
                          Severity.critical),
    "sensitive_file_probe": (
        re.compile(r"/(\.env|\.git/|wp-config\.php|config\.php\.bak|\.aws/credentials|id_rsa|phpinfo\.php)", re.I),
        "T1552.001",
        Severity.medium,
    ),
}

ATTACK_NAMES = {
    "sql_injection": "SQL injection",
    "xss": "XSS",
    "path_traversal": "Path traversal",
    "command_injection": "Command injection",
    "sensitive_file_probe": "Sensitive file probe",
}

SCANNER_AGENTS = re.compile(r"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei|acunetix|hydra)", re.I)


def detect_web_attacks(events: List[HttpEvent], th: Thresholds) -> List[Finding]:
    hits: Dict[tuple, List[HttpEvent]] = defaultdict(list)
    for e in events:
        target = f"{e.path} {e.user_agent}"
        for name, (pattern, _, _) in WEB_ATTACK_PATTERNS.items():
            if pattern.search(target):
                hits[(name, e.ip)].append(e)

    findings = []
    for (name, ip), evs in hits.items():
        _, technique, severity = WEB_ATTACK_PATTERNS[name]
        succeeded = [e for e in evs if 200 <= e.status < 300]
        if succeeded and severity.rank < Severity.critical.rank:
            # A 2xx answer to an attack payload deserves a closer look.
            severity = Severity(["low", "medium", "high", "critical"][severity.rank + 1])
        findings.append(
            Finding(
                detector=f"web_{name}",
                title=f"{ATTACK_NAMES[name]} attempts from {ip}",
                severity=severity,
                source_ip=ip,
                mitre_technique=technique,
                first_seen=min(e.timestamp for e in evs),
                last_seen=max(e.timestamp for e in evs),
                count=len(evs),
                details={"successful_responses": len(succeeded), "sample_paths": [e.path for e in evs[:5]]},
                evidence=[e.raw for e in evs[: th.evidence_lines]],
            )
        )
    return findings


def detect_scanners(events: List[HttpEvent], th: Thresholds) -> List[Finding]:
    findings = []
    for ip, evs in _by_ip(e for e in events if SCANNER_AGENTS.search(e.user_agent)).items():
        tools = sorted({SCANNER_AGENTS.search(e.user_agent).group(1).lower() for e in evs})
        findings.append(
            Finding(
                detector="scanner_user_agent",
                title=f"Vulnerability scanner ({', '.join(tools)}) from {ip}",
                severity=Severity.low,
                source_ip=ip,
                mitre_technique="T1595.002",
                first_seen=min(e.timestamp for e in evs),
                last_seen=max(e.timestamp for e in evs),
                count=len(evs),
                details={"tools": tools},
                evidence=[e.raw for e in evs[: th.evidence_lines]],
            )
        )
    return findings


def detect_http_error_spike(events: List[HttpEvent], th: Thresholds) -> List[Finding]:
    """Many 4xx from one IP usually means directory brute forcing or fuzzing."""
    findings = []
    for ip, evs in _by_ip(e for e in events if 400 <= e.status < 500).items():
        if len(evs) < th.http_errors_per_ip:
            continue
        findings.append(
            Finding(
                detector="http_error_spike",
                title=f"{len(evs)} client errors from {ip} (content discovery / fuzzing)",
                severity=Severity.low,
                source_ip=ip,
                mitre_technique="T1595.003",
                first_seen=min(e.timestamp for e in evs),
                last_seen=max(e.timestamp for e in evs),
                count=len(evs),
                details={"status_codes": sorted({e.status for e in evs})},
                evidence=[e.raw for e in evs[: th.evidence_lines]],
            )
        )
    return findings


AUTH_DETECTORS = (detect_ssh_brute_force, detect_login_after_failures, detect_user_enumeration)
HTTP_DETECTORS = (detect_web_attacks, detect_scanners, detect_http_error_spike)


def run_detectors(events: list, log_type: str, th: Thresholds = Thresholds()) -> List[Finding]:
    detectors = AUTH_DETECTORS if log_type == "auth" else HTTP_DETECTORS
    findings = [f for d in detectors for f in d(events, th)]
    return sorted(findings, key=lambda f: (-f.severity.rank, -f.count))
