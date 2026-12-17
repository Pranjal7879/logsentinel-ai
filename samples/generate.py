"""Generate synthetic sample logs with a realistic attack story.

All IPs come from the RFC 5737 documentation ranges, so nothing here points at a
real host. Run: python samples/generate.py
"""

import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(7)
OUT = Path(__file__).parent
START = datetime(2026, 12, 17, 2, 0, 0)

ATTACKER = "203.0.113.45"      # brute forces SSH, then gets in
ENUMERATOR = "198.51.100.23"   # sprays usernames
WEB_ATTACKER = "203.0.113.77"  # scans, then SQLi / traversal / command injection
OFFICE = ["192.0.2.10", "192.0.2.11", "192.0.2.12"]


def ssh(ts, msg, pid):
    return f"{ts:%b %d %H:%M:%S} web-01 sshd[{pid}]: {msg}"


def auth_log():
    lines, t, pid = [], START, 4100
    for _ in range(25):  # normal admin logins
        t += timedelta(minutes=random.randint(5, 30))
        lines.append(ssh(t, f"Accepted publickey for deploy from {random.choice(OFFICE)} port "
                            f"{random.randint(40000, 65000)} ssh2", pid))
        pid += 1
    t = START + timedelta(hours=1)
    for name in ["admin", "test", "oracle", "postgres", "ubuntu", "guest", "ftpuser", "pi"]:
        t += timedelta(seconds=random.randint(2, 6))
        lines.append(ssh(t, f"Invalid user {name} from {ENUMERATOR} port {random.randint(40000, 65000)}", pid))
        pid += 1
    t = START + timedelta(hours=2)
    for _ in range(60):
        t += timedelta(seconds=random.randint(1, 4))
        lines.append(ssh(t, f"Failed password for root from {ATTACKER} port {random.randint(40000, 65000)} ssh2", pid))
        pid += 1
    t += timedelta(seconds=3)
    lines.append(ssh(t, f"Accepted password for root from {ATTACKER} port 51515 ssh2", pid))
    lines.append(f"{t:%b %d %H:%M:%S} web-01 CRON[999]: pam_unix(cron:session): session opened for user root")
    lines.sort(key=lambda ln: datetime.strptime(f"2026 {ln[:15]}", "%Y %b %d %H:%M:%S"))
    return lines


def http(ts, ip, method, path, status, size, ua):
    return f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"'


def access_log():
    lines, t = [], START
    browser = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/605.1.15"
    pages = ["/", "/products", "/products?id=12", "/about", "/static/app.js", "/login", "/cart"]
    for _ in range(150):
        t += timedelta(seconds=random.randint(5, 60))
        lines.append(http(t, random.choice(OFFICE), "GET", random.choice(pages), 200, random.randint(500, 9000), browser))
    t = START + timedelta(hours=1)
    for word in ["admin", "backup", "old", "test", "dev", "api/v0", "phpmyadmin", "wp-admin", "uploads", "tmp"] * 4:
        t += timedelta(seconds=1)
        lines.append(http(t, WEB_ATTACKER, "GET", f"/{word}", 404, 153, "gobuster/3.6"))
    for path in ["/.env", "/.git/config", "/wp-config.php"]:
        t += timedelta(seconds=1)
        lines.append(http(t, WEB_ATTACKER, "GET", path, 404, 153, "Mozilla/5.0"))
    payloads = [
        ("/products?id=12%27%20OR%201%3D1--", 200),
        ("/products?id=12%20UNION%20SELECT%20username,password%20FROM%20users", 500),
        ("/products?id=12%20AND%20SLEEP(5)", 200),
        ("/download?file=../../../../etc/passwd", 403),
        ("/search?q=%3Cscript%3Ealert(1)%3C/script%3E", 200),
        ("/ping?host=127.0.0.1;cat%20/etc/passwd", 500),
    ]
    for path, status in payloads:
        t += timedelta(seconds=random.randint(2, 8))
        lines.append(http(t, WEB_ATTACKER, "GET", path, status, 320, "sqlmap/1.8#stable (https://sqlmap.org)"))
    lines.sort(key=lambda ln: datetime.strptime(ln.split("[", 1)[1][:20], "%d/%b/%Y:%H:%M:%S"))
    return lines


if __name__ == "__main__":
    (OUT / "auth.log").write_text("\n".join(auth_log()) + "\n")
    (OUT / "access.log").write_text("\n".join(access_log()) + "\n")
    print("wrote samples/auth.log and samples/access.log")
