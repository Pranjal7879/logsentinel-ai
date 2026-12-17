# LogSentinel AI

[![CI](https://github.com/Pranjal7879/logsentinel-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/Pranjal7879/logsentinel-ai/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Security](https://img.shields.io/badge/security-blue%20team-0A66C2)
![Claude](https://img.shields.io/badge/LLM-Claude-191919?logo=anthropic)

AI-assisted security log analysis for defenders. LogSentinel reads SSH auth logs and nginx/Apache access logs, detects attacks with deterministic rules mapped to **MITRE ATT&CK**, then uses Claude to write an analyst-style incident report: severity, what happened, indicators of compromise and prioritised response steps.

Works as a **CLI** (cron jobs, CI alerting), an **HTTP API** (upload a log, get a report) or a **Docker** container.

## Why rules + LLM

Detection stays **deterministic**: regex and sliding-window rules that are fast, testable and never invent an incident. The LLM only does what it is good at: correlating findings into a narrative, prioritising them and writing clear response steps. If the LLM is unavailable, the tool falls back to a template report, so you never lose the findings.

```text
 auth.log / access.log
        │
        ▼
 parsers.py ── typed events (AuthEvent, HttpEvent); bad lines skipped
        │
        ▼
 detectors.py ── rules ──► Findings (severity, MITRE id, evidence lines)
        │
        ▼
 triage.py ── ClaudeTriage (structured JSON report)  ──fallback──►  RuleTriage
        │
        ▼
 Markdown / JSON report  ·  exit code for alerting  ·  HTTP response
```

## Detections

| Detector | Log | What it catches | MITRE ATT&CK |
|---|---|---|---|
| `ssh_brute_force` | auth | ≥ N failed logins from one IP inside a sliding window | T1110.001 Password Guessing |
| `login_after_failures` | auth | Successful login from an IP after many failures (likely compromise) | T1078 Valid Accounts |
| `user_enumeration` | auth | Many distinct invalid usernames from one IP | T1087 Account Discovery |
| `web_sql_injection` | http | `UNION SELECT`, `OR 1=1`, `SLEEP()`, `information_schema` … | T1190 Exploit Public-Facing App |
| `web_command_injection` | http | `;cat`, `\|id`, `$(whoami)` … | T1059 Command Interpreter |
| `web_path_traversal` | http | `../`, `/etc/passwd`, `win.ini` … | T1083 File and Directory Discovery |
| `web_xss` | http | `<script`, `onerror=`, `javascript:` … | T1189 Drive-by Compromise |
| `web_sensitive_file_probe` | http | `/.env`, `/.git/`, `wp-config.php`, `id_rsa` … | T1552.001 Credentials in Files |
| `scanner_user_agent` | http | sqlmap, nikto, nmap, gobuster, nuclei … | T1595.002 Vulnerability Scanning |
| `http_error_spike` | http | Many 4xx from one IP (directory brute forcing) | T1595.003 Wordlist Scanning |

An attack payload that got a **2xx** response is bumped one severity level, because it may have worked.

## Quick start

```bash
git clone https://github.com/Pranjal7879/logsentinel-ai.git
cd logsentinel-ai
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Offline, no API key needed
python -m logsentinel analyze samples/auth.log --no-llm
python -m logsentinel analyze samples/access.log --no-llm
```

For Claude-written reports, run `ant auth login` (browser sign-in to a Claude Console account) or set `ANTHROPIC_API_KEY`, then drop `--no-llm`:

```bash
python -m logsentinel analyze /var/log/auth.log
```

### Sample output (offline mode, `samples/auth.log`)

```text
## Overall severity: 🔴 CRITICAL

3 findings from 2 source IPs; most severe: Successful login as 'root' from 203.0.113.45 after 60 failures.

| Severity    | Finding                                                         | MITRE     | Events |
|-------------|-----------------------------------------------------------------|-----------|--------|
| 🔴 critical | Successful login as 'root' from 203.0.113.45 after 60 failures  | T1078     | 61     |
| 🟠 high     | SSH brute force from 203.0.113.45                               | T1110.001 | 60     |
| 🟡 medium   | Username enumeration from 198.51.100.23 (8 invalid users)       | T1087     | 8      |
```

## CLI

```text
python -m logsentinel analyze LOGFILE [options]

  LOGFILE                     path, or '-' for stdin
  --type auto|auth|http       log format (default: auto-detect)
  --format markdown|json      output format
  --no-llm                    offline rule-based report
  --model MODEL               Claude model (default claude-opus-5-5)
  --effort low..max           reasoning effort for the report (default medium)
  --year YEAR                 year for syslog timestamps, which omit it
  --brute-force-threshold N   failures in 5 minutes that count as brute force (default 10)
  --fail-on SEVERITY          exit code 2 when overall severity >= SEVERITY
```

`--fail-on` makes it easy to alert from cron or CI:

```bash
python -m logsentinel analyze /var/log/auth.log --fail-on high || notify-oncall
```

## HTTP API

```bash
docker compose up --build        # or: uvicorn logsentinel.api:app --reload
curl -F file=@samples/access.log localhost:8000/analyze
```

Interactive docs at http://localhost:8000/docs. Uploads are capped (`LOGSENTINEL_MAX_UPLOAD_MB`, default 20). If the Claude call fails, the API still returns the findings with a rule-based report.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `LOGSENTINEL_TRIAGE` | `claude` | `claude` or `rules` (API only) |
| `LOGSENTINEL_MODEL` | `claude-opus-5-5` | Claude model id |
| `LOGSENTINEL_MAX_UPLOAD_MB` | `20` | API upload limit |

## Development

```bash
pip install -r requirements-dev.txt
ruff check .
pytest -q
python samples/generate.py   # regenerate the synthetic sample logs
```

Sample logs are synthetic and use only RFC 5737 documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

## Roadmap

- Windows Event Log (4625 / 4624) and journald JSON input
- GeoIP and threat-intel enrichment for IOCs
- Streaming mode (`tail -f`) with Slack / webhook alerts
- Sigma rule import

## License

MIT
