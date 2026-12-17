"""Turn detector findings into an incident report.

``ClaudeTriage`` asks Claude for an analyst-style report with structured output.
``RuleTriage`` builds a report from templates, offline, and is the fallback when
no credentials are configured.
"""

import json
import logging
from typing import List, Protocol

from logsentinel.models import Finding, IncidentReport, Severity

log = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are a senior SOC analyst writing an incident triage report for a defensive security team.
You receive findings produced by deterministic detection rules over server logs.
Rules:
- Base every statement on the findings given. Do not invent hosts, users, IPs or events.
- overall_severity is the highest severity a reasonable analyst would assign after weighing all findings together.
- attack_narrative explains how the findings relate (e.g. scanning, then brute force, then a successful login).
- recommended_actions are concrete defensive steps, most urgent first (containment, then investigation, then hardening).
- iocs lists attacker IPs and any other indicators present in the findings."""

REPORT_SCHEMA = {
    "type": "object",
    "properties": {
        "overall_severity": {"type": "string", "enum": [s.value for s in Severity]},
        "executive_summary": {"type": "string"},
        "attack_narrative": {"type": "string"},
        "recommended_actions": {"type": "array", "items": {"type": "string"}},
        "iocs": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["overall_severity", "executive_summary", "attack_narrative", "recommended_actions", "iocs"],
    "additionalProperties": False,
}


class TriageError(RuntimeError):
    pass


class Triage(Protocol):
    def report(self, findings: List[Finding], log_type: str) -> IncidentReport: ...


def _findings_payload(findings: List[Finding]) -> str:
    return json.dumps([f.model_dump(mode="json") for f in findings], indent=2)


class ClaudeTriage:
    # On a policy decline, the API re-runs the request on a fallback model chosen by refusal category.
    _BETAS = ["server-side-fallback-2026-07-01"]

    def __init__(self, model: str = "claude-opus-5-5", effort: str = "medium"):
        import anthropic  # lazy: the offline path and tests never need the SDK

        self._anthropic = anthropic
        # Credentials: ANTHROPIC_API_KEY, or a profile from `ant auth login`.
        self._client = anthropic.Anthropic()
        self._model = model
        self._effort = effort

    def report(self, findings: List[Finding], log_type: str) -> IncidentReport:
        a = self._anthropic
        prompt = f"Log type: {log_type}\n<findings>\n{_findings_payload(findings)}\n</findings>"
        try:
            response = self._client.beta.messages.create(
                model=self._model,
                max_tokens=16000,
                system=SYSTEM_PROMPT,
                messages=[{"role": "user", "content": prompt}],
                output_config={"effort": self._effort, "format": {"type": "json_schema", "schema": REPORT_SCHEMA}},
                betas=self._BETAS,
                fallbacks="default",
            )
        except a.RateLimitError as e:
            raise TriageError("rate limited by the Claude API") from e
        except a.APIStatusError as e:
            raise TriageError(f"Claude API error {e.status_code}") from e
        except a.APIConnectionError as e:
            raise TriageError("could not reach the Claude API") from e

        if response.stop_reason == "refusal":
            raise TriageError("the model declined to write this report")
        if response.stop_reason == "max_tokens":
            raise TriageError("the report was truncated")
        text = "".join(b.text for b in response.content if b.type == "text")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise TriageError("the model returned invalid JSON") from e
        return IncidentReport(**data, generated_by=response.model)


ACTIONS = {
    "login_after_failures": "Treat the host as compromised: disable the account, kill its sessions, rotate its "
    "credentials and keys, and image the host for forensics.",
    "ssh_brute_force": "Block the source IPs at the firewall and enable fail2ban or an equivalent rate limiter for sshd.",
    "user_enumeration": "Disable password authentication for SSH (keys only) and set PermitRootLogin no.",
    "web_sql_injection": "Review the targeted endpoints for unparameterised queries and check database logs "
    "for unexpected reads.",
    "web_command_injection": "Inspect the targeted endpoints for shell execution and check the host for new "
    "processes, cron jobs and outbound connections.",
    "web_path_traversal": "Validate file paths server-side and confirm no sensitive files were served (2xx responses).",
    "web_xss": "Ensure output encoding and a Content-Security-Policy on the targeted pages.",
    "web_sensitive_file_probe": "Confirm .env, .git and backup files are not web-accessible; rotate any exposed secrets.",
    "scanner_user_agent": "Rate-limit or block known scanner traffic at the WAF / reverse proxy.",
    "http_error_spike": "Add per-IP rate limiting for 4xx responses at the reverse proxy.",
}


class RuleTriage:
    def report(self, findings: List[Finding], log_type: str) -> IncidentReport:
        if not findings:
            return IncidentReport(
                overall_severity=Severity.low,
                executive_summary=f"No suspicious activity detected in the {log_type} log.",
                attack_narrative="No detector fired.",
                recommended_actions=[],
                iocs=[],
                generated_by="rules",
            )
        top = max(findings, key=lambda f: f.severity.rank)
        ips = sorted({f.source_ip for f in findings if f.source_ip})
        actions = list(dict.fromkeys(ACTIONS[f.detector] for f in findings if f.detector in ACTIONS))
        narrative = " ".join(
            f"{f.first_seen:%Y-%m-%d %H:%M} to {f.last_seen:%H:%M}: {f.title} ({f.count} events, {f.mitre_technique})."
            for f in sorted(findings, key=lambda f: f.first_seen)
        )
        return IncidentReport(
            overall_severity=top.severity,
            executive_summary=f"{len(findings)} findings from {len(ips)} source IPs; most severe: {top.title}.",
            attack_narrative=narrative,
            recommended_actions=actions,
            iocs=ips,
            generated_by="rules",
        )
