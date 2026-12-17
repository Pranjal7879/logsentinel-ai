import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from logsentinel import api
from logsentinel.analyzer import analyze, to_markdown
from logsentinel.cli import main
from logsentinel.models import Severity
from logsentinel.triage import RuleTriage, TriageError

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def read(name):
    return (SAMPLES / name).read_text().splitlines()


def test_sample_auth_log_end_to_end():
    result = analyze(read("auth.log"), triage=RuleTriage(), year=2026)
    assert result.log_type == "auth"
    assert result.report.overall_severity == Severity.critical
    assert "203.0.113.45" in result.report.iocs
    assert {f.detector for f in result.findings} >= {"ssh_brute_force", "login_after_failures", "user_enumeration"}


def test_sample_access_log_end_to_end():
    result = analyze(read("access.log"), triage=RuleTriage())
    assert result.log_type == "http"
    assert result.report.iocs == ["203.0.113.77"]
    assert all(f.source_ip == "203.0.113.77" for f in result.findings)  # office traffic stays clean


def test_clean_log_reports_nothing():
    line = '192.0.2.10 - - [17/Dec/2026:03:00:45 +0000] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0"'
    result = analyze([line] * 20, triage=RuleTriage())
    assert result.findings == [] and result.report.overall_severity == Severity.low


def test_markdown_render():
    md = to_markdown(analyze(read("auth.log"), triage=RuleTriage(), year=2026))
    assert "Overall severity" in md and "| Severity |" in md


def test_cli_json_and_fail_on(capsys):
    code = main(["analyze", str(SAMPLES / "auth.log"), "--no-llm", "--format", "json", "--fail-on", "high"])
    assert code == 2
    assert json.loads(capsys.readouterr().out)["report"]["overall_severity"] == "critical"


def test_cli_missing_file(capsys):
    assert main(["analyze", "/nonexistent.log", "--no-llm"]) == 1


class FailingTriage:
    def report(self, findings, log_type):
        raise TriageError("down")


@pytest.fixture
def client():
    yield TestClient(api.app)
    api.app.dependency_overrides.clear()


def test_api_analyze_upload(client):
    api.app.dependency_overrides[api.get_triage] = RuleTriage
    r = client.post("/analyze", files={"file": ("access.log", (SAMPLES / "access.log").read_bytes())})
    assert r.status_code == 200
    assert r.json()["report"]["generated_by"] == "rules"


def test_api_falls_back_when_llm_fails(client):
    api.app.dependency_overrides[api.get_triage] = FailingTriage
    r = client.post("/analyze", files={"file": ("auth.log", (SAMPLES / "auth.log").read_bytes())})
    assert r.status_code == 200
    assert r.json()["report"]["generated_by"] == "rules"


def test_api_rejects_unknown_format(client):
    api.app.dependency_overrides[api.get_triage] = RuleTriage
    r = client.post("/analyze", files={"file": ("x.log", b"hello\nworld\n")})
    assert r.status_code == 422
