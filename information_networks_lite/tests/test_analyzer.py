"""tools/analyze.py: the LLM path is exercised with a fake LLM client (no network, no key)."""
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("analyze", Path(__file__).resolve().parent.parent / "tools" / "analyze.py")
analyze = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analyze)

SECRET = "eyJhbGciOi1234.eyJzdWIiOi5678.c2lnbmF0dXJl9012"  # JWT-shaped
REPORTS = {"bandit": {"results": [
    {"test_id": "B105", "test_name": "hardcoded_password_string", "issue_severity": "LOW",
     "issue_text": f"Possible hardcoded password: 'hunter2hunter2' token={SECRET}", "filename": "a.py",
     "line_number": 3, "issue_cwe": {"id": 259}, "code": "password='CODESNIPPET-SECRET'"},
    {"test_id": "B324", "test_name": "hashlib", "issue_severity": "HIGH", "issue_text": "Use of weak MD5 hash",
     "filename": "b.py", "line_number": 9, "issue_cwe": {"id": 327}}]}}


class FakeLLMClient:
    """Records requests; `behaviour(request)` returns the fake response or raises."""
    requests = []
    behaviour = None

    def __init__(self, **kwargs):
        self.messages = self

    def create(self, **request):
        FakeLLMClient.requests.append(request)
        return FakeLLMClient.behaviour(request)


def reply(results, stop_reason="end_turn", summary="Two issues."):
    text = json.dumps({"results": results, "overall_summary": summary})
    return types.SimpleNamespace(stop_reason=stop_reason, content=[types.SimpleNamespace(type="text", text=text)])


@pytest.fixture
def fake(monkeypatch):
    FakeLLMClient.requests = []
    monkeypatch.setitem(sys.modules, "anthropic", types.SimpleNamespace(Anthropic=FakeLLMClient))
    monkeypatch.setattr(analyze, "API_KEY", "test-key")
    monkeypatch.setattr(analyze, "MODEL", "claude-sonnet-5-5")
    return FakeLLMClient


def ok_reply(request):
    n = len(json.loads(request["messages"][0]["content"].split("\n", 1)[1]))
    return reply([{"index": i, "explanation": f"LLM says {i}", "severity": "medium",
                   "likely_false_positive": i == 0, "remediation": "fix it"} for i in range(n)])


def test_llm_path_used_and_nothing_secret_is_sent(fake):
    fake.behaviour = ok_reply
    engine, results, summary = analyze.analyze(REPORTS)
    assert engine == "claude-sonnet-5-5"
    assert {r["explanation"] for r in results} == {"LLM says 0", "LLM says 1"}
    assert all(r["ai_severity"] == "medium" for r in results)
    sent = json.dumps(fake.requests)
    for leaked in (SECRET, "hunter2hunter2", "CODESNIPPET-SECRET", "password='"):
        assert leaked not in sent, leaked
    assert fake.requests[0]["model"] == "claude-sonnet-5-5"


@pytest.mark.parametrize("failure", ["raises", "refusal", "truncated", "garbage"])
def test_any_llm_failure_falls_back_to_offline(fake, failure):
    def behaviour(request):
        if failure == "raises":
            raise RuntimeError("boom")
        if failure == "garbage":
            return types.SimpleNamespace(stop_reason="end_turn", content=[types.SimpleNamespace(type="text", text="not json")])
        return reply([], stop_reason="refusal" if failure == "refusal" else "max_tokens")
    fake.behaviour = behaviour
    engine, results, _ = analyze.analyze(REPORTS)
    assert engine == analyze.OFFLINE_ENGINE and len(results) == 2
    assert all(r["explanation"] for r in results)


def test_findings_the_model_skips_get_offline_explanations(fake):
    fake.behaviour = lambda request: reply([{"index": 1, "explanation": "LLM", "severity": "high",
                                             "likely_false_positive": False, "remediation": "x"}])
    engine, results, _ = analyze.analyze(REPORTS)
    assert engine == "claude-sonnet-5-5" and len(results) == 2
    assert sum(r["explanation"] == "LLM" for r in results) == 1
    assert all(r["explanation"] for r in results)


def test_no_key_means_no_network(monkeypatch):
    monkeypatch.setattr(analyze, "API_KEY", "")
    monkeypatch.setitem(sys.modules, "anthropic", None)  # importing it would fail loudly
    engine, results, _ = analyze.analyze(REPORTS)
    assert engine == analyze.OFFLINE_ENGINE and len(results) == 2


def test_offline_flag_never_calls_llm(fake):
    fake.behaviour = ok_reply
    analyze.analyze(REPORTS, use_llm=False)
    assert fake.requests == []


def test_markdown_report_contains_no_secrets(fake):
    _, results, summary = analyze.analyze(REPORTS, use_llm=False)
    md = analyze.to_markdown(analyze.OFFLINE_ENGINE, results, summary)
    assert SECRET not in md and "hunter2hunter2" not in md and "[HIGH]" in md
