import pytest

from agent_soc.engine import analyze
from agent_soc.policy import Policy
from agent_soc.redact import redact_url
from agent_soc.report import build_report, report_to_json, report_to_markdown


@pytest.mark.parametrize(("url", "forbidden"), [
    ("https://user:SyntheticOnly42@/docs?q=PrivateQuery#PrivateFragment",
     ["SyntheticOnly42", "PrivateQuery", "PrivateFragment"]),
    ("//user:SyntheticOnly42@example.org/docs?q=PrivateQuery",
     ["SyntheticOnly42", "PrivateQuery"]),
    ("https://example.org/" + "p/" * 22 + "ghp_" + "A" * 36, ["ghp_", "AAAAA"]),
    ("https://example.org/password=SyntheticOnly42", ["SyntheticOnly42"]),
])
def test_webfetch_masks_before_truncation(make_transcript, url, forbidden):
    path = make_transcript([{"tool": "WebFetch", "input": {"url": url}}])
    sessions, findings, _ = analyze([path], Policy())
    assert any(f.rule == "OUTBOUND_NETWORK" for f in findings)
    report = build_report(sessions, findings)
    for rendered in (report_to_json(report), report_to_markdown(report)):
        for fragment in forbidden:
            assert fragment not in rendered


def test_ipv6_authority_retains_brackets():
    assert redact_url("https://user:pass@[::1]:8443/a?q=x") == "https://[::1]:8443/a?[redacted]"
