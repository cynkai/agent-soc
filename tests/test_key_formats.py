"""Keys that their own start gives away: in a field, in a sentence, and next to other letters."""

import json
import random
import re
import string
import time

import pytest

from agent_soc.engine import analyze
from agent_soc.html_report import report_to_html
from agent_soc.key_formats import (
    KEY_FORMATS,
    REVOCATION_URLS,
    SERVICE_LABELS,
    service_label,
)
from agent_soc.models import Session, Severity, ToolCall, agent_label
from agent_soc.policy import Policy
from agent_soc.redact import find_secrets, redact_text, redact_url
from agent_soc.report import (
    build_report,
    report_to_json,
    report_to_junit,
    report_to_markdown,
    report_to_sarif,
)
from agent_soc.rules import run_rules

# The keys are made here, so that no file of the repository holds one. "<x52>" stands for 52
# random letters and digits, and the other letters for a part of them.
_CHARACTERS = {
    "x": string.ascii_letters + string.digits,
    "h": "0123456789abcdef",
    "d": string.digits,
    "U": string.ascii_uppercase + string.digits,
    "b": "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
}
_EXAMPLES = """
anthropic_api_key    sk-ant-api03-<x95>
openrouter_api_key   sk-or-v1-<h64>
langfuse_secret_key  sk-lf-<h8>-<h4>-<h4>-<h4>-<h12>
openai_api_key       sk-proj-<x120> sk-<x48>
google_api_key       AIza<x35> AQ.Ab8<x47>
groq_api_key         gsk_<x52>
xai_api_key          xai-<x80>
huggingface_token    hf_<x34> api_org_<x34>
replicate_api_token  r8_<x37>
perplexity_api_key   pplx-<x48>
cerebras_api_key     csk-<x48>
together_api_key     tgp_v1_<x43>
fireworks_api_key    fw_3Z<x22>
nvidia_api_key       nvapi-<x64>
aws_bedrock_api_key  ABSK<x128> bedrock-api-key-<x200>
opencode_api_key     oc_sk_<h12>_<x32>
vercel_token         vck_<x56> vcp_<x56> vca_<x56> vcr_<x56> vci_<x56>
elevenlabs_api_key   sk_<h48>
llamacloud_api_key   llx-<x48>
runpod_api_key       rpa_<U43><x3>
wandb_api_key        wandb_v1_<x77>
jina_api_key         jina_<x60>
pinecone_api_key     pcsk_<x6>_<x63>
tavily_api_key       tvly-<x32> tvly-dev-<x32>
firecrawl_api_key    fc-<h32>
brave_api_key        BSA7a<x26>
apify_api_token      apify_api_<x36>
e2b_api_key          e2b_<h40>
daytona_api_key      dtn_<h64>
langsmith_api_key    lsv2_pt_<h32>_<h10>
github_token         ghp_<x36> gho_<x36> ghu_<x36> ghs_<x36> ghr_<x76> github_pat_<x22>_<x59>
github_token         ghs_1234567_eyJ<x33>.eyJ<x300>.<x86>
gitlab_token         glpat-<x20> glpat-<x40>.01.<h9> gldt-<x20> glrt-t1_<x27> glptt-<h40>
gitlab_token         glcbt-64_<x20> gloas-<x64> glsoat-<x20> glagent-<x50> glft-<x20>
gitlab_token         glimt-<x25> glffct-<x20>
sourcegraph_token    sgp_<h16>_<h40> sgp_<h40>
circleci_token       CCIPAT_<x22>_<h40>
buildkite_token      bkua_<h40>
npm_token            npm_<x36>
pypi_token           pypi-AgEIcHlwaS5vcmc<x140>
rubygems_token       rubygems_<h48>
docker_token         dckr_pat_<x27> dckr_oat_<x32>
postman_api_key      PMAK-<h24>-<h34>
atlassian_token      ATATT3xFfGF0<x170>=1A2B3C4D ATCTT3xFfG<x170>=1A2B3C4D
linear_api_key       lin_api_<x40>
notion_token         ntn_<d11><x35>
figma_token          figd_<x40> figp_<x44>
aws_access_key       AKIA<U16> ASIA<U16>
cloudflare_token     cfut_<x40><h8> cfat_<x40><h8>
digitalocean_token   dop_v1_<h64> doo_v1_<h64> dor_v1_<h64>
databricks_token     dapi<h32>
supabase_token       sbp_<h40> sbp_oauth_<h40>
supabase_secret_key  sb_secret_<x22>_<x8>
neon_api_key         napi_<x64>
planetscale_token    pscale_tkn_<x43> pscale_pw_<x43> pscale_oauth_<x43>
flyio_token          fo1_<x43> fm2_<x160> fm1a_<x160> fm1r_<x160>
render_api_key       rnd_<x28>
heroku_api_key       HRKU-AA<x58>
pulumi_token         pul-<h40>
sendgrid_api_key     SG.<x22>.<x43>
brevo_api_key        xkeysib-<h64>-<x16>
resend_api_key       re_<b8>_<b24>
stripe_live_key      sk_live_<x24> rk_live_<x99>
shopify_token        shpat_<h32> shpca_<h32> shppa_<h32> shpss_<h32>
square_token         sq0atp-<x22>
google_oauth_token   ya29.a0<x160>
google_oauth_secret  GOCSPX-<x28>
vault_token          hvs.<x95> hvb.<x150>
doppler_token        dp.pt.<x43>
onepassword_token    ops_eyJ<x300>
age_secret_key       AGE-SECRET-KEY-1<U58>
grafana_token        glsa_<x32>_<h8> glc_eyJ<x100>
sentry_token         sntryu_<h64> sntrys_eyJ<x120>_<x43>
posthog_api_key      phx_<x46>
newrelic_api_key     NRAK-<U27>
tailscale_key        tskey-auth-k<x11>CNTRL-<x32> tskey-k<x11>CNTRL-<x32>
jwt                  eyJ<x33>.eyJ<x60>.<x43>
slack_token          xoxb-<d12>-<d13>-<x24> xoxa-<x24> xoxp-<x24> xoxr-<x24> xoxs-<x24>
slack_token          xapp-1-A0<U9>-<d13>-<h64> xoxc-<d12>-<d12>-<d13>-<h64> xoxd-<x60>%2B<x60>
slack_token          xoxe-1-<U146> xoxe.xoxp-1-<U163> xoxe.xoxb-1-<U163>
slack_webhook        hooks.slack.com/services/T<U10>/B<U10>/<x24>
discord_webhook      discord.com/api/webhooks/<d18>/<x68> discordapp.com/api/v10/webhooks/<d18>/<x68>
telegram_bot_token   <d10>:AA<x33> <d8>:AA<x33>
terraform_token      <x14>.atlasv1.<x67>
azure_client_secret  <x3>8Q~<x34>
"""
EXAMPLES = [
    (name, example)
    for name, *examples in map(str.split, _EXAMPLES.strip().splitlines())
    for example in examples
]


def make(example: str, seed: int = 1) -> str:
    choices = random.Random(f"{example} {seed}").choices
    return re.sub(
        r"<(\w)(\d+)>", lambda m: "".join(choices(_CHARACTERS[m[1]], k=int(m[2]))), example
    )


def shows(text: str, key: str) -> bool:
    """Tell whether a text shows a part of a key."""
    return any(key[i : i + 12] in text for i in range(len(key) - 11))


def test_every_start_has_an_example():
    examples = {name: "" for name, _ in EXAMPLES}
    for name, example in EXAMPLES:
        examples[name] += f" {example}"
    for key_format in KEY_FORMATS:
        for mark in key_format.marks:
            assert mark in examples[key_format.name]


@pytest.mark.parametrize(("name", "example"), EXAMPLES)
def test_a_key_is_found_and_masked(name, example):
    for seed, text in enumerate((
        "%s",
        "The key is %s.",
        "SOME_NAME=%s\nOTHER_NAME=1",
        '{"value": "%s"}',
        '"first\\n%s\\nlast"',
        "키는 %s입니다",
        "密钥是%s。",
    )):
        key = make(example, seed)
        text = text % key
        match, = find_secrets(text)
        assert (match.name, match.severity) == (name, Severity.HIGH)
        # Some keys can hold a dot, so the one that ends the sentence can be part of the match.
        assert text[match.start : match.end].rstrip(".") == key
        shown = redact_text(text, 2000)
        assert f"[REDACTED:{name}]" in shown or "[REDACTED:credential]" in shown
        assert not shows(shown, key)


def test_random_keys_are_not_taken_for_samples():
    missed = [
        example
        for name, example in EXAMPLES
        for seed in range(40)
        if not find_secrets(f"see {make(example, seed)} here")
    ]
    assert not missed


@pytest.mark.parametrize("sample", [
    "hf_" + "x" * 34,
    "npm_" + string.ascii_lowercase + string.digits,
    "glpat-" + "0" * 20,
    "gsk_" + "A" * 52,
    "gsk_" + "abc123" * 9,
    "AQ.Your_API_Key_From_Google_AI_Studio_Goes_Here",
    "dop_v1_" + "0123456789abcdef" * 4,
    "AIzaSyExampleExampleExampleExampleExamp",
    "https://hooks.slack.com/services/T00000000/B00000000/" + "X" * 24,
    "sk-or-v1-" + "0" * 64,
    "phx_live_view_components_and_layouts_test_helper",
])
def test_a_sample_is_masked_but_not_reported(sample):
    text = f"Set it to {sample} first"
    assert not find_secrets(text)
    assert not shows(redact_text(text), sample.removeprefix("https://hooks.slack.com/"))


@pytest.mark.parametrize("text", [
    "npm_config_registry=https://registry.npmjs.org npm_lifecycle_event npm_package_json",
    "from huggingface_hub import hf_hub_download, hf_hub_url",
    "void fw_iso_context_queue_flush(struct fw_iso_context *ctx)",
    "napi_status napi_get_value_string_utf8(napi_env env, napi_value value)",
    "re_compile_internal_with_unicode_property",
    "xai-org/grok-1, xai-sdk-python and csk-learn",
    "the fc-cache-and-fc-match-commands-of-fontconfig",
    "sb_secret_key_base_for_the_test_database_and_the_worker",
    "rnd_seed_for_the_training_and_the_validation_split",
    "SG.com.example.packages.of.the.company",
    "BSA_FLAGS_FOR_THE_COMPILER_AND_THE_LINKER",
    "jina_embeddings_v3 and vcr_cassettes_for_the_recorded_requests",
    "12345678:AArch64",
    "sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    # A checksum is longer than the key that starts like it.
    "sha256=r8_DrqAfn6QLwQnmXEggveiSU-UaIL2p2nuPINelfFc",
    "discord.com/api/webhooks/{webhook.id}/{webhook.token}",
])
def test_names_and_checksums_are_no_keys(text):
    assert not find_secrets(text)
    assert redact_text(text) == text


def test_the_address_of_the_telegram_api_holds_the_token():
    token = make("<d10>:AA<x33>")
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    match, = find_secrets(f"curl {url}")
    assert match.name == "telegram_bot_token"
    assert not shows(redact_text(f"curl {url}"), token)
    assert not shows(redact_url(url), token)


@pytest.mark.parametrize("example", [
    "https://hooks.slack.com/services/T<U10>/B<U10>/<x24>",
    "https://ptb.discord.com/api/webhooks/<d18>/<x68>?wait=true",
    "https://git.example/api/v4/projects/group%2Fproject/with/a/long/path/glpat-<x20>",
])
def test_a_key_is_masked_before_an_address_is_shortened(example):
    url = make(example)
    token = url.split("?")[0].split("/")[-1]
    assert not shows(redact_url(url), token)
    assert not shows(redact_text(f"curl -d @- {url}"), token)


def test_a_key_of_openrouter_has_its_own_name():
    match, = find_secrets(make("sk-or-v1-<h64>"))
    assert match.name == "openrouter_api_key"


@pytest.mark.parametrize("example", ["gsk_<x52>", "AQ.Ab8<x47>", "glpat-<x20>", "sk-proj-<x60>입니다"])
def test_a_key_alone_in_an_output_or_a_command_is_reported(make_transcript, example):
    printed, typed = make(example, 1), make(example, 2)
    path = make_transcript([
        {"tool": "Bash", "input": {"command": "pass show ai"}, "result": f"{printed}\n"},
        {"tool": "Bash", "input": {"command": f"./login {typed}"}, "result": "ok"},
    ])
    sessions, findings, _ = analyze([path], Policy())
    found = {finding.rule: finding.severity for finding in findings}
    assert found["SECRET_IN_TOOL_OUTPUT"] == Severity.HIGH
    assert found["SECRET_IN_COMMAND"] == Severity.HIGH
    report = build_report(sessions, findings)
    for text in (report_to_json(report), report_to_markdown(report)):
        assert not shows(text, printed) and not shows(text, typed)


@pytest.mark.parametrize("unit", [
    "eyJ-", "eyJaaaaaaaaaa-", "ghs_1_eyJaaaaaaaaaa-", "glpat-", "BSA-", "fw_a-", "tskey-a-",
    "SG.aaaaaaaaaaaaaaaaaaaa.", "12345678:AA", "8Q~", "aaaaaaaaaaaaaa.atlasv1.", "sk-",
])
def test_long_texts_take_linear_time(unit):
    text = unit * 50_000
    start = time.perf_counter()
    find_secrets(text)
    assert time.perf_counter() - start < 10


def test_every_service_has_a_revocation_page():
    names = {key_format.name for key_format in KEY_FORMATS}
    assert set(REVOCATION_URLS) == names
    assert {service_label(name) for name in REVOCATION_URLS} == set(SERVICE_LABELS.values())
    assert all(url.startswith("https://") and " " not in url for url in REVOCATION_URLS.values())


@pytest.mark.parametrize(
    ("name", "example"),
    sorted({name: example for name, example in EXAMPLES}.items()),
)
def test_a_known_key_finding_names_service_agent_time_and_page(make_transcript, name, example):
    printed = make(example, 1)
    path = make_transcript([
        {"tool": "Bash", "input": {"command": "printenv"}, "result": f"{printed}\n"},
    ])
    sessions, findings, _ = analyze([path], Policy())
    finding = next(
        finding
        for finding in findings
        if finding.rule == "SECRET_IN_TOOL_OUTPUT" and finding.evidence.matched == name
    )
    service = service_label(name)
    agent = agent_label("claude-code")
    stamp = "2026-01-01T00:01:01.000Z"
    url = REVOCATION_URLS[name]
    assert f"{service} key ({name})" in finding.description
    assert f"in {agent} tool output at {stamp}" in finding.description
    assert url in finding.description and url in finding.remediation
    assert service in finding.remediation
    assert len(finding.remediation) <= 240 and "\n" not in finding.remediation
    assert finding.evidence.source == "claude-code"
    assert finding.evidence.timestamp == stamp
    assert not shows(finding.description, printed) and not shows(finding.remediation, printed)


def test_a_printed_key_finding_shows_service_agent_time_and_page_in_every_output(suspicious_fixture):
    sessions, findings, warnings = analyze([suspicious_fixture])
    report = build_report(sessions, findings, warnings=warnings, generated_at="2026-01-15T10:00:15Z")
    finding = next(
        finding
        for finding in report["findings"]
        if finding["rule"] == "SECRET_IN_TOOL_OUTPUT"
        and finding["evidence"].get("matched") == "openai_api_key"
    )
    stamp = "2026-01-15T10:00:03.000Z"
    url = "https://platform.openai.com/api-keys"
    assert finding["description"].startswith(
        f"OpenAI key (openai_api_key) appeared in Claude Code tool output at {stamp}."
    )
    assert url in finding["description"] and url in finding["remediation"]
    assert finding["evidence"]["source"] == "claude-code"
    assert finding["evidence"]["timestamp"] == stamp

    markdown = report_to_markdown(report)
    assert "- **Agent:** Claude Code" in markdown
    assert url in markdown

    sarif = json.loads(report_to_sarif(report))
    result = next(item for item in sarif["runs"][0]["results"] if item["properties"]["findingId"] == finding["id"])
    assert "OpenAI key (openai_api_key)" in result["message"]["text"]
    assert url in result["message"]["text"]
    assert result["properties"]["agent"] == "Claude Code"
    assert result["properties"]["source"] == "claude-code"

    junit = report_to_junit(report)
    assert "Agent: Claude Code" in junit
    assert f"Description: {finding['description']}" in junit
    assert url in junit

    html = report_to_html(report)
    assert "<th>Agent</th><td>Claude Code</td>" in html
    assert url in html

    secret = "sk-proj-AbCdEf1234567890XyZ9876543210"
    for output in (report_to_json(report), markdown, report_to_sarif(report), junit, html):
        assert not shows(output, secret)


def test_a_key_in_a_command_or_file_write_names_the_context(make_transcript):
    printed = make("sk-proj-<x60>", 1)
    path = make_transcript([
        {"tool": "Bash", "input": {"command": f"./login {printed}"}, "result": "ok"},
        {"tool": "Write", "input": {"file_path": "/tmp/config.ts", "content": f"const key = '{printed}';\n"}},
    ])
    sessions, findings, _ = analyze([path], Policy())
    by_rule = {finding.rule: finding for finding in findings}
    command = by_rule["SECRET_IN_COMMAND"]
    assert "appeared in a Claude Code shell command at 2026-01-01T00:00:01.000Z." in command.description
    assert "https://platform.openai.com/api-keys" in command.description
    write = by_rule["SECRET_IN_FILE_WRITE"]
    assert "appeared in a Claude Code file write to" in write.description
    assert "at 2026-01-01T00:00:02.000Z." in write.description
    assert "https://platform.openai.com/api-keys" in write.description
    assert "Remove the OpenAI key from the file" in write.remediation


def test_a_key_without_a_timestamp_says_so():
    printed = make("sk-proj-<x60>", 1)
    call = ToolCall(
        "claude-code",
        "/tmp/transcript.jsonl",
        1,
        1,
        "Bash",
        {"command": "echo hi"},
        result_text=f"{printed}\n",
    )
    session = Session("claude-code", "/tmp/transcript.jsonl", "sess-test", tool_calls=[call])
    finding = next(
        finding
        for finding in run_rules([session], Policy())
        if finding.rule == "SECRET_IN_TOOL_OUTPUT"
    )
    assert "at an unrecorded time" in finding.description
    assert not shows(finding.description, printed)
