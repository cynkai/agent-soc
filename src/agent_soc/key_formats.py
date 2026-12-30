"""The keys of services that start them in a way of their own.

A name such as ``GROQ_API_KEY=`` in front of a value is only a hint. The start
of these keys tells what they are, also when a key stands alone in a text.
The formats were compared with the rules of Betterleaks, gitleaks, TruffleHog
and Nosey Parker in December 2026.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import cache
from itertools import chain

from .stand_ins import is_sample

_TEXT = "[A-Za-z0-9_-]"
_HEX = "[A-Fa-f0-9]"
# Not in the middle of a word, but a line can begin in a string, as in "first\nhf_...".
_START = r"(?:(?<![A-Za-z0-9_])|(?<=\\[nrt]))"
# For a key with a fixed length, so that a longer value is not taken for one.
_END = r"(?![A-Za-z0-9_-])"

# The name of a key, how it starts, and what follows. "|" separates several starts.
# A key that fits two formats has the name of the first one.
_FORMATS = (
    # Models, and tools for agents
    ("anthropic_api_key", "sk-ant-", rf"{_TEXT}{{20,}}"),
    ("openrouter_api_key", "sk-or-v1-", rf"{_HEX}{{64}}"),
    ("langfuse_secret_key", "sk-lf-", rf"{_HEX}{{8}}(?:-{_HEX}{{4}}){{3}}-{_HEX}{{12}}"),
    # SSH has algorithms such as "sk-ssh-ed25519-cert-v01@openssh.com".
    ("openai_api_key", "sk-", rf"(?!ant-|ssh-|ecdsa-){_TEXT}{{20,}}"),
    ("google_api_key", "AIza", rf"{_TEXT}{{35}}{_END}"),
    ("google_api_key", "AQ.", rf"{_TEXT}{{40,}}"),
    ("groq_api_key", "gsk_", r"[A-Za-z0-9]{50,}"),
    ("xai_api_key", "xai-", rf"{_TEXT}{{70,}}"),
    ("huggingface_token", "hf_|api_org_", r"[A-Za-z0-9]{34,}"),
    # The letters of a checksum, as in "sha256=r8_...", can start like a key.
    ("replicate_api_token", "r8_", rf"{_TEXT}{{37}}{_END}"),
    ("perplexity_api_key", "pplx-", r"[A-Za-z0-9]{48,}"),
    ("cerebras_api_key", "csk-", r"[A-Za-z0-9]{48}"),
    ("together_api_key", "tgp_v1_", rf"{_TEXT}{{43}}"),
    ("fireworks_api_key", "fw_", r"(?=[A-Za-z]{,43}\d)(?=\d{,43}[A-Za-z])[A-Za-z0-9]{22,44}"),
    ("nvidia_api_key", "nvapi-", rf"{_TEXT}{{60,}}"),
    ("aws_bedrock_api_key", "ABSK", r"[A-Za-z0-9+/]{100,}"),
    ("aws_bedrock_api_key", "bedrock-api-key-", r"[A-Za-z0-9+/=_-]{60,}"),
    ("opencode_api_key", "oc_sk_", rf"{_HEX}{{12}}_{_TEXT}{{30,}}"),
    ("vercel_token", "vck_|vcp_|vca_|vcr_|vci_", rf"{_TEXT}{{56}}"),
    ("elevenlabs_api_key", "sk_", rf"{_HEX}{{48}}"),
    ("llamacloud_api_key", "llx-", r"[A-Za-z0-9]{44,}"),
    ("runpod_api_key", "rpa_", r"[A-Za-z0-9]{46}"),
    ("wandb_api_key", "wandb_v1_", r"[A-Za-z0-9_]{77}"),
    ("jina_api_key", "jina_", rf"{_TEXT}{{60}}"),
    ("pinecone_api_key", "pcsk_", r"[A-Za-z0-9]{5,6}_[A-Za-z0-9]{60,}"),
    ("tavily_api_key", "tvly-", r"(?:[A-Za-z0-9]{3,6}-)?[A-Za-z0-9]{32,}"),
    ("firecrawl_api_key", "fc-", rf"{_HEX}{{32}}"),
    ("brave_api_key", "BSA", rf"(?=[A-Za-z_-]{{,39}}\d)(?=[A-Z0-9_-]{{,39}}[a-z]){_TEXT}{{24,40}}"),
    ("apify_api_token", "apify_api_", r"[A-Za-z0-9]{34,}"),
    ("e2b_api_key", "e2b_", rf"{_HEX}{{40}}"),
    ("daytona_api_key", "dtn_", rf"{_HEX}{{64}}"),
    ("langsmith_api_key", "lsv2_", rf"(?:pt|sk)_{_HEX}{{32}}_{_HEX}{{10}}"),
    # Code and packages
    ("github_token", "ghp_|gho_|ghu_|ghs_|ghr_", r"[A-Za-z0-9]{36,}"),
    ("github_token", "github_pat_", r"[A-Za-z0-9_]{22,}"),
    # What GitHub Actions has as GITHUB_TOKEN since 2026.
    ("github_token", "ghs_", rf"\d{{1,12}}_eyJ{_TEXT}{{10,1500}}\.{_TEXT}{{10,1500}}\.{_TEXT}{{10,}}"),
    ("gitlab_token", "glpat-|gldt-|glrt-|glptt-|glcbt-|gloas-|glsoat-|glagent-|glft-|glimt-|glffct-", (
        r"[A-Za-z0-9_.-]{20,}"
    )),
    ("sourcegraph_token", "sgp_", rf"(?:(?:{_HEX}{{16}}|local)_)?{_HEX}{{40}}"),
    ("circleci_token", "CCIPAT_", rf"[A-Za-z0-9]{{22}}_{_HEX}{{40}}"),
    ("buildkite_token", "bkua_", r"[a-z0-9]{40,}"),
    ("npm_token", "npm_", r"[A-Za-z0-9]{36,}"),
    ("pypi_token", "pypi-AgE", rf"{_TEXT}{{60,}}"),
    ("rubygems_token", "rubygems_", rf"{_HEX}{{48}}"),
    ("docker_token", "dckr_pat_|dckr_oat_", rf"{_TEXT}{{27,}}"),
    ("postman_api_key", "PMAK-", rf"{_HEX}{{24}}-{_HEX}{{34}}"),
    ("atlassian_token", "ATATT3|ATCTT3", r"[A-Za-z0-9_=-]{100,}"),
    ("linear_api_key", "lin_api_", r"[A-Za-z0-9]{40,}"),
    ("notion_token", "ntn_", r"[A-Za-z0-9]{43,}"),
    ("figma_token", "figd_|figp_", rf"{_TEXT}{{38,}}"),
    # Clouds, data and mail
    ("aws_access_key", "AKIA|ASIA", r"[0-9A-Z]{16}(?!_)"),
    ("cloudflare_token", "cfut_|cfat_", r"[A-Za-z0-9]{48}"),
    ("digitalocean_token", "dop_v1_|doo_v1_|dor_v1_", rf"{_HEX}{{64}}"),
    ("databricks_token", "dapi", rf"{_HEX}{{32}}"),
    ("supabase_token", "sbp_", rf"(?:oauth_)?{_TEXT}{{40}}"),
    ("supabase_secret_key", "sb_secret_", rf"{_TEXT}{{31}}{_END}"),
    ("neon_api_key", "napi_", r"[A-Za-z0-9]{64}"),
    ("planetscale_token", "pscale_tkn_|pscale_pw_|pscale_oauth_", r"[A-Za-z0-9_=.-]{32,}"),
    ("flyio_token", "fo1_", rf"{_TEXT}{{43}}{_END}"),
    ("flyio_token", "fm2_|fm1a_|fm1r_", r"[A-Za-z0-9+/]{100,}"),
    ("render_api_key", "rnd_", r"[A-Za-z0-9]{28,}"),
    ("heroku_api_key", "HRKU-AA", rf"{_TEXT}{{58}}{_END}"),
    ("pulumi_token", "pul-", rf"{_HEX}{{40}}"),
    ("sendgrid_api_key", "SG.", rf"{_TEXT}{{20,24}}\.{_TEXT}{{39,50}}"),
    ("brevo_api_key", "xkeysib-", rf"{_HEX}{{64}}-[A-Za-z0-9]{{16}}"),
    ("resend_api_key", "re_", r"[1-9A-HJ-NP-Za-km-z]{8}_[1-9A-HJ-NP-Za-km-z]{24}"),
    ("stripe_live_key", "sk_live_|rk_live_", r"[0-9A-Za-z]{16,}"),
    ("shopify_token", "shpat_|shpca_|shppa_|shpss_", r"[A-Fa-f0-9]{32}"),
    ("square_token", "sq0atp-", rf"{_TEXT}{{22,}}"),
    ("google_oauth_token", "ya29.", rf"{_TEXT}{{30,}}"),
    ("google_oauth_secret", "GOCSPX-", rf"{_TEXT}{{28}}{_END}"),
    # Secrets, logs and messages
    ("vault_token", "hvs.|hvb.", rf"{_TEXT}{{90,}}"),
    ("doppler_token", "dp.pt.", r"[A-Za-z0-9]{40,}"),
    ("onepassword_token", "ops_eyJ", r"[A-Za-z0-9+/=_-]{200,}"),
    ("age_secret_key", "AGE-SECRET-KEY-1", r"[A-Z0-9]{58}"),
    ("grafana_token", "glsa_", r"[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}"),
    ("grafana_token", "glc_", r"[A-Za-z0-9+/]{40,}"),
    ("sentry_token", "sntryu_", rf"{_HEX}{{64}}"),
    ("sentry_token", "sntrys_eyJ", r"[A-Za-z0-9+/=_-]{60,}"),
    ("posthog_api_key", "phx_", rf"{_TEXT}{{41,}}"),
    ("newrelic_api_key", "NRAK-", r"[A-Z0-9]{27}"),
    ("tailscale_key", "tskey-", r"(?:[a-z]+-)?[A-Za-z0-9]{8,}-[A-Za-z0-9]{20,}"),
    ("jwt", "eyJ", rf"{_TEXT}{{10,1500}}\.eyJ{_TEXT}{{10,}}\.{_TEXT}{{10,}}"),
    ("slack_token", "xoxb-|xoxa-|xoxp-|xoxr-|xoxs-", r"[0-9A-Za-z-]{10,}"),
    ("slack_token", "xoxc-|xoxd-|xoxe-|xoxe.xoxp-|xoxe.xoxb-", r"[A-Za-z0-9%/+-]{40,}"),
    ("slack_token", "xapp-", r"\d-[A-Z0-9]+-\d+-[A-Za-z0-9]{40,}"),
    ("slack_webhook", "hooks.slack.com/", r"(?:services|workflows|triggers)/[A-Za-z0-9/+]{40,}"),
    ("discord_webhook", "discord.com/api/|discordapp.com/api/", rf"(?:v\d+/)?webhooks/\d{{17,20}}/{_TEXT}{{60,}}"),
)

# These start with random characters, and a mark tells what they are: how many characters
# are in front of the mark, the mark, and the key.
_MARKED_FORMATS = (
    # The address of the API has "bot" in front of the token.
    ("telegram_bot_token", (13, 12, 11, 10, 9, 8), ":AA", rf"(?:bot)?\d{{8,10}}:AA{_TEXT}{{33}}{_END}"),
    ("terraform_token", (14,), ".atlasv1.", r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,}"),
    ("azure_client_secret", (4,), "Q~", r"[A-Za-z0-9_~.]{3}\dQ~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~-])"),
)


@dataclass(frozen=True)
class KeyFormat:
    name: str
    marks: tuple[str, ...]
    # Its group holds the random part of the key.
    regex: re.Pattern[str]
    # How far in front of its mark the key can begin.
    before: tuple[int, ...] = (0,)


def _formats() -> Iterator[KeyFormat]:
    for name, starts, rest in _FORMATS:
        marks = tuple(starts.split("|"))
        choice = "|".join(map(re.escape, marks))
        yield KeyFormat(name, marks, re.compile(rf"{_START}(?:{choice})({rest})(?![A-Za-z0-9])"))
    for name, before, mark, key in _MARKED_FORMATS:
        yield KeyFormat(name, (mark,), re.compile(f"{_START}({key})"), before)


KEY_FORMATS = tuple(_formats())


def _tree(words: Iterable[str]) -> str:
    """Write a pattern that reads each letter once, and stops at the shortest of these words."""
    branches: dict[str, list[str]] = {}
    for word in words:
        if not word:
            return ""
        branches.setdefault(word[0], []).append(word[1:])
    return "(?:" + "|".join(re.escape(first) + _tree(rest) for first, rest in branches.items()) + ")"


# One search for all starts is several times faster than one search for each of them.
_ANY_START = _tree(mark for form in KEY_FORMATS if form.before == (0,) for mark in form.marks)
_FIRST_RE = re.compile(f"(?=({_ANY_START}))")
_NEXT_RE = re.compile(rf"[^A-Za-z0-9_](?:(?<=\\)[nrt])?(?=({_ANY_START}))")


def find_keys(text: str) -> Iterator[tuple[str, re.Match[str]]]:
    """Yield the name and the match of each key, and of samples in the form of a key."""
    end = 0
    first = _FIRST_RE.match(text)
    for start in chain([first] if first else [], _NEXT_RE.finditer(text)):
        place = start.start(1)
        if place < end:
            continue
        for form in _with_start(start[1]):
            key = form.regex.match(text, place)
            if key:
                end = key.end()
                yield form.name, key
                break
    for form in KEY_FORMATS:
        if form.before == (0,):
            continue
        place = text.find(form.marks[0])
        while place >= 0:
            starts = (place - before for before in form.before if before <= place)
            key = next(filter(None, (form.regex.match(text, start) for start in starts)), None)
            if key:
                yield form.name, key
            place = text.find(form.marks[0], key.end() if key else place + 1)


@cache
def _with_start(start: str) -> tuple[KeyFormat, ...]:
    return tuple(form for form in KEY_FORMATS if any(mark.startswith(start) for mark in form.marks))


# "abcdefgh", "12345678" or "00000000": it only shows how such a key looks.
_PLACEHOLDER_RE = re.compile(
    r"(?i)abcdefgh|bcdefghi|01234567|12345678|87654321|qwertyui|(.)\1{7}|(..)\2{4}|(.{3,8})\3{3}"
)


def is_example(rest: str) -> bool:
    """Tell whether the random part of a key is not random, but from a person."""
    if _PLACEHOLDER_RE.search(rest[:300]) or len(set(rest[-24:])) < 6:
        return True
    # A name in code can start like a key, as in "phx_live_view_components_and_layouts_test".
    return re.search("[_-]", rest) is not None and is_sample(rest)

# Human names for reports. A format not listed falls back to its id.
SERVICE_LABELS = {
    "age_secret_key": "age",
    "anthropic_api_key": "Anthropic",
    "apify_api_token": "Apify",
    "atlassian_token": "Atlassian",
    "aws_access_key": "AWS",
    "aws_bedrock_api_key": "AWS Bedrock",
    "azure_client_secret": "Azure",
    "brave_api_key": "Brave Search",
    "brevo_api_key": "Brevo",
    "buildkite_token": "Buildkite",
    "cerebras_api_key": "Cerebras",
    "circleci_token": "CircleCI",
    "cloudflare_token": "Cloudflare",
    "databricks_token": "Databricks",
    "daytona_api_key": "Daytona",
    "digitalocean_token": "DigitalOcean",
    "discord_webhook": "Discord",
    "docker_token": "Docker",
    "doppler_token": "Doppler",
    "e2b_api_key": "E2B",
    "elevenlabs_api_key": "ElevenLabs",
    "figma_token": "Figma",
    "firecrawl_api_key": "Firecrawl",
    "fireworks_api_key": "Fireworks AI",
    "flyio_token": "Fly.io",
    "github_token": "GitHub",
    "gitlab_token": "GitLab",
    "google_api_key": "Google",
    "google_oauth_secret": "Google OAuth",
    "google_oauth_token": "Google OAuth",
    "grafana_token": "Grafana",
    "groq_api_key": "Groq",
    "heroku_api_key": "Heroku",
    "huggingface_token": "Hugging Face",
    "jina_api_key": "Jina",
    "jwt": "JWT",
    "langfuse_secret_key": "Langfuse",
    "langsmith_api_key": "LangSmith",
    "linear_api_key": "Linear",
    "llamacloud_api_key": "LlamaCloud",
    "neon_api_key": "Neon",
    "newrelic_api_key": "New Relic",
    "notion_token": "Notion",
    "npm_token": "npm",
    "nvidia_api_key": "NVIDIA",
    "onepassword_token": "1Password",
    "openai_api_key": "OpenAI",
    "opencode_api_key": "OpenCode",
    "openrouter_api_key": "OpenRouter",
    "perplexity_api_key": "Perplexity",
    "pinecone_api_key": "Pinecone",
    "planetscale_token": "PlanetScale",
    "posthog_api_key": "PostHog",
    "postman_api_key": "Postman",
    "pulumi_token": "Pulumi",
    "pypi_token": "PyPI",
    "render_api_key": "Render",
    "replicate_api_token": "Replicate",
    "resend_api_key": "Resend",
    "rubygems_token": "RubyGems",
    "runpod_api_key": "Runpod",
    "sendgrid_api_key": "SendGrid",
    "sentry_token": "Sentry",
    "shopify_token": "Shopify",
    "slack_token": "Slack",
    "slack_webhook": "Slack",
    "sourcegraph_token": "Sourcegraph",
    "square_token": "Square",
    "stripe_live_key": "Stripe",
    "supabase_secret_key": "Supabase",
    "supabase_token": "Supabase",
    "tailscale_key": "Tailscale",
    "tavily_api_key": "Tavily",
    "telegram_bot_token": "Telegram",
    "terraform_token": "Terraform",
    "together_api_key": "Together AI",
    "vault_token": "HashiCorp Vault",
    "vercel_token": "Vercel",
    "wandb_api_key": "Weights & Biases",
    "xai_api_key": "xAI",
}


# Where each known key format can be revoked or rotated. The report uses these pages
# to turn a finding into one action; no request is ever made to them.
REVOCATION_URLS = {
    "age_secret_key": "https://github.com/FiloSottile/age",
    "anthropic_api_key": "https://console.anthropic.com/settings/keys",
    "apify_api_token": "https://console.apify.com/account/integrations",
    "atlassian_token": "https://id.atlassian.com/manage-profile/security/api-tokens",
    "aws_access_key": "https://console.aws.amazon.com/iam/home#/security_credentials",
    "aws_bedrock_api_key": "https://console.aws.amazon.com/bedrock/home#/api-keys",
    "azure_client_secret": "https://portal.azure.com/#blade/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/RegisteredApps",
    "brave_api_key": "https://api-dashboard.search.brave.com/app/keys",
    "brevo_api_key": "https://app.brevo.com/settings/keys/api",
    "buildkite_token": "https://buildkite.com/user/api-access-tokens",
    "cerebras_api_key": "https://cloud.cerebras.ai/",
    "circleci_token": "https://app.circleci.com/settings/user/tokens",
    "cloudflare_token": "https://dash.cloudflare.com/profile/api-tokens",
    "databricks_token": "https://accounts.databricks.com/",
    "daytona_api_key": "https://app.daytona.io/dashboard/keys",
    "digitalocean_token": "https://cloud.digitalocean.com/account/api/tokens",
    "discord_webhook": "https://discord.com/developers/applications",
    "docker_token": "https://hub.docker.com/settings/security",
    "doppler_token": "https://dashboard.doppler.com/",
    "e2b_api_key": "https://e2b.dev/dashboard",
    "elevenlabs_api_key": "https://elevenlabs.io/app/settings/api-keys",
    "figma_token": "https://www.figma.com/settings",
    "firecrawl_api_key": "https://www.firecrawl.dev/app/api-keys",
    "fireworks_api_key": "https://fireworks.ai/account/api-keys",
    "flyio_token": "https://fly.io/user/personal_access_tokens",
    "github_token": "https://github.com/settings/tokens",
    "gitlab_token": "https://gitlab.com/-/user_settings/personal_access_tokens",
    "google_api_key": "https://aistudio.google.com/apikey",
    "google_oauth_secret": "https://console.cloud.google.com/apis/credentials",
    "google_oauth_token": "https://console.cloud.google.com/apis/credentials",
    "grafana_token": "https://grafana.com/profile/api-keys",
    "groq_api_key": "https://console.groq.com/keys",
    "heroku_api_key": "https://dashboard.heroku.com/account",
    "huggingface_token": "https://huggingface.co/settings/tokens",
    "jina_api_key": "https://jina.ai/api-dashboard/",
    "jwt": "https://datatracker.ietf.org/doc/html/rfc7009",
    "langfuse_secret_key": "https://cloud.langfuse.com/",
    "langsmith_api_key": "https://smith.langchain.com/settings",
    "linear_api_key": "https://linear.app/settings/api",
    "llamacloud_api_key": "https://cloud.llamaindex.ai/",
    "neon_api_key": "https://console.neon.tech/app/settings/api-keys",
    "newrelic_api_key": "https://one.newrelic.com/admin-portal/api-keys/home",
    "notion_token": "https://www.notion.so/my-integrations",
    "npm_token": "https://www.npmjs.com/settings/~/tokens",
    "nvidia_api_key": "https://build.nvidia.com/",
    "onepassword_token": "https://my.1password.com/",
    "openai_api_key": "https://platform.openai.com/api-keys",
    "opencode_api_key": "https://opencode.ai/auth",
    "openrouter_api_key": "https://openrouter.ai/settings/keys",
    "perplexity_api_key": "https://www.perplexity.ai/settings/api",
    "pinecone_api_key": "https://app.pinecone.io/",
    "planetscale_token": "https://app.planetscale.com/settings/tokens",
    "posthog_api_key": "https://app.posthog.com/settings/user-api-keys",
    "postman_api_key": "https://go.postman.co/settings/me/api-keys",
    "pulumi_token": "https://app.pulumi.com/account/tokens",
    "pypi_token": "https://pypi.org/manage/account/token/",
    "render_api_key": "https://dashboard.render.com/u/settings#api-keys",
    "replicate_api_token": "https://replicate.com/account/api-tokens",
    "resend_api_key": "https://resend.com/api-keys",
    "rubygems_token": "https://rubygems.org/profile/api_keys",
    "runpod_api_key": "https://www.runpod.io/console/user/settings",
    "sendgrid_api_key": "https://app.sendgrid.com/settings/api_keys",
    "sentry_token": "https://sentry.io/settings/account/api/auth-tokens/",
    "shopify_token": "https://admin.shopify.com/settings/apps",
    "slack_token": "https://api.slack.com/apps",
    "slack_webhook": "https://api.slack.com/apps",
    "sourcegraph_token": "https://sourcegraph.com/user/settings/tokens",
    "square_token": "https://developer.squareup.com/apps",
    "stripe_live_key": "https://dashboard.stripe.com/apikeys",
    "supabase_secret_key": "https://supabase.com/dashboard/project/_/settings/api-keys",
    "supabase_token": "https://supabase.com/dashboard/account/tokens",
    "tailscale_key": "https://login.tailscale.com/admin/settings/keys",
    "tavily_api_key": "https://app.tavily.com/",
    "telegram_bot_token": "https://core.telegram.org/bots/features",
    "terraform_token": "https://app.terraform.io/app/settings/tokens",
    "together_api_key": "https://api.together.xyz/settings/api-keys",
    "vault_token": "https://developer.hashicorp.com/vault/docs/commands/token/revoke",
    "vercel_token": "https://vercel.com/account/tokens",
    "wandb_api_key": "https://wandb.ai/settings",
    "xai_api_key": "https://console.x.ai/",
}


def service_label(name: str) -> str:
    """Return a human service name for a known key format id."""
    return SERVICE_LABELS.get(name, name.replace("_", " "))


def revocation_url(name: str) -> str | None:
    """Return the page where a known key format can be revoked, if there is one."""
    return REVOCATION_URLS.get(name)
