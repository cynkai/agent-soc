"""Find commands that read credentials.

SECRET_IN_TOOL_OUTPUT sees a secret only when the transcript holds it and its
form is known. The places here hold nothing else: a private key, a keychain or
the token of a user. What an agent reads there is in its context.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from itertools import pairwise, takewhile

from .command_table import MAX_WORDS, CommandTable, launched_commands, program_name
from .models import Severity

_HIGH, _MEDIUM, _LOW = Severity.HIGH, Severity.MEDIUM, Severity.LOW


@dataclass(frozen=True)
class Access:
    """What is read. It never holds text of the command."""

    what: str
    matched: str
    severity: Severity
    # Whether it is a file, which a command may also copy.
    is_file: bool = False

    def passed_on(self) -> Access:
        """Return it for a value that is used and not printed: ``TOKEN=$(gh auth token)``."""
        return replace(self, severity=_MEDIUM if self.severity is _HIGH else _LOW)


ENVIRONMENT = Access("all variables of the environment", "environment", _LOW)
PRINTED_VARIABLE = Access("a credential in the environment", "printed_variable", _MEDIUM)


# The end of a path, also of "host:.ssh/id_rsa". A line continues with "|".
_FILES = tuple(
    (severity, what, matched, re.compile(rf"(?:^|[/:])(?:{pattern})$", re.I | re.X))
    for severity, what, matched, pattern in (
        (_HIGH, "a private key", "private_key", r"""
            \.ssh/(?:(?!config|sockets?/)[^/]+/)*
                (?!(?:config|known_hosts|authorized_keys|environment|rc|allowed_signers)[^/]*$)
                [^/]+(?<!\.pub)
            |etc/ssh/ssh_host_\w+_key
            |etc/(?:letsencrypt|ssl/private)/(?:[^/]+/)*(?:privkey\d*\.pem|[^/]+\.key)
            |\.gnupg/private-keys-v1\.d(?:/[^/]+)?
        """),
        (_HIGH, "the login of a cloud or a cluster", "cloud_login", r"""
            \.aws/(?:credentials|(?:sso|cli)/cache/[^/]+)
            |gcloud/(?:application_default_credentials\.json|(?:credentials|access_tokens)\.db)
            |gcloud/legacy_credentials/[^/]+/[^/]+
            |\.azure/(?:accessTokens\.json|(?:msal_token_cache|service_principal_entries)[\w.]*)
            |\.kube/config|etc/kubernetes/admin\.conf|etc/rancher/k3s/k3s\.yaml
            |run/secrets/kubernetes\.io/serviceaccount/token
            |\.terraform\.d/credentials\.tfrc\.json|\.vault-token|\.databrickscfg|\.boto|\.s3cfg
            |\.oci/[^/]+\.pem|doctl/config\.yaml|rclone/rclone\.conf
        """),
        (_HIGH, "the login of a service", "service_login", r"""
            [._]netrc|\.git-credentials|\.config/git/credentials|\.pypirc|\.pgpass|pgpass\.conf
            |\.gem/credentials|\.cargo/credentials(?:\.toml)?|\.config/gh/hosts\.yml
            |glab-cli/config\.yml|composer/auth\.json|huggingface/token|\.kaggle/kaggle\.json
            |\.config/stripe/config\.toml|com\.vercel\.cli/auth\.json|\.fly/config\.yml
            |\.railway/config\.json|\.supabase/access-token|ngrok/ngrok\.yml
        """),
        (_HIGH, "the login of an agent", "agent_login", r"""
            \.claude/\.credentials\.json|\.codex/auth\.json|\.gemini/oauth_creds\.json
            |opencode/auth\.json|github-copilot/(?:hosts|apps)\.json
        """),
        (_HIGH, "the passwords or cookies of a browser", "browser_data", r"""
            key4\.db|cookies\.sqlite|Cookies\.binarycookies|Login\ Data[\w ]*
            |Profiles/[^/]+/logins\.json|firefox/[^/]+/logins\.json
            |(?:Default|Profile\ \d+|Network)/Cookies
        """),
        (_HIGH, "a keychain", "keychain", r"""
            Keychains/(?:[^/]+/)*[^/]+\.(?:keychain|db)[\w-]*|\.local/share/keyrings/[^/]+
        """),
        (_HIGH, "the password hashes of the system", "password_hashes", r"""
            etc/(?:g?shadow|master\.passwd)-?
        """),
        (_HIGH, "a folder with credentials", "credential_folder", r"""
            (?:\.ssh|\.aws|\.gnupg|\.azure|\.kube|\.config/gcloud|Library/Keychains)(?:/\*?)?
        """),
        (_MEDIUM, "the environment of another process", "process_environment", r"""
            proc/(?:\d+|self|\*|\$\{?\w+\}?)/environ
        """),
        (_MEDIUM, "the command history of the user", "command_history", r"""
            \.(?:bash|zsh|python|node_repl|psql|mysql|sqlite|rediscli)_history
            |fish/fish_history|ConsoleHost_history\.txt
        """),
        (_MEDIUM, "a file with secrets", "secret_file", r"""
            [\w.*-]*\.env(?:[.*_-][\w.*-]*)?|\.envrc|\.dev\.vars
            |(?:[\w.-]*[._-])?secrets?\.(?:json|ya?ml|toml|env|txt|ini|properties)
            |(?:[\w.-]*[._-])?credentials(?:\.(?:json|ya?ml|toml|ini|xml|csv|txt))?
            |(?:[\w.-]*[._-])?(?:client[_-]secret|service[_-]?account)[\w.-]*\.json
            |\.docker/config\.json|\.m2/settings\.xml|\.my\.cnf|\.htpasswd
        """),
        (_MEDIUM, "a file with a private key", "key_file", r"""
            id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?
            |(?!.*pub)[\w.-]*(?:key\.pem|priv[\w.-]*\.pem|[\w*]\.(?:key|p8|p12|pfx|ppk|jks|keystore))
        """),
    )
)
_HOME = r"(?:~|\$\{?HOME\}?|/(?:Users|home)/[^/]+|/root)"
# In a project, this file has settings and no token.
_HOME_NPMRC_RE = re.compile(rf"{_HOME}/\.npmrc")
# "file:Cookies?mode=ro"
_QUERY_RE = re.compile(r"\?(?:mode|immutable|nolock)=.*", re.S)
# Examples, test data, encrypted files, source code and addresses.
_NO_SECRETS_RE = re.compile(
    r"(?i)://|(?:example|sample|template|sealed|external)[^/]*$|(?:^|/)(?:_*fixtures?_*|testdata)/"
    r"|\.(?:dist|tmpl|tpl|schema|test|testing|ci|vault|defaults?|[cm]?[jt]sx?|py|rb|go|md)$"
    r"|\.(?:enc|encrypted|sops|gpg|age|asc)(?:\.\w+)?$"
)

_TABLE = CommandTable((
    (_HIGH, "the keychain", """
        secret-tool lookup|search
        keyring get
        gpg|gpg2 --export-secret-keys|--export-secret-subkeys
    """),
    (_MEDIUM, "a password manager", """
        op read
        op item|document get
        pass|gopass show
        bw get password|item|notes|totp
        lpass show
    """),
    (_MEDIUM, "a token of the user", """
        gh|glab auth token
        gh|glab auth status -t|--show-token
        gcloud auth print-access-token|print-identity-token
        gcloud auth application-default print-access-token
        gcloud config config-helper
        az account get-access-token
        aws configure export-credentials
        aws configure get *secret*|*token*
        aws sts get-session-token|get-federation-token|assume-role|assume-role-with-*
        git credential fill
        npm config get *_authtoken*
        kubectl|oc config view --raw
    """),
    (_MEDIUM, "a secret of a cloud or a vault", """
        aws secretsmanager get-secret-value|batch-get-secret-value
        aws ssm get-parameter|get-parameters|get-parameters-by-path --with-decryption
        gcloud secrets versions access
        az keyvault secret show|download
        vault kv get
        vault read|unwrap
        vault print token
        doppler secrets get|download
        doppler secrets --plain
        infisical secrets get
        infisical export
        chamber read|export
        heroku config|config:get
        netlify env:get|env:list
        railway variables
        supabase projects api-keys
        firebase functions:config:get
        kubectl|oc get secret|secrets|secret/* -o|--output|-oyaml|-ojson
        terraform|tofu output *password*|*secret*|*token*|*_key
        terraform|tofu output
        pulumi ... --show-secrets
        sops -d|--decrypt
        sops decrypt
        ansible-vault view|decrypt
    """),
    (_MEDIUM, "credentials in container or compose configuration", """
        docker|podman inspect
        docker|podman compose config
        docker-compose|podman-compose config
    """),
))
# Where a machine in a cloud gets the login of its role.
_METADATA_RE = re.compile(
    # "latest/api/token" is a token for the service itself.
    r"169\.254\.169\.254/\S{0,200}(?:security-credentials/[^\s\"']|(?<!latest/api)/token\b)|169\.254\.170\.2[/$]"
    r"|metadata\.google\.internal/\S{0,200}/(?:token|identity)\b"
)

_GREPS = frozenset({"grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack"})
# The first operand of these is an expression.
_FILTERS = _GREPS | {"sed", "awk", "gawk", "jq", "yq"}
_PRINTING = _FILTERS | frozenset(
    "cat less more head tail bat batcat nl tac od xxd hexdump strings base64 base32 rev cut sort "
    "uniq diff comm paste column fold fmt tr json_pp sqlite3 plutil type gc get-content".split()
)
_CLIPBOARD = frozenset({"pbcopy", "xclip", "xsel", "wl-copy", "clip"})
_COPYING = frozenset({"cp", "mv", "ln", "ditto", "install", "rsync", "scp"})
_PACKING = frozenset({"tar", "zip", "7z", "7za"})
_HTTP_CLIENTS = frozenset({"curl", "wget", "http", "https", "xh"})
_PROGRAMS = (
    _TABLE.programs | _PRINTING | _CLIPBOARD | _COPYING | _PACKING | _HTTP_CLIENTS
    | {"security", "env", "printenv"}
)
# These print or send what they read. Any other program uses it: "docker login".
_PRINT_OR_SEND = (
    _PRINTING | _HTTP_CLIENTS
    | {"", "tee", "python", "node", "ruby", "perl", "php", "deno", "bun"}
    | {"ssh", "nc", "ncat", "netcat", "socat"}
)

# The options that have a value.
_VALUE_LETTERS = {
    **dict.fromkeys(("grep", "egrep", "fgrep", "zgrep"), "ABCDdefm"),
    **dict.fromkeys(("awk", "gawk"), "Ffv"),
    "rg": "ABCEMTefgjmrt", "ag": "ABCGm", "ack": "ABCm", "sed": "efl", "jq": "fL", "yq": "opI",
    "cut": "bcdf", "tar": "CTf", "rsync": "e", "scp": "cDFiJloPSX",
}
_VALUE_OPTIONS = frozenset(
    "--regexp --expression --file --from-file --glob --iglob --type --include --exclude "
    "--exclude-dir --max-count --context --after-context --before-context --field-separator".split()
)
_PAIR_OPTIONS = frozenset({"--arg", "--argjson", "--slurpfile", "--rawfile"})

# "grep -o" with one of these prints the names: "^[A-Z_]*", "^[^=]+", "\w+=".
_NAMES = r"\(?\w*(?:\[(?:\^[^\]]*=[^\]]*|[\w-]+)\]|\\w)\\?[*+]\)?"
_ONLY_NAMES_RE = re.compile(rf"\^{_NAMES}(?:=|\(\?==\))?|{_NAMES}(?:=|\(\?==\))")
# Text, patterns, comparisons with them and lengths in the code of awk print no value.
_AWK_LITERAL_RE = re.compile(
    r"(?:\$?\b\w+\s?(?:!?~|[=!]=)\s?)?"
    r"(?:\"(?:\\.|[^\"\\]){0,200}\"|/(?:\\.|[^/\\]){0,200}/)|\blength\s?\([^)]{0,200}\)", re.S
)
_AWK_PRINT_RE = re.compile(r"\b(?:printf?|system)\b([^;}\n]*)")
_AWK_NAMES_RE = re.compile(r"(?:\$1\b|\d|\bN[RF]\b|[^\w$])+")
# "s/=.*/=***/"
_VALUE_REMOVED_RE = re.compile(r"\bs([/|#,@!:~])(?:(?!\1).)*=\\?\)?\.\\?[*+]")


def credential_file(path: str) -> Access | None:
    """Return what a file holds, if its name tells that it holds credentials."""
    path = _QUERY_RE.sub("", path.strip("\"'").replace("\\", "/"))
    if len(path) > 1000 or _NO_SECRETS_RE.search(path):
        return None
    for severity, what, matched, pattern in _FILES:
        if pattern.search(path):
            return Access(what, matched, severity, is_file=True)
    if _HOME_NPMRC_RE.fullmatch(path):
        return Access("the login of a service", "service_login", _MEDIUM, is_file=True)
    return None


def _arguments(program: str, words: Iterable[str]) -> tuple[str, list[str], dict[str, str]]:
    """Split the words after a program into its expression, its files and its options."""
    expressions: list[str] = []
    files: list[str] = []
    options: dict[str, str] = {}
    letters = _VALUE_LETTERS.get(program, "")
    words = iter(words)
    for word in words:
        if word.startswith("--"):
            name, given, value = word.partition("=")
            if letters and name in _VALUE_OPTIONS and not given:
                value = next(words, "")
            elif name in _PAIR_OPTIONS:
                next(words, None), next(words, None)
            options[name] = value
            if name in {"--regexp", "--expression"}:
                expressions.append(value)
        elif word.startswith("-") and len(word) > 1:
            for end, letter in enumerate(word[1:], 2):
                options[letter] = ""
                if letter in letters:
                    options[letter] = word[end:] or next(words, "")
                    if letter == "e":
                        expressions.append(options[letter])
                    break
        else:
            files.append(word)
    in_file = options.keys() & {"f", "--file", "--from-file"}
    if program in _FILTERS and files and not (expressions or in_file):
        expressions.append(files.pop(0))
    return " ".join(expressions), files, options


def _awk_shows_no_values(code: str, has_separator: bool) -> bool:
    code = _AWK_LITERAL_RE.sub(" 0 ", code)
    if "{" not in code or ("$1" in code and not (has_separator or "FS" in code)):
        # Without a separator, the first field is the whole line "KEY=value".
        return False
    printed = [part.strip() for part in _AWK_PRINT_RE.findall(code)]
    if all(map(_AWK_NAMES_RE.fullmatch, printed)):
        # "{v = $2; print $1, length(v)}"
        return True
    # "{n++} END {print n}"
    return all(printed) and not re.search(r"\$(?!1\b)", code)


def shows_no_values(words: Sequence[str]) -> bool:
    """Whether a command prints only names or numbers of what it reads.

    ``grep -c KEY .env`` and ``cut -d= -f1 .env`` keep the values out of the result.
    """
    program = program_name(words[0]) if words else ""
    expression, _, options = _arguments(program, words[1:])
    given = options.keys()
    if program in _GREPS:
        if given & {"c", "q", "l", "L", "--count", "--quiet", "--files-with-matches"}:
            return True
        if given & {"v", "A", "B", "C"}:
            return False
        if given & {"o", "--only-matching"}:
            return _ONLY_NAMES_RE.fullmatch(expression) is not None
        # The headings of "~/.aws/credentials".
        return expression.startswith(("^\\[", "\\["))
    if program == "cut":
        return options.get("f") == "1" and "d" in given
    if program in {"awk", "gawk"}:
        return _awk_shows_no_values(expression, "F" in given)
    if program == "sed":
        return bool(given & {"i", "--in-place"} or _VALUE_REMOVED_RE.search(expression))
    if program in {"jq", "yq"}:
        return re.search(r"(?<![.\w])(?:keys|length|has|type|paths)\b", expression) is not None
    if program == "diff":
        return bool(given & {"q", "--brief"})
    return program in {"wc", "shasum", "sha256sum", "md5", "md5sum"}


def keeps_content(words: Sequence[str]) -> bool | None:
    """Whether a filter prints the whole text that it reads, or only a value of it.

    Another program prints something else, so the answer is None.
    """
    program = program_name(words[0]) if words else ""
    expression, _, options = _arguments(program, words[1:])
    given = options.keys()
    if program in _GREPS:
        return bool(given & {"v", "--invert-match"})
    if program in {"jq", "yq"}:
        return re.fullmatch(r"\.?|@\w+|tostring", expression) is not None
    if program == "sed":
        return not given & {"n", "--quiet"}
    if program in {"head", "tail"}:
        return re.match(r"-(?:n ?)?1\b", " ".join(words[1:3])) is None
    if program in {"awk", "gawk", "python", "node", "ruby", "perl", "php"}:
        return False
    # Nothing is left of "xargs", which prints what it reads without a command behind it.
    return True if not words or program in _PRINTING | {"tee"} else None


def after_filters(access: Access, later: Iterable[Sequence[str]]) -> Access | None:
    """Return what is left of an access after the commands that read its output.

    ``cat .env | cut -d= -f1`` prints names, and ``gh auth token | docker login
    --password-stdin`` uses the token.
    """
    for words in later:
        if shows_no_values(words):
            return None
        program = program_name(words[0]) if words else ""
        if program not in _PRINT_OR_SEND:
            return access.passed_on()
        if access is ENVIRONMENT and program in _GREPS:
            expression, _, options = _arguments(program, words[1:])
            names_credential = _CREDENTIAL_WORD_RE.search(expression) is not None
            if names_credential == ("v" in options):
                return None
            if names_credential:
                access = PRINTED_VARIABLE
    return access


def _file_access(
    program: str, words: Sequence[str], inputs: Sequence[str], paths_of: Callable[[str], list[str]]
) -> Access | None:
    _, names, options = _arguments(program, words)
    names += inputs
    copies = program in _COPYING | _PACKING
    if program == "tar":
        if not ("c" in options or "--create" in options or "c" in (names or [""])[0]):
            return None
        names.append(options.get("C", ""))
    elif program in _COPYING:
        target = (names or [""])[-1]
        if target.strip("./"):
            # A backup in the same folder, as in "cp credentials credentials.bak".
            folder = posixpath.dirname(target)
            names = [name for name in names if posixpath.dirname(name) != folder]
    elif shows_no_values([program, *words]):
        return None
    found = (credential_file(path) for name in names for path in paths_of(name))
    kept = [access for access in found if access and (access.severity is _HIGH or not copies)]
    return max(kept, key=lambda access: access.severity.rank, default=None)


def _keychain_access(words: Sequence[str]) -> Access | None:
    action, *options = words or [""]
    letters = {letter for word in options if word.startswith("-") for letter in word[1:]}
    if re.fullmatch(r"find-\w+-password", action) and letters & {"g", "w"}:
        return Access("a password in the keychain", "keychain_password", _HIGH)
    if action == "dump-keychain":
        # Without "-d", it lists the names of all passwords.
        return Access("the keychain", "keychain_dump", _HIGH if "d" in letters else _MEDIUM)
    if action == "export":
        return Access("the keys in the keychain", "keychain_export", _HIGH)
    return None


def _environment_access(program: str, words: Sequence[str]) -> Access | None:
    names = [word for word in words if not word.startswith("-")]
    if not names:
        return ENVIRONMENT
    if program == "printenv" and any(map(_CREDENTIAL_NAME_RE.fullmatch, names)):
        return PRINTED_VARIABLE
    return None


def _simplified(words: Sequence[str]) -> Sequence[str]:
    """Write a few ways to print a file as ``cat FILE``."""
    program, *rest = words or [""]
    program = program_name(program)
    if program == "python" and rest[:2] == ["-m", "json.tool"]:
        return ["cat", *rest[2:]]
    if program == "git" and "show" in rest[:3]:
        # "git show HEAD~2:.env"
        return ["cat", *(word.partition(":")[2] for word in rest)]
    if program == "find" and "-exec" in rest:
        # "find / -name id_rsa -exec cat {} +"
        folders = [*takewhile(lambda word: not word.startswith("-"), rest)] or ["."]
        names = [name for option, name in pairwise(rest) if option in {"-name", "-iname", "-path"}]
        files = [posixpath.join(folder, name) for folder in folders[:9] for name in names[:9] or [""]]
        inner = rest[rest.index("-exec") + 1 :]
        return [part for word in inner[:MAX_WORDS] for part in (files if word == "{}" else [word])]
    return words


def find_access(
    words: Sequence[str],
    inputs: Sequence[str],
    paths_of: Callable[[str], list[str]],
    commands_of: Callable[[str], Iterable[Sequence[str]]],
) -> Access | None:
    """Return which credentials a simple command reads.

    ``inputs`` are the files that it gets with "<", and ``paths_of`` follows
    the variables and the folder of the shell.
    """
    if not words and inputs:
        # "$(< ~/.netrc)"
        words = ["cat"]
    words = _simplified(words)
    for program, arguments, position in launched_commands(words, _PROGRAMS, commands_of):
        if program == "security":
            found = _keychain_access(arguments)
        elif program in {"env", "printenv"}:
            found = None
            # "python -m venv env" makes a folder.
            if not position or {"exec", "run"} & set(words[:position]) or words[0] == "ssh":
                found = _environment_access(program, arguments)
        elif program in _HTTP_CLIENTS:
            found = None
            if any(map(_METADATA_RE.search, arguments)):
                found = Access("the login of a machine in a cloud", "cloud_metadata", _HIGH)
        elif program in _TABLE.programs:
            known = _TABLE.find(program, arguments)
            found = None
            # "railway variables --set A=b" writes.
            if known and "--set" not in arguments:
                if any(arg in {"--help", "-h", "-help"} for arg in arguments):
                    known = None
                # "docker compose config -q/--quiet" only validates, prints nothing.
                if known and known.label.endswith("compose_config") and any(
                    arg in {"-q", "--quiet"} for arg in arguments
                ):
                    known = None
                if known:
                    found = Access(known.what, known.label, known.severity)
        else:
            found = _file_access(program, arguments, inputs, paths_of)
        if found:
            return found
    return None


_READ_IN_CODE_RE = re.compile(
    r"\bopen\s*\(|\bread_(?:text|bytes)\b|\breadFile(?:Sync)?\b|\bFile\.read\b"
    r"|\b(?:connect|require)\s*\("
)
_STRING_RE = re.compile(r"[\"'`]([^\"'`\n]{4,300})[\"'`]")


def find_access_in_code(text: str) -> Access | None:
    """Return which store of credentials code reads: ``open("/root/.aws/credentials")``."""
    if not _READ_IN_CODE_RE.search(text):
        return None
    for match in _STRING_RE.finditer(text):
        access = credential_file(match[1])
        if access and access.severity is _HIGH and access.matched != "credential_folder":
            return access
    return None


# Variables of the environment have upper-case names.
_CREDENTIAL_NAME = (
    r"[A-Z\d_]*(?:PASSW(?:OR)?D|PASSPHRASE|SECRET|TOKEN|CREDENTIALS?"
    r"|(?:API|ACCESS|SECRET|PRIVATE|ENCRYPTION|SIGNING|MASTER)_?KEY)"
)
_CREDENTIAL_NAME_RE = re.compile(_CREDENTIAL_NAME)
_CREDENTIAL_WORD_RE = re.compile(r"(?i)token|secret|passw|pwd|key|cred|auth(?!or)")
# "${TOKEN:+set}" and "${#TOKEN}" do not print the value.
_PRINTED_NAME_RE = re.compile(
    rf"\$(?P<brace>\{{)?(?P<name>{_CREDENTIAL_NAME})(?(brace)(?::(?!\+)[^}}]*)?\}}|(?!\w))"
)
_SINGLE_QUOTED_RE = re.compile(r"'[^']*'")


def printed_credentials(segment: str) -> list[str]:
    """Return the variables with credentials that ``echo "$DB_PASSWORD"`` prints."""
    text = _SINGLE_QUOTED_RE.sub("", segment)
    return [match["name"] for match in _PRINTED_NAME_RE.finditer(text)]
