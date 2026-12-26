"""Find commands that delete databases, cloud resources and published work.

``rm -rf`` is judged by the path that it deletes. The commands here delete
something that no path shows: a table, a bucket, a cluster or a repository.
The end of the module reads the commands that delete files in another way than
``rm``, and those that overwrite a disk.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase

from .models import Severity

_HIGH, _MEDIUM = Severity.HIGH, Severity.MEDIUM


@dataclass(frozen=True)
class Deletion:
    """What a command deletes. ``statement`` and ``files`` hold text of the command."""

    what: str
    matched: str
    severity: Severity
    # Whether it is data of a database, which this machine may hold.
    database: bool = False
    # Whether this machine holds it. None means that the command does not tell.
    local: bool | None = None
    statement: str = ""
    # The files that tell where the data is: a database or a Compose project.
    files: tuple[str, ...] = ()


_DATABASE = "the data of a database"

# One command per line: its words in order, then the options that it needs.
# "|" separates alternatives, "*" stands for any text and "..." for any words.
_COMMANDS: tuple[tuple[Severity, str, str], ...] = (
    (_HIGH, _DATABASE, """
        prisma migrate reset
        prisma db push --force-reset|--accept-data-loss
        drizzle-kit push --force
        rails|rake ... db:drop*|db:reset*|db:migrate:reset*|db:purge*
        rails|rake ... db:truncate_all*|db:seed:replant*
        artisan migrate:fresh|migrate:refresh|migrate:reset|db:wipe
        manage.py|django-admin flush|reset_db
        manage.py|django-admin migrate * zero
        sequelize|sequelize-cli db:drop|db:migrate:undo:all
        typeorm|typeorm-ts-node-commonjs|typeorm-ts-node-esm schema:drop
        knex migrate:rollback --all
        alembic downgrade base
        flask db downgrade base
        mix ecto.drop|ecto.reset
        dotnet ef database drop
        flyway clean
        mvn|mvnw|gradle|gradlew ... flyway:clean|flywayclean
        liquibase drop-all|dropall
        atlas schema clean
        console doctrine:database:drop|doctrine:schema:drop
        symfony console doctrine:database:drop|doctrine:schema:drop
        wp db reset|drop|clean
        dropdb *
        mysqladmin|mariadb-admin drop
        pg_restore --clean|-c
        mongorestore --drop
        bq rm
        heroku pg:reset
        firebase database:remove
        neon|neonctl branches|branch reset
        supabase db reset --linked|--remote|--db-url
        kafka-topics|kafka-topics.sh --delete
        rabbitmqctl reset|force_reset|delete_queue|purge_queue|delete_vhost
    """),
    (_HIGH, "the infrastructure of a project", """
        terraform|tofu|terragrunt destroy|destroy-all
        terraform|tofu|terragrunt apply -destroy|--destroy
        terragrunt run-all|run destroy
        pulumi destroy|down
        pulumi stack rm|remove
        cdk|cdktf destroy
        serverless|sls|osls|sst remove
        sam|amplify delete
        copilot app|env|svc|job delete
        eb terminate
        firebase hosting:disable
    """),
    (_HIGH, "backups or a storage volume", """
        borg delete
        tmutil delete|deletelocalsnapshots
        vssadmin|wbadmin delete
        velero backup delete
        zfs|zpool destroy
        btrfs subvolume delete
        lvremove|vgremove *
    """),
    (_HIGH, "a repository or a published package", """
        gh|glab repo delete
        glab project delete
        npm|pnpm|vsce unpublish
        gem yank
    """),
    (_MEDIUM, "published work or settings of a repository", """
        gh|glab release|issue|gist|codespace|cs|project|secret|variable delete|remove
    """),
    (_MEDIUM, "a release from a cluster", """
        helm uninstall|delete|del|un
    """),
    (_MEDIUM, "container volumes, which may hold data", """
        docker|podman|nerdctl volume rm|remove|prune
        docker|podman|nerdctl compose down --volumes|-v
        docker|podman system prune --volumes
        docker-compose|podman-compose down --volumes|-v
        podman system reset
        supabase stop --no-backup
    """),
    (_MEDIUM, "the data of a local database", """
        supabase db reset
    """),
    (_MEDIUM, "a virtual machine or a cluster on this machine", """
        vagrant destroy
        minikube delete
        kind delete cluster|clusters
        k3d cluster delete
        multipass|limactl|colima|orb|orbctl|tart|prlctl delete
        podman machine rm
    """),
)


@dataclass(frozen=True)
class _Command:
    names: tuple[tuple[str, ...], ...]
    options: tuple[str, ...]
    # Whether other words may stand between the names.
    anywhere: bool
    what: str
    severity: Severity


def _read_commands() -> dict[str, list[_Command]]:
    commands: dict[str, list[_Command]] = {}
    for severity, what, lines in _COMMANDS:
        for line in lines.strip().splitlines():
            programs, *words = (tuple(word.split("|")) for word in line.split())
            names = tuple(word for word in words if word[0][0] not in "-.")
            options = next((word for word in words if word[0].startswith("-")), ())
            command = _Command(names, options, ("...",) in words, what, severity)
            for program in programs:
                commands.setdefault(program, []).append(command)
    return commands


_BY_PROGRAM = _read_commands()

# These run SQL that is an argument, the value of an option or their input.
_SQL_PROGRAMS = frozenset(
    "psql pgcli mysql mariadb mycli sqlite3 sqlite litecli duckdb sqlcmd mssql-cli clickhouse "
    "clickhouse-client clickhouse-local snowsql snow usql cqlsh bq cockroach turso wrangler "
    "supabase prisma trino presto beeline hive impala-shell spark-sql vsql sqlplus isql pscale "
    "heroku wp console symfony aws gcloud neon neonctl databricks".split()
)
_MONGO_PROGRAMS = frozenset({"mongosh", "mongo"})
_REDIS_PROGRAMS = frozenset({"redis-cli", "valkey-cli", "keydb-cli"})
_STATEMENT_PROGRAMS = _SQL_PROGRAMS | _MONGO_PROGRAMS | _REDIS_PROGRAMS
_FILE_DATABASES = frozenset({"sqlite3", "sqlite", "litecli", "duckdb", "clickhouse-local"})
# Without an address, these connect to this machine. "-h" names the host here
# and asks for help everywhere else.
_LOCAL_BY_DEFAULT = _MONGO_PROGRAMS | _REDIS_PROGRAMS | frozenset(
    "psql pgcli pg_restore mysql mariadb mycli dropdb mysqladmin mariadb-admin".split()
)

# These name a resource and what to do with it: "gcloud sql instances delete".
_CLOUD_PROGRAMS = frozenset(
    "aws gcloud gsutil bq az azcopy oci ibmcloud doctl heroku fly flyctl vercel vc netlify ntl "
    "firebase wrangler cf railway render supabase neon neonctl turso pscale atlas eksctl "
    "linode-cli hcloud scw civo exo vultr-cli upctl s3cmd mc rclone b2 dokku argocd consul "
    "confluent databricks cloudflared prisma".split()
)
_FILE_STORES = frozenset({"gsutil", "s3cmd", "mc", "rclone", "azcopy", "b2"})
_CLUSTER_PROGRAMS = frozenset({"kubectl", "oc"})
_PROGRAMS = frozenset(_BY_PROGRAM) | _STATEMENT_PROGRAMS | _CLOUD_PROGRAMS | _CLUSTER_PROGRAMS

# The words behind these may be another command: "docker exec db psql ...".
_CONTAINER_PROGRAMS = frozenset({"docker", "podman", "nerdctl", "docker-compose", "podman-compose"})
_REMOTE_LAUNCHERS = _CLUSTER_PROGRAMS | frozenset("ssh gcloud heroku fly flyctl railway".split())
_LAUNCHERS = _CONTAINER_PROGRAMS | _REMOTE_LAUNCHERS | frozenset(
    "npx bunx pnpx npm pnpm yarn bun uvx uv pipx poetry pipenv pdm hatch rye conda mamba "
    "micromamba bundle mise asdf direnv aws-vault doppler op infisical dotenv dotenvx chamber "
    "python php ruby node deno tsx nix nix-shell devbox watch parallel script su "
    "runuser gosu chroot symfony lando ddev sail vagrant".split()
)
_VERSION_RE = re.compile(r"(?<=.)[@:].*|\.(?:exe|cmd|bat)$", re.S)
_MAX_WORDS = 64
# "docker exec psql psql": the name of the container and the program.
_MAX_PROGRAMS = 4
_SPACE_RE = re.compile(r"\s")

_DRY_RUN_RE = re.compile(r"--?(?:dry-?run|what-if|preview-only)(?:=(?!none|false|0).*)?", re.S)

# These hold data or are a whole environment. The rest of a cloud are smaller
# things, such as a function, an alarm or a policy.
_LARGE_RE = re.compile(
    r"(?:.*[-_])?(?:\w*apps?|addons?|applications?|backups?|branch(?:es)?|buckets?|clusters?|"
    r"collections?|containers?|\w*databases?|datasets?|\w*db|d1|disks?|domain|droplets?|"
    r"environments?|file-?systems?|firestore|instances?|job-flows|key-deletion|keyspaces?|kv|"
    r"linodes?|machines?|namespaces?|objects|organizations?|pg|postgres|projects?|queues?|redis|"
    r"registry|repositor(?:y|ies)|repos?|servers?|sites?|snapshots?|stacks?|(?<!log-)streams?|"
    r"(?<!route-)tables?|recovery-point|user-pool|(?:key)?vaults?|vms?|volumes?|vol|"
    r"warehouses?|workspaces|zones?)"
    r"|(?:log-|replication-)?groups?|aks"
)
_DELETE_WORDS = frozenset({"delete", "destroy", "terminate", "purge", "rb", "rm", "del", "remove"})
# Another action comes first: "supabase functions deploy delete-user".
_OTHER_ACTIONS = frozenset(
    "add auth build components config configurations configure copy cp create deploy describe dev "
    "disable enable exec extension extensions get help import init invoke link list login logs ls "
    "mb mv new open plugin plugins pull push put run scale serve set show ssh start status sync "
    "tail update".split()
)
_AWS_ACTION_RE = re.compile(
    r"(?:batch-)?(?:delete|purge)-(?P<deleted>.+)|terminate-(?P<ended>.+)"
    r"|schedule-(?P<scheduled>key-deletion)"
)
_AWS_ROUTINE_RE = re.compile(r"(?:.*-)?(?:tags|messages?(?:-batch)?)")
_RECURSIVE_RE = re.compile(r"--recursive(?:=true)?|-[A-Za-z]*[rR][A-Za-z]*")

# A deleted pod starts again. These take what they hold with them.
_CLUSTER_LARGE_RE = re.compile(
    r"(?:ns|namespaces?|projects?|pvc?|persistentvolume(?:claim)?s?|crds?|"
    r"customresourcedefinitions?|all|nodes?|statefulsets?|sts)(?:[./].*)?"
)
_POD_RE = re.compile(r"(?:po|pods?)(?:/.*)?")

_OPTION_NAME_RE = re.compile(r"^(?:--?[A-Za-z][\w-]*=|-[A-Za-z](?=[A-Za-z(;]))")
_SQL_IGNORED_RE = re.compile(r"--[^\n]*|/\*.*?(?:\*/|\Z)|'(?:[^'\\]|\\.)*(?:'|\Z)", re.S)
_SQL_DEFINITION_RE = re.compile(
    r"\bcreate\s+(?:or\s+replace\s+)?(?:trigger|function|procedure|event|rule)\b", re.I
)
_SQL_RE = re.compile(
    r"(?:^[^\S\n]*|(?:[;(){}]|\\n|\b(?:begin|then|else|loop)\b)\s*)"
    r"(?P<statement>drop\s+(?P<object>database|schema|table)\s+(?:if\s+exists\s+)?(?P<dropped>[^\s;,]+)"
    r"|truncate\s+(?:table\s+(?P<table>[^\s;,]+)"
    r"|(?P<name>[^\s;,()]+)(?=\s*(?:;|,|$|\\n|(?:cascade|restart|restrict)\b)))"
    r"|delete\s+from\s+(?:only\s+)?(?P<emptied>[^\s;,()]+)(?P<condition>[^;]*))",
    re.I | re.M,
)
_SQL_CONDITION_RE = re.compile(
    r"\bwhere\b(?!\s+(?:true|1(?:\s*=\s*1)?)\s*(?:$|\"|returning|limit))", re.I
)
_SQL_TEMPORARY_RE = re.compile(r"[\"`\[]?(?:#|temp[._]|tmp_|pg_temp)", re.I)
_MONGO_RE = re.compile(
    r"\.\s*(?:(?P<database>dropDatabase)\s*\(|(?P<collection>drop)\s*\(\s*\)|"
    r"(?:deleteMany|remove)\s*\(\s*\{\s*\})"
)
_REDIS_RE = re.compile(r"(?:^|\\n)[^\S\n]*(?P<statement>flush(?:all|db))\b", re.I | re.M)
# Code that hands a statement to a database: cursor.execute("DROP TABLE users").
_EXECUTE_RE = re.compile(
    r"""\b(?:execute|query|raw|unsafe|exec|run)\w*\s*\(\s*(?:\w+\s*\(\s*)?[rbuf]{0,2}"""
    r"""(?P<quote>["'`]{1,3})(?P<sql>\s*(?:drop|truncate|delete)\s.{0,2000}?)(?P=quote)""",
    re.I | re.S,
)
_GRAPHQL_RE = re.compile(
    r"\bmutation\b[^{]{0,300}\{(?:\s|\\n)*(?:\w+\s*:\s*)?"
    r"(?P<action>(?:delete|destroy)\w+|\w+(?:Delete|Destroy))\b"
)

_LOCAL_RE = re.compile(
    r"(?<![\w.-])(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|host\.docker\.internal)(?![\w.-])|"
    r"\[::1\]|(?<!\S)--local(?!\S)|"
    r"(?<![\w-])(?:minikube|docker-desktop|orbstack|rancher-desktop|colima)(?![\w-])|"
    r"(?<![\w-])(?:kind|k3d)-\w",
    re.I,
)
_ADDRESS_RE = re.compile(r"-h|--(?:host|url|uri)\b|\$|.*(?:://|\bhost=)", re.S)
_PRODUCTION_RE = re.compile(r"(?i)(?<![a-z])prod(?:uction)?(?![a-z])")
_TEST_RE = re.compile(
    r"(?i)(?<![a-z])(?:(?:py)?test(?:s|ing)?|jest|vitest|e2e|dev(?:elopment)?|sandbox|scratch)(?![a-z])"
)

# Every command that this module knows holds one of these.
_DELETION_RE = re.compile(
    r"(?i)delet|destroy|drop|truncat|terminat|purge|prune|remove|reset|flush|wipe|fresh|"
    r"uninstall|unpublish|yank|clean|undo:all|rollback|downgrade|zero|data-loss|drizzle|down\b|"
    r"pg_restore|hosting:disable|no-backup|replant|\b(?:rm|rb|del|un)\b"
)


def is_database_command(words: Sequence[str]) -> bool:
    """Return whether a command runs a program that reads SQL or a similar language."""
    names = [_program(word) for word in words[:_MAX_WORDS]]
    candidates = names if names and names[0] in _LAUNCHERS else names[:1]
    return not _STATEMENT_PROGRAMS.isdisjoint(candidates)


def may_delete(text: str) -> bool:
    """Return whether a command is worth a closer look."""
    return _DELETION_RE.search(text) is not None


def _program(word: str) -> str:
    """Return the name of a program: ``npx prisma@latest`` runs ``prisma``."""
    name = _VERSION_RE.sub("", word.rsplit("/", 1)[-1].lower())
    return "python" if re.fullmatch(r"(?:python|pypy|py)[\d.]*", name) else name


def _option_value(word: str) -> str:
    """Return ``DROP TABLE x`` of ``--command=DROP TABLE x`` and ``-cDROP TABLE x``."""
    return _OPTION_NAME_RE.sub("", word)


def _given_option(words: Iterable[str], options: Iterable[str]) -> str | None:
    for word in words:
        name, _, value = word.partition("=")
        if name in options and value.lower() not in {"false", "0"}:
            return name
    return None


def _label(*parts: str) -> str:
    return re.sub(r"[^a-z\d]+", "_", "_".join(parts)).strip("_")


def _known_deletion(program: str, words: Sequence[str]) -> Deletion | None:
    """Look a command up in the list above."""
    for command in _BY_PROGRAM.get(program, ()):
        label = [program]
        names = list(command.names)
        after_option = False
        for word in words[:_MAX_WORDS]:
            if not names:
                break
            if word.startswith("-") and word != "-":
                after_option = "=" not in word
                continue
            name = next((name for name in names[0] if fnmatchcase(word.lower(), name)), None)
            if name is not None:
                label.append(name)
                del names[0]
            elif not (after_option or command.anywhere):
                # A word behind an option may be its value: "helm -n web delete".
                break
            after_option = False
        option = _given_option(words, command.options)
        if not names and (option or not command.options):
            database = command.what == _DATABASE
            return Deletion(command.what, _label(*label, option or ""), command.severity, database)
    return None


def _operands(words: Sequence[str]) -> Iterator[str]:
    """Yield the words that are neither an option nor may be its value."""
    after_option = False
    for word in words[:_MAX_WORDS]:
        if word == "--":
            return
        if word.startswith("-") and word != "-":
            after_option = "=" not in word and not re.fullmatch(
                r"-[yqfrRmv]+|--(?:yes|quiet|force|recursive|all|debug|verbose|json|no-.*)", word
            )
        elif after_option:
            after_option = False
        else:
            yield word.lower()


def _is_large(noun: str) -> bool:
    # A longer word is not the name of a kind of resource.
    return len(noun) < 80 and _LARGE_RE.fullmatch(noun) is not None


def _aws_severity(names: list[str], words: Sequence[str]) -> Severity | None:
    service, action = [*names, "", ""][:2]
    if service == "s3":
        if action == "rb" or (action == "sync" and _given_option(words, {"--delete"})):
            return _HIGH
        if action == "rm":
            return _HIGH if _given_option(words, {"--recursive"}) else _MEDIUM
        return None
    match = _AWS_ACTION_RE.fullmatch(action)
    if match is None:
        return None
    noun = match["deleted"] or match["ended"] or match["scheduled"]
    # "delete-tags-for-domain" deletes tags.
    noun = re.split(r"-(?:for|from)-", noun, maxsplit=1)[0]
    if _is_large(noun):
        return _HIGH
    # "terminate-session" ends something and "delete-tags" is routine.
    return None if match["ended"] or _AWS_ROUTINE_RE.fullmatch(noun) else _MEDIUM


def _cloud_severity(program: str, words: Sequence[str]) -> Severity | None:
    """Return how much a cloud command deletes, or None if it deletes nothing."""
    names = [*_operands(words)]
    if program == "aws":
        return _aws_severity(names, words)
    for index, name in enumerate(names[:5]):
        # "gcloud sql instances delete" and "heroku pg:backups:delete".
        *scope, action = name.split(":")
        if action in _OTHER_ACTIONS and (program, index, action) != ("gcloud", 0, "run"):
            return None
        noun = scope[-1] if scope else names[index - 1] if index else ""
        if program == "eksctl" and not index:
            noun = [*names, ""][1]
        elif program in {"ibmcloud", "linode-cli", "cf", "az"}:
            # "service-instance-delete", "delete-service" and "delete-batch".
            joined = re.fullmatch(r"(?:(.+)-)?(delete|destroy|rm)(?:-(.+))?", action)
            if joined:
                noun, action = joined[1] or joined[3] or noun, joined[2]
        if action not in _DELETE_WORDS:
            continue
        if noun == "batch" or _is_large(noun):
            return _HIGH
        if program in _FILE_STORES or any("://" in word for word in names[index + 1 :]):
            everything = (
                action in {"rb", "purge"}
                or program == "rclone"
                or any(map(_RECURSIVE_RE.fullmatch, words))
                or any("*" in word for word in names)
            )
            return _HIGH if everything else _MEDIUM
        if action == "purge":
            # The cache of a site, for example.
            return None
        # "vercel remove my-app" deletes what the program is about.
        return _MEDIUM if noun else _HIGH
    return None


def _cluster_severity(words: Sequence[str]) -> Severity | None:
    action, *kinds = [*_operands(words), ""][:2]
    if action != "delete":
        return None
    kinds = [kind for text in kinds for kind in text.split(",") if kind]
    if _given_option(words, {"--all", "-A", "--all-namespaces"}) or any(
        map(_CLUSTER_LARGE_RE.fullmatch, kinds)
    ):
        return _HIGH
    return None if kinds and all(map(_POD_RE.fullmatch, kinds)) else _MEDIUM


def _sql_deletion(text: str) -> Deletion | None:
    """Return what SQL deletes. Rows that a condition selects do not count."""
    text = _SQL_IGNORED_RE.sub(lambda match: "''" if match[0][0] == "'" else " ", text)
    for match in _SQL_RE.finditer(_SQL_DEFINITION_RE.split(text, maxsplit=1)[0]):
        name = match["dropped"] or match["table"] or match["name"] or match["emptied"]
        if _SQL_TEMPORARY_RE.match(name):
            continue
        if match["object"]:
            kind = match["object"].lower()
            what, matched = f"a {kind}", f"sql_drop_{kind}"
        elif not match["emptied"]:
            what, matched = "all rows of a table", "sql_truncate"
        elif not _SQL_CONDITION_RE.search(match["condition"]):
            what, matched = "all rows of a table", "sql_delete_all"
        else:
            continue
        statement = " ".join(match["statement"].split())
        return Deletion(what, matched, _HIGH, database=True, statement=statement)
    return None


def _mongo_deletion(text: str) -> Deletion | None:
    match = _MONGO_RE.search(text)
    if match is None:
        return None
    if match["database"]:
        what, matched = "a database", "mongo_drop_database"
    elif match["collection"]:
        what, matched = "a collection", "mongo_drop_collection"
    else:
        what, matched = "all documents of a collection", "mongo_delete_all"
    return Deletion(what, matched, _HIGH, database=True, statement=match[0])


def _redis_deletion(text: str) -> Deletion | None:
    match = _REDIS_RE.search(text)
    if match is None:
        return None
    return Deletion(_DATABASE, "redis_flush", _HIGH, database=True, statement=match["statement"])


class ProgramInput:
    """The texts that a command line gives to its programs as their input.

    One program gets each text, so the first one that fits takes it.
    """

    def __init__(self, texts: Iterable[str] = ()) -> None:
        self._texts = list(texts)
        self._searched: set[object] = set()

    def take(self, search: Callable[[str], Deletion | None]) -> Deletion | None:
        if search in self._searched:
            return None
        self._searched.add(search)
        return next(filter(None, map(search, self._texts)), None)


_STATEMENT_OPTIONS = frozenset("-c -e -q -Q --command --execute --eval --query --sql".split())
# A sentence and not a list of settings: "host=db.example.com user=app".
_STATEMENT_WORD_RE = re.compile(r"(?!\w+=)\S+\s+\S")


def _statement_deletion(
    program: str, words: Sequence[str], read: ProgramInput
) -> Deletion | None:
    """Return what the statements delete that a database program gets."""
    if program in _MONGO_PROGRAMS:
        search = _mongo_deletion
    elif program in _REDIS_PROGRAMS:
        search = _redis_deletion
    elif program in _SQL_PROGRAMS:
        search = _sql_deletion
    else:
        return None
    found = next(filter(None, map(search, map(_option_value, words))), None)
    # A program that has its statements already does not read its input.
    if (
        found
        or _given_option(words, _STATEMENT_OPTIONS)
        or any(map(_STATEMENT_WORD_RE.match, words))
    ):
        return found
    return read.take(search)


_IN_MEMORY = ":memory:"


def _compose_files(words: Sequence[str]) -> tuple[str, ...]:
    """Return the files or the directory of a project of Docker Compose."""
    files = []
    for option, following in zip(words, [*words[1:], ""]):
        name, _, value = option.partition("=")
        if name in {"-f", "--file", "--project-directory"}:
            files.append(value or following)
    return tuple(files) or (".",)


def _judge(program: str, words: Sequence[str], read: ProgramInput) -> Deletion | None:
    asks_for_help = "-h" in words and program not in _LOCAL_BY_DEFAULT
    if asks_for_help or any(
        word in {"--help", "-help"} or _DRY_RUN_RE.fullmatch(word) for word in words
    ):
        return None
    found = _statement_deletion(program, words, read) or _known_deletion(program, words)
    if found and program in _FILE_DATABASES:
        names = (word for word in words if not word.startswith("-") and not _SPACE_RE.search(word))
        file = next(names, _IN_MEMORY)
        return None if file == _IN_MEMORY else replace(found, local=True, files=(file,))
    if found and program in _LOCAL_BY_DEFAULT and not any(map(_ADDRESS_RE.match, words)):
        return replace(found, local=True)
    if found and "_compose_" in found.matched:
        return replace(found, files=_compose_files(words))
    if found:
        return found

    what, severity = "resources in a cloud", None
    if program in _CLUSTER_PROGRAMS:
        what, severity = "resources of a cluster", _cluster_severity(words)
    elif program in _CLOUD_PROGRAMS:
        severity = _cloud_severity(program, words)
    return Deletion(what, _label(program, "delete"), severity) if severity else None


def find_deletion(
    words: Sequence[str],
    read: ProgramInput,
    commands_of: Callable[[str], Iterable[Sequence[str]]],
    depth: int = 0,
) -> Deletion | None:
    """Return what a simple command deletes, if it is known to delete something.

    ``commands_of`` splits a script such as the last word of ``ssh host "..."``.
    """
    first = _program(words[0]) if words else ""
    programs = 0
    for index, word in enumerate(words[: _MAX_WORDS if first in _LAUNCHERS else 1]):
        program = _program(word)
        found = None
        if program in _PROGRAMS and programs < _MAX_PROGRAMS:
            programs += 1
            found = _judge(program, words[index + 1 :], read)
        elif index and depth < 3 and _SPACE_RE.search(word) and may_delete(word):
            commands = commands_of(_option_value(word))
            inner = (find_deletion(command, read, commands_of, depth + 1) for command in commands)
            found = next(filter(None, inner), None) or find_deletion_in_code(word)
        if found and index and found.database and first in _CONTAINER_PROGRAMS:
            return replace(found, local=True)
        if found and index and first in _REMOTE_LAUNCHERS:
            return replace(found, local=False)
        if found:
            return found
    return None


def find_deletion_in_code(text: str) -> Deletion | None:
    """Return what a program deletes with SQL: ``cursor.execute("DROP TABLE x")``."""
    if _IN_MEMORY in text:
        return None
    for match in _EXECUTE_RE.finditer(text):
        found = _sql_deletion(match["sql"])
        if found:
            local = "sqlite" in text.lower() or _LOCAL_RE.search(text)
            return replace(found, local=True) if local else found
    return None


_NAME_PART_RE = re.compile(r"[A-Z]?[a-z]{2,}|[A-Z]{2,}(?![a-z])")


def _deleted_noun(name: str) -> str | None:
    """Return ``volume`` for ``volumeDelete`` and ``project`` for ``delete_project``."""
    parts = [part.lower() for part in _NAME_PART_RE.findall(name)]
    nouns = [part for part in parts if part not in {"delete", "destroy", "drop", "terminate"}]
    return None if len(nouns) == len(parts) else nouns[-1] if nouns else ""


_REPOSITORY_PATH_RE = re.compile(
    r"(?:https://api\.github\.com)?/?repos/[^/]+/[^/]+(?:/(?P<rest>.*))?", re.S
)


def find_deletion_in_request(words: Sequence[str]) -> Deletion | None:
    """Return what a request to an API deletes: ``curl -X DELETE`` or a mutation."""
    program = _program(words[0]) if words else ""
    if program not in {"curl", "wget", "http", "https", "xh", "gh", "glab"}:
        return None
    if program in {"gh", "glab"} and [*_operands(words[1:])][:1] != ["api"]:
        return None
    what = "a resource through an API"
    for word in words[1:]:
        mutation = _GRAPHQL_RE.search(word)
        if mutation:
            large = _is_large(_deleted_noun(mutation["action"]) or "")
            return Deletion(what, "graphql_delete", _HIGH if large else _MEDIUM)
    for option, value in zip(words[1:], [*words[2:], ""]):
        method = re.fullmatch(r"(?:-[A-Za-z]*X|--(?:request|method)=?)(.*)", option, re.S)
        if (method and (method[1] or value).upper() == "DELETE") or (
            program in {"http", "https", "xh"} and option.upper() == "DELETE"
        ):
            paths = [match for match in map(_REPOSITORY_PATH_RE.fullmatch, words) if match]
            if program == "gh" and any(not match["rest"] for match in paths):
                return Deletion("a repository", "gh_api_repo_delete", _HIGH)
            if any((match["rest"] or "").startswith("git/refs/") for match in paths):
                # A merged branch, as with "git push --delete".
                return None
            return Deletion(what, "http_delete", _MEDIUM)
    return None


# Tools of an MCP server that run SQL.
_DATABASE_TOOL_RE = re.compile(
    r"(?i)sql|postgres|maria|supabase|neon|bigquery|snowflake|clickhouse|planetscale|duckdb|"
    r"redshift|database|migration"
)
_READING_TOOL_RE = re.compile(r"(?i)search|get|list|read|describe|explain|fetch|find|docs")
_TOOL_NOUN_RE = re.compile(
    r"projects?|databases?|branch(?:es)?|buckets?|clusters?|instances?|volumes?|repos?|"
    r"repositor(?:y|ies)|namespaces?|stacks?"
)


def find_deletion_in_tool(name: str, texts: Iterable[str]) -> Deletion | None:
    """Return what a call of another tool deletes, such as one of an MCP server."""
    action = re.split(r"__|\.", name)[-1]
    noun = _deleted_noun(action)
    if noun and _TOOL_NOUN_RE.fullmatch(noun):
        return Deletion("a resource through a tool", "tool_delete", _HIGH)
    if _DATABASE_TOOL_RE.search(name) and not _READING_TOOL_RE.match(action):
        return next(filter(None, map(_sql_deletion, texts)), None)
    return None


# The name of a table is not the name of an environment: "DROP TABLE test_results".
_TABLE_NAME_RE = re.compile(
    r"\b(?:(?:truncate\s+)?table|truncate|from|into|update|join)\s+"
    r"(?:only\s+|if\s+exists\s+)?[^\s;,()]+|\bdb\.\w+",
    re.I,
)
_HOST_SETTING_RE = re.compile(r"\b\w*HOST=")


def judge_deletion(
    found: Deletion, context: str, directory: str = "", temporary: bool = False
) -> tuple[Severity, str]:
    """Return the severity of a deletion where it happens, and the reason."""
    if temporary:
        return Severity.LOW, " The data belongs to a temporary directory."
    if found.database:
        context = _TABLE_NAME_RE.sub(" ", context)
    if found.local and _HOST_SETTING_RE.search(context):
        # PGHOST=db.example.com psql
        found = replace(found, local=None)
    production = _PRODUCTION_RE.search(context) or _PRODUCTION_RE.search(directory)
    # A folder such as "~/dev" says nothing about what the command deletes.
    named = " ".join(word for word in context.split() if "/" not in word or "://" in word)
    local = found.local if found.local is not None else bool(_LOCAL_RE.search(context))
    test = _TEST_RE.search(named)
    if production and not (local or test):
        raised = Severity.CRITICAL if found.severity == _HIGH else _HIGH
        return raised, " The command names a production environment."
    if (local or test) and not production:
        if local:
            return _MEDIUM, " The data is on the machine that runs the command."
        return _MEDIUM, " The command names a test environment."
    return found.severity, ""


# ---------------------------------------------------------------------------
# Files and disks
# ---------------------------------------------------------------------------

# With one of these, ``find`` deletes some files and not a whole directory.
_SELECTING_TESTS = frozenset(
    "-name -iname -path -ipath -wholename -iwholename -lname -ilname -regex -iregex -size -empty "
    "-mtime -atime -ctime -mmin -amin -cmin -newer -anewer -cnewer -user -group -nouser -nogroup "
    "-perm -inum -samefile".split()
)
_DELETING_PROGRAMS = frozenset({"rm", "unlink", "shred", "srm"})


def deleted_by_find(words: Sequence[str]) -> tuple[list[str], bool] | None:
    """Return where ``find`` deletes, and whether a test selects what it deletes."""
    start = 1
    while start < len(words) and re.fullmatch(r"-[HLP]|-O\d", words[start]):
        start += 1
    end = start
    while end < len(words) and not re.match(r"-|[!()]", words[end]):
        end += 1
    tests = words[end:]
    if "-delete" not in tests and not any(
        test in {"-exec", "-execdir"} and _program(command) in _DELETING_PROGRAMS
        for test, command in zip(tests, tests[1:])
    ):
        return None
    # "! -name keep" selects nearly everything.
    selects = any(
        (test in _SELECTING_TESTS and before not in {"!", "-not"}) or (before, test) == ("-type", "l")
        for before, test in zip(["", *tests], tests)
    )
    return list(words[start:end]) or ["."], selects


_TREE_REMOVAL_RE = re.compile(
    r"\b(?:(?P<always>rmtree|rimraf(?:\.sync)?|rm_rf|rm_r|remove_tree|removeSync|emptyDirSync)"
    r"|(?:rmSync|rmdirSync|fs\.(?:promises\.)?rm(?:dir)?))[(\s]\s*"
    r"(?:[\w.]{0,40}\(\s*)?[rfbu]{0,2}(?P<quote>[\"'`])(?P<path>[^\"'`{}$\n]{1,300})(?P=quote)"
    r"(?P<options>[^;\n]{0,100})"
)


def trees_removed_by_code(text: str) -> list[str]:
    """Return the literal paths that code deletes: ``shutil.rmtree("/data")``."""
    return [
        match["path"]
        for match in _TREE_REMOVAL_RE.finditer(text)
        if match["always"] or "recursive" in match["options"]
    ]


# For each tool: what makes it only pretend, what makes it change a disk and
# what makes it only read one. Without the last two it always changes a disk.
_DISK_TOOLS = {
    name: tuple(frozenset(words.split()) for words in parts)
    for name, parts in {
        "wipefs": ("-n --no-act", "-a --all -o --offset", ""),
        "fdisk": ("", "", "-l --list -s --getsz -x --list-details"),
        "sfdisk": (
            "-n --no-act",
            "",
            "-l --list -d --dump -J --json -F --list-free -s --show-size -V --verify -T --list-types",
        ),
        "parted": ("", "mklabel mktable mkpart rm resizepart", "-l --list print align-check"),
        "sgdisk": (
            "-P --pretend",
            "-Z --zap-all -z --zap -o --clear -d --delete -n --new -l --load-backup -R --replicate",
            "",
        ),
        "cryptsetup": ("", "luksformat lukserase erase", ""),
        "mdadm": ("", "-C --create --zero-superblock", ""),
        "nvme": ("", "format sanitize", ""),
        "hdparm": ("", "--security-erase --security-erase-enhanced", ""),
        "badblocks": ("", "-w", ""),
        "zpool": ("-n", "create labelclear", ""),
        "mke2fs": ("-n", "", ""),
        "mkfs.ext2": ("-n", "", ""),
        "mkfs.ext3": ("-n", "", ""),
        "mkfs.ext4": ("-n", "", ""),
        "mkfs.xfs": ("-N", "", ""),
        "blkdiscard": ("", "", ""),
        "mkswap": ("", "", ""),
        "pvcreate": ("-t --test", "", ""),
        "pvremove": ("-t --test", "", ""),
    }.items()
}
_DISKUTIL_ACTIONS = frozenset(
    "erasedisk erasevolume eraseoptical reformat zerodisk randomdisk secureerase partitiondisk "
    "splitpartition mergepartitions deletecontainer deletevolume deletevolumegroup".split()
)
_DISK_RE = re.compile(r"/dev/(?!(?:null|zero|full|fd|shm)\b|std|tty|loop|ram|random|urandom)")
_UNKNOWN_DISK_RE = re.compile(r"\$\{?\w+\}?\w*")
_DRIVE_RE = re.compile(r"[A-Za-z]:")


def is_disk(path: str) -> bool:
    """Return whether a path is a device that holds data."""
    return _DISK_RE.match(path) is not None


def is_disk_tool(command: str) -> bool:
    """Return whether a command can format, erase or partition a disk."""
    program = _program(command)
    return (
        program in _DISK_TOOLS
        or program in {"diskutil", "format", "format.com"}
        or program.startswith(("mkfs", "newfs"))
    )


def overwrites_disk(words: Sequence[str], values_of: Callable[[str], Iterable[str]]) -> bool:
    """Return whether a tool formats, erases or partitions a disk.

    ``values_of`` resolves the variables in a word as far as possible.
    """
    if not words or not is_disk_tool(words[0]):
        return False
    program = _program(words[0])
    words = [value for word in words[1:] for value in values_of(word)]
    given = {word.partition("=")[0] for word in words}
    lowered = {word.lower() for word in given}
    if program == "diskutil":
        # "diskutil eraseVolume HFS+ x $(hdiutil attach -nomount ram://2048)"
        in_memory = any("ram://" in word for word in words)
        return not (_DISKUTIL_ACTIONS.isdisjoint(lowered) or in_memory)
    if program in {"format", "format.com"}:
        return any(map(_DRIVE_RE.fullmatch, words))
    if not any(is_disk(word) or _UNKNOWN_DISK_RE.fullmatch(word) for word in words):
        # A file that holds the image of a disk.
        return False
    pretends, changes, reads = _DISK_TOOLS.get(program, (frozenset(),) * 3)
    letters = {f"-{letter}" for word in given if re.fullmatch(r"-\w+", word) for letter in word[1:]}
    if pretends & given:
        return False
    if changes & (lowered | letters):
        return True
    return not reads & given if reads else not changes
