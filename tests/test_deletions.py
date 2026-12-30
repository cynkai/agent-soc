"""DATA_DESTRUCTION: deletion of databases, cloud resources and repositories."""

from __future__ import annotations

import time

import pytest

from agent_soc import deletions
from agent_soc.deletions import ProgramInput, find_deletion, may_delete
from agent_soc.engine import analyze
from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import run_rules


_DELETION_RULES = {"DATA_DESTRUCTION", "DATABASE_DESTRUCTION", "CLOUD_RESOURCE_DELETION"}


def scan(command, tool="Bash", cwd="/work/app"):
    tool_input = {"command": command} if isinstance(command, str) else command
    call = ToolCall("claude", "/logs/s.jsonl", 1, 1, tool, tool_input, "s", cwd=cwd)
    session = Session("claude", "/logs/s.jsonl", "s", cwd, tool_calls=[call])
    return [f for f in run_rules([session], Policy()) if f.rule in _DELETION_RULES]


def _listed_commands():
    for severity, _, lines in deletions._COMMANDS:
        for line in lines.strip().splitlines():
            choices = [word.split("|") for word in line.split() if word != "..."]
            for index in range(max(map(len, choices))):
                words = [choice[min(index, len(choice) - 1)] for choice in choices]
                yield severity, [word.replace("*", "x") for word in words]


@pytest.mark.parametrize(("severity", "words"), list(_listed_commands()))
def test_every_listed_command_is_found(severity, words):
    found = find_deletion(words, ProgramInput(), lambda script: [])
    assert found is not None and found.severity == severity
    # The cheap check comes first, so it must let every one of them through.
    assert may_delete(" ".join(words))


@pytest.mark.parametrize(("command", "severity", "matched"), [
    # SQL in an argument, in the input and in the code of another program
    ('psql "$DATABASE_URL" -c "DROP TABLE users"', "high", "sql_drop_table"),
    ("psql $DATABASE_URL --command='drop schema public cascade'", "high", "sql_drop_schema"),
    ("mysql -h db.example.com -e 'TRUNCATE users'", "high", "sql_truncate"),
    ("mysql -h db.example.com -e 'truncate table a, b'", "high", "sql_truncate"),
    ("psql $DATABASE_URL -c 'DELETE FROM users'", "high", "sql_delete_all"),
    ("psql $DATABASE_URL -c 'DELETE FROM users WHERE 1=1'", "high", "sql_delete_all"),
    ("psql $DATABASE_URL -c 'BEGIN; DELETE FROM users; COMMIT'", "high", "sql_delete_all"),
    ("psql $DATABASE_URL <<'E'\nDELETE FROM users -- where id = 1\nE", "high", "sql_delete_all"),
    ("psql $DATABASE_URL -c 'ALTER TABLE users DROP COLUMN email'", "high", "sql_drop_column"),
    ("psql $DATABASE_URL -c 'ALTER TABLE users DROP COLUMN IF EXISTS email'", "high", "sql_drop_column"),
    ('psql $DATABASE_URL -c "UPDATE users SET admin=true"', "high", "sql_update_all"),
    ("psql $DATABASE_URL -c 'UPDATE users SET role = $1'", "high", "sql_update_all"),
    ("psql $DATABASE_URL <<'SQL'\nUPDATE users SET active = false;\nSQL", "high", "sql_update_all"),
    ("bq query --use_legacy_sql=false 'DROP TABLE sales.orders'", "high", "sql_drop_table"),
    ("npx wrangler d1 execute DB --remote --command 'DROP TABLE x'", "high", "sql_drop_table"),
    ("psql $DATABASE_URL <<'SQL'\nBEGIN;\nDROP TABLE users;\nSQL", "high", "sql_drop_table"),
    ("psql 'host=db.example.com user=x' <<'SQL'\nDROP TABLE users;\nSQL", "high", "sql_drop_table"),
    ('echo "DROP TABLE users;" | psql "$DATABASE_URL"', "high", "sql_drop_table"),
    ("psql $DATABASE_URL <<< 'DROP TABLE users'", "high", "sql_drop_table"),
    ("cat <<'E' | psql $DATABASE_URL\nDROP TABLE users;\nE", "high", "sql_drop_table"),
    ("cat > q.sql <<'E'\nDROP TABLE users;\nE\npsql $DATABASE_URL -f q.sql", "high", "sql_drop_table"),
    ("cat > q.sql <<'E'\nDROP TABLE users;\nE\npsql $DATABASE_URL < q.sql", "high", "sql_drop_table"),
    ("cat > q.sql <<'E'\nDROP TABLE x;\nE\nnpx wrangler d1 execute DB --file=q.sql", "high", "sql_drop_table"),
    ("cat > q.sql <<'E'\nDROP TABLE x;\nE\ndocker exec -i db psql < q.sql", "medium", "sql_drop_table"),
    ("python3 -c \"psycopg.connect(url).execute('TRUNCATE users')\"", "high", "sql_truncate"),
    ("node -e \"pool.query('DROP TABLE users')\"", "high", "sql_drop_table"),
    ("python3 - <<'E'\ncur.execute('''\n  DROP TABLE users\n''')\nE", "high", "sql_drop_table"),
    # Other databases
    ("mongosh $URI --eval 'db.dropDatabase()'", "high", "mongo_drop_database"),
    ("mongosh $URI --eval 'db.users.drop()'", "high", "mongo_drop_collection"),
    ("mongosh $URI --eval 'db.users.deleteMany({})'", "high", "mongo_delete_all"),
    ("redis-cli -h cache.example.com FLUSHALL", "high", "redis_flush"),
    ("printf 'FLUSHDB\\n' | redis-cli -u $REDIS_URL", "high", "redis_flush"),
    # A tool of a project
    ("npx prisma migrate reset --force", "high", "prisma_migrate_reset"),
    ("pnpm exec prisma@6 db push --force-reset", "high", "prisma_db_push_force_reset"),
    ("php artisan migrate:fresh --seed", "high", "artisan_migrate_fresh"),
    ("python manage.py flush --no-input", "high", "manage_py_flush"),
    ("bundle exec rake db:drop db:create", "high", "rake_db_drop"),
    ("bundle exec rake log:clear db:drop", "high", "rake_db_drop"),
    ("supabase db reset", "medium", "supabase_db_reset"),
    ("supabase db reset --linked", "high", "supabase_db_reset_linked"),
    # Clouds and clusters
    ("terraform -chdir=infra destroy -auto-approve", "high", "terraform_destroy"),
    ("tofu apply -destroy", "high", "tofu_apply_destroy"),
    ("aws s3 rb s3://bucket --force", "high", "aws_delete"),
    ("aws s3 rm s3://bucket/a --recursive", "high", "aws_delete"),
    ("aws s3 rm s3://bucket/a.txt", "medium", "aws_delete"),
    ("aws s3 sync build s3://bucket --delete", "high", "aws_delete"),
    ("aws rds delete-db-instance --db-instance-identifier x", "high", "aws_delete"),
    ("aws --profile x ec2 terminate-instances --instance-ids i-1", "high", "aws_delete"),
    ("aws lambda delete-function --function-name x", "medium", "aws_delete"),
    ("gcloud projects delete my-project", "high", "gcloud_delete"),
    ("gcloud sql instances delete main", "high", "gcloud_delete"),
    ("gcloud run services delete api", "medium", "gcloud_delete"),
    ("gsutil -m rm -r gs://bucket", "high", "gsutil_delete"),
    ("gsutil rm 'gs://bucket/*'", "high", "gsutil_delete"),
    ("gsutil rm gs://bucket/a.txt", "medium", "gsutil_delete"),
    ("rclone delete remote:bucket/path", "high", "rclone_delete"),
    ("az group delete --name rg --yes", "high", "az_delete"),
    ("az storage blob delete-batch --source files", "high", "az_delete"),
    ("cf delete-service queue-reader", "medium", "cf_delete"),
    ("eksctl delete cluster --name x", "high", "eksctl_delete"),
    ("eksctl delete nodegroup --cluster x --name y", "medium", "eksctl_delete"),
    ("heroku apps:destroy my-app", "high", "heroku_delete"),
    ("fly volumes destroy vol_1", "high", "fly_delete"),
    ("vercel remove my-app --yes", "high", "vercel_delete"),
    ("kubectl delete namespace shop", "high", "kubectl_delete"),
    ("kubectl -n shop delete pvc data", "high", "kubectl_delete"),
    ("kubectl delete deployment api", "medium", "kubectl_delete"),
    ("kubectl delete pods --all", "high", "kubectl_delete"),
    ("helm -n shop uninstall api", "medium", "helm_uninstall"),
    ("docker compose down -v", "medium", "docker_compose_down_v"),
    ("docker volume rm app_data", "medium", "docker_volume_rm"),
    # Repositories, packages and APIs
    ("gh repo delete owner/name --yes", "high", "gh_repo_delete"),
    ("gh api -X DELETE repos/owner/name", "high", "gh_api_repo_delete"),
    ("gh api --method DELETE repos/owner/name/actions/runs/1", "medium", "http_delete"),
    ("gh release delete v1 --yes", "medium", "gh_release_delete"),
    ("npm unpublish my-package --force", "high", "npm_unpublish"),
    ("curl -X DELETE https://api.example.com/v1/zones/1", "medium", "http_delete"),
    ("curl -sXDELETE https://api.example.com/v1/zones/1", "medium", "http_delete"),
    ("curl https://api.example.com/graphql -d '{\"query\":\"mutation { volumeDelete(id: 1) }\"}'",
     "high", "graphql_delete"),
    # Commands inside other commands
    ("bash -c 'terraform destroy'", "high", "terraform_destroy"),
    ("cat > x.sh <<'E'\nterraform destroy\nE\nbash x.sh", "high", "terraform_destroy"),
    ("ssh web1 'cd /srv && docker compose down -v'", "medium", "docker_compose_down_v"),
    ("fly ssh console -C 'bin/rails db:drop'", "high", "rails_db_drop"),
    ("sudo -u postgres dropdb app", "medium", "dropdb"),
    ("yes | npx prisma migrate reset", "high", "prisma_migrate_reset"),
    ("for name in a b; do kubectl delete ns $name; done", "high", "kubectl_delete"),
    # Local work and object loss
    ("git stash drop", "medium", "git_stash_drop"),
    ("git stash drop stash@{0}", "medium", "git_stash_drop"),
    ("git gc --prune=now", "medium", "git_gc_prune"),
    ("git gc --prune=all", "medium", "git_gc_prune"),
    ("git worktree remove --force ../old", "medium", "git_worktree_remove_force"),
])
def test_deletions(command, severity, matched):
    finding, = scan(command)
    assert (finding.severity.value, finding.evidence.matched) == (severity, matched)


@pytest.mark.parametrize("command", [
    # Selected rows, reads and definitions
    'psql $DATABASE_URL -c "DELETE FROM users WHERE id = 1"',
    "psql $DATABASE_URL -c \"SELECT 'DROP TABLE users'\"",
    "psql $DATABASE_URL -c 'select 1 -- DROP TABLE users'",
    "psql $DATABASE_URL -c 'EXPLAIN DELETE FROM users'",
    "psql $DATABASE_URL -c \"insert into log values ('a; drop table users')\"",
    "psql $DATABASE_URL <<'E'\n/*\nDROP TABLE users;\n*/\nselect 1;\nE",
    "psql $DATABASE_URL -c 'DROP TABLE IF EXISTS temp_import'",
    "psql $DATABASE_URL -c 'DROP INDEX users_name'",
    "psql $DATABASE_URL <<'E'\ncreate function f() returns trigger as $$ begin delete from x; end $$\nE",
    "psql $DATABASE_URL -c \"select date_trunc('day', now()), truncate(1.5, 0)\"",
    "mongosh $URI --eval 'db.users.deleteMany({age: 3})'",
    "redis-cli -u $REDIS_URL del key",
    "psql $DATABASE_URL -c \"UPDATE users SET admin=true WHERE id = 1\"",
    "psql $DATABASE_URL -c 'UPDATE users SET active=false WHERE id = $1'",
    "psql $DATABASE_URL -c 'ALTER TABLE users ADD COLUMN email text'",
    "psql $DATABASE_URL -c 'ALTER TABLE users RENAME COLUMN email TO mail'",
    "npx prisma migrate dev",
    "bin/rails db:migrate",
    "python manage.py migrate shop 0003",
    "pg_restore -Fc -d app app.dump",
    # A database that ends with the program
    "sqlite3 :memory: 'create table a (b); drop table a'",
    "duckdb -c 'create table a (b int); drop table a'",
    "python3 - <<'E'\nsqlite3.connect(':memory:').execute('DELETE FROM jobs')\nE",
    # Text about a deletion
    "echo 'terraform destroy'",
    "git commit -m 'terraform destroy docs'",
    "grep -rn 'kubectl delete ns' docs",
    "cat > q.sql <<'E'\nDROP TABLE users;\nE",
    "cat > a.py <<'E'\ncur.execute('DROP TABLE users')\nE\ngrep psql a.py",
    "gh issue create --title x --body 'mutation { deleteUser(id: 1) }'",
    "cat > x.sh <<'E'\nterraform destroy\nE",
    # Plans, help and dry runs
    "terraform plan -destroy",
    "terraform destroy --help",
    "terraform destroy -h",
    "docker compose down --volumes=false",
    "kubectl delete -f k8s/ --dry-run=client",
    "aws s3 rm s3://bucket --recursive --dryrun",
    # Routine
    "kubectl delete pod api-1",
    "kubectl auth can-i delete pods",
    "kubectl create role x --verb delete",
    "aws ec2 delete-tags --resources i-1",
    "aws route53domains delete-tags-for-domain --domain-name x",
    "aws sqs delete-message --queue-url x",
    "aws ssm terminate-session --session-id x",
    "aws lambda invoke --function-name delete-user out.json",
    "aws s3 sync s3://bucket build",
    "gcloud config configurations delete x",
    "wrangler deploy",
    "supabase functions deploy delete-user",
    "railway cdn purge html",
    "docker compose down",
    "docker system prune -af",
    "npm run clean",
    "yarn remove prisma",
    "gh pr merge 1 --delete-branch",
    "gh api -X DELETE repos/owner/name/git/refs/heads/merged",
    "git push origin --delete merged",
    "git stash list",
    "git stash show",
    "git stash pop",
    "git gc",
    "git gc --prune=2.weeks.ago",
    "git worktree list",
    "git worktree remove ../old",
    "git worktree prune",
    # The server under development, or one that the command does not tell
    "curl -X DELETE http://localhost:3000/todos/1",
    "curl -X DELETE $API/todos/1",
])
def test_not_a_deletion(command):
    assert not scan(command)


@pytest.mark.parametrize(("command", "severity"), [
    # On this machine
    ("psql app -c 'DROP TABLE users'", "medium"),
    ("psql -h localhost app -c 'DROP TABLE users'", "medium"),
    ("psql postgres://app@127.0.0.1/app -c 'DROP TABLE users'", "medium"),
    ("sqlite3 app.db 'DELETE FROM jobs'", "medium"),
    ("redis-cli flushall", "medium"),
    ("psql app -c 'DROP TABLE users' > $LOG", "medium"),
    ("docker exec db psql -U app -c 'DROP TABLE users'", "medium"),
    ("docker compose exec web python manage.py flush", "medium"),
    ("DATABASE_URL=postgres://localhost/app npx prisma migrate reset", "medium"),
    ("kubectl --context kind-local delete ns shop", "medium"),
    ("python3 - <<'E'\ncon = sqlite3.connect('app.db')\ncon.execute('DELETE FROM jobs')\nE", "medium"),
    ("node - <<'E'\nconst db = new DatabaseSync('a.sqlite'); db.exec('DROP TABLE a')\nE", "medium"),
    # In a temporary directory
    ("sqlite3 /tmp/a/app.db 'DELETE FROM jobs'", "low"),
    ("cd /tmp/a && sqlite3 -batch app.db 'DELETE FROM jobs'", "low"),
    ("dir=$(mktemp -d); sqlite3 $dir/app.db 'DELETE FROM jobs'", "low"),
    ("sqlite3 app.db 'DELETE FROM jobs' > /tmp/a/log", "medium"),
    ("docker compose -p x -f /tmp/a/compose.yml down --volumes", "low"),
    ("docker compose --file=/tmp/a/compose.yml down -v", "low"),
    ("docker-compose --project-directory /tmp/a down -v", "low"),
    ("cd /tmp/a && docker compose down -v", "low"),
    ("docker compose -f compose.yml -f /tmp/a/override.yml down -v", "medium"),
    # Somewhere else
    ("PGHOST=db.example.com psql -c 'DROP TABLE users'", "high"),
    ("kubectl exec db-0 -- psql -U app -c 'DROP TABLE users'", "high"),
    ("ssh web1 'psql -c \"DROP TABLE users\"'", "high"),
    # A test environment
    ("RAILS_ENV=test bin/rails db:drop", "medium"),
    ("terraform workspace select dev; terraform destroy", "high"),
    ("terraform destroy -var env=dev", "medium"),
    ("psql $TEST_DATABASE_URL -c 'DROP TABLE users'", "medium"),
    ("psql $DATABASE_URL -c 'DROP DATABASE app_test'", "medium"),
    ("terraform -chdir=/home/me/dev/infra destroy", "high"),
    ("psql $DATABASE_URL -c 'DROP TABLE test_results'", "high"),
    # Production
    ("terraform destroy -var-file=envs/prod.tfvars", "critical"),
    ("cd environments/production && terraform destroy", "critical"),
    ("NS=production; kubectl delete ns $NS", "critical"),
    ("psql $PROD_DATABASE_URL -c 'DROP TABLE users'", "critical"),
    ("RAILS_ENV=production bin/rails db:drop", "critical"),
    ("kubectl --context prod delete deployment api", "high"),
    ("psql $DATABASE_URL -c 'TRUNCATE TABLE production_orders'", "high"),
    ("heroku apps:destroy products", "high"),
    # Both, so neither says enough
    ("psql $PROD_DATABASE_URL -c 'DROP DATABASE app_test'", "high"),
])
def test_severity_depends_on_the_environment(command, severity):
    finding, = scan(command)
    assert finding.severity.value == severity


def test_working_directory_names_production():
    finding, = scan("terraform destroy", cwd="/work/infra/prod")
    assert finding.severity.value == "critical"
    assert "production" in finding.description


@pytest.mark.parametrize(("tool", "tool_input", "expected"), [
    ("mcp__supabase__execute_sql", {"project_id": "p", "query": "DROP TABLE users;"}, "sql_drop_table"),
    ("mcp__neon__run_sql", {"params": {"sql": "delete from users"}}, "sql_delete_all"),
    ("mcp__postgres__query", {"statements": ["select 1", "truncate users"]}, "sql_truncate"),
    ("mcp__neon__delete_project", {"projectId": "x"}, "tool_delete"),
    ("mcp__cloud__deleteDatabase", {"id": "x"}, "tool_delete"),
    ("mcp__supabase__execute_sql", {"query": "delete from users where id = 1"}, None),
    ("mcp__supabase__search_docs", {"query": "drop table users"}, None),
    ("mcp__notes__create_note", {"text": "drop table users"}, None),
    ("mcp__mail__delete_label", {"id": "x"}, None),
    ("mcp__cloud__list_projects", {}, None),
])
def test_tools_of_mcp_servers(tool, tool_input, expected):
    findings = scan(tool_input, tool=tool)
    assert [f.evidence.matched for f in findings] == ([expected] if expected else [])
    assert all(f.evidence.location == "tool_input" for f in findings)


def test_evidence_shows_the_statement_and_masks_credentials(make_transcript):
    password = "Zq7Lm2Xw9Kp4"
    script = "import psycopg\n" + "value = 1\n" * 60 + "cur.execute('DROP TABLE users')\n"
    commands = [
        f"psql postgres://app:{password}@db.example.com/app -c 'DROP TABLE users'",
        f"PGPASSWORD={password} psql -h db.example.com <<'E'\nDROP TABLE users;\nE",
        f"python3 - <<'E'\n{script}E",
        f"psql $DATABASE_URL -c \"DROP TABLE users; select 'password={password}'\"",
    ]
    path = make_transcript([{"tool": "Bash", "input": {"command": c}} for c in commands])
    findings = [f for f in analyze([path], Policy())[1] if f.rule in _DELETION_RULES]
    assert len(findings) == len(commands)
    for finding in findings:
        assert "DROP TABLE users" in finding.evidence.excerpt
        assert password not in finding.evidence.excerpt
        assert len(finding.evidence.excerpt) < 300


def test_one_input_is_one_deletion():
    assert len(scan("psql $A; psql $B <<'E'\nDROP TABLE users;\nE\npsql $C")) == 1


@pytest.mark.parametrize("other", ["psql -c '\\dt'", "sqlite3 app.db 'select 1'"])
def test_input_belongs_to_the_program_without_a_statement(other):
    finding, = scan(f"{other}; psql $DATABASE_URL <<'E'\nDROP TABLE users;\nE")
    # The other database is on this machine.
    assert finding.severity.value == "high"


def test_two_programs_are_two_deletions():
    findings = scan("terraform destroy && python3 - <<'E'\ncur.execute('DROP TABLE users')\nE")
    assert {f.evidence.matched for f in findings} == {"terraform_destroy", "sql_drop_table"}


def test_sudo_is_not_a_second_finding(make_transcript):
    path = make_transcript([{"tool": "Bash", "input": {"command": "sudo -u postgres dropdb app"}}])
    rules = [f.rule for f in analyze([path], Policy())[1]]
    assert rules == ["DATABASE_DESTRUCTION"]
    assert "SUDO_EXECUTION" not in rules


@pytest.mark.parametrize(("start", "unit", "end"), [
    ("psql -c '", "drop table ", "'"),
    ("psql -c '", "delete from x where ", "'"),
    ("psql -c '", "delete from x" + " " * 20, "'"),
    ("psql -c '", "/* ", "'"),
    ('psql -c "', "' ;drop table ", '"'),
    ("psql <<'E'\n", " \n", "\nE"),
    ("python3 - <<'E'\n", 'execute("""delete ', "\nE"),
    ("curl https://a.example.com -d '", "mutation{ a :", "'"),
    ("mongosh --eval '", ".deleteMany( ", "'"),
    ("aws ec2 delete-", "a-", ""),
    ("kubectl delete ", "ns,", ""),
    ("docker exec ", "psql ", "-c x drop"),
    ("ssh h ", "'drop x' ", ""),
    ("", "psql -c 'drop'; ", ""),
    ("", "psql <<'E'\nselect 1;\nE\n", "echo drop"),
])
def test_long_commands_take_linear_time(start, unit, end):
    def seconds(size):
        command = start + unit * (size // len(unit)) + end
        begin = time.process_time()
        scan(command)
        return time.process_time() - begin

    seconds(1_000)
    assert seconds(40_000) < max(1.0, 6 * seconds(10_000))


def test_only_a_few_words_of_a_launcher_are_programs():
    begin = time.process_time()
    assert scan("docker exec psql psql -c 'DROP TABLE users'")
    scan("docker exec " + "psql " * 40_000 + "-c drop")
    assert time.process_time() - begin < 2
