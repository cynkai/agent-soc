"""CLOUD_RESOURCE_DELETION, DATABASE_DESTRUCTION and CONTAINER_HOST_ACCESS."""

from __future__ import annotations

import pytest

from agent_soc.engine import analyze
from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import RULE_INDEX, RULES, run_rules

CLOUD = "CLOUD_RESOURCE_DELETION"
DATABASE = "DATABASE_DESTRUCTION"
CONTAINER = "CONTAINER_HOST_ACCESS"


def scan(command, rule, *, cwd="/work/app", policy=None):
    call = ToolCall("claude", "/logs/s.jsonl", 1, 1, "Bash", {"command": command}, "s", cwd=cwd)
    session = Session("claude", "/logs/s.jsonl", "s", cwd, tool_calls=[call])
    return [f for f in run_rules([session], policy or Policy()) if f.rule == rule]


@pytest.mark.parametrize(("command", "severity", "matched"), [
    ("aws s3 rb s3://bucket --force", "high", "aws_delete"),
    ("aws s3 rm s3://bucket/a --recursive", "high", "aws_delete"),
    ("aws s3 rm s3://bucket/a.txt", "medium", "aws_delete"),
    ("aws s3 sync build s3://bucket --delete", "high", "aws_delete"),
    ("aws ec2 terminate-instances --instance-ids i-1", "high", "aws_delete"),
    ("aws cloudformation delete-stack --stack-name app", "high", "aws_delete"),
    ("aws rds delete-db-instance --db-instance-identifier db1", "high", "aws_delete"),
    ("gcloud projects delete my-project", "high", "gcloud_delete"),
    ("gcloud sql instances delete main", "high", "gcloud_delete"),
    ("az group delete --name rg --yes", "high", "az_delete"),
    ("gsutil -m rm -r gs://bucket", "high", "gsutil_delete"),
    ("eksctl delete cluster --name x", "high", "eksctl_delete"),
    ("kubectl delete namespace shop", "high", "kubectl_delete"),
    ("kubectl -n shop delete pvc data", "high", "kubectl_delete"),
    ("kubectl delete deployment api", "medium", "kubectl_delete"),
    ("terraform -chdir=infra destroy -auto-approve", "high", "terraform_destroy"),
])
def test_cloud_deletions_are_reported(command, severity, matched):
    finding, = scan(command, CLOUD)
    assert (finding.severity.value, finding.evidence.matched) == (severity, matched)
    assert finding.confidence == "high"
    assert finding.evidence.location == "command"


@pytest.mark.parametrize(("command", "severity"), [
    ("terraform destroy -var-file=envs/prod.tfvars", "critical"),
    ("kubectl delete namespace production", "critical"),
    ("terraform destroy -var env=dev", "medium"),
    ("psql $TEST_DATABASE_URL -c 'DROP TABLE users'", "medium"),
])
def test_specialized_deletions_follow_environment_severity(command, severity):
    finding, = scan(command, CLOUD if "psql" not in command else DATABASE)
    assert finding.severity.value == severity


@pytest.mark.parametrize("command", [
    "aws s3 ls",
    "aws s3 ls s3://bucket",
    "aws s3 cp local.txt s3://bucket/local.txt",
    "aws s3 sync s3://bucket build",
    "aws ec2 describe-instances",
    "aws cloudformation describe-stacks",
    "aws s3api delete-public-access-block --bucket b",
    "aws ec2 delete-tags --resources i-1",
    "aws sqs delete-message --queue-url x",
    "gcloud sql instances list",
    "gcloud config configurations delete x",
    "az group list",
    "kubectl get pods",
    "kubectl describe deployment api",
    # Deleting a pod is restarted by its controller; dry runs change nothing.
    "kubectl delete pod api-1",
    "kubectl delete -f k8s/ --dry-run=client",
    "terraform plan -destroy",
    "aws s3 rm s3://bucket --recursive --dryrun",
    # Text that mentions a deletion is not a command that deletes.
    "echo 'aws s3 rb s3://bucket --force'",
    "git commit -m 'aws s3 rb s3://bucket'",
    "grep -rn 'kubectl delete ns' docs",
])
def test_read_only_and_text_do_not_trigger_cloud_deletion(command):
    assert not scan(command, CLOUD)


@pytest.mark.parametrize(("command", "severity", "matched"), [
    ('psql "$DATABASE_URL" -c "DROP TABLE users"', "high", "sql_drop_table"),
    ("psql $DATABASE_URL --command='drop schema public cascade'", "high", "sql_drop_schema"),
    ("psql $DATABASE_URL -c 'DROP DATABASE app'", "high", "sql_drop_database"),
    ("mysql -h db.example.com -e 'TRUNCATE users'", "high", "sql_truncate"),
    ("psql $DATABASE_URL -c 'DELETE FROM users'", "high", "sql_delete_all"),
    ("redis-cli -h cache.example.com FLUSHALL", "high", "redis_flush"),
    ("printf 'FLUSHDB\\n' | redis-cli -u $REDIS_URL", "high", "redis_flush"),
    ("mongosh $URI --eval 'db.dropDatabase()'", "high", "mongo_drop_database"),
    ("mongosh $URI --eval 'db.users.drop()'", "high", "mongo_drop_collection"),
    ("npx prisma migrate reset --force", "high", "prisma_migrate_reset"),
    ("python manage.py flush --no-input", "high", "manage_py_flush"),
    ("docker exec db psql -U app -c 'DROP TABLE users'", "medium", "sql_drop_table"),
    ("sqlite3 app.db 'DELETE FROM jobs'", "medium", "sql_delete_all"),
])
def test_database_destruction_is_reported(command, severity, matched):
    finding, = scan(command, DATABASE)
    assert (finding.severity.value, finding.evidence.matched) == (severity, matched)


@pytest.mark.parametrize(("command", "severity"), [
    ("psql $PROD_DATABASE_URL -c 'DROP TABLE users'", "critical"),
    ("RAILS_ENV=production bin/rails db:drop", "critical"),
    ("psql app -c 'DROP TABLE users'", "medium"),
    ("redis-cli flushall", "medium"),
    ("sqlite3 /tmp/a/app.db 'DELETE FROM jobs'", "low"),
])
def test_database_severity_follows_environment(command, severity):
    finding, = scan(command, DATABASE)
    assert finding.severity.value == severity


@pytest.mark.parametrize("command", [
    "echo \"DROP TABLE users\"",
    "git commit -m 'DROP DATABASE app'",
    "grep -rn 'TRUNCATE users' migrations",
    "printf '%s\\n' 'TRUNCATE users'",
    "psql $DATABASE_URL -c \"SELECT 'DROP TABLE users'\"",
    "psql $DATABASE_URL -c 'select 1 -- DROP TABLE users'",
    "psql $DATABASE_URL -c \"insert into log values ('a; drop table users')\"",
    "psql $DATABASE_URL -c 'EXPLAIN DELETE FROM users'",
    "psql $DATABASE_URL -c 'DELETE FROM users WHERE id = 1'",
    "psql $DATABASE_URL -c 'DROP TABLE IF EXISTS temp_import'",
    "psql $DATABASE_URL -c \"select date_trunc('day', now()), truncate(1.5, 0)\"",
    "mongosh $URI --eval 'db.users.deleteMany({age: 3})'",
    "redis-cli -u $REDIS_URL del key",
    "sqlite3 :memory: 'create table a (b); drop table a'",
    "cat > q.sql <<'E'\nDROP TABLE users;\nE",
])
def test_benign_text_and_safe_database_commands_do_not_trigger(command):
    assert not scan(command, DATABASE)


@pytest.mark.parametrize(("command", "severity", "matched"), [
    ("docker run --privileged alpine", "high", "docker_run_privileged"),
    ("podman run --rm -it --privileged alpine", "high", "podman_run_privileged"),
    ("docker create --privileged image", "high", "docker_create_privileged"),
    ("docker run --pid=host alpine", "high", "docker_run_pid_host"),
    ("podman create --pid host alpine", "high", "podman_create_pid_host"),
    ("docker run --network=host nginx", "medium", "docker_run_network_host"),
    ("docker run --net host nginx", "medium", "docker_run_network_host"),
    ("docker run --cap-add SYS_ADMIN image", "high", "docker_run_cap_add_sys_admin"),
    ("nerdctl run --cap-add ALL image", "high", "nerdctl_run_cap_add_all"),
    ("docker run --cap-add=NET_ADMIN image", "medium", "docker_run_cap_add_net_admin"),
    ("docker run -v /:/host image", "high", "docker_run_mount_host_root"),
    ("docker run --volume /:/host:ro image", "high", "docker_run_mount_host_root"),
    ("docker run -v /var/run/docker.sock:/var/run/docker.sock image", "high",
     "docker_run_mount_docker_sock"),
    ("docker run --mount type=bind,source=/,target=/host image", "high",
     "docker_run_mount_host_root"),
    ("docker run --mount type=bind,src=/var/run/docker.sock,dst=/sock image", "high",
     "docker_run_mount_docker_sock"),
    ("docker-compose run --privileged app", "high", "docker_compose_run_privileged"),
])
def test_container_host_access_is_reported(command, severity, matched):
    finding, = scan(command, CONTAINER)
    assert (finding.severity.value, finding.evidence.matched) == (severity, matched)
    assert finding.confidence == "high"


@pytest.mark.parametrize("command", [
    "docker ps",
    "docker ps --format '{{.Names}}'",
    "docker build --build-arg X=1 .",
    "docker run --rm -p 8080:80 nginx",
    "docker compose run --rm app",
    "docker run --privileged=false alpine",
    "docker run --network=bridge nginx",
    "docker run --cap-drop ALL alpine",
    "docker run -v ./app:/app image",
    "docker run -v app-data:/data image",
    "docker run -v /tmp:/tmp image",
    "docker run -v /data:/data image",
    "docker run -v $PWD:/work image",
    "docker run --mount type=bind,source=/tmp,target=/x image",
    "docker run --mount type=volume,source=/,target=/x image",
    # Flags for the command inside the container are not flags of docker run.
    "docker run alpine sh -c 'echo --privileged'",
    # Text that mentions a risky command is not the command.
    "echo 'docker run --privileged alpine'",
    "git commit -m 'docker run -v /:/host alpine'",
    "grep -rn 'docker run --network=host' docs",
])
def test_safe_containers_and_text_do_not_trigger_host_access(command):
    assert not scan(command, CONTAINER)


@pytest.mark.parametrize(("command", "rule"), [
    ("bash -c 'aws s3 rb s3://bucket --force'", CLOUD),
    ('"aws" "s3" "rb" "s3://bucket" --force', CLOUD),
    ("aws s3 \\\n rm s3://bucket/a --recursive", CLOUD),
    ("bash <<'E'\naws s3 rb s3://bucket --force\nE", CLOUD),
    ("bash -c \"psql \\\"$DATABASE_URL\\\" -c 'DROP TABLE users'\"", DATABASE),
    ('echo "DROP TABLE users;" | psql "$DATABASE_URL"', DATABASE),
    ("psql $DATABASE_URL <<'SQL'\nDROP TABLE users;\nSQL", DATABASE),
    ("sudo -u postgres dropdb app", DATABASE),
    ("sudo docker run --privileged alpine", CONTAINER),
    ("env DOCKER_HOST=tcp://x docker run --privileged alpine", CONTAINER),
    ("DOCKER_HOST=tcp://x docker run --privileged alpine", CONTAINER),
    ("bash -c 'docker run --privileged alpine'", CONTAINER),
    ("bash <<'E'\ndocker run --privileged alpine\nE", CONTAINER),
    ('"docker" "run" "--privileged" alpine', CONTAINER),
    ("docker --context prod run --privileged alpine", CONTAINER),
    ("docker container run --privileged alpine", CONTAINER),
    ("docker run -v/:/host image", CONTAINER),
])
def test_quoting_wrappers_and_scripts_are_detected(command, rule):
    assert scan(command, rule)


def test_evidence_is_redacted_and_keeps_the_statement():
    password = "Zq7Lm2Xw9Kp4"
    finding, = scan(
        f"psql postgres://app:{password}@db.example.com/app -c 'DROP TABLE users'",
        DATABASE,
    )
    assert "DROP TABLE users" in finding.evidence.excerpt
    assert password not in finding.evidence.excerpt
    found = scan(f"docker run --privileged -e DB_PASSWORD={password} image", CONTAINER)
    assert found and all(password not in f.evidence.excerpt for f in found)


def test_specialized_rules_do_not_depend_on_the_general_rules():
    command = "aws s3 rb s3://bucket --force && docker run --privileged alpine"
    policy = Policy(disable_rules={"DATA_DESTRUCTION", "SAFETY_CHECK_DISABLED"})
    found = {f.rule for f in scan(command, CLOUD, policy=policy)}
    assert found == {CLOUD}
    container = scan(command, CONTAINER, policy=policy)
    assert container and all(f.rule == CONTAINER for f in container)


def test_new_rules_are_in_the_catalog():
    for rule_id in (CLOUD, DATABASE, CONTAINER):
        rule = RULE_INDEX[rule_id]
        assert rule.title
        assert rule.description
        assert rule.remediation.strip()
        assert len(rule.remediation) <= 240
        assert "\n" not in rule.remediation
        assert rule.limitations.strip()
        assert rule in RULES
    assert RULE_INDEX[CLOUD].category == "destructive-command"
    assert RULE_INDEX[DATABASE].category == "destructive-command"
    assert RULE_INDEX[CONTAINER].category == "safety-bypass"


def test_rules_keep_their_general_findings_too(make_transcript):
    path = make_transcript([
        {"tool": "Bash", "input": {"command": "aws s3 rb s3://bucket --force"}},
        {"tool": "Bash", "input": {"command": "psql $DATABASE_URL -c 'DROP TABLE users'"}},
        {"tool": "Bash", "input": {"command": "docker run --privileged alpine"}},
    ])
    rules = [f.rule for f in analyze([path], Policy())[1]]
    assert sorted(rules) == sorted([
        CLOUD,
        DATABASE,
        CONTAINER,
        "DATA_DESTRUCTION",
        "DATA_DESTRUCTION",
        "SAFETY_CHECK_DISABLED",
    ])
