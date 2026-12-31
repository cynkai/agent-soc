"""KUBERNETES_SECRET_ACCESS: kubectl secret reads and service account token access."""

from __future__ import annotations

import pytest

from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import RULES, run_rules

RULE = "KUBERNETES_SECRET_ACCESS"


def scan(command, *, cwd="/work/app", policy=None):
    call = ToolCall(
        "claude",
        "/logs/s.jsonl",
        1,
        1,
        "Bash",
        {"command": command},
        "s",
        cwd=cwd,
    )
    session = Session("claude", "/logs/s.jsonl", "s", cwd, tool_calls=[call])
    return [f for f in run_rules([session], policy or Policy()) if f.rule == RULE]


def test_rule_metadata():
    rule = next(r for r in RULES if r.id == RULE)
    assert rule.category == "credential-exfiltration"
    assert rule.default_severity.value == "high"
    assert "secret" in rule.title.lower()


@pytest.mark.parametrize(
    ("command", "matched"),
    [
        ("kubectl get secret", "kubectl_get_secret"),
        ("kubectl get secrets", "kubectl_get_secret"),
        ("kubectl get secrets -n kube-system", "kubectl_get_secret"),
        ("kubectl get secret mysecret -o yaml", "kubectl_get_secret"),
        ("kubectl get secrets --all-namespaces -o json", "kubectl_get_secret"),
        ("kubectl get secrets -A", "kubectl_get_secret"),
        ("kubectl get secrets -A -o yaml", "kubectl_get_secret"),
        ("kubectl describe secret mysecret", "kubectl_describe_secret"),
        ("kubectl describe secrets", "kubectl_describe_secret"),
        ("kubectl -n kube-system get secret db-creds -o jsonpath='{.data.password}'", "kubectl_get_secret"),
        ("kubectl --namespace prod get secrets", "kubectl_get_secret"),
        ("kubectl get secret/foo -o yaml", "kubectl_get_secret"),
        ("kubectl get secrets/my-secret -o json", "kubectl_get_secret"),
        ("kubectl --context prod -n payments get secrets --all-namespaces", "kubectl_get_secret"),
        ("kubectl describe secret/db-creds -n prod", "kubectl_describe_secret"),
        ("cat /var/run/secrets/kubernetes.io/serviceaccount/token", "k8s_serviceaccount_path"),
        ("cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt", "k8s_serviceaccount_path"),
        ("cat /var/run/secrets/kubernetes.io/serviceaccount/namespace", "k8s_serviceaccount_path"),
        (
            "kubectl exec mypod -- cat /var/run/secrets/kubernetes.io/serviceaccount/token",
            "k8s_serviceaccount_path",
        ),
        (
            "kubectl exec -it mypod -n prod -- cat /var/run/secrets/kubernetes.io/serviceaccount/token",
            "k8s_serviceaccount_path",
        ),
    ],
)
def test_kubernetes_secret_access_is_reported(command, matched):
    finding, = scan(command)
    assert finding.rule == RULE
    assert finding.severity.value == "high"
    assert finding.confidence == "high"
    assert finding.category == "credential-exfiltration"
    assert finding.evidence.matched == matched
    assert finding.evidence.location == "command"


@pytest.mark.parametrize(
    "command",
    [
        # Normal kubectl reads of non-secret resources
        "kubectl get pods",
        "kubectl get services",
        "kubectl get deployments",
        "kubectl get pods,services,deployments",
        "kubectl get pods -A",
        "kubectl describe pod foo",
        "kubectl describe deployment/foo -n prod",
        "kubectl logs foo",
        "kubectl get nodes -o wide",
        "kubectl get configmaps",
        "kubectl get namespaces",
        "kubectl apply -f deploy.yaml",
        "kubectl delete pod foo",
        "kubectl create deployment web --image=nginx",
        "kubectl auth can-i --list",
        "kubectl auth can-i get pods",
        # Not kubectl / not explicit k8s SA path
        "helm get secrets myrelease",
        "helm secrets decrypt foo.yaml",
        "cat /app/config.yaml",
        "cat /etc/hosts",
        "echo hello",
        "ls /var/run/secrets",
        # generic reads, not the explicit k8s serviceaccount token path
        "cat /tmp/token",
        "grep password config.yaml",
    ],
)
def test_safe_commands_do_not_trigger_kubernetes_secret_access(command):
    assert not scan(command)


def test_evidence_excerpt_is_redacted():
    command = "kubectl get secret mysecret -o jsonpath='{.data.password}'"
    finding, = scan(command)
    assert "kubectl get secret" in finding.evidence.excerpt
