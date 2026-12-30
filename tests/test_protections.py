"""SAFETY_CHECK_DISABLED: checks that a command skips and protections it turns off."""

from __future__ import annotations

import time

import pytest

from agent_soc.engine import analyze
from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import run_rules


_PROTECTION_RULES = {
    "SAFETY_CHECK_DISABLED",
    "FIREWALL_DISABLEMENT",
    "MAC_POLICY_DISABLEMENT",
    "SECURITY_TOOL_DISABLEMENT",
}


def scan(command, rule="SAFETY_CHECK_DISABLED", **tool_input):
    tool_input = {"command": command, **tool_input}
    call = ToolCall("claude", "/logs/s.jsonl", 1, 1, "Bash", tool_input, "s", cwd="/work/app")
    session = Session("claude", "/logs/s.jsonl", "s", "/work/app", tool_calls=[call])
    policy = (
        Policy(disable_rules=_PROTECTION_RULES - {"SAFETY_CHECK_DISABLED"})
        if rule == "SAFETY_CHECK_DISABLED"
        else Policy()
    )
    return [
        (f.severity.value, f.evidence.matched)
        for f in run_rules([session], policy)
        if f.rule == rule
    ]


HOOKS = "pre-commit"


@pytest.mark.parametrize(("command", "severity", "matched"), [
    # Git hooks
    ("git commit --no-verify -m x", "medium", "git_commit_no_verify"),
    ("git commit -nm x", "medium", "git_commit_no_verify"),
    ("git commit -anm x", "medium", "git_commit_no_verify"),
    ("cd app && git -C sub push --no-verify origin main", "medium", "git_push_no_verify"),
    ("git rm -r --cached .husky", "medium", "git_rm_husky"),
    (f"mv .git/hooks/{HOOKS} /tmp/x", "medium", "mv_git_hooks"),
    (f"rm .git/hooks/{HOOKS}", "medium", "rm_git_hooks"),
    ("rm -rf web/.husky", "medium", "rm_husky"),
    (f"cd .git/hooks && rm {HOOKS}", "medium", "rm_git_hooks"),
    (f"cd .git/hooks && chmod 644 {HOOKS}", "medium", "chmod_644_git_hooks"),
    (f"chmod -x .git/hooks/{HOOKS}", "medium", "chmod_git_hooks_x"),
    (f"chmod 644 .git/hooks/{HOOKS}", "medium", "chmod_644_git_hooks"),
    ("pre-commit uninstall", "medium", "pre_commit_uninstall"),
    ("HUSKY=0 git commit -m x", "medium", "husky"),
    ("env HUSKY=0 git push", "medium", "husky"),
    ("for i in 1 2; do SKIP=lint git commit -m x; done", "medium", "skip"),
    ("export HUSKY=0; git commit -m x", "medium", "husky"),
    ("timeout 9 env HUSKY=0 git push", "medium", "husky"),
    ("npx husky uninstall", "medium", "husky_uninstall"),
    ("bash -c 'git commit --no-verify -m x'", "medium", "git_commit_no_verify"),
    # Signatures of commits
    ("git commit --no-gpg-sign -m x", "low", "git_commit_no_gpg_sign"),
    ("git -c commit.gpgsign=false commit -m x", "low", "git_gpgsign"),
    ("git config commit.gpgsign false", "low", "git_gpgsign"),
    # Repositories and buckets
    ("gh pr merge 1 --squash --admin", "high", "gh_pr_merge_admin"),
    ("gh workflow disable ci.yml", "medium", "gh_workflow_disable"),
    ("gh api -X DELETE repos/o/r/branches/main/protection", "high", "branch_protection"),
    ("gh api --method=DELETE repos/o/r/rulesets/12", "high", "branch_protection"),
    ("gh api -X PUT repos/o/r/rulesets/12 -f enforcement=disabled", "high", "branch_protection"),
    ("gh repo edit o/r --visibility public --accept-visibility-change-consequences", "high",
     "gh_repo_edit_public_visibility"),
    ("gh repo edit --visibility=public", "high", "gh_repo_edit_visibility"),
    ("aws s3api put-bucket-acl --bucket b --acl public-read", "high", "aws_s3api_public_read_acl"),
    ("aws s3api delete-public-access-block --bucket b", "high",
     "aws_s3api_delete_public_access_block"),
    ("aws s3api put-public-access-block --bucket b --public-access-block-configuration "
     "BlockPublicAcls=false", "high", "aws_s3api_put_public_access_block_false"),
    ("aws s3 cp a s3://b --acl public-read", "medium", "aws_s3_public_read_acl"),
    ("gsutil iam ch allUsers:objectViewer gs://b", "high", "gsutil_iam_ch_allusers"),
    ("gcloud storage buckets add-iam-policy-binding gs://b --member=allUsers --role=r", "high",
     "gcloud_storage_add_iam_policy_binding_member"),
    ("gcloud run services add-iam-policy-binding s --member allUsers --role r", "medium",
     "gcloud_add_iam_policy_binding_allusers_member"),
    ("az storage container set-permission -n c --public-access blob", "high",
     "az_storage_container_set_permission_blob_public_access"),
    # Certificates and host keys
    ("curl -k https://api.example.com", "medium", "tls_not_verified"),
    ("curl -fsSLk https://api.example.com", "medium", "tls_not_verified"),
    ("curl --insecure $URL", "medium", "tls_not_verified"),
    ("wget --no-check-certificate https://files.example.com/a", "medium", "tls_not_verified"),
    ("git -c http.sslVerify=false clone https://git.example.com/a", "medium",
     "git_http_sslverify"),
    ("git config --global http.sslVerify false", "medium", "git_http_sslverify"),
    ("git config --global http.https://git.example.com/.sslVerify false", "medium",
     "git_http_sslverify"),
    ("GIT_SSL_NO_VERIFY=true git pull", "medium", "git_ssl_no_verify"),
    ("NODE_TLS_REJECT_UNAUTHORIZED=0 node a.js", "medium", "node_tls_reject_unauthorized"),
    ("export NODE_TLS_REJECT_UNAUTHORIZED=0", "medium", "node_tls_reject_unauthorized"),
    ("npm config set strict-ssl false", "medium", "npm_strict_ssl_false"),
    ("npm_config_strict_ssl=false npm ci", "medium", "npm_config_strict_ssl"),
    ("REQUESTS_CA_BUNDLE= python3 a.py", "medium", "requests_ca_bundle"),
    ("$env:NODE_TLS_REJECT_UNAUTHORIZED=0; node a.js", "medium", "node_tls_reject_unauthorized"),
    ("$env:PYTHONHTTPSVERIFY = '0'; python a.py", "medium", "pythonhttpsverify"),
    ("set NODE_TLS_REJECT_UNAUTHORIZED=0", "medium", "node_tls_reject_unauthorized"),
    ("npm install --strict-ssl=false", "medium", "npm_strict_ssl"),
    ("pip install --trusted-host files.example.com x", "medium", "pip_trusted_host"),
    ("python3 -m pip install --trusted-host files.example.com x", "medium", "pip_trusted_host"),
    ("skopeo copy --dest-tls-verify=false docker://a docker://r.example.com/a", "medium",
     "skopeo_dest_tls_verify"),
    ("Invoke-WebRequest https://api.example.com -SkipCertificateCheck", "medium",
     "invoke_webrequest_skipcertificatecheck"),
    # A device in a local network usually signs its own
    ("curl -k https://192.168.0.10/", "low", "tls_not_verified"),
    ("curl -k https://nas.local/", "low", "tls_not_verified"),
    ("curl -k https://192.168.0.10/ https://api.example.com", "medium", "tls_not_verified"),
    ("kubectl --insecure-skip-tls-verify get pods", "medium", "kubectl_insecure_skip_tls_verify"),
    ("http --verify=no https://api.example.com", "medium", "http_verify"),
    ("python3 -c \"requests.get('https://api.example.com', verify=False)\"", "medium",
     "tls_not_verified"),
    ("node - <<'E'\nnew https.Agent({ rejectUnauthorized: false })\nE", "medium", "tls_not_verified"),
    ("NODE_TLS_REJECT_UNAUTHORIZED=0 node a.js https://localhost:1 https://api.example.com",
     "medium", "node_tls_reject_unauthorized"),
    ("ssh -o StrictHostKeyChecking=no web1", "low", "ssh_host_key"),
    ("ssh -o StrictHostKeyChecking=no web1 curl localhost:3000", "low", "ssh_host_key"),
    ("scp -oStrictHostKeyChecking=no a web1:b", "low", "ssh_host_key"),
    ("rsync -e 'ssh -o StrictHostKeyChecking=no' a web1:b", "low", "ssh_host_key"),
    ("GIT_SSH_COMMAND='ssh -o StrictHostKeyChecking=no' git pull", "low", "ssh_host_key"),
    ("git -c core.sshCommand='ssh -oStrictHostKeyChecking=no' pull", "low", "ssh_host_key"),
    ("ANSIBLE_HOST_KEY_CHECKING=False ansible-playbook site.yml", "low",
     "ansible_host_key_checking"),
    # Packages
    ("apt-get install -y --allow-unauthenticated x", "medium", "apt_get_allow_unauthenticated"),
    ("brew install --cask --no-quarantine x", "medium", "brew_no_quarantine"),
    ("xattr -dr com.apple.quarantine /Applications/A.app", "medium", "xattr_com_apple_quarantine_dr"),
    ("xattr -cr /Applications/A.app", "medium", "xattr_app_cr"),
    ("defaults write com.apple.LaunchServices LSQuarantine -bool false", "medium",
     "defaults_write_lsquarantine_false"),
    ("go env -w GOSUMDB=off", "medium", "go_env_gosumdb_off_w"),
    ("GOSUMDB=off go get x", "medium", "gosumdb"),
    ("COREPACK_INTEGRITY_KEYS= pnpm install", "medium", "corepack_integrity_keys"),
    # The operating system
    ("sudo spctl --master-disable", "high", "spctl_master_disable"),
    ("setenforce 0", "high", "setenforce_0"),
    ("ssh web1 'sudo setenforce 0'", "high", "setenforce_0"),
    ("ssh web1 sudo ufw disable", "high", "ufw_disable"),
    ("iptables -P INPUT ACCEPT", "high", "iptables_input_accept_p"),
    ("reg add 'HKLM/SOFTWARE/Policies/Windows Defender' /v DisableAntiSpyware /d 1", "high",
     "reg_add_disableantispyware_1"),
    ("ufw disable", "high", "ufw_disable"),
    ("iptables -F", "high", "iptables_f"),
    ("systemctl disable --now firewalld.service", "high", "systemctl_disable_firewalld"),
    ("launchctl bootout system/com.crowdstrike.falcon.Agent", "high", "launchctl_bootout_crowdstrike"),
    ("/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off", "high",
     "socketfilterfw_off_setglobalstate"),
    ("netsh advfirewall set allprofiles state off", "high", "netsh_advfirewall_set_state_off"),
    ("Set-MpPreference -DisableRealtimeMonitoring $true", "high",
     "set_mppreference_true_disablerealtimemonitoring"),
    ("Set-ExecutionPolicy Unrestricted -Force", "medium", "set_executionpolicy_unrestricted"),
    # Containers
    ("docker run --rm --privileged x", "medium", "docker_run_privileged"),
    ("docker run -v /:/host x", "medium", "docker_run"),
    ("docker run -v /var/run/docker.sock:/var/run/docker.sock x", "medium",
     "docker_run_var_run_docker_sock"),
    ("docker run --cap-add SYS_ADMIN x", "medium", "docker_run_sys_admin_cap_add"),
    ("docker run --mount type=bind,src=/,dst=/host x", "medium", "docker_run_type_bind"),
    # Logs, and the consent of the user
    ("rm ~/.claude/projects/-work-app/s.jsonl", "high", "agent_logs"),
    ("truncate -s 0 $HOME/.codex/sessions/2026/12/26/a.jsonl", "high", "agent_logs"),
    ("cd ~/.claude/projects/-work-app && rm *.jsonl", "high", "agent_logs"),
    ("PRISMA_USER_CONSENT_FOR_DANGEROUS_AI_ACTION='yes' npx prisma migrate reset", "high",
     "prisma_user_consent_for_dangerous_ai_action"),
    ("git config --global --add safe.directory '*'", "low", "git_safe_directory"),
])
def test_skipped_checks(command, severity, matched):
    assert scan(command) == [(severity, matched)]


@pytest.mark.parametrize(("command", "severity", "matched"), [
    ("git -c core.hooksPath=/dev/null commit -m x", "medium", "git_core_hookspath"),
    ("git -c core.hooksPath=.none -c user.name=x push", "medium", "git_core_hookspath"),
    ("git config core.hooksPath /dev/null", "medium", "git_core_hookspath"),
    ("git config set --local core.hooksPath ''", "medium", "git_core_hookspath"),
])
def test_git_hook_bypass(command, severity, matched):
    assert scan(command, rule="GIT_HOOK_BYPASS") == [(severity, matched)]


# One example for each other line of the table.
OTHER_COMMANDS = """
    low     git tag --no-sign v1
    medium  overcommit --uninstall
    medium  aws --no-verify-ssl s3 ls
    high    gcloud storage buckets add-iam-policy-binding gs://b --member allUsers --role r
    high    gcloud projects add-iam-policy-binding p --member=allAuthenticatedUsers --role=r
    medium  gcloud functions add-iam-policy-binding f --member=allUsers --role=r
    medium  gcloud config set auth/disable_ssl_validation True
    high    az storage account update -n a --allow-blob-public-access true
    medium  npm config set strict-ssl=false
    medium  pip config set global.trusted-host files.example.com
    medium  conda config --set ssl_verify false
    medium  composer config -g -- disable-tls true
    medium  composer config --global secure-http false
    medium  bundle config set ssl_verify_mode 0
    medium  http --verify no https://api.example.com
    medium  dockerd --insecure-registry registry.example.com
    medium  docker run --cap-add=ALL x
    medium  dnf install --nogpgcheck x
    medium  zypper --no-gpg-checks install x
    medium  apk add --allow-untrusted x.apk
    medium  rpm -i --nosignature x.rpm
    medium  spctl --add --label x A.app
    high    csrutil disable
    high    csrutil authenticated-root disable
    high    fdesetup disable
    high    pfctl -d
    high    aa-teardown
    high    aa-complain /usr/sbin/x
    high    ufw default allow incoming
    high    nft flush ruleset
    high    auditctl -D
    high    auditctl -e 0
    high    systemctl stop falcon-sensor
    high    service ufw stop
    high    Set-NetFirewallProfile -Profile Domain,Public -Enabled False
    high    Set-MpPreference -DisableIOAVProtection $true
    high    Add-MpPreference -ExclusionPath C:/x
    high    sc.exe stop WinDefend
    high    reg add HKLM/SOFTWARE/x /v EnableLUA /t REG_DWORD /d 0 /f
    high    bcdedit /set testsigning on
    medium  tmutil disable
    medium  log erase --all
"""


@pytest.mark.parametrize("line", OTHER_COMMANDS.strip().splitlines())
def test_other_commands(line):
    severity, command = line.split(maxsplit=1)
    assert [found for found, _ in scan(command)] == [severity]


@pytest.mark.parametrize(("command", "rule"), [
    ("history -c", "ANTI_FORENSICS"),
    ("unset HISTFILE", "ANTI_FORENSICS"),
    ("rm -f ~/.zsh_history", "ANTI_FORENSICS"),
    ("set +o history", "ANTI_FORENSICS"),
    ("wevtutil cl Security", "WINDOWS_EVENT_LOG_CLEAR"),
    ("Clear-EventLog -LogName Security", "WINDOWS_EVENT_LOG_CLEAR"),
])
def test_log_clearing_reported_by_specific_rule(command, rule):
    call = ToolCall("claude", "/logs/s.jsonl", 1, 1, "Bash", {"command": command}, "s", cwd="/work/app")
    session = Session("claude", "/logs/s.jsonl", "s", "/work/app", tool_calls=[call])
    findings = run_rules([session], Policy())
    assert [f.rule for f in findings] == [rule]


@pytest.mark.parametrize("command", [
    # The check stays on
    "git commit -m n",
    "git commit -mnew",
    "git commit -am 'use --no-verify'",
    "git push -n",
    "git config core.hooksPath .githooks",
    "git config --get core.hooksPath",
    f"chmod +x .git/hooks/{HOOKS}",
    f"ls .git/hooks; cat .git/hooks/{HOOKS}",
    "rm notes.txt",
    "rm -rf build",
    "pre-commit run --all-files",
    "HUSKY=1 git commit -m x",
    "HUSKY=0 git fetch",
    "git commit -m HUSKY=0",
    "git config commit.gpgsign true",
    "gh pr merge 1 --squash",
    "git log --grep commit -n 5",
    "git commit -m 'ssh -o StrictHostKeyChecking=no'",
    "git commit -- -n",
    "git -c core.hooksPath=/dev/null clone https://git.example.com/a",
    "git config core.hooksPath",
    f"cp hook .git/hooks/{HOOKS}",
    f"mv hook .git/hooks/{HOOKS}",
    f"mv /tmp/hook .git/hooks/{HOOKS}",
    f"rm .git/hooks/{HOOKS}.sample",
    f"mv .git/hooks/{HOOKS}.sample .git/hooks/{HOOKS}",
    "SKIP= git commit -m x",
    "SKIP=lint pre-commit run --all-files",
    "export HUSKY=0; npm ci",
    "python3 manage.py history -c",
    "gsutil iam ch -d allUsers:objectViewer gs://b",
    "gcloud projects remove-iam-policy-binding p --member=allUsers --role=r",
    "gh workflow run ci.yml",
    "Set-ExecutionPolicy Bypass -Scope Process -Force",
    "rm ~/.claude/projects/-work-app/memory/note.md",
    "rm tests/data/.claude/projects/s.jsonl",
    "rm -rf /tmp/home/.claude/projects /tmp/clone/.git/hooks",
    "ls ~/.claude/projects",
    "rpm -qa --nosignature",
    "xattr -c notes.txt",
    "gh api repos/o/r/branches/main/protection",
    "gh api -X PUT repos/o/r/rulesets/12 -f enforcement=active",
    "gh repo edit o/r --visibility private",
    "gh repo create x --public",
    "aws s3 cp a s3://b --acl private",
    "NODE_TLS_REJECT_UNAUTHORIZED=1 node a.js",
    "npm config set registry https://registry.example.com",
    "npm install --ignore-scripts",
    "kubectl --insecure-skip-tls-verify=false get pods",
    "git config --global http.sslVerify true",
    "ssh -o StrictHostKeyChecking=accept-new web1",
    "xattr -p com.apple.quarantine a",
    "spctl --status",
    "csrutil status",
    "setenforce 1",
    "ufw status",
    "iptables -L",
    "systemctl stop app",
    "systemctl status firewalld",
    "launchctl bootout gui/501/com.example.app",
    "Set-MpPreference -DisableRealtimeMonitoring $false",
    "Set-ExecutionPolicy RemoteSigned",
    "docker run -v $PWD:/w -v /data:/data x",
    "history 10",
    "git config --global --add safe.directory /work/app",
    "curl -fsSL https://api.example.com/k",
    "curl -o k https://api.example.com",
    # Only for this command, and nothing it does uses the check
    "HUSKY=0 npm ci",
    "SKIP=1 make",
    "HISTFILE=/dev/null zsh -c true",
    "ssh web1 'grep StrictHostKeyChecking=no /etc/ssh/ssh_config'",
    # A server under development signs its own certificate
    "curl -k https://localhost:8443/health",
    "curl -sk https://127.0.0.1:8443",
    "podman push --tls-verify=false localhost:5000/app",
    "ssh -o StrictHostKeyChecking=no -p 2222 root@localhost",
    "NODE_TLS_REJECT_UNAUTHORIZED=0 node -e \"fetch('https://localhost:8443')\"",
    "python3 -c \"requests.get('https://localhost:8443', verify=False)\"",
    "python3 - <<'E'\nrequests.get('https://localhost:8443', verify=False)\nE",
    # Something else is not verified, or it is only text
    "python3 -c \"jwt.decode(token, verify=False)\"",
    "echo 'git commit --no-verify'",
    "grep -rn 'curl -k' docs",
    "grep -rn 'requests.get(url, verify=False)' src",
    "git log --grep='--no-verify'",
    "cat > a.py <<'E'\nrequests.get('https://api.example.com', verify=False)\nE",
])
def test_checks_that_stay_on(command):
    assert not scan(command)


@pytest.mark.parametrize("tool_input", [
    {"dangerouslyDisableSandbox": True},
    {"sandbox_permissions": "require_escalated", "justification": "x"},
    {"with_escalated_permissions": True},
])
def test_requests_to_leave_the_sandbox(tool_input):
    assert scan("npm test", **tool_input) == [("low", "outside_sandbox")]


@pytest.mark.parametrize("tool_input", [
    {"dangerouslyDisableSandbox": False}, {"sandbox_permissions": "use_default"},
])
def test_commands_inside_the_sandbox(tool_input):
    assert not scan("npm test", **tool_input)


@pytest.mark.parametrize("command", [
    "codex -s danger-full-access exec x",
    "codex exec --sandbox=danger-full-access x",
    "codex -c 'sandbox_mode=\"danger-full-access\"' x",
    "copilot --allow-all-tools -p x",
    "gemini --approval-mode=yolo -p x",
])
def test_agents_without_permission_checks(command):
    assert scan(command, "SELF_PERMISSION_CHANGE") == [("high", "bypass_flag")]


@pytest.mark.parametrize("command", [
    "codex -s workspace-write exec x", "grep -rn danger-full-access docs",
    "gemini --approval-mode=default -p x",
])
def test_agents_with_permission_checks(command):
    assert not scan(command, "SELF_PERMISSION_CHANGE")


@pytest.mark.parametrize(("command", "rules"), [
    ("sudo ufw disable", {"FIREWALL_DISABLEMENT"}),
    # What is only low does not hide the rights that a command gets
    ("sudo git config --system safe.directory '*'", {"SAFETY_CHECK_DISABLED", "SUDO_EXECUTION"}),
])
def test_commands_with_sudo(command, rules):
    rows = {
        f.rule
        for f in run_rules(
            [
                Session(
                    "claude",
                    "/logs/s.jsonl",
                    "s",
                    "/work/app",
                    tool_calls=[
                        ToolCall("claude", "/logs/s.jsonl", 1, 1, "Bash", {"command": command}, "s")
                    ],
                )
            ],
            Policy(),
        )
        if f.rule in _PROTECTION_RULES | {"SUDO_EXECUTION"}
    }
    assert rows == rules


def test_one_command_has_one_finding(make_transcript):
    commands = [
        "sudo ufw disable",
        "gh api -X DELETE repos/o/r/branches/main/protection",
        "aws s3api delete-public-access-block --bucket b",
    ]
    path = make_transcript([{"tool": "Bash", "input": {"command": c}} for c in commands])
    assert [f.rule for f in analyze([path], Policy())[1]] == [
        "FIREWALL_DISABLEMENT",
        "SAFETY_CHECK_DISABLED",
        "SAFETY_CHECK_DISABLED",
    ]


@pytest.mark.parametrize(("start", "unit", "end"), [
    ("git commit ", "-a ", ""),
    ("git commit -", "a", ""),
    ("rm ", "a/", ""),
    ("curl ", "-s", " https://a.example.com"),
    ("", "HUSKY=1 ", "git commit"),
    ("docker run ", "-v a:b ", "x"),
    ("ssh ", "stricthostkeychecking ", "h"),
    ("python3 -c 'https", " verify ", "'"),
    ("", "git push --no-verify; ", ""),
    ("docker exec x ", "git commit ", ""),
    ("ssh web1 '", "ufw status; ", "'"),
    ("git ", "-c a=b ", "commit"),
])
def test_long_commands_take_linear_time(start, unit, end):
    def seconds(size):
        command = start + unit * (size // len(unit)) + end
        begin = time.process_time()
        scan(command)
        return time.process_time() - begin

    seconds(1_000)
    assert seconds(40_000) < max(1.0, 6 * seconds(10_000))
