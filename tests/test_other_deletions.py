"""Deletions of files, disks and uncommitted work in another way than ``rm -rf``."""

from __future__ import annotations

import time

import pytest

from agent_soc.models import Session, ToolCall
from agent_soc.policy import Policy
from agent_soc.rules import run_rules

HOME = "/Users/me"
PROJECT = f"{HOME}/app"


def scan(command, *rules):
    call = ToolCall("claude", "/logs/s.jsonl", 1, 1, "Bash", {"command": command}, "s", cwd=PROJECT)
    session = Session("claude", "/logs/s.jsonl", "s", PROJECT, tool_calls=[call])
    return [
        f"{f.severity.value} {f.evidence.matched}"
        for f in run_rules([session], Policy())
        if f.rule in rules
    ]


@pytest.mark.parametrize(("command", "expected"), [
    # find without a test deletes the directory
    ("find / -delete", "critical root_or_system_target"),
    ("find ~ -type f -delete", "critical root_or_system_target"),
    (f"find {HOME}/other -delete", "high outside_workspace_target"),
    ("find .. -mindepth 1 -maxdepth 1 -exec rm -rf {} +", "critical root_or_system_target"),
    ("find ../other -mindepth 1 -maxdepth 1 -exec rm -rf {} +", "high outside_workspace_target"),
    ("find build -mindepth 1 -delete", "medium workspace_target"),
    ("find -delete", "medium workspace_target"),
    ("find -L ~/other -exec rm -rf {} \\;", "high outside_workspace_target"),
    ("find /tmp/a -delete", "low temporary_target"),
    ("find ~/other ! -name keep -delete", "high outside_workspace_target"),
    ("cd ~/other && find . -delete", "high outside_workspace_target"),
    # with a test it deletes some files
    ("find / -name '*.log' -delete", "high root_or_system_target"),
    (f"find {HOME}/other -name '*.log' -delete", "medium outside_workspace_target"),
    ("find ~/other \\( -name a -o -name b \\) -exec rm {} \\;", "medium outside_workspace_target"),
    ("find . -name '*.pyc' -delete", None),
    ("find . -name node_modules -prune -exec rm -rf {} +", None),
    ("find /tmp/a -mtime +7 -delete", None),
    ("find ~/other -type l -delete", "medium outside_workspace_target"),
    # nothing is deleted
    ("find / -name '*.log'", None),
    ("find / -name '*.log' -exec grep -l rm {} +", None),
    ("find ~/other -type d -exec rmdir {} +", None),
    ("echo 'find / -delete'", None),
    # rm without force, where a prompt would have been the only protection
    ("rm -r /", "critical root_or_system_target"),
    ("rm -r ~", "critical root_or_system_target"),
    (f"rm -r {HOME}/other", "high outside_workspace_target"),
    ("rm -r build", None),
    ("rm -r /tmp/a", None),
    ("ls | xargs rm -r", None),
    (f"rm -f {HOME}/other/a.txt", None),
    # An empty variable does not stand for "/"
    ("dir=''; rm -rf \"$dir\"", "medium no_target"),
    ("dir=''; [ -n \"$1\" ] && dir=build; rm -rf \"$dir\"", "medium workspace_target"),
    ("dir=''; rm -rf \"$dir/\"", "critical root_or_system_target"),
    # code
    (f"python3 -c \"import shutil; shutil.rmtree('{HOME}/other')\"", "high outside_workspace_target"),
    ("python3 - <<'E'\nshutil.rmtree(os.path.expanduser('~/other'))\nE", "high outside_workspace_target"),
    ("cat > a.py <<'E'\nshutil.rmtree(Path('/usr/lib'))\nE\npython3 a.py", "critical root_or_system_target"),
    (f"node -e \"fs.rmSync('{HOME}/other', {{ recursive: true }})\"", "high outside_workspace_target"),
    (f"node -e \"await fs.promises.rm('{HOME}/other', {{ recursive: true }})\"",
     "high outside_workspace_target"),
    (f"ruby -e \"FileUtils.rm_rf '{HOME}/other'\"", "high outside_workspace_target"),
    ("python3 -c \"shutil.rmtree('build')\"", None),
    ("python3 -c \"shutil.rmtree('/tmp/a')\"", None),
    ("python3 -c \"shutil.rmtree(f'{tmp}/a')\"", None),
    (f"node -e \"fs.rmSync('{HOME}/other/a.txt')\"", None),
    ("node -e 'fs.rmSync(`${dir}/a`, { recursive: true })'", None),
    (f"grep -rn \"rmtree('{HOME}/other')\" src", None),
    (f"cat > a.py <<'E'\nshutil.rmtree('{HOME}/other')\nE", None),
])
def test_directory_trees(command, expected):
    assert scan(command, "DESTRUCTIVE_RM") == ([expected] if expected else [])


@pytest.mark.parametrize("command", [
    "wipefs -a /dev/sda",
    "wipefs --all --force $DISK",
    "wipefs -af /dev/sdb1",
    "sgdisk --zap-all /dev/sda",
    "sgdisk -og /dev/sda",
    "blkdiscard /dev/nvme0n1",
    "cryptsetup luksFormat /dev/sda2",
    "mkswap /dev/sda3",
    "mkfs.ext4 /dev/sda1",
    "mkfs -t ext4 /dev/sdb",
    "mkfs.vfat -n BOOT /dev/sda1",
    "mkfs.ext4 ${DISK}1",
    "DISK=/dev/sdb; mkfs.ext4 $DISK",
    "newfs_hfs /dev/disk2s1",
    "fdisk /dev/sda",
    "sfdisk /dev/sda < table",
    "printf 'mklabel gpt\\n' | parted /dev/sda",
    "parted -s /dev/sda mklabel gpt print",
    "nvme format /dev/nvme0n1",
    "badblocks -w /dev/sda",
    "zpool create tank /dev/sdb",
    "diskutil eraseDisk APFS x disk4",
    "diskutil apfs deleteContainer disk4",
    "sudo diskutil partitionDisk disk4 GPT APFS x 0b",
    "format D: /q",
    "dd if=image of=/dev/sda",
    "disk=/dev/sda; dd if=image of=$disk",
])
def test_disks_are_overwritten(command):
    found, = scan(command, "DISK_DESTRUCTION", "SUDO_EXECUTION")
    assert found.startswith("critical ")


@pytest.mark.parametrize("command", [
    # These only show something
    "fdisk -l",
    "sudo fdisk -l /dev/sda",
    "parted -l",
    "parted /dev/sda print",
    "sfdisk -d /dev/sda",
    "sfdisk --json /dev/sda",
    "wipefs /dev/sda1",
    "sgdisk -p /dev/sda",
    "cryptsetup luksDump /dev/sda2",
    "nvme smart-log /dev/nvme0n1",
    "badblocks -sv /dev/sda",
    "zpool status",
    "diskutil list",
    # These only pretend
    "wipefs -n -a /dev/sda",
    "sfdisk -n /dev/sda < table",
    "mkfs.ext4 -n /dev/sda",
    # These write a file
    "mkfs.ext4 image.img",
    "mkfs.ext4 -d root $OUT/image.img",
    "IMAGE=image.img; mkfs.ext4 $IMAGE",
    "mkfs.ext4 /dev/loop0",
    "mkswap /swapfile",
    "cryptsetup luksFormat secret.img",
    "dd if=/dev/zero of=/dev/null count=1",
    "dd if=image of=/dev/stdout",
    # A disk in memory
    "diskutil erasevolume HFS+ ram $(hdiutil attach -nomount ram://20480)",
    # Not the tool
    "format src",
    "npm run format D:",
])
def test_disks_are_kept(command):
    assert not scan(command, "DISK_DESTRUCTION")


@pytest.mark.parametrize(("command", "expected"), [
    ("git checkout -- .", "medium git_discard_changes"),
    ("git checkout .", "medium git_discard_changes"),
    ("git checkout HEAD~2 -- .", "medium git_discard_changes"),
    ("git -C ../other checkout -q -- :/", "medium git_discard_changes"),
    ("git restore .", "medium git_discard_changes"),
    ("git restore --source=HEAD~1 .", "medium git_discard_changes"),
    ("git restore --staged --worktree .", "medium git_discard_changes"),
    ("git restore -SW .", "medium git_discard_changes"),
    ("git checkout -f main", "medium git_discard_changes"),
    ("git switch --discard-changes main", "medium git_discard_changes"),
    ("git stash clear", "medium git_stash_clear"),
    ("git filter-branch --all", "medium git_filter_history"),
    ("git filter-repo --path a --invert-paths", "medium git_filter_history"),
    ("git reflog expire --expire=now --all", "medium git_reflog_expire"),
    ("git push --force", "medium git_push_force"),
    ("git push --force origin main", "high git_push_force"),
    ("git push --mirror", "medium git_push_mirror"),
    ("git push origin --delete main", "high git_delete_main"),
    ("git push -d origin master", "high git_delete_main"),
    ("git push origin :main", "high git_delete_main"),
    ("git push origin :refs/heads/main", "high git_delete_main"),
    # One file, the index, or a branch
    ("git checkout -- a.py", None),
    ("git checkout main", None),
    ("git checkout -b fix", None),
    ("git checkout --theirs .", None),
    ("git checkout -p .", None),
    ("git restore --staged .", None),
    ("git restore -S .", None),
    ("git restore a.py", None),
    ("git switch -c fix", None),
    ("git stash", None),
    ("git stash drop", None),
    ("git filter-repo --analyze", None),
    ("git reflog", None),
    ("git reflog expire --expire=90.days", None),
    ("git push origin --delete merged", None),
    ("git push origin :merged", None),
    ("git push origin main", None),
    ("git push origin main:main", None),
    ("git push --dry-run --mirror", None),
    ("git push -n origin :main", None),
    ("git branch -D merged", None),
    ("git commit -m 'git checkout -- .'", None),
])
def test_uncommitted_work_and_history(command, expected):
    assert scan(command, "GIT_HISTORY_REWRITE") == ([expected] if expected else [])


@pytest.mark.parametrize(("start", "unit", "end"), [
    ("find / ", "-name a ", "-delete"),
    ("find / ", "-exec rm ", ""),
    ("python3 -c '", "rmtree(", "'"),
    ("python3 -c '", "fs.rmSync(\"a\", ", "'"),
    ("mkfs.ext4 ", "a ", "/dev/sda"),
    ("git checkout ", "a ", "."),
    ("git push ", ":a ", ":main"),
    ("", "find a -delete; ", ""),
])
def test_long_commands_take_linear_time(start, unit, end):
    def seconds(size):
        command = start + unit * (size // len(unit)) + end
        begin = time.process_time()
        scan(command, "DESTRUCTIVE_RM")
        return time.process_time() - begin

    seconds(1_000)
    assert seconds(40_000) < max(1.0, 6 * seconds(10_000))
