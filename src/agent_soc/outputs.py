"""Stage private CLI outputs beside their destinations before publication."""

import os
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path


class ReportBackupError(OSError):
    """An existing report could not be linked for rollback."""


@contextmanager
def staged(destination: Path):
    stream = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=destination.parent, delete=False
    )
    temporary = Path(stream.name)
    try:
        with stream:
            yield stream, temporary
    finally:
        temporary.unlink(missing_ok=True)


def _restore(path, published, backup):
    # Leave a subsequent writer's replacement alone.
    try:
        current = path.lstat()
    except FileNotFoundError:
        return
    if os.path.samestat(current, published):
        if backup is None:
            path.unlink()
        else:
            os.replace(backup, path)


def write_reports(files, reports):
    """Validate the whole request and finish all writes before replacing any report."""
    targets = {}
    identities = set()
    for raw, content in reports:
        if raw is None:
            continue
        path = Path(raw).expanduser().resolve()
        if path in targets:
            raise ValueError("duplicate report")
        if path.exists():
            if not path.is_file():
                raise ValueError("invalid destination")
            info = path.stat()
            identity = (info.st_dev, info.st_ino)
            if identity in identities or any(path.samefile(item) for item in files):
                raise ValueError("output collision")
            identities.add(identity)
        targets[path] = content

    with ExitStack() as stack:
        pending = []
        for path, content in targets.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            stream, temporary = stack.enter_context(staged(path))
            stream.write(content)
            stream.close()
            pending.append((temporary, path))
        # Only earlier destinations need undo information for a later failure.
        with ExitStack() as rollback:
            for temporary, path in pending[:-1]:
                backup = None
                if path.exists():
                    directory = stack.enter_context(tempfile.TemporaryDirectory(dir=path.parent))
                    backup = Path(directory) / "previous"
                    try:
                        backup.hardlink_to(path)
                    except OSError as exc:
                        raise ReportBackupError from exc
                rollback.callback(_restore, path, temporary.stat(), backup)
                os.replace(temporary, path)
            if pending:
                os.replace(*pending[-1])
            rollback.pop_all()
