"""Git pre-commit hook installation for VaultSweep."""

import os
import stat
from pathlib import Path

from vaultsweep.models import Severity

HOOK_MARKER = "# Managed by VaultSweep pre-commit hook"


def render_pre_commit_hook(fail_on: Severity = Severity.CRITICAL) -> str:
    """Render a POSIX shell pre-commit hook that blocks commits on secrets."""
    return (
        "#!/usr/bin/env sh\n"
        f"{HOOK_MARKER}\n"
        "set -eu\n\n"
        'if command -v vaultsweep >/dev/null 2>&1; then\n'
        f'  vaultsweep scan . --fail-on {fail_on.value}\n'
        'elif command -v python3 >/dev/null 2>&1; then\n'
        f'  python3 -m vaultsweep scan . --fail-on {fail_on.value}\n'
        "else\n"
        '  echo "vaultsweep not found; install vaultsweep for pre-commit checks" >&2\n'
        "  exit 1\n"
        "fi\n"
    )


def install_pre_commit_hook(
    repo_path: str | Path = ".",
    fail_on: Severity = Severity.CRITICAL,
    force: bool = False,
) -> Path:
    """Install the VaultSweep pre-commit hook into <repo>/.git/hooks/pre-commit."""
    repo = Path(repo_path).resolve()
    git_dir = repo / ".git"
    if not git_dir.is_dir():
        raise FileNotFoundError(f"Not a git repository (missing .git directory): {repo}")

    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"

    if hook_path.exists() and not force:
        existing = hook_path.read_text(encoding="utf-8", errors="replace")
        if HOOK_MARKER not in existing:
            raise FileExistsError(
                f"Existing pre-commit hook found at {hook_path}; pass --force to overwrite."
            )

    hook_path.write_text(render_pre_commit_hook(fail_on=fail_on), encoding="utf-8")
    current_mode = hook_path.stat().st_mode
    os.chmod(hook_path, current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path
