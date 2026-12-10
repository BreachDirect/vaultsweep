"""Git-aware scanning for staged index changes (--staged) and branch diffs (--diff)."""

import re
import shutil
import subprocess  # nosec B404
from pathlib import Path

from vaultsweep import __version__
from vaultsweep.models import SEVERITY_ORDER, Finding, ScanReport
from vaultsweep.rules import ALL_RULES

_DIFF_FILE_RE = re.compile(r"^\+\+\+\s+b/(.+)$")
_HUNK_HEADER_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@")


def parse_added_diff_lines(diff_text: str) -> list[tuple[str, int, str]]:
    """Parse unified=0 git diff output into (file_path, new_line_no, line_text) tuples."""
    added: list[tuple[str, int, str]] = []
    current_file: str | None = None
    current_line = 0

    for raw in diff_text.splitlines():
        if raw.startswith("+++ b/"):
            m = _DIFF_FILE_RE.match(raw)
            current_file = m.group(1) if m else None
            continue
        if raw.startswith("+++ /dev/null"):
            current_file = None
            continue
        if raw.startswith("@@"):
            m = _HUNK_HEADER_RE.match(raw)
            if m:
                current_line = int(m.group(1))
            continue
        if current_file is None:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            added.append((current_file, current_line, raw[1:]))
            current_line += 1
    return added


def _run_git_diff(repo: Path, args: list[str]) -> str:
    git_bin = shutil.which("git")
    if not git_bin:
        raise RuntimeError("git executable not found on PATH")
    proc = subprocess.run(  # nosec B603
        [git_bin, "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git exited with code {proc.returncode}")
    return proc.stdout


def _scan_diff_output(target_label: str, diff_text: str) -> ScanReport:
    added_lines = parse_added_diff_lines(diff_text)
    findings: list[Finding] = []
    seen_files: set[str] = set()

    for rel_path, line_no, line_text in added_lines:
        seen_files.add(rel_path)
        for rule in ALL_RULES:
            findings.extend(rule.scan_line(rel_path, line_no, line_text))

    findings.sort(
        key=lambda x: (SEVERITY_ORDER[x.severity], x.file, x.line, x.rule_id)
    )
    report = ScanReport(tool="VaultSweep", version=__version__, target=target_label)
    report.findings = findings
    report.files_scanned = len(seen_files)
    report.rules_run = len(ALL_RULES)
    return report


def scan_git_staged(repo_path: str | Path = ".") -> ScanReport:
    """Scan only added/modified lines in the Git staging area (index)."""
    repo = Path(repo_path).resolve()
    diff_text = _run_git_diff(repo, ["diff", "--cached", "--unified=0", "--no-color"])
    return _scan_diff_output(f"{repo} (staged)", diff_text)


def scan_git_diff(repo_path: str | Path, base_ref: str) -> ScanReport:
    """Scan only added/modified lines compared against base_ref."""
    repo = Path(repo_path).resolve()
    if base_ref.startswith("-"):
        raise ValueError(f"Invalid git ref: {base_ref}")
    try:
        diff_text = _run_git_diff(
            repo, ["diff", f"{base_ref}...HEAD", "--unified=0", "--no-color"]
        )
    except RuntimeError:
        diff_text = _run_git_diff(
            repo, ["diff", base_ref, "--unified=0", "--no-color"]
        )
    return _scan_diff_output(f"{repo} (diff {base_ref})", diff_text)
