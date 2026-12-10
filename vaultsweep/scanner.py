import os
import re
from pathlib import Path

from vaultsweep import __version__
from vaultsweep.baseline import DEFAULT_BASELINE_FILENAME, filter_baseline, load_baseline
from vaultsweep.models import SEVERITY_ORDER, Finding, ScanReport, Severity
from vaultsweep.rules import ALL_RULES

# Directories and extensions to skip
SKIP_DIRS = frozenset({
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "target",
    ".cargo",
})

SCAN_EXTENSIONS = frozenset({
    ".rs", ".toml", ".yaml", ".yml", ".json", ".env", ".env.example",
    ".py", ".js", ".ts", ".tsx", ".jsx", ".sh", ".md", ".txt", ".cfg",
    ".ini", ".properties", ".sql",
})

BINARY_EXTENSIONS = frozenset({
    ".wasm", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip",
    ".tar", ".gz", ".db", ".sqlite",
})

# Inline ignore directive: `# vaultsweep:ignore` or `// vaultsweep:ignore`
# Optional comma-separated rule IDs: `# vaultsweep:ignore STELLAR-001,API-005`
_INLINE_IGNORE_RE = re.compile(
    r"(?:#|//)\s*vaultsweep:ignore(?:\s+([A-Z0-9_-]+(?:\s*,\s*[A-Z0-9_-]+)*))?",
    re.IGNORECASE,
)


def parse_inline_ignore(line: str) -> set[str] | None:
    """Return None if no inline ignore directive, empty set for ignore-all, or rule IDs."""
    m = _INLINE_IGNORE_RE.search(line)
    if not m:
        return None
    raw_rules = m.group(1)
    if not raw_rules:
        return set()
    return {r.strip().upper() for r in raw_rules.split(",") if r.strip()}


def _is_ignored_inline(line: str, rule_id: str) -> bool:
    ignored = parse_inline_ignore(line)
    if ignored is None:
        return False
    return len(ignored) == 0 or rule_id.upper() in ignored


def _should_scan(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return False
    if path.suffix.lower() in SCAN_EXTENSIONS:
        return True
    # Extensionless config files
    if path.name in (".env", ".env.local", "config", "Makefile"):
        return True
    return False


def collect_files(target: Path) -> list[Path]:
    files: list[Path] = []
    if target.is_file():
        if _should_scan(target):
            files.append(target)
        return files

    for root, dirs, filenames in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in filenames:
            p = Path(root) / name
            if _should_scan(p):
                files.append(p)
    return sorted(files)


def scan_file(file_path: Path, base: Path) -> list[Finding]:
    rel = str(file_path.relative_to(base)) if file_path.is_relative_to(base) else str(file_path)
    findings: list[Finding] = []
    try:
        content = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings

    for line_no, line in enumerate(content.splitlines(), start=1):
        ignored_rules = parse_inline_ignore(line)
        if ignored_rules is not None and len(ignored_rules) == 0:
            continue
        for rule in ALL_RULES:
            if ignored_rules is not None and rule.meta.rule_id.upper() in ignored_rules:
                continue
            findings.extend(rule.scan_line(rel, line_no, line))
    return findings


def scan_path(
    target: str | Path,
    baseline_path: str | Path | None = None,
    use_default_baseline: bool = True,
) -> ScanReport:
    path = Path(target).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Target not found: {target}")

    base = path if path.is_dir() else path.parent
    files = collect_files(path)
    all_findings: list[Finding] = []

    for f in files:
        all_findings.extend(scan_file(f, base))

    resolved_baseline: Path | None = None
    if baseline_path is not None:
        resolved_baseline = Path(baseline_path)
    elif use_default_baseline:
        candidate = base / DEFAULT_BASELINE_FILENAME
        if candidate.is_file():
            resolved_baseline = candidate

    if resolved_baseline is not None and resolved_baseline.is_file():
        fingerprints = load_baseline(resolved_baseline)
        all_findings, _ = filter_baseline(all_findings, fingerprints)

    all_findings.sort(
        key=lambda x: (
            SEVERITY_ORDER[x.severity],
            x.file,
            x.line,
            x.rule_id,
        )
    )

    report = ScanReport(tool="VaultSweep", version=__version__, target=str(path))
    report.findings = all_findings
    report.files_scanned = len(files)
    report.rules_run = len(ALL_RULES)
    return report


def exceeds_threshold(findings: list[Finding], threshold: Severity) -> bool:
    threshold_rank = SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER[f.severity] <= threshold_rank for f in findings)
