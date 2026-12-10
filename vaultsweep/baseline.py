"""Baseline file support (.vaultsweep-baseline) for incremental adoption."""

import hashlib
import json
from pathlib import Path

from vaultsweep.models import Finding

DEFAULT_BASELINE_FILENAME = ".vaultsweep-baseline"
BASELINE_SCHEMA_VERSION = 1


def finding_fingerprint(finding: Finding) -> str:
    """Compute a stable fingerprint for a finding independent of line number shifts."""
    payload = f"{finding.rule_id}|{finding.file}|{finding.match}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


def load_baseline(path: str | Path) -> set[str]:
    """Load suppressed finding fingerprints from a .vaultsweep-baseline JSON file."""
    baseline_path = Path(path)
    if not baseline_path.exists():
        return set()
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    entries = data.get("entries", [])
    fingerprints: set[str] = set()
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get("fingerprint"), str):
            fingerprints.add(entry["fingerprint"])
        elif isinstance(entry, str):
            fingerprints.add(entry)
    return fingerprints


def save_baseline(path: str | Path, findings: list[Finding]) -> Path:
    """Write a deterministic .vaultsweep-baseline JSON file from current findings."""
    baseline_path = Path(path)
    seen: set[str] = set()
    entries: list[dict[str, str]] = []
    for f in findings:
        fp = finding_fingerprint(f)
        if fp in seen:
            continue
        seen.add(fp)
        entries.append(
            {
                "fingerprint": fp,
                "rule_id": f.rule_id,
                "file": f.file,
                "severity": f.severity.value,
            }
        )
    entries.sort(key=lambda e: (e["file"], e["rule_id"], e["fingerprint"]))
    payload = {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "entries": entries,
    }
    baseline_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return baseline_path


def filter_baseline(
    findings: list[Finding], baseline_fingerprints: set[str]
) -> tuple[list[Finding], int]:
    """Filter out findings present in the baseline; return (remaining, suppressed_count)."""
    if not baseline_fingerprints:
        return findings, 0
    remaining: list[Finding] = []
    suppressed = 0
    for f in findings:
        if finding_fingerprint(f) in baseline_fingerprints:
            suppressed += 1
        else:
            remaining.append(f)
    return remaining, suppressed
