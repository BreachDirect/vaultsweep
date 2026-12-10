"""High-entropy secret assignment detector (ENTROPY-001)."""

import math
import re
from collections import Counter

from vaultsweep.models import Finding, Severity
from vaultsweep.rules.base import Rule, RuleMeta

_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(?:[a-z0-9_]*?(?:secret|token|key|passwd|password|auth|credential|signing)[a-z0-9_]*)"
    r"\s*[=:]\s*['\"]?([A-Za-z0-9+/=_-]{32,128})['\"]?"
)

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_STELLAR_PUBLIC_RE = re.compile(r"^G[A-Z2-7]{55}$")
_STELLAR_SECRET_RE = re.compile(r"^S[A-Z2-7]{55}$")


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class HighEntropyRule(Rule):
    meta = RuleMeta(
        rule_id="ENTROPY-001",
        name="High-Entropy Secret Assignment",
        severity=Severity.MEDIUM,
        description="High-entropy random string (32+ chars) assigned to a sensitive variable.",
        remediation="Move generated secrets to environment variables or a secrets manager.",
    )
    min_entropy: float = 4.2

    def scan_line(self, file_path: str, line_no: int, line: str) -> list[Finding]:
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            return []
        lower = line.lower()
        if "example" in lower or "placeholder" in lower or "changeme" in lower or "your_" in lower:
            return []

        findings: list[Finding] = []
        for m in _ASSIGNMENT_RE.finditer(line):
            value = m.group(1)
            if _UUID_RE.match(value) or _STELLAR_PUBLIC_RE.match(value):
                continue
            if _STELLAR_SECRET_RE.match(value):
                # Already covered with CRITICAL severity by STELLAR-001
                continue
            if shannon_entropy(value) < self.min_entropy:
                continue
            findings.append(self._finding(file_path, line_no, m.start(1) + 1, value))
        return findings
