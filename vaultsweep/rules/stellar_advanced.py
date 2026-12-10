"""Advanced Stellar detection rules: muxed accounts and federation addresses."""

import re

from vaultsweep.models import Severity
from vaultsweep.rules.base import RegexRule, RuleMeta

# Stellar muxed account (M + 68 base32 chars = 69 chars total)
_MUXED_ACCOUNT = re.compile(r"\bM[A-Z2-7]{68}\b")

# Stellar federation address (e.g. alice*example.org) assigned to a key/account config
_FEDERATION_ADDR = re.compile(
    r"(?i)\b(?:federation|stellar|account|wallet|recipient|destination)[a-z0-9_]*"
    r"\s*[=:]\s*['\"]?([a-z0-9._-]{2,64}\*[a-z0-9.-]+\.[a-z]{2,})['\"]?"
)


class StellarMuxedAccountRule(RegexRule):
    meta = RuleMeta(
        rule_id="STELLAR-002",
        name="Hardcoded Stellar Muxed Account",
        severity=Severity.LOW,
        description="A hardcoded Stellar muxed account (M-address, 69 chars) was found in source.",
        remediation="Configure muxed accounts via environment variables or deployment manifests.",
    )
    pattern = _MUXED_ACCOUNT
    min_length = 69


class StellarFederationAddressRule(RegexRule):
    meta = RuleMeta(
        rule_id="STELLAR-003",
        name="Hardcoded Stellar Federation Address",
        severity=Severity.LOW,
        description="A hardcoded Stellar federation address (name*domain) was found in config.",
        remediation="Load federation addresses dynamically from runtime configuration.",
    )
    pattern = _FEDERATION_ADDR

    def _is_false_positive(self, line: str, matched: str) -> bool:
        if super()._is_false_positive(line, matched):
            return True
        if "example.org" in matched.lower() or "example.com" in matched.lower():
            return True
        return False
