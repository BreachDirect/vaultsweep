"""Language-specific rule packs for Go, Java .properties, and Solidity."""

import re

from vaultsweep.models import Severity
from vaultsweep.rules.base import RegexRule, RuleMeta

# Solidity / EVM 32-byte hex private key in assignment
_SOLIDITY_PRIVKEY = re.compile(
    r"(?i)\b(?:private[_-]?key|deployer[_-]?key|signer[_-]?key|owner[_-]?key)"
    r"\s*[=:]\s*['\"]?(?:0x)?[0-9a-fA-F]{64}['\"]?"
)

# Java .properties database / keystore credentials
_JAVA_PROPS_SECRET = re.compile(
    r"(?i)\b(?:spring\.datasource\.password|jdbc\.password|db\.password|"
    r"javax\.net\.ssl\.keyStorePassword|server\.ssl\.key-store-password)"
    r"\s*[=:]\s*([^\s#]{8,})"
)

# Go hardcoded secret/privateKey const or var
_GO_HARDCODED_SECRET = re.compile(
    r"\b(?:const|var)\s+[A-Za-z0-9_]*(?:Secret|PrivateKey|SigningKey|ApiKey)[A-Za-z0-9_]*"
    r"(?:\s+string)?\s*=\s*\"[^\"]{16,}\""
)


class SolidityPrivateKeyRule(RegexRule):
    meta = RuleMeta(
        rule_id="SOLIDITY-001",
        name="Hardcoded EVM/Solidity Private Key",
        severity=Severity.CRITICAL,
        description="A 64-hex-character private key was found in Solidity/deployment config.",
        remediation="Load deployer private keys from encrypted keystores or environment variables.",
    )
    pattern = _SOLIDITY_PRIVKEY


class JavaPropertiesSecretRule(RegexRule):
    meta = RuleMeta(
        rule_id="JAVA-001",
        name="Hardcoded Java Properties Credential",
        severity=Severity.HIGH,
        description="A hardcoded database or keystore password was found in Java properties.",
        remediation="Inject credentials via Spring environment placeholders (${DB_PASSWORD}).",
    )
    pattern = _JAVA_PROPS_SECRET

    def _is_false_positive(self, line: str, matched: str) -> bool:
        if super()._is_false_positive(line, matched):
            return True
        if "${" in line:
            return True
        return False


class GoHardcodedSecretRule(RegexRule):
    meta = RuleMeta(
        rule_id="GO-001",
        name="Hardcoded Go Secret Constant",
        severity=Severity.HIGH,
        description="A hardcoded secret or private key constant was found in Go source.",
        remediation="Read secrets at runtime via os.Getenv or a secrets manager.",
    )
    pattern = _GO_HARDCODED_SECRET


LANG_PACK_RULES = [
    SolidityPrivateKeyRule(),
    JavaPropertiesSecretRule(),
    GoHardcodedSecretRule(),
]
