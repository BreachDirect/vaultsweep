from vaultsweep.rules.api_keys import API_KEY_RULES
from vaultsweep.rules.base import Rule, RuleMeta
from vaultsweep.rules.default_credentials import DefaultCredentialRule
from vaultsweep.rules.entropy import HighEntropyRule
from vaultsweep.rules.mnemonic import MnemonicPhraseRule
from vaultsweep.rules.rpc_creds import RpcEmbeddedCredentialRule
from vaultsweep.rules.stellar_advanced import (
    StellarFederationAddressRule,
    StellarMuxedAccountRule,
)
from vaultsweep.rules.stellar_secret_key import StellarSecretKeyRule

ALL_RULES: list[Rule] = [
    StellarSecretKeyRule(),
    StellarMuxedAccountRule(),
    StellarFederationAddressRule(),
    MnemonicPhraseRule(),
    DefaultCredentialRule(),
    RpcEmbeddedCredentialRule(),
    HighEntropyRule(),
    *API_KEY_RULES,
]


def list_rules() -> list[RuleMeta]:
    return [r.meta for r in ALL_RULES]


def select_rules(only: list[str] | None = None) -> list[Rule]:
    """Return rules filtered by exact rule IDs (case-insensitive), or ALL_RULES if None."""
    if not only:
        return list(ALL_RULES)
    wanted = {r.strip().upper() for r in only if r.strip()}
    selected = [r for r in ALL_RULES if r.meta.rule_id.upper() in wanted]
    unknown = wanted - {r.meta.rule_id.upper() for r in selected}
    if unknown:
        raise ValueError(f"Unknown rule ID(s): {', '.join(sorted(unknown))}")
    return selected
