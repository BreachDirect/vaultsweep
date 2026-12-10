from pathlib import Path

import pytest

from vaultsweep.cli import main
from vaultsweep.rules.entropy import HighEntropyRule, shannon_entropy
from vaultsweep.rules.stellar_advanced import (
    StellarFederationAddressRule,
    StellarMuxedAccountRule,
)
from vaultsweep.scanner import scan_path
from vaultsweep.wasm_extract import WASM_MAGIC, extract_wasm_strings

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
SAMPLE_STELLAR_KEY = "S" + "B234567" * 7 + "B23456"
SAMPLE_MUXED = "M" + "B234567" * 9 + "B2345"  # 69 chars


def test_entropy_detects_random_32plus_secret():
    rule = HighEntropyRule()
    token = "aZ9kL2mP8qR4vW7xY1bC5dE0fG3hJ6nT9uK2"
    assert shannon_entropy(token) >= 4.2
    findings = rule.scan_line("config.py", 1, f'SIGNING_SECRET = "{token}"')
    assert len(findings) == 1
    assert findings[0].rule_id == "ENTROPY-001"


def test_entropy_skips_low_entropy_and_uuids():
    rule = HighEntropyRule()
    assert rule.scan_line("a.py", 1, 'SECRET_KEY = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"') == []
    assert rule.scan_line("a.py", 2, 'SECRET_KEY = "550e8400-e29b-41d4-a716-446655440000"') == []


def test_stellar_muxed_and_federation_rules():
    muxed_rule = StellarMuxedAccountRule()
    fed_rule = StellarFederationAddressRule()

    m_findings = muxed_rule.scan_line("pay.ts", 10, f'const dest = "{SAMPLE_MUXED}";')
    assert len(m_findings) == 1
    assert m_findings[0].rule_id == "STELLAR-002"

    f_findings = fed_rule.scan_line("pay.ts", 11, 'stellar_recipient = "treasury*acme-defi.io"')
    assert len(f_findings) == 1
    assert f_findings[0].rule_id == "STELLAR-003"

    # Example domains are ignored
    assert fed_rule.scan_line("pay.ts", 12, 'stellar_recipient = "alice*example.org"') == []


def test_wasm_embedded_secret_detected(tmp_path: Path):
    wasm_bytes = (
        WASM_MAGIC + b"\x01\x00\x00\x00\x00\x00" + SAMPLE_STELLAR_KEY.encode("ascii") + b"\x00"
    )
    strings = extract_wasm_strings(wasm_bytes)
    assert any(SAMPLE_STELLAR_KEY in s for s in strings)

    wasm_file = tmp_path / "contract.wasm"
    wasm_file.write_bytes(wasm_bytes)
    report = scan_path(tmp_path)
    assert any(f.rule_id == "STELLAR-001" and f.file == "contract.wasm" for f in report.findings)


def test_only_rule_filter_cli_and_api(tmp_path: Path, capsys):
    target = tmp_path / "mixed.env"
    target.write_text(
        f"STELLAR_SECRET={SAMPLE_STELLAR_KEY}\nPASSWORD=changeme123\n",
        encoding="utf-8",
    )
    report = scan_path(tmp_path, only_rules=["STELLAR-001"])
    assert report.rules_run == 1
    assert {f.rule_id for f in report.findings} == {"STELLAR-001"}

    code = main(
        ["scan", str(tmp_path), "--only", "STELLAR-001,MNEMONIC-001", "--format", "json"]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert '"rules_run": 2' in out

    with pytest.raises(ValueError, match="Unknown rule ID"):
        scan_path(tmp_path, only_rules=["NOPE-999"])


def test_clean_repo_false_positive_rate_under_5_percent():
    report = scan_path(FIXTURES / "clean-repo")
    assert report.summary["findings"] == 0
