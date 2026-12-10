import stat
from pathlib import Path

import pytest
import yaml

from vaultsweep.baseline import (
    DEFAULT_BASELINE_FILENAME,
    filter_baseline,
    finding_fingerprint,
    load_baseline,
    save_baseline,
)
from vaultsweep.cli import main
from vaultsweep.hooks import HOOK_MARKER, install_pre_commit_hook
from vaultsweep.models import Severity
from vaultsweep.scanner import parse_inline_ignore, scan_path

SAMPLE_STELLAR_KEY = "S" + "B234567" * 7 + "B23456"  # 56 chars, valid base32


def test_inline_ignore_all_suppresses_finding(tmp_path: Path):
    target = tmp_path / "app.py"
    target.write_text(
        f'SECRET = "{SAMPLE_STELLAR_KEY}"  # vaultsweep:ignore\n',
        encoding="utf-8",
    )
    report = scan_path(tmp_path)
    assert report.summary["findings"] == 0


def test_inline_ignore_specific_rule(tmp_path: Path):
    target = tmp_path / "app.ts"
    target.write_text(
        f'const key = "{SAMPLE_STELLAR_KEY}"; // vaultsweep:ignore STELLAR-001\n'
        'const pw = "password=changeme123"; // vaultsweep:ignore STELLAR-001\n',
        encoding="utf-8",
    )
    report = scan_path(tmp_path)
    rule_ids = [f.rule_id for f in report.findings]
    assert "STELLAR-001" not in rule_ids
    assert "DEFAULT-001" in rule_ids


def test_parse_inline_ignore_variants():
    assert parse_inline_ignore("x = 1") is None
    assert parse_inline_ignore("x = 1  # vaultsweep:ignore") == set()
    assert parse_inline_ignore("x = 1 // vaultsweep:ignore STELLAR-001, api-005") == {
        "STELLAR-001",
        "API-005",
    }


def test_baseline_save_load_and_suppress(tmp_path: Path):
    leaky = tmp_path / "secrets.env"
    leaky.write_text(f"STELLAR_SECRET={SAMPLE_STELLAR_KEY}\n", encoding="utf-8")

    initial = scan_path(tmp_path)
    assert len(initial.findings) == 1

    baseline_file = tmp_path / DEFAULT_BASELINE_FILENAME
    save_baseline(baseline_file, initial.findings)

    loaded = load_baseline(baseline_file)
    assert finding_fingerprint(initial.findings[0]) in loaded

    remaining, suppressed = filter_baseline(initial.findings, loaded)
    assert remaining == []
    assert suppressed == 1

    # Auto-detected baseline suppresses legacy finding
    suppressed_report = scan_path(tmp_path)
    assert suppressed_report.summary["findings"] == 0

    # --no-baseline bypasses suppression
    raw_report = scan_path(tmp_path, use_default_baseline=False)
    assert raw_report.summary["findings"] == 1


def test_cli_write_and_apply_baseline(tmp_path: Path):
    leaky = tmp_path / "config.env"
    leaky.write_text(f"STELLAR_SECRET={SAMPLE_STELLAR_KEY}\n", encoding="utf-8")
    baseline = tmp_path / ".vaultsweep-baseline"

    code_write = main(["scan", str(tmp_path), "--write-baseline", str(baseline)])
    assert code_write == 0
    assert baseline.is_file()

    code_with_baseline = main(
        ["scan", str(tmp_path), "--baseline", str(baseline), "--fail-on", "high"]
    )
    assert code_with_baseline == 0

    code_no_baseline = main(["scan", str(tmp_path), "--no-baseline", "--fail-on", "high"])
    assert code_no_baseline == 1


def test_install_pre_commit_hook(tmp_path: Path):
    (tmp_path / ".git").mkdir()
    hook_path = install_pre_commit_hook(tmp_path, fail_on=Severity.CRITICAL)
    assert hook_path.is_file()
    content = hook_path.read_text(encoding="utf-8")
    assert HOOK_MARKER in content
    assert "--fail-on critical" in content
    assert bool(hook_path.stat().st_mode & stat.S_IXUSR)

    # Idempotent reinstall of VaultSweep hook succeeds without --force
    install_pre_commit_hook(tmp_path, fail_on=Severity.HIGH)
    assert "--fail-on high" in hook_path.read_text(encoding="utf-8")


def test_install_hook_refuses_foreign_without_force(tmp_path: Path):
    hooks_dir = tmp_path / ".git" / "hooks"
    hooks_dir.mkdir(parents=True)
    existing = hooks_dir / "pre-commit"
    existing.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")

    with pytest.raises(FileExistsError):
        install_pre_commit_hook(tmp_path, force=False)

    install_pre_commit_hook(tmp_path, force=True)
    assert HOOK_MARKER in existing.read_text(encoding="utf-8")


def test_cli_install_hook(tmp_path: Path):
    (tmp_path / ".git").mkdir()
    assert main(["install-hook", "--repo", str(tmp_path), "--fail-on", "high"]) == 0
    assert (tmp_path / ".git" / "hooks" / "pre-commit").is_file()


def test_github_action_yaml_valid():
    action_file = Path(__file__).resolve().parent.parent / "action.yml"
    data = yaml.safe_load(action_file.read_text(encoding="utf-8"))
    assert data["runs"]["using"] == "composite"
    assert data["inputs"]["fail-on"]["default"] == "high"
