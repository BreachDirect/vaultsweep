import subprocess
from pathlib import Path

from vaultsweep.cli import main
from vaultsweep.git_scan import parse_added_diff_lines, scan_git_diff, scan_git_staged
from vaultsweep.scanner import scan_path

SAMPLE_STELLAR_KEY = "S" + "B234567" * 7 + "B23456"
SAMPLE_EVM_KEY = "0x" + "a1b2c3d4" * 8


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def _init_repo(repo: Path) -> None:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "VaultSweep Test")


def test_parse_added_diff_lines():
    diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,0 +5,2 @@\n"
        "+x = 1\n"
        "+y = 2\n"
    )
    assert parse_added_diff_lines(diff) == [("app.py", 5, "x = 1"), ("app.py", 6, "y = 2")]


def test_scan_git_staged_only_inspects_staged_additions(tmp_path: Path):
    _init_repo(tmp_path)
    (tmp_path / "base.env").write_text("SAFE=1\n", encoding="utf-8")
    _git(tmp_path, "add", "base.env")
    _git(tmp_path, "commit", "-m", "init")

    # Unstaged secret should NOT appear in --staged scan
    (tmp_path / "unstaged.env").write_text(
        f"UNSTAGED_SECRET={SAMPLE_STELLAR_KEY}\n", encoding="utf-8"
    )
    clean_staged = scan_git_staged(tmp_path)
    assert clean_staged.summary["findings"] == 0

    # Staged secret SHOULD appear
    (tmp_path / "staged.env").write_text(
        f"STAGED_SECRET={SAMPLE_STELLAR_KEY}\n", encoding="utf-8"
    )
    _git(tmp_path, "add", "staged.env")
    report = scan_git_staged(tmp_path)
    assert len(report.findings) == 1
    assert report.findings[0].file == "staged.env"
    assert report.findings[0].rule_id == "STELLAR-001"
    assert main(["scan", str(tmp_path), "--staged", "--fail-on", "critical"]) == 1


def test_scan_git_diff_against_main(tmp_path: Path):
    _init_repo(tmp_path)
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")
    _git(tmp_path, "add", "README.md")
    _git(tmp_path, "commit", "-m", "initial")

    _git(tmp_path, "checkout", "-b", "feat/leak")
    (tmp_path / "deploy.sol").write_text(
        f'string constant deployer_key = "{SAMPLE_EVM_KEY}";\n', encoding="utf-8"
    )
    _git(tmp_path, "add", "deploy.sol")
    _git(tmp_path, "commit", "-m", "add deploy script")

    report = scan_git_diff(tmp_path, "main")
    assert any(f.rule_id == "SOLIDITY-001" for f in report.findings)
    assert main(["scan", str(tmp_path), "--diff", "main", "--fail-on", "high"]) == 1


def test_monorepo_rust_ts_go_java_solidity_single_pass(tmp_path: Path):
    (tmp_path / "contracts").mkdir()
    (tmp_path / "web").mkdir()
    (tmp_path / "services").mkdir()

    (tmp_path / "contracts" / "lib.rs").write_text(
        f'const KEY: &str = "{SAMPLE_STELLAR_KEY}";\n', encoding="utf-8"
    )
    (tmp_path / "web" / "client.ts").write_text(
        'const token = "ghp_1234567890abcdef1234567890abcdef1234";\n', encoding="utf-8"
    )
    (tmp_path / "services" / "signer.go").write_text(
        'const SigningKey = "super_secret_go_signing_key_12345";\n', encoding="utf-8"
    )
    (tmp_path / "services" / "application.properties").write_text(
        "spring.datasource.password=ProdDbSecret99!\n"
        "jdbc.password=${DB_PASS}\n",
        encoding="utf-8",
    )
    (tmp_path / "contracts" / "Vault.sol").write_text(
        f'string private private_key = "{SAMPLE_EVM_KEY}";\n', encoding="utf-8"
    )

    report = scan_path(tmp_path)
    assert report.files_scanned == 5
    rule_ids = {f.rule_id for f in report.findings}
    assert {"STELLAR-001", "API-002", "GO-001", "JAVA-001", "SOLIDITY-001"}.issubset(rule_ids)
    # Placeholder ${DB_PASS} in application.properties should not be flagged
    java_findings = [f for f in report.findings if f.rule_id == "JAVA-001"]
    assert len(java_findings) == 1
