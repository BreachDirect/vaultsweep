import argparse
import sys

from vaultsweep import __version__
from vaultsweep.baseline import save_baseline
from vaultsweep.hooks import install_pre_commit_hook
from vaultsweep.models import Severity
from vaultsweep.reporter import exit_code_for_report, format_json, format_text
from vaultsweep.rules import list_rules
from vaultsweep.scanner import scan_path

SEVERITY_CHOICES = [s.value for s in Severity]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vaultsweep",
        description="Stellar-aware secrets scanner — BreachDirect / Stellar Wave 7",
    )
    p.add_argument("--version", action="version", version=f"VaultSweep {__version__}")

    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a file or directory for secrets")
    scan.add_argument("target", help="Path to scan")
    scan.add_argument(
        "--format", choices=["text", "json"], default="text", help="Output format"
    )
    scan.add_argument(
        "--fail-on",
        choices=SEVERITY_CHOICES,
        default=None,
        help="Exit 1 if findings at or above this severity (for CI)",
    )
    scan.add_argument(
        "--baseline",
        default=None,
        help="Path to .vaultsweep-baseline file suppressing known legacy findings",
    )
    scan.add_argument(
        "--no-baseline",
        action="store_true",
        help="Disable automatic loading of .vaultsweep-baseline in target root",
    )
    scan.add_argument(
        "--write-baseline",
        default=None,
        help="Write current findings to the given baseline file path",
    )

    hook = sub.add_parser(
        "install-hook", help="Install a Git pre-commit hook that runs VaultSweep"
    )
    hook.add_argument(
        "--repo",
        default=".",
        help="Path to the Git repository root (default: current directory)",
    )
    hook.add_argument(
        "--fail-on",
        choices=SEVERITY_CHOICES,
        default=Severity.CRITICAL.value,
        help="Minimum severity that blocks commits (default: critical)",
    )
    hook.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing non-VaultSweep pre-commit hook",
    )

    sub.add_parser("rules", help="List all detection rules")
    return p


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        report = scan_path(
            args.target,
            baseline_path=args.baseline,
            use_default_baseline=not args.no_baseline,
        )
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.write_baseline:
        saved = save_baseline(args.write_baseline, report.findings)
        print(f"Baseline written to {saved} ({len(report.findings)} entries)", file=sys.stderr)

    output = format_json(report) if args.format == "json" else format_text(report)
    print(output)

    threshold = Severity(args.fail_on) if args.fail_on else None
    return exit_code_for_report(report, threshold)


def cmd_install_hook(args: argparse.Namespace) -> int:
    try:
        hook_path = install_pre_commit_hook(
            repo_path=args.repo,
            fail_on=Severity(args.fail_on),
            force=args.force,
        )
    except (FileNotFoundError, FileExistsError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"Installed VaultSweep pre-commit hook at {hook_path} (fail-on={args.fail_on})")
    return 0


def cmd_rules() -> int:
    print(f"VaultSweep v{__version__} — {len(list_rules())} rules\n")
    for meta in list_rules():
        print(f"  {meta.rule_id:12} [{meta.severity.value:8}] {meta.name}")
        print(f"               {meta.description}")
        print()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "install-hook":
        return cmd_install_hook(args)
    if args.command == "rules":
        return cmd_rules()
    return 1


if __name__ == "__main__":
    sys.exit(main())
