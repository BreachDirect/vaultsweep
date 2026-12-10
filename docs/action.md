# VaultSweep GitHub Action & Pre-commit Guide

VaultSweep can run locally as a Git `pre-commit` hook and in CI via the reusable GitHub Action (`action.yml`).

## GitHub Actions (Stellar Wave PR Gate)

Add `.github/workflows/vaultsweep.yml` to your repository to block pull requests with `high` or `critical` secret findings:

```yaml
name: VaultSweep Secret Scan
on:
  pull_request:
  push:
    branches: [main]

jobs:
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: BreachDirect/vaultsweep@main
        with:
          target: "."
          fail-on: "high"
          format: "text"
```

## Incremental Adoption with `.vaultsweep-baseline`

Generate a baseline for existing findings so CI only fails on newly introduced secrets:

```bash
vaultsweep scan . --write-baseline .vaultsweep-baseline
```

VaultSweep automatically loads `.vaultsweep-baseline` from the scanned directory root unless `--no-baseline` is passed, or you can specify an explicit path with `--baseline path/to/.vaultsweep-baseline`.

## Inline Suppression

Suppress a verified false positive on a single line:

```python
TEST_KEY = "SB..."  # vaultsweep:ignore
# Or restrict suppression to specific rule IDs:
TEST_KEY = "SB..."  # vaultsweep:ignore STELLAR-001
```

## Local Pre-commit Hook

Install the hook once per clone:

```bash
vaultsweep install-hook --fail-on critical
```
