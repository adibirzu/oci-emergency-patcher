# Security and Publishing

## Local Data Boundary

This project is designed so public source code stays separate from tenancy-local runtime data.

Ignored runtime paths:

- `config.local.*`
- `var/`
- `reports/`
- `state/`
- `*.inventory.json`
- `*.inventory.ini`
- `*.log`
- SSH keys and OCI API key files

Reports mask OCIDs by default. Do not disable `output.mask_ocids` for reports that might leave the tenancy admin boundary.

## Publish Guard

Run before every public push:

```bash
python scripts/publish_guard.py
```

The guard fails when publishable files contain:

- private key headers
- raw OCID-shaped values
- runtime report directories
- local config files
- inventory or log files

Wire the guard into CI when your GitHub token or automation account has permission to publish workflow files.

## Authentication

Supported auth modes:

- OCI config file profile
- instance principal
- resource principal
- auto-detection

Do not commit OCI config files, API keys, SSH private keys, generated inventories, or scan reports.

## Remediation Safety

`remediate` and `patch-instance` require `--confirm`. Production environments are blocked from SSH/Ansible remediation when `remediation.environment_type` is set to `production`.

Production patching should use OCI OS Management Hub. The Ansible path exists for demo, lab, workshop, and emergency validation scenarios where the operator explicitly accepts the blast radius.

## Public Repository Checklist

```bash
make verify
git status --short
python scripts/publish_guard.py
```

Only source, tests, docs, and sanitized examples should be published.
