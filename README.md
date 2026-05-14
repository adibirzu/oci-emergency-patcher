# OCI Emergency Patcher

Reusable, tenancy-local tooling for OCI emergency vulnerability campaigns.

The tool scans OCI Vulnerability Scanning Service (VSS) findings for selected CVEs, maps them to Compute instances, enriches reports with optional OCI OS Management Hub context, and prepares showoci-style JSON and Markdown reports. It can also generate a demo/lab Ansible remediation plan that uses direct SSH, a jump host, OCI Bastion guidance, or console-connection guidance when SSH is unavailable.

## What It Does

- Scans one or more CVEs from config, repeated `--cve` flags, or `--cve-file`.
- Uses OCI VSS host vulnerability findings and impacted-host details.
- Optionally reports VSS Host Scan Recipe and Host Scan Target coverage.
- Optionally reports OS Management Hub managed-instance status, security update counts, reboot state, kernel versions, and CVE-related packages.
- Produces showoci-style JSON and Markdown reports with OCIDs masked by default.
- Enables required OCI Cloud Agent plugins for demos.
- Runs SSH/Ansible package updates only when explicitly confirmed.

## Production Boundary

This project is safe to use for discovery and reporting in any tenancy where the operator has appropriate OCI permissions. The SSH/Ansible remediation workflow is intended for demo, lab, workshop, and emergency validation environments.

For production patching, use OCI OS Management Hub managed instances, groups, lifecycle environments, scheduled jobs, and Ksplice where applicable. This project reports OSMH context and points operators to OSMH; it does not silently create production patch jobs.

## Privacy Model

- Source code and example config are portable and safe to publish.
- Runtime data stays in `var/`, `reports/`, or `state/`, which are ignored by git.
- Reports mask OCIDs by default.
- `scripts/publish_guard.py` fails if publishable files contain private keys, raw OCIDs, local reports, local runtime state, inventories, or logs.
- The tool does not upload discovered tenancy data to GitHub or any external service.

## Install

```bash
git clone https://github.com/adibirzu/oci-emergency-patcher.git
cd oci-emergency-patcher
make setup
. .venv/bin/activate
```

Manual install:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

## Configure

```bash
cp configs/example.yaml config.local.yaml
$EDITOR config.local.yaml
```

`config.local.yaml` is ignored by git. Keep tenancy OCIDs, SSH key paths, and operator-specific settings there.

You can also select CVEs at runtime:

```bash
oci-emergency-patcher scan --config config.local.yaml \
  --cve CVE-2026-31431 \
  --cve CVE-2026-43284
```

Or from a file:

```bash
cat > cves.txt <<'EOF'
CVE-2026-31431
CVE-2026-43284
CVE-2026-43500
EOF

oci-emergency-patcher scan --config config.local.yaml --cve-file cves.txt
```

## Common Commands

```bash
# Scan VSS findings and write showoci-style reports.
oci-emergency-patcher scan --config config.local.yaml

# Include OCI service integration context.
oci-emergency-patcher scan --config config.local.yaml --include-vss-config --include-osmh

# Build remediation/access plan only.
oci-emergency-patcher plan --config config.local.yaml

# Enable demo Cloud Agent plugins.
oci-emergency-patcher enable-plugins --config config.local.yaml

# Demo/lab remediation only; requires explicit confirmation.
oci-emergency-patcher remediate --config config.local.yaml --confirm --run-updates
```

When Ansible runs, the tool writes controller-local per-host JSON reports and rolls them into the final showoci-style output. The remediation section includes every scanned plan item: patched hosts, already-current hosts, failed hosts, missing Ansible results, and instances skipped because SSH, Bastion, or console access still needs operator action.

## Authentication

Supported modes:

- `config`: local OCI config file profile.
- `instance_principal`: OCI VM instance principal.
- `resource_principal`: OCI resource principal runtimes.
- `auto`: resource principal, then instance principal when configured, then OCI config.

Cloud Shell can use the generated OCI config profile. OCI VMs can use instance principal when IAM policies allow the instance to inspect/read the required services.

## Documentation

- [Quick Start](docs/QUICKSTART.md)
- [OCI Integrations](docs/INTEGRATIONS.md)
- [Security and Publishing](docs/SECURITY.md)

## Verification

```bash
make verify
```

This runs tests, Python compile checks, and the publish guard.

## GitHub Publishing Rule

Before pushing this project, run:

```bash
python scripts/publish_guard.py
```

Only push source, tests, docs, and sanitized examples. Never push `config.local.yaml`, `var/`, `reports/`, `state/`, inventories, logs, OCIDs, IP inventories, SSH keys, or raw tenancy findings.
