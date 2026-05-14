# Quick Start

## 1. Install

```bash
git clone https://github.com/adibirzu/oci-emergency-patcher.git
cd oci-emergency-patcher
make setup
. .venv/bin/activate
```

## 2. Configure OCI Auth

Local workstation:

```bash
oci setup config
```

Then set the profile in `config.local.yaml`:

```yaml
scope:
  profile: "DEFAULT"
  auth: "config"
  regions:
    - "eu-frankfurt-1"
```

OCI Cloud Shell can also use config-file authentication. OCI VMs can use `auth: instance_principal` when IAM policies allow the VM to inspect Compute, VSS, and OS Management Hub resources.

## 3. Configure Scope and CVEs

```bash
cp configs/example.yaml config.local.yaml
$EDITOR config.local.yaml
```

Minimal campaign:

```yaml
campaign:
  name: "Emergency CVE campaign"
  cves:
    - "CVE-2026-31431"
    - "CVE-2026-43284"
```

Runtime override:

```bash
oci-emergency-patcher scan --config config.local.yaml \
  --cve CVE-2026-31431 \
  --cve CVE-2026-43284
```

File override:

```bash
oci-emergency-patcher scan --config config.local.yaml --cve-file cves.txt
```

## 4. Scan and Report

```bash
oci-emergency-patcher scan --config config.local.yaml --include-vss-config --include-osmh
```

Reports are written under `var/reports` by default. The JSON report is better for automation. The Markdown report is easier to share inside the tenancy after review.

## 5. Plan Remediation

```bash
oci-emergency-patcher plan --config config.local.yaml
```

The plan describes whether an instance is reachable by direct SSH, reachable through a selected jump host, needs OCI Bastion, needs console recovery, or needs manual operator action.

## 6. Demo/Lab Remediation

Set an SSH key path in `config.local.yaml`:

```yaml
remediation:
  environment_type: "demo"
  run_updates: false
  ssh:
    private_key_path: "${SSH_PRIVATE_KEY_PATH:-}"
```

Dry plan:

```bash
oci-emergency-patcher remediate --config config.local.yaml --confirm
```

Run updates:

```bash
oci-emergency-patcher remediate --config config.local.yaml --confirm --run-updates
```

Production environments should use OCI OS Management Hub update jobs instead of this SSH/Ansible workflow.
