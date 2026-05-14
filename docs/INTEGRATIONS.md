# OCI Integrations

## Vulnerability Scanning Service

The scanner uses OCI Vulnerability Scanning Service host vulnerability findings as the source of truth for CVE exposure.

Workflow:

1. For each configured CVE, call VSS host vulnerability listing with `cve_reference`.
2. For each returned vulnerability, call impacted-host listing.
3. Correlate impacted hosts to Compute instances in the configured scope.
4. Mark stale findings when the Compute instance is terminated or cannot be looked up.
5. Optionally list Host Scan Recipes and Host Scan Targets to show VSS coverage.

Enable VSS configuration context:

```bash
oci-emergency-patcher scan --config config.local.yaml --include-vss-config
```

Config:

```yaml
integrations:
  vss:
    include_configuration: true
```

Required permissions depend on tenancy policy design, but the operator generally needs permission to inspect/read Vulnerability Scanning host vulnerabilities, host scan recipes, host scan targets, and Compute instances in the scanned compartments.

## OS Management Hub

OS Management Hub enrichment is report-only. It helps a tenancy admin see whether impacted instances are onboarded to OSMH and whether OSMH reports matching CVE-related package updates.

Workflow:

1. List OSMH managed instances in the scoped compartments.
2. Match managed instances to Compute instances by managed instance ID or by compartment and display name.
3. Fetch managed-instance details when available.
4. List updatable packages filtered by classification, usually `SECURITY`.
5. Keep packages whose `related_cves` intersect the selected campaign CVEs.
6. Add OSMH status, package counts, kernel version, reboot-required state, and production-oriented recommendations to the report.

Enable OSMH context:

```bash
oci-emergency-patcher scan --config config.local.yaml --include-osmh
```

Config:

```yaml
integrations:
  os_management_hub:
    enrich_scan: true
    include_package_details: true
    package_classification:
      - "SECURITY"
    max_packages_per_instance: 50
```

Recommended production flow:

1. Enable the `OS Management Hub Agent` Cloud Agent plugin.
2. Register instances as OSMH managed instances.
3. Use OSMH groups, lifecycle environments, profiles, and scheduled jobs for production patching.
4. Use this tool as a tenancy-local campaign report and exception finder.

## Cloud Agent Plugins

The `enable-plugins` command can enable demo dependencies:

```bash
oci-emergency-patcher enable-plugins --config config.local.yaml
```

Default plugins:

- Vulnerability Scanning
- OS Management Hub Agent
- Cloud Guard Workload Protection
- Compute Instance Monitoring
- Compute Instance Run Command
- Management Agent
- Custom Logs Monitoring

Production deployments should manage Cloud Agent plugins through standard tenancy governance and infrastructure-as-code.
