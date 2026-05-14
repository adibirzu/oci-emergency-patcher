from __future__ import annotations

import argparse
import json
import sys

from .config import apply_cli_overrides, load_config, prompt_for_missing, validate_config
from .discovery import discover_region
from .planner import build_remediation_plan
from .reporting import build_report, write_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="OCI emergency vulnerability scanner and patch planner.")
    parser.add_argument("command", choices=["scan", "plan", "remediate", "patch-instance", "enable-plugins", "publish-check"])
    parser.add_argument("--config", default="config.local.yaml")
    parser.add_argument("--profile")
    parser.add_argument("--auth", choices=["auto", "config", "instance_principal", "resource_principal"])
    parser.add_argument("--region", action="append")
    parser.add_argument("--cve", action="append")
    parser.add_argument("--cve-file", help="File with CVE IDs separated by newlines, commas, or spaces.")
    parser.add_argument("--output-dir")
    parser.add_argument("--include-osmh", action="store_true", help="Add OCI OS Management Hub managed-instance context to reports.")
    parser.add_argument("--include-vss-config", action="store_true", help="Add VSS recipe and target configuration context to reports.")
    parser.add_argument("--interactive", action="store_true")
    parser.add_argument("--run-updates", action="store_true")
    parser.add_argument("--target-name")
    parser.add_argument("--target-instance-id")
    parser.add_argument("--confirm", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "publish-check":
        from .publish_guard import main as guard_main

        return guard_main(["--root", "."])

    config = apply_cli_overrides(load_config(args.config), args)
    missing = validate_config(config, command=args.command)
    if missing and args.interactive:
        config = prompt_for_missing(config, missing)
        missing = validate_config(config, command=args.command)
    if missing:
        print(f"Missing required configuration: {', '.join(missing)}", file=sys.stderr)
        print("Add values to config.local.yaml or rerun with --interactive.", file=sys.stderr)
        return 2

    if args.command == "enable-plugins":
        from .plugin_manager import enable_cloud_agent_plugins

        results = enable_cloud_agent_plugins(config)
        print(
            json.dumps(
                {
                    "profile": config.scope.profile,
                    "regions": list(config.scope.regions),
                    "desired_plugins": list(config.cloud_agent.desired_plugins),
                    "totals": {
                        "instances_seen": len(results),
                        "updated": sum(1 for result in results if result.status == "updated"),
                        "already_enabled": sum(1 for result in results if result.status == "already_enabled"),
                        "errors": sum(1 for result in results if result.status == "error"),
                    },
                    "results": [result.__dict__ for result in results],
                },
                indent=2,
            )
        )
        return 0 if not any(result.status == "error" for result in results) else 1

    if args.command in {"remediate", "patch-instance"} and not args.confirm:
        print("Refusing remediation without --confirm. Run plan first and review the report.", file=sys.stderr)
        return 2
    if args.command == "patch-instance" and not (args.target_name or args.target_instance_id):
        print("patch-instance requires --target-name or --target-instance-id.", file=sys.stderr)
        return 2

    all_instances = []
    all_findings = []
    all_errors = []
    integrations = {"vss": [], "os_management_hub": []}
    for region in config.scope.regions:
        instances, findings, errors = discover_region(config, region)
        all_instances.extend(instances)
        all_findings.extend(findings)
        all_errors.extend(errors)
        if config.integrations.vss.include_configuration:
            from .vss_inventory import discover_vss_configuration

            compartments = set(config.scope.compartment_ids) or {instance.compartment_id for instance in instances}
            vss_configuration = discover_vss_configuration(config, region, compartments)
            integrations["vss"].append(vss_configuration)
            all_errors.extend(vss_configuration.get("errors", []))
        if config.integrations.os_management_hub.enrich_scan:
            from .osmh import discover_osmh_region

            osmh_report = discover_osmh_region(config, region, instances)
            integrations["os_management_hub"].append(osmh_report)
            all_errors.extend(osmh_report.get("errors", []))

    if args.command == "patch-instance":
        from .models import FindingInfo

        target = _find_target_instance(all_instances, name=args.target_name, instance_id=args.target_instance_id)
        if target is None:
            print("Target instance not found in configured scope.", file=sys.stderr)
            return 2
        all_findings = [
            FindingInfo(
                cve=(config.campaign.cves[0] if config.campaign.cves else "manual-os-update"),
                severity="MANUAL",
                finding_id="manual",
                compartment_id=target.compartment_id,
                instance_id=target.id,
            )
        ]

    plan = build_remediation_plan(config, all_instances, all_findings)
    report = build_report(
        config,
        instances=all_instances,
        findings=all_findings,
        plan=plan,
        errors=all_errors,
        integrations={key: value for key, value in integrations.items() if value},
    )
    if args.command in {"remediate", "patch-instance"}:
        from .ansible_runner import prepare_ansible_artifacts, run_ansible
        from .lifecycle import start_instances_for_plan, stop_started_instances

        started = start_instances_for_plan(config, plan) if config.remediation.start_stopped else []
        artifacts = prepare_ansible_artifacts(config, plan)
        execution = (
            run_ansible(config, artifacts)
            if config.remediation.run_updates
            else {"status": "planned", "reason": "remediation.run_updates is false"}
        )
        stopped = stop_started_instances(config, started) if started and config.remediation.stop_started else []
        report["remediation_execution"] = {
            "started": [{key: value for key, value in row.items() if key != "instance_id"} for row in started],
            "artifacts": artifacts,
            "execution": execution,
            "stopped": [{key: value for key, value in row.items() if key != "instance_id"} for row in stopped],
        }
    paths = write_report(config, report)
    console_output = {"summary": report["summary"], "artifacts": paths}
    remediation = report.get("remediation_execution", {}).get("execution", {})
    if remediation:
        console_output["remediation_summary"] = remediation.get("summary", {})
    print(json.dumps(console_output, indent=2))
    if args.command in {"remediate", "patch-instance"} and report.get("remediation_execution", {}).get("execution", {}).get("status") in {"blocked", "failed"}:
        return 3
    return 0 if not all_errors else 1


def _find_target_instance(instances, *, name: str | None, instance_id: str | None):
    for instance in instances:
        if instance_id and instance.id == instance_id:
            return instance
        if name and instance.name == name:
            return instance
    return None


if __name__ == "__main__":
    raise SystemExit(main())
