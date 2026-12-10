"""Unit and CLI tests for component update monitoring, drift reporting, and scheduling."""

import json
from pathlib import Path

from typer.testing import CliRunner

from tfsmith.blueprints import TerraformGenerator, build_starter_spec
from tfsmith.cli import app
from tfsmith.models import ProjectSpec
from tfsmith.monitor import (
    ComponentKind,
    UpdateMonitor,
    UpdateStatus,
    classify_update,
    discover_components,
    format_update_report_markdown,
    parse_terraform_drift_output,
)
from tfsmith.scheduler import generate_schedule_scripts

runner = CliRunner()


def test_parse_terraform_drift_output() -> None:
    sample = """
Terraform used the selected providers to generate the following execution plan.
Terraform will perform the following actions:

  # docker_container.nginx will be updated in-place
  ~ resource "docker_container" "nginx" {
        id    = "381423b6f2b1"
      ~ name  = "test-nginx-box-dev-nginx"
      - ports {
          - external = 18080 -> null
        }
    }

Plan: 0 to add, 1 to change, 0 to destroy.
Saved the plan to: .tfsmith-dev.tfplan
"""
    plan_summary, resources, diff = parse_terraform_drift_output(sample)
    assert plan_summary == "Plan: 0 to add, 1 to change, 0 to destroy."
    assert resources == ["docker_container.nginx will be updated in-place"]
    assert "docker_container.nginx" in diff
    assert "Saved the plan to" not in diff


def test_classify_update_semver() -> None:
    assert classify_update("~> 4.5", "4.12.0") == (UpdateStatus.UPDATE_AVAILABLE, "minor")
    assert classify_update("~> 4.5", "5.0.0") == (UpdateStatus.UPDATE_AVAILABLE, "major")
    assert classify_update("1.27.0-alpine", "1.27.3-alpine") == (UpdateStatus.UPDATE_AVAILABLE, "patch")
    assert classify_update("4.12.0", "4.12.0") == (UpdateStatus.UP_TO_DATE, None)


def test_discover_and_check_updates_mocked(tmp_path: Path) -> None:
    # Generate a Docker personal homelab suite + EKS module project to test all 4 component kinds
    spec_data = build_starter_spec("personal-homelab-suite", project_name="home-apps")
    spec_data["software_packages"] = ["nextcloud", "vaultwarden"]
    gen = TerraformGenerator()
    out_dir = tmp_path / "home-apps"
    gen.generate(ProjectSpec.model_validate(spec_data), out_dir)

    discovered = discover_components(out_dir)
    kinds = {c.kind for c in discovered}
    assert ComponentKind.TERRAFORM_PROVIDER in kinds
    assert ComponentKind.DOCKER_IMAGE in kinds

    # Filter to a single specific app
    filtered = discover_components(out_dir, only_components=["vaultwarden"])
    assert len(filtered) == 1
    assert filtered[0].name == "vaultwarden"

    # Mock upstream registry HTTP responses
    def fake_http(url: str) -> str:
        if "registry.terraform.io/v1/providers/kreuzwerker/docker" in url:
            return json.dumps({"version": "3.2.0"})
        if "hub.docker.com/v2/repositories/vaultwarden/server/tags" in url:
            return json.dumps({"results": [{"name": "1.33.0-alpine"}, {"name": "1.32.5-alpine"}]})
        if "hub.docker.com/v2/repositories/library/nextcloud/tags" in url:
            return json.dumps({"results": [{"name": "31.0.0-apache"}, {"name": "30.0.1-apache"}]})
        raise ValueError(f"Unexpected URL: {url}")

    monitor = UpdateMonitor(http_get=fake_http)
    report = monitor.check(out_dir)
    assert report.components_checked == 3
    assert report.updates_available == 3

    md = format_update_report_markdown(report)
    assert "tfsmith Component & App Update Report" in md
    assert "vaultwarden" in md
    assert "1.33.0-alpine" in md


def test_discover_helm_and_module_components(tmp_path: Path) -> None:
    spec_k8s = build_starter_spec("k8s-software-stack", project_name="k8s-apps")
    spec_k8s["software_packages"] = ["ingress-nginx", "hashicorp-vault"]
    out_k8s = tmp_path / "k8s-apps"
    TerraformGenerator().generate(ProjectSpec.model_validate(spec_k8s), out_k8s)

    comps = discover_components(out_k8s)
    helm_names = {c.name for c in comps if c.kind == ComponentKind.HELM_CHART}
    assert "ingress-nginx" in helm_names
    assert "vault" in helm_names

    spec_eks = build_starter_spec("enterprise-aws-eks-platform", project_name="eks-corp")
    out_eks = tmp_path / "eks-corp"
    TerraformGenerator().generate(ProjectSpec.model_validate(spec_eks), out_eks)

    eks_comps = discover_components(out_eks)
    mod_sources = {c.source for c in eks_comps if c.kind == ComponentKind.TERRAFORM_MODULE}
    assert "terraform-aws-modules/eks/aws" in mod_sources
    assert "terraform-aws-modules/vpc/aws" in mod_sources


def test_schedule_generator_and_cli_drift_dry_run(tmp_path: Path) -> None:
    spec_data = build_starter_spec("azure-vm-stack", project_name="sched-demo")
    out_dir = tmp_path / "sched-demo"
    TerraformGenerator().generate(ProjectSpec.model_validate(spec_data), out_dir)

    written = generate_schedule_scripts(
        out_dir,
        environment="prod",
        interval_hours=6,
        components=["azurerm"],
        webhook_url="https://hooks.slack.com/services/EXAMPLE",
    )
    assert len(written) == 4
    assert any(p.suffix == ".ps1" for p in written)
    assert any(p.suffix == ".timer" for p in written)
    assert any(p.suffix == ".cron" for p in written)

    res_sched = runner.invoke(
        app, ["schedule", str(out_dir), "--env", "prod", "--interval-hours", "12"]
    )
    assert res_sched.exit_code == 0
    assert "Generated recurring schedule scripts" in res_sched.stdout

    drift_md = tmp_path / "drift.md"
    res_drift = runner.invoke(
        app,
        ["drift", str(out_dir), "--env", "prod", "--dry-run", "--format", "markdown", "--output", str(drift_md)],
    )
    assert res_drift.exit_code == 0
    assert drift_md.exists()
    assert "DRY_RUN" in drift_md.read_text(encoding="utf-8")
