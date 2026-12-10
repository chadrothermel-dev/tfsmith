"""Unit tests for blueprint catalog, spec loading, and Terraform project generation."""

from pathlib import Path

import pytest
import yaml

from tfsmith.auditor import SecurityAuditor
from tfsmith.blueprints import (
    BLUEPRINTS,
    TerraformGenerator,
    build_starter_spec,
    load_spec_file,
)
from tfsmith.models import CicdProvider, ProjectSpec, Severity


@pytest.mark.parametrize("blueprint_id", sorted(BLUEPRINTS.keys()))
def test_generate_all_blueprints_clean_audit(tmp_path: Path, blueprint_id: str) -> None:
    """Every built-in blueprint should render completely and pass High/Critical security audit."""
    starter = build_starter_spec(blueprint_id, project_name=f"test-{blueprint_id}")
    starter["cicd"]["provider"] = CicdProvider.BOTH.value
    spec = ProjectSpec.model_validate(starter)

    out_dir = tmp_path / blueprint_id
    gen = TerraformGenerator()
    written = gen.generate(spec, out_dir)

    assert len(written) >= 12
    assert (out_dir / "versions.tf").exists()
    assert (out_dir / "backend.tf").exists()
    assert (out_dir / "main.tf").exists()
    assert (out_dir / "variables.tf").exists()
    assert (out_dir / "outputs.tf").exists()
    assert (out_dir / ".github" / "workflows" / "terraform-ci.yml").exists()
    assert (out_dir / ".github" / "workflows" / "terraform-drift.yml").exists()
    assert (out_dir / ".github" / "workflows" / "terraform-updates.yml").exists()
    assert (out_dir / "azure-pipelines.yml").exists()
    assert (out_dir / "envs" / "dev.tfvars").exists()
    assert (out_dir / "envs" / "prod.tfvars").exists()
    assert (out_dir / "tfsmith.spec.yaml").exists()

    # Validate generated GitHub Actions YAML parses cleanly
    gh_ci = yaml.safe_load((out_dir / ".github" / "workflows" / "terraform-ci.yml").read_text())
    assert "jobs" in gh_ci
    assert "validate-and-security" in gh_ci["jobs"]

    gh_drift = yaml.safe_load((out_dir / ".github" / "workflows" / "terraform-drift.yml").read_text())
    assert "drift-check" in gh_drift["jobs"]

    gh_updates = yaml.safe_load((out_dir / ".github" / "workflows" / "terraform-updates.yml").read_text())
    assert "check-updates" in gh_updates["jobs"]

    # Validate generated Terraform passes security audit with zero HIGH/CRITICAL issues
    auditor = SecurityAuditor()
    report = auditor.audit(out_dir, run_external=False)
    assert not report.has_blocking_findings(Severity.HIGH), (
        f"Unexpected HIGH/CRITICAL findings in {blueprint_id}: {report.findings}"
    )


def test_load_spec_file_roundtrip(tmp_path: Path) -> None:
    spec_path = tmp_path / "stack.yaml"
    data = build_starter_spec("azure-vm-stack", project_name="web-prod")
    spec_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    loaded = load_spec_file(spec_path)
    assert loaded.project_name == "web-prod"
    assert loaded.blueprint == "azure-vm-stack"


def test_overwrite_protection(tmp_path: Path) -> None:
    data = build_starter_spec("aws-ec2-stack", project_name="app-ec2")
    spec = ProjectSpec.model_validate(data)
    out_dir = tmp_path / "app-ec2"

    gen = TerraformGenerator()
    gen.generate(spec, out_dir)

    with pytest.raises(FileExistsError):
        gen.generate(spec, out_dir, overwrite=False)

    # Should succeed when overwrite=True
    written = gen.generate(spec, out_dir, overwrite=True)
    assert len(written) > 0
