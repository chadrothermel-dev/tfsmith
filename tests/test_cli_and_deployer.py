"""CLI and DeployOrchestrator integration tests."""

from pathlib import Path

from typer.testing import CliRunner

from tfsmith.cli import app

runner = CliRunner()


def test_cli_list_and_doctor() -> None:
    res = runner.invoke(app, ["list"])
    assert res.exit_code == 0
    assert "azure-vm-stack" in res.stdout
    assert "k8s-software-stack" in res.stdout

    doc = runner.invoke(app, ["doctor"])
    assert doc.exit_code == 0
    assert "terraform" in doc.stdout


def test_cli_init_generate_audit_deploy_dry_run(tmp_path: Path) -> None:
    spec_file = tmp_path / "stack.yaml"
    out_dir = tmp_path / "my-azure-app"

    res_init = runner.invoke(
        app, ["init-spec", "azure-vm-stack", "--name", "my-azure-app", "--output", str(spec_file)]
    )
    assert res_init.exit_code == 0
    assert spec_file.exists()

    res_gen = runner.invoke(app, ["generate", "--spec", str(spec_file), "--out", str(out_dir)])
    assert res_gen.exit_code == 0
    assert (out_dir / "main.tf").exists()

    sarif_out = tmp_path / "report.sarif"
    res_audit = runner.invoke(
        app,
        ["audit", str(out_dir), "--no-external", "--format", "sarif", "--output", str(sarif_out)],
    )
    assert res_audit.exit_code == 0
    assert sarif_out.exists()

    res_plan = runner.invoke(app, ["plan", str(out_dir), "--env", "dev", "--dry-run"])
    assert res_plan.exit_code == 0
    assert "DRY-RUN" in res_plan.stdout

    res_deploy = runner.invoke(
        app, ["deploy", str(out_dir), "--env", "dev", "--dry-run", "--auto-approve"]
    )
    assert res_deploy.exit_code == 0
    assert "apply" in res_deploy.stdout
