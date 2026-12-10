"""Safe Terraform deployment orchestrator with preflight checks, audit gates, and plan artifacts."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from tfsmith.auditor import SecurityAuditor
from tfsmith.models import AuditReport, Severity


@dataclass
class ToolStatus:
    name: str
    required: bool
    installed: bool
    path: str | None = None
    version: str | None = None


@dataclass
class StepResult:
    name: str
    command: list[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    dry_run: bool = False


@dataclass
class DeployResult:
    success: bool
    environment: str
    steps: list[StepResult] = field(default_factory=list)
    audit_report: AuditReport | None = None
    error: str | None = None


def check_local_tools() -> list[ToolStatus]:
    """Inspect local workstation / CI runner for Terraform and security toolchain."""
    specs = [
        ("terraform", True, ["terraform", "version"]),
        ("tflint", False, ["tflint", "--version"]),
        ("trivy", False, ["trivy", "--version"]),
        ("checkov", False, ["checkov", "--version"]),
        ("git", False, ["git", "--version"]),
        ("gh", False, ["gh", "--version"]),
        ("az", False, ["az", "version"]),
        ("aws", False, ["aws", "--version"]),
        ("gcloud", False, ["gcloud", "version"]),
    ]
    results: list[ToolStatus] = []
    for name, required, ver_cmd in specs:
        found = shutil.which(name)
        version_str: str | None = None
        if found:
            try:
                proc = subprocess.run(ver_cmd, capture_output=True, text=True, timeout=5, check=False)
                first_line = (proc.stdout or proc.stderr).strip().splitlines()
                if first_line:
                    version_str = first_line[0][:80]
            except Exception:
                version_str = "installed"
        results.append(
            ToolStatus(
                name=name,
                required=required,
                installed=bool(found),
                path=found,
                version=version_str,
            )
        )
    return results


class DeployOrchestrator:
    """Executes safe, repeatable Terraform workflows (init -> validate -> plan -> apply)."""

    def __init__(self, project_dir: Path, environment: str = "dev") -> None:
        self.project_dir = project_dir.resolve()
        self.environment = environment
        self.tfvars_file = self.project_dir / "envs" / f"{environment}.tfvars"
        self.backend_file = self.project_dir / "envs" / f"{environment}.backend.hcl"
        self.plan_file = self.project_dir / f".tfsmith-{environment}.tfplan"

    def _run_cmd(self, name: str, cmd: list[str], dry_run: bool = False) -> StepResult:
        if dry_run:
            return StepResult(name=name, command=cmd, returncode=0, stdout="[dry-run]", dry_run=True)

        env = os.environ.copy()
        env["TF_IN_AUTOMATION"] = "true"
        env["TF_INPUT"] = "false"

        proc = subprocess.run(
            cmd,
            cwd=self.project_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        return StepResult(
            name=name,
            command=cmd,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            dry_run=False,
        )

    def _init_cmd(self) -> list[str]:
        cmd = ["terraform", "init", "-input=false"]
        if self.backend_file.exists():
            cmd.append(f"-backend-config={self.backend_file.relative_to(self.project_dir)}")
        return cmd

    def _var_file_args(self) -> list[str]:
        if self.tfvars_file.exists():
            return [f"-var-file={self.tfvars_file.relative_to(self.project_dir)}"]
        return []

    def preflight(self, dry_run: bool = False) -> str | None:
        """Verify project directory and Terraform binary before running commands."""
        if not self.project_dir.exists():
            return f"Project directory does not exist: {self.project_dir}"
        if not list(self.project_dir.glob("*.tf")):
            return f"No .tf files found in {self.project_dir}"
        if not dry_run and not shutil.which("terraform"):
            return (
                "Terraform CLI was not found on PATH. Install Terraform "
                "(e.g., `winget install Hashicorp.Terraform` or `brew install terraform`) "
                "or run with `--dry-run` to preview commands."
            )
        return None

    def plan(
        self,
        *,
        skip_audit: bool = False,
        fail_on: Severity = Severity.HIGH,
        dry_run: bool = False,
        detailed_exitcode: bool = False,
    ) -> DeployResult:
        """Run security audit gate, init, fmt-check, validate, and saved plan."""
        result = DeployResult(success=False, environment=self.environment)

        err = self.preflight(dry_run=dry_run)
        if err:
            result.error = err
            return result

        if not skip_audit:
            auditor = SecurityAuditor()
            report = auditor.audit(self.project_dir, run_external=not dry_run)
            result.audit_report = report
            if report.has_blocking_findings(fail_on):
                result.error = (
                    f"Security audit failed: findings at or above {fail_on.value} detected. "
                    "Fix findings or pass --skip-audit to override."
                )
                return result

        steps_spec: list[tuple[str, list[str]]] = [
            ("init", self._init_cmd()),
            ("fmt-check", ["terraform", "fmt", "-check", "-recursive"]),
            ("validate", ["terraform", "validate"]),
            (
                "plan",
                [
                    "terraform",
                    "plan",
                    "-input=false",
                    "-no-color",
                    *self._var_file_args(),
                    f"-out={self.plan_file.name}",
                    *(["-detailed-exitcode"] if detailed_exitcode else []),
                ],
            ),
        ]

        for name, cmd in steps_spec:
            step = self._run_cmd(name, cmd, dry_run=dry_run)
            result.steps.append(step)
            if detailed_exitcode and name == "plan" and step.returncode == 2:
                # Exit code 2 means drift detected — surface cleanly
                result.success = True
                return result
            if step.returncode != 0:
                result.error = f"Step '{name}' failed (exit code {step.returncode})."
                return result

        result.success = True
        return result

    def deploy(
        self,
        *,
        skip_audit: bool = False,
        fail_on: Severity = Severity.HIGH,
        dry_run: bool = False,
    ) -> DeployResult:
        """Run full plan workflow and apply the exact saved plan artifact."""
        result = self.plan(skip_audit=skip_audit, fail_on=fail_on, dry_run=dry_run)
        if not result.success:
            return result

        apply_cmd = [
            "terraform",
            "apply",
            "-input=false",
            "-no-color",
            "-auto-approve",
            self.plan_file.name,
        ]
        step = self._run_cmd("apply", apply_cmd, dry_run=dry_run)
        result.steps.append(step)
        if step.returncode != 0:
            result.success = False
            result.error = f"Step 'apply' failed (exit code {step.returncode})."
        return result

    def destroy(self, *, dry_run: bool = False) -> DeployResult:
        """Run terraform destroy for the selected environment."""
        result = DeployResult(success=False, environment=self.environment)
        err = self.preflight(dry_run=dry_run)
        if err:
            result.error = err
            return result

        for name, cmd in [
            ("init", self._init_cmd()),
            (
                "destroy",
                [
                    "terraform",
                    "destroy",
                    "-input=false",
                    "-no-color",
                    "-auto-approve",
                    *self._var_file_args(),
                ],
            ),
        ]:
            step = self._run_cmd(name, cmd, dry_run=dry_run)
            result.steps.append(step)
            if step.returncode != 0:
                result.error = f"Step '{name}' failed (exit code {step.returncode})."
                return result

        result.success = True
        return result
