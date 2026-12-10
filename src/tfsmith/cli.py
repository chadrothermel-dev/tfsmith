"""Typer CLI entrypoint for tfsmith."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
import yaml
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm
from rich.table import Table

from tfsmith import __version__
from tfsmith.auditor import SecurityAuditor, export_sarif
from tfsmith.blueprints import (
    DOCKER_SOFTWARE_CATALOG,
    K8S_SOFTWARE_CATALOG,
    SOFTWARE_PRESETS,
    TerraformGenerator,
    build_starter_spec,
    get_blueprint,
    list_blueprints,
    load_spec_file,
)
from tfsmith.deployer import DeployOrchestrator, DeployResult, check_local_tools
from tfsmith.models import (
    BackendConfig,
    BackendKind,
    BlueprintTier,
    CicdConfig,
    CicdProvider,
    ProjectSpec,
    Severity,
)
from tfsmith.wizard import run_interactive_wizard

app = typer.Typer(
    name="tfsmith",
    help=(
        "Security-first automated CLI for creating, auditing, and deploying "
        "Terraform configurations for cloud, on-prem systems, and software stacks."
    ),
    no_args_is_help=True,
    rich_markup_mode="rich",
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"tfsmith version [bold cyan]{__version__}[/bold cyan]")
        raise typer.Exit()


@app.callback()
def common_options(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-v",
            help="Show tfsmith version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """tfsmith root CLI."""


def _print_audit_report(report_dir: Path, fail_on: Severity, fmt: str, output: Path | None, external: bool) -> int:
    auditor = SecurityAuditor()
    report = auditor.audit(report_dir, run_external=external)

    if fmt == "json":
        payload = report.model_dump_json(indent=2)
        if output:
            output.write_text(payload, encoding="utf-8")
            console.print(f"[green]Wrote JSON audit report to[/green] {output}")
        else:
            print(payload)
    elif fmt == "sarif":
        sarif_data = json.dumps(export_sarif(report), indent=2)
        if output:
            output.write_text(sarif_data, encoding="utf-8")
            console.print(f"[green]Wrote SARIF 2.1.0 report to[/green] {output}")
        else:
            print(sarif_data)
    else:
        counts = report.count_by_severity()
        summary = (
            f"Scanned [bold]{report.files_scanned}[/bold] IaC files in [cyan]{report.target_dir}[/cyan]\n"
            f"CRITICAL: [bold red]{counts[Severity.CRITICAL]}[/bold red] | "
            f"HIGH: [red]{counts[Severity.HIGH]}[/red] | "
            f"MEDIUM: [yellow]{counts[Severity.MEDIUM]}[/yellow] | "
            f"LOW: [blue]{counts[Severity.LOW]}[/blue]"
        )
        if report.external_tools_run:
            summary += f"\nExternal scanners run: {', '.join(report.external_tools_run)}"
        console.print(Panel(summary, title="tfsmith Security Audit", border_style="cyan"))

        if report.findings:
            table = Table(show_lines=True)
            table.add_column("Rule", style="bold")
            table.add_column("Severity")
            table.add_column("Location", style="cyan")
            table.add_column("Finding & Remediation")
            sev_color = {
                Severity.CRITICAL: "bold red",
                Severity.HIGH: "red",
                Severity.MEDIUM: "yellow",
                Severity.LOW: "blue",
                Severity.INFO: "dim",
            }
            for f in report.findings:
                color = sev_color[f.severity]
                table.add_row(
                    f.rule_id,
                    f"[{color}]{f.severity.value}[/{color}]",
                    f"{f.file}:{f.line}",
                    f"[bold]{f.title}[/bold]\n[dim]{f.remediation}[/dim]",
                )
            console.print(table)
        else:
            console.print("[bold green]PASS:[/bold green] Zero security findings detected.")

    return 1 if report.has_blocking_findings(fail_on) else 0


def _render_deploy_result(result: DeployResult) -> None:
    table = Table(title=f"Execution Summary ({result.environment})")
    table.add_column("Step", style="bold")
    table.add_column("Status")
    table.add_column("Command", style="dim")

    for s in result.steps:
        if s.dry_run:
            status = "[cyan]DRY-RUN[/cyan]"
        elif s.returncode == 0:
            status = "[green]OK[/green]"
        elif s.name == "plan" and s.returncode == 2:
            status = "[yellow]DRIFT DETECTED[/yellow]"
        else:
            status = f"[bold red]FAILED ({s.returncode})[/bold red]"
        table.add_row(s.name, status, " ".join(s.command))

    console.print(table)
    if result.error:
        console.print(f"[bold red]Error:[/bold red] {result.error}")
        for s in result.steps:
            if s.returncode != 0 and s.stderr.strip():
                console.print(Panel(s.stderr.strip(), title=f"{s.name} stderr", border_style="red"))


@app.command("list")
def list_catalog(
    tier: Annotated[
        BlueprintTier | None,
        typer.Option("--tier", "-t", help="Filter catalog by tier: personal, enterprise, or both."),
    ] = None,
) -> None:
    """List all supported system blueprints and Personal/Enterprise software presets."""
    tier_color = {
        BlueprintTier.PERSONAL: "bold cyan",
        BlueprintTier.ENTERPRISE: "bold yellow",
        BlueprintTier.BOTH: "bold green",
    }

    bp_table = Table(title="System & Software Blueprints (Terraform Registry)", show_lines=False)
    bp_table.add_column("Blueprint ID", style="bold green", no_wrap=True)
    bp_table.add_column("Tier", no_wrap=True)
    bp_table.add_column("Provider", style="cyan", no_wrap=True)
    bp_table.add_column("Registry Sources", style="dim")
    bp_table.add_column("Summary")

    for bp in list_blueprints(tier=tier):
        t_style = tier_color[bp.tier]
        bp_table.add_row(
            bp.id,
            f"[{t_style}]{bp.tier.value}[/{t_style}]",
            bp.provider.value,
            ", ".join(bp.registry_sources) or "-",
            bp.summary,
        )
    console.print(bp_table)

    def _matches_tier(item_tier: str) -> bool:
        if not tier or tier == BlueprintTier.BOTH:
            return True
        return item_tier in (tier.value, "both")

    sw_table = Table(title="VM Cloud-Init Software Presets", show_lines=False)
    sw_table.add_column("Preset", style="bold cyan", no_wrap=True)
    sw_table.add_column("Tier", no_wrap=True)
    sw_table.add_column("Name", style="bold")
    sw_table.add_column("Description")
    for key, meta in SOFTWARE_PRESETS.items():
        if _matches_tier(meta["tier"]):
            sw_table.add_row(key, meta["tier"], meta["name"], meta["description"])
    console.print(sw_table)

    docker_table = Table(title="Docker Self-Hosted Software Catalog (Personal & Enterprise)", show_lines=False)
    docker_table.add_column("Package", style="bold cyan", no_wrap=True)
    docker_table.add_column("Tier", no_wrap=True)
    docker_table.add_column("Image", style="dim")
    docker_table.add_column("Description")
    for key, meta in DOCKER_SOFTWARE_CATALOG.items():
        if _matches_tier(meta["tier"]):
            docker_table.add_row(key, meta["tier"], meta["image"], meta["description"])
    console.print(docker_table)

    k8s_table = Table(title="Kubernetes Helm Software Catalog", show_lines=False)
    k8s_table.add_column("Package", style="bold cyan", no_wrap=True)
    k8s_table.add_column("Tier", no_wrap=True)
    k8s_table.add_column("Chart Version", style="dim", no_wrap=True)
    k8s_table.add_column("Description")
    for key, meta in K8S_SOFTWARE_CATALOG.items():
        if _matches_tier(meta["tier"]):
            k8s_table.add_row(key, meta["tier"], meta["version"], meta["description"])
    console.print(k8s_table)


@app.command("new")
def new_project(
    overwrite: Annotated[
        bool, typer.Option("--overwrite", help="Overwrite existing files in the target directory.")
    ] = False,
) -> None:
    """Launch the interactive wizard to generate a hardened Terraform project."""
    spec, output_dir = run_interactive_wizard(console)
    generator = TerraformGenerator()
    try:
        written = generator.generate(spec, output_dir, overwrite=overwrite)
    except FileExistsError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        Panel(
            f"[bold green]Generated {len(written)} files in {output_dir}[/bold green]\n"
            f"Next steps:\n"
            f"  1. Review [cyan]{output_dir}/envs/{spec.environments[0]}.tfvars[/cyan]\n"
            f"  2. Run [cyan]tfsmith audit {output_dir}[/cyan]\n"
            f"  3. Run [cyan]tfsmith plan {output_dir} --env {spec.environments[0]}[/cyan]",
            title="Project Created",
            border_style="green",
        )
    )
    _print_audit_report(output_dir, Severity.HIGH, "table", None, external=False)


@app.command("init-spec")
def init_spec(
    blueprint: Annotated[str, typer.Argument(help="Blueprint ID (run `tfsmith list` to see all).")],
    name: Annotated[str, typer.Option("--name", "-n", help="Project name.")] = "my-infra-stack",
    output: Annotated[
        Path, typer.Option("--output", "-o", help="Destination YAML spec file.")
    ] = Path("tfsmith.spec.yaml"),
) -> None:
    """Create a starter YAML specification file for declarative / CI/CD generation."""
    try:
        data = build_starter_spec(blueprint, project_name=name)
    except KeyError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    console.print(f"[green]Created starter spec:[/green] [cyan]{output}[/cyan]")


@app.command("generate")
def generate_project(
    spec_file: Annotated[
        Path | None, typer.Option("--spec", "-s", help="Path to a YAML ProjectSpec file.")
    ] = None,
    blueprint: Annotated[
        str | None, typer.Option("--blueprint", "-b", help="Blueprint ID (if not using --spec).")
    ] = None,
    name: Annotated[
        str | None, typer.Option("--name", "-n", help="Project name (if not using --spec).")
    ] = None,
    out: Annotated[
        Path, typer.Option("--out", "-o", help="Output directory for generated Terraform.")
    ] = Path("./generated-tf"),
    region: Annotated[str | None, typer.Option("--region", help="Target region/site.")] = None,
    envs: Annotated[
        str, typer.Option("--envs", help="Comma-separated environments.")
    ] = "dev,prod",
    software: Annotated[
        str, typer.Option("--software", help="Comma-separated software presets.")
    ] = "",
    backend: Annotated[
        BackendKind | None, typer.Option("--backend", help="Terraform state backend.")
    ] = None,
    cicd: Annotated[
        CicdProvider, typer.Option("--cicd", help="CI/CD pipeline provider.")
    ] = CicdProvider.GITHUB_ACTIONS,
    overwrite: Annotated[
        bool, typer.Option("--overwrite", help="Overwrite existing files in --out.")
    ] = False,
) -> None:
    """Generate a Terraform project non-interactively from a YAML spec or CLI flags."""
    try:
        if spec_file:
            spec = load_spec_file(spec_file)
        else:
            if not blueprint or not name:
                console.print(
                    "[bold red]Error:[/bold red] Provide either `--spec <file.yaml>` "
                    "or both `--blueprint` and `--name`."
                )
                raise typer.Exit(code=2)
            bp = get_blueprint(blueprint)
            sw_list = [s.strip() for s in software.split(",") if s.strip()]
            env_list = [e.strip() for e in envs.split(",") if e.strip()]
            chosen_backend = backend or bp.default_backend
            spec = ProjectSpec(
                project_name=name,
                blueprint=bp.id,
                description=bp.summary,
                region=region or bp.default_region,
                environments=env_list,
                software_packages=sw_list,
                backend=BackendConfig(
                    kind=chosen_backend,
                    region=region or bp.default_region,
                    key=f"stacks/{name}/terraform.tfstate",
                ),
                cicd=CicdConfig(provider=cicd),
                parameters=dict(bp.default_parameters),
            )

        generator = TerraformGenerator()
        written = generator.generate(spec, out, overwrite=overwrite)
    except Exception as exc:
        console.print(f"[bold red]Generation failed:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        f"[bold green]Success:[/bold green] Generated [bold]{len(written)}[/bold] files "
        f"for [cyan]{spec.project_name}[/cyan] ({spec.blueprint}) in [cyan]{out}[/cyan]."
    )


@app.command("audit")
def audit_project(
    path: Annotated[
        Path, typer.Argument(help="Directory containing Terraform files to audit.")
    ] = Path("."),
    fail_on: Annotated[
        Severity,
        typer.Option("--fail-on", help="Exit non-zero if findings meet/exceed this severity."),
    ] = Severity.HIGH,
    fmt: Annotated[
        str, typer.Option("--format", "-f", help="Output format: table, json, or sarif.")
    ] = "table",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Optional output file path.")
    ] = None,
    no_external: Annotated[
        bool, typer.Option("--no-external", help="Run only built-in tfsmith rules.")
    ] = False,
) -> None:
    """Run built-in + external security & compliance checks on Terraform code."""
    if not path.exists():
        console.print(f"[bold red]Error:[/bold red] Path does not exist: {path}")
        raise typer.Exit(code=2)

    exit_code = _print_audit_report(path, fail_on, fmt.lower(), output, external=not no_external)
    if exit_code != 0:
        raise typer.Exit(code=exit_code)


@app.command("doctor")
def doctor() -> None:
    """Check local workstation / CI runner for Terraform and security toolchain."""
    statuses = check_local_tools()
    table = Table(title="tfsmith Toolchain Check")
    table.add_column("Tool", style="bold")
    table.add_column("Role")
    table.add_column("Status")
    table.add_column("Version / Details", style="dim")

    for st in statuses:
        role = "Required for apply" if st.required else "Optional"
        status_str = "[green]Installed[/green]" if st.installed else "[yellow]Missing[/yellow]"
        table.add_row(st.name, role, status_str, st.version or "-")
    console.print(table)


@app.command("plan")
def plan_project(
    path: Annotated[Path, typer.Argument(help="Terraform project directory.")] = Path("."),
    env: Annotated[str, typer.Option("--env", "-e", help="Target environment.")] = "dev",
    skip_audit: Annotated[
        bool, typer.Option("--skip-audit", help="Skip pre-plan security audit gate.")
    ] = False,
    fail_on: Annotated[
        Severity, typer.Option("--fail-on", help="Security gate severity threshold.")
    ] = Severity.HIGH,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Preview commands without invoking Terraform.")
    ] = False,
) -> None:
    """Run security gate, init, fmt check, validate, and save a binary Terraform plan."""
    orch = DeployOrchestrator(path, environment=env)
    result = orch.plan(skip_audit=skip_audit, fail_on=fail_on, dry_run=dry_run)
    _render_deploy_result(result)
    if not result.success:
        raise typer.Exit(code=1)


@app.command("deploy")
def deploy_project(
    path: Annotated[Path, typer.Argument(help="Terraform project directory.")] = Path("."),
    env: Annotated[str, typer.Option("--env", "-e", help="Target environment.")] = "dev",
    auto_approve: Annotated[
        bool, typer.Option("--auto-approve", help="Skip interactive confirmation (for CI/CD).")
    ] = False,
    skip_audit: Annotated[
        bool, typer.Option("--skip-audit", help="Skip pre-deploy security audit gate.")
    ] = False,
    fail_on: Annotated[
        Severity, typer.Option("--fail-on", help="Security gate severity threshold.")
    ] = Severity.HIGH,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Preview full pipeline without mutating infra.")
    ] = False,
) -> None:
    """Execute end-to-end deployment: security audit -> init -> validate -> plan -> apply."""
    if not auto_approve and not dry_run:
        confirmed = Confirm.ask(
            f"Deploy [bold cyan]{path}[/bold cyan] to environment [bold yellow]{env}[/bold yellow]?",
            default=False,
        )
        if not confirmed:
            console.print("[yellow]Deployment cancelled.[/yellow]")
            raise typer.Exit(code=0)

    orch = DeployOrchestrator(path, environment=env)
    result = orch.deploy(skip_audit=skip_audit, fail_on=fail_on, dry_run=dry_run)
    _render_deploy_result(result)
    if not result.success:
        raise typer.Exit(code=1)


@app.command("destroy")
def destroy_project(
    path: Annotated[Path, typer.Argument(help="Terraform project directory.")] = Path("."),
    env: Annotated[str, typer.Option("--env", "-e", help="Target environment.")] = "dev",
    auto_approve: Annotated[
        bool, typer.Option("--auto-approve", help="Skip interactive confirmation.")
    ] = False,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Preview destroy commands without mutating infra.")
    ] = False,
) -> None:
    """Safely destroy Terraform-managed resources for a target environment."""
    if not auto_approve and not dry_run:
        confirmed = Confirm.ask(
            f"[bold red]DESTROY[/bold red] all resources in [cyan]{path}[/cyan] ({env})?",
            default=False,
        )
        if not confirmed:
            console.print("[yellow]Destroy cancelled.[/yellow]")
            raise typer.Exit(code=0)

    orch = DeployOrchestrator(path, environment=env)
    result = orch.destroy(dry_run=dry_run)
    _render_deploy_result(result)
    if not result.success:
        raise typer.Exit(code=1)


@app.command("drift")
def drift_check(
    path: Annotated[Path, typer.Argument(help="Terraform project directory.")] = Path("."),
    env: Annotated[str, typer.Option("--env", "-e", help="Target environment.")] = "prod",
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Preview drift check commands.")
    ] = False,
) -> None:
    """Detect infrastructure drift using `terraform plan -detailed-exitcode`."""
    orch = DeployOrchestrator(path, environment=env)
    result = orch.plan(skip_audit=True, dry_run=dry_run, detailed_exitcode=True)
    _render_deploy_result(result)
    if not result.success:
        raise typer.Exit(code=1)
    if any(s.name == "plan" and s.returncode == 2 for s in result.steps):
        raise typer.Exit(code=2)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
