"""Typer CLI entrypoint for tfsmith."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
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
from tfsmith.monitor import (
    DriftReport,
    UpdateMonitor,
    UpdateReport,
    UpdateStatus,
    format_drift_report_markdown,
    format_update_report_markdown,
    parse_terraform_drift_output,
    send_webhook_alert,
)
from tfsmith.scheduler import generate_schedule_scripts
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


def _render_update_report(
    report: UpdateReport,
    fmt: str,
    output: Path | None,
    webhook: str | None,
) -> None:
    md_text = format_update_report_markdown(report)
    if fmt == "json":
        payload = report.model_dump_json(indent=2)
        if output:
            output.write_text(payload, encoding="utf-8")
            console.print(f"[green]Wrote JSON update report to[/green] {output}")
        else:
            print(payload)
    elif fmt == "markdown":
        if output:
            output.write_text(md_text, encoding="utf-8")
            console.print(f"[green]Wrote Markdown update report to[/green] {output}")
        else:
            print(md_text)
    else:
        summary = (
            f"Checked [bold]{report.components_checked}[/bold] components in [cyan]{report.target_dir}[/cyan]\n"
            f"Updates Needed: [bold yellow]{report.updates_available}[/bold yellow]"
        )
        console.print(Panel(summary, title="tfsmith Component & App Update Monitor", border_style="cyan"))
        if report.items:
            table = Table(show_lines=False)
            table.add_column("Component", style="bold cyan", no_wrap=True)
            table.add_column("Type", style="magenta", no_wrap=True)
            table.add_column("Current", no_wrap=True)
            table.add_column("Latest", style="bold", no_wrap=True)
            table.add_column("Status", no_wrap=True)
            table.add_column("File", style="dim")
            for item in report.items:
                if item.status == UpdateStatus.UPDATE_AVAILABLE:
                    status_str = f"[bold yellow]UPDATE ({item.update_level})[/bold yellow]"
                elif item.status == UpdateStatus.UP_TO_DATE:
                    status_str = "[green]UP TO DATE[/green]"
                else:
                    status_str = "[dim]UNKNOWN[/dim]"
                table.add_row(
                    item.name,
                    item.kind.value,
                    item.current_version,
                    item.latest_version or "-",
                    status_str,
                    item.file,
                )
            console.print(table)
        else:
            console.print("[dim]No matching providers, modules, Docker images, or Helm charts found.[/dim]")

    if webhook and report.updates_available > 0:
        ok, msg = send_webhook_alert(
            webhook,
            f"[tfsmith] {report.updates_available} Component Update(s) Needed",
            md_text,
        )
        if ok:
            console.print(f"[green]Webhook alert sent ({msg}).[/green]")
        else:
            console.print(f"[yellow]Webhook alert failed: {msg}[/yellow]")


def _resolve_env(project_dir: Path, requested_env: str | None, fallback: str = "dev") -> str:
    """Resolve target environment, auto-selecting if envs/ contains a single *.tfvars file."""
    if requested_env:
        return requested_env
    envs_dir = project_dir / "envs"
    if envs_dir.is_dir():
        available = sorted(p.stem for p in envs_dir.glob("*.tfvars"))
        if len(available) == 1:
            return available[0]
        if fallback in available:
            return fallback
        if available:
            return available[0]
    return fallback


def _render_drift_details(drift_report: DriftReport) -> None:
    """Print a human-readable, color-coded breakdown of exactly what drifted."""
    if not drift_report.drift_detected:
        if drift_report.status == "CLEAN":
            console.print(f"[bold green]CLEAN:[/bold green] {drift_report.summary}")
        return

    header_lines: list[str] = []
    if drift_report.plan_summary:
        header_lines.append(f"[bold yellow]{drift_report.plan_summary}[/bold yellow]")
    if drift_report.changed_resources:
        header_lines.append("[bold]Affected Resources:[/bold]")
        for res in drift_report.changed_resources:
            header_lines.append(f"  • [cyan]{res}[/cyan]")

    diff_body = drift_report.diff_excerpt or drift_report.details
    styled_diff_lines: list[str] = []
    for raw_line in diff_body.splitlines()[:120]:
        escaped = raw_line.replace("[", r"\[")
        s = raw_line.lstrip()
        if s.startswith("+ "):
            styled_diff_lines.append(f"[green]{escaped}[/green]")
        elif s.startswith("- "):
            styled_diff_lines.append(f"[red]{escaped}[/red]")
        elif s.startswith("~ ") or s.startswith("-/+"):
            styled_diff_lines.append(f"[yellow]{escaped}[/yellow]")
        elif s.startswith("# "):
            styled_diff_lines.append(f"[bold cyan]{escaped}[/bold cyan]")
        else:
            styled_diff_lines.append(escaped)

    sections = "\n".join(header_lines)
    if styled_diff_lines:
        sections += ("\n\n" if sections else "") + "\n".join(styled_diff_lines)

    console.print(
        Panel(
            sections or "Drift detected, but Terraform did not output detailed diff lines.",
            title=f"Drift Details — What Changed ({drift_report.environment})",
            border_style="yellow",
        )
    )


@app.command("drift")
def drift_check(
    path: Annotated[Path, typer.Argument(help="Terraform project directory.")] = Path("."),
    env: Annotated[
        str | None,
        typer.Option("--env", "-e", help="Target environment (auto-detected if omitted)."),
    ] = None,
    fmt: Annotated[
        str, typer.Option("--format", "-f", help="Output format: table, json, or markdown.")
    ] = "table",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Optional drift report output file.")
    ] = None,
    webhook: Annotated[
        str | None,
        typer.Option("--webhook", help="Slack/Teams/Discord/JSON webhook URL to alert on drift."),
    ] = None,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Preview drift check commands.")
    ] = False,
) -> None:
    """Detect infrastructure drift using `terraform plan -detailed-exitcode` with detailed diff output."""
    resolved_env = _resolve_env(path, env, fallback="prod")
    orch = DeployOrchestrator(path, environment=resolved_env)
    result = orch.plan(skip_audit=True, dry_run=dry_run, detailed_exitcode=True)

    drift_detected = any(s.name == "plan" and s.returncode == 2 for s in result.steps)
    plan_step = next((s for s in result.steps if s.name == "plan"), None)
    details = (plan_step.stdout if plan_step else "") or (result.error or "")
    plan_summary, changed_resources, diff_excerpt = parse_terraform_drift_output(details)

    if dry_run:
        status = "DRY_RUN"
        summary = "Dry-run simulation completed (no live cloud calls made)."
    elif not result.success:
        status = "ERROR"
        summary = result.error or "Drift scan failed."
    elif drift_detected:
        status = "DRIFT_DETECTED"
        summary = (
            f"Out-of-band changes detected in '{resolved_env}' "
            f"({len(changed_resources)} resource(s) affected)."
            if changed_resources
            else f"Out-of-band infrastructure changes detected in environment '{resolved_env}'."
        )
    else:
        status = "CLEAN"
        summary = f"No infrastructure drift detected in environment '{resolved_env}'."

    drift_report = DriftReport(
        target_dir=str(path.resolve()),
        environment=resolved_env,
        drift_detected=drift_detected,
        status=status,
        summary=summary,
        plan_summary=plan_summary,
        changed_resources=changed_resources,
        diff_excerpt=diff_excerpt,
        details=details,
        timestamp_utc=datetime.now(UTC).isoformat(),
    )

    md_text = format_drift_report_markdown(drift_report)
    if fmt.lower() == "json":
        payload = drift_report.model_dump_json(indent=2)
        if output:
            output.write_text(payload, encoding="utf-8")
        else:
            print(payload)
    elif fmt.lower() == "markdown":
        if output:
            output.write_text(md_text, encoding="utf-8")
        else:
            print(md_text)
    else:
        _render_deploy_result(result)
        _render_drift_details(drift_report)

    if webhook and drift_detected:
        ok, msg = send_webhook_alert(webhook, f"[tfsmith] DRIFT DETECTED ({resolved_env})", md_text)
        if ok:
            console.print(f"[green]Drift webhook alert sent ({msg}).[/green]")
        else:
            console.print(f"[yellow]Drift webhook alert failed: {msg}[/yellow]")

    if not result.success:
        raise typer.Exit(code=1)
    if drift_detected:
        raise typer.Exit(code=2)


@app.command("check-updates")
def check_updates(
    path: Annotated[Path, typer.Argument(help="Terraform project directory to inspect.")] = Path("."),
    components: Annotated[
        str | None,
        typer.Option(
            "--components",
            "-c",
            help="Comma-separated filter of specific components/apps to monitor (e.g. nextcloud,vault,azurerm).",
        ),
    ] = None,
    fmt: Annotated[
        str, typer.Option("--format", "-f", help="Output format: table, json, or markdown.")
    ] = "table",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Optional output file path.")
    ] = None,
    webhook: Annotated[
        str | None,
        typer.Option("--webhook", help="Slack/Teams/Discord/JSON webhook URL to alert if updates are needed."),
    ] = None,
    fail_on_updates: Annotated[
        bool,
        typer.Option("--fail-on-updates", help="Exit with code 3 when updates are available (for CI/CD)."),
    ] = False,
) -> None:
    """Monitor deployed Terraform providers, modules, Docker apps, and Helm charts for updates."""
    if not path.exists():
        console.print(f"[bold red]Error:[/bold red] Path does not exist: {path}")
        raise typer.Exit(code=2)

    comp_list = [c.strip() for c in components.split(",") if c.strip()] if components else None
    monitor = UpdateMonitor()
    report = monitor.check(path, only_components=comp_list)
    _render_update_report(report, fmt.lower(), output, webhook)

    if fail_on_updates and report.updates_available > 0:
        raise typer.Exit(code=3)


@app.command("watch")
def watch_project(
    path: Annotated[Path, typer.Argument(help="Terraform project directory.")] = Path("."),
    env: Annotated[
        str | None,
        typer.Option("--env", "-e", help="Target environment (auto-detected if omitted)."),
    ] = None,
    components: Annotated[
        str | None,
        typer.Option("--components", "-c", help="Comma-separated specific components/apps to monitor."),
    ] = None,
    interval_seconds: Annotated[
        int, typer.Option("--interval", help="Polling interval in seconds (when not using --once).")
    ] = 3600,
    once: Annotated[
        bool, typer.Option("--once", help="Run a single drift + update scan cycle and exit (for cron/Task Scheduler).")
    ] = False,
    webhook: Annotated[
        str | None, typer.Option("--webhook", help="Webhook URL for drift and update alerts.")
    ] = None,
    report_dir: Annotated[
        Path | None, typer.Option("--report-dir", help="Optional directory to save timestamped Markdown reports.")
    ] = None,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Dry-run Terraform drift step while checking updates.")
    ] = False,
) -> None:
    """Continuously run drift detection and component/app update monitoring on a consistent schedule."""
    resolved_env = _resolve_env(path, env, fallback="prod")
    comp_list = [c.strip() for c in components.split(",") if c.strip()] if components else None
    if report_dir:
        report_dir.mkdir(parents=True, exist_ok=True)

    cycle = 0
    while True:
        cycle += 1
        ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        console.print(
            Panel(
                f"Cycle #{cycle} at [cyan]{ts}[/cyan] | env=[bold]{resolved_env}[/bold] | target=[cyan]{path}[/cyan]",
                title="tfsmith Watch (Drift + Update Monitor)",
                border_style="cyan",
            )
        )

        # 1. Drift scan
        orch = DeployOrchestrator(path, environment=resolved_env)
        drift_res = orch.plan(skip_audit=True, dry_run=dry_run, detailed_exitcode=True)
        drift_detected = any(s.name == "plan" and s.returncode == 2 for s in drift_res.steps)
        plan_step = next((s for s in drift_res.steps if s.name == "plan"), None)
        plan_stdout = (plan_step.stdout if plan_step else "") or ""
        plan_summary, changed_resources, diff_excerpt = parse_terraform_drift_output(plan_stdout)
        _render_deploy_result(drift_res)

        drift_rep = DriftReport(
            target_dir=str(path.resolve()),
            environment=resolved_env,
            drift_detected=drift_detected,
            status="DRY_RUN" if dry_run else ("DRIFT_DETECTED" if drift_detected else "CLEAN"),
            summary="Drift detected" if drift_detected else "No drift detected",
            plan_summary=plan_summary,
            changed_resources=changed_resources,
            diff_excerpt=diff_excerpt,
            details=plan_stdout,
            timestamp_utc=ts,
        )
        _render_drift_details(drift_rep)

        if drift_detected or report_dir:
            md = format_drift_report_markdown(drift_rep)
            if report_dir:
                (report_dir / f"drift-{resolved_env}-{ts}.md").write_text(md, encoding="utf-8")
            if webhook and drift_detected:
                send_webhook_alert(webhook, f"[tfsmith] DRIFT DETECTED ({resolved_env})", md)

        # 2. Component/App Update scan
        monitor = UpdateMonitor()
        upd_report = monitor.check(path, only_components=comp_list)
        upd_out = (report_dir / f"updates-{ts}.md") if report_dir else None
        _render_update_report(upd_report, "table", None, webhook)
        if upd_out:
            upd_out.write_text(format_update_report_markdown(upd_report), encoding="utf-8")

        if once:
            break
        console.print(f"[dim]Sleeping {interval_seconds}s until next scan (Ctrl+C to stop)...[/dim]")
        try:
            time.sleep(interval_seconds)
        except KeyboardInterrupt:
            console.print("\n[yellow]Watch stopped by user.[/yellow]")
            break


@app.command("schedule")
def schedule_monitor(
    path: Annotated[Path, typer.Argument(help="Terraform project directory.")] = Path("."),
    env: Annotated[str, typer.Option("--env", "-e", help="Target environment.")] = "prod",
    interval_hours: Annotated[
        int, typer.Option("--interval-hours", help="How often (in hours) to run drift + update scans.")
    ] = 6,
    components: Annotated[
        str | None, typer.Option("--components", "-c", help="Specific components/apps to monitor.")
    ] = None,
    webhook: Annotated[
        str | None, typer.Option("--webhook", help="Optional webhook URL for alerts.")
    ] = None,
    out: Annotated[
        Path | None, typer.Option("--out", "-o", help="Directory to write schedule scripts (default: <path>/scripts).")
    ] = None,
) -> None:
    """Generate Windows Task Scheduler, Linux systemd timer, and cron configs for recurring scans."""
    comp_list = [c.strip() for c in components.split(",") if c.strip()] if components else None
    written = generate_schedule_scripts(
        path,
        environment=env,
        interval_hours=interval_hours,
        webhook_url=webhook,
        components=comp_list,
        output_dir=out,
    )
    lines = "\n".join(f"  - [cyan]{p}[/cyan]" for p in written)
    console.print(
        Panel(
            f"[bold green]Generated recurring schedule scripts (every {interval_hours}h):[/bold green]\n{lines}",
            title="tfsmith Schedule Ready",
            border_style="green",
        )
    )


def main() -> None:
    app()


if __name__ == "__main__":
    main()
