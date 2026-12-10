"""Interactive Rich wizard for creating Terraform configurations with tfsmith."""

from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from tfsmith.blueprints import get_blueprint, list_blueprints
from tfsmith.models import (
    BackendConfig,
    BackendKind,
    BlueprintTier,
    CicdConfig,
    CicdProvider,
    ProjectSpec,
    SecurityConfig,
)


def run_interactive_wizard(console: Console) -> tuple[ProjectSpec, Path]:
    """Guide the user interactively to build a validated ProjectSpec and output directory."""
    console.print(
        Panel.fit(
            "[bold cyan]tfsmith Interactive Terraform Project Wizard[/bold cyan]\n"
            "Generate security-hardened, CI/CD-ready Terraform stacks in under a minute.",
            border_style="cyan",
        )
    )

    # 1. Tier & Blueprint selection
    tier_choice = Prompt.ask(
        "Filter blueprints by tier",
        choices=["all", "personal", "enterprise"],
        default="all",
    )
    selected_tier = None if tier_choice == "all" else BlueprintTier(tier_choice)
    blueprints = list_blueprints(tier=selected_tier)
    table = Table(title="Available System & Software Blueprints", show_lines=False)
    table.add_column("#", style="bold cyan", width=3)
    table.add_column("Blueprint ID", style="bold green", no_wrap=True)
    table.add_column("Tier", style="yellow", no_wrap=True)
    table.add_column("Summary")

    for idx, bp in enumerate(blueprints, start=1):
        table.add_row(str(idx), bp.id, bp.tier.value, bp.summary)
    console.print(table)

    bp_choices = [str(i) for i in range(1, len(blueprints) + 1)]
    chosen_idx = int(Prompt.ask("Select blueprint number", choices=bp_choices, default="1"))
    bp = blueprints[chosen_idx - 1]
    console.print(f"[green]Selected:[/green] [bold]{bp.name}[/bold] ({bp.id})\n")

    # 2. Project name & metadata
    project_name = Prompt.ask("Project name (lowercase, hyphens allowed)", default=f"my-{bp.id}")
    owner = Prompt.ask("Owner / Team", default="platform-engineering")
    cost_center = Prompt.ask("Cost Center", default="IT-INFRA")
    region = Prompt.ask("Primary Region / Site", default=bp.default_region)
    envs_raw = Prompt.ask("Environments (comma-separated)", default="dev,prod")
    environments = [e.strip() for e in envs_raw.split(",") if e.strip()]

    # 3. Software packages
    software_packages: list[str] = []
    if bp.supports_software:
        console.print(
            f"\n[bold]Supported software presets for {bp.id}:[/bold] "
            + ", ".join(bp.supports_software)
        )
        sw_raw = Prompt.ask(
            "Software packages to install (comma-separated, or 'none')",
            default=",".join(bp.supports_software[:2]),
        )
        if sw_raw.strip().lower() != "none":
            software_packages = [
                s.strip() for s in sw_raw.split(",") if s.strip() in bp.supports_software
            ]

    # 4. Remote state backend
    backend_kind_str = Prompt.ask(
        "Terraform state backend",
        choices=[b.value for b in BackendKind],
        default=bp.default_backend.value,
    )
    backend = BackendConfig(
        kind=BackendKind(backend_kind_str),
        region=region,
        key=f"stacks/{project_name}/terraform.tfstate",
    )

    # 5. Security posture
    cidr_raw = Prompt.ask(
        "Trusted management CIDR blocks (comma-separated; never use 0.0.0.0/0)",
        default="10.0.0.0/8",
    )
    allowed_cidrs = [c.strip() for c in cidr_raw.split(",") if c.strip()]
    prevent_destroy = Confirm.ask("Enable prevent_destroy on stateful resources?", default=True)
    include_pre_commit = Confirm.ask("Include .pre-commit-config.yaml security hooks?", default=True)

    security = SecurityConfig(
        allowed_cidr_blocks=allowed_cidrs,
        prevent_destroy_stateful=prevent_destroy,
        include_pre_commit=include_pre_commit,
    )

    # 6. CI/CD pipeline
    cicd_provider_str = Prompt.ask(
        "Generate CI/CD pipeline",
        choices=[c.value for c in CicdProvider],
        default=CicdProvider.GITHUB_ACTIONS.value,
    )
    enable_drift = False
    if cicd_provider_str in (CicdProvider.GITHUB_ACTIONS.value, CicdProvider.BOTH.value):
        enable_drift = Confirm.ask("Include scheduled drift detection workflow?", default=True)

    cicd = CicdConfig(
        provider=CicdProvider(cicd_provider_str),
        enable_drift_detection=enable_drift,
    )

    # 7. Output directory
    output_dir = Path(Prompt.ask("Output directory", default=f"./{project_name}"))

    spec = ProjectSpec(
        project_name=project_name,
        blueprint=bp.id,
        description=bp.summary,
        owner=owner,
        cost_center=cost_center,
        environments=environments,
        region=region,
        software_packages=software_packages,
        backend=backend,
        cicd=cicd,
        security=security,
        parameters=dict(get_blueprint(bp.id).default_parameters),
    )

    return spec, output_dir
