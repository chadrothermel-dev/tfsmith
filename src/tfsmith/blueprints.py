"""Blueprint catalog, software presets, and Jinja2 Terraform project generator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from tfsmith import __version__
from tfsmith.models import (
    BackendKind,
    BlueprintCategory,
    BlueprintMetadata,
    CicdProvider,
    ProjectSpec,
    ProviderKind,
)

TEMPLATES_DIR = Path(__file__).parent / "templates"


SOFTWARE_PRESETS: dict[str, dict[str, Any]] = {
    "docker": {
        "name": "Docker Engine + Compose",
        "description": "Hardened Docker CE installation with log rotation and non-root group.",
        "cloud_init_packages": ["ca-certificates", "curl", "gnupg", "lsb-release"],
        "cloud_init_commands": [
            "curl -fsSL https://get.docker.com | sh",
            "mkdir -p /etc/docker",
            (
                'printf \'{"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"},'
                '"live-restore":true,"no-new-privileges":true}\' > /etc/docker/daemon.json'
            ),
            "systemctl enable --now docker",
        ],
    },
    "nginx": {
        "name": "NGINX Reverse Proxy",
        "description": "Hardened NGINX web/reverse proxy with server_tokens disabled.",
        "cloud_init_packages": ["nginx"],
        "cloud_init_commands": [
            "sed -i 's/# server_tokens off;/server_tokens off;/' /etc/nginx/nginx.conf",
            "systemctl enable --now nginx",
        ],
    },
    "postgresql": {
        "name": "PostgreSQL 16",
        "description": "PostgreSQL server bound to localhost with scram-sha-256 auth.",
        "cloud_init_packages": ["postgresql", "postgresql-contrib"],
        "cloud_init_commands": [
            "systemctl enable --now postgresql",
        ],
    },
    "node-exporter": {
        "name": "Prometheus Node Exporter",
        "description": "System metrics exporter for Prometheus/Grafana observability.",
        "cloud_init_packages": ["prometheus-node-exporter"],
        "cloud_init_commands": [
            "systemctl enable --now prometheus-node-exporter",
        ],
    },
    "wireguard": {
        "name": "WireGuard VPN",
        "description": "Modern encrypted kernel-space VPN tunnel.",
        "cloud_init_packages": ["wireguard", "wireguard-tools"],
        "cloud_init_commands": [
            "sysctl -w net.ipv4.ip_forward=1",
        ],
    },
    "fail2ban": {
        "name": "Fail2Ban Intrusion Prevention",
        "description": "Automated brute-force protection for SSH and services.",
        "cloud_init_packages": ["fail2ban"],
        "cloud_init_commands": [
            "systemctl enable --now fail2ban",
        ],
    },
    "unattended-upgrades": {
        "name": "Automated Security Patching",
        "description": "Automatic security updates enabled on boot.",
        "cloud_init_packages": ["unattended-upgrades"],
        "cloud_init_commands": [
            "dpkg-reconfigure -f noninteractive unattended-upgrades",
        ],
    },
}

K8S_SOFTWARE_CATALOG: dict[str, dict[str, Any]] = {
    "ingress-nginx": {
        "chart": "ingress-nginx",
        "repository": "https://kubernetes.github.io/ingress-nginx",
        "version": "4.11.3",
        "namespace": "ingress-nginx",
    },
    "cert-manager": {
        "chart": "cert-manager",
        "repository": "https://charts.jetstack.io",
        "version": "1.16.1",
        "namespace": "cert-manager",
    },
    "kube-prometheus-stack": {
        "chart": "kube-prometheus-stack",
        "repository": "https://prometheus-community.github.io/helm-charts",
        "version": "65.1.1",
        "namespace": "monitoring",
    },
    "argocd": {
        "chart": "argo-cd",
        "repository": "https://argoproj.github.io/argo-helm",
        "version": "7.6.12",
        "namespace": "argocd",
    },
}

DOCKER_SOFTWARE_CATALOG: dict[str, dict[str, Any]] = {
    "nginx": {
        "image": "nginx:1.27-alpine",
        "internal_port": 80,
        "external_port": 8080,
    },
    "postgres": {
        "image": "postgres:16-alpine",
        "internal_port": 5432,
        "external_port": 5432,
    },
    "redis": {
        "image": "redis:7.4-alpine",
        "internal_port": 6379,
        "external_port": 6379,
    },
    "grafana": {
        "image": "grafana/grafana-oss:11.2.2",
        "internal_port": 3000,
        "external_port": 3000,
    },
}


BLUEPRINTS: dict[str, BlueprintMetadata] = {
    "azure-vm-stack": BlueprintMetadata(
        id="azure-vm-stack",
        name="Azure Hardened Linux VM + Software Stack",
        category=BlueprintCategory.CLOUD_SYSTEM,
        provider=ProviderKind.AZURE,
        default_backend=BackendKind.AZURERM,
        default_region="eastus2",
        summary=(
            "Azure VNet, least-privilege NSG, System-Assigned Managed Identity, "
            "Key Vault, encrypted Linux VM, and cloud-init software bootstrap."
        ),
        supports_software=list(SOFTWARE_PRESETS.keys()),
        default_parameters={
            "vm_size": "Standard_D2s_v5",
            "vnet_cidr": "10.20.0.0/16",
            "subnet_cidr": "10.20.1.0/24",
            "admin_username": "azureadmin",
            "os_disk_size_gb": 64,
        },
        terraform_providers=[
            {"name": "azurerm", "source": "hashicorp/azurerm", "version": "~> 4.5"},
            {"name": "random", "source": "hashicorp/random", "version": "~> 3.6"},
        ],
    ),
    "azure-aks-stack": BlueprintMetadata(
        id="azure-aks-stack",
        name="Azure Kubernetes Service (AKS) Platform",
        category=BlueprintCategory.CLOUD_SYSTEM,
        provider=ProviderKind.AZURE,
        default_backend=BackendKind.AZURERM,
        default_region="eastus2",
        summary=(
            "Production AKS cluster with Managed Identity, Azure RBAC, Azure CNI Overlay, "
            "Key Vault Secrets Provider, and Log Analytics monitoring."
        ),
        supports_software=list(K8S_SOFTWARE_CATALOG.keys()),
        default_parameters={
            "kubernetes_version": "1.30",
            "node_vm_size": "Standard_D4s_v5",
            "node_count": 2,
            "vnet_cidr": "10.30.0.0/16",
            "subnet_cidr": "10.30.1.0/22",
        },
        terraform_providers=[
            {"name": "azurerm", "source": "hashicorp/azurerm", "version": "~> 4.5"},
        ],
    ),
    "aws-ec2-stack": BlueprintMetadata(
        id="aws-ec2-stack",
        name="AWS Hardened EC2 + VPC + SSM Stack",
        category=BlueprintCategory.CLOUD_SYSTEM,
        provider=ProviderKind.AWS,
        default_backend=BackendKind.S3,
        default_region="us-east-1",
        summary=(
            "AWS VPC, Security Group (no public SSH), IAM Role for SSM Session Manager, "
            "KMS-encrypted EBS, IMDSv2-enforced EC2 instance, and software bootstrap."
        ),
        supports_software=list(SOFTWARE_PRESETS.keys()),
        default_parameters={
            "instance_type": "t3.medium",
            "vpc_cidr": "10.40.0.0/16",
            "subnet_cidr": "10.40.1.0/24",
            "root_volume_size_gb": 50,
        },
        terraform_providers=[
            {"name": "aws", "source": "hashicorp/aws", "version": "~> 5.70"},
        ],
    ),
    "gcp-gce-stack": BlueprintMetadata(
        id="gcp-gce-stack",
        name="GCP Shielded Compute Engine + VPC Stack",
        category=BlueprintCategory.CLOUD_SYSTEM,
        provider=ProviderKind.GCP,
        default_backend=BackendKind.GCS,
        default_region="us-east4",
        summary=(
            "GCP custom VPC, IAP-only SSH firewall, least-privilege Service Account, "
            "Shielded GCE VM with Secure Boot/vTPM, and software bootstrap."
        ),
        supports_software=list(SOFTWARE_PRESETS.keys()),
        default_parameters={
            "machine_type": "e2-standard-2",
            "subnet_cidr": "10.50.1.0/24",
            "boot_disk_size_gb": 50,
            "gcp_project_id": "my-gcp-project-id",
        },
        terraform_providers=[
            {"name": "google", "source": "hashicorp/google", "version": "~> 6.8"},
        ],
    ),
    "vsphere-vm-stack": BlueprintMetadata(
        id="vsphere-vm-stack",
        name="VMware vSphere Hardened VM + Software Stack",
        category=BlueprintCategory.ONPREM_SYSTEM,
        provider=ProviderKind.VSPHERE,
        default_backend=BackendKind.LOCAL,
        default_region="dc-primary",
        summary=(
            "On-premises VMware vSphere VM cloned from golden template with EFI Secure Boot, "
            "resource reservations, guest customization, and cloud-init software stack."
        ),
        supports_software=list(SOFTWARE_PRESETS.keys()),
        default_parameters={
            "datacenter": "Datacenter-01",
            "cluster": "Cluster-Prod-01",
            "datastore": "vSAN-Datastore",
            "network": "VLAN-100-Servers",
            "template_name": "ubuntu-2404-golden-template",
            "num_cpus": 4,
            "memory_mb": 8192,
            "disk_size_gb": 80,
        },
        terraform_providers=[
            {"name": "vsphere", "source": "hashicorp/vsphere", "version": "~> 2.10"},
        ],
    ),
    "k8s-software-stack": BlueprintMetadata(
        id="k8s-software-stack",
        name="Kubernetes Hardened Software Platform (Helm)",
        category=BlueprintCategory.SOFTWARE_STACK,
        provider=ProviderKind.KUBERNETES,
        default_backend=BackendKind.LOCAL,
        default_region="cluster-default",
        summary=(
            "Terraform Helm + Kubernetes stack deploying pinned platform software "
            "(ingress-nginx, cert-manager, Prometheus/Grafana, ArgoCD) with NetworkPolicies."
        ),
        supports_software=list(K8S_SOFTWARE_CATALOG.keys()),
        default_parameters={
            "kubeconfig_path": "~/.kube/config",
            "kube_context": "default",
            "enforce_pod_security": "restricted",
        },
        terraform_providers=[
            {"name": "kubernetes", "source": "hashicorp/kubernetes", "version": "~> 2.33"},
            {"name": "helm", "source": "hashicorp/helm", "version": "~> 2.16"},
        ],
    ),
    "docker-software-stack": BlueprintMetadata(
        id="docker-software-stack",
        name="Docker Self-Hosted Software Stack",
        category=BlueprintCategory.SOFTWARE_STACK,
        provider=ProviderKind.DOCKER,
        default_backend=BackendKind.LOCAL,
        default_region="local-host",
        summary=(
            "Terraform Docker provider stack deploying pinned containerized software "
            "(NGINX, PostgreSQL, Redis, Grafana) on isolated bridge networks with healthchecks."
        ),
        supports_software=list(DOCKER_SOFTWARE_CATALOG.keys()),
        default_parameters={
            "docker_host": "unix:///var/run/docker.sock",
            "network_subnet": "172.28.0.0/24",
        },
        terraform_providers=[
            {"name": "docker", "source": "kreuzwerker/docker", "version": "~> 3.0"},
        ],
    ),
}


def get_blueprint(blueprint_id: str) -> BlueprintMetadata:
    """Return blueprint metadata or raise KeyError with helpful suggestions."""
    if blueprint_id not in BLUEPRINTS:
        available = ", ".join(sorted(BLUEPRINTS.keys()))
        raise KeyError(f"Unknown blueprint '{blueprint_id}'. Available blueprints: {available}")
    return BLUEPRINTS[blueprint_id]


def list_blueprints() -> list[BlueprintMetadata]:
    """Return all registered blueprints sorted by category and id."""
    return sorted(BLUEPRINTS.values(), key=lambda b: (b.category.value, b.id))


def build_cloud_init_script(software_packages: list[str]) -> str:
    """Build a hardened cloud-init YAML user-data script from selected software presets."""
    pkgs: list[str] = ["curl", "jq"]
    cmds: list[str] = []
    for sw in software_packages:
        preset = SOFTWARE_PRESETS.get(sw)
        if not preset:
            continue
        for p in preset["cloud_init_packages"]:
            if p not in pkgs:
                pkgs.append(p)
        cmds.extend(preset["cloud_init_commands"])

    lines = [
        "#cloud-config",
        "package_update: true",
        "package_upgrade: true",
        "packages:",
    ]
    for p in pkgs:
        lines.append(f"  - {p}")
    if cmds:
        lines.append("runcmd:")
        for c in cmds:
            escaped = c.replace("'", "''")
            lines.append(f"  - '{escaped}'")
    return "\n".join(lines) + "\n"


def load_spec_file(spec_path: Path) -> ProjectSpec:
    """Load and validate a YAML/JSON ProjectSpec file."""
    raw = yaml.safe_load(spec_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Spec file {spec_path} must contain a YAML mapping.")
    spec = ProjectSpec.model_validate(raw)
    get_blueprint(spec.blueprint)  # validate blueprint exists
    return spec


def build_starter_spec(blueprint_id: str, project_name: str = "my-infra-stack") -> dict[str, Any]:
    """Create a starter YAML dictionary for `tfsmith init-spec`."""
    bp = get_blueprint(blueprint_id)
    default_sw = bp.supports_software[:2] if bp.supports_software else []
    spec = ProjectSpec(
        project_name=project_name,
        blueprint=bp.id,
        description=bp.summary,
        region=bp.default_region,
        software_packages=default_sw,
        parameters=dict(bp.default_parameters),
    )
    spec.backend.kind = bp.default_backend
    spec.backend.region = bp.default_region
    spec.backend.key = f"stacks/{project_name}/terraform.tfstate"
    return spec.model_dump(mode="json")


class TerraformGenerator:
    """Renders complete, security-hardened Terraform projects from a ProjectSpec."""

    def __init__(self, templates_dir: Path = TEMPLATES_DIR) -> None:
        self.env = Environment(
            loader=FileSystemLoader(str(templates_dir)),
            undefined=StrictUndefined,
            trim_blocks=True,
            lstrip_blocks=True,
            keep_trailing_newline=True,
        )

    def generate(
        self,
        spec: ProjectSpec,
        output_dir: Path,
        overwrite: bool = False,
    ) -> list[Path]:
        """Generate a full Terraform project, env configs, security configs, and CI/CD pipelines."""
        bp = get_blueprint(spec.blueprint)
        if output_dir.exists() and any(output_dir.iterdir()) and not overwrite:
            raise FileExistsError(
                f"Output directory '{output_dir}' is not empty. Use --overwrite to replace files."
            )

        merged_params = {**bp.default_parameters, **spec.parameters}
        merged_tags = {
            "Project": spec.project_name,
            "Owner": spec.owner,
            "CostCenter": spec.cost_center,
            "ManagedBy": "Terraform",
            "Generator": f"tfsmith-{__version__}",
            **spec.tags,
        }

        selected_k8s_software = [
            {"id": sw, **K8S_SOFTWARE_CATALOG[sw]}
            for sw in spec.software_packages
            if sw in K8S_SOFTWARE_CATALOG
        ]
        selected_docker_software = [
            {"id": sw, **DOCKER_SOFTWARE_CATALOG[sw]}
            for sw in spec.software_packages
            if sw in DOCKER_SOFTWARE_CATALOG
        ]
        cloud_init = build_cloud_init_script(spec.software_packages)

        context: dict[str, Any] = {
            "spec": spec,
            "blueprint": bp,
            "params": merged_params,
            "tags": merged_tags,
            "tfsmith_version": __version__,
            "cloud_init": cloud_init,
            "k8s_software": selected_k8s_software,
            "docker_software": selected_docker_software,
        }

        bp_dir = bp.id.replace("-", "_")
        files_to_render: dict[str, str] = {
            "versions.tf": "common/versions.tf.j2",
            "backend.tf": "common/backend.tf.j2",
            "main.tf": f"blueprints/{bp_dir}/main.tf.j2",
            "variables.tf": f"blueprints/{bp_dir}/variables.tf.j2",
            "outputs.tf": f"blueprints/{bp_dir}/outputs.tf.j2",
            ".gitignore": "common/gitignore.j2",
            "README.md": "common/project_readme.md.j2",
            "terraform.tfvars.example": "common/tfvars_example.j2",
            ".tflint.hcl": "common/tflint.hcl.j2",
        }

        if spec.security.include_pre_commit:
            files_to_render[".pre-commit-config.yaml"] = "common/pre_commit.yaml.j2"

        if spec.cicd.provider in (CicdProvider.GITHUB_ACTIONS, CicdProvider.BOTH):
            files_to_render[".github/workflows/terraform-ci.yml"] = "cicd/github_actions_ci.yml.j2"
            if spec.cicd.enable_drift_detection:
                files_to_render[".github/workflows/terraform-drift.yml"] = (
                    "cicd/github_actions_drift.yml.j2"
                )

        if spec.cicd.provider in (CicdProvider.AZURE_DEVOPS, CicdProvider.BOTH):
            files_to_render["azure-pipelines.yml"] = "cicd/azure_devops_pipeline.yml.j2"

        written_files: list[Path] = []
        output_dir.mkdir(parents=True, exist_ok=True)

        for rel_path, template_name in files_to_render.items():
            target = output_dir / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            rendered = self.env.get_template(template_name).render(**context)
            target.write_text(rendered, encoding="utf-8")
            written_files.append(target)

        # Render per-environment tfvars and backend hcl configs
        for env_name in spec.environments:
            env_ctx = {**context, "env_name": env_name}
            tfvars_target = output_dir / "envs" / f"{env_name}.tfvars"
            tfvars_target.parent.mkdir(parents=True, exist_ok=True)
            tfvars_target.write_text(
                self.env.get_template("common/env_tfvars.j2").render(**env_ctx),
                encoding="utf-8",
            )
            written_files.append(tfvars_target)

            if spec.backend.kind != BackendKind.LOCAL:
                backend_target = output_dir / "envs" / f"{env_name}.backend.hcl"
                backend_target.write_text(
                    self.env.get_template("common/env_backend.hcl.j2").render(**env_ctx),
                    encoding="utf-8",
                )
                written_files.append(backend_target)

        # Save the canonical tfsmith.spec.yaml inside the project for reproducibility
        spec_out = output_dir / "tfsmith.spec.yaml"
        spec_out.write_text(
            yaml.safe_dump(spec.model_dump(mode="json"), sort_keys=False),
            encoding="utf-8",
        )
        written_files.append(spec_out)

        return written_files
