"""Blueprint catalog, personal & enterprise software presets, and Jinja2 Terraform generator."""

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
    BlueprintTier,
    CicdProvider,
    ProjectSpec,
    ProviderKind,
)

TEMPLATES_DIR = Path(__file__).parent / "templates"


SOFTWARE_PRESETS: dict[str, dict[str, Any]] = {
    # --- Shared / Core Infrastructure ---
    "docker": {
        "name": "Docker Engine + Compose",
        "tier": "both",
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
        "tier": "both",
        "description": "Hardened NGINX web/reverse proxy with server_tokens disabled.",
        "cloud_init_packages": ["nginx"],
        "cloud_init_commands": [
            "sed -i 's/# server_tokens off;/server_tokens off;/' /etc/nginx/nginx.conf",
            "systemctl enable --now nginx",
        ],
    },
    "postgresql": {
        "name": "PostgreSQL 16",
        "tier": "both",
        "description": "PostgreSQL server bound to localhost with scram-sha-256 auth.",
        "cloud_init_packages": ["postgresql", "postgresql-contrib"],
        "cloud_init_commands": [
            "systemctl enable --now postgresql",
        ],
    },
    "node-exporter": {
        "name": "Prometheus Node Exporter",
        "tier": "both",
        "description": "System metrics exporter for Prometheus/Grafana observability.",
        "cloud_init_packages": ["prometheus-node-exporter"],
        "cloud_init_commands": [
            "systemctl enable --now prometheus-node-exporter",
        ],
    },
    "fail2ban": {
        "name": "Fail2Ban Intrusion Prevention",
        "tier": "both",
        "description": "Automated brute-force protection for SSH and services.",
        "cloud_init_packages": ["fail2ban"],
        "cloud_init_commands": [
            "systemctl enable --now fail2ban",
        ],
    },
    "unattended-upgrades": {
        "name": "Automated Security Patching",
        "tier": "both",
        "description": "Automatic security updates enabled on boot.",
        "cloud_init_packages": ["unattended-upgrades"],
        "cloud_init_commands": [
            "dpkg-reconfigure -f noninteractive unattended-upgrades",
        ],
    },
    # --- Personal / Homelab Software ---
    "wireguard": {
        "name": "WireGuard VPN",
        "tier": "personal",
        "description": "Modern encrypted kernel-space VPN tunnel for homelab/personal access.",
        "cloud_init_packages": ["wireguard", "wireguard-tools"],
        "cloud_init_commands": [
            "sysctl -w net.ipv4.ip_forward=1",
        ],
    },
    "tailscale": {
        "name": "Tailscale Mesh VPN",
        "tier": "personal",
        "description": "Zero-config WireGuard mesh VPN for private personal/homelab access.",
        "cloud_init_packages": ["curl"],
        "cloud_init_commands": [
            "curl -fsSL https://tailscale.com/install.sh | sh",
            "systemctl enable --now tailscaled",
        ],
    },
    "caddy": {
        "name": "Caddy Automatic HTTPS Proxy",
        "tier": "personal",
        "description": "Zero-config reverse proxy with automatic Let's Encrypt TLS certificates.",
        "cloud_init_packages": ["caddy"],
        "cloud_init_commands": [
            "systemctl enable --now caddy",
        ],
    },
    "syncthing": {
        "name": "Syncthing File Sync",
        "tier": "personal",
        "description": "Encrypted peer-to-peer personal file synchronization.",
        "cloud_init_packages": ["syncthing"],
        "cloud_init_commands": [
            "systemctl enable syncthing@root || true",
        ],
    },
    # --- Enterprise Software ---
    "auditd": {
        "name": "Linux Audit Daemon (CIS)",
        "tier": "enterprise",
        "description": "Kernel-level audit logging required for CIS Benchmark & SOC2/PCI compliance.",
        "cloud_init_packages": ["auditd", "audispd-plugins"],
        "cloud_init_commands": [
            "systemctl enable --now auditd",
        ],
    },
    "crowdsec": {
        "name": "CrowdSec Intrusion Detection",
        "tier": "enterprise",
        "description": "Collaborative behavior-based IPS and threat intelligence engine.",
        "cloud_init_packages": ["curl", "gnupg"],
        "cloud_init_commands": [
            "curl -fsSL https://install.crowdsec.net | sh",
            "apt-get install -y crowdsec || true",
            "systemctl enable --now crowdsec || true",
        ],
    },
    "otel-collector": {
        "name": "OpenTelemetry Collector",
        "tier": "enterprise",
        "description": "Vendor-neutral telemetry pipeline for enterprise metrics, logs, and traces.",
        "cloud_init_packages": ["curl"],
        "cloud_init_commands": [
            "mkdir -p /etc/otelcol",
        ],
    },
}

K8S_SOFTWARE_CATALOG: dict[str, dict[str, Any]] = {
    # --- Core / Both ---
    "ingress-nginx": {
        "tier": "both",
        "description": "Kubernetes NGINX Ingress Controller",
        "chart": "ingress-nginx",
        "repository": "https://kubernetes.github.io/ingress-nginx",
        "version": "4.11.3",
        "namespace": "ingress-nginx",
    },
    "cert-manager": {
        "tier": "both",
        "description": "Automated TLS certificate management (Let's Encrypt / internal CA)",
        "chart": "cert-manager",
        "repository": "https://charts.jetstack.io",
        "version": "1.16.1",
        "namespace": "cert-manager",
    },
    "kube-prometheus-stack": {
        "tier": "both",
        "description": "Prometheus, Alertmanager, and Grafana observability suite",
        "chart": "kube-prometheus-stack",
        "repository": "https://prometheus-community.github.io/helm-charts",
        "version": "65.1.1",
        "namespace": "monitoring",
    },
    "argocd": {
        "tier": "enterprise",
        "description": "Declarative GitOps continuous delivery controller for Kubernetes",
        "chart": "argo-cd",
        "repository": "https://argoproj.github.io/argo-helm",
        "version": "7.6.12",
        "namespace": "argocd",
    },
    # --- Enterprise Kubernetes Software ---
    "hashicorp-vault": {
        "tier": "enterprise",
        "description": "Enterprise secrets management, PKI, and dynamic credentials",
        "chart": "vault",
        "repository": "https://helm.releases.hashicorp.com",
        "version": "0.29.1",
        "namespace": "vault",
    },
    "keycloak": {
        "tier": "enterprise",
        "description": "Enterprise Identity Provider (OIDC, SAML 2.0, MFA, RBAC)",
        "chart": "keycloak",
        "repository": "oci://registry-1.docker.io/bitnamicharts",
        "version": "24.2.0",
        "namespace": "identity",
    },
    "external-secrets": {
        "tier": "enterprise",
        "description": "Syncs secrets from Azure Key Vault, AWS Secrets Manager, or Vault",
        "chart": "external-secrets",
        "repository": "https://charts.external-secrets.io",
        "version": "0.10.5",
        "namespace": "external-secrets",
    },
    "loki": {
        "tier": "enterprise",
        "description": "Horizontally scalable log aggregation system by Grafana Labs",
        "chart": "loki",
        "repository": "https://grafana.github.io/helm-charts",
        "version": "6.18.0",
        "namespace": "monitoring",
    },
    "falco": {
        "tier": "enterprise",
        "description": "CNCF runtime threat detection and anomaly alerting for Kubernetes",
        "chart": "falco",
        "repository": "https://falcosecurity.github.io/charts",
        "version": "4.12.0",
        "namespace": "falco",
    },
    "trivy-operator": {
        "tier": "enterprise",
        "description": "Continuous in-cluster vulnerability, SBOM, and CIS compliance scanner",
        "chart": "trivy-operator",
        "repository": "https://aquasecurity.github.io/helm-charts",
        "version": "0.25.0",
        "namespace": "trivy-system",
    },
    "sonarqube": {
        "tier": "enterprise",
        "description": "Enterprise static code analysis, SAST, and code quality gates",
        "chart": "sonarqube",
        "repository": "https://SonarSource.github.io/helm-chart-sonarqube",
        "version": "10.7.0",
        "namespace": "sonarqube",
    },
    "harbor": {
        "tier": "enterprise",
        "description": "Enterprise CNCF container registry with image signing & vulnerability scanning",
        "chart": "harbor",
        "repository": "https://helm.goharbor.io",
        "version": "1.16.0",
        "namespace": "harbor",
    },
    "gitlab-runner": {
        "tier": "enterprise",
        "description": "Self-hosted GitLab CI/CD Kubernetes executor runner",
        "chart": "gitlab-runner",
        "repository": "https://charts.gitlab.io",
        "version": "0.70.0",
        "namespace": "gitlab-runner",
    },
}

DOCKER_SOFTWARE_CATALOG: dict[str, dict[str, Any]] = {
    # --- Core / Both ---
    "nginx": {
        "tier": "both",
        "description": "Hardened NGINX reverse proxy & web server",
        "image": "nginx:1.27-alpine",
        "internal_port": 80,
        "external_port": 8080,
    },
    "postgres": {
        "tier": "both",
        "description": "PostgreSQL 16 relational database",
        "image": "postgres:16-alpine",
        "internal_port": 5432,
        "external_port": 5432,
    },
    "redis": {
        "tier": "both",
        "description": "Redis in-memory cache & message broker",
        "image": "redis:7.4-alpine",
        "internal_port": 6379,
        "external_port": 6379,
    },
    "grafana": {
        "tier": "both",
        "description": "Grafana dashboards and observability UI",
        "image": "grafana/grafana-oss:11.2.2",
        "internal_port": 3000,
        "external_port": 3000,
    },
    # --- Personal / Homelab Software ---
    "nextcloud": {
        "tier": "personal",
        "description": "Self-hosted personal cloud drive, calendar, and contacts",
        "image": "nextcloud:30-apache",
        "internal_port": 80,
        "external_port": 8081,
    },
    "jellyfin": {
        "tier": "personal",
        "description": "Free & open-source personal media streaming server",
        "image": "jellyfin/jellyfin:10.10.3",
        "internal_port": 8096,
        "external_port": 8096,
    },
    "home-assistant": {
        "tier": "personal",
        "description": "Local-first smart home automation hub",
        "image": "ghcr.io/home-assistant/home-assistant:2024.12",
        "internal_port": 8123,
        "external_port": 8123,
    },
    "vaultwarden": {
        "tier": "personal",
        "description": "Lightweight self-hosted Bitwarden-compatible password manager",
        "image": "vaultwarden/server:1.32.5-alpine",
        "internal_port": 80,
        "external_port": 8222,
    },
    "pihole": {
        "tier": "personal",
        "description": "Network-wide DNS ad & tracker blocker",
        "image": "pihole/pihole:2024.07.0",
        "internal_port": 80,
        "external_port": 8053,
    },
    "gitea": {
        "tier": "personal",
        "description": "Fast, self-hosted personal Git server & CI runner",
        "image": "gitea/gitea:1.22.4-rootless",
        "internal_port": 3000,
        "external_port": 3001,
    },
    "uptime-kuma": {
        "tier": "personal",
        "description": "Self-hosted uptime monitoring and status page",
        "image": "louislam/uptime-kuma:1.23.15-alpine",
        "internal_port": 3001,
        "external_port": 3002,
    },
    "caddy": {
        "tier": "personal",
        "description": "Automatic HTTPS reverse proxy for homelab services",
        "image": "caddy:2.8-alpine",
        "internal_port": 80,
        "external_port": 8082,
    },
    # --- Enterprise Self-Hosted Software ---
    "sonarqube": {
        "tier": "enterprise",
        "description": "Enterprise SAST & code quality inspection server",
        "image": "sonarqube:10.7-community",
        "internal_port": 9000,
        "external_port": 9000,
    },
    "keycloak": {
        "tier": "enterprise",
        "description": "Enterprise OIDC/SAML Identity & Access Management server",
        "image": "quay.io/keycloak/keycloak:26.0",
        "internal_port": 8080,
        "external_port": 8443,
    },
    "vault": {
        "tier": "enterprise",
        "description": "HashiCorp Vault secrets management server",
        "image": "hashicorp/vault:1.18",
        "internal_port": 8200,
        "external_port": 8200,
    },
    "prometheus": {
        "tier": "enterprise",
        "description": "Time-series metrics engine & alerting server",
        "image": "prom/prometheus:v2.55.1",
        "internal_port": 9090,
        "external_port": 9090,
    },
    "loki": {
        "tier": "enterprise",
        "description": "Enterprise log aggregation engine",
        "image": "grafana/loki:3.2.1",
        "internal_port": 3100,
        "external_port": 3100,
    },
}

PERSONAL_DOCKER_KEYS = [
    k for k, v in DOCKER_SOFTWARE_CATALOG.items() if v["tier"] in ("personal", "both")
]
ALL_DOCKER_KEYS = list(DOCKER_SOFTWARE_CATALOG.keys())


BLUEPRINTS: dict[str, BlueprintMetadata] = {
    # =========================================================================
    # PERSONAL / HOMELAB BLUEPRINTS
    # =========================================================================
    "proxmox-homelab-vm": BlueprintMetadata(
        id="proxmox-homelab-vm",
        name="Proxmox VE Homelab VM + Personal Software Stack",
        tier=BlueprintTier.PERSONAL,
        category=BlueprintCategory.PERSONAL_HOMELAB,
        provider=ProviderKind.PROXMOX,
        default_backend=BackendKind.LOCAL,
        default_region="pve-node-01",
        summary=(
            "Community-standard bpg/proxmox VM cloned from Ubuntu cloud-init template with "
            "QEMU guest agent, VLAN tagging, and personal software bootstrap."
        ),
        registry_sources=["bpg/proxmox (~> 0.125)"],
        supports_software=[
            k for k, v in SOFTWARE_PRESETS.items() if v["tier"] in ("personal", "both")
        ],
        default_parameters={
            "proxmox_endpoint": "https://pve.home.arpa:8006/",
            "node_name": "pve",
            "template_vm_id": 9000,
            "datastore_id": "local-lvm",
            "bridge": "vmbr0",
            "vlan_id": 0,
            "cpu_cores": 2,
            "memory_mb": 4096,
            "disk_size_gb": 40,
            "admin_username": "homelab",
        },
        terraform_providers=[
            {"name": "proxmox", "source": "bpg/proxmox", "version": "~> 0.125"},
        ],
    ),
    "personal-homelab-suite": BlueprintMetadata(
        id="personal-homelab-suite",
        name="Personal Self-Hosted Homelab Suite (Docker)",
        tier=BlueprintTier.PERSONAL,
        category=BlueprintCategory.PERSONAL_HOMELAB,
        provider=ProviderKind.DOCKER,
        default_backend=BackendKind.LOCAL,
        default_region="homelab-host",
        summary=(
            "Turnkey self-hosted personal apps (Nextcloud, Jellyfin, Home Assistant, "
            "Vaultwarden, Pi-hole, Gitea, Uptime Kuma, Caddy) on isolated Docker networks."
        ),
        registry_sources=["kreuzwerker/docker (~> 3.0)"],
        supports_software=PERSONAL_DOCKER_KEYS,
        default_parameters={
            "docker_host": "unix:///var/run/docker.sock",
            "network_subnet": "172.29.0.0/24",
            "timezone": "America/New_York",
        },
        terraform_providers=[
            {"name": "docker", "source": "kreuzwerker/docker", "version": "~> 3.0"},
        ],
    ),
    "personal-edge-network": BlueprintMetadata(
        id="personal-edge-network",
        name="Personal Zero-Trust Access (Tailscale + Cloudflare)",
        tier=BlueprintTier.PERSONAL,
        category=BlueprintCategory.PERSONAL_HOMELAB,
        provider=ProviderKind.TAILSCALE_CLOUDFLARE,
        default_backend=BackendKind.LOCAL,
        default_region="global-edge",
        summary=(
            "Zero-port-forwarding personal network combining Tailscale ACLs/MagicDNS "
            "(tailscale/tailscale) and Cloudflare Zero Trust Tunnel + DNS (cloudflare/cloudflare)."
        ),
        registry_sources=["tailscale/tailscale (~> 0.30)", "cloudflare/cloudflare (~> 5.30)"],
        supports_software=[],
        default_parameters={
            "tailnet_domain": "example.ts.net",
            "cloudflare_zone_id": "replace-with-zone-id",
            "cloudflare_account_id": "replace-with-account-id",
            "app_hostname": "homelab.example.com",
            "local_service_url": "http://127.0.0.1:8080",
        },
        terraform_providers=[
            {"name": "tailscale", "source": "tailscale/tailscale", "version": "~> 0.30"},
            {"name": "cloudflare", "source": "cloudflare/cloudflare", "version": "~> 5.30"},
        ],
    ),
    "aws-freetier-ec2": BlueprintMetadata(
        id="aws-freetier-ec2",
        name="AWS Free Tier Hardened EC2 + SSM Lab",
        tier=BlueprintTier.PERSONAL,
        category=BlueprintCategory.PERSONAL_HOMELAB,
        provider=ProviderKind.AWS,
        default_backend=BackendKind.LOCAL,
        default_region="us-east-1",
        summary=(
            "Strict AWS Free Tier EC2 lab (t3.micro, 20GB AWS-managed encrypted gp3, "
            "no paid KMS/NAT/detailed monitoring) with SSM Session Manager and zero public SSH."
        ),
        registry_sources=["hashicorp/aws (~> 5.70)"],
        supports_software=[
            k for k, v in SOFTWARE_PRESETS.items() if v["tier"] in ("personal", "both")
        ],
        default_parameters={
            "instance_type": "t3.micro",
            "vpc_cidr": "10.70.0.0/16",
            "subnet_cidr": "10.70.1.0/24",
            "root_volume_size_gb": 20,
        },
        terraform_providers=[
            {"name": "aws", "source": "hashicorp/aws", "version": "~> 5.70"},
        ],
    ),
    # =========================================================================
    # ENTERPRISE PLATFORM & SOFTWARE BLUEPRINTS
    # =========================================================================
    "enterprise-vault-platform": BlueprintMetadata(
        id="enterprise-vault-platform",
        name="Enterprise HashiCorp Vault (Secrets, PKI & OIDC)",
        tier=BlueprintTier.ENTERPRISE,
        category=BlueprintCategory.ENTERPRISE_PLATFORM,
        provider=ProviderKind.VAULT,
        default_backend=BackendKind.AZURERM,
        default_region="eastus2",
        summary=(
            "Official hashicorp/vault configuration-as-code: KVv2 secrets mount, internal "
            "PKI root/issuing role, JWT/OIDC CI/CD auth backend, and least-privilege policies."
        ),
        registry_sources=["hashicorp/vault (~> 5.14)"],
        supports_software=[],
        default_parameters={
            "vault_address": "https://vault.corp.internal:8200",
            "pki_common_name": "corp.internal",
            "oidc_discovery_url": "https://token.actions.githubusercontent.com",
            "kv_mount_path": "enterprise-secrets",
        },
        terraform_providers=[
            {"name": "vault", "source": "hashicorp/vault", "version": "~> 5.14"},
        ],
    ),
    "enterprise-keycloak-sso": BlueprintMetadata(
        id="enterprise-keycloak-sso",
        name="Enterprise Keycloak SSO & Identity Provider",
        tier=BlueprintTier.ENTERPRISE,
        category=BlueprintCategory.ENTERPRISE_PLATFORM,
        provider=ProviderKind.KEYCLOAK,
        default_backend=BackendKind.AZURERM,
        default_region="eastus2",
        summary=(
            "Official keycloak/keycloak identity-as-code: hardened Realm (TLS, brute-force "
            "protection, strong password policy), confidential OIDC client, and RBAC groups."
        ),
        registry_sources=["keycloak/keycloak (~> 5.11)"],
        supports_software=[],
        default_parameters={
            "keycloak_url": "https://sso.corp.internal",
            "realm_name": "enterprise-sso",
            "app_client_id": "platform-portal",
            "app_redirect_uri": "https://portal.corp.internal/oauth2/callback",
        },
        terraform_providers=[
            {"name": "keycloak", "source": "keycloak/keycloak", "version": "~> 5.11"},
        ],
    ),
    "enterprise-grafana-observability": BlueprintMetadata(
        id="enterprise-grafana-observability",
        name="Enterprise Grafana Observability-as-Code",
        tier=BlueprintTier.ENTERPRISE,
        category=BlueprintCategory.ENTERPRISE_PLATFORM,
        provider=ProviderKind.GRAFANA,
        default_backend=BackendKind.AZURERM,
        default_region="eastus2",
        summary=(
            "Official grafana/grafana observability-as-code: RBAC folders, Prometheus & Loki "
            "data sources, alerting contact points, and golden-signal SLO alert rules."
        ),
        registry_sources=["grafana/grafana (~> 5.2)"],
        supports_software=[],
        default_parameters={
            "grafana_url": "https://grafana.corp.internal",
            "prometheus_url": "https://prometheus.corp.internal",
            "loki_url": "https://loki.corp.internal",
            "alert_email": "sre-oncall@corp.internal",
        },
        terraform_providers=[
            {"name": "grafana", "source": "grafana/grafana", "version": "~> 5.2"},
        ],
    ),
    "enterprise-aws-eks-platform": BlueprintMetadata(
        id="enterprise-aws-eks-platform",
        name="Enterprise AWS EKS + VPC (Official Registry Modules)",
        tier=BlueprintTier.ENTERPRISE,
        category=BlueprintCategory.CLOUD_SYSTEM,
        provider=ProviderKind.AWS,
        default_backend=BackendKind.S3,
        default_region="us-east-1",
        summary=(
            "Official terraform-aws-modules/vpc/aws + terraform-aws-modules/eks/aws stack "
            "with private subnets, KMS secrets encryption, IRSA, and managed node groups."
        ),
        registry_sources=[
            "terraform-aws-modules/vpc/aws (~> 5.0)",
            "terraform-aws-modules/eks/aws (~> 21.0)",
        ],
        supports_software=list(K8S_SOFTWARE_CATALOG.keys()),
        default_parameters={
            "kubernetes_version": "1.33",
            "vpc_cidr": "10.60.0.0/16",
            "node_instance_type": "m6i.large",
            "node_min_size": 2,
            "node_desired_size": 3,
            "node_max_size": 6,
        },
        terraform_providers=[
            {"name": "aws", "source": "hashicorp/aws", "version": "~> 5.70"},
        ],
    ),
    # =========================================================================
    # CORE CLOUD, ON-PREM & SOFTWARE STACKS
    # =========================================================================
    "azure-vm-stack": BlueprintMetadata(
        id="azure-vm-stack",
        name="Azure Hardened Linux VM + Software Stack",
        tier=BlueprintTier.ENTERPRISE,
        category=BlueprintCategory.CLOUD_SYSTEM,
        provider=ProviderKind.AZURE,
        default_backend=BackendKind.AZURERM,
        default_region="eastus2",
        summary=(
            "Azure VNet, least-privilege NSG, System-Assigned Managed Identity, "
            "Key Vault, encrypted Linux VM, and cloud-init software bootstrap."
        ),
        registry_sources=["hashicorp/azurerm (~> 4.5)"],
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
        tier=BlueprintTier.ENTERPRISE,
        category=BlueprintCategory.CLOUD_SYSTEM,
        provider=ProviderKind.AZURE,
        default_backend=BackendKind.AZURERM,
        default_region="eastus2",
        summary=(
            "Production AKS cluster with Managed Identity, Azure RBAC, Azure CNI Overlay, "
            "Key Vault Secrets Provider, and Log Analytics monitoring."
        ),
        registry_sources=["hashicorp/azurerm (~> 4.5)"],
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
        tier=BlueprintTier.ENTERPRISE,
        category=BlueprintCategory.CLOUD_SYSTEM,
        provider=ProviderKind.AWS,
        default_backend=BackendKind.S3,
        default_region="us-east-1",
        summary=(
            "AWS VPC, Security Group (no public SSH), IAM Role for SSM Session Manager, "
            "KMS-encrypted EBS, IMDSv2-enforced EC2 instance, and software bootstrap."
        ),
        registry_sources=["hashicorp/aws (~> 5.70)"],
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
        tier=BlueprintTier.ENTERPRISE,
        category=BlueprintCategory.CLOUD_SYSTEM,
        provider=ProviderKind.GCP,
        default_backend=BackendKind.GCS,
        default_region="us-east4",
        summary=(
            "GCP custom VPC, IAP-only SSH firewall, least-privilege Service Account, "
            "Shielded GCE VM with Secure Boot/vTPM, and software bootstrap."
        ),
        registry_sources=["hashicorp/google (~> 6.8)"],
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
        tier=BlueprintTier.ENTERPRISE,
        category=BlueprintCategory.ONPREM_SYSTEM,
        provider=ProviderKind.VSPHERE,
        default_backend=BackendKind.LOCAL,
        default_region="dc-primary",
        summary=(
            "On-premises VMware vSphere VM cloned from golden template with EFI Secure Boot, "
            "resource reservations, guest customization, and cloud-init software stack."
        ),
        registry_sources=["hashicorp/vsphere (~> 2.10)"],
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
        tier=BlueprintTier.ENTERPRISE,
        category=BlueprintCategory.SOFTWARE_STACK,
        provider=ProviderKind.KUBERNETES,
        default_backend=BackendKind.LOCAL,
        default_region="cluster-default",
        summary=(
            "Terraform Helm + Kubernetes stack deploying pinned enterprise & core software "
            "(Vault, Keycloak, ArgoCD, Falco, Trivy, SonarQube, Harbor, Prometheus/Loki)."
        ),
        registry_sources=["hashicorp/kubernetes (~> 2.33)", "hashicorp/helm (~> 2.16)"],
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
        name="Docker Self-Hosted Software Stack (Personal & Enterprise)",
        tier=BlueprintTier.BOTH,
        category=BlueprintCategory.SOFTWARE_STACK,
        provider=ProviderKind.DOCKER,
        default_backend=BackendKind.LOCAL,
        default_region="local-host",
        summary=(
            "Terraform Docker stack deploying pinned personal or enterprise containers "
            "(Nextcloud, Vaultwarden, SonarQube, Keycloak, Vault, Grafana, Postgres, Redis)."
        ),
        registry_sources=["kreuzwerker/docker (~> 3.0)"],
        supports_software=ALL_DOCKER_KEYS,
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


def list_blueprints(tier: BlueprintTier | None = None) -> list[BlueprintMetadata]:
    """Return all registered blueprints sorted by tier, category, and id."""
    items = list(BLUEPRINTS.values())
    if tier and tier != BlueprintTier.BOTH:
        items = [b for b in items if b.tier in (tier, BlueprintTier.BOTH)]
    return sorted(items, key=lambda b: (b.tier.value, b.category.value, b.id))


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
    default_sw = bp.supports_software[:3] if bp.supports_software else []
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
            if spec.cicd.enable_update_monitoring:
                files_to_render[".github/workflows/terraform-updates.yml"] = (
                    "cicd/github_actions_updates.yml.j2"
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
