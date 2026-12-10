# Changelog

All notable changes to **tfsmith** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2026-12-10

### Added
- **`aws-freetier-ec2` Blueprint (`personal` tier)**: Dedicated AWS Free Tier hardened EC2 lab using `t3.micro`, 20 GB AWS-managed encrypted `gp3` EBS (no paid KMS key), basic 5-minute CloudWatch monitoring (`monitoring = false`), public subnet + IGW (no paid NAT Gateway or VPC Endpoints), IMDSv2 enforcement, zero public SSH, and AWS SSM Session Manager access (`ssm_connect_command` output).
- Added example YAML spec [examples/specs/personal-aws-freetier-ec2.yaml](examples/specs/personal-aws-freetier-ec2.yaml).

### Fixed
- Added explicit `gateway = cidrhost(var.network_subnet, 1)` to `docker_network.ipam_config` in `docker-software-stack` and `personal-homelab-suite` blueprints to prevent false-positive drift on Windows Docker Desktop.

## [1.2.1] - 2026-12-10

### Improved
- **Detailed Drift Breakdown (`tfsmith drift` & `tfsmith watch`)**: Now parses `terraform plan` output and displays a color-coded **Drift Details — What Changed** panel listing the `Plan:` summary, every affected resource, and the exact `+` / `-` / `~` attribute diff (also included in JSON and Markdown reports).
- **Automatic Environment Detection**: When `--env` is omitted on `tfsmith drift` or `tfsmith watch`, automatically detects and selects the project's environment when `envs/` contains a single `.tfvars` file (e.g., `dev`).

## [1.2.0] - 2026-12-10

### Added
- **Component & Application Update Monitoring (`tfsmith check-updates`)**:
  - Automatically discovers deployed **Terraform providers**, **Terraform Registry modules**, **Docker container images**, and **Kubernetes Helm charts** inside any Terraform project.
  - Supports targeted monitoring of specific components/apps via `--components` (e.g. `--components nextcloud,vaultwarden,azurerm`).
  - Queries upstream registries (Terraform Registry API, Docker Hub API, Helm `index.yaml`) and classifies available updates (`major` / `minor` / `patch` / `tag`).
  - Outputs **Rich tables**, **JSON**, or **Markdown** reports, exits with code `3` when `--fail-on-updates` is set, and sends optional **Slack / Microsoft Teams / Discord / JSON webhook alerts** (`--webhook`).
- **Continuous & Scheduled Drift + Update Monitoring**:
  - **`tfsmith watch`** — Combined drift detection + component update monitor that runs continuously on a configurable `--interval` or single-shot (`--once`) with timestamped Markdown reports and webhook alerting.
  - **`tfsmith schedule`** — Generates ready-to-install **Windows Task Scheduler PowerShell scripts** (`.ps1`), **Linux systemd service & timer units** (`.service` / `.timer`), and **cron entries** (`.cron`) for hands-off recurring scans.
  - **Enhanced `tfsmith drift`** — Now supports `--format table|json|markdown`, `--output`, and `--webhook` alerts on drift.
- **Upgraded CI/CD Automation Workflows**:
  - Upgraded `.github/workflows/terraform-drift.yml` to automatically **open a GitHub Issue** labeled `drift` with the plan diff and trigger an optional `TFSMITH_ALERT_WEBHOOK` secret whenever drift is detected.
  - Added auto-generated `.github/workflows/terraform-updates.yml` to run scheduled weekly component/app update checks and automatically open a GitHub Issue labeled `dependencies` when updates are needed.

## [1.1.0] - 2026-12-10

### Added
- **Personal & Enterprise Tiers** across all blueprints and software catalogs, with CLI filtering (`tfsmith list --tier personal` / `tfsmith list --tier enterprise`) and interactive tier filtering in `tfsmith new`.
- **3 New Personal / Homelab Blueprints** using official & community Terraform Registry providers:
  - `proxmox-homelab-vm` (`bpg/proxmox ~> 0.125`) — Hardened Proxmox VE VM clone with QEMU guest agent, VLAN tagging, and cloud-init personal software bootstrap.
  - `personal-homelab-suite` (`kreuzwerker/docker ~> 3.0`) — Self-hosted personal apps (`nextcloud`, `jellyfin`, `home-assistant`, `vaultwarden`, `pihole`, `gitea`, `uptime-kuma`, `caddy`) on isolated Docker networks with loopback bindings, persistent volumes, and `no-new-privileges`.
  - `personal-edge-network` (`tailscale/tailscale ~> 0.30` + `cloudflare/cloudflare ~> 5.30`) — Zero-port-forwarding personal network combining Tailscale ACLs/MagicDNS and Cloudflare Zero Trust Tunnel + DNS.
- **4 New Enterprise Platform Blueprints** using official Terraform Registry providers & modules:
  - `enterprise-vault-platform` (`hashicorp/vault ~> 5.14`) — KVv2 secrets engine, internal PKI CA & issuing role, CI/CD JWT/OIDC auth backend, and least-privilege workload policies.
  - `enterprise-keycloak-sso` (`keycloak/keycloak ~> 5.11`) — Hardened SSO Realm (TLS, brute-force protection, strong password policy), confidential OIDC PKCE client, and RBAC groups.
  - `enterprise-grafana-observability` (`grafana/grafana ~> 5.2`) — Observability-as-code with folders, Prometheus/Loki datasources, SRE contact points, and golden-signal alert rules.
  - `enterprise-aws-eks-platform` (`terraform-aws-modules/vpc/aws ~> 5.0` + `terraform-aws-modules/eks/aws ~> 21.0`) — Private Amazon EKS cluster with KMS secrets encryption and managed node groups.
- **Expanded Software Catalogs (36+ packages)**:
  - **Personal VM & Docker**: `tailscale`, `caddy`, `syncthing`, `nextcloud`, `jellyfin`, `home-assistant`, `vaultwarden`, `pihole`, `gitea`, `uptime-kuma`.
  - **Enterprise VM, Docker & Kubernetes (Helm)**: `auditd`, `crowdsec`, `otel-collector`, `hashicorp-vault`, `keycloak`, `external-secrets`, `loki`, `falco`, `trivy-operator`, `sonarqube`, `harbor`, `gitlab-runner`, `prometheus`.
- **6 New Example YAML Specs** in `examples/specs/` covering Personal Homelab, Proxmox VE, Tailscale+Cloudflare, Enterprise Vault, Enterprise Keycloak SSO, and Enterprise AWS EKS.

## [1.0.0] - 2026-12-10

### Added
- **Core CLI (`tfsmith`)** built with Python 3.11+, Typer, Rich, Pydantic v2, and Jinja2:
  - `tfsmith list` — Browse all system and software blueprints plus cloud-init, Helm, and Docker catalogs.
  - `tfsmith new` — Interactive guided wizard for creating security-hardened Terraform stacks with immediate security audit verification.
  - `tfsmith init-spec` — Generate starter YAML specification files for declarative/GitOps workflows.
  - `tfsmith generate` — Non-interactive Terraform project generator supporting both YAML specs (`--spec`) and inline CLI flags.
  - `tfsmith audit` — Built-in static IaC security scanner (12 rules with CWE mapping and remediation guidance) plus automatic optional orchestration of `trivy` and `tflint`, supporting Rich table, JSON, and SARIF 2.1.0 outputs.
  - `tfsmith plan`, `tfsmith deploy`, `tfsmith destroy`, `tfsmith drift` — Safe Terraform execution orchestrator with preflight checks, security audit gates, saved binary plan artifacts (`-out`), environment-scoped `.tfvars` and `.backend.hcl`, and `--dry-run` simulation mode.
  - `tfsmith doctor` — Local workstation / CI runner toolchain health check.
- **7 Security-Hardened System & Software Blueprints**:
  - `azure-vm-stack`: Azure VNet, least-privilege NSG, Key Vault (RBAC + purge protection + private access), System-Assigned Managed Identity, encrypted Linux VM, and cloud-init software bootstrap.
  - `azure-aks-stack`: AKS with Managed Identity, Azure RBAC, Cilium overlay network policy, Workload Identity, Key Vault CSI, and Log Analytics.
  - `aws-ec2-stack`: Private VPC/Subnet, zero-public-SSH Security Group, IAM Role for SSM Session Manager, KMS-encrypted EBS, IMDSv2 enforcement, and cloud-init software bootstrap.
  - `gcp-gce-stack`: Custom VPC, IAP-only SSH firewall, least-privilege Service Account, Shielded GCE VM (Secure Boot + vTPM + Integrity Monitoring), and OS Login.
  - `vsphere-vm-stack`: VMware vSphere VM clone from golden template with EFI Secure Boot, VMX clipboard isolation, and cloud-init software bootstrap.
  - `k8s-software-stack`: Terraform Helm + Kubernetes stack with pinned chart versions (`ingress-nginx`, `cert-manager`, `kube-prometheus-stack`, `argocd`), Pod Security Admission labels, and default-deny `NetworkPolicy`.
  - `docker-software-stack`: Terraform Docker provider stack with pinned images (`nginx`, `postgres`, `redis`, `grafana`), `no-new-privileges`, loopback port bindings, and isolated bridge network.
- **CI/CD Pipeline Generators**:
  - GitHub Actions (`terraform-ci.yml`) with OIDC cloud authentication, concurrency locking, `fmt`/`validate`/`tflint`/`trivy` SARIF upload, plan artifact handoff, and environment approval gates.
  - GitHub Actions scheduled drift detection (`terraform-drift.yml`).
  - Azure DevOps multi-stage YAML pipeline (`azure-pipelines.yml`).
- **Examples & Documentation**:
  - 5 ready-to-use YAML specs in `examples/specs/`.
  - Comprehensive `README.md`, `docs/USER_GUIDE.md`, `docs/CICD_GUIDE.md`, and `docs/SECURITY.md`.
  - Full automated pytest suite and GitHub Actions CI workflow (`.github/workflows/ci.yml`).
