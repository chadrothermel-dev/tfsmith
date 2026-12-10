# Changelog

All notable changes to **tfsmith** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
