# tfsmith

**Security-first automated CLI for creating, auditing, and deploying Terraform configurations for cloud infrastructure, on-premises systems, and software stacks.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## Why Python?

`tfsmith` is written in **Python 3.11+** using **Typer**, **Rich**, **Pydantic v2**, and **Jinja2**:
- **Universal CI/CD & Cross-Platform Support**: Runs identically on Windows (`pwsh`), Linux, macOS, GitHub Actions, and Azure DevOps runners without cross-compilation friction.
- **Super User-Friendly UX**: Rich interactive wizard (`tfsmith new`), clean tables, and strict Pydantic schema validation catch configuration mistakes before Terraform ever runs.
- **Easy for Systems Engineers to Extend**: Adding a new company blueprint or software preset is just adding a Jinja2 template and a dictionary entry.

---

## Key Features

- **7 Production-Hardened Blueprints** covering cloud systems, on-prem virtualization, and software platforms:
  - `azure-vm-stack` — Azure VNet, least-privilege NSG, Key Vault (RBAC + private), Managed Identity, encrypted Linux VM + cloud-init software bootstrap.
  - `azure-aks-stack` — Hardened AKS cluster with Managed Identity, Cilium network policy, Workload Identity, Key Vault CSI, and Log Analytics.
  - `aws-ec2-stack` — Private VPC, zero-public-SSH Security Group, SSM Session Manager IAM Role, KMS-encrypted gp3 EBS, and IMDSv2 enforcement.
  - `gcp-gce-stack` — Custom VPC, IAP-only SSH firewall, least-privilege Service Account, Shielded GCE VM (Secure Boot + vTPM), and OS Login.
  - `vsphere-vm-stack` — On-prem VMware vSphere VM clone from golden template with EFI Secure Boot, clipboard isolation, and cloud-init software bootstrap.
  - `k8s-software-stack` — Terraform Helm + Kubernetes stack with pinned chart versions (`ingress-nginx`, `cert-manager`, `kube-prometheus-stack`, `argocd`), Pod Security Admission, and default-deny `NetworkPolicy`.
  - `docker-software-stack` — Self-hosted containerized software (`nginx`, `postgres`, `redis`, `grafana`) with pinned tags, `no-new-privileges`, loopback bindings, and isolated bridge networking.
- **Built-in Security & Compliance Auditor (`tfsmith audit`)**:
  - 12 built-in offline IaC security rules with CWE mappings and actionable remediations.
  - Automatically orchestrates `trivy` and `tflint` when installed.
  - Exports **Rich tables**, **JSON**, or **SARIF 2.1.0** for GitHub Code Scanning.
- **Safe Deployment Orchestrator (`tfsmith plan` / `deploy` / `destroy` / `drift`)**:
  - Enforces a pre-plan security audit gate (`--fail-on high|critical`).
  - Saves binary plans (`-out`) and applies the exact reviewed artifact.
  - Supports environment-scoped `envs/<env>.tfvars` and `envs/<env>.backend.hcl`.
  - Includes `--dry-run` simulation mode to preview exact commands safely.
- **Zero-Secret CI/CD Pipelines Auto-Generated**:
  - Generates **GitHub Actions** (`terraform-ci.yml` + scheduled `terraform-drift.yml`) and **Azure DevOps** (`azure-pipelines.yml`) pipelines using **OIDC / Workload Identity Federation**, concurrency locking, plan artifacts, and environment approval gates.

---

## Architecture

```mermaid
flowchart LR
    U["Engineer / CI Runner"] --> W["tfsmith new (Interactive Wizard)"]
    U --> G["tfsmith generate --spec stack.yaml"]
    W --> E["Jinja2 Blueprint Engine + Pydantic Validator"]
    G --> E
    E --> P["Generated Terraform Project\n(main.tf, envs/, backend, CI/CD, .pre-commit)"]
    P --> A["tfsmith audit\n(12 Built-in Rules + Trivy/TFLint -> Table/JSON/SARIF)"]
    A -->|Pass Security Gate| D["tfsmith plan / deploy\n(init -> fmt -> validate -> saved tfplan -> apply)"]
```

---

## Quick Start

### 1. Install `tfsmith`

```bash
git clone https://github.com/chadrothermel-dev/tfsmith.git
cd tfsmith
python -m pip install -e ".[dev]"
```

Verify installation and check your local toolchain:

```bash
tfsmith --version
tfsmith doctor
```

### 2. Browse Available Blueprints & Software Presets

```bash
tfsmith list
```

### 3. Option A — Interactive Wizard (Fastest for Humans)

```bash
tfsmith new
```

Follow the prompts to choose your blueprint, software packages, environments, remote state backend, trusted CIDRs, and CI/CD provider. `tfsmith` will generate the project and immediately run a security audit.

### 4. Option B — Declarative YAML Spec (Best for Teams & CI/CD)

Generate from one of the included examples in `examples/specs/`:

```bash
tfsmith generate --spec examples/specs/azure-vm-web.yaml --out ./my-azure-web
```

Or create a starter spec for any blueprint and customize it:

```bash
tfsmith init-spec aws-ec2-stack --name app-server --output app-server.yaml
tfsmith generate --spec app-server.yaml --out ./app-server
```

### 5. Audit & Deploy Safely

```bash
# Run security audit (table, json, or sarif)
tfsmith audit ./my-azure-web
tfsmith audit ./my-azure-web --format sarif --output report.sarif

# Preview exact Terraform commands without mutating anything
tfsmith plan ./my-azure-web --env dev --dry-run

# Run real plan + apply with built-in security gate
tfsmith deploy ./my-azure-web --env dev
```

---

## CLI Command Reference

| Command | Purpose |
|---|---|
| `tfsmith list` | Display all system/software blueprints and software catalogs |
| `tfsmith new` | Interactive guided wizard to create a hardened Terraform project |
| `tfsmith init-spec <blueprint>` | Create a starter YAML spec file for a blueprint |
| `tfsmith generate` | Non-interactive project generator (`--spec` or `--blueprint` + `--name`) |
| `tfsmith audit <dir>` | Run built-in + optional external security scan (`table`, `json`, `sarif`) |
| `tfsmith plan <dir> --env <env>` | Security gate → `init` → `fmt -check` → `validate` → saved `tfplan` |
| `tfsmith deploy <dir> --env <env>` | Full plan workflow + apply exact saved `tfplan` (`--auto-approve` for CI) |
| `tfsmith destroy <dir> --env <env>` | Safe environment teardown with confirmation prompt |
| `tfsmith drift <dir> --env <env>` | Run `terraform plan -detailed-exitcode` (returns exit code `2` on drift) |
| `tfsmith doctor` | Check installed versions of `terraform`, `tflint`, `trivy`, `checkov`, cloud CLIs |

---

## Documentation

- [User Guide & Examples](docs/USER_GUIDE.md) — Detailed walkthroughs for cloud, vSphere, Kubernetes, and Docker stacks.
- [CI/CD Integration Guide](docs/CICD_GUIDE.md) — Setting up OIDC in GitHub Actions and Azure DevOps, environment approvals, and drift detection.
- [Security Architecture & Rules](docs/SECURITY.md) — Complete list of `TFSMITH-001`..`TFSMITH-012` rules, CWE mappings, and hardening defaults.
- [Changelog](CHANGELOG.md) — Release history following Keep a Changelog & Semantic Versioning.

---

## Running Tests

```bash
pytest --cov=tfsmith
ruff check src tests
```

## License

MIT — see [LICENSE](LICENSE).
