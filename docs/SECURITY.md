# Security Architecture & Built-In Audit Rules

`tfsmith` treats security as a default property of every generated configuration rather than an optional afterthought.

---

## 1. Secure-by-Default Blueprint Controls

| Control Area | Default Implementation in Generated Blueprints |
|---|---|
| **Authentication** | OIDC / Workload Identity in CI/CD; SSH keys only on Linux VMs (`disable_password_authentication = true`); AWS SSM Session Manager (zero SSH ports); GCP OS Login + IAP. |
| **Network Exposure** | No `0.0.0.0/0` inbound rules; private IPs by default; Azure Key Vault `public_network_access_enabled = false`; Kubernetes default-deny `NetworkPolicy` per namespace; Docker loopback (`127.0.0.1`) port binding. |
| **Encryption** | Encryption at rest enabled (`encryption_at_host_enabled`, KMS-encrypted gp3 EBS with key rotation, encrypted S3/Azure remote state). |
| **Supply Chain & State** | Pinned `required_version`, pinned provider constraints (`~>`), pinned Helm chart versions and container image tags, `.gitignore` blocking `*.tfstate*` and `*.secret.tfvars`, `prevent_destroy` on stateful resources. |
| **VM & Container Hardening** | GCP Shielded VM (Secure Boot + vTPM + Integrity Monitoring), vSphere EFI Secure Boot + VMX clipboard isolation, AWS IMDSv2 (`http_tokens = "required"`), Docker `no-new-privileges:true`, Kubernetes Pod Security Admission (`restricted`). |

---

## 2. Built-In Static Security Rules (`tfsmith audit`)

`tfsmith audit` runs offline with zero external dependencies and optionally merges findings from `trivy` and `tflint` when installed.

| Rule ID | Severity | CWE | Description |
|---|---|---|---|
| `TFSMITH-001` | **CRITICAL** | CWE-798 | Detects hardcoded AWS keys, private keys, passwords, client secrets, or API tokens in `.tf`/`.tfvars`. |
| `TFSMITH-002` | **HIGH** | CWE-284 | Flags overly permissive `0.0.0.0/0` or `*` inbound network rules (ignores outbound `egress` blocks). |
| `TFSMITH-003` | **HIGH** | CWE-311 | Flags explicitly disabled disk/storage encryption (`encrypted = false`, `encryption_at_host_enabled = false`). |
| `TFSMITH-004` | **HIGH** | CWE-295 | Flags disabled TLS certificate verification (`allow_unverified_ssl = true`, `insecure = true`). |
| `TFSMITH-005` | **HIGH** | CWE-309 | Flags SSH password authentication enabled on Linux VMs. |
| `TFSMITH-006` | **HIGH** | CWE-918 | Flags AWS EC2 instances where IMDSv2 is not enforced (`http_tokens = "optional"`). |
| `TFSMITH-007` | **HIGH** | CWE-284 | Flags `public_network_access_enabled = true` on sensitive cloud resources (e.g., Key Vault). |
| `TFSMITH-008` | **MEDIUM** | CWE-311 | Flags unencrypted remote state backends (`encrypt = false` in `backend.tf`). |
| `TFSMITH-009` | **MEDIUM** | — | Flags missing `terraform { required_version = ... }` version pin. |
| `TFSMITH-010` | **MEDIUM** | CWE-200 | Flags missing `*.tfstate` exclusion in `.gitignore`. |
| `TFSMITH-011` | **HIGH** | CWE-250 | Flags containers running in `privileged = true` mode. |
| `TFSMITH-012` | **LOW** | — | Warns when `backend "local"` is used alongside a `prod` environment. |

---

## 3. SARIF 2.1.0 & GitHub Code Scanning

Export findings directly to SARIF for GitHub Advanced Security / Code Scanning:

```bash
tfsmith audit . --format sarif --output tfsmith.sarif --fail-on high
```
