"""Pydantic data models for tfsmith project specifications, blueprints, and audit reports."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class ProviderKind(StrEnum):
    AZURE = "azure"
    AWS = "aws"
    GCP = "gcp"
    VSPHERE = "vsphere"
    PROXMOX = "proxmox"
    KUBERNETES = "kubernetes"
    DOCKER = "docker"
    TAILSCALE_CLOUDFLARE = "tailscale+cloudflare"
    VAULT = "vault"
    KEYCLOAK = "keycloak"
    GRAFANA = "grafana"


class BlueprintTier(StrEnum):
    PERSONAL = "personal"
    ENTERPRISE = "enterprise"
    BOTH = "both"


class BlueprintCategory(StrEnum):
    CLOUD_SYSTEM = "cloud-system"
    ONPREM_SYSTEM = "onprem-system"
    PERSONAL_HOMELAB = "personal-homelab"
    SOFTWARE_STACK = "software-stack"
    ENTERPRISE_PLATFORM = "enterprise-platform"


class BackendKind(StrEnum):
    AZURERM = "azurerm"
    S3 = "s3"
    GCS = "gcs"
    LOCAL = "local"


class CicdProvider(StrEnum):
    GITHUB_ACTIONS = "github-actions"
    AZURE_DEVOPS = "azure-devops"
    BOTH = "both"
    NONE = "none"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class BackendConfig(BaseModel):
    """Remote state backend configuration."""

    kind: BackendKind = BackendKind.LOCAL
    resource_group: str = "rg-tfstate-prod"
    storage_account: str = "sttfstateplaceholder"
    container_name: str = "tfstate"
    bucket: str = "my-org-terraform-state"
    region: str = "us-east-1"
    key: str = "stacks/default/terraform.tfstate"
    encrypt: bool = True


class CicdConfig(BaseModel):
    """CI/CD pipeline generation settings."""

    provider: CicdProvider = CicdProvider.GITHUB_ACTIONS
    use_oidc: bool = True
    enable_drift_detection: bool = True
    drift_cron: str = "0 6 * * 1-5"
    enable_update_monitoring: bool = True
    update_check_cron: str = "0 9 * * 1"
    monitored_components: list[str] = Field(default_factory=list)
    terraform_version: str = "1.9.8"
    require_approval_envs: list[str] = Field(default_factory=lambda: ["prod"])


class SecurityConfig(BaseModel):
    """Security baseline controls baked into generated Terraform."""

    enable_encryption_at_rest: bool = True
    disable_public_ssh: bool = True
    allowed_cidr_blocks: list[str] = Field(default_factory=lambda: ["10.0.0.0/8"])
    enable_managed_identity: bool = True
    enable_diagnostics: bool = True
    prevent_destroy_stateful: bool = True
    enforce_tls_1_2: bool = True
    include_pre_commit: bool = True


class ProjectSpec(BaseModel):
    """Declarative specification for generating a Terraform project."""

    project_name: str = Field(..., min_length=2, max_length=63)
    blueprint: str
    description: str = "Managed by tfsmith"
    owner: str = "platform-engineering"
    cost_center: str = "IT-INFRA"
    environments: list[str] = Field(default_factory=lambda: ["dev", "prod"])
    region: str = "eastus2"
    software_packages: list[str] = Field(default_factory=list)
    backend: BackendConfig = Field(default_factory=BackendConfig)
    cicd: CicdConfig = Field(default_factory=CicdConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    tags: dict[str, str] = Field(default_factory=dict)
    parameters: dict[str, Any] = Field(default_factory=dict)

    @field_validator("project_name")
    @classmethod
    def validate_project_name(cls, value: str) -> str:
        if not re.fullmatch(r"[a-z][a-z0-9-]{1,62}", value):
            raise ValueError(
                "project_name must start with a lowercase letter and contain only "
                "lowercase letters, digits, and hyphens (2-63 chars)."
            )
        return value

    @field_validator("environments")
    @classmethod
    def validate_environments(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("At least one environment (e.g. 'dev') is required.")
        cleaned: list[str] = []
        for env in value:
            e = env.strip().lower()
            if not re.fullmatch(r"[a-z][a-z0-9-]{0,19}", e):
                raise ValueError(f"Invalid environment name '{env}'.")
            if e not in cleaned:
                cleaned.append(e)
        return cleaned


class BlueprintMetadata(BaseModel):
    """Catalog metadata describing a supported system or software blueprint."""

    id: str
    name: str
    tier: BlueprintTier = BlueprintTier.BOTH
    category: BlueprintCategory
    provider: ProviderKind
    default_backend: BackendKind
    default_region: str
    summary: str
    registry_sources: list[str] = Field(default_factory=list)
    supports_software: list[str] = Field(default_factory=list)
    default_parameters: dict[str, Any] = Field(default_factory=dict)
    terraform_providers: list[dict[str, str]] = Field(default_factory=list)


class AuditFinding(BaseModel):
    """Single security or best-practice finding from tfsmith audit."""

    rule_id: str
    title: str
    severity: Severity
    file: str
    line: int = 1
    source: str = "tfsmith-builtin"
    cwe: str | None = None
    remediation: str
    snippet: str | None = None


class AuditReport(BaseModel):
    """Aggregated security audit report."""

    target_dir: str
    files_scanned: int
    external_tools_run: list[str] = Field(default_factory=list)
    findings: list[AuditFinding] = Field(default_factory=list)

    def count_by_severity(self) -> dict[Severity, int]:
        counts = {sev: 0 for sev in Severity}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    def has_blocking_findings(self, threshold: Severity) -> bool:
        min_rank = SEVERITY_RANK[threshold]
        return any(SEVERITY_RANK[f.severity] >= min_rank for f in self.findings)
