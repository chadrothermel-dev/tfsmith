"""Built-in static security & compliance auditor + optional external scanner runner."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from tfsmith import __version__
from tfsmith.models import AuditFinding, AuditReport, Severity

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "Hardcoded Password/Secret Literal",
        re.compile(
            r'(?i)\b(?:password|client_secret|secret_key|api_key|access_token)\s*=\s*"(?!\s*"|\$\{|var\.)[^"]{6,}"'
        ),
    ),
]


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root)).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")


class SecurityAuditor:
    """Scans Terraform configurations for security misconfigurations and best practices."""

    def audit(self, target_dir: Path, run_external: bool = True) -> AuditReport:
        tf_files = sorted(
            p
            for p in target_dir.rglob("*")
            if p.is_file()
            and ".terraform" not in p.parts
            and p.suffix in {".tf", ".tfvars", ".hcl"}
        )

        findings: list[AuditFinding] = []
        has_required_version = False
        has_local_backend = False

        for file_path in tf_files:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            lines = content.splitlines()
            rel_path = _rel(file_path, target_dir)

            if "required_version" in content:
                has_required_version = True
            if re.search(r'backend\s+"local"', content):
                has_local_backend = True

            # Line-by-line checks
            in_egress_block = False
            brace_depth = 0

            for idx, line in enumerate(lines, start=1):
                stripped = line.strip()
                if stripped.startswith("#") or stripped.startswith("//"):
                    continue

                if re.match(r"egress\s*\{", stripped):
                    in_egress_block = True
                    brace_depth = 1
                elif in_egress_block:
                    brace_depth += stripped.count("{") - stripped.count("}")
                    if brace_depth <= 0:
                        in_egress_block = False

                # TFSMITH-001: Hardcoded secrets
                for label, pattern in SECRET_PATTERNS:
                    if pattern.search(line):
                        findings.append(
                            AuditFinding(
                                rule_id="TFSMITH-001",
                                title=f"Possible {label} committed in IaC",
                                severity=Severity.CRITICAL,
                                file=rel_path,
                                line=idx,
                                cwe="CWE-798",
                                remediation=(
                                    "Remove hardcoded credentials. Inject via OIDC, Key Vault / "
                                    "Secrets Manager, or TF_VAR_* environment variables."
                                ),
                                snippet=stripped[:120],
                            )
                        )

                # TFSMITH-002: Public 0.0.0.0/0 ingress
                if not in_egress_block and re.search(
                    r'(?:cidr_blocks|source_ranges|source_address_prefix)\s*=\s*(?:\[\s*"0\.0\.0\.0/0"|"\*"|"0\.0\.0\.0/0")',
                    line,
                ):
                    findings.append(
                        AuditFinding(
                            rule_id="TFSMITH-002",
                            title="Overly permissive 0.0.0.0/0 or '*' inbound network rule",
                            severity=Severity.HIGH,
                            file=rel_path,
                            line=idx,
                            cwe="CWE-284",
                            remediation=(
                                "Restrict inbound CIDRs to trusted corporate/VPN ranges or use "
                                "Bastion / SSM / IAP tunneling."
                            ),
                            snippet=stripped[:120],
                        )
                    )

                # TFSMITH-003: Disabled encryption at rest
                if re.search(
                    r"\b(?:encrypted|encryption_at_host_enabled|storage_encrypted)\s*=\s*false\b",
                    line,
                ):
                    findings.append(
                        AuditFinding(
                            rule_id="TFSMITH-003",
                            title="Encryption at rest is explicitly disabled",
                            severity=Severity.HIGH,
                            file=rel_path,
                            line=idx,
                            cwe="CWE-311",
                            remediation="Set encryption to true and use KMS/CMK where applicable.",
                            snippet=stripped[:120],
                        )
                    )

                # TFSMITH-004: Unverified TLS/SSL
                if re.search(r"\b(?:allow_unverified_ssl|insecure)\s*=\s*true\b", line):
                    findings.append(
                        AuditFinding(
                            rule_id="TFSMITH-004",
                            title="TLS certificate verification is disabled",
                            severity=Severity.HIGH,
                            file=rel_path,
                            line=idx,
                            cwe="CWE-295",
                            remediation="Set allow_unverified_ssl = false and trust your internal CA.",
                            snippet=stripped[:120],
                        )
                    )

                # TFSMITH-005: Password auth enabled on VM
                if re.search(r"\bdisable_password_authentication\s*=\s*false\b", line):
                    findings.append(
                        AuditFinding(
                            rule_id="TFSMITH-005",
                            title="SSH password authentication enabled on Linux VM",
                            severity=Severity.HIGH,
                            file=rel_path,
                            line=idx,
                            cwe="CWE-309",
                            remediation="Set disable_password_authentication = true and use SSH keys.",
                            snippet=stripped[:120],
                        )
                    )

                # TFSMITH-006: IMDSv2 not enforced
                if re.search(r'\bhttp_tokens\s*=\s*"optional"', line):
                    findings.append(
                        AuditFinding(
                            rule_id="TFSMITH-006",
                            title="AWS EC2 IMDSv2 is not enforced",
                            severity=Severity.HIGH,
                            file=rel_path,
                            line=idx,
                            cwe="CWE-918",
                            remediation='Set http_tokens = "required" inside metadata_options.',
                            snippet=stripped[:120],
                        )
                    )

                # TFSMITH-007: Public network access on sensitive services
                if re.search(r"\bpublic_network_access_enabled\s*=\s*true\b", line):
                    findings.append(
                        AuditFinding(
                            rule_id="TFSMITH-007",
                            title="Public network access enabled on sensitive cloud resource",
                            severity=Severity.HIGH,
                            file=rel_path,
                            line=idx,
                            cwe="CWE-284",
                            remediation="Disable public access and use Private Endpoints.",
                            snippet=stripped[:120],
                        )
                    )

                # TFSMITH-008: Unencrypted remote state
                if file_path.name == "backend.tf" and re.search(r"\bencrypt\s*=\s*false\b", line):
                    findings.append(
                        AuditFinding(
                            rule_id="TFSMITH-008",
                            title="Remote Terraform state encryption is disabled",
                            severity=Severity.MEDIUM,
                            file=rel_path,
                            line=idx,
                            cwe="CWE-311",
                            remediation="Enable encrypt = true on the remote state backend.",
                            snippet=stripped[:120],
                        )
                    )

                # TFSMITH-011: Privileged container
                if re.search(r"\bprivileged\s*=\s*true\b", line):
                    findings.append(
                        AuditFinding(
                            rule_id="TFSMITH-011",
                            title="Container configured to run in privileged mode",
                            severity=Severity.HIGH,
                            file=rel_path,
                            line=idx,
                            cwe="CWE-250",
                            remediation="Set privileged = false and drop unnecessary Linux capabilities.",
                            snippet=stripped[:120],
                        )
                    )

        # Project-level checks
        if tf_files and not has_required_version:
            findings.append(
                AuditFinding(
                    rule_id="TFSMITH-009",
                    title="Missing terraform required_version pin",
                    severity=Severity.MEDIUM,
                    file="versions.tf",
                    line=1,
                    remediation='Pin terraform { required_version = ">= 1.9.0" } for reproducible CI/CD.',
                )
            )

        gitignore = target_dir / ".gitignore"
        if tf_files and (
            not gitignore.exists() or "*.tfstate" not in gitignore.read_text(encoding="utf-8", errors="ignore")
        ):
            findings.append(
                AuditFinding(
                    rule_id="TFSMITH-010",
                    title="Missing .gitignore rule for *.tfstate files",
                    severity=Severity.MEDIUM,
                    file=".gitignore",
                    line=1,
                    cwe="CWE-200",
                    remediation="Add '*.tfstate' and '*.tfstate.*' to .gitignore to prevent leaking secrets.",
                )
            )

        if has_local_backend and (target_dir / "envs" / "prod.tfvars").exists():
            findings.append(
                AuditFinding(
                    rule_id="TFSMITH-012",
                    title="Local Terraform backend detected alongside prod environment",
                    severity=Severity.LOW,
                    file="backend.tf",
                    line=1,
                    remediation=(
                        "Consider migrating production state to an encrypted remote backend "
                        "(azurerm, s3, or gcs) with state locking."
                    ),
                )
            )

        external_tools_run: list[str] = []
        if run_external:
            ext_findings, ran = self._run_external_scanners(target_dir)
            findings.extend(ext_findings)
            external_tools_run.extend(ran)

        return AuditReport(
            target_dir=str(target_dir),
            files_scanned=len(tf_files),
            external_tools_run=external_tools_run,
            findings=findings,
        )

    def _run_external_scanners(self, target_dir: Path) -> tuple[list[AuditFinding], list[str]]:
        findings: list[AuditFinding] = []
        tools_run: list[str] = []

        if shutil.which("trivy"):
            tools_run.append("trivy")
            proc = subprocess.run(
                ["trivy", "config", "--format", "json", "--quiet", str(target_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.stdout.strip():
                try:
                    data = json.loads(proc.stdout)
                    for result in data.get("Results", []) or []:
                        target = result.get("Target", "unknown")
                        for mis in result.get("Misconfigurations", []) or []:
                            sev_raw = str(mis.get("Severity", "MEDIUM")).upper()
                            sev = Severity(sev_raw) if sev_raw in Severity._value2member_map_ else Severity.MEDIUM
                            findings.append(
                                AuditFinding(
                                    rule_id=str(mis.get("ID", "TRIVY")),
                                    title=str(mis.get("Title", "Trivy IaC Misconfiguration")),
                                    severity=sev,
                                    file=target,
                                    line=int(mis.get("CauseMetadata", {}).get("StartLine", 1)),
                                    source="trivy",
                                    remediation=str(mis.get("Resolution", "Review Trivy rule documentation.")),
                                )
                            )
                except json.JSONDecodeError:
                    pass

        if shutil.which("tflint"):
            tools_run.append("tflint")
            proc = subprocess.run(
                ["tflint", "--format", "json"],
                cwd=target_dir,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.stdout.strip():
                try:
                    data = json.loads(proc.stdout)
                    for issue in data.get("issues", []) or []:
                        rule = issue.get("rule", {})
                        sev_map = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "notice": Severity.LOW}
                        sev = sev_map.get(str(rule.get("severity", "warning")).lower(), Severity.MEDIUM)
                        rng = issue.get("range", {})
                        findings.append(
                            AuditFinding(
                                rule_id=str(rule.get("name", "tflint")),
                                title=str(issue.get("message", "TFLint issue")),
                                severity=sev,
                                file=str(rng.get("filename", "unknown")),
                                line=int(rng.get("start", {}).get("line", 1)),
                                source="tflint",
                                remediation=str(rule.get("link", "Fix TFLint finding.")),
                            )
                        )
                except json.JSONDecodeError:
                    pass

        return findings, tools_run


def export_sarif(report: AuditReport) -> dict[str, Any]:
    """Convert an AuditReport into SARIF 2.1.0 format for GitHub Code Scanning."""
    level_map = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
        Severity.INFO: "note",
    }

    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.title},
                "help": {"text": f.remediation},
                "properties": {"severity": f.severity.value},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level_map[f.severity],
                "message": {"text": f"{f.title}. Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "tfsmith",
                        "version": __version__,
                        "informationUri": "https://github.com/chadrothermel-dev/tfsmith",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
