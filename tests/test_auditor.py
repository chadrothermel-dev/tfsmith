"""Unit tests for the built-in static security auditor and SARIF exporter."""

from pathlib import Path

from tfsmith.auditor import SecurityAuditor, export_sarif
from tfsmith.models import Severity


def test_auditor_detects_insecure_terraform(tmp_path: Path) -> None:
    insecure_tf = """
resource "aws_security_group" "bad" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "bad" {
  metadata_options {
    http_tokens = "optional"
  }
  root_block_device {
    encrypted = false
  }
}

variable "db_pass" {
  default = "SuperSecretPassword123!"
}

locals {
  password = "HardcodedPassword123!"
}
"""
    (tmp_path / "main.tf").write_text(insecure_tf, encoding="utf-8")

    auditor = SecurityAuditor()
    report = auditor.audit(tmp_path, run_external=False)
    rule_ids = {f.rule_id for f in report.findings}

    assert "TFSMITH-001" in rule_ids  # hardcoded password
    assert "TFSMITH-002" in rule_ids  # 0.0.0.0/0 ingress
    assert "TFSMITH-003" in rule_ids  # encrypted = false
    assert "TFSMITH-006" in rule_ids  # IMDSv2 optional
    assert "TFSMITH-009" in rule_ids  # missing required_version
    assert "TFSMITH-010" in rule_ids  # missing .gitignore
    assert report.has_blocking_findings(Severity.CRITICAL)

    sarif = export_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)


def test_auditor_ignores_egress_0_0_0_0(tmp_path: Path) -> None:
    safe_tf = """
terraform {
  required_version = ">= 1.9.0"
}

resource "aws_security_group" "ok" {
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
    (tmp_path / "main.tf").write_text(safe_tf, encoding="utf-8")
    (tmp_path / ".gitignore").write_text("*.tfstate\n*.tfstate.*\n", encoding="utf-8")

    auditor = SecurityAuditor()
    report = auditor.audit(tmp_path, run_external=False)
    assert not any(f.rule_id == "TFSMITH-002" for f in report.findings)
    assert not report.has_blocking_findings(Severity.LOW)
