"""Component & application update monitor and webhook alerting engine for tfsmith."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class ComponentKind(StrEnum):
    TERRAFORM_PROVIDER = "terraform-provider"
    TERRAFORM_MODULE = "terraform-module"
    DOCKER_IMAGE = "docker-image"
    HELM_CHART = "helm-chart"


class UpdateStatus(StrEnum):
    UP_TO_DATE = "UP_TO_DATE"
    UPDATE_AVAILABLE = "UPDATE_AVAILABLE"
    UNKNOWN = "UNKNOWN"


class ComponentUpdate(BaseModel):
    """Represents a single monitored component/app and its update status."""

    name: str
    kind: ComponentKind
    source: str
    file: str
    current_version: str
    latest_version: str | None = None
    status: UpdateStatus = UpdateStatus.UNKNOWN
    update_level: str | None = None  # major | minor | patch | tag
    details: str = ""


class UpdateReport(BaseModel):
    """Aggregated component/app update report."""

    target_dir: str
    components_checked: int
    updates_available: int
    items: list[ComponentUpdate] = Field(default_factory=list)


class DriftReport(BaseModel):
    """Structured infrastructure drift scan report."""

    target_dir: str
    environment: str
    drift_detected: bool
    status: str  # CLEAN | DRIFT_DETECTED | ERROR | DRY_RUN
    summary: str
    plan_summary: str = ""
    changed_resources: list[str] = Field(default_factory=list)
    diff_excerpt: str = ""
    details: str = ""
    timestamp_utc: str


def parse_terraform_drift_output(plan_stdout: str) -> tuple[str, list[str], str]:
    """Extract the Plan summary line, affected resources, and focused diff from terraform plan output."""
    lines = plan_stdout.splitlines()
    plan_summary = ""
    changed_resources: list[str] = []
    diff_lines: list[str] = []

    in_diff = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("Plan:") or stripped.startswith("No changes."):
            plan_summary = stripped
        if stripped.startswith("# ") and any(
            kw in stripped
            for kw in (
                "will be updated",
                "will be created",
                "will be destroyed",
                "must be replaced",
                "has changed",
                "has been deleted",
            )
        ):
            changed_resources.append(stripped.lstrip("# ").strip())
            in_diff = True
        if stripped.startswith("Terraform will perform the following actions:") or stripped.startswith(
            "Objects have changed outside of Terraform"
        ):
            in_diff = True
        if in_diff:
            if stripped.startswith("Saved the plan to:") or stripped.startswith("To perform exactly these actions"):
                break
            diff_lines.append(line)

    diff_excerpt = "\n".join(diff_lines).strip()
    return plan_summary, changed_resources, diff_excerpt


@dataclass
class DiscoveredComponent:
    name: str
    kind: ComponentKind
    source: str
    current_version: str
    file: str
    extra: dict[str, str]


SEMVER_RE = re.compile(r"v?(\d+)\.(\d+)(?:\.(\d+))?")


def parse_semver(version: str) -> tuple[int, int, int] | None:
    """Extract numeric (major, minor, patch) tuple from a version or constraint string."""
    m = SEMVER_RE.search(version)
    if not m:
        return None
    major = int(m.group(1))
    minor = int(m.group(2))
    patch = int(m.group(3)) if m.group(3) is not None else 0
    return (major, minor, patch)


def classify_update(current: str, latest: str) -> tuple[UpdateStatus, str | None]:
    """Compare current version/constraint against latest upstream version."""
    cur_t = parse_semver(current)
    lat_t = parse_semver(latest)
    if cur_t and lat_t:
        if lat_t <= cur_t:
            return UpdateStatus.UP_TO_DATE, None
        if lat_t[0] > cur_t[0]:
            return UpdateStatus.UPDATE_AVAILABLE, "major"
        if lat_t[1] > cur_t[1]:
            return UpdateStatus.UPDATE_AVAILABLE, "minor"
        return UpdateStatus.UPDATE_AVAILABLE, "patch"

    if current.strip() == latest.strip():
        return UpdateStatus.UP_TO_DATE, None
    return UpdateStatus.UPDATE_AVAILABLE, "tag"


def discover_components(
    target_dir: Path,
    only_components: list[str] | None = None,
) -> list[DiscoveredComponent]:
    """Scan Terraform files in target_dir to discover providers, modules, Docker images, and Helm charts."""
    discovered: list[DiscoveredComponent] = []
    seen: set[tuple[ComponentKind, str]] = set()
    filter_set = {c.strip().lower() for c in (only_components or []) if c.strip()}

    tf_files = sorted(
        p
        for p in target_dir.rglob("*.tf")
        if p.is_file() and ".terraform" not in p.parts
    )

    provider_block_re = re.compile(
        r'(\w+)\s*=\s*\{\s*source\s*=\s*"([^"]+)"\s*version\s*=\s*"([^"]+)"',
        re.MULTILINE | re.DOTALL,
    )
    module_block_re = re.compile(
        r'module\s+"([^"]+)"\s*\{([^}]+)\}',
        re.MULTILINE | re.DOTALL,
    )
    docker_image_re = re.compile(
        r'resource\s+"docker_image"\s+"([^"]+)"\s*\{([^}]+)\}',
        re.MULTILINE | re.DOTALL,
    )
    helm_release_re = re.compile(
        r'resource\s+"helm_release"\s+"([^"]+)"\s*\{([^}]+)\}',
        re.MULTILINE | re.DOTALL,
    )

    def _matches(name: str, source: str) -> bool:
        if not filter_set:
            return True
        n_l = name.lower()
        s_l = source.lower()
        return any(f in n_l or f in s_l for f in filter_set)

    for tf_file in tf_files:
        rel = str(tf_file.relative_to(target_dir)).replace("\\", "/")
        text = tf_file.read_text(encoding="utf-8", errors="ignore")

        # 1. Terraform Providers
        for m in provider_block_re.finditer(text):
            pname, source, version = m.group(1), m.group(2), m.group(3)
            key = (ComponentKind.TERRAFORM_PROVIDER, source)
            if key not in seen and _matches(pname, source):
                seen.add(key)
                discovered.append(
                    DiscoveredComponent(
                        name=pname,
                        kind=ComponentKind.TERRAFORM_PROVIDER,
                        source=source,
                        current_version=version,
                        file=rel,
                        extra={},
                    )
                )

        # 2. Terraform Registry Modules
        for m in module_block_re.finditer(text):
            mod_name, body = m.group(1), m.group(2)
            src_m = re.search(r'source\s*=\s*"([^"]+)"', body)
            ver_m = re.search(r'version\s*=\s*"([^"]+)"', body)
            if src_m and ver_m and not src_m.group(1).startswith("."):
                source, version = src_m.group(1), ver_m.group(1)
                key = (ComponentKind.TERRAFORM_MODULE, source)
                if key not in seen and _matches(mod_name, source):
                    seen.add(key)
                    discovered.append(
                        DiscoveredComponent(
                            name=mod_name,
                            kind=ComponentKind.TERRAFORM_MODULE,
                            source=source,
                            current_version=version,
                            file=rel,
                            extra={},
                        )
                    )

        # 3. Docker Container Images
        for m in docker_image_re.finditer(text):
            res_name, body = m.group(1), m.group(2)
            img_m = re.search(r'name\s*=\s*"([^"]+)"', body)
            if img_m:
                full_img = img_m.group(1)
                if ":" in full_img:
                    repo, tag = full_img.rsplit(":", 1)
                else:
                    repo, tag = full_img, "latest"
                key = (ComponentKind.DOCKER_IMAGE, repo)
                if key not in seen and _matches(res_name, repo):
                    seen.add(key)
                    discovered.append(
                        DiscoveredComponent(
                            name=res_name,
                            kind=ComponentKind.DOCKER_IMAGE,
                            source=repo,
                            current_version=tag,
                            file=rel,
                            extra={},
                        )
                    )

        # 4. Kubernetes Helm Releases
        for m in helm_release_re.finditer(text):
            res_name, body = m.group(1), m.group(2)
            chart_m = re.search(r'chart\s*=\s*"([^"]+)"', body)
            repo_m = re.search(r'repository\s*=\s*"([^"]+)"', body)
            ver_m = re.search(r'version\s*=\s*"([^"]+)"', body)
            if chart_m and repo_m and ver_m:
                chart, repo, version = chart_m.group(1), repo_m.group(1), ver_m.group(1)
                key = (ComponentKind.HELM_CHART, f"{repo}/{chart}")
                if key not in seen and _matches(res_name, chart):
                    seen.add(key)
                    discovered.append(
                        DiscoveredComponent(
                            name=chart,
                            kind=ComponentKind.HELM_CHART,
                            source=repo,
                            current_version=version,
                            file=rel,
                            extra={"chart": chart},
                        )
                    )

    return discovered


def _default_http_get(url: str, timeout: int = 8) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "tfsmith-update-monitor/1.2"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return resp.read().decode("utf-8", errors="ignore")


class UpdateMonitor:
    """Queries upstream registries (Terraform Registry, Docker Hub, Helm repos) for component updates."""

    def __init__(self, http_get: Callable[[str], str] | None = None) -> None:
        self._http_get = http_get or _default_http_get

    def _latest_provider_version(self, source: str) -> str | None:
        parts = source.split("/")
        if len(parts) == 2:
            ns, name = parts
        elif len(parts) == 3:
            _, ns, name = parts
        else:
            return None
        url = f"https://registry.terraform.io/v1/providers/{ns}/{name}"
        data = json.loads(self._http_get(url))
        return str(data["version"]) if "version" in data else None

    def _latest_module_version(self, source: str) -> str | None:
        parts = source.split("/")
        if len(parts) < 3:
            return None
        ns, name, provider = parts[0], parts[1], parts[2]
        url = f"https://registry.terraform.io/v1/modules/{ns}/{name}/{provider}"
        data = json.loads(self._http_get(url))
        return str(data["version"]) if "version" in data else None

    def _latest_docker_tag(self, repo: str, current_tag: str) -> str | None:
        # Handle official Docker Hub images (e.g. "nginx" -> "library/nginx")
        if repo.startswith(("ghcr.io/", "quay.io/", "registry.k8s.io/")):
            return None
        hub_repo = repo if "/" in repo else f"library/{repo}"
        url = f"https://hub.docker.com/v2/repositories/{hub_repo}/tags?page_size=50&ordering=last_updated"
        data = json.loads(self._http_get(url))
        suffix = ""
        if "-" in current_tag:
            suffix = "-" + current_tag.split("-", 1)[1]

        prerelease_tokens = ("alpha", "beta", "rc", "nightly", "dev", "next")

        def _pick_best(require_suffix: bool) -> str | None:
            best_ver: tuple[int, int, int] | None = None
            best_tag: str | None = None
            for item in data.get("results", []):
                tag = str(item.get("name", ""))
                lower = tag.lower()
                if any(tok in lower for tok in prerelease_tokens):
                    continue
                if require_suffix and suffix and not tag.endswith(suffix):
                    continue
                parsed = parse_semver(tag)
                if parsed and (best_ver is None or parsed > best_ver):
                    best_ver = parsed
                    best_tag = tag
            return best_tag

        # Prefer matching variant suffix (e.g. -alpine / -slim), fall back to stable semver tag
        return _pick_best(require_suffix=True) or _pick_best(require_suffix=False)

    def _latest_helm_chart_version(self, repo_url: str, chart_name: str) -> str | None:
        if repo_url.startswith("oci://"):
            return None
        index_url = repo_url.rstrip("/") + "/index.yaml"
        raw = self._http_get(index_url)
        data = yaml.safe_load(raw)
        entries = (data or {}).get("entries", {}).get(chart_name, [])
        best_ver: tuple[int, int, int] | None = None
        best_str: str | None = None
        for entry in entries:
            ver_str = str(entry.get("version", ""))
            parsed = parse_semver(ver_str)
            if parsed and (best_ver is None or parsed > best_ver):
                best_ver = parsed
                best_str = ver_str
        return best_str

    def check(
        self,
        target_dir: Path,
        only_components: list[str] | None = None,
    ) -> UpdateReport:
        """Discover components in target_dir and check each for upstream updates."""
        discovered = discover_components(target_dir, only_components=only_components)
        results: list[ComponentUpdate] = []

        for comp in discovered:
            latest: str | None = None
            details = ""
            try:
                if comp.kind == ComponentKind.TERRAFORM_PROVIDER:
                    latest = self._latest_provider_version(comp.source)
                elif comp.kind == ComponentKind.TERRAFORM_MODULE:
                    latest = self._latest_module_version(comp.source)
                elif comp.kind == ComponentKind.DOCKER_IMAGE:
                    latest = self._latest_docker_tag(comp.source, comp.current_version)
                elif comp.kind == ComponentKind.HELM_CHART:
                    latest = self._latest_helm_chart_version(comp.source, comp.name)
            except (urllib.error.URLError, TimeoutError, ValueError, KeyError, json.JSONDecodeError) as exc:
                details = f"Registry check skipped/failed: {exc}"

            if latest:
                status, level = classify_update(comp.current_version, latest)
                if status == UpdateStatus.UPDATE_AVAILABLE:
                    details = f"Upgrade {comp.name} from {comp.current_version} -> {latest} ({level})"
                else:
                    details = "Pinned version is current"
            else:
                status, level = UpdateStatus.UNKNOWN, None
                if not details:
                    details = "Upstream registry requires direct OCI/auth lookup"

            results.append(
                ComponentUpdate(
                    name=comp.name,
                    kind=comp.kind,
                    source=comp.source,
                    file=comp.file,
                    current_version=comp.current_version,
                    latest_version=latest,
                    status=status,
                    update_level=level,
                    details=details,
                )
            )

        updates_count = sum(1 for r in results if r.status == UpdateStatus.UPDATE_AVAILABLE)
        return UpdateReport(
            target_dir=str(target_dir),
            components_checked=len(results),
            updates_available=updates_count,
            items=results,
        )


def format_update_report_markdown(report: UpdateReport) -> str:
    """Render an UpdateReport as a clean Markdown summary for GitHub Issues / PRs."""
    lines = [
        "# tfsmith Component & App Update Report",
        "",
        f"- **Target**: `{report.target_dir}`",
        f"- **Components Checked**: `{report.components_checked}`",
        f"- **Updates Needed**: `{report.updates_available}`",
        "",
        "| Component | Type | Current | Latest | Status | File |",
        "|---|---|---|---|---|---|",
    ]
    for item in report.items:
        latest_col = item.latest_version or "-"
        badge = (
            f"UPDATE ({item.update_level})"
            if item.status == UpdateStatus.UPDATE_AVAILABLE
            else item.status.value
        )
        lines.append(
            f"| `{item.name}` | `{item.kind.value}` | `{item.current_version}` | "
            f"`{latest_col}` | **{badge}** | `{item.file}` |"
        )
    return "\n".join(lines) + "\n"


def format_drift_report_markdown(report: DriftReport) -> str:
    """Render a DriftReport as Markdown for GitHub Issues or runbooks."""
    lines = [
        f"# tfsmith Infrastructure Drift Report ({report.environment})",
        "",
        f"- **Timestamp (UTC)**: `{report.timestamp_utc}`",
        f"- **Target**: `{report.target_dir}`",
        f"- **Status**: **{report.status}**",
        f"- **Summary**: {report.summary}",
    ]
    if report.plan_summary:
        lines.append(f"- **Terraform Plan**: `{report.plan_summary}`")
    if report.changed_resources:
        lines.extend(["", "## Affected Resources"])
        for res in report.changed_resources:
            lines.append(f"- `{res}`")
    diff_body = report.diff_excerpt or report.details
    if diff_body.strip():
        lines.extend(["", "## Diff Details", "```diff", diff_body.strip()[:3500], "```"])
    return "\n".join(lines) + "\n"


def send_webhook_alert(webhook_url: str, title: str, markdown_body: str, timeout: int = 8) -> tuple[bool, str]:
    """Send a notification payload to Slack, Microsoft Teams, Discord, or generic JSON webhook."""
    lower = webhook_url.lower()
    if "discord.com/api/webhooks" in lower:
        payload: dict[str, Any] = {"content": f"**{title}**\n{markdown_body[:1800]}"}
    elif "office.com/webhook" in lower or "webhook.office.com" in lower:
        payload = {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "summary": title,
            "themeColor": "D9534F",
            "title": title,
            "text": markdown_body[:3500],
        }
    else:
        # Works for Slack incoming webhooks and generic JSON endpoints
        payload = {"text": f"*{title}*\n{markdown_body[:3500]}", "title": title, "body": markdown_body}

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "tfsmith-alerter/1.2"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return (200 <= resp.status < 300, f"HTTP {resp.status}")
    except Exception as exc:
        return (False, str(exc))
