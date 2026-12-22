#!/usr/bin/env python3
"""Checkmk special agent for TrendAI (Trend Micro) Vision One, Public API v3.0.

Every data area has its own cache interval. A failing area never stops the others: it
falls back to its last cache and reports its state in the section trendmicro_visionone_agent.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import json
import logging
import os
import re
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cmk_addons.plugins.trendmicro_visionone.special_agent.api import (
    REGIONS,
    ApiError,
    AuthError,
    NotAvailableError,
    VisionOneClient,
)

try:  # Checkmk 2.5 (unstable APIs, planned stable in 3.0)
    from cmk.password_store.v1_unstable import parser_add_secret_option, resolve_secret_option
    from cmk.server_side_programs.v1_unstable import report_agent_crashes
except ImportError:  # pragma: no cover - only for running outside a 2.5 site
    parser_add_secret_option = None  # type: ignore[assignment]
    resolve_secret_option = None  # type: ignore[assignment]

    def report_agent_crashes(_name, _version):  # type: ignore[no-redef]
        return lambda func: func


AGENT_NAME = "trendmicro_visionone"
# Format of the cached data: change it when the agent stores an area differently, so that
# old caches are discarded after an update.
CACHE_FORMAT = "1"
PREFIX = "trendmicro_visionone"
LOGGER = logging.getLogger("agent_trendmicro_visionone")

# area -> default cache interval in seconds (0 = every run)
ENDPOINT_TYPES = ("server", "desktop")
DEFAULT_INTERVALS: Mapping[str, int] = {
    "health": 0,
    "endpoints": 0,
    "alerts": 0,
    "cases": 300,
    "risk": 3600,
    "cves": 3600,
    "posture": 3600,
    "sandbox": 900,
    "api_keys": 21600,
    "cloud_accounts": 21600,
    "k8s": 900,
}
DEFAULT_AREAS = ("health", "endpoints", "alerts", "cases", "risk", "cves", "posture", "api_keys")

CLOUD_PROVIDERS: Mapping[str, str] = {
    "AWS": "/v3.0/cam/awsAccounts",
    "Azure": "/v3.0/cam/azureSubscriptions",
    "GCP": "/v3.0/cam/gcpProjects",
    "Alibaba": "/v3.0/cam/alibabaAccounts",
    "OCI": "/v3.0/cam/ociCompartments",
    "OpenStack": "/v3.0/cam/openstackProjects",
}
CLOUD_TOP: Mapping[str, int] = {"AWS": 1000, "Azure": 1000, "GCP": 1000}

MAX_CVES_PER_HOST = 50
NEWEST_LIST = 10
OPEN_CVE_STATUSES = ("new", "inProgress")
LEVEL_RANK = {"high": 3, "medium": 2, "low": 1}
OUTDATED_AGENT_STATUS = {
    "updateFailed",
    "agentEndOfLife",
    "osVersionNotSupported",
    "osNotSupported",
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def parse_time(value: object) -> float | None:
    """ISO 8601 -> epoch. Timestamps without offset are UTC (seen for endpoint times)."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.UTC)
    return parsed.timestamp()


def iso(epoch: float) -> str:
    return dt.datetime.fromtimestamp(epoch, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _odata_quote(value: str) -> str:
    """OData string literal: a single quote is written twice."""
    return str(value).replace("'", "''")


def odata_or(field_name: str, values: Iterable[str]) -> str | None:
    parts = [f"{field_name} eq '{_odata_quote(v)}'" for v in values]
    if not parts:
        return None
    return parts[0] if len(parts) == 1 else "(" + " or ".join(parts) + ")"


def _is_ip(name: str) -> bool:
    return bool(re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+:[0-9a-fA-F:]*", name))


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PiggybackOptions:
    enabled: bool = True
    name_field: str = "endpointName"
    lowercase: bool = True
    strip_domain: bool = False
    prefix: str = ""
    suffix: str = ""

    def normalize(self, raw: str | None) -> str | None:
        if not raw:
            return None
        # Windows computer account names (AKF-SRV01$) name the same host without "$"
        name = raw.strip().split("\\")[-1].removesuffix("$")
        if self.strip_domain and not _is_ip(name):
            name = name.split(".")[0]
        if self.lowercase:
            name = name.lower()
        name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
        if not name:
            return None
        prefix = re.sub(r"[^A-Za-z0-9._-]", "_", self.prefix)
        suffix = re.sub(r"[^A-Za-z0-9._-]", "_", self.suffix)
        return f"{prefix}{name}{suffix}"


@dataclass(frozen=True)
class Config:
    hostname: str
    base_url: str
    areas: tuple[str, ...]
    intervals: Mapping[str, int]
    alert_lookback_days: int = 30
    alert_statuses: tuple[str, ...] = ("Open", "In Progress")
    case_statuses: tuple[str, ...] = ("Open", "In-progress")
    cve_min_cvss: float | None = None
    cve_risk_levels: tuple[str, ...] = ()
    cve_mitigation_statuses: tuple[str, ...] = ()
    api_key_regex: str | None = None
    endpoint_types: tuple[str, ...] = ()
    endpoint_groups: tuple[str, ...] = ()
    inventory: bool = False
    key_hash: str = ""
    piggyback: PiggybackOptions = field(default_factory=PiggybackOptions)
    no_cache: bool = False
    cache_dir: Path | None = None
    debug: bool = False

    def cve_filter(self) -> str | None:
        parts = []
        if self.cve_min_cvss is not None:
            parts.append(f"cvssScore ge {self.cve_min_cvss:g}")
        if flt := odata_or("cveEventRiskLevel", self.cve_risk_levels):
            parts.append(flt)
        if flt := odata_or("cveMitigationStatus", self.cve_mitigation_statuses):
            parts.append(flt)
        return " and ".join(parts) or None

    def fingerprint(self, area: str) -> str:
        """Area-relevant settings; a change invalidates the cache of that area."""
        relevant: dict[str, object] = {
            "url": self.base_url,
            "key": self.key_hash,
            "format": CACHE_FORMAT,
        }
        if area == "alerts":
            relevant |= {"days": self.alert_lookback_days, "status": self.alert_statuses}
        elif area == "cases":
            relevant |= {"status": self.case_statuses}
        elif area == "cves":
            relevant |= {"filter": self.cve_filter()}
        elif area == "endpoints":
            relevant |= {
                "types": sorted(self.endpoint_types),
                "groups": sorted(self.endpoint_groups),
            }
        raw = json.dumps(relevant, sort_keys=True, default=str)
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# cache
# ---------------------------------------------------------------------------


def default_cache_dir(hostname: str) -> Path:
    root = Path(os.environ.get("OMD_ROOT", tempfile.gettempdir()))
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", hostname) or "_"
    return root / "tmp" / "check_mk" / "special_agents" / f"agent_{AGENT_NAME}" / safe


class Cache:
    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def _path(self, area: str) -> Path:
        return self.directory / f"{area}.json"

    def load(self, area: str) -> dict | None:
        try:
            entry = json.loads(self._path(area).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(entry, dict) or not isinstance(entry.get("timestamp"), (int, float)):
            return None
        return entry

    def store(self, area: str, entry: Mapping[str, Any]) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.directory, prefix=f".{area}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(entry, handle, separators=(",", ":"))
            os.replace(tmp, self._path(area))
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise


# ---------------------------------------------------------------------------
# fetch + reduce per area (only the fields the checks need are kept)
# ---------------------------------------------------------------------------


def _text(value: Any) -> str | None:
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(v) for v in value if v not in (None, ""))
    return str(value) if value not in (None, "") else None


def _compact(data: Mapping[str, Any]) -> dict:
    return {key: value for key, value in data.items() if value is not None}


def endpoint_inventory(item: Mapping[str, Any]) -> dict:
    """Stable properties for the HW/SW inventory. Deliberately without operating system,
    CVEs, patterns and anything that changes with every contact."""
    epp = item.get("eppAgent") or {}
    edr = item.get("edrSensor") or {}
    vm = epp.get("virtualMachineDetails") or {}
    return {
        "endpoint": _compact(
            {
                "agent_guid": _text(item.get("agentGuid")),
                "endpoint_name": _text(item.get("endpointName")),
                "display_name": _text(item.get("displayName")),
                "endpoint_type": _text(item.get("type")),
                "serial_number": _text(item.get("serialNumber")),
                "ip_addresses": _text(item.get("ipAddresses")),
                "last_used_ip": _text(item.get("lastUsedIp")),
                "service_gateway_or_proxy": _text(item.get("serviceGatewayOrProxy")),
                "licenses": _text(item.get("creditAllocatedLicenses")),
                "security_policy": _text(item.get("securityPolicy")),
                "security_policy_overridden": _text(item.get("securityPolicyOverriddenStatus")),
            }
        ),
        "agent": _compact(
            {
                "version": _text(item.get("agentVersion")),
                "version_status": _text(item.get("agentVersionStatus")),
                "update_policy": _text(item.get("agentUpdatePolicy")),
                "update_status": _text(item.get("agentUpdateStatus")),
                "version_control_policy": _text(item.get("versionControlPolicy")),
            }
        ),
        "endpoint_protection": _compact(
            {
                "protection_manager": _text(epp.get("protectionManager")),
                "endpoint_group": _text(epp.get("endpointGroup")),
                "policy": _text(epp.get("policyName")),
                "products": _text(epp.get("productNames")),
                "version": _text(epp.get("version")),
                "component_version": _text(epp.get("componentVersion")),
                "component_update_policy": _text(epp.get("componentUpdatePolicy")),
                "component_update_status": _text(epp.get("componentUpdateStatus")),
                "kernel_support_package": _text(epp.get("kernelSupportPackageVersion")),
            }
        ),
        "edr_sensor": _compact(
            {
                "endpoint_group": _text(edr.get("endpointGroup")),
                "products": _text(edr.get("productNames")),
                "version": _text(edr.get("version")),
                "advanced_risk_telemetry": _text(edr.get("advancedRiskTelemetryStatus")),
                "component_update_policy": _text(edr.get("componentUpdatePolicy")),
                "component_update_status": _text(edr.get("componentUpdateStatus")),
                "kernel_support_package": _text(edr.get("kernelSupportPackageVersion")),
            }
        ),
        "cloud": _compact(
            {
                "provider": _text(vm.get("cloudProvider")),
                "account_id": _text(vm.get("cloudAccountId")),
                "instance_id": _text(vm.get("cloudInstanceId")),
            }
        ),
    }


def reduce_endpoint(item: Mapping[str, Any]) -> dict:
    epp = item.get("eppAgent") or None
    edr = item.get("edrSensor") or None
    return {
        "guid": (item.get("agentGuid") or "").lower(),
        "endpoint_name": item.get("endpointName") or "",
        "display_name": item.get("displayName") or "",
        "type": item.get("type"),
        "os_name": item.get("osName"),
        "os_platform": item.get("osPlatform"),
        "os_version": item.get("osVersion"),
        "ips": (item.get("ipAddresses") or [])[:5],
        "isolation": item.get("isolationStatus"),
        "agent_version": item.get("agentVersion"),
        "agent_version_status": item.get("agentVersionStatus"),
        "agent_update_status": item.get("agentUpdateStatus"),
        "licenses": item.get("creditAllocatedLicenses") or [],
        "epp": (
            {
                "status": epp.get("status"),
                "last_connected": parse_time(epp.get("lastConnectedDateTime")),
                "last_scanned": parse_time(epp.get("lastScannedDateTime")),
                "version": epp.get("version"),
                "component_version": epp.get("componentVersion"),
                "policy": epp.get("policyName"),
                "group": epp.get("endpointGroup"),
                "products": epp.get("productNames") or [],
            }
            if epp
            else None
        ),
        "edr": (
            {
                "connectivity": edr.get("connectivity"),
                "status": edr.get("status"),
                "last_connected": parse_time(edr.get("lastConnectedDateTime")),
                "version": edr.get("version"),
                "group": edr.get("endpointGroup"),
                "art_status": edr.get("advancedRiskTelemetryStatus"),
            }
            if edr
            else None
        ),
        "inventory": endpoint_inventory(item),
    }


def fetch_health(client: VisionOneClient, _cfg: Config) -> dict:
    return {"status": client.get("/v3.0/healthcheck/connectivity").get("status")}


def endpoint_type_filter(types: Sequence[str]) -> str | None:
    """Server-side filter; no filter when all (or no) types are selected."""
    if not types or set(types) >= set(ENDPOINT_TYPES):
        return None
    return odata_or("type", types)


def endpoint_filter(types: Sequence[str], groups: Sequence[str]) -> str | None:
    """Endpoint type and endpoint group (of the endpoint protection agent) combined."""
    parts = [
        part
        for part in (endpoint_type_filter(types), odata_or("eppAgentEndpointGroup", groups))
        if part
    ]
    return " and ".join(parts) or None


def fetch_endpoints(client: VisionOneClient, cfg: Config) -> list[dict]:
    result = []
    for page in client.iter_pages(
        "/v3.0/endpointSecurity/endpoints",
        {"top": 1000},
        endpoint_filter(cfg.endpoint_types, cfg.endpoint_groups),
    ):
        result.extend(reduce_endpoint(item) for item in page.get("items") or [])
    return result


def _alert_hosts(alert: Mapping[str, Any]) -> list[dict]:
    hosts = []
    for entity in (alert.get("impactScope") or {}).get("entities") or []:
        if entity.get("entityType") != "host":
            continue
        value = entity.get("entityValue")
        if isinstance(value, dict):
            hosts.append(
                {
                    "guid": (value.get("guid") or "").lower(),
                    "name": value.get("name") or "",
                    "ips": value.get("ips") or [],
                }
            )
        elif isinstance(value, str):
            hosts.append({"guid": "", "name": value, "ips": []})
    return hosts


def fetch_alerts(client: VisionOneClient, cfg: Config) -> list[dict]:
    start = time.time() - cfg.alert_lookback_days * 86400
    params = {"startDateTime": iso(start), "dateTimeTarget": "createdDateTime"}
    result = []
    for page in client.iter_pages(
        "/v3.0/workbench/alerts", params, odata_or("status", cfg.alert_statuses)
    ):
        for alert in page.get("items") or []:
            result.append(
                {
                    "id": alert.get("id"),
                    "model": alert.get("model"),
                    "score": alert.get("score"),
                    "severity": alert.get("severity"),
                    "status": alert.get("status"),
                    "provider": alert.get("alertProvider"),
                    "created": parse_time(alert.get("createdDateTime")),
                    "updated": parse_time(alert.get("updatedDateTime")),
                    "link": alert.get("workbenchLink"),
                    "hosts": _alert_hosts(alert),
                }
            )
    return result


def fetch_cases(client: VisionOneClient, cfg: Config) -> list[dict]:
    result = []
    for page in client.iter_pages(
        "/v3.0/caseManagement/cases", {"top": 100}, odata_or("status", cfg.case_statuses)
    ):
        for case in page.get("items") or []:
            result.append(
                {
                    "id": case.get("id"),
                    "name": case.get("name"),
                    "type": case.get("type"),
                    "priority": case.get("priority"),
                    "status": case.get("status"),
                    "created": parse_time(case.get("createdDateTime")),
                    "updated": parse_time(case.get("updatedDateTime")),
                    "link": case.get("caseUrl"),
                }
            )
    return result


def fetch_risk(client: VisionOneClient, _cfg: Config) -> list[dict]:
    """Risk scores of all devices with agent or sensor. Not highRiskDevices: it only lists
    devices with a score of 70 or more (same scores)."""
    return [
        {
            "id": (item.get("id") or "").lower(),
            "name": item.get("deviceName") or "",
            "score": item.get("latestRiskScore"),
            "os": item.get("os"),
        }
        for item in client.get_items(
            "/v3.0/asrm/attackSurfaceDevices", {"top": 1000}, "deviceType eq 'With managed agents'"
        )
    ]


def _cve_sort_key(cve: Mapping[str, Any]) -> tuple:
    return (
        cve.get("status") in OPEN_CVE_STATUSES,
        cve.get("exploit") == "high" or (cve.get("attempts") or 0) > 0,
        LEVEL_RANK.get(cve.get("risk") or "", 0),
        cve.get("cvss") or 0.0,
    )


def reduce_cve_device(device: Mapping[str, Any]) -> dict:
    by_status: dict[str, dict] = {}
    cves = []
    for rec in device.get("cveRecords") or []:
        status = rec.get("mitigationStatus") or "unknown"
        cvss = float(rec.get("cvssScore") or 0.0)
        risk = rec.get("eventRiskLevel")
        attempts = int(rec.get("exploitAttemptCount") or 0)
        first_seen = parse_time(rec.get("firstSeenDateTime"))
        agg = by_status.setdefault(
            status,
            {
                "count": 0,
                "risk_high": 0,
                "risk_medium": 0,
                "risk_low": 0,
                "exploit_high": 0,
                "exploited": 0,
                "cvss_max": 0.0,
                "oldest_high": None,
                # the values that can be rated for selected risk levels only
                "by_risk": {},
            },
        )
        level = agg["by_risk"].setdefault(
            risk or "unknown", {"exploit_high": 0, "exploited": 0, "cvss_max": 0.0}
        )
        agg["count"] += 1
        if risk in ("high", "medium", "low"):
            agg[f"risk_{risk}"] += 1
        for target in (agg, level):
            target["exploit_high"] += rec.get("globalExploitActivityLevel") == "high"
            target["exploited"] += attempts > 0
            target["cvss_max"] = max(target["cvss_max"], cvss)
        if risk == "high" and first_seen is not None:
            oldest = agg["oldest_high"]
            agg["oldest_high"] = first_seen if oldest is None else min(oldest, first_seen)
        cves.append(
            {
                "id": rec.get("id"),
                "cvss": cvss,
                "risk": risk,
                "exploit": rec.get("globalExploitActivityLevel"),
                "attempts": attempts,
                "status": status,
                "first_seen": first_seen,
                "component_type": rec.get("affectedComponentType"),
                "components": (rec.get("affectedComponents") or [])[:2],
                "virtual_patch": bool(rec.get("protectionRules")),
            }
        )
    cves.sort(key=_cve_sort_key, reverse=True)
    return {
        "id": (device.get("id") or "").lower(),
        "name": device.get("deviceName") or "",
        "criticality": device.get("criticality"),
        "last_scanned": parse_time(device.get("lastScannedDateTime")),
        "by_status": by_status,
        "top": cves[:MAX_CVES_PER_HOST],
    }


def fetch_cves(client: VisionOneClient, cfg: Config) -> list[dict]:
    # Pages are large (~60 MB each for 200 devices): reduce page by page.
    result = []
    for page in client.iter_pages("/v3.0/asrm/vulnerableDevices", {"top": 200}, cfg.cve_filter()):
        result.extend(reduce_cve_device(dev) for dev in page.get("items") or [])
    return result


def fetch_posture(client: VisionOneClient, _cfg: Config) -> dict:
    raw = client.get("/v3.0/asrm/securityPosture")
    config_status = raw.get("securityConfigurationStatus") or {}
    posture = {
        "created": parse_time(raw.get("createdDateTime")),
        "risk_index": raw.get("riskIndex"),
        "risk_category_level": raw.get("riskCategoryLevel") or {},
        "coverage_rate": raw.get("vulnerabilityAssessmentCoverageRate"),
        "cve_metrics": raw.get("cveManagementMetrics") or {},
        "virtual_patching": config_status.get("virtualPatchingStatus") or {},
        "agent_version_status": (config_status.get("endpointAgentStatus") or {}).get(
            "agentVersionStatus"
        )
        or {},
        "high_impact_risk_events": len(raw.get("highImpactRiskEvents") or []),
    }
    internet = [
        {
            "id": item.get("cveId"),
            "risk": item.get("cveRiskLevel"),
            "risk_score": item.get("cveRiskScore"),
            "cvss": item.get("cvssScore"),
            "assets": item.get("affectedAssetCount"),
            "attempts": item.get("exploitAttemptsCount"),
            "exploit": item.get("globalExploitActivityLevel"),
        }
        for item in client.get_items("/v3.0/asrm/internetFacingAssetVulnerabilities", {"top": 200})
    ]
    return {"posture": posture, "internet_cves": internet}


def fetch_sandbox(client: VisionOneClient, _cfg: Config) -> dict:
    raw = client.get("/v3.0/sandbox/submissionUsage")
    return {
        "reserve": raw.get("submissionReserveCount"),
        "remaining": raw.get("submissionRemainingCount"),
        "used": raw.get("submissionCount"),
        "exempt": raw.get("submissionExemptionCount"),
    }


def fetch_api_keys(client: VisionOneClient, _cfg: Config) -> list[dict]:
    return [
        {
            "id": item.get("id"),
            "name": item.get("name") or item.get("id"),
            "status": item.get("status"),
            "role": item.get("role"),
            "expires": parse_time(item.get("expiredDateTime")),
            "last_used": parse_time(item.get("lastUsedDateTime")),
        }
        for item in client.get_items("/v3.0/iam/apiKeys", {"top": 200})
    ]


def fetch_cloud_accounts(client: VisionOneClient, _cfg: Config) -> dict:
    accounts: list[dict] = []
    unavailable: list[str] = []
    for provider, path in CLOUD_PROVIDERS.items():
        params = {"top": CLOUD_TOP[provider]} if provider in CLOUD_TOP else None
        try:
            items = client.get_items(path, params)
        except NotAvailableError:
            unavailable.append(provider)
            continue
        for item in items:
            accounts.append(
                {
                    "provider": provider,
                    "id": item.get("id"),
                    "name": item.get("name") or item.get("projectName") or item.get("id"),
                    "state": item.get("state"),
                    "last_synced": parse_time(item.get("lastSyncedDateTime")),
                }
            )
    if len(unavailable) == len(CLOUD_PROVIDERS):
        raise NotAvailableError("No cloud account API is available for this API key")
    return {"accounts": accounts, "unavailable": unavailable}


def fetch_k8s(client: VisionOneClient, _cfg: Config) -> list[dict]:
    return [
        {
            "id": item.get("id"),
            "name": item.get("name") or item.get("id"),
            "cluster_name": item.get("kubernetesClusterName"),
            "status": item.get("protectionStatus"),
            "orchestrator": item.get("orchestrator"),
            "version": item.get("applicationVersion"),
            "last_evaluated": parse_time(item.get("lastEvaluatedDateTime")),
            "features": {
                "runtime": item.get("runtimeSecurityEnabled"),
                "vulnerability_scan": item.get("vulnerabilityScanEnabled"),
                "malware_scan": item.get("malwareScanEnabled"),
                "secret_scan": item.get("secretScanEnabled"),
                "fim": item.get("fileIntegrityMonitoringEnabled"),
            },
        }
        for item in client.get_items("/v3.0/containerSecurity/kubernetesClusters", {"top": 100})
    ]


FETCHERS: Mapping[str, Callable[[VisionOneClient, Config], Any]] = {
    "health": fetch_health,
    "endpoints": fetch_endpoints,
    "alerts": fetch_alerts,
    "cases": fetch_cases,
    "risk": fetch_risk,
    "cves": fetch_cves,
    "posture": fetch_posture,
    "sandbox": fetch_sandbox,
    "api_keys": fetch_api_keys,
    "cloud_accounts": fetch_cloud_accounts,
    "k8s": fetch_k8s,
}


# ---------------------------------------------------------------------------
# collection
# ---------------------------------------------------------------------------


@dataclass
class AreaResult:
    status: str  # ok | cached | error | not_available
    data: Any = None
    age: float | None = None
    error: str | None = None

    @property
    def has_data(self) -> bool:
        return self.data is not None


def _count(data: Any) -> int | None:
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict) and "accounts" in data:
        return len(data["accounts"])
    return None


class Collector:
    def __init__(self, client: VisionOneClient, cfg: Config, cache: Cache | None) -> None:
        self.client = client
        self.cfg = cfg
        self.cache = cache
        self.offline_reason: str | None = None

    def collect(self, area: str, now: float) -> AreaResult:
        interval = self.cfg.intervals.get(area, DEFAULT_INTERVALS[area])
        fingerprint = self.cfg.fingerprint(area)
        entry = self.cache.load(area) if self.cache else None
        if entry and entry.get("fingerprint") != fingerprint:
            entry = None  # settings changed: cached data no longer matches
        age = now - entry["timestamp"] if entry else None

        if entry and not self.cfg.no_cache and age is not None and 0 <= age < interval:
            if entry.get("status") == "not_available":
                return AreaResult("not_available", age=age, error=entry.get("error"))
            return AreaResult("cached", entry.get("data"), age)

        if self.offline_reason:
            return self._fallback(entry, age, self.offline_reason)

        try:
            data = FETCHERS[area](self.client, self.cfg)
        except AuthError:
            raise
        except NotAvailableError as exc:
            self._store(area, {"status": "not_available", "error": str(exc)}, now, fingerprint)
            return AreaResult("not_available", error=str(exc))
        except ApiError as exc:
            return self._fallback(entry, age, str(exc))
        except Exception as exc:  # noqa: BLE001 - isolate unexpected errors per area
            if self.cfg.debug:
                raise
            return self._fallback(entry, age, f"{type(exc).__name__}: {exc}")
        if area != "health":
            self._store(area, {"status": "ok", "data": data}, now, fingerprint)
        return AreaResult("ok", data, 0.0)

    @staticmethod
    def _fallback(entry: dict | None, age: float | None, error: str) -> AreaResult:
        if entry and entry.get("status") == "ok":
            return AreaResult("error", entry.get("data"), age, error)
        if entry and entry.get("status") == "not_available":
            # keep the area hidden: switching to "error" would make services appear
            return AreaResult("not_available", age=age, error=entry.get("error"))
        return AreaResult("error", None, None, error)

    def _store(self, area: str, entry: dict, now: float, fingerprint: str) -> None:
        if not self.cache:
            return
        try:
            self.cache.store(area, entry | {"timestamp": now, "fingerprint": fingerprint})
        except OSError as exc:
            LOGGER.warning("Cannot write cache for %s: %s", area, exc)


# ---------------------------------------------------------------------------
# piggyback mapping
# ---------------------------------------------------------------------------


@dataclass
class HostMap:
    hosts: dict[str, dict]  # piggyback name -> endpoint
    by_guid: dict[str, str]
    by_name: dict[str, str]
    duplicates: int


def build_host_map(endpoints: Sequence[Mapping[str, Any]], opts: PiggybackOptions) -> HostMap:
    def last_contact(ep: Mapping[str, Any]) -> float:
        times = [(ep.get(part) or {}).get("last_connected") or 0.0 for part in ("epp", "edr")]
        return max(times)

    hosts: dict[str, dict] = {}
    by_guid: dict[str, str] = {}
    duplicates = 0
    for ep in endpoints:
        source = ep.get("display_name") if opts.name_field == "displayName" else None
        name = opts.normalize(source or ep.get("endpoint_name"))
        if not name:
            continue
        if ep.get("guid"):
            by_guid[ep["guid"]] = name
        if name in hosts:
            duplicates += 1
            if last_contact(ep) <= last_contact(hosts[name]):
                continue
        hosts[name] = dict(ep)

    # name index for alert/risk/CVE records without a known GUID
    name_opts = PiggybackOptions(lowercase=True, strip_domain=False)
    short_opts = PiggybackOptions(lowercase=True, strip_domain=True)
    by_name: dict[str, str] = {}
    short_count: Counter[str] = Counter()
    for ep in endpoints:
        pb_name = by_guid.get(ep.get("guid") or "")
        for raw in (ep.get("endpoint_name"), ep.get("display_name")):
            if pb_name and (full := name_opts.normalize(raw)):
                by_name.setdefault(full, pb_name)
    for ep in endpoints:
        if short := short_opts.normalize(ep.get("endpoint_name")):
            short_count[short] += 1
    for ep in endpoints:
        pb_name = by_guid.get(ep.get("guid") or "")
        short = short_opts.normalize(ep.get("endpoint_name"))
        if pb_name and short and short_count[short] == 1:
            by_name.setdefault(short, pb_name)
    return HostMap(hosts, by_guid, by_name, duplicates)


def _prefer_device(
    host_map: HostMap, pb_name: str, new: Mapping[str, Any], old: Mapping[str, Any] | None
) -> bool | None:
    """True: take new, False: keep old, None: undecided (both or none belong to the host's
    current agent). Devices of a dropped duplicate endpoint must not win."""
    if old is None:
        return True
    winner = host_map.hosts.get(pb_name, {}).get("guid")
    new_is_winner, old_is_winner = new.get("id") == winner, old.get("id") == winner
    if new_is_winner != old_is_winner:
        return new_is_winner
    return None


def match_host(host_map: HostMap, guid: str | None, name: str | None) -> str | None:
    if guid and (pb := host_map.by_guid.get(guid.lower())):
        return pb
    if not name:
        return None
    full = PiggybackOptions(lowercase=True).normalize(name)
    if full and (pb := host_map.by_name.get(full)):
        return pb
    short = PiggybackOptions(lowercase=True, strip_domain=True).normalize(name)
    return host_map.by_name.get(short) if short else None


# ---------------------------------------------------------------------------
# sections
# ---------------------------------------------------------------------------


def section(name: str, payload: Any) -> list[str]:
    return [f"<<<{PREFIX}_{name}:sep(0)>>>", json.dumps(payload, separators=(",", ":"))]


def summarize_endpoints(endpoints: Sequence[Mapping[str, Any]], duplicates: int) -> dict:
    summary: dict[str, Any] = {
        "total": len(endpoints),
        "managed": 0,
        "no_agent": 0,
        "epp_total": 0,
        "epp_off": 0,
        "edr_total": 0,
        "edr_disconnected": 0,
        "edr_disabled": 0,
        "disconnected": 0,
        "outdated_agent": 0,
        "update_recommended": 0,
        "outdated_components": 0,
        "outdated": 0,
        "isolated": 0,
        "duplicates": duplicates,
        "by_type": {},
        # GUIDs, so the check can apply a grace period to outdated components (the API has no
        # timestamp for them; the check remembers since when an endpoint is outdated)
        "outdated_component_guids": [],
        "outdated_agent_guids": [],
    }
    for ep in endpoints:
        epp, edr = ep.get("epp"), ep.get("edr")
        by_type = summary["by_type"].setdefault(
            ep.get("type") or "unknown", {"total": 0, "managed": 0, "disconnected": 0}
        )
        by_type["total"] += 1
        if not epp and not edr:
            summary["no_agent"] += 1
            continue
        summary["managed"] += 1
        by_type["managed"] += 1
        disconnected = False
        outdated = False
        if epp:
            summary["epp_total"] += 1
            if epp.get("status") == "off":
                summary["epp_off"] += 1
                disconnected = True
            if epp.get("component_version") == "outdatedVersion":
                summary["outdated_components"] += 1
                summary["outdated_component_guids"].append(ep.get("guid") or "")
                outdated = True
        if edr:
            summary["edr_total"] += 1
            if edr.get("connectivity") == "disconnected":
                summary["edr_disconnected"] += 1
                disconnected = True
            if edr.get("status") == "disabled":
                summary["edr_disabled"] += 1
        if disconnected:
            summary["disconnected"] += 1
            by_type["disconnected"] += 1
        if ep.get("agent_version_status") in OUTDATED_AGENT_STATUS:
            summary["outdated_agent"] += 1
            summary["outdated_agent_guids"].append(ep.get("guid") or "")
            outdated = True
        elif ep.get("agent_version_status") == "updateRecommended":
            summary["update_recommended"] += 1
        if outdated:
            summary["outdated"] += 1
        if ep.get("isolation") == "on":
            summary["isolated"] += 1
    return summary


# Risk score bands of the endpoint risk distribution. "high" starts at the default WARN level
# of the service TrendAI Risk Score, as the high-risk device list of Vision One.
RISK_BANDS = (("high", 70), ("medium", 50), ("low", 1), ("none", 0))


def risk_distribution(scores: Iterable[object]) -> dict:
    """Endpoints per risk band and the mean over all endpoints with a risk score (0 included,
    unlike the average scatterplot of Checkmk, which drops zeros)."""
    values = [float(s) for s in scores if isinstance(s, (int, float))]
    counts = {band: 0 for band, _ in RISK_BANDS}
    for value in values:
        counts[next(band for band, low in RISK_BANDS if value >= low)] += 1
    return {
        **counts,
        "count": len(values),
        "mean": round(sum(values) / len(values), 1) if values else None,
    }


def _brief_alert(alert: Mapping[str, Any]) -> dict:
    return {
        k: alert.get(k) for k in ("id", "model", "score", "severity", "status", "created", "link")
    }


def summarize_alerts(alerts: Sequence[Mapping[str, Any]], unmatched_hosts: int, days: int) -> dict:
    newest = sorted(alerts, key=lambda a: a.get("created") or 0.0, reverse=True)[:NEWEST_LIST]
    return {
        "total": len(alerts),
        "by_severity": dict(Counter(a.get("severity") or "unknown" for a in alerts)),
        "by_status": dict(Counter(a.get("status") or "unknown" for a in alerts)),
        "newest": [_brief_alert(a) for a in newest],
        "unmatched_hosts": unmatched_hosts,
        "lookback_days": days,
    }


def summarize_cases(cases: Sequence[Mapping[str, Any]]) -> dict:
    newest = sorted(cases, key=lambda c: c.get("created") or 0.0, reverse=True)[:NEWEST_LIST]
    return {
        "total": len(cases),
        "by_priority": dict(Counter(c.get("priority") or "unknown" for c in cases)),
        "by_status": dict(Counter(c.get("status") or "unknown" for c in cases)),
        "newest": [
            {k: c.get(k) for k in ("id", "name", "priority", "status", "created", "link")}
            for c in newest
        ],
    }


def build_output(cfg: Config, results: Mapping[str, AreaResult], requests_made: int) -> list[str]:
    lines: list[str] = []
    stats: dict[str, Any] = {}

    def data(area: str) -> Any:
        result = results.get(area)
        return result.data if result else None

    endpoints = data("endpoints") or []
    host_map = build_host_map(endpoints, cfg.piggyback)

    # --- Vision One host sections ---
    if (health := results.get("health")) is not None:
        payload = dict(health.data or {})
        if health.error:
            payload["error"] = health.error
        lines += section("health", payload)

    summary = (
        summarize_endpoints(endpoints, host_map.duplicates)
        if data("endpoints") is not None
        else None
    )

    host_alerts: dict[str, list[dict]] = {}
    if (alerts := data("alerts")) is not None:
        unmatched = 0
        for alert in alerts:
            matched: set[str] = set()
            for host in alert.get("hosts") or []:
                pb = match_host(host_map, host.get("guid"), host.get("name"))
                if pb:
                    matched.add(pb)
                else:
                    unmatched += 1
            for pb in matched:
                host_alerts.setdefault(pb, []).append(_brief_alert(alert))
        stats["unmatched_alert_hosts"] = unmatched
        lines += section("alerts", summarize_alerts(alerts, unmatched, cfg.alert_lookback_days))

    if (cases := data("cases")) is not None:
        lines += section("cases", summarize_cases(cases))

    if (posture := data("posture")) is not None:
        lines += section("posture", posture.get("posture") or {})
        internet = sorted(
            posture.get("internet_cves") or [],
            key=lambda c: (LEVEL_RANK.get(c.get("risk") or "", 0), c.get("cvss") or 0),
            reverse=True,
        )
        lines += section("internet_cves", {"total": len(internet), "items": internet[:20]})

    if (sandbox := data("sandbox")) is not None:
        lines += section("sandbox", sandbox)

    if (api_keys := data("api_keys")) is not None:
        regex = re.compile(cfg.api_key_regex) if cfg.api_key_regex else None
        keys = [k for k in api_keys if not regex or regex.search(k.get("name") or "")]
        lines += section("api_keys", keys)

    if (cloud := data("cloud_accounts")) is not None:
        lines += section("cloud_accounts", cloud)

    if (k8s := data("k8s")) is not None:
        lines += section("k8s_clusters", k8s)

    # --- per host mapping of risk and CVEs ---
    host_risk: dict[str, dict] = {}
    if (risk := data("risk")) is not None:
        unmatched = 0
        for dev in risk:
            pb = match_host(host_map, dev.get("id"), dev.get("name"))
            if pb is None:
                unmatched += 1
            else:
                prefer = _prefer_device(host_map, pb, dev, host_risk.get(pb))
                if prefer is None:
                    prefer = (dev.get("score") or 0) > (host_risk[pb].get("score") or 0)
                if prefer:
                    host_risk[pb] = dev
        stats["unmatched_risk_devices"] = unmatched
        if summary is not None:
            # only endpoints of this tenant view (endpoint type/group filter), one per host
            summary["risk"] = risk_distribution(d.get("score") for d in host_risk.values())
    if summary is not None:
        lines += section("endpoints_summary", summary)

    host_cves: dict[str, dict] = {}
    if (cves := data("cves")) is not None:
        unmatched = 0
        for dev in cves:
            pb = match_host(host_map, dev.get("id"), dev.get("name"))
            if pb is None:
                unmatched += 1
            elif _prefer_device(host_map, pb, dev, host_cves.get(pb)):
                host_cves[pb] = dev
        stats["unmatched_cve_devices"] = unmatched

    # --- agent status section ---
    areas = {}
    for area, result in results.items():
        areas[area] = {
            "status": result.status,
            "age": round(result.age, 1) if result.age is not None else None,
            "interval": cfg.intervals.get(area, DEFAULT_INTERVALS[area]),
            "error": result.error,
            "items": _count(result.data),
        }
    agent = {
        "api_url": cfg.base_url,
        "areas": areas,
        "requests": requests_made,
        "duplicates": host_map.duplicates,
        "piggyback_hosts": len(host_map.hosts) if cfg.piggyback.enabled else 0,
        "endpoint_types": list(cfg.endpoint_types) or list(ENDPOINT_TYPES),
        "endpoint_groups": list(cfg.endpoint_groups),
    } | stats
    lines = section("agent", agent) + lines
    if cfg.inventory:
        lines += section("tenant_inventory", {"api_url": cfg.base_url})

    # --- piggyback ---
    if not cfg.piggyback.enabled or data("endpoints") is None:
        return lines

    def area_present(area: str) -> bool:
        result = results.get(area)
        return result is not None and result.status != "not_available"

    for pb_name in sorted(host_map.hosts):
        ep = host_map.hosts[pb_name]
        # without agent or sensor Vision One has no own scan data of the endpoint
        managed = bool(ep.get("epp") or ep.get("edr"))
        lines.append(f"<<<<{pb_name}>>>>")
        lines += section("endpoint", {k: v for k, v in ep.items() if k != "inventory"})
        if cfg.inventory and ep.get("inventory"):
            lines += section("endpoint_inventory", ep["inventory"])
        if area_present("alerts"):
            lines += section(
                "host_alerts",
                {"available": data("alerts") is not None, "alerts": host_alerts.get(pb_name, [])},
            )
        if area_present("risk"):
            lines += section(
                "host_risk",
                {
                    "available": data("risk") is not None,
                    "managed": managed,
                    "device": host_risk.get(pb_name),
                },
            )
        if area_present("cves"):
            lines += section(
                "host_cves",
                {
                    "available": data("cves") is not None,
                    "managed": managed,
                    "device": host_cves.get(pb_name),
                },
            )
        lines.append("<<<<>>>>")
    return lines


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _csv(value: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in value.split(",") if part.strip())


def _interval(value: str) -> tuple[str, int]:
    area, _, seconds = value.partition("=")
    if area not in DEFAULT_INTERVALS or not seconds.isdigit():
        raise argparse.ArgumentTypeError(f"expected AREA=SECONDS, got {value!r}")
    return area, int(seconds)


def parse_arguments(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hostname", required=True, help="Checkmk host (cache namespace)")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--region", choices=sorted(REGIONS))
    target.add_argument("--url", help="custom API base URL, e.g. https://api.xdr.trendmicro.com")
    if parser_add_secret_option is not None:
        parser_add_secret_option(parser, long="--apikey", help="TrendAI API key", required=True)
    else:  # pragma: no cover
        parser.add_argument("--apikey", required=True)
    parser.add_argument("--areas", type=_csv, default=DEFAULT_AREAS, help="enabled data areas")
    parser.add_argument("--interval", type=_interval, action="append", default=[])
    parser.add_argument("--alert-lookback-days", type=int, default=30)
    parser.add_argument("--alert-status", type=_csv, default=("Open", "In Progress"))
    parser.add_argument("--cve-min-cvss", type=float)
    parser.add_argument("--cve-risk-levels", type=_csv, default=())
    parser.add_argument("--cve-mitigation-status", type=_csv, default=())
    parser.add_argument("--api-key-regex")
    parser.add_argument("--inventory", action="store_true", help="output HW/SW inventory sections")
    parser.add_argument(
        "--endpoint-group",
        action="append",
        default=[],
        help="only endpoints of this endpoint group (repeatable)",
    )
    parser.add_argument(
        "--endpoint-types", type=_csv, default=(), help="only these endpoint types (server,desktop)"
    )
    parser.add_argument("--no-piggyback", action="store_true")
    parser.add_argument("--piggyback-name-field", choices=("endpointName", "displayName"))
    parser.add_argument("--no-lowercase", action="store_true")
    parser.add_argument("--strip-domain", action="store_true")
    parser.add_argument("--piggyback-prefix", default="")
    parser.add_argument("--piggyback-suffix", default="")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--proxy", help="proxy URL or NO_PROXY")
    parser.add_argument("--no-cert-check", action="store_true")
    parser.add_argument("--cache-dir", type=Path)
    parser.add_argument("--no-cache", action="store_true", help="ignore fresh cache entries")
    parser.add_argument("--sections", type=_csv, help="only these areas (manual testing)")
    parser.add_argument("--debug", action="store_true")
    return parser.parse_args(argv)


def _api_key(args: argparse.Namespace) -> str:
    if resolve_secret_option is not None:
        return resolve_secret_option(args, "apikey").reveal()
    return args.apikey  # pragma: no cover


def config_from_args(args: argparse.Namespace) -> Config:
    areas = tuple(a for a in args.areas if a in FETCHERS)
    if "health" not in areas:
        areas = ("health",) + areas
    if args.sections:
        areas = tuple(a for a in areas if a in args.sections)
    return Config(
        hostname=args.hostname,
        base_url=args.url or REGIONS[args.region],
        areas=areas,
        intervals=dict(DEFAULT_INTERVALS) | dict(args.interval),
        alert_lookback_days=args.alert_lookback_days,
        alert_statuses=args.alert_status,
        cve_min_cvss=args.cve_min_cvss,
        cve_risk_levels=args.cve_risk_levels,
        cve_mitigation_statuses=args.cve_mitigation_status,
        api_key_regex=args.api_key_regex,
        endpoint_types=tuple(t for t in args.endpoint_types if t in ENDPOINT_TYPES),
        endpoint_groups=tuple(g for g in args.endpoint_group if g),
        inventory=args.inventory,
        piggyback=PiggybackOptions(
            enabled=not args.no_piggyback,
            name_field=args.piggyback_name_field or "endpointName",
            lowercase=not args.no_lowercase,
            strip_domain=args.strip_domain,
            prefix=args.piggyback_prefix,
            suffix=args.piggyback_suffix,
        ),
        no_cache=args.no_cache,
        cache_dir=args.cache_dir,
        debug=args.debug,
    )


def run(cfg: Config, client: VisionOneClient, now: float | None = None) -> int:
    now = time.time() if now is None else now
    cache = Cache(cfg.cache_dir or default_cache_dir(cfg.hostname))
    collector = Collector(client, cfg, cache)
    results: dict[str, AreaResult] = {}
    try:
        for area in cfg.areas:
            results[area] = collector.collect(area, now)
            if area == "health" and results[area].status == "error":
                # API unreachable: serve all other areas from cache without new requests.
                collector.offline_reason = f"API not reachable: {results[area].error}"
    except AuthError as exc:
        sys.stderr.write(f"Authentication failed (API key invalid or expired): {exc}\n")
        return 2
    sys.stdout.write("\n".join(build_output(cfg, results, client.request_count)) + "\n")
    return 0


def _package_version() -> str:
    """Version of the installed extension package, only for crash reports."""
    manifest = Path(os.environ.get("OMD_ROOT", "/nonexistent"), "var/check_mk/packages", AGENT_NAME)
    try:
        match = re.search(r"'version':\s*'([^']+)'", manifest.read_text())
    except OSError:
        return "unknown"
    return match.group(1) if match else "unknown"


@report_agent_crashes(AGENT_NAME, _package_version())
def main(argv: Sequence[str] | None = None) -> int:
    args = parse_arguments(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.WARNING,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )
    if not args.debug:
        logging.getLogger("urllib3").setLevel(logging.WARNING)
    api_key = _api_key(args)
    cfg = dataclasses.replace(
        config_from_args(args), key_hash=hashlib.sha256(api_key.encode()).hexdigest()[:12]
    )
    try:
        client = VisionOneClient(
            cfg.base_url,
            api_key,
            timeout=args.timeout,
            verify=not args.no_cert_check,
            proxy=args.proxy,
        )
    except ValueError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    return run(cfg, client)


if __name__ == "__main__":
    sys.exit(main())
