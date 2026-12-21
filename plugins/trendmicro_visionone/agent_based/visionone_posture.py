#!/usr/bin/env python3
"""TrendAI Security Posture, TrendAI Risk <category> and TrendAI CVE Overview (CREM data).

Findings of the CVE Overview are WARN by default (rule option "State of a finding").
"""

from collections.abc import Mapping
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Metric,
    Result,
    Service,
    State,
    check_levels,
    render,
)
from cmk_addons.plugins.trendmicro_visionone.lib.common import (
    apply_finding_state,
    optional_value,
    parse_json,
    service_labels,
    to_state,
    warn_only,
)

agent_section_trendmicro_visionone_posture = AgentSection(
    name="trendmicro_visionone_posture", parse_function=parse_json
)
agent_section_trendmicro_visionone_internet_cves = AgentSection(
    name="trendmicro_visionone_internet_cves", parse_function=parse_json
)

# API key of the risk category level, service item
CATEGORIES = (
    ("exposure", "Exposure"),
    ("attack", "Attack"),
    ("securityConfiguration", "Security Configuration"),
)


def discover_posture(section: Mapping[str, Any]) -> DiscoveryResult:
    if section:
        yield Service(labels=service_labels("tenant", "posture"))


def check_posture(params: Mapping[str, Any], section: Mapping[str, Any]) -> CheckResult:
    if (risk_index := section.get("risk_index")) is not None:
        yield from check_levels(
            float(risk_index),
            levels_upper=params["risk_index_levels"],
            metric_name="tmv1_risk_index",
            label="Risk index",
            render_func=lambda v: f"{v:.0f}",
            boundaries=(0.0, 100.0),
        )
    metrics = section.get("cve_metrics") or {}
    for key, metric, label, render_func in (
        (
            "vulnerableEndpointRate",
            "tmv1_vulnerable_endpoint_rate",
            "Vulnerable endpoints",
            render.percent,
        ),
        ("mttpDays", "tmv1_mttp_days", "Mean time to patch", lambda v: f"{v:.1f} days"),
        (
            "averageUnpatchedDays",
            "tmv1_avg_unpatched_days",
            "Average unpatched time",
            lambda v: f"{v:.1f} days",
        ),
        (
            "legacyOsEndpointCount",
            "tmv1_legacy_os_endpoints",
            "Endpoints with legacy OS",
            lambda v: f"{v:.0f}",
        ),
    ):
        if (value := metrics.get(key)) is not None:
            yield Result(state=State.OK, notice=f"{label}: {render_func(float(value))}")
            yield Metric(metric, float(value))

    patching = section.get("virtual_patching") or {}
    if not any(patching.get(key) for key in patching):
        patching = {}  # all counts 0: virtual patching not in use, nothing to show
    for key, metric, label in (
        ("patchedCount", "tmv1_vpatch_patched", "fully"),
        ("partialPatchedCount", "tmv1_vpatch_partial", "partially"),
        ("notPatchedCount", "tmv1_vpatch_none", "not"),
    ):
        if (value := patching.get(key)) is not None:
            yield Result(state=State.OK, notice=f"CVEs {label} virtually patched: {value}")
            yield Metric(metric, float(value))
    if (coverage := section.get("coverage_rate")) is not None:
        yield Result(
            state=State.OK,
            notice=f"Vulnerability assessment coverage: {render.percent(float(coverage))}",
        )
        yield Metric("tmv1_assessment_coverage", float(coverage))
    if section.get("high_impact_risk_events"):
        yield Result(
            state=State.OK,
            notice=f"High impact risk event types: {section['high_impact_risk_events']}",
        )


check_plugin_trendmicro_visionone_posture = CheckPlugin(
    name="trendmicro_visionone_posture",
    service_name="TrendAI Security Posture",
    sections=["trendmicro_visionone_posture"],
    discovery_function=discover_posture,
    check_function=check_posture,
    check_default_parameters={"risk_index_levels": ("fixed", (40.0, 70.0))},
    check_ruleset_name="trendmicro_visionone_posture",
)


# --- TrendAI Risk <category> ---


def discover_risk_category(section: Mapping[str, Any]) -> DiscoveryResult:
    levels = (section or {}).get("risk_category_level") or {}
    for key, item in CATEGORIES:
        if levels.get(key):
            yield Service(item=item, labels=service_labels("tenant", "posture"))


def check_risk_category(
    item: str, params: Mapping[str, Any], section: Mapping[str, Any]
) -> CheckResult:
    key = next((k for k, i in CATEGORIES if i == item), None)
    level = ((section.get("risk_category_level") or {}).get(key) or "") if key else ""
    if not level:
        return  # category no longer reported: service becomes UNKNOWN (item not found)
    state = to_state(params["level_states"].get(level.lower(), 0))
    yield Result(state=state, summary=f"{item}: {level}")


check_plugin_trendmicro_visionone_risk_category = CheckPlugin(
    name="trendmicro_visionone_risk_category",
    service_name="TrendAI Risk %s",
    sections=["trendmicro_visionone_posture"],
    discovery_function=discover_risk_category,
    check_function=check_risk_category,
    check_default_parameters={"level_states": {"high": 1, "medium": 0, "low": 0}},
    check_ruleset_name="trendmicro_visionone_risk_category",
)


def discover_cve_overview(
    section_trendmicro_visionone_posture: Mapping[str, Any] | None,
    section_trendmicro_visionone_internet_cves: Mapping[str, Any] | None,
) -> DiscoveryResult:
    if section_trendmicro_visionone_posture or section_trendmicro_visionone_internet_cves:
        yield Service(labels=service_labels("tenant", "cves"))


def _cve_overview(
    params: Mapping[str, Any],
    posture: Mapping[str, Any] | None,
    internet: Mapping[str, Any] | None,
) -> CheckResult:
    metrics = (posture or {}).get("cve_metrics") or {}
    if (count := metrics.get("count")) is not None:
        yield Result(state=State.OK, summary=f"Highly exploitable CVEs: {count}")
        yield Metric("tmv1_exploitable_cves", float(count))
    if (rate := metrics.get("vulnerableEndpointRate")) is not None:
        warn = optional_value(params.get("vulnerable_endpoint_rate"))
        yield warn_only(float(rate), warn, "Vulnerable endpoints", render.percent)
        yield Metric("tmv1_vulnerable_endpoint_rate", float(rate))
    if internet is not None:
        levels = set(params["internet_risk_levels"])
        relevant = [c for c in internet.get("items") or [] if c.get("risk") in levels]
        total = int(internet.get("total") or 0)
        yield Metric("tmv1_internet_facing_cves", float(total))
        if total == 0:
            yield Result(state=State.OK, summary="Internet-facing CVEs: 0")
        else:
            warn = params["internet_facing_state"] == "warn"
            state = State.WARN if relevant and warn else State.OK
            yield Result(state=state, summary=f"Internet-facing CVEs: {total}")
        lines = [
            f"{c.get('id')}: risk {c.get('risk')}, CVSS {c.get('cvss')}, "
            f"{c.get('assets')} assets, exploit activity {c.get('exploit')}"
            for c in internet.get("items") or []
        ]
        if lines:
            yield Result(state=State.OK, notice="Internet-facing CVEs:\n" + "\n".join(lines))


def check_cve_overview(
    params: Mapping[str, Any],
    section_trendmicro_visionone_posture: Mapping[str, Any] | None,
    section_trendmicro_visionone_internet_cves: Mapping[str, Any] | None,
) -> CheckResult:
    yield from apply_finding_state(
        _cve_overview(
            params,
            section_trendmicro_visionone_posture,
            section_trendmicro_visionone_internet_cves,
        ),
        params["finding_state"],
    )


check_plugin_trendmicro_visionone_cve_overview = CheckPlugin(
    name="trendmicro_visionone_cve_overview",
    service_name="TrendAI CVE Overview",
    sections=["trendmicro_visionone_posture", "trendmicro_visionone_internet_cves"],
    discovery_function=discover_cve_overview,
    check_function=check_cve_overview,
    check_default_parameters={
        "vulnerable_endpoint_rate": ("enabled", 20.0),
        "internet_facing_state": "warn",
        "internet_risk_levels": ["high", "medium", "low"],
        "finding_state": "warn",
    },
    check_ruleset_name="trendmicro_visionone_cve_overview",
)
