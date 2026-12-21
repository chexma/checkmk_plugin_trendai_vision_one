#!/usr/bin/env python3
"""TrendAI API: connectivity and state of every data area of the special agent."""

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
    render,
)
from cmk_addons.plugins.trendmicro_visionone.lib.common import (
    parse_json,
    service_labels,
    tenant_host_labels,
    to_state,
)

agent_section_trendmicro_visionone_agent = AgentSection(
    host_label_function=tenant_host_labels,
    name="trendmicro_visionone_agent",
    parse_function=parse_json,
)
agent_section_trendmicro_visionone_health = AgentSection(
    name="trendmicro_visionone_health", parse_function=parse_json
)

AREA_TITLES = {
    "health": "Health",
    "endpoints": "Endpoints",
    "alerts": "Workbench alerts",
    "cases": "Cases",
    "risk": "Risk scores",
    "cves": "CVEs",
    "posture": "Security posture",
    "sandbox": "Sandbox",
    "api_keys": "API keys",
    "cloud_accounts": "Cloud accounts",
    "k8s": "Kubernetes clusters",
}


def discover_api(
    section_trendmicro_visionone_agent: Mapping[str, Any] | None,
    section_trendmicro_visionone_health: Mapping[str, Any] | None,
) -> DiscoveryResult:
    if section_trendmicro_visionone_agent or section_trendmicro_visionone_health:
        yield Service(labels=service_labels("tenant", "api"))


def _area_results(area: str, info: Mapping[str, Any], params: Mapping[str, Any]) -> CheckResult:
    title = AREA_TITLES.get(area, area)
    status = info.get("status")
    age = info.get("age")
    interval = info.get("interval") or 0
    if status == "not_available":
        yield Result(
            state=to_state(params["not_available_state"]),
            notice=f"{title}: not available for this API key (license or role)"
            + (f" - {info['error']}" if info.get("error") else ""),
        )
        return
    if status == "error":
        cache = (
            f", using cached data from {render.timespan(age)} ago"
            if age is not None
            else ", no cached data"
        )
        yield Result(
            state=to_state(params["error_state"]),
            summary=f"{title}: {info.get('error') or 'error'}{cache}",
        )
    else:
        source = "cache" if status == "cached" else "API"
        count = f", {info['items']} items" if info.get("items") is not None else ""
        yield Result(state=State.OK, notice=f"{title}: OK ({source}{count})")
    if age is not None and area != "health":
        limit = max(interval, 60) * float(params["stale_factor"])
        if age > limit:
            yield Result(
                state=to_state(params["stale_state"]),
                summary=f"{title}: data is {render.timespan(age)} old "
                f"(more than {params['stale_factor']:g}x the cache interval)",
            )


def check_api(
    params: Mapping[str, Any],
    section_trendmicro_visionone_agent: Mapping[str, Any] | None,
    section_trendmicro_visionone_health: Mapping[str, Any] | None,
) -> CheckResult:
    health = section_trendmicro_visionone_health or {}
    if health.get("status") == "available":
        yield Result(state=State.OK, summary="API available")
    else:
        detail = health.get("error") or health.get("status") or "no response"
        yield Result(state=State.CRIT, summary=f"API not available: {detail}")

    agent = section_trendmicro_visionone_agent or {}
    areas: Mapping[str, Mapping[str, Any]] = agent.get("areas") or {}
    counts = {"ok": 0, "cached": 0, "error": 0, "not_available": 0}
    for area, info in areas.items():
        counts[info.get("status", "error")] = counts.get(info.get("status", "error"), 0) + 1
        if area != "health":
            yield from _area_results(area, info, params)
    if areas:
        yield Result(
            state=State.OK,
            summary=f"Areas: {counts['ok'] + counts['cached']} OK, {counts['error']} failed, "
            f"{counts['not_available']} not available",
        )
    if "requests" in agent:
        yield Metric("tmv1_api_requests", float(agent["requests"]))
    if agent.get("duplicates"):
        yield Result(
            state=State.OK,
            notice=f"Duplicate endpoint names (newest contact kept): {agent['duplicates']}",
        )
    for key, text in (
        ("unmatched_alert_hosts", "Alert hosts without matching endpoint"),
        ("unmatched_risk_devices", "Risk devices without matching endpoint (or of another type)"),
        ("unmatched_cve_devices", "CVE devices without matching endpoint (or of another type)"),
    ):
        if agent.get(key):
            yield Result(state=State.OK, notice=f"{text}: {agent[key]}")
    if agent.get("endpoint_types"):
        yield Result(state=State.OK, notice=f"Endpoint types: {', '.join(agent['endpoint_types'])}")
    if agent.get("endpoint_groups"):
        yield Result(
            state=State.OK, notice=f"Endpoint groups: {', '.join(agent['endpoint_groups'])}"
        )
    if "piggyback_hosts" in agent:
        yield Result(state=State.OK, notice=f"Piggyback hosts: {agent['piggyback_hosts']}")


check_plugin_trendmicro_visionone_api = CheckPlugin(
    name="trendmicro_visionone_api",
    service_name="TrendAI API",
    sections=["trendmicro_visionone_agent", "trendmicro_visionone_health"],
    discovery_function=discover_api,
    check_function=check_api,
    check_default_parameters={
        "error_state": 1,
        "not_available_state": 0,
        "stale_factor": 3.0,
        "stale_state": 1,
    },
    check_ruleset_name="trendmicro_visionone_api",
)
