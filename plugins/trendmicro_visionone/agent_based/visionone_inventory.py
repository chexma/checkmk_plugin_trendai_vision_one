#!/usr/bin/env python3
"""TrendAI Sandbox Quota, Cloud Account <provider> <name>, K8s Cluster <name>."""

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
from cmk_addons.plugins.trendmicro_visionone.lib.common import parse_json, service_labels, to_state


def parse_cloud_accounts(string_table) -> Mapping[str, Mapping[str, Any]] | None:
    data = parse_json(string_table)
    if data is None:
        return None
    return {f"{acc.get('provider')} {acc.get('name')}": acc for acc in data.get("accounts") or []}


def parse_k8s(string_table) -> Mapping[str, Mapping[str, Any]] | None:
    data = parse_json(string_table)
    if data is None:
        return None
    return {str(c.get("name") or c.get("id")): c for c in data}


agent_section_trendmicro_visionone_sandbox = AgentSection(
    name="trendmicro_visionone_sandbox", parse_function=parse_json
)
agent_section_trendmicro_visionone_cloud_accounts = AgentSection(
    name="trendmicro_visionone_cloud_accounts", parse_function=parse_cloud_accounts
)
agent_section_trendmicro_visionone_k8s_clusters = AgentSection(
    name="trendmicro_visionone_k8s_clusters", parse_function=parse_k8s
)


# --- TrendAI Sandbox Quota ---


def discover_sandbox(section: Mapping[str, Any]) -> DiscoveryResult:
    if section:
        yield Service(labels=service_labels("tenant", "sandbox"))


def check_sandbox(params: Mapping[str, Any], section: Mapping[str, Any]) -> CheckResult:
    reserve = int(section.get("reserve") or 0)
    remaining = int(section.get("remaining") or 0)
    used = int(section.get("used") or 0)
    yield Metric("tmv1_sandbox_remaining", float(remaining))
    yield Metric("tmv1_sandbox_used", float(used))
    if reserve <= 0:
        yield Result(state=State.OK, summary="No daily submission quota")
        return
    yield from check_levels(
        100.0 * remaining / reserve,
        levels_lower=params["remaining_levels"],
        metric_name="tmv1_sandbox_remaining_percent",
        label="Remaining today",
        render_func=lambda v: f"{remaining} of {reserve} ({render.percent(v)})",
        boundaries=(0.0, 100.0),
    )
    yield Result(state=State.OK, notice=f"Analyzed submissions: {used}")
    yield Result(state=State.OK, notice=f"Not analyzed (exempt): {section.get('exempt', 0)}")


check_plugin_trendmicro_visionone_sandbox = CheckPlugin(
    name="trendmicro_visionone_sandbox",
    service_name="TrendAI Sandbox Quota",
    discovery_function=discover_sandbox,
    check_function=check_sandbox,
    check_default_parameters={"remaining_levels": ("fixed", (20.0, 10.0))},
    check_ruleset_name="trendmicro_visionone_sandbox",
)


# --- TrendAI Cloud Account ---


def discover_cloud_accounts(section: Mapping[str, Any]) -> DiscoveryResult:
    for item in section:
        yield Service(item=item, labels=service_labels("tenant", "cloud_accounts"))


def discover_k8s_clusters(section: Mapping[str, Any]) -> DiscoveryResult:
    for item in section:
        yield Service(item=item, labels=service_labels("tenant", "k8s"))


def check_cloud_account(item: str, params: Mapping[str, Any], section: Mapping) -> CheckResult:
    if (acc := section.get(item)) is None:
        return
    state_name = acc.get("state") or "unknown"
    yield Result(
        state=to_state(params["state_map"].get(state_name, 3)), summary=f"State: {state_name}"
    )
    if acc.get("last_synced"):
        yield Result(state=State.OK, notice=f"Last synced: {render.datetime(acc['last_synced'])}")
    if acc.get("id"):
        yield Result(state=State.OK, notice=f"ID: {acc['id']}")


check_plugin_trendmicro_visionone_cloud_accounts = CheckPlugin(
    name="trendmicro_visionone_cloud_accounts",
    service_name="TrendAI Cloud Account %s",
    discovery_function=discover_cloud_accounts,
    check_function=check_cloud_account,
    check_default_parameters={"state_map": {"managed": 0, "outdated": 1, "failed": 2}},
    check_ruleset_name="trendmicro_visionone_cloud_accounts",
)


# --- TrendAI K8s Cluster ---

FEATURES = (
    ("runtime", "Runtime security"),
    ("vulnerability_scan", "Vulnerability scanning"),
    ("malware_scan", "Malware scanning"),
    ("secret_scan", "Secret scanning"),
    ("fim", "File integrity monitoring"),
)


def check_k8s(item: str, params: Mapping[str, Any], section: Mapping) -> CheckResult:
    if (cluster := section.get(item)) is None:
        return
    status = cluster.get("status") or "UNKNOWN"
    yield Result(
        state=to_state(params["state_map"].get(status, 3)), summary=f"Protection status: {status}"
    )
    enabled = [label for key, label in FEATURES if (cluster.get("features") or {}).get(key)]
    yield Result(state=State.OK, notice="Enabled features: " + (", ".join(enabled) or "none"))
    for label, value in (
        ("Cluster name", cluster.get("cluster_name")),
        ("Orchestrator", cluster.get("orchestrator")),
        ("Application version", cluster.get("version")),
    ):
        if value:
            yield Result(state=State.OK, notice=f"{label}: {value}")


check_plugin_trendmicro_visionone_k8s_clusters = CheckPlugin(
    name="trendmicro_visionone_k8s_clusters",
    service_name="TrendAI K8s Cluster %s",
    discovery_function=discover_k8s_clusters,
    check_function=check_k8s,
    check_default_parameters={
        "state_map": {"HEALTHY": 0, "WARNING": 1, "UNHEALTHY": 2, "UNKNOWN": 3}
    },
    check_ruleset_name="trendmicro_visionone_k8s_clusters",
)
