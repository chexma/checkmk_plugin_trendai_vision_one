#!/usr/bin/env python3
"""TrendAI Endpoints (tenant summary), TrendAI Agent and TrendAI EDR Sensor (piggyback)."""

import time
from collections.abc import Mapping, MutableMapping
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
    get_value_store,
    render,
)
from cmk_addons.plugins.trendmicro_visionone.lib.common import (
    age_of,
    endpoint_host_labels,
    optional_value,
    parse_json,
    service_labels,
    to_state,
    warn_only,
)

agent_section_trendmicro_visionone_endpoints_summary = AgentSection(
    name="trendmicro_visionone_endpoints_summary", parse_function=parse_json
)
agent_section_trendmicro_visionone_endpoint = AgentSection(
    host_label_function=endpoint_host_labels,
    name="trendmicro_visionone_endpoint",
    parse_function=parse_json,
)


def discover_endpoints(section: Mapping[str, Any]) -> DiscoveryResult:
    if section:
        yield Service(labels=service_labels("tenant", "endpoints"))


def discover_agent(section: Mapping[str, Any]) -> DiscoveryResult:
    if section:
        yield Service(labels=service_labels("endpoint", "agent"))


# --- TrendAI Endpoints ---


DEFAULT_COMPONENT_GRACE = 86400.0


def outdated_since(
    store: MutableMapping[str, Any], guids: list[str], now: float
) -> dict[str, float]:
    """Remember since when each endpoint has outdated components (the API reports only the
    current state). Endpoints that are up to date again are forgotten."""
    known = store.get("outdated_components_since") or {}
    since = {guid: float(known.get(guid, now)) for guid in guids}
    store["outdated_components_since"] = since
    return since


def _outdated_counts(
    params: Mapping[str, Any], section: Mapping[str, Any], store: MutableMapping[str, Any]
) -> tuple[int, int, int]:
    """(outdated endpoints, endpoints with outdated components, components outdated but still
    within the grace period). Without GUID lists (older agent output) no grace period."""
    guids = section.get("outdated_component_guids")
    if guids is None:
        return int(section.get("outdated") or 0), int(section.get("outdated_components") or 0), 0
    now = time.time()
    grace = float(params.get("outdated_component_grace", DEFAULT_COMPONENT_GRACE))
    since = outdated_since(store, list(guids), now)
    counted = {guid for guid, start in since.items() if now - start >= grace}
    outdated = counted | set(section.get("outdated_agent_guids") or [])
    return len(outdated), len(counted), len(since) - len(counted)


def check_endpoints_summary(params: Mapping[str, Any], section: Mapping[str, Any]) -> CheckResult:
    yield from _check_endpoints_summary(params, section, get_value_store())


def _check_endpoints_summary(
    params: Mapping[str, Any], section: Mapping[str, Any], store: MutableMapping[str, Any]
) -> CheckResult:
    total = int(section.get("total") or 0)
    managed = int(section.get("managed") or 0)
    yield Result(state=State.OK, summary=f"Endpoints: {total} ({managed} with agent or sensor)")
    yield Metric("tmv1_endpoints_total", float(total))
    yield Metric("tmv1_endpoints_managed", float(managed))

    types = params.get("disconnected_types") or []
    by_type: Mapping[str, Mapping[str, int]] = section.get("by_type") or {}
    if types:
        base = sum(by_type.get(t, {}).get("managed", 0) for t in types)
        disconnected = sum(by_type.get(t, {}).get("disconnected", 0) for t in types)
        scope = f" ({', '.join(types)})"
    else:
        base, disconnected, scope = managed, int(section.get("disconnected") or 0), ""
    yield Metric("tmv1_endpoints_disconnected", float(section.get("disconnected") or 0))
    if base:
        yield from check_levels(
            100.0 * disconnected / base,
            levels_upper=params["disconnected_levels"],
            label=f"Disconnected{scope} ({disconnected} of {base})",
            render_func=render.percent,
            metric_name="tmv1_endpoints_disconnected_percent",
            boundaries=(0.0, 100.0),
        )
    outdated, outdated_components, in_grace = _outdated_counts(params, section, store)
    yield Metric("tmv1_endpoints_outdated", float(outdated))
    if managed:
        yield warn_only(
            100.0 * outdated / managed,
            optional_value(params.get("outdated_warn")),
            f"Outdated agent or components ({outdated} of {managed})",
            render.percent,
        )
    isolated = int(section.get("isolated") or 0)
    yield Metric("tmv1_endpoints_isolated", float(isolated))
    if isolated:
        yield Result(state=State.OK, summary=f"Isolated: {isolated}")
    for key in ("epp_off", "edr_disconnected", "edr_disabled", "no_agent"):
        yield Metric(f"tmv1_endpoints_{key}", float(section.get(key) or 0))
    for key, label in (
        ("epp_off", "Endpoint protection agents off"),
        ("edr_disconnected", "EDR sensors disconnected"),
        ("edr_disabled", "EDR sensors disabled"),
        ("outdated_agent", "Agent version outdated/failed/unsupported"),
        ("update_recommended", "Agent update recommended"),
        ("no_agent", "Endpoints without agent or sensor"),
        ("duplicates", "Duplicate endpoint names"),
    ):
        yield Result(state=State.OK, notice=f"{label}: {section.get(key, 0)}")
    yield Result(state=State.OK, notice=f"Outdated components: {outdated_components}")
    if in_grace:
        yield Result(
            state=State.OK,
            notice=f"Outdated components within the grace period (not counted): {in_grace}",
        )
    for type_name, counts in sorted(by_type.items()):
        yield Result(
            state=State.OK,
            notice=f"{type_name}: {counts.get('total', 0)} total, "
            f"{counts.get('managed', 0)} managed, {counts.get('disconnected', 0)} disconnected",
        )
    yield from _risk_distribution(section.get("risk"))


RISK_BAND_TEXT = (
    ("high", "risk score 70 or more"),
    ("medium", "50 to 69"),
    ("low", "1 to 49"),
    ("none", "0"),
)


def _risk_distribution(risk: Mapping[str, Any] | None) -> CheckResult:
    """Endpoints per risk band (informational; the scores are rated by TrendAI Risk Score)."""
    if not risk or not risk.get("count"):
        return
    for band, _text in RISK_BAND_TEXT:
        yield Metric(f"tmv1_endpoints_risk_{band}", float(risk.get(band) or 0))
    bands = ", ".join(f"{text}: {risk.get(band) or 0}" for band, text in RISK_BAND_TEXT)
    yield Result(state=State.OK, notice=f"Endpoints by {bands}")
    if (mean := risk.get("mean")) is not None:
        yield Metric("tmv1_endpoints_risk_mean", float(mean))
        yield Result(
            state=State.OK,
            notice=f"Mean risk score of {risk['count']} endpoints: {float(mean):.1f}",
        )


check_plugin_trendmicro_visionone_endpoints = CheckPlugin(
    name="trendmicro_visionone_endpoints",
    service_name="TrendAI Endpoints",
    sections=["trendmicro_visionone_endpoints_summary"],
    discovery_function=discover_endpoints,
    check_function=check_endpoints_summary,
    check_default_parameters={
        "disconnected_levels": ("fixed", (5.0, 10.0)),
        "outdated_warn": ("enabled", 10.0),
        "outdated_component_grace": DEFAULT_COMPONENT_GRACE,
        "disconnected_types": [],
    },
    check_ruleset_name="trendmicro_visionone_endpoints",
)


# --- TrendAI Agent (piggyback) ---

VERSION_STATUS_TEXT = {
    "latestVersion": "latest version",
    "controlledLatestVersion": "latest version allowed by policy",
    "updateRecommended": "update recommended",
    "updateFailed": "update failed",
    "agentEndOfLife": "agent end of life",
    "osVersionNotSupported": "OS version not supported",
    "osNotSupported": "OS not supported",
    "unknownVersions": "unknown",
}


def _age_levels(
    epoch: float | None, levels: Any, label: str, metric: str | None = None
) -> CheckResult:
    if (age := age_of(epoch)) is None:
        yield Result(state=State.OK, notice=f"{label}: never")
        return
    yield from check_levels(
        age, levels_upper=levels, metric_name=metric, label=label, render_func=render.timespan
    )


def _epp_installed(epp: Mapping[str, Any] | None) -> bool:
    """Vision One also lists an empty agent record (status unknown, never connected, no
    version) for endpoints that only have an EDR sensor."""
    if not epp:
        return False
    status = epp.get("status") or "unknown"
    return status != "unknown" or bool(epp.get("last_connected") or epp.get("version"))


def _component_results(
    params: Mapping[str, Any], epp: Mapping[str, Any] | None, edr: Mapping[str, Any] | None
) -> CheckResult:
    """Required components (rule "TrendAI agent (endpoint)"): EDR sensor, Advanced Risk
    Telemetry and product of the endpoint protection agent. The agent itself is handled by
    check_agent."""
    required = set(params["required_components"])
    state = to_state(params["missing_component_state"])
    if "edr" in required and not edr:
        yield Result(state=state, summary="No EDR sensor")
    if "art" in required and edr and edr.get("art_status") != "enabled":
        yield Result(state=state, summary="Advanced Risk Telemetry not enabled")
    product = (params.get("required_product") or "").strip()
    if product and epp:
        products = epp.get("products") or []
        if product.lower() not in (p.lower() for p in products):
            yield Result(
                state=state,
                summary=f"Product {product!r} not installed ({', '.join(products) or 'none'})",
            )


def check_agent(params: Mapping[str, Any], section: Mapping[str, Any]) -> CheckResult:
    yield from _check_agent(params, section, get_value_store())


def _outdated_components(
    params: Mapping[str, Any], outdated: bool, store: MutableMapping[str, Any]
) -> CheckResult:
    """Outdated components count only after the grace period: Trend Micro rolls out new
    components (patterns) regularly and most endpoints update within an hour."""
    if not outdated:
        store.pop("components_outdated_since", None)
        return
    now = time.time()
    since = float(store.setdefault("components_outdated_since", now))
    grace = float(params.get("outdated_component_grace", DEFAULT_COMPONENT_GRACE))
    age = now - since
    if age >= grace:
        yield Result(
            state=to_state(params["outdated_component_state"]),
            summary=f"Components outdated for {render.timespan(age)}",
        )
    else:
        yield Result(
            state=State.OK,
            notice=f"Components outdated for {render.timespan(age)} "
            f"(grace period {render.timespan(grace)})",
        )


def _check_agent(
    params: Mapping[str, Any], section: Mapping[str, Any], store: MutableMapping[str, Any]
) -> CheckResult:
    epp = section.get("epp")
    edr = section.get("edr")
    if not edr and not _epp_installed(epp):
        yield Result(
            state=to_state(params["no_agent_state"]), summary="No agent or sensor installed"
        )
    elif not _epp_installed(epp):
        required = "epp" in params["required_components"]
        yield Result(
            state=to_state(params["missing_component_state"]) if required else State.OK,
            summary="No endpoint protection agent (EDR sensor only)",
        )
        yield from _component_results(params, None, edr)
    else:
        yield from _component_results(params, epp, edr)
        status = epp.get("status") or "unknown"
        state = to_state(params["epp_off_state"]) if status == "off" else State.OK
        yield Result(state=state, summary=f"Agent status: {status}")
        yield from _age_levels(
            epp.get("last_connected"),
            params["last_connected_levels"],
            "Last connected",
            "tmv1_last_connected_age",
        )
        yield from _age_levels(
            epp.get("last_scanned"),
            params["last_scanned_levels"],
            "Last scan",
            "tmv1_last_scan_age",
        )
        yield from _outdated_components(
            params, epp.get("component_version") == "outdatedVersion", store
        )

    version_status = section.get("agent_version_status")
    if version_status:
        states = params["version_status_states"]
        state = to_state(states.get(version_status, 0))
        if version_status == "osNotSupported":
            state = to_state(states.get("osVersionNotSupported", 1))
        text = VERSION_STATUS_TEXT.get(version_status, version_status)
        if state == State.OK:
            yield Result(state=State.OK, notice=f"Version status: {text}")
        else:
            yield Result(state=state, summary=f"Version: {text}")

    if section.get("isolation") == "on":
        yield Result(state=to_state(params["isolation_state"]), summary="Endpoint is isolated")

    details = [
        ("Agent version", section.get("agent_version")),
        ("Product version", (epp or {}).get("version")),
        ("Policy", (epp or {}).get("policy")),
        ("Endpoint group", (epp or {}).get("group")),
        ("Products", ", ".join((epp or {}).get("products") or [])),
        ("Licenses", ", ".join(section.get("licenses") or [])),
        ("OS", " ".join(str(p) for p in (section.get("os_name"), section.get("os_version")) if p)),
        ("Type", section.get("type")),
        ("IP addresses", ", ".join(section.get("ips") or [])),
        ("Agent GUID", section.get("guid")),
    ]
    for label, value in details:
        if value:
            yield Result(state=State.OK, notice=f"{label}: {value}")


check_plugin_trendmicro_visionone_agent = CheckPlugin(
    name="trendmicro_visionone_agent",
    service_name="TrendAI Agent",
    sections=["trendmicro_visionone_endpoint"],
    discovery_function=discover_agent,
    check_function=check_agent,
    check_default_parameters={
        "epp_off_state": 2,
        "last_connected_levels": ("fixed", (86400.0, 3 * 86400.0)),
        "last_scanned_levels": ("fixed", (7 * 86400.0, 14 * 86400.0)),
        "version_status_states": {
            "updateFailed": 1,
            "agentEndOfLife": 1,
            "osVersionNotSupported": 1,
            "updateRecommended": 0,
            "unknownVersions": 0,
        },
        "outdated_component_state": 1,
        "outdated_component_grace": DEFAULT_COMPONENT_GRACE,
        "isolation_state": 2,
        "no_agent_state": 1,
        "required_components": ["epp", "edr"],
        "missing_component_state": 1,
    },
    check_ruleset_name="trendmicro_visionone_agent",
)


# --- TrendAI EDR Sensor (piggyback) ---


def discover_edr(section: Mapping[str, Any]) -> DiscoveryResult:
    if section and section.get("edr"):
        yield Service(labels=service_labels("endpoint", "edr"))


def check_edr(params: Mapping[str, Any], section: Mapping[str, Any]) -> CheckResult:
    if not (edr := section.get("edr")):
        yield Result(state=State.UNKNOWN, summary="EDR sensor no longer reported")
        return
    connectivity = edr.get("connectivity") or "unknown"
    state = to_state(params["disconnected_state"]) if connectivity == "disconnected" else State.OK
    yield Result(state=state, summary=f"Connectivity: {connectivity}")
    status = edr.get("status") or "unknown"
    if status == "disabled":
        yield Result(state=to_state(params["disabled_state"]), summary="Status: disabled")
    elif status in ("enabling", "disabling"):
        yield Result(state=State.OK, summary=f"Status: {status}")
    else:
        yield Result(state=State.OK, notice=f"Status: {status}")
    yield from _age_levels(
        edr.get("last_connected"),
        params["last_connected_levels"],
        "Last connected",
        "tmv1_sensor_last_connected_age",
    )
    for label, value in (
        ("Sensor version", edr.get("version")),
        ("Endpoint group", edr.get("group")),
        ("Advanced risk telemetry", edr.get("art_status")),
    ):
        if value:
            yield Result(state=State.OK, notice=f"{label}: {value}")


check_plugin_trendmicro_visionone_edr_sensor = CheckPlugin(
    name="trendmicro_visionone_edr_sensor",
    service_name="TrendAI EDR Sensor",
    sections=["trendmicro_visionone_endpoint"],
    discovery_function=discover_edr,
    check_function=check_edr,
    check_default_parameters={
        "disconnected_state": 1,
        "disabled_state": 1,
        "last_connected_levels": ("fixed", (86400.0, 3 * 86400.0)),
    },
    check_ruleset_name="trendmicro_visionone_edr_sensor",
)
