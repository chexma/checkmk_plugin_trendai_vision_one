#!/usr/bin/env python3
"""Workbench alerts (tenant and per piggyback host) and cases."""

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    Metric,
    Result,
    State,
    render,
)
from cmk_addons.plugins.trendmicro_visionone.lib.common import (
    discover_if_present,
    parse_json,
    severity_results,
)

SEVERITIES = ("critical", "high", "medium", "low")
PRIORITIES = ("P0", "P1", "P2", "P3")
DEFAULT_SEVERITY_STATES = {"critical": 2, "high": 1, "medium": 0, "low": 0}

agent_section_trendmicro_visionone_alerts = AgentSection(
    name="trendmicro_visionone_alerts", parse_function=parse_json
)
agent_section_trendmicro_visionone_host_alerts = AgentSection(
    name="trendmicro_visionone_host_alerts", parse_function=parse_json
)
agent_section_trendmicro_visionone_cases = AgentSection(
    name="trendmicro_visionone_cases", parse_function=parse_json
)


def _alert_lines(alerts: Sequence[Mapping[str, Any]]) -> str:
    lines = []
    for alert in alerts:
        created = render.datetime(alert["created"]) if alert.get("created") else "?"
        lines.append(
            f"{alert.get('id')} [{alert.get('severity')}, score {alert.get('score')}, "
            f"{alert.get('status')}] {alert.get('model')} ({created}) {alert.get('link') or ''}"
        )
    return "\n".join(lines)


# --- TrendAI Workbench Alerts (tenant) ---


def check_alerts(params: Mapping[str, Any], section: Mapping[str, Any]) -> CheckResult:
    counts = section.get("by_severity") or {}
    total = int(section.get("total") or 0)
    yield Result(
        state=State.OK,
        summary=f"Open alerts (last {section.get('lookback_days', '?')} days): {total}",
    )
    yield from severity_results(counts, params["severity_states"], SEVERITIES, "alerts")
    for severity in SEVERITIES:
        yield Metric(f"tmv1_alerts_{severity}", float(counts.get(severity, 0)))
    if section.get("newest"):
        yield Result(state=State.OK, notice="Newest alerts:\n" + _alert_lines(section["newest"]))


check_plugin_trendmicro_visionone_alerts = CheckPlugin(
    name="trendmicro_visionone_alerts",
    service_name="TrendAI Workbench Alerts",
    discovery_function=discover_if_present("tenant", "alerts"),
    check_function=check_alerts,
    check_default_parameters={"severity_states": DEFAULT_SEVERITY_STATES},
    check_ruleset_name="trendmicro_visionone_alerts",
)


# --- TrendAI Workbench Alerts (piggyback host) ---


def check_host_alerts(params: Mapping[str, Any], section: Mapping[str, Any]) -> CheckResult:
    if not section.get("available"):
        yield Result(state=State.UNKNOWN, summary="No alert data from Vision One")
        return
    alerts = section.get("alerts") or []
    counts = Counter(a.get("severity") or "unknown" for a in alerts)
    if alerts:
        yield Result(state=State.OK, summary=f"Open alerts: {len(alerts)}")
    yield from severity_results(counts, params["severity_states"], SEVERITIES, "alerts")
    for severity in SEVERITIES:
        yield Metric(f"tmv1_alerts_{severity}", float(counts.get(severity, 0)))
    if alerts:
        newest = sorted(alerts, key=lambda a: a.get("created") or 0.0, reverse=True)
        yield Result(state=State.OK, notice="Alerts:\n" + _alert_lines(newest))


check_plugin_trendmicro_visionone_host_alerts = CheckPlugin(
    name="trendmicro_visionone_host_alerts",
    service_name="TrendAI Workbench Alerts",
    discovery_function=discover_if_present("endpoint", "alerts"),
    check_function=check_host_alerts,
    check_default_parameters={"severity_states": DEFAULT_SEVERITY_STATES},
    check_ruleset_name="trendmicro_visionone_host_alerts",
)


# --- TrendAI Cases ---


def check_cases(params: Mapping[str, Any], section: Mapping[str, Any]) -> CheckResult:
    counts = section.get("by_priority") or {}
    yield Result(state=State.OK, summary=f"Open cases: {int(section.get('total') or 0)}")
    yield from severity_results(counts, params["priority_states"], PRIORITIES, "cases")
    for priority in PRIORITIES:
        yield Metric(f"tmv1_cases_{priority.lower()}", float(counts.get(priority, 0)))
    lines = [
        f"{c.get('id')} [{c.get('priority')}, {c.get('status')}] {c.get('name')} "
        f"{c.get('link') or ''}"
        for c in section.get("newest") or []
    ]
    if lines:
        yield Result(state=State.OK, notice="Newest cases:\n" + "\n".join(lines))


check_plugin_trendmicro_visionone_cases = CheckPlugin(
    name="trendmicro_visionone_cases",
    service_name="TrendAI Cases",
    discovery_function=discover_if_present("tenant", "cases"),
    check_function=check_cases,
    check_default_parameters={"priority_states": {"P0": 2, "P1": 1, "P2": 0, "P3": 0}},
    check_ruleset_name="trendmicro_visionone_cases",
)
