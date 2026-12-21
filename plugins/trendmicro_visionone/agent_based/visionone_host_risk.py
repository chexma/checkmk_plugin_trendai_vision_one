#!/usr/bin/env python3
"""TrendAI Risk Score and TrendAI Vulnerabilities (piggyback hosts, CREM data).

TrendAI Vulnerabilities reports to the security team: every finding gets the state of the rule
parameter "State of a finding" (WARN by default, CRIT only if a rule says so).
"""

from collections.abc import Iterable, Mapping
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    Metric,
    Result,
    State,
    check_levels,
    render,
)
from cmk_addons.plugins.trendmicro_visionone.lib.common import (
    age_of,
    apply_finding_state,
    discover_if_present,
    optional_value,
    parse_json,
)

agent_section_trendmicro_visionone_host_risk = AgentSection(
    name="trendmicro_visionone_host_risk", parse_function=parse_json
)
agent_section_trendmicro_visionone_host_cves = AgentSection(
    name="trendmicro_visionone_host_cves", parse_function=parse_json
)


# --- TrendAI Risk Score ---


def check_risk(params: Mapping[str, Any], section: Mapping[str, Any]) -> CheckResult:
    if not section.get("available"):
        yield Result(state=State.UNKNOWN, summary="No risk data from Vision One")
        return
    device = section.get("device")
    if not device and not section.get("managed", True):
        yield Result(state=State.OK, summary="No risk data (no agent or sensor installed)")
        return
    if not device or device.get("score") is None:
        yield Result(state=State.OK, summary="No elevated risk reported")
        yield Metric("tmv1_risk_score", 0.0, boundaries=(0.0, 100.0))
        return
    yield from check_levels(
        float(device["score"]),
        levels_upper=params["risk_score_levels"],
        metric_name="tmv1_risk_score",
        label="Risk score",
        render_func=lambda v: f"{v:.0f}",
        boundaries=(0.0, 100.0),
    )


check_plugin_trendmicro_visionone_host_risk = CheckPlugin(
    name="trendmicro_visionone_host_risk",
    service_name="TrendAI Risk Score",
    discovery_function=discover_if_present("endpoint", "risk"),
    check_function=check_risk,
    check_default_parameters={"risk_score_levels": ("fixed", (50.0, 70.0))},
    check_ruleset_name="trendmicro_visionone_risk_score",
)


# --- TrendAI Vulnerabilities ---

STATUS_NAMES = {"in_progress": "inProgress"}


def _merge(by_status: Mapping[str, Mapping[str, Any]], statuses: Iterable[str]) -> dict:
    total: dict[str, Any] = {
        "count": 0,
        "risk_high": 0,
        "risk_medium": 0,
        "risk_low": 0,
        "exploit_high": 0,
        "exploited": 0,
        "cvss_max": 0.0,
        "oldest_high": None,
    }
    for status in statuses:
        agg = by_status.get(status)
        if not agg:
            continue
        for key in ("count", "risk_high", "risk_medium", "risk_low", "exploit_high", "exploited"):
            total[key] += int(agg.get(key) or 0)
        total["cvss_max"] = max(total["cvss_max"], float(agg.get("cvss_max") or 0.0))
        if (oldest := agg.get("oldest_high")) is not None:
            total["oldest_high"] = (
                oldest if total["oldest_high"] is None else min(total["oldest_high"], oldest)
            )
    return total


def _vulnerabilities(params: Mapping[str, Any], section: Mapping[str, Any]) -> CheckResult:
    if not section.get("available"):
        yield Result(state=State.UNKNOWN, summary="No CVE data from Vision One")
        return
    if not section.get("device") and not section.get("managed", True):
        yield Result(state=State.OK, summary="No CVE data (no agent or sensor installed)")
        return
    statuses = [STATUS_NAMES.get(s, s) for s in params["mitigation_statuses"]]
    device = section.get("device") or {}
    agg = _merge(device.get("by_status") or {}, statuses)

    yield Result(state=State.OK, summary=f"CVEs: {agg['count']}")
    yield Result(
        state=State.OK,
        summary=f"risk high/medium/low: {agg['risk_high']}/{agg['risk_medium']}/{agg['risk_low']}",
    )
    for key in ("risk_high", "risk_medium", "risk_low"):
        yield Metric(f"tmv1_cves_{key.split('_')[1]}", float(agg[key]))
    yield Metric("tmv1_cves_exploit_high", float(agg["exploit_high"]))
    yield Metric("tmv1_cves_exploited", float(agg["exploited"]))
    yield Metric("tmv1_cves_max_cvss", float(agg["cvss_max"]), boundaries=(0.0, 10.0))

    if params.get("warn_on_high_risk") and agg["risk_high"]:
        yield Result(state=State.WARN, summary=f"{agg['risk_high']} with high event risk")
    if agg["exploit_high"]:
        yield Result(
            state=State.WARN if params.get("warn_on_exploit_high") else State.OK,
            summary=f"{agg['exploit_high']} with high global exploit activity",
        )
    if params.get("warn_on_exploited") and agg["exploited"]:
        yield Result(state=State.WARN, summary=f"{agg['exploited']} with exploit attempts")
    if (threshold := optional_value(params.get("cvss_threshold"))) is not None and agg[
        "cvss_max"
    ] >= threshold:
        yield Result(
            state=State.WARN,
            summary=f"max. CVSS {agg['cvss_max']:.1f} (warn at {threshold:.1f})",
        )
    elif agg["count"]:
        yield Result(state=State.OK, summary=f"max. CVSS {agg['cvss_max']:.1f}")
    if (max_age := optional_value(params.get("oldest_high_age"))) is not None and (
        age := age_of(agg["oldest_high"])
    ) is not None:
        yield Result(
            state=State.WARN if age >= max_age else State.OK,
            summary=f"oldest high-risk CVE first seen {render.timespan(age)} ago"
            + (f" (warn at {render.timespan(max_age)})" if age >= max_age else ""),
        )

    top = [c for c in device.get("top") or [] if c.get("status") in statuses]
    top.sort(key=lambda c: c.get("cvss") or 0.0, reverse=True)
    lines = []
    for cve in top[:10]:
        components = ", ".join(cve.get("components") or []) or cve.get("component_type") or ""
        patch = ", virtual patch available" if cve.get("virtual_patch") else ""
        lines.append(
            f"{cve.get('id')}: CVSS {cve.get('cvss')}, risk {cve.get('risk')}, exploit activity "
            f"{cve.get('exploit')}, {components}{patch}"
        )
    if lines:
        yield Result(state=State.OK, notice="Top CVEs (by CVSS):\n" + "\n".join(lines))
    if device.get("last_scanned"):
        yield Result(
            state=State.OK, notice=f"Last scanned: {render.datetime(device['last_scanned'])}"
        )


def check_vulnerabilities(params: Mapping[str, Any], section: Mapping[str, Any]) -> CheckResult:
    yield from apply_finding_state(_vulnerabilities(params, section), params["finding_state"])


check_plugin_trendmicro_visionone_host_cves = CheckPlugin(
    name="trendmicro_visionone_host_cves",
    service_name="TrendAI Vulnerabilities",
    discovery_function=discover_if_present("endpoint", "cves"),
    check_function=check_vulnerabilities,
    check_default_parameters={
        "mitigation_statuses": ["new", "in_progress"],
        "warn_on_high_risk": True,
        "warn_on_exploit_high": False,
        "warn_on_exploited": True,
        "cvss_threshold": ("disabled", None),
        "oldest_high_age": ("disabled", None),
        "finding_state": "warn",
    },
    check_ruleset_name="trendmicro_visionone_vulnerabilities",
)
