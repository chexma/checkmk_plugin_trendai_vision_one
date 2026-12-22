#!/usr/bin/env python3
"""TrendAI Risk Score and TrendAI Vulnerabilities (piggyback hosts, CREM data).

TrendAI Vulnerabilities reports to the security team: WARN and CRIT by the number of high-risk
CVEs (default 10 and 25); the other conditions are WARN, CRIT only if a rule says so.
"""

from collections.abc import Collection, Iterable, Mapping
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
    discover_if_present,
    optional_value,
    parse_json,
)
from cmk_addons.plugins.trendmicro_visionone.lib.vulnerability_params import (
    RISK_LEVELS,
    migrate_vulnerability_params,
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
        yield Result(state=State.OK, summary="No risk score reported")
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
    check_default_parameters={"risk_score_levels": ("fixed", (70.0, 80.0))},
    check_ruleset_name="trendmicro_visionone_risk_score",
)


# --- TrendAI Vulnerabilities ---

STATUS_NAMES = {"in_progress": "inProgress"}
VULNERABILITY_DEFAULTS = {
    "mitigation_statuses": ["new", "in_progress"],
    "high_count": {"warn": 10, "crit": 25},
    "medium_count": {},
    "low_count": {},
    "warn_on_exploit_high": False,
    "warn_on_exploited": True,
    "cvss_threshold": ("disabled", None),
    "oldest_high_age": ("disabled", None),
    "condition_levels": ["high", "medium", "low"],
    "condition_state": "warn",
}


def _current_params(params: Mapping[str, Any]) -> Mapping[str, Any]:
    """Rules saved before 2.5.6 reach the check unconverted until they are saved again. The
    defaults are already merged in, so take them out before the conversion."""
    from_rules = {k: v for k, v in params.items() if v != VULNERABILITY_DEFAULTS.get(k)}
    return VULNERABILITY_DEFAULTS | migrate_vulnerability_params(from_rules)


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


def _rated(
    by_status: Mapping[str, Mapping[str, Any]],
    statuses: Iterable[str],
    levels: Collection[str],
    total: Mapping[str, Any],
) -> Mapping[str, Any]:
    """Exploit attempts, exploit activity and CVSS of the CVEs with the given risk levels."""
    if set(levels) >= set(RISK_LEVELS):
        return total  # also CVEs without a risk level
    rated: dict[str, Any] = {"exploit_high": 0, "exploited": 0, "cvss_max": 0.0}
    for status in statuses:
        if not (agg := by_status.get(status)):
            continue
        by_risk = agg.get("by_risk")
        # cached data of an older agent version is not split by risk level: count everything
        parts = [agg] if by_risk is None else [by_risk[lv] for lv in levels if lv in by_risk]
        for part in parts:
            rated["exploit_high"] += int(part.get("exploit_high") or 0)
            rated["exploited"] += int(part.get("exploited") or 0)
            rated["cvss_max"] = max(rated["cvss_max"], float(part.get("cvss_max") or 0.0))
    return rated


def _check_count(level: str, count: int, levels: Mapping[str, int]) -> CheckResult:
    """Number of CVEs of one risk level; warn and crit are both optional."""
    warn, crit = levels.get("warn"), levels.get("crit")
    yield Metric(f"tmv1_cves_{level}", float(count), levels=(warn, crit))
    if crit is not None and count >= crit:
        state = State.CRIT
    elif warn is not None and count >= warn:
        state = State.WARN
    else:
        return
    limits = [(n, v) for n, v in (("warn", warn), ("crit", crit)) if v is not None]
    names, values = "/".join(n for n, _ in limits), "/".join(str(v) for _, v in limits)
    yield Result(state=state, summary=f"{count} with {level} event risk ({names} at {values})")


def check_vulnerabilities(params: Mapping[str, Any], section: Mapping[str, Any]) -> CheckResult:
    params = _current_params(params)
    if not section.get("available"):
        yield Result(state=State.WARN, summary="No CVE data from Vision One")
        return
    if not section.get("device") and not section.get("managed", True):
        yield Result(state=State.OK, summary="No CVE data (no agent or sensor installed)")
        return
    statuses = [STATUS_NAMES.get(s, s) for s in params["mitigation_statuses"]]
    device = section.get("device") or {}
    by_status = device.get("by_status") or {}
    agg = _merge(by_status, statuses)
    levels = [lv for lv in RISK_LEVELS if lv in params["condition_levels"]]
    rated = _rated(by_status, statuses, levels, agg)
    scope = "" if len(levels) == len(RISK_LEVELS) else f" (event risk {'/'.join(levels)})"
    finding, word = (
        (State.CRIT, "crit") if params["condition_state"] == "crit" else (State.WARN, "warn")
    )

    yield Result(state=State.OK, summary=f"CVEs: {agg['count']}")
    yield Result(
        state=State.OK,
        summary=f"risk high/medium/low: {agg['risk_high']}/{agg['risk_medium']}/{agg['risk_low']}",
    )
    for level in RISK_LEVELS:
        yield from _check_count(level, agg[f"risk_{level}"], params[f"{level}_count"])
    yield Metric("tmv1_cves_exploit_high", float(agg["exploit_high"]))
    yield Metric("tmv1_cves_exploited", float(agg["exploited"]))
    yield Metric("tmv1_cves_max_cvss", float(agg["cvss_max"]), boundaries=(0.0, 10.0))

    if params["warn_on_exploit_high"] and rated["exploit_high"]:
        yield Result(
            state=finding,
            summary=f"{rated['exploit_high']} with high global exploit activity{scope}",
        )
    elif agg["exploit_high"]:
        yield Result(
            state=State.OK, summary=f"{agg['exploit_high']} with high global exploit activity"
        )
    if params["warn_on_exploited"] and rated["exploited"]:
        yield Result(state=finding, summary=f"{rated['exploited']} with exploit attempts{scope}")
    threshold = optional_value(params["cvss_threshold"])
    if threshold is not None and rated["cvss_max"] >= threshold:
        yield Result(
            state=finding,
            summary=f"max. CVSS {rated['cvss_max']:.1f}{scope} ({word} at {threshold:.1f})",
        )
    elif agg["count"]:
        yield Result(state=State.OK, summary=f"max. CVSS {agg['cvss_max']:.1f}")
    if (max_age := optional_value(params["oldest_high_age"])) is not None and (
        age := age_of(agg["oldest_high"])
    ) is not None:
        yield Result(
            state=finding if age >= max_age else State.OK,
            summary=f"oldest high-risk CVE first seen {render.timespan(age)} ago"
            + (f" ({word} at {render.timespan(max_age)})" if age >= max_age else ""),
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


check_plugin_trendmicro_visionone_host_cves = CheckPlugin(
    name="trendmicro_visionone_host_cves",
    service_name="TrendAI Vulnerabilities",
    discovery_function=discover_if_present("endpoint", "cves"),
    check_function=check_vulnerabilities,
    check_default_parameters=VULNERABILITY_DEFAULTS,
    check_ruleset_name="trendmicro_visionone_vulnerabilities",
)
