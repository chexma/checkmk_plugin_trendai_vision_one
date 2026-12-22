#!/usr/bin/env python3
"""Metrics, graphs and perfometers of the Vision One checks."""

from cmk.graphing.v1 import Title
from cmk.graphing.v1.graphs import Graph, MinimalRange
from cmk.graphing.v1.metrics import Color, DecimalNotation, Metric, TimeNotation, Unit
from cmk.graphing.v1.perfometers import Closed, FocusRange, Open, Perfometer

COUNT = Unit(DecimalNotation(""))
PERCENT = Unit(DecimalNotation("%"))
DAYS = Unit(DecimalNotation("d"))
SECONDS = Unit(TimeNotation())

# --- TrendAI API ---
metric_tmv1_api_requests = Metric(
    name="tmv1_api_requests", title=Title("API requests per run"), unit=COUNT, color=Color.BLUE
)

# --- TrendAI API Key <name> ---
metric_tmv1_api_key_expiry = Metric(
    name="tmv1_api_key_expiry",
    title=Title("Time until API key expires"),
    unit=SECONDS,
    color=Color.PURPLE,
)
perfometer_tmv1_api_key_expiry = Perfometer(
    name="tmv1_api_key_expiry",
    focus_range=FocusRange(Closed(0), Open(365 * 86400)),
    segments=["tmv1_api_key_expiry"],
)

# --- Security posture / CVE overview ---
metric_tmv1_risk_index = Metric(
    name="tmv1_risk_index", title=Title("Risk index"), unit=COUNT, color=Color.RED
)
metric_tmv1_vulnerable_endpoint_rate = Metric(
    name="tmv1_vulnerable_endpoint_rate",
    title=Title("Endpoints with highly exploitable CVEs"),
    unit=PERCENT,
    color=Color.ORANGE,
)
metric_tmv1_mttp_days = Metric(
    name="tmv1_mttp_days", title=Title("Mean time to patch"), unit=DAYS, color=Color.BLUE
)
metric_tmv1_avg_unpatched_days = Metric(
    name="tmv1_avg_unpatched_days",
    title=Title("Average unpatched time"),
    unit=DAYS,
    color=Color.PURPLE,
)
metric_tmv1_legacy_os_endpoints = Metric(
    name="tmv1_legacy_os_endpoints",
    title=Title("Endpoints with legacy OS"),
    unit=COUNT,
    color=Color.BROWN,
)
metric_tmv1_vpatch_patched = Metric(
    name="tmv1_vpatch_patched",
    title=Title("CVEs fully virtually patched"),
    unit=COUNT,
    color=Color.GREEN,
)
metric_tmv1_vpatch_partial = Metric(
    name="tmv1_vpatch_partial",
    title=Title("CVEs partially virtually patched"),
    unit=COUNT,
    color=Color.YELLOW,
)
metric_tmv1_vpatch_none = Metric(
    name="tmv1_vpatch_none",
    title=Title("CVEs not virtually patched"),
    unit=COUNT,
    color=Color.RED,
)
metric_tmv1_assessment_coverage = Metric(
    name="tmv1_assessment_coverage",
    title=Title("Vulnerability assessment coverage"),
    unit=PERCENT,
    color=Color.GREEN,
)
metric_tmv1_exploitable_cves = Metric(
    name="tmv1_exploitable_cves",
    title=Title("Highly exploitable CVEs"),
    unit=COUNT,
    color=Color.ORANGE,
)
metric_tmv1_internet_facing_cves = Metric(
    name="tmv1_internet_facing_cves",
    title=Title("CVEs on internet-facing assets"),
    unit=COUNT,
    color=Color.RED,
)

graph_tmv1_patch_times = Graph(
    name="tmv1_patch_times",
    title=Title("Patch times"),
    simple_lines=["tmv1_mttp_days", "tmv1_avg_unpatched_days"],
)
graph_tmv1_virtual_patching = Graph(
    name="tmv1_virtual_patching",
    title=Title("Virtual patching of CVEs"),
    compound_lines=["tmv1_vpatch_patched", "tmv1_vpatch_partial", "tmv1_vpatch_none"],
)
perfometer_tmv1_risk_index = Perfometer(
    name="tmv1_risk_index",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["tmv1_risk_index"],
)
perfometer_tmv1_exploitable_cves = Perfometer(
    name="tmv1_exploitable_cves",
    focus_range=FocusRange(Closed(0), Open(1000)),
    segments=["tmv1_exploitable_cves"],
)

# --- Workbench alerts and cases ---
_SEVERITY_COLORS = {
    "critical": Color.DARK_RED,
    "high": Color.RED,
    "medium": Color.ORANGE,
    "low": Color.YELLOW,
}
metric_tmv1_alerts_critical = Metric(
    name="tmv1_alerts_critical",
    title=Title("Open alerts: critical"),
    unit=COUNT,
    color=_SEVERITY_COLORS["critical"],
)
metric_tmv1_alerts_high = Metric(
    name="tmv1_alerts_high",
    title=Title("Open alerts: high"),
    unit=COUNT,
    color=_SEVERITY_COLORS["high"],
)
metric_tmv1_alerts_medium = Metric(
    name="tmv1_alerts_medium",
    title=Title("Open alerts: medium"),
    unit=COUNT,
    color=_SEVERITY_COLORS["medium"],
)
metric_tmv1_alerts_low = Metric(
    name="tmv1_alerts_low",
    title=Title("Open alerts: low"),
    unit=COUNT,
    color=_SEVERITY_COLORS["low"],
)
graph_tmv1_alerts = Graph(
    name="tmv1_alerts",
    title=Title("Open Workbench alerts"),
    compound_lines=[
        "tmv1_alerts_critical",
        "tmv1_alerts_high",
        "tmv1_alerts_medium",
        "tmv1_alerts_low",
    ],
)
perfometer_tmv1_alerts = Perfometer(
    name="tmv1_alerts",
    focus_range=FocusRange(Closed(0), Open(20)),
    segments=["tmv1_alerts_critical", "tmv1_alerts_high", "tmv1_alerts_medium", "tmv1_alerts_low"],
)

metric_tmv1_cases_p0 = Metric(
    name="tmv1_cases_p0", title=Title("Open cases: P0"), unit=COUNT, color=Color.DARK_RED
)
metric_tmv1_cases_p1 = Metric(
    name="tmv1_cases_p1", title=Title("Open cases: P1"), unit=COUNT, color=Color.RED
)
metric_tmv1_cases_p2 = Metric(
    name="tmv1_cases_p2", title=Title("Open cases: P2"), unit=COUNT, color=Color.ORANGE
)
metric_tmv1_cases_p3 = Metric(
    name="tmv1_cases_p3", title=Title("Open cases: P3"), unit=COUNT, color=Color.YELLOW
)
graph_tmv1_cases = Graph(
    name="tmv1_cases",
    title=Title("Open cases"),
    compound_lines=["tmv1_cases_p0", "tmv1_cases_p1", "tmv1_cases_p2", "tmv1_cases_p3"],
)
perfometer_tmv1_cases = Perfometer(
    name="tmv1_cases",
    focus_range=FocusRange(Closed(0), Open(20)),
    segments=["tmv1_cases_p0", "tmv1_cases_p1", "tmv1_cases_p2", "tmv1_cases_p3"],
)

# --- Endpoints summary ---
metric_tmv1_endpoints_total = Metric(
    name="tmv1_endpoints_total", title=Title("Endpoints"), unit=COUNT, color=Color.BLUE
)
metric_tmv1_endpoints_managed = Metric(
    name="tmv1_endpoints_managed",
    title=Title("Endpoints with agent or sensor"),
    unit=COUNT,
    color=Color.GREEN,
)
metric_tmv1_endpoints_epp_off = Metric(
    name="tmv1_endpoints_epp_off",
    title=Title("Endpoint protection agents off"),
    unit=COUNT,
    color=Color.RED,
)
metric_tmv1_endpoints_edr_disconnected = Metric(
    name="tmv1_endpoints_edr_disconnected",
    title=Title("EDR sensors disconnected"),
    unit=COUNT,
    color=Color.ORANGE,
)
metric_tmv1_endpoints_edr_disabled = Metric(
    name="tmv1_endpoints_edr_disabled",
    title=Title("EDR sensors disabled"),
    unit=COUNT,
    color=Color.YELLOW,
)
metric_tmv1_endpoints_no_agent = Metric(
    name="tmv1_endpoints_no_agent",
    title=Title("Endpoints without agent or sensor"),
    unit=COUNT,
    color=Color.GRAY,
)
metric_tmv1_endpoints_risk_high = Metric(
    name="tmv1_endpoints_risk_high",
    title=Title("Endpoints with risk score 70 or more"),
    unit=COUNT,
    color=Color.RED,
)
metric_tmv1_endpoints_risk_medium = Metric(
    name="tmv1_endpoints_risk_medium",
    title=Title("Endpoints with risk score 50 to 69"),
    unit=COUNT,
    color=Color.ORANGE,
)
metric_tmv1_endpoints_risk_low = Metric(
    name="tmv1_endpoints_risk_low",
    title=Title("Endpoints with risk score 1 to 49"),
    unit=COUNT,
    color=Color.YELLOW,
)
metric_tmv1_endpoints_risk_none = Metric(
    name="tmv1_endpoints_risk_none",
    title=Title("Endpoints with risk score 0"),
    unit=COUNT,
    color=Color.GREEN,
)
metric_tmv1_endpoints_risk_mean = Metric(
    name="tmv1_endpoints_risk_mean",
    title=Title("Mean risk score of all endpoints"),
    unit=COUNT,
    color=Color.BLUE,
)
graph_tmv1_risk_distribution = Graph(
    name="tmv1_risk_distribution",
    title=Title("Endpoint risk distribution"),
    compound_lines=[
        "tmv1_endpoints_risk_high",
        "tmv1_endpoints_risk_medium",
        "tmv1_endpoints_risk_low",
        "tmv1_endpoints_risk_none",
    ],
)
graph_tmv1_risk_mean = Graph(
    name="tmv1_risk_mean",
    title=Title("Mean risk score of all endpoints"),
    simple_lines=["tmv1_endpoints_risk_mean"],
    minimal_range=MinimalRange(0, 100),
)
graph_tmv1_protection_gaps = Graph(
    name="tmv1_protection_gaps",
    title=Title("Protection gaps"),
    compound_lines=[
        "tmv1_endpoints_epp_off",
        "tmv1_endpoints_edr_disconnected",
        "tmv1_endpoints_edr_disabled",
        "tmv1_endpoints_no_agent",
    ],
)
metric_tmv1_endpoints_disconnected = Metric(
    name="tmv1_endpoints_disconnected",
    title=Title("Disconnected endpoints"),
    unit=COUNT,
    color=Color.RED,
)
metric_tmv1_endpoints_disconnected_percent = Metric(
    name="tmv1_endpoints_disconnected_percent",
    title=Title("Disconnected endpoints (rate)"),
    unit=PERCENT,
    color=Color.RED,
)
metric_tmv1_endpoints_outdated = Metric(
    name="tmv1_endpoints_outdated",
    title=Title("Endpoints with outdated agent or components"),
    unit=COUNT,
    color=Color.ORANGE,
)
metric_tmv1_endpoints_isolated = Metric(
    name="tmv1_endpoints_isolated",
    title=Title("Isolated endpoints"),
    unit=COUNT,
    color=Color.PURPLE,
)
graph_tmv1_endpoints = Graph(
    name="tmv1_endpoints",
    title=Title("Vision One endpoints"),
    simple_lines=[
        "tmv1_endpoints_total",
        "tmv1_endpoints_managed",
        "tmv1_endpoints_disconnected",
        "tmv1_endpoints_outdated",
        "tmv1_endpoints_isolated",
    ],
)
perfometer_tmv1_endpoints_disconnected_percent = Perfometer(
    name="tmv1_endpoints_disconnected_percent",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["tmv1_endpoints_disconnected_percent"],
)

# --- TrendAI Agent / EDR Sensor ---
metric_tmv1_last_connected_age = Metric(
    name="tmv1_last_connected_age",
    title=Title("Time since agent last connected"),
    unit=SECONDS,
    color=Color.BLUE,
)
metric_tmv1_last_scan_age = Metric(
    name="tmv1_last_scan_age",
    title=Title("Time since last scan"),
    unit=SECONDS,
    color=Color.GREEN,
)
metric_tmv1_sensor_last_connected_age = Metric(
    name="tmv1_sensor_last_connected_age",
    title=Title("Time since sensor last connected"),
    unit=SECONDS,
    color=Color.CYAN,
)
graph_tmv1_agent_ages = Graph(
    name="tmv1_agent_ages",
    title=Title("Trend agent: time since last contact and scan"),
    simple_lines=["tmv1_last_connected_age", "tmv1_last_scan_age"],
)
perfometer_tmv1_last_connected_age = Perfometer(
    name="tmv1_last_connected_age",
    focus_range=FocusRange(Closed(0), Open(3 * 86400)),
    segments=["tmv1_last_connected_age"],
)
perfometer_tmv1_sensor_last_connected_age = Perfometer(
    name="tmv1_sensor_last_connected_age",
    focus_range=FocusRange(Closed(0), Open(3 * 86400)),
    segments=["tmv1_sensor_last_connected_age"],
)

# --- Risk score ---
metric_tmv1_risk_score = Metric(
    name="tmv1_risk_score", title=Title("Risk score"), unit=COUNT, color=Color.RED
)
graph_tmv1_risk_score = Graph(
    name="tmv1_risk_score",
    title=Title("Risk score"),
    simple_lines=["tmv1_risk_score"],
    minimal_range=MinimalRange(0, 100),
)
perfometer_tmv1_risk_score = Perfometer(
    name="tmv1_risk_score",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["tmv1_risk_score"],
)

# --- Vulnerabilities per host ---
metric_tmv1_cves_high = Metric(
    name="tmv1_cves_high", title=Title("CVEs with high event risk"), unit=COUNT, color=Color.RED
)
metric_tmv1_cves_medium = Metric(
    name="tmv1_cves_medium",
    title=Title("CVEs with medium event risk"),
    unit=COUNT,
    color=Color.ORANGE,
)
metric_tmv1_cves_low = Metric(
    name="tmv1_cves_low", title=Title("CVEs with low event risk"), unit=COUNT, color=Color.YELLOW
)
metric_tmv1_cves_exploit_high = Metric(
    name="tmv1_cves_exploit_high",
    title=Title("CVEs with high global exploit activity"),
    unit=COUNT,
    color=Color.PURPLE,
)
metric_tmv1_cves_exploited = Metric(
    name="tmv1_cves_exploited",
    title=Title("CVEs with exploit attempts"),
    unit=COUNT,
    color=Color.DARK_RED,
)
metric_tmv1_cves_max_cvss = Metric(
    name="tmv1_cves_max_cvss", title=Title("Highest CVSS score"), unit=COUNT, color=Color.BROWN
)
graph_tmv1_cves = Graph(
    name="tmv1_cves",
    title=Title("CVEs by event risk"),
    compound_lines=["tmv1_cves_high", "tmv1_cves_medium", "tmv1_cves_low"],
    simple_lines=["tmv1_cves_exploit_high", "tmv1_cves_exploited"],
)
graph_tmv1_cves_max_cvss = Graph(
    name="tmv1_cves_max_cvss",
    title=Title("Highest CVSS score"),
    simple_lines=["tmv1_cves_max_cvss"],
    minimal_range=MinimalRange(0, 10),
)
perfometer_tmv1_cves = Perfometer(
    name="tmv1_cves",
    focus_range=FocusRange(Closed(0), Open(200)),
    segments=["tmv1_cves_high", "tmv1_cves_medium", "tmv1_cves_low"],
)

# --- Sandbox ---
metric_tmv1_sandbox_remaining = Metric(
    name="tmv1_sandbox_remaining",
    title=Title("Remaining sandbox submissions"),
    unit=COUNT,
    color=Color.GREEN,
)
metric_tmv1_sandbox_used = Metric(
    name="tmv1_sandbox_used", title=Title("Sandbox submissions used"), unit=COUNT, color=Color.BLUE
)
metric_tmv1_sandbox_remaining_percent = Metric(
    name="tmv1_sandbox_remaining_percent",
    title=Title("Remaining sandbox submissions (rate)"),
    unit=PERCENT,
    color=Color.GREEN,
)
graph_tmv1_sandbox = Graph(
    name="tmv1_sandbox",
    title=Title("Sandbox submissions"),
    compound_lines=["tmv1_sandbox_used", "tmv1_sandbox_remaining"],
)
perfometer_tmv1_sandbox_remaining_percent = Perfometer(
    name="tmv1_sandbox_remaining_percent",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["tmv1_sandbox_remaining_percent"],
)
