#!/usr/bin/env python3
"""Command line for the Vision One special agent.

The API key is passed as password store reference (--apikey-id): it never appears in the
process table. This uses cmk.password_store.v1_unstable on the agent side (Checkmk 2.5).
"""

from collections.abc import Iterator, Mapping, Sequence
from typing import Any

from cmk.server_side_calls.v1 import (
    EnvProxy,
    HostConfig,
    NoProxy,
    Secret,
    SpecialAgentCommand,
    SpecialAgentConfig,
    URLProxy,
    noop_parser,
)

AREAS = (
    "endpoints",
    "alerts",
    "cases",
    "risk",
    "cves",
    "posture",
    "sandbox",
    "api_keys",
    "cloud_accounts",
    "k8s",
)
DEFAULT_AREAS = ("endpoints", "alerts", "cases", "risk", "cves", "posture", "api_keys")


def _areas(params: Mapping[str, Any]) -> list[str | Secret]:
    configured = params.get("areas")
    if configured is None:
        return ["--areas", ",".join(("health",) + DEFAULT_AREAS)]
    enabled = ["health"]
    args: list[str | Secret] = []
    for area in AREAS:
        choice = configured.get(area)
        if choice is None:
            if area in DEFAULT_AREAS:
                enabled.append(area)
            continue
        mode, interval = choice
        if mode != "enabled":
            continue
        enabled.append(area)
        if interval is not None:
            args += ["--interval", f"{area}={int(interval)}"]
    return ["--areas", ",".join(enabled)] + args


def _alerts(params: Mapping[str, Any]) -> list[str | Secret]:
    alerts = params.get("alerts") or {}
    args: list[str | Secret] = []
    if "lookback_days" in alerts:
        args += ["--alert-lookback-days", str(int(alerts["lookback_days"]))]
    if alerts.get("statuses"):
        labels = {"open": "Open", "in_progress": "In Progress"}
        args += ["--alert-status", ",".join(labels[s] for s in alerts["statuses"])]
    return args


def _cve_filter(params: Mapping[str, Any]) -> list[str | Secret]:
    cve = params.get("cve_filter") or {}
    args: list[str | Secret] = []
    if "min_cvss" in cve:
        args += ["--cve-min-cvss", f"{float(cve['min_cvss']):g}"]
    if cve.get("risk_levels"):
        args += ["--cve-risk-levels", ",".join(cve["risk_levels"])]
    if cve.get("mitigation_statuses"):
        names = {"in_progress": "inProgress"}
        args += [
            "--cve-mitigation-status",
            ",".join(names.get(s, s) for s in cve["mitigation_statuses"]),
        ]
    return args


def _piggyback(params: Mapping[str, Any]) -> list[str | Secret]:
    pb = params.get("piggyback") or {}
    args: list[str | Secret] = []
    if pb.get("disabled"):
        return ["--no-piggyback"]
    if pb.get("name_field") == "display_name":
        args += ["--piggyback-name-field", "displayName"]
    if not pb.get("lowercase", True):
        args.append("--no-lowercase")
    if pb.get("strip_domain"):
        args.append("--strip-domain")
    if pb.get("prefix"):
        args += ["--piggyback-prefix", pb["prefix"]]
    if pb.get("suffix"):
        args += ["--piggyback-suffix", pb["suffix"]]
    return args


def _connection(params: Mapping[str, Any]) -> list[str | Secret]:
    args: list[str | Secret] = []
    if "timeout" in params:
        args += ["--timeout", str(int(params["timeout"]))]
    match params.get("proxy"):
        case URLProxy(url=url):
            args += ["--proxy", url]
        case NoProxy():
            args += ["--proxy", "NO_PROXY"]
        case EnvProxy() | None:
            pass
    if not params.get("verify_tls", True):
        args.append("--no-cert-check")
    return args


def commands_function(
    params: Mapping[str, Any], host_config: HostConfig
) -> Iterator[SpecialAgentCommand]:
    kind, value = params["region"]
    target: Sequence[str] = ("--url", value) if kind == "custom" else ("--region", value)
    args: list[str | Secret] = ["--hostname", host_config.name, *target]
    args += ["--apikey-id", params["api_key"]]
    args += _areas(params)
    args += _alerts(params)
    args += _cve_filter(params)
    types = sorted(params.get("endpoint_types") or [])
    if types and types != ["desktop", "server"]:
        args += ["--endpoint-types", ",".join(types)]
    if params.get("inventory"):
        args.append("--inventory")
    for group in params.get("endpoint_groups") or []:
        args += ["--endpoint-group", group]
    if params.get("api_key_regex"):
        args += ["--api-key-regex", params["api_key_regex"]]
    args += _piggyback(params)
    args += _connection(params)
    yield SpecialAgentCommand(command_arguments=args)


special_agent_trendmicro_visionone = SpecialAgentConfig(
    name="trendmicro_visionone",
    parameter_parser=noop_parser,
    commands_function=commands_function,
)
