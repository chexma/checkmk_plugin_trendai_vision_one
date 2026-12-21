#!/usr/bin/env python3
"""TrendAI API Key <name>: expiry and status of API keys."""

import time
from collections.abc import Mapping, Sequence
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

Section = Mapping[str, Mapping[str, Any]]


def parse_api_keys(string_table) -> Section | None:
    keys: Sequence[Mapping[str, Any]] | None = parse_json(string_table)
    if keys is None:
        return None
    return {str(k.get("name") or k.get("id")): k for k in keys}


agent_section_trendmicro_visionone_api_keys = AgentSection(
    name="trendmicro_visionone_api_keys", parse_function=parse_api_keys
)


def discover_api_keys(section: Section) -> DiscoveryResult:
    for name in section:
        yield Service(item=name, labels=service_labels("tenant", "api_keys"))


def check_api_keys(item: str, params: Mapping[str, Any], section: Section) -> CheckResult:
    if (key := section.get(item)) is None:
        return
    if key.get("status") != "enabled":
        yield Result(
            state=to_state(params["disabled_state"]),
            summary=f"Status: {key.get('status') or 'unknown'}",
        )
        return
    yield Result(state=State.OK, summary="Status: enabled")
    expires = key.get("expires")
    if expires is None:
        yield Result(state=State.OK, summary="Does not expire")
    else:
        remaining = expires - time.time()
        if remaining <= 0:
            yield Result(
                state=State.CRIT,
                summary=f"Expired {render.timespan(-remaining)} ago ({render.date(expires)})",
            )
            yield Metric("tmv1_api_key_expiry", remaining)
        else:
            yield from check_levels(
                remaining,
                levels_lower=params["expiry_levels"],
                metric_name="tmv1_api_key_expiry",
                render_func=render.timespan,
                label="Expires in",
            )
            yield Result(state=State.OK, notice=f"Expiry date: {render.date(expires)}")
    if key.get("role"):
        yield Result(state=State.OK, notice=f"Role: {key['role']}")
    if key.get("last_used"):
        yield Result(state=State.OK, notice=f"Last used: {render.datetime(key['last_used'])}")


check_plugin_trendmicro_visionone_api_keys = CheckPlugin(
    name="trendmicro_visionone_api_keys",
    service_name="TrendAI API Key %s",
    discovery_function=discover_api_keys,
    check_function=check_api_keys,
    check_default_parameters={
        "expiry_levels": ("fixed", (30 * 86400.0, 7 * 86400.0)),
        "disabled_state": 0,
    },
    check_ruleset_name="trendmicro_visionone_api_key",
)
