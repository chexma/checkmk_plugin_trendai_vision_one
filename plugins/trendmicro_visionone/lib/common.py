#!/usr/bin/env python3
"""Helpers shared by the Vision One check plugins."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from cmk.agent_based.v2 import (
    CheckResult,
    DiscoveryResult,
    HostLabel,
    HostLabelGenerator,
    Metric,
    Result,
    Service,
    ServiceLabel,
    State,
    StringTable,
    render,
)

LABEL_PREFIX = "trendai"
SECURITY_AREAS = frozenset({"alerts", "cases", "posture", "cves", "risk"})


def service_labels(scope: str, area: str) -> list[ServiceLabel]:
    """trendai/scope (tenant|endpoint), trendai/area, trendai/audience (security|operations)."""
    audience = "security" if area in SECURITY_AREAS else "operations"
    return [
        ServiceLabel(f"{LABEL_PREFIX}/scope", scope),
        ServiceLabel(f"{LABEL_PREFIX}/area", area),
        ServiceLabel(f"{LABEL_PREFIX}/audience", audience),
    ]


def discover_if_present(scope: str, area: str) -> Callable[[Any], DiscoveryResult]:
    """One service without item as soon as the section exists (also when empty)."""
    labels = service_labels(scope, area)

    def discover(section: Any) -> DiscoveryResult:
        if section is not None:
            yield Service(labels=labels)

    return discover


def host_label(name: str, value: object) -> HostLabel | None:
    text = str(value).strip() if value is not None else ""
    return HostLabel(f"{LABEL_PREFIX}/{name}", text) if text else None


def endpoint_host_labels(section: Mapping[str, Any] | None) -> HostLabelGenerator:
    """Stable properties of a piggybacked endpoint (nothing that flaps, e.g. connectivity)."""
    if not section:
        return
    epp = section.get("epp") or {}
    edr = section.get("edr") or {}
    candidates = [
        host_label("endpoint", "yes"),
        host_label("endpoint_type", section.get("type")),
        host_label("os_platform", section.get("os_platform")),
        host_label("epp_agent", "yes" if epp else "no"),
        host_label("edr_sensor", "yes" if edr else "no"),
        host_label("endpoint_group", epp.get("group") or edr.get("group")),
    ]
    yield from (label for label in candidates if label is not None)


def tenant_host_labels(section: Mapping[str, Any] | None) -> HostLabelGenerator:
    if section:
        yield HostLabel(f"{LABEL_PREFIX}/tenant", "yes")


def parse_json(string_table: StringTable) -> Any:
    """Sections are one JSON document in one line (sep(0))."""
    if not string_table or not string_table[0]:
        return None
    try:
        return json.loads(string_table[0][0])
    except ValueError:
        return None


def to_state(value: object, default: State = State.OK) -> State:
    try:
        return State(int(value))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default


def apply_finding_state(results: Iterable[Result | Metric], finding_state: object) -> CheckResult:
    """CVE services report to the security team: a finding gets the configured state (WARN by
    default, CRIT only if a rule says so). Missing data (UNKNOWN) never exceeds WARN."""
    target = State.CRIT if finding_state == "crit" else State.WARN
    for result in results:
        if not isinstance(result, Result) or result.state == State.OK:
            yield result
            continue
        state = target if result.state in (State.WARN, State.CRIT) else State.WARN
        summary = result.summary
        if state == State.CRIT:  # thresholds are rendered as "(warn at ...)" by the checks
            summary = summary.replace(" (warn at ", " (crit at ")
        if summary:
            yield Result(state=state, summary=summary, details=result.details)
        else:
            yield Result(state=state, notice=result.details)


def age_of(epoch: float | None, now: float | None = None) -> float | None:
    if epoch is None:
        return None
    return max(0.0, (time.time() if now is None else now) - epoch)


def warn_only(value: float, warn: float | None, label: str, render_func) -> Result:
    if warn is not None and value >= warn:
        return Result(
            state=State.WARN,
            summary=f"{label}: {render_func(value)} (warn at {render_func(warn)})",
        )
    return Result(state=State.OK, summary=f"{label}: {render_func(value)}")


def severity_results(
    counts: Mapping[str, int],
    states: Mapping[str, int],
    order: Iterable[str],
    noun: str,
) -> CheckResult:
    """One result per level with at least one item; state from the per-level mapping."""
    for level in order:
        count = int(counts.get(level, 0))
        if count:
            yield Result(state=to_state(states.get(level, 0)), summary=f"{level}: {count}")
    if not any(counts.get(level) for level in order):
        yield Result(state=State.OK, summary=f"No open {noun}")


def render_epoch(epoch: float | None) -> str:
    return render.datetime(epoch) if epoch is not None else "never"


def optional_value(value: object) -> float | None:
    """Plain number, or ("enabled", number) / ("disabled", None) from the rulesets."""
    if isinstance(value, (tuple, list)):
        return float(value[1]) if value[0] == "enabled" and value[1] is not None else None
    return float(value) if isinstance(value, (int, float)) else None
