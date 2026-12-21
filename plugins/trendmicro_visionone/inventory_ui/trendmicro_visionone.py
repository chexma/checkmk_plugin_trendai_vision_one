#!/usr/bin/env python3
"""Display of the TrendAI Vision One HW/SW inventory (Software > Applications > TrendAI).

Uses cmk.inventory_ui.v1_unstable (Checkmk 2.5, unstable API). Without this file Checkmk shows
the same data with the raw key names and values.
"""

import re
from collections.abc import Callable, Mapping

from cmk.inventory_ui.v1_unstable import Label, Node, Table, TextField, Title, View

PATH = ["software", "applications", "trendai"]


def _readable(mapping: Mapping[str, str]) -> Callable[[str], Label | str]:
    """Readable labels for API values. Unknown values are shown unchanged: the API returns
    values that are not in its specification (e.g. osNotSupported)."""

    def render(value: str) -> Label | str:
        return Label(mapping[value]) if value in mapping else value

    return render


def _update_policy(value: str) -> Label | str:
    """'n' is the latest version, 'n - 2' two snapshots before it."""
    if value.strip() == "n":
        return Label("Latest (n)")
    if match := re.fullmatch(r"n\s*-\s*(\d+)", value.strip()):
        return f"{match.group(1)} snapshot(s) before latest ({value})"
    return value


def _kernel_support_package(value: str) -> Label | str:
    return Label("Not supported") if value == "not-supported" else value


_ENABLED = _readable(
    {
        "enabled": "Enabled",
        "disabled": "Disabled",
        "enabling": "Enabling",
        "disabling": "Disabling",
        "unknown": "Unknown",
    }
)
_ENDPOINT_TYPE = _readable({"server": "Server", "desktop": "Desktop"})
_UPDATE_STATUS = _readable(
    {
        "onSchedule": "On schedule",
        "pause": "Paused",
        "disable": "Disabled",
        "notSupported": "Not supported",
    }
)
_AGENT_VERSION_STATUS = _readable(
    {
        "latestVersion": "Latest version",
        "controlledLatestVersion": "Latest version allowed by policy",
        "updateRecommended": "Update recommended",
        "updateFailed": "Update failed",
        "agentEndOfLife": "Agent end of life",
        "osVersionNotSupported": "OS version not supported",
        "osNotSupported": "OS not supported",
        "unknownVersions": "Unknown",
    }
)
_COMPONENT_VERSION = _readable(
    {
        "latestVersion": "Latest version",
        "controlledLatestVersion": "Latest version allowed by policy",
        "outdatedVersion": "Outdated",
        "unknownVersions": "Unknown",
    }
)

node_software_applications_trendai = Node(
    name="software_applications_trendai",
    path=PATH,
    title=Title("TrendAI Vision One"),
)

node_software_applications_trendai_endpoint = Node(
    name="software_applications_trendai_endpoint",
    path=PATH + ["endpoint"],
    title=Title("Endpoint"),
    attributes={
        "agent_guid": TextField(Title("Agent GUID")),
        "endpoint_name": TextField(Title("Endpoint name")),
        "display_name": TextField(Title("Display name")),
        "endpoint_type": TextField(Title("Endpoint type"), render=_ENDPOINT_TYPE),
        "serial_number": TextField(Title("Serial number")),
        "ip_addresses": TextField(Title("IP addresses")),
        "last_used_ip": TextField(Title("Last used IP address")),
        "service_gateway_or_proxy": TextField(Title("Service gateway or proxy")),
        "licenses": TextField(Title("Licenses")),
        "security_policy": TextField(Title("Security policy")),
        "security_policy_overridden": TextField(
            Title("Security policy overridden"), render=_ENABLED
        ),
    },
)

node_software_applications_trendai_agent = Node(
    name="software_applications_trendai_agent",
    path=PATH + ["agent"],
    title=Title("Vision One agent"),
    attributes={
        "version": TextField(Title("Version")),
        "version_status": TextField(Title("Version status"), render=_AGENT_VERSION_STATUS),
        "update_policy": TextField(Title("Update policy"), render=_update_policy),
        "update_status": TextField(Title("Update status"), render=_UPDATE_STATUS),
        "version_control_policy": TextField(Title("Version control policy")),
    },
)

node_software_applications_trendai_endpoint_protection = Node(
    name="software_applications_trendai_endpoint_protection",
    path=PATH + ["endpoint_protection"],
    title=Title("Endpoint protection"),
    attributes={
        "protection_manager": TextField(Title("Protection manager")),
        "endpoint_group": TextField(Title("Endpoint group")),
        "policy": TextField(Title("Policy")),
        "products": TextField(Title("Products")),
        "version": TextField(Title("Version")),
        "component_version": TextField(Title("Component version"), render=_COMPONENT_VERSION),
        "component_update_policy": TextField(
            Title("Component update policy"), render=_update_policy
        ),
        "component_update_status": TextField(
            Title("Component update status"), render=_UPDATE_STATUS
        ),
        "kernel_support_package": TextField(
            Title("Kernel support package"), render=_kernel_support_package
        ),
    },
)

node_software_applications_trendai_edr_sensor = Node(
    name="software_applications_trendai_edr_sensor",
    path=PATH + ["edr_sensor"],
    title=Title("EDR sensor"),
    attributes={
        "endpoint_group": TextField(Title("Endpoint group")),
        "products": TextField(Title("Products")),
        "version": TextField(Title("Version")),
        "advanced_risk_telemetry": TextField(Title("Advanced risk telemetry"), render=_ENABLED),
        "component_update_policy": TextField(
            Title("Component update policy"), render=_update_policy
        ),
        "component_update_status": TextField(
            Title("Component update status"), render=_UPDATE_STATUS
        ),
        "kernel_support_package": TextField(
            Title("Kernel support package"), render=_kernel_support_package
        ),
    },
)

node_software_applications_trendai_cloud = Node(
    name="software_applications_trendai_cloud",
    path=PATH + ["cloud"],
    title=Title("Cloud instance"),
    attributes={
        "provider": TextField(Title("Cloud provider")),
        "account_id": TextField(Title("Account ID")),
        "instance_id": TextField(Title("Instance ID")),
    },
)

node_software_applications_trendai_tenant = Node(
    name="software_applications_trendai_tenant",
    path=PATH + ["tenant"],
    title=Title("Tenant"),
    attributes={
        "api_url": TextField(Title("API URL")),
    },
)

node_software_applications_trendai_api_keys = Node(
    name="software_applications_trendai_api_keys",
    path=PATH + ["api_keys"],
    title=Title("API keys"),
    table=Table(
        columns={
            "name": TextField(Title("Name")),
            "role": TextField(Title("Role")),
            "status": TextField(Title("Status"), render=_ENABLED),
            "expires": TextField(Title("Expires")),
        },
        view=View(name="invtrendaiapikeys", title=Title("TrendAI API keys")),
    ),
)

node_software_applications_trendai_cloud_accounts = Node(
    name="software_applications_trendai_cloud_accounts",
    path=PATH + ["cloud_accounts"],
    title=Title("Cloud accounts"),
    table=Table(
        columns={
            "provider": TextField(Title("Provider")),
            "name": TextField(Title("Name")),
            "account_id": TextField(Title("Account ID")),
        },
        view=View(name="invtrendaicloudaccounts", title=Title("TrendAI cloud accounts")),
    ),
)

node_software_applications_trendai_k8s_clusters = Node(
    name="software_applications_trendai_k8s_clusters",
    path=PATH + ["k8s_clusters"],
    title=Title("Kubernetes clusters"),
    table=Table(
        columns={
            "name": TextField(Title("Name")),
            "cluster_name": TextField(Title("Cluster name")),
            "orchestrator": TextField(Title("Orchestrator")),
            "version": TextField(Title("Version")),
        },
        view=View(name="invtrendaik8sclusters", title=Title("TrendAI Kubernetes clusters")),
    ),
)
