#!/usr/bin/env python3
"""HW/SW inventory of TrendAI Vision One.

Endpoint hosts (piggyback): Software > Applications > TrendAI > endpoint, agent,
endpoint_protection, edr_sensor, cloud. Vision One host: Software > Applications > TrendAI >
tenant plus the tables api_keys, cloud_accounts and k8s_clusters.

The sections are only written when the option "HW/SW inventory data" of the special agent
rule is enabled. Only stable properties are inventoried: no operating system, no CVEs, no
patterns and nothing that changes with every contact (those belong to the checks).
"""

import time
from collections.abc import Mapping
from typing import Any

from cmk.agent_based.v2 import AgentSection, Attributes, InventoryPlugin, InventoryResult, TableRow
from cmk_addons.plugins.trendmicro_visionone.lib.common import parse_json

PATH = ["software", "applications", "trendai"]
ENDPOINT_NODES = ("endpoint", "agent", "endpoint_protection", "edr_sensor", "cloud")


def _date(epoch: object) -> str | None:
    if not isinstance(epoch, (int, float)):
        return None
    return time.strftime("%Y-%m-%d", time.gmtime(epoch))


def _compact(data: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in data.items() if value not in (None, "")}


agent_section_trendmicro_visionone_endpoint_inventory = AgentSection(
    name="trendmicro_visionone_endpoint_inventory", parse_function=parse_json
)
agent_section_trendmicro_visionone_tenant_inventory = AgentSection(
    name="trendmicro_visionone_tenant_inventory", parse_function=parse_json
)


# --- endpoint hosts ---


def inventory_endpoint(section: Mapping[str, Mapping[str, Any]]) -> InventoryResult:
    inventory = section or {}
    for node in ENDPOINT_NODES:
        if attributes := _compact(inventory.get(node) or {}):
            yield Attributes(path=PATH + [node], inventory_attributes=attributes)


inventory_plugin_trendmicro_visionone_endpoint = InventoryPlugin(
    name="trendmicro_visionone_endpoint",
    sections=["trendmicro_visionone_endpoint_inventory"],
    inventory_function=inventory_endpoint,
)


# --- Vision One host (tenant) ---


def inventory_tenant(
    section_trendmicro_visionone_tenant_inventory: Mapping[str, Any] | None,
    section_trendmicro_visionone_api_keys: Mapping[str, Mapping[str, Any]] | None,
    section_trendmicro_visionone_cloud_accounts: Mapping[str, Mapping[str, Any]] | None,
    section_trendmicro_visionone_k8s_clusters: Mapping[str, Mapping[str, Any]] | None,
) -> InventoryResult:
    tenant = section_trendmicro_visionone_tenant_inventory
    if not tenant:
        return  # inventory option of the special agent is disabled
    if attributes := _compact(tenant):
        yield Attributes(path=PATH + ["tenant"], inventory_attributes=attributes)

    for name, key in sorted((section_trendmicro_visionone_api_keys or {}).items()):
        yield TableRow(
            path=PATH + ["api_keys"],
            key_columns={"name": name},
            inventory_columns=_compact(
                {
                    "role": key.get("role"),
                    "status": key.get("status"),
                    "expires": _date(key.get("expires")),
                }
            ),
        )

    for account in sorted(
        (section_trendmicro_visionone_cloud_accounts or {}).values(),
        key=lambda acc: (str(acc.get("provider")), str(acc.get("name"))),
    ):
        yield TableRow(
            path=PATH + ["cloud_accounts"],
            key_columns={
                "provider": str(account.get("provider") or ""),
                "name": str(account.get("name") or ""),
            },
            inventory_columns=_compact({"account_id": account.get("id")}),
        )

    for name, cluster in sorted((section_trendmicro_visionone_k8s_clusters or {}).items()):
        yield TableRow(
            path=PATH + ["k8s_clusters"],
            key_columns={"name": name},
            inventory_columns=_compact(
                {
                    "cluster_name": cluster.get("cluster_name"),
                    "orchestrator": cluster.get("orchestrator"),
                    "version": cluster.get("version"),
                }
            ),
        )


inventory_plugin_trendmicro_visionone_tenant = InventoryPlugin(
    name="trendmicro_visionone_tenant",
    sections=[
        "trendmicro_visionone_tenant_inventory",
        "trendmicro_visionone_api_keys",
        "trendmicro_visionone_cloud_accounts",
        "trendmicro_visionone_k8s_clusters",
    ],
    inventory_function=inventory_tenant,
)
