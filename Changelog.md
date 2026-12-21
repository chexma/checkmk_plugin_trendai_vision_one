# Changelog

## 2.5.2 - 2026-12-21

- Package information: shorter title "TrendAI Vision One (Trend Micro)", updated description,
  author contact and download URL (this repository).
- Requires Checkmk 2.5.0p1 or later.

## 2.5.1 - 2026-12-21

First release for Checkmk 2.5.

- Special agent `agent_trendmicro_visionone` for TrendAI (Trend Micro) Vision One, Public API
  v3.0: regional domains or custom URL, API key in plain text or from the password store,
  one cache per data area with its own interval, errors isolated per area.
- Tenant services on the Vision One host: API, API keys, security posture, risk categories
  (exposure, attack, security configuration), CVE overview, workbench alerts, cases,
  endpoints summary; optional sandbox quota, cloud accounts and Kubernetes clusters.
- Endpoint services via piggyback (host named like the endpoint, optionally servers or
  desktops only): agent, EDR sensor, workbench alerts, risk score, vulnerabilities; host
  labels `trendai/…` for endpoint type, tenant and endpoint.
- Check parameter rules for all services; CVE findings WARN by default (CRIT configurable),
  required components (agent, EDR sensor, Advanced Risk Telemetry, product), grace period
  for outdated components.
- HW/SW inventory of the endpoints, metrics, graphs and perfometers.
- Four dashboards on the responsive grid: TrendAI Vision One, Protection & Patching,
  Servers and Clients.
