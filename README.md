# TrendAI Vision One special agent for Checkmk 2.5

Checkmk 2.5 special agent for **TrendAI (Trend Micro) Vision One**.
It monitors the tenant on one Checkmk host and every endpoint via **piggyback**
on the Checkmk host of the same name.

## Features

- **Tenant overview** on one Checkmk host: API availability, expiring API keys, open
  workbench alerts and cases, the security posture with risk index and risk categories
  (exposure, attack, security configuration), CVE overview and an endpoint summary
  (disconnected, outdated, isolated endpoints, protection gaps).
- **Endpoint monitoring via piggyback**: every Vision One endpoint becomes its own Checkmk
  host with services for the endpoint protection agent, the EDR sensor, its workbench alerts,
  its risk score and its vulnerabilities (CVEs). Servers and desktops can be monitored
  separately or together; endpoints can be limited to endpoint groups.
- **Installation check**: required components per endpoint (endpoint protection agent, EDR
  sensor, Advanced Risk Telemetry, a product such as Server & Workload Protection) and agent
  version status; outdated components only count after a grace period, so pattern rollouts do
  not cause alarms.
- **Security findings for the security team**: alerts, cases, posture, risk and CVE services
  carry the service label `trendai/audience:security`, so they can be notified separately
  from operations; every state can be changed per service.
- **Optional areas**: sandbox quota, cloud accounts and Kubernetes clusters.
- **Configurable** with check parameter rules for every service; regional API domains or a
  custom URL, API key from the Checkmk password store, HTTP proxy.
- **Efficient**: one cache per data area with its own interval (about 1000 endpoints and full
  CVE data in seconds after the first run); an error in one area does not affect the others.
- **Host and service labels** (`trendai/…`) for endpoint type, tenant and audience, usable in
  rules, views and notifications.
- **HW/SW inventory** of the endpoints (endpoint data, agent, endpoint protection, EDR
  sensor) and of the tenant.
- **Metrics and graphs** for all counters and scores, plus **five dashboards**: overview,
  Protection & Patching, Servers, Clients and Coverage (hosts without agent).

### Screenshots

The [dashboards](#dashboards) with fictitious demo data:

**TrendAI Vision One**

![Dashboard TrendAI Vision One: service states, top lists, risk categories, key figures, alerts, cases and risk distribution](screenshots/dashboard-overview.png)

**TrendAI Vision One - Protection & Patching**

![Dashboard Protection & Patching: protection gaps, patch times, key figures, top lists and endpoints without agent or sensor](screenshots/dashboard-protection-patching.png)

**TrendAI Vision One - Servers** (the Clients dashboard has the same layout)

![Dashboard Servers: service states, top lists and problems of the endpoint services](screenshots/dashboard-servers.png)

**TrendAI Vision One - Coverage**

![Dashboard Coverage: Windows and Linux hosts not in Vision One, endpoints without endpoint protection agent or EDR sensor](screenshots/dashboard-coverage.png)

## Services

On the Vision One host (the host with the special agent rule):

| Service | Default states |
|---|---|
| TrendAI API | API not available CRIT; data area failing WARN; cached data older than 3x interval WARN; area not licensed OK with note |
| TrendAI API Key *name* | expires in < 30 d WARN, < 7 d CRIT, expired CRIT |
| TrendAI Security Posture | risk index ≥ 40 WARN, ≥ 70 CRIT |
| TrendAI Risk Exposure / Attack / Security Configuration | level high WARN (state per level configurable) |
| TrendAI CVE Overview | WARN by default (CRIT configurable): internet-facing CVEs, vulnerable endpoint rate > 20 % |
| TrendAI Workbench Alerts | open alerts: critical CRIT, high WARN |
| TrendAI Cases | open cases: P0 CRIT, P1 WARN |
| TrendAI Endpoints | disconnected ≥ 5 % WARN, ≥ 10 % CRIT (optionally servers only); outdated ≥ 10 % WARN (outdated components after a grace period of 1 d); risk distribution of the endpoints (metrics only) |
| TrendAI Sandbox Quota | remaining < 20 % WARN, < 10 % CRIT (area off by default) |
| TrendAI Cloud Account *provider name* | managed OK, outdated WARN, failed CRIT (area off by default) |
| TrendAI K8s Cluster *name* | HEALTHY OK, WARNING WARN, UNHEALTHY CRIT (area off by default) |

On every piggyback host (one per Vision One endpoint):

| Service | Default states |
|---|---|
| TrendAI Agent | agent off CRIT; last contact > 1 d / 3 d; last scan > 7 d / 14 d; outdated components (after a grace period of 1 d), update failed, end of life WARN; isolated CRIT |
| TrendAI EDR Sensor | disconnected or disabled WARN; last contact > 1 d / 3 d |
| TrendAI Workbench Alerts | open alerts of this host: critical CRIT, high WARN |
| TrendAI Risk Score | ≥ 70 WARN, ≥ 80 CRIT |
| TrendAI Vulnerabilities | ≥ 10 CVEs with high event risk WARN, ≥ 25 CRIT; exploit attempts WARN; WARN and CRIT configurable by number of CVEs per event risk level (high, medium, low); high exploit activity and a CVSS threshold can be switched on, all conditions can be limited to certain risk levels |

All thresholds and states can be changed with the check parameter rules
"TrendAI …" (Setup > Services > Service monitoring rules > Applications).

## Dashboards

The MKP ships five dashboards (Monitor > Applications). They use the responsive grid and the
top lists, bar charts, graphs and scatterplot need a commercial edition. Users need the
permission *See packaged dashboards* (granted to all roles by default).
The titles of the top lists link to a view with all hosts, sorted by the same value.

| Dashboard | Content |
|---|---|
| TrendAI Vision One | Current situation: service statistics, top 10 risk scores, high-risk CVEs and CVSS scores of all endpoints, risk categories, risk index, exploitable, vulnerable and internet-facing CVEs, workbench alerts, open cases, endpoint risk distribution (risk score 0, 1–49, 50–69, 70 or more) |
| TrendAI Vision One - Protection & Patching | Protection gaps, patch times, assessment coverage, legacy OS, outdated and isolated endpoints, agents without contact, scan age, list of all endpoints without agent or sensor |
| TrendAI Vision One - Servers | Endpoint services of hosts with label `trendai/endpoint_type:server` |
| TrendAI Vision One - Clients | Endpoint services of hosts with label `trendai/endpoint_type:desktop` |
| TrendAI Vision One - Coverage | Windows and Linux hosts monitored by Checkmk that are not in Vision One, endpoints without endpoint protection agent or EDR sensor |

The server and client dashboards rely on the host labels below, so the piggyback hosts need a
service discovery (for example the DCD option "Discover services during creation").

The Coverage dashboard compares host labels: a host with `cmk/os_family:windows` or `:linux`
(set by the Checkmk agent) but without `trendai/endpoint:yes` is not in Vision One.

- The host names in Checkmk and Vision One must match (piggyback host name options and
  translation), otherwise a protected host is listed as missing.
- With a limit on endpoint types or groups in the agent rule, the endpoints left out are listed
  as missing, too.
- Hosts without Checkmk agent are not listed. Labels change with the service discovery.
- Hosts that need no agent, such as appliances: set the host label `trendai/exempt:yes` to
  leave them out of the lists.

## Labels

All labels use the prefix `trendai/`. They only carry stable properties; changing values such
as connectivity, isolation or agent version stay in the service output, so they do not trigger
discovery changes.

Host labels:

| Label | Values | Host |
|---|---|---|
| `trendai/tenant` | `yes` | Vision One host |
| `trendai/endpoint` | `yes` | Endpoint (piggyback) hosts |
| `trendai/endpoint_type` | `server`, `desktop` | Endpoint hosts |
| `trendai/os_platform` | `windows`, `linux`, `mac`, `unix`, ... | Endpoint hosts |
| `trendai/epp_agent` | `yes`, `no` | Endpoint hosts |
| `trendai/edr_sensor` | `yes`, `no` | Endpoint hosts |
| `trendai/endpoint_group` | Endpoint group in Vision One (agent group, else sensor group) | Endpoint hosts |

Service labels (on every service of this plugin):

| Label | Values |
|---|---|
| `trendai/scope` | `tenant` (Vision One host), `endpoint` (piggyback hosts) |
| `trendai/area` | `api`, `api_keys`, `alerts`, `cases`, `posture`, `cves`, `endpoints`, `agent`, `edr`, `risk`, `sandbox`, `cloud_accounts`, `k8s` |
| `trendai/audience` | `security` (alerts, cases, posture, cves, risk), `operations` (all others) |

Example: a notification rule for the security team with the service label
`trendai/audience:security`.

## HW/SW inventory

Enable the option *HW/SW inventory data* in the special agent rule and the rule
*HW/SW inventory* for the hosts (for example by the host label `trendai/endpoint:yes`). The
plugin then adds stable properties below *Software > Applications > TrendAI*, with readable
titles (Inventory UI API, unstable in Checkmk 2.5). Operating system, CVEs, patterns and values that change
with every contact are not inventoried.

| Node | Host | Content |
|---|---|---|
| `endpoint` | Endpoint hosts | Agent GUID, endpoint name, type, serial number, IP addresses, last used IP, service gateway or proxy, licenses, security policy |
| `agent` | Endpoint hosts | Agent version, version status, update policy and status, version control policy |
| `endpoint_protection` | Endpoint hosts | Protection manager, endpoint group, policy, products, version, component version, component update policy and status, kernel support package |
| `edr_sensor` | Endpoint hosts | Endpoint group, products, version, advanced risk telemetry, component update policy and status, kernel support package |
| `cloud` | Endpoint hosts | Cloud provider, account ID, instance ID |
| `tenant` | Vision One host | API URL, special agent version |
| `api_keys` (table) | Vision One host | Name, role, status, expiry date |
| `cloud_accounts` (table) | Vision One host | Provider, name, account ID |
| `k8s_clusters` (table) | Vision One host | Name, cluster name, orchestrator, version |

## Endpoint types

The rule option *Endpoint types* limits the agent to servers or clients (desktops). The
endpoint list is filtered by the API; piggyback hosts, the endpoint summary and the mapping of
alerts, risk scores and CVEs then only cover the selected type. Risk scores and CVEs are still
fetched for the whole tenant, because the API offers no type filter there; devices of the
other type are listed as "without matching endpoint" in the service TrendAI API. Workbench
alerts, cases, posture and the CVE overview always cover the whole tenant.

The option *Endpoint groups* limits the agent further to the given endpoint groups of the
endpoint protection agent (exact names, combined with the endpoint type). Endpoints without
an endpoint protection agent are then excluded.

With a DCD connection and "Delete vanished hosts", restricting the type removes the hosts of
the other type.

## Installation

See [Install.md](Install.md) for installation, API key permissions, setup in Checkmk and a
manual test of the special agent.

## Data areas and caching

Each data area has its own cache interval; between two queries the agent uses its cache
(`~/tmp/check_mk/special_agents/agent_trendmicro_visionone/<host>/`).

| Area | API | Default |
|---|---|---|
| health | `/v3.0/healthcheck/connectivity` | every run |
| endpoints | `/v3.0/endpointSecurity/endpoints` | every run |
| alerts | `/v3.0/workbench/alerts` (open, created in the last 30 days) | every run |
| cases | `/v3.0/caseManagement/cases` (open) | 5 min |
| risk | `/v3.0/asrm/attackSurfaceDevices` (devices with agent or sensor) | 60 min |
| cves | `/v3.0/asrm/vulnerableDevices` | 60 min |
| posture | `/v3.0/asrm/securityPosture`, `/v3.0/asrm/internetFacingAssetVulnerabilities` | 60 min |
| api_keys | `/v3.0/iam/apiKeys` | 6 h |
| sandbox | `/v3.0/sandbox/submissionUsage` | 15 min, off |
| cloud_accounts | `/v3.0/cam/*` | 6 h, off |
| k8s | `/v3.0/containerSecurity/kubernetesClusters` | 15 min, off |

Error handling:

- An area that fails (network, HTTP 5xx, 429 after retries) keeps its last cached data and is
  reported in *TrendAI API*. Other areas are not affected.
- HTTP 403 (missing role or license) marks the area as *not available*: no services, no
  warning. The answer is cached for the area's interval.
- HTTP 401 (invalid key) makes the agent fail, so the *Check_MK* service of the Vision One
  host goes CRIT.
- HTTP 429 is retried up to three times, respecting `Retry-After` (max. 30 s per wait).

The CVE data of a tenant with ~1000 endpoints is large (about 200 MB per full query). The
agent reduces it while reading and keeps at most 50 CVEs per host (sorted by severity); the
counts per risk level are computed over all CVEs. The pre-filter in the rule (minimum CVSS,
risk level, mitigation status) reduces the amount of data further.

### Mapping of alerts, risk and CVEs to hosts

- Alerts: impact scope entities of type `host`, by agent GUID (case-insensitive), otherwise by
  host name. Entities that only carry an IP address are counted on the Vision One host only.
- Risk scores and CVEs: device ID (equal to the agent GUID), otherwise by device name.
- If two endpoints map to the same host name, the one with the most recent contact wins.

## Security

- The API key is passed to the agent as a password store reference (`--apikey-id`); it does
  not appear in the process table, in the agent output or in the cache.
  This uses `cmk.password_store.v1_unstable`, which Checkmk plans to make stable in 3.0.
- The agent follows `nextLink` only to the configured API host.

## Requirements

Checkmk 2.5.0p1 or later (tested with 2.5.0p15). Developed against the Vision One Public API v3.0.

## License

GNU General Public License v2, see [LICENSE](LICENSE).
