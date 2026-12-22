# Changelog

## 2.5.8 - 2026-12-22

- New dashboard "TrendAI Vision One - Coverage": Windows and Linux hosts monitored by Checkmk
  that are not in Vision One, and endpoints without endpoint protection agent or EDR sensor.
  Hosts with the label `trendai/exempt:yes` are left out of the lists.

## 2.5.7 - 2026-12-22

- **Changed default levels** of TrendAI Vulnerabilities: WARN from 10 and CRIT from 25 CVEs with
  high event risk (before: WARN from one, never CRIT). Exploit attempts are still WARN from one
  CVE. For the old behavior set a rule with WARN at 1 and no CRIT level. Rules that set the
  number of high-risk CVEs, or the older options "High event risk" or "State of a finding",
  keep their effect.

## 2.5.6 - 2026-12-22

- Dashboards: the titles of the top lists link to a view with all hosts of the list, sorted by
  the same value.
- TrendAI Vulnerabilities: WARN and CRIT levels for the number of CVEs with high, medium and low
  event risk, each optional. Default as before: WARN from one high-risk CVE, medium and low are
  not rated.
- TrendAI Vulnerabilities: exploit attempts, high global exploit activity and the CVSS threshold
  can be limited to CVEs of certain event risk levels, for example to ignore medium and low
  CVEs completely. After the update this takes effect with the next CVE query (cache interval,
  60 minutes by default).
- The rule options "High event risk" and "State of a finding" of this service are replaced.
  Existing rules keep their effect and are converted when they are saved again.

## 2.5.5 - 2026-12-22

- TrendAI Risk Score: real risk scores for all endpoints with agent or sensor. The agent now
  reads the list of all managed devices (`attackSurfaceDevices`) instead of the high-risk list,
  which only contains devices with a score of 70 or more; all other endpoints showed "No
  elevated risk reported" and score 0. The risk distribution and the mean risk score of the
  service TrendAI Endpoints were wrong for the same reason.
- **Changed default levels** of TrendAI Risk Score: WARN 70, CRIT 80 (before: 50 and 70).
  Check your own rules: a WARN level of 50 had no effect before and may now affect most
  endpoints.
- Endpoints without a risk score show "No risk score reported" and no longer report score 0.
- Dashboard Protection & Patching: a list of all endpoints without agent or sensor replaces the
  top list "Most CVEs with high global exploit activity" (still part of the dashboards Servers
  and Clients).
- Dashboard TrendAI Vision One: the title link of "Risk categories" opened an empty search.

## 2.5.4 - 2026-12-22

- Same content as 2.5.3. The release 2.5.3 on GitHub was published without the MKP file
  (immutable release), use this release instead.

## 2.5.3 - 2026-12-21

- Risk distribution of the endpoints: the service TrendAI Endpoints counts the endpoints by
  risk score (0, 1-49, 50-69, 70 or more) and reports the mean risk score of all endpoints
  as metrics (graphs "Endpoint risk distribution" and "Mean risk score of all endpoints").
- Dashboard TrendAI Vision One: the graph "Endpoint risk distribution" replaces the
  scatterplot "Risk scores of all endpoints". The Checkmk scatterplot leaves out endpoints
  with risk score 0 and excludes them from mean and median, so it showed only a few
  endpoints and far too high averages.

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
