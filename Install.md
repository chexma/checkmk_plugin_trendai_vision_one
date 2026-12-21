# Installation of the TrendAI Vision One special agent

Requirements: Checkmk 2.5.0p1 or later (tested with 2.5.0p15), Vision One Public API v3.0. The dashboards
use the responsive grid and need a commercial edition.

## Installation steps

1. Install the MKP: `mkp add trendmicro_visionone-<version>.mkp && mkp enable trendmicro_visionone`
   (or Setup > Maintenance > Extension packages).
2. Create an API key in Vision One (Administration > API Keys) with a role that may read:
   - *Endpoint Inventory: View* (endpoints)
   - *Agentic SIEM and XDR > Workbench: View, filter, and search* (alerts)
   - *Workflow and Automation > Case Management: View* (cases)
   - *Administration > API Keys: View* (API key expiry)
   - for risk, CVEs and posture: **Cyber Risk Exposure Management** must be licensed
     (Flex credits allocated) and the role needs *Dashboards & Reports > Reports:
     Configure and download, View* and, for the security posture, *Third-party auditing
     (API only)*
   - optional: *Threat Intelligence > Sandbox Analysis: View, filter, and search*,
     *Cloud Accounts: View*, *Container Security: View*
3. Store the key in the Checkmk password store (recommended) or enter it in the rule.
4. Create a host for the tenant (e.g. `visionone`, no IP address needed, agent type
   "Configured API integrations, no Checkmk agent").
5. Create the rule *Setup > Agents > Other integrations > Applications > TrendAI Vision One*
   for this host: choose the **region** (or a custom URL) and the **API key**.
6. Run the service discovery on the Vision One host.
7. For endpoint services: the Checkmk hosts must be named like the endpoints and have
   piggyback data enabled. Use the piggyback options of the rule (lower case, strip domain,
   prefix/suffix) and, if needed, the Checkmk rule *Hostname translation for piggybacked
   hosts*. Hosts can also be created automatically with the Dynamic Configuration Daemon
   (commercial editions).

## Manual test

```bash
~/local/lib/python3/cmk_addons/plugins/trendmicro_visionone/libexec/agent_trendmicro_visionone \
    --hostname visionone --region germany --apikey-id <id>:$OMD_ROOT/var/check_mk/passwords_merged \
    --sections health,endpoints --no-cache --debug
```

`--sections` restricts a run to some areas, `--no-cache` ignores fresh cache entries.
