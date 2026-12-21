# Security policy

## Supported versions

Only the latest release of this Checkmk extension receives security fixes. Please update to
the latest version from the [releases page](https://github.com/chexma/checkmk_plugin_trendai_vision_one/releases)
before reporting.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them privately via
**Security > Report a vulnerability** in this repository (GitHub private vulnerability
reporting).

Please include:

- the affected version of the extension and of Checkmk,
- a description of the problem and its impact,
- steps to reproduce (without real API keys, tenant data or other secrets).

You will get an answer as soon as possible. Once a fix is released, the advisory is
published together with the release.

## Scope

In scope: the special agent, check plugins, rulesets and dashboards in this repository, for
example leaking the Vision One API key, unsafe handling of API responses or of the cache.

Out of scope: vulnerabilities in Checkmk itself (report them to Checkmk) and in TrendAI
Vision One (report them to Trend Micro).

## Handling of secrets

The special agent only reads from the Vision One API. The API key is passed as a Checkmk
password store reference and is not written to the process table, the agent output or the
cache. Never post API keys or tenant data in issues or reports.
