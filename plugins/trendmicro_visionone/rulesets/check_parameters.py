#!/usr/bin/env python3
"""Check parameter rulesets of the Vision One services."""

from collections.abc import Mapping, Sequence

from cmk.rulesets.v1 import Help, Label, Message, Title
from cmk.rulesets.v1.form_specs import (
    BooleanChoice,
    CascadingSingleChoice,
    CascadingSingleChoiceElement,
    DefaultValue,
    DictElement,
    Dictionary,
    FieldSize,
    FixedValue,
    Float,
    FormSpec,
    InputHint,
    Integer,
    LevelDirection,
    MultipleChoice,
    MultipleChoiceElement,
    Percentage,
    ServiceState,
    SimpleLevels,
    SingleChoice,
    SingleChoiceElement,
    String,
    TimeMagnitude,
    TimeSpan,
    validators,
)
from cmk.rulesets.v1.rule_specs import (
    CheckParameters,
    HostAndItemCondition,
    HostCondition,
    Topic,
)
from cmk_addons.plugins.trendmicro_visionone.lib.vulnerability_params import (
    migrate_vulnerability_params,
)

DAYS = [TimeMagnitude.DAY, TimeMagnitude.HOUR]


# ---------------------------------------------------------------------------
# building blocks
# ---------------------------------------------------------------------------


def _state(title: Title, default: int, help_text: Help | None = None) -> DictElement:
    return DictElement(
        parameter_form=ServiceState(
            title=title, help_text=help_text, prefill=DefaultValue(default)
        ),
    )


def _states(title: Title, entries: Sequence[tuple[str, str, int]], help_text: Help | None = None):
    return DictElement(
        parameter_form=Dictionary(
            title=title,
            help_text=help_text,
            elements={
                key: DictElement(
                    required=True,
                    parameter_form=ServiceState(title=Title(label), prefill=DefaultValue(default)),
                )
                for key, label, default in entries
            },
        ),
    )


def _age_levels(title: Title, warn_days: float, crit_days: float) -> DictElement:
    return DictElement(
        parameter_form=SimpleLevels(
            title=title,
            level_direction=LevelDirection.UPPER,
            form_spec_template=TimeSpan(displayed_magnitudes=DAYS),
            prefill_fixed_levels=DefaultValue((warn_days * 86400.0, crit_days * 86400.0)),
        ),
    )


def _optional(title: Title, form: FormSpec, enabled: bool, help_text: Help | None = None):
    """Optional threshold that can also be switched off explicitly."""
    return DictElement(
        parameter_form=CascadingSingleChoice(
            title=title,
            help_text=help_text,
            prefill=DefaultValue("enabled" if enabled else "disabled"),
            elements=[
                CascadingSingleChoiceElement(
                    name="enabled", title=Title("Warn at"), parameter_form=form
                ),
                CascadingSingleChoiceElement(
                    name="disabled", title=Title("Disabled"), parameter_form=FixedValue(value=None)
                ),
            ],
        ),
    )


def _vision_one_host(
    name: str,
    title: Title,
    form,
    item: Title | None = None,
) -> CheckParameters:
    return CheckParameters(
        name=f"trendmicro_visionone_{name}",
        title=title,
        topic=Topic.APPLICATIONS,
        parameter_form=form,
        condition=HostAndItemCondition(item_title=item) if item else HostCondition(),
    )


# Inline help of the rule form
FINDINGS_HELP = Help(
    "This service reports to the security team, so its findings are WARN by default. Every "
    "condition below is a finding; set 'State of a finding' to CRIT where findings must "
    "alert, for example with a rule for selected hosts. Missing data is never more than WARN."
)


def _finding_state() -> DictElement:
    return DictElement(
        parameter_form=SingleChoice(
            title=Title("State of a finding"),
            help_text=Help("State of every condition below that is met. Default: WARN."),
            elements=[
                SingleChoiceElement(name="warn", title=Title("WARN")),
                SingleChoiceElement(name="crit", title=Title("CRIT")),
            ],
            prefill=DefaultValue("warn"),
        ),
    )


SEVERITIES = (
    ("critical", "Critical", 2),
    ("high", "High", 1),
    ("medium", "Medium", 0),
    ("low", "Low", 0),
)


# ---------------------------------------------------------------------------
# Vision One host
# ---------------------------------------------------------------------------


def _api_form() -> Dictionary:
    return Dictionary(
        elements={
            "error_state": _state(
                Title("State if a data area cannot be queried"),
                1,
                Help("The last cached data is used meanwhile."),
            ),
            "not_available_state": _state(
                Title("State if a data area is not available (missing license or role)"), 0
            ),
            "stale_factor": DictElement(
                parameter_form=Float(
                    title=Title("Data is outdated after this multiple of the cache interval"),
                    prefill=DefaultValue(3.0),
                    custom_validate=(validators.NumberInRange(min_value=1.0),),
                ),
            ),
            "stale_state": _state(Title("State if cached data is outdated"), 1),
        }
    )


rule_spec_trendmicro_visionone_api = _vision_one_host("api", Title("TrendAI API"), _api_form)


def _api_key_form() -> Dictionary:
    return Dictionary(
        elements={
            "expiry_levels": DictElement(
                parameter_form=SimpleLevels(
                    title=Title("Time until expiry"),
                    level_direction=LevelDirection.LOWER,
                    form_spec_template=TimeSpan(displayed_magnitudes=DAYS),
                    prefill_fixed_levels=DefaultValue((30 * 86400.0, 7 * 86400.0)),
                ),
            ),
            "disabled_state": _state(Title("State of a disabled API key"), 0),
        }
    )


rule_spec_trendmicro_visionone_api_key = _vision_one_host(
    "api_key", Title("TrendAI API keys"), _api_key_form, Title("API key name")
)


def _posture_form() -> Dictionary:
    return Dictionary(
        elements={
            "risk_index_levels": DictElement(
                parameter_form=SimpleLevels(
                    title=Title("Risk index"),
                    level_direction=LevelDirection.UPPER,
                    form_spec_template=Float(),
                    prefill_fixed_levels=DefaultValue((40.0, 70.0)),
                ),
            ),
        },
    )


rule_spec_trendmicro_visionone_posture = _vision_one_host(
    "posture", Title("TrendAI security posture"), _posture_form
)


def _risk_category_form() -> Dictionary:
    return Dictionary(
        elements={
            "level_states": _states(
                Title("State per risk level"),
                (("high", "High", 1), ("medium", "Medium", 0), ("low", "Low", 0)),
            ),
        }
    )


rule_spec_trendmicro_visionone_risk_category = _vision_one_host(
    "risk_category",
    Title("TrendAI risk category (exposure, attack, security configuration)"),
    _risk_category_form,
    Title("Risk category"),
)


def _cve_overview_form() -> Dictionary:
    return Dictionary(
        help_text=FINDINGS_HELP,
        elements={
            "finding_state": _finding_state(),
            "vulnerable_endpoint_rate": _optional(
                Title("Rate of endpoints with highly exploitable CVEs"),
                Percentage(prefill=DefaultValue(20.0)),
                True,
            ),
            "internet_facing_state": DictElement(
                parameter_form=SingleChoice(
                    title=Title("If internet-facing assets have CVEs"),
                    elements=[
                        SingleChoiceElement(name="warn", title=Title("Report as finding")),
                        SingleChoiceElement(name="ok", title=Title("Ignore (OK)")),
                    ],
                    prefill=DefaultValue("warn"),
                ),
            ),
            "internet_risk_levels": DictElement(
                parameter_form=MultipleChoice(
                    title=Title("Internet-facing CVEs with these risk levels count"),
                    elements=[
                        MultipleChoiceElement(name=n, title=Title(t))
                        for n, t in (("high", "High"), ("medium", "Medium"), ("low", "Low"))
                    ],
                    prefill=DefaultValue(["high", "medium", "low"]),
                ),
            ),
        },
    )


rule_spec_trendmicro_visionone_cve_overview = _vision_one_host(
    "cve_overview", Title("TrendAI CVE overview"), _cve_overview_form
)


def _alerts_form() -> Dictionary:
    return Dictionary(
        elements={
            "severity_states": _states(
                Title("State if there is at least one open alert of severity"), SEVERITIES
            )
        }
    )


rule_spec_trendmicro_visionone_alerts = _vision_one_host(
    "alerts", Title("TrendAI Workbench alerts"), _alerts_form
)


def _cases_form() -> Dictionary:
    return Dictionary(
        elements={
            "priority_states": _states(
                Title("State if there is at least one open case of priority"),
                (("P0", "P0", 2), ("P1", "P1", 1), ("P2", "P2", 0), ("P3", "P3", 0)),
            )
        }
    )


rule_spec_trendmicro_visionone_cases = _vision_one_host(
    "cases", Title("TrendAI cases"), _cases_form
)


def _component_grace() -> DictElement:
    return DictElement(
        parameter_form=TimeSpan(
            title=Title("Grace period for outdated components"),
            help_text=Help(
                "Trend Micro rolls out new components (patterns) regularly; most endpoints "
                "update within an hour. Outdated components count only after this time. "
                "Vision One does not report since when components are outdated, so the time "
                "starts when the check first sees them outdated. 0 disables the grace period."
            ),
            displayed_magnitudes=[TimeMagnitude.DAY, TimeMagnitude.HOUR, TimeMagnitude.MINUTE],
            prefill=DefaultValue(86400.0),
        ),
    )


def _endpoints_form() -> Dictionary:
    return Dictionary(
        elements={
            "disconnected_levels": DictElement(
                parameter_form=SimpleLevels(
                    title=Title("Disconnected endpoints (agent off or sensor disconnected)"),
                    level_direction=LevelDirection.UPPER,
                    form_spec_template=Percentage(),
                    prefill_fixed_levels=DefaultValue((5.0, 10.0)),
                ),
            ),
            "disconnected_types": DictElement(
                parameter_form=MultipleChoice(
                    title=Title("Endpoint types for the disconnected rate"),
                    help_text=Help(
                        "Leave empty for all endpoints. Desktops are often switched off, so "
                        "you may want to rate only servers."
                    ),
                    elements=[
                        MultipleChoiceElement(name="server", title=Title("Servers")),
                        MultipleChoiceElement(name="desktop", title=Title("Desktops")),
                    ],
                    prefill=DefaultValue([]),
                ),
            ),
            "outdated_warn": _optional(
                Title("Endpoints with outdated agent or components"),
                Percentage(prefill=DefaultValue(10.0)),
                True,
            ),
            "outdated_component_grace": _component_grace(),
        }
    )


rule_spec_trendmicro_visionone_endpoints = _vision_one_host(
    "endpoints", Title("TrendAI endpoints summary"), _endpoints_form
)


def _sandbox_form() -> Dictionary:
    return Dictionary(
        elements={
            "remaining_levels": DictElement(
                parameter_form=SimpleLevels(
                    title=Title("Remaining daily submissions"),
                    level_direction=LevelDirection.LOWER,
                    form_spec_template=Percentage(),
                    prefill_fixed_levels=DefaultValue((20.0, 10.0)),
                ),
            )
        }
    )


rule_spec_trendmicro_visionone_sandbox = _vision_one_host(
    "sandbox", Title("TrendAI sandbox quota"), _sandbox_form
)


def _cloud_form() -> Dictionary:
    return Dictionary(
        elements={
            "state_map": _states(
                Title("State per account state"),
                (("managed", "managed", 0), ("outdated", "outdated", 1), ("failed", "failed", 2)),
            )
        }
    )


rule_spec_trendmicro_visionone_cloud_accounts = _vision_one_host(
    "cloud_accounts", Title("TrendAI cloud accounts"), _cloud_form, Title("Provider and name")
)


def _k8s_form() -> Dictionary:
    return Dictionary(
        elements={
            "state_map": _states(
                Title("State per protection status"),
                (
                    ("HEALTHY", "HEALTHY", 0),
                    ("WARNING", "WARNING", 1),
                    ("UNHEALTHY", "UNHEALTHY", 2),
                    ("UNKNOWN", "UNKNOWN", 3),
                ),
            )
        }
    )


rule_spec_trendmicro_visionone_k8s_clusters = _vision_one_host(
    "k8s_clusters", Title("TrendAI Kubernetes clusters"), _k8s_form, Title("Cluster name")
)


# ---------------------------------------------------------------------------
# piggyback hosts
# ---------------------------------------------------------------------------


def _agent_form() -> Dictionary:
    return Dictionary(
        elements={
            "epp_off_state": _state(Title("State if the endpoint protection agent is off"), 2),
            "last_connected_levels": _age_levels(Title("Time since last connection"), 1, 3),
            "last_scanned_levels": _age_levels(Title("Time since last scan"), 7, 14),
            "version_status_states": _states(
                Title("State per agent version status"),
                (
                    ("updateFailed", "Update failed", 1),
                    ("agentEndOfLife", "Agent end of life", 1),
                    ("osVersionNotSupported", "OS (version) not supported", 1),
                    ("updateRecommended", "Update recommended", 0),
                    ("unknownVersions", "Unknown version status", 0),
                ),
            ),
            "outdated_component_state": _state(Title("State if components are outdated"), 1),
            "outdated_component_grace": _component_grace(),
            "isolation_state": _state(Title("State if the endpoint is isolated"), 2),
            "no_agent_state": _state(
                Title("State if the endpoint has neither agent nor sensor"), 1
            ),
            "required_components": DictElement(
                parameter_form=MultipleChoice(
                    title=Title("Required components"),
                    help_text=Help(
                        "Components every endpoint matching this rule must have. A missing "
                        "component sets the state below, so incomplete installations are "
                        "noticed. Use host labels (trendai/endpoint_type, "
                        "trendai/endpoint_group) as rule conditions for different requirements. "
                        "Endpoints with neither agent nor sensor use the state above."
                    ),
                    elements=[
                        MultipleChoiceElement(name="epp", title=Title("Endpoint protection agent")),
                        MultipleChoiceElement(name="edr", title=Title("EDR sensor")),
                        MultipleChoiceElement(
                            name="art", title=Title("Advanced Risk Telemetry (EDR sensor)")
                        ),
                    ],
                    prefill=DefaultValue(["epp", "edr"]),
                ),
            ),
            "required_product": DictElement(
                parameter_form=String(
                    title=Title("Required product of the endpoint protection agent"),
                    help_text=Help(
                        "Exact product name as shown in Vision One (case ignored), e.g. "
                        "'Server & Workload Protection' or 'Standard Endpoint Protection'."
                    ),
                    field_size=FieldSize.LARGE,
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "missing_component_state": _state(
                Title("State if a required component or product is missing"), 1
            ),
        }
    )


rule_spec_trendmicro_visionone_agent = _vision_one_host(
    "agent", Title("TrendAI agent (endpoint)"), _agent_form
)


def _edr_form() -> Dictionary:
    return Dictionary(
        elements={
            "disconnected_state": _state(Title("State if the sensor is disconnected"), 1),
            "disabled_state": _state(Title("State if the sensor is disabled"), 1),
            "last_connected_levels": _age_levels(Title("Time since last connection"), 1, 3),
        }
    )


rule_spec_trendmicro_visionone_edr_sensor = _vision_one_host(
    "edr_sensor", Title("TrendAI EDR sensor (endpoint)"), _edr_form
)


def _host_alerts_form() -> Dictionary:
    return Dictionary(
        elements={
            "severity_states": _states(
                Title("State if the host has at least one open alert of severity"), SEVERITIES
            )
        }
    )


rule_spec_trendmicro_visionone_host_alerts = _vision_one_host(
    "host_alerts", Title("TrendAI Workbench alerts (endpoint)"), _host_alerts_form
)


def _risk_form() -> Dictionary:
    return Dictionary(
        elements={
            "risk_score_levels": DictElement(
                parameter_form=SimpleLevels(
                    title=Title("Risk score"),
                    level_direction=LevelDirection.UPPER,
                    form_spec_template=Float(),
                    prefill_fixed_levels=DefaultValue((70.0, 80.0)),
                ),
            )
        }
    )


rule_spec_trendmicro_visionone_risk_score = _vision_one_host(
    "risk_score", Title("TrendAI risk score (endpoint)"), _risk_form
)


def _validate_count_levels(value: Mapping[str, object]) -> None:
    warn, crit = value.get("warn"), value.get("crit")
    if isinstance(warn, int) and isinstance(crit, int) and crit < warn:
        raise validators.ValidationError(
            Message("The CRIT level must not be lower than the WARN level.")
        )


def _cve_count(title: Title, warn: int, crit: int) -> DictElement:
    return DictElement(
        parameter_form=Dictionary(
            title=title,
            help_text=Help("Without WARN and CRIT the number is only shown, not rated."),
            elements={
                key: DictElement(
                    parameter_form=Integer(
                        title=Title(label),
                        prefill=DefaultValue(value),
                        custom_validate=(validators.NumberInRange(min_value=1),),
                    )
                )
                for key, label, value in (
                    ("warn", "WARN at", warn),
                    ("crit", "CRIT at", crit),
                )
            },
            no_elements_text=Message("Not rated"),
            custom_validate=(_validate_count_levels,),
        ),
    )


def _vulnerabilities_form() -> Dictionary:
    return Dictionary(
        help_text=Help(
            "This service reports to the security team. CVEs are rated by their number per event "
            "risk level (default: WARN from 10 and CRIT from 25 high-risk CVEs). The other "
            "conditions are WARN by default and can be limited to CVEs of certain risk levels. "
            "Missing data is never more than WARN."
        ),
        migrate=migrate_vulnerability_params,
        elements={
            "mitigation_statuses": DictElement(
                parameter_form=MultipleChoice(
                    title=Title("Count CVEs with mitigation status"),
                    elements=[
                        MultipleChoiceElement(name=n, title=Title(t))
                        for n, t in (
                            ("new", "New"),
                            ("in_progress", "In progress"),
                            ("accepted", "Accepted"),
                            ("dismissed", "Dismissed"),
                            ("mitigated", "Mitigated"),
                            ("closed", "Closed"),
                        )
                    ],
                    prefill=DefaultValue(["new", "in_progress"]),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "high_count": _cve_count(Title("Number of CVEs with high event risk"), 10, 25),
            "medium_count": _cve_count(Title("Number of CVEs with medium event risk"), 50, 100),
            "low_count": _cve_count(Title("Number of CVEs with low event risk"), 100, 200),
            "warn_on_exploit_high": DictElement(
                parameter_form=BooleanChoice(
                    title=Title("High global exploit activity"),
                    label=Label("Finding if at least one CVE is exploited a lot worldwide"),
                    prefill=DefaultValue(False),
                ),
            ),
            "warn_on_exploited": DictElement(
                parameter_form=BooleanChoice(
                    title=Title("Exploit attempts"),
                    label=Label("Finding if exploit attempts were seen for at least one CVE"),
                    prefill=DefaultValue(True),
                ),
            ),
            "cvss_threshold": _optional(
                Title("CVSS score"),
                Float(
                    prefill=DefaultValue(9.0), custom_validate=(validators.NumberInRange(0, 10),)
                ),
                False,
            ),
            "oldest_high_age": _optional(
                Title("Age of the oldest high-risk CVE"),
                TimeSpan(displayed_magnitudes=DAYS, prefill=InputHint(30 * 86400.0)),
                False,
            ),
            "condition_levels": DictElement(
                parameter_form=MultipleChoice(
                    title=Title("Event risk levels for exploit attempts, activity and CVSS"),
                    help_text=Help(
                        "Only CVEs with these event risk levels are rated by the conditions "
                        "exploit attempts, high global exploit activity and CVSS score. Select "
                        "only 'High' to ignore medium and low CVEs. All CVEs are still shown."
                    ),
                    elements=[
                        MultipleChoiceElement(name="high", title=Title("High")),
                        MultipleChoiceElement(name="medium", title=Title("Medium")),
                        MultipleChoiceElement(name="low", title=Title("Low")),
                    ],
                    prefill=DefaultValue(["high", "medium", "low"]),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "condition_state": DictElement(
                parameter_form=SingleChoice(
                    title=Title("State of the other conditions"),
                    help_text=Help(
                        "State if exploit attempts, high global exploit activity, the CVSS score "
                        "or the age of the oldest high-risk CVE is a finding. The numbers of "
                        "CVEs have their own WARN and CRIT levels. Default: WARN."
                    ),
                    elements=[
                        SingleChoiceElement(name="warn", title=Title("WARN")),
                        SingleChoiceElement(name="crit", title=Title("CRIT")),
                    ],
                    prefill=DefaultValue("warn"),
                ),
            ),
        },
    )


rule_spec_trendmicro_visionone_vulnerabilities = _vision_one_host(
    "vulnerabilities", Title("TrendAI vulnerabilities (endpoint)"), _vulnerabilities_form
)
