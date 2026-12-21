#!/usr/bin/env python3
"""Rule for the special agent "TrendAI Vision One"."""

from cmk.rulesets.v1 import Help, Label, Message, Title
from cmk.rulesets.v1.form_specs import (
    BooleanChoice,
    CascadingSingleChoice,
    CascadingSingleChoiceElement,
    DefaultValue,
    DictElement,
    Dictionary,
    FixedValue,
    Float,
    Integer,
    List,
    MatchingScope,
    MultipleChoice,
    MultipleChoiceElement,
    Password,
    Proxy,
    RegularExpression,
    SingleChoice,
    SingleChoiceElement,
    String,
    TimeMagnitude,
    TimeSpan,
    migrate_to_password,
    migrate_to_proxy,
    validators,
)
from cmk.rulesets.v1.rule_specs import SpecialAgent, Topic

REGIONS = (
    ("us", Title("United States (api.xdr.trendmicro.com)")),
    ("germany", Title("Germany (api.eu.xdr.trendmicro.com)")),
    ("singapore", Title("Singapore (api.sg.xdr.trendmicro.com)")),
    ("japan", Title("Japan (api.xdr.trendmicro.co.jp)")),
    ("australia", Title("Australia (api.au.xdr.trendmicro.com)")),
    ("india", Title("India (api.in.xdr.trendmicro.com)")),
    ("uae", Title("United Arab Emirates (api.mea.xdr.trendmicro.com)")),
    ("uk", Title("United Kingdom (api.uk.xdr.trendmicro.com)")),
    ("canada", Title("Canada (api.ca.xdr.trendmicro.com)")),
    ("south_africa", Title("South Africa (api.za.xdr.trendmicro.com)")),
    ("indonesia", Title("Indonesia (api.id.xdr.trendmicro.com)")),
)

# area, title, enabled by default, default interval (s), help
AREAS = (
    ("endpoints", Title("Endpoints (agent and sensor status, piggyback)"), True, 0, None),
    ("alerts", Title("Workbench alerts"), True, 0, None),
    ("cases", Title("Cases"), True, 300, None),
    ("risk", Title("Risk scores of devices (CREM)"), True, 3600, True),
    ("cves", Title("Vulnerable devices / CVEs (CREM)"), True, 3600, True),
    ("posture", Title("Security posture and internet-facing CVEs (CREM)"), True, 3600, True),
    ("sandbox", Title("Sandbox submission quota"), False, 900, None),
    ("api_keys", Title("API keys"), True, 21600, None),
    ("cloud_accounts", Title("Cloud accounts"), False, 21600, None),
    ("k8s", Title("Kubernetes clusters (Container Security)"), False, 900, None),
)

CREM_HELP = Help(
    "Needs Cyber Risk Exposure Management (Flex credits allocated) and the role permission "
    "'Dashboards & Reports > Reports: Configure and download, View'. Without them the area is "
    "reported as not available."
)

_HOSTNAME_PART = validators.MatchRegex(
    r"^[A-Za-z0-9._-]*$",
    error_msg=Message("Only letters, digits, dot, underscore and hyphen are allowed."),
)


def _area_choice(title: Title, enabled: bool, interval: int, crem: bool | None):
    return CascadingSingleChoice(
        title=title,
        help_text=CREM_HELP if crem else None,
        prefill=DefaultValue("enabled" if enabled else "disabled"),
        elements=[
            CascadingSingleChoiceElement(
                name="enabled",
                title=Title("Enabled, cache interval"),
                parameter_form=TimeSpan(
                    help_text=Help("0 means: query the API on every agent run."),
                    displayed_magnitudes=[
                        TimeMagnitude.HOUR,
                        TimeMagnitude.MINUTE,
                        TimeMagnitude.SECOND,
                    ],
                    prefill=DefaultValue(float(interval)),
                    custom_validate=(validators.NumberInRange(min_value=0, max_value=86400),),
                ),
            ),
            CascadingSingleChoiceElement(
                name="disabled",
                title=Title("Disabled"),
                parameter_form=FixedValue(value=None),
            ),
        ],
    )


def _parameter_form() -> Dictionary:
    return Dictionary(
        title=Title("TrendAI Vision One"),
        help_text=Help(
            "Monitors a TrendAI (Trend Micro) Vision One tenant via the Public API v3.0. "
            "Tenant services are created on this host, endpoint services via piggyback on "
            "hosts named like the endpoints."
        ),
        elements={
            "region": DictElement(
                required=True,
                parameter_form=CascadingSingleChoice(
                    title=Title("Region (API domain)"),
                    prefill=DefaultValue("region"),
                    elements=[
                        CascadingSingleChoiceElement(
                            name="region",
                            title=Title("Predefined region"),
                            parameter_form=SingleChoice(
                                elements=[
                                    SingleChoiceElement(name=name, title=title)
                                    for name, title in REGIONS
                                ],
                                prefill=DefaultValue("germany"),
                            ),
                        ),
                        CascadingSingleChoiceElement(
                            name="custom",
                            title=Title("Custom URL"),
                            parameter_form=String(
                                help_text=Help(
                                    "Base URL without path, e.g. https://api.xdr.trendmicro.com"
                                ),
                                custom_validate=(
                                    validators.Url(
                                        [validators.UrlProtocol.HTTPS],
                                        error_msg=Message("Enter an https:// URL."),
                                    ),
                                ),
                            ),
                        ),
                    ],
                ),
            ),
            "api_key": DictElement(
                required=True,
                parameter_form=Password(
                    title=Title("API key"),
                    help_text=Help(
                        "TrendAI API key (Administration > API Keys). The role needs read "
                        "access to Endpoint Inventory, Workbench, Case Management and, for the "
                        "optional areas, Cloud Accounts, Container Security, Sandbox and API Keys."
                    ),
                    migrate=migrate_to_password,
                ),
            ),
            "timeout": DictElement(
                parameter_form=Integer(
                    title=Title("Request timeout"),
                    unit_symbol="s",
                    prefill=DefaultValue(30),
                    custom_validate=(validators.NumberInRange(min_value=1, max_value=300),),
                ),
            ),
            "proxy": DictElement(
                parameter_form=Proxy(title=Title("HTTP proxy"), migrate=migrate_to_proxy),
            ),
            "verify_tls": DictElement(
                parameter_form=BooleanChoice(
                    title=Title("TLS certificate verification"),
                    label=Label("Verify the server certificate"),
                    prefill=DefaultValue(True),
                ),
            ),
            "areas": DictElement(
                parameter_form=Dictionary(
                    title=Title("Data areas and cache intervals"),
                    help_text=Help(
                        "Each area is queried at most once per interval; in between the agent "
                        "uses its cache. If a query fails, the last cached data is used and the "
                        "error is shown in the service 'TrendAI API'."
                    ),
                    elements={
                        name: DictElement(
                            required=True,
                            parameter_form=_area_choice(title, enabled, interval, crem),
                        )
                        for name, title, enabled, interval, crem in AREAS
                    },
                ),
            ),
            "alerts": DictElement(
                parameter_form=Dictionary(
                    title=Title("Workbench alerts"),
                    elements={
                        "lookback_days": DictElement(
                            required=True,
                            parameter_form=Integer(
                                title=Title("Only alerts created in the last"),
                                unit_symbol="days",
                                prefill=DefaultValue(30),
                                custom_validate=(
                                    validators.NumberInRange(min_value=1, max_value=365),
                                ),
                            ),
                        ),
                        "statuses": DictElement(
                            required=True,
                            parameter_form=MultipleChoice(
                                title=Title("Alert status considered open"),
                                elements=[
                                    MultipleChoiceElement(name="open", title=Title("Open")),
                                    MultipleChoiceElement(
                                        name="in_progress", title=Title("In progress")
                                    ),
                                ],
                                prefill=DefaultValue(["open", "in_progress"]),
                                custom_validate=(validators.LengthInRange(min_value=1),),
                            ),
                        ),
                    },
                ),
            ),
            "cve_filter": DictElement(
                parameter_form=Dictionary(
                    title=Title("CVE pre-filter (server side)"),
                    help_text=Help(
                        "Reduces the amount of CVE data fetched. Devices are only listed if at "
                        "least one CVE matches; only matching CVEs are counted."
                    ),
                    elements={
                        "min_cvss": DictElement(
                            parameter_form=Float(
                                title=Title("Minimum CVSS score"),
                                prefill=DefaultValue(7.0),
                                custom_validate=(
                                    validators.NumberInRange(min_value=0.0, max_value=10.0),
                                ),
                            )
                        ),
                        "risk_levels": DictElement(
                            parameter_form=MultipleChoice(
                                title=Title("Only event risk levels"),
                                elements=[
                                    MultipleChoiceElement(name=level, title=Title(label))
                                    for level, label in (
                                        ("high", "High"),
                                        ("medium", "Medium"),
                                        ("low", "Low"),
                                    )
                                ],
                                custom_validate=(validators.LengthInRange(min_value=1),),
                            )
                        ),
                        "mitigation_statuses": DictElement(
                            parameter_form=MultipleChoice(
                                title=Title("Only mitigation status"),
                                elements=[
                                    MultipleChoiceElement(name=status, title=Title(label))
                                    for status, label in (
                                        ("new", "New"),
                                        ("in_progress", "In progress"),
                                        ("accepted", "Accepted"),
                                        ("dismissed", "Dismissed"),
                                        ("mitigated", "Mitigated"),
                                        ("closed", "Closed"),
                                    )
                                ],
                                custom_validate=(validators.LengthInRange(min_value=1),),
                            )
                        ),
                    },
                ),
            ),
            "api_key_regex": DictElement(
                parameter_form=RegularExpression(
                    title=Title("Monitor only API keys whose name matches"),
                    predefined_help_text=MatchingScope.INFIX,
                ),
            ),
            "endpoint_types": DictElement(
                parameter_form=MultipleChoice(
                    title=Title("Endpoint types"),
                    help_text=Help(
                        "Only fetch endpoints of these types. This limits the piggyback hosts and "
                        "the endpoint summary. Risk scores and CVEs are still fetched for the "
                        "whole tenant and only mapped to the selected endpoints. Alerts, cases, "
                        "posture and the CVE overview always cover the whole tenant."
                    ),
                    elements=[
                        MultipleChoiceElement(name="server", title=Title("Servers")),
                        MultipleChoiceElement(name="desktop", title=Title("Clients (desktops)")),
                    ],
                    prefill=DefaultValue(["server", "desktop"]),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "endpoint_groups": DictElement(
                parameter_form=List(
                    title=Title("Endpoint groups"),
                    help_text=Help(
                        "Only fetch endpoints of these endpoint groups (the group of the endpoint "
                        "protection agent in Vision One, exact name). Endpoints without an "
                        "endpoint protection agent are then excluded. Risk scores and CVEs are "
                        "still fetched for the whole tenant and only mapped to these endpoints."
                    ),
                    element_template=String(
                        title=Title("Group name"),
                        custom_validate=(validators.LengthInRange(min_value=1),),
                    ),
                    add_element_label=Label("Add group"),
                    no_element_label=Label("All groups"),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "inventory": DictElement(
                parameter_form=BooleanChoice(
                    title=Title("HW/SW inventory data"),
                    label=Label("Enabled"),
                    help_text=Help(
                        "Adds stable properties of the endpoints (agent, endpoint protection, "
                        "EDR sensor, cloud) and of the tenant (API keys, cloud accounts, "
                        "Kubernetes clusters) below Software > Applications > TrendAI. The "
                        "inventory is only stored for hosts with the rule 'HW/SW inventory'."
                    ),
                    prefill=DefaultValue(True),
                ),
            ),
            "piggyback": DictElement(
                parameter_form=Dictionary(
                    title=Title("Piggyback host names"),
                    help_text=Help(
                        "Endpoint data is written as piggyback data for a host named like the "
                        "endpoint. Checkmk's rule 'Hostname translation for piggybacked hosts' "
                        "can be used in addition."
                    ),
                    elements={
                        "disabled": DictElement(
                            parameter_form=FixedValue(
                                value=True,
                                title=Title("Do not create piggyback data"),
                                label=Label("No piggyback data"),
                            )
                        ),
                        "name_field": DictElement(
                            parameter_form=SingleChoice(
                                title=Title("Host name source"),
                                elements=[
                                    SingleChoiceElement(
                                        name="endpoint_name", title=Title("Endpoint name")
                                    ),
                                    SingleChoiceElement(
                                        name="display_name",
                                        title=Title("Display name (falls back to endpoint name)"),
                                    ),
                                ],
                                prefill=DefaultValue("endpoint_name"),
                            )
                        ),
                        "lowercase": DictElement(
                            parameter_form=BooleanChoice(
                                title=Title("Lower case"),
                                label=Label("Convert host names to lower case"),
                                prefill=DefaultValue(True),
                            )
                        ),
                        "strip_domain": DictElement(
                            parameter_form=BooleanChoice(
                                title=Title("Strip domain"),
                                label=Label("Use only the part before the first dot"),
                                prefill=DefaultValue(False),
                            )
                        ),
                        "prefix": DictElement(
                            parameter_form=String(
                                title=Title("Prefix"), custom_validate=(_HOSTNAME_PART,)
                            )
                        ),
                        "suffix": DictElement(
                            parameter_form=String(
                                title=Title("Suffix"), custom_validate=(_HOSTNAME_PART,)
                            )
                        ),
                    },
                ),
            ),
        },
    )


rule_spec_trendmicro_visionone = SpecialAgent(
    name="trendmicro_visionone",
    title=Title("TrendAI Vision One"),
    topic=Topic.APPLICATIONS,
    parameter_form=_parameter_form,
    help_text=Help(
        "Special agent for TrendAI (Trend Micro) Vision One: endpoint agents and sensors, "
        "Workbench alerts, cases, risk scores, CVEs, security posture and more."
    ),
)
