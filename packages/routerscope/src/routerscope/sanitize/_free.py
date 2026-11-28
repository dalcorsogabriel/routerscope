"""Free text that identifies customers and people: descriptions, banners, user names."""

from __future__ import annotations

import re

from routerscope.sanitize._lines import Rule, Stems, rule

# trailing ";" and Junos "## comment" / "/* comment */" after a value are not part of it
_END = r"(?=\s*;?\s*(?:##.*|/\*.*)?$)"
_REST = rf"(?P<v>\"[^\"]*\"|\S.*?){_END}"
_QSTR = r'(?P<v>"(?:[^"\\]|\\.)*"|\S+)'
_USER = r'(?P<v>"[^"]+"|[^\s{};"]+)'

# kind "desc" -> desc-N, kind "user" -> userN
FREE_RULES: tuple[tuple[Rule, str], ...] = (
    (
        rule("description", rf"(?<![\w.-])(?:description|remark)(?:[ \t]*:[ \t]*|[ \t]+){_REST}"),
        "desc",
    ),
    (
        rule(
            "snmp-contact-location",
            r"(?<![\w.-])(?:snmp-server\s+|snmp-agent\s+sys-info\s+|snmp\s+)"
            rf"(?:contact|location)(?:[ \t]*:[ \t]*|[ \t]+){_REST}",
        ),
        "desc",
    ),
    (
        rule(
            "snmp-block-text",
            rf"^\s*(?:contact|location)(?:[ \t]*:[ \t]*|[ \t]+){_REST}",
            ctx=r"^snmp\b",
        ),
        "desc",
    ),
    (
        rule(
            "header-file",
            rf"(?<![\w.-])header\s+\w+\s+file\s+{_REST}",
        ),
        "desc",
    ),
    (
        rule("system-contact-label", rf"^\s*(?:system\s+)?(?:contact|location)\s*:\s*{_REST}"),
        "desc",
    ),
    (
        rule(
            "junos-location",
            rf"(?<![\w-])location\s+(?:building|floor|rack|region|postal-code)\s+{_REST}",
        ),
        "desc",
    ),
    (
        rule(
            "junos-location-block",
            rf"^\s*(?:building|floor|rack|region|postal-code)\s+{_REST}",
            ctx=r"^location\b",
            parent_only=True,
        ),
        "desc",
    ),
    (rule("login-banner", rf"(?<![\w.-])(?:login|motd)-banner\s+{_REST}"), "desc"),
    (
        rule(
            "ros-text",
            r"(?<![\w.-])(?:comment|note|description|contact|location|supplicant-identity"
            r"|up-script|down-script|ssid|common-name|organization|unit)="
            r'(?P<v>"(?:[^"\\]|\\.)*"|\S+)',
        ),
        "desc",
    ),
    (
        rule(
            "sros-system-contact",
            r'^\s*(?:contact|location)\s+(?P<v>"[^"]*")',
            ctx=r"^system\b",
            parent_only=True,
        ),
        "desc",
    ),
    (
        rule(
            "call-home-identity",
            rf"^\s*(?:phone-number|street-address|customer-id|contract-id|(?:sp-)?organization-name)"
            rf"\s+{_REST}",
        ),
        "desc",
    ),
    (rule("vlan-name", rf"^\s*name\s+{_REST}", ctx=r"^vlan\b", parent_only=True), "desc"),
    (rule("username", rf"^\s*username\s+{_USER}"), "user"),
    (rule("local-user", rf"^\s*local-user\s+{_USER}"), "user"),
    (rule("junos-set-user", rf"(?<![\w-])login\s+user\s+{_USER}"), "user"),
    (rule("junos-user", rf"^\s*user\s+{_USER}", ctx=r"^login\b", parent_only=True), "user"),
    (
        rule(
            "sros-user", r'(?<![\w-])user\s+(?P<v>"[^"]+")', ctx=r"security|user-params|local-user"
        ),
        "user",
    ),
    (rule("ppp-user", rf"(?<![\w-])(?:sent-username|chap\s+hostname)\s+{_USER}"), "user"),
    (
        rule(
            "ros-user-name",
            r'(?<![\w.-])name=(?P<v>"[^"]*"|[^\s"]+)',
            ctx=(
                r"^/(?:ppp secret|ip hotspot user|user-manager user"
                r"|user(?!\s*[/ ]\s*(?:group|aaa|ssh-keys|settings)))"
            ),
            ros=True,
        ),
        "user",
    ),
    (rule("ros-user", r'(?<![\w.-])(?:user|username)=(?P<v>"[^"]*"|[^\s"]+)'), "user"),
    # --- people named in preambles, logs, prompts and SNMPv3 (second security review)
    (
        rule(
            "preamble-by",
            r"(?<![\w-])(?:last\s+(?:configuration\s+(?:change|was\s+updated)|commit|changed)"
            r"|nvram\s+config\s+last\s+updated|configured\s+from)\b[^\r\n]*?\sby\s+"
            r"(?P<v>[^\s,;()'\"]+)",
        ),
        "user",
    ),
    (rule("quoted-user", r"(?<![\w-])user\s+'(?P<v>[^'\r\n]+)'"), "user"),
    (rule("login-bracket", r"\[user:\s*(?P<v>[^\]\s]+)"), "user"),
    (
        rule(
            "user-prompt",
            r"^\s*(?:(?!last\b)[\w-]+\s+)?(?:username|user\s?name|login)[ \t]*:"
            r"[ \t]*(?P<v>[^\s:]+)\s*$",
        ),
        "user",
    ),
    (rule("ssh-l", r"(?<![\w-])(?:ssh|telnet|rlogin)\b[^\r\n|;]*?\s-l\s+(?P<v>\S+)"), "user"),
    (rule("ssh-at", r"(?<![\w-])(?:ssh|scp|sftp)\b[^\r\n|;]*?\s(?P<v>[\w.-]+)@(?=\S)"), "user"),
    (
        rule(
            "log-accepted",
            r"(?:accepted|failed)\s+(?:password|publickey|keyboard-interactive(?:/pam)?|none)"
            r"\s+for\s+(?:invalid\s+user\s+)?(?P<v>\S+)\s+from",
        ),
        "user",
    ),
    (
        rule(
            "log-user-event",
            r"(?<![\w-])user\s+(?P<v>[^\s'\":]+)\s+(?:logged\s+(?:in|out)|login\s+(?:failed|success))",
        ),
        "user",
    ),
    (rule("by-user", r"(?:added|changed|removed|deleted)\s+by\s+(?P<v>[^\s,;]+)"), "user"),
    (rule("huawei-ssh-user", rf"^\s*ssh\s+user\s+{_USER}"), "user"),
    (rule("ftp-username", rf"(?<![\w-])ftp\s+username\s+{_USER}"), "user"),
    (rule("snmp-user-name", rf"(?<![\w-])snmp-server\s+user\s+{_USER}"), "user"),
    (rule("huawei-usm-user", rf"(?<![\w-])usm-user\s+v3\s+{_USER}"), "user"),
    (rule("junos-usm-user", rf"^\s*user\s+{_USER}", ctx=r"\busm\b"), "user"),
    (rule("junos-usm-flat", rf"(?<![\w-])usm\s+[^\r\n]*?\suser\s+{_USER}"), "user"),
    (rule("security-name", rf"(?<![\w-])security-name\s+{_USER}"), "user"),
    (rule("show-snmp-user", rf"^\s*user\s+name\s*:\s*{_USER}"), "user"),
    (rule("sros-md-user", r'^\s*/?configure\s[^\r\n]*?\buser\s+(?P<v>"[^"]+")'), "user"),
    # --- free text
    (rule("ros-print-comment", r"(?:^|(?<=\s));;;[ \t]*(?P<v>\S.*?)[ \t]*$"), "desc"),
    (
        rule(
            "cert-dn",
            r"(?<![\w.-])(?:cn|o|ou|dc|serialnumber|emailaddress|unstructuredname)="
            r"(?P<v>[^,\r\n/]*[^,\s/])",
        ),
        "desc",
    ),
    (
        rule(
            "plain-banner", r"^\s*banner\s+(?:motd|login|exec)\s+(?P<v>[A-Za-z0-9]\S+(?:\s+\S+)*)$"
        ),
        "desc",
    ),
)

BANNER_RE = re.compile(
    r"(?P<head>^[ \t]*banner[ \t]+(?:motd|login|exec|incoming|slip-ppp|ppp)[ \t]+)"
    r"(?P<d>\^C|[^\s\w])(?P<body>.*?)(?P<end>(?P=d)|\Z)",
    re.DOTALL | re.MULTILINE | re.IGNORECASE,
)
# IOS accepts a letter as delimiter ("banner motd c"); it then has to end a line of its own
BANNER_LETTER_RE = re.compile(
    r"(?P<head>^[ \t]*banner[ \t]+(?:motd|login|exec|incoming|slip-ppp|ppp)[ \t]+)"
    r"(?P<d>\w)(?=[ \t]*[\r\n])(?P<body>.*?)"
    r"(?P<end>(?<=[\r\n])(?P=d)(?=[ \t]*(?:[\r\n]|\Z))|\Z)",
    re.DOTALL | re.MULTILINE | re.IGNORECASE,
)
# Huawei VRP "header login|shell information <delimiter> ... <delimiter>" (also a lone quote)
HEADER_RE = re.compile(
    r"(?P<head>^[ \t]*header[ \t]+(?:login|shell)[ \t]+information[ \t]*)"
    r"(?P<d>[^\s\w])(?P<body>.*?)(?P<end>(?P=d)|\Z)",
    re.DOTALL | re.MULTILINE | re.IGNORECASE,
)
BLOCK_RES = (BANNER_RE, BANNER_LETTER_RE, HEADER_RE)

_Q = r'"(?:[^"\\]|\\.)*"'
# quoted free text that may span lines: Junos message/announcement/annotate, SR OS motd
QUOTED_RES = (
    re.compile(
        rf"(?P<head>(?<![\w-])(?:message|announcement)\s+)(?P<v>{_Q}|[^\s;{{}}\"]+)(?=\s*;)",
        re.IGNORECASE,
    ),
    re.compile(
        rf"(?P<head>^[ \t]*set\s+system\s+login\s+(?:message|announcement)\s+)(?P<v>{_Q}|\S+)",
        re.IGNORECASE | re.MULTILINE,
    ),
    re.compile(rf"(?P<head>(?<![\w-])annotate\s+[^\"\r\n]*?\s)(?P<v>{_Q})", re.IGNORECASE),
    re.compile(
        rf"(?P<head>(?<![\w-])(?:motd\s+text|pre-login-message(?:\s+message)?|login-banner)\s+)"
        rf"(?P<v>{_Q})",
        re.IGNORECASE,
    ),
)

# Cheap pre-filter: every FREE_RULES entry needs one of these stems on the line. A test checks
# that the filter never changes a result; add a stem when a rule needs a new keyword.
FREE_TRIGGER = Stems(
    *(
        "descr",
        "remark",
        "contact",
        "locat",
        "header",
        "banner",
        "name",
        "user",
        "chap",
        "building",
    ),
    *("floor", "rack", "region", "postal", "login", "motd", "note", "comment", "supplicant"),
    *("-script", "=", "ssh", "scp", "sftp", "telnet", "ftp", "accepted", "failed", "snmp", "usm"),
    *("security", "configure", ";;;", "last", "nvram", "configured", "added", "changed", "removed"),
    *("deleted", "phone", "street", "customer", "contract", "organi"),
)
