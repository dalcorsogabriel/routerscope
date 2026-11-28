# ruff: noqa: E501
"""Second security review (L9-L11, L13, L15-L17): names, free text and identifiers.

Every input is synthetic. A ``ZQ...`` marker stands for operator data and must not survive;
the output must be stable under a second run and the scanner must find nothing in it.
"""

from __future__ import annotations

import re

import pytest
from routerscope.sanitize import Sanitizer, scan

MARK = re.compile(r"ZQ\w*")

CASES: dict[str, str] = {
    # L9: user names in preambles, logs, prompts and ssh commands
    "xr preamble": "!! Last configuration change at Tue Mar  1 11:00:00 2022 by ZQUSER1\n!\n",
    "ios preamble": (
        "! Last configuration change at 11:00:00 UTC Tue Mar 1 2022 by ZQUSER3\n"
        "! NVRAM config last updated at 11:00:00 UTC Tue Mar 1 2022 by ZQUSER4\n"
    ),
    "junos preamble": "## Last commit: 2022-03-01 11:00:00 UTC by ZQUSER5\nversion 20.4R3;\n",
    "huawei preamble": "!Last configuration was updated at 2022-03-01 11:00:00+00:00 by ZQUSER19\n",
    "configured from": "%SYS-5-CONFIG_I: Configured from console by ZQUSER9 on vty0 (192.0.2.1)\n",
    "junos commit": "Mar  1 11:00:00 r mgd[1]: UI_COMMIT: User 'ZQUSER7' requested 'commit' operation\n",
    "login success": "%SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: ZQUSER10] [Source: 192.0.2.1]\n",
    "username prompt": "User Access Verification\nUsername: ZQUSER20\nPassword: ZQPASS20\n",
    "router login prompt": "Router login: ZQUSER34\n",
    "ssh -l": "ssh -l ZQUSER51 192.0.2.1\n",
    "ssh user@host": "ssh ZQUSER52@192.0.2.1\nssh ZQUSER53@router.example.org -p 22\n",
    "sshd log": "Mar  1 11:00:00 R1 sshd[12]: Accepted password for ZQUSER8 from 192.0.2.1 port 22\n",
    "ros by": "11:00:00 system,info item added by ZQUSER14\n",
    # L10: free text
    "junos set message": 'set system login message "ZQBAN36 text"\nset system login announcement "ZQ37"\n',
    "junos hier message": 'system { login { message "ZQBAN37"; announcement ZQ37b; } }\n',
    "junos multiline message": 'system {\n    login {\n        message "ZQ38\n \\n ZQ38b";\n    }\n}\n',
    "junos annotate": 'annotate system "ZQ27 annotation"\n',
    "sros motd": '    login-control\n        motd text "ZQ39"\n        pre-login-message "ZQ15" name\n',
    "sros md motd": (
        '/configure system login-control motd text "ZQ40"\n'
        '/configure system login-control pre-login-message message "ZQ13"\n'
    ),
    "ros print comment": " 0 ;;; ZQ53 customer\n   name=x\n;;; ZQ54\n",
    "ocnos banner": "banner motd ZQ11\n",
    "ios banner letter": "banner motd c\nZQ5 text\nc\nhostname x\n",
    # L11: Huawei header blocks
    "huawei header ml": "header login information %\nZQ1 Authorized only\nsecond ZQ1b line\n%\nreturn\n",
    "huawei header quote": 'header login information "\nZQ2 line\n"\n',
    "huawei header same": "header shell information %ZQ3 text%\n",
    "huawei header one": 'header login information "ZQBAN34 text"\n',
    # L13: neighbor names in tables
    "cdp table": (
        "Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID\n"
        "ZQNEIGH4         Gig 0/1           150        S I         WS-C3750  Gig 0/2\n"
        "ZQNEIGH5.example.net\n"
        "                 Gig 0/3           150        S I         WS-C3750  Gig 0/4\n"
    ),
    "junos lldp": (
        "Local Interface    Parent Interface    Chassis Id          Port info          System Name\n"
        "ge-0/0/0           -                   aa:bb:cc:dd:ee:01   ge-0/0/1           ZQNEIGH1\n"
    ),
    "huawei lldp": (
        "Local Intf   Neighbor Dev                    Neighbor Intf   Exptime(s)\n"
        "GE0/0/1      ZQNEIGH10                       GE0/0/2         101\n"
    ),
    "sros lldp": (
        "Lcl Port   Scope     Remote Chassis ID        Index   Remote Port   Remote Sys Name\n"
        "1/1/1      nearest-bridge   aa:bb:cc:dd:ee:01  1   1/1/2   ZQNEIGH12\n"
    ),
    "isis neighbors": (
        "System Id      Type Interface   IP Address      State Holdtime Circuit Id\n"
        "ZQNEIGH7       L2   Gi0/0/0     192.0.2.1       Up    26       ZQNEIGH7.01\n"
    ),
    "isis hostname": (
        "Level  System ID      Dynamic Hostname  (notag)\n 2     0000.0000.0001 ZQNEIGH8\n"
    ),
    "huawei isis name": "Peer information of IS-IS(1)\n Name: ZQNEIGH11  \n",
    "ros neighbor table": (
        " # INTERFACE ADDRESS MAC-ADDRESS IDENTITY PLATFORM VERSION BOARD\n"
        " 0 ether1 192.0.2.1 AA:BB:CC:DD:EE:01 ZQNEIGH13 MikroTik 7.1 RB\n"
    ),
    "ros neighbor print": (
        ' 0 interface=ether1 address=192.0.2.1 mac-address=AA:BB:CC:DD:EE:01 identity="ZQNEIGH14"\n'
    ),
    # L15: SNMP engine IDs and SNMPv3 users
    "engine id output": (
        "Local SNMP engineID: 80000009030000AABBCCFF\nSNMP Engine ID: 800007DB03001122334455\n"
    ),
    "snmp-server user": "snmp-server user ZQUSR2 grp v3 auth md5 ZQAUTH priv des ZQPRIV\n",
    "huawei usm-user": "snmp-agent usm-user v3 ZQU34 authentication-mode sha cipher ZQ34\n",
    "junos usm user": (
        "snmp {\n    v3 {\n        usm {\n            local-engine {\n"
        "                user ZQUSER19 {\n                    authentication-sha {\n"
        '                        authentication-password "$9$ZQ19a";\n'
        "                    }\n                }\n            }\n        }\n    }\n}\n"
    ),
    "junos usm flat": "set snmp v3 usm local-engine user ZQUSER19 authentication-sha authentication-password ZQ19\n",
    "junos security-name": "set snmp v3 vacm security-to-group security-model usm security-name ZQSN group g\n",
    "show snmp user": "User name: ZQ15\nEngine ID: 800000090300001122334455\nAuthentication Protocol: SHA\n",
    "sros md flat user": '/configure system security user-params local-user user "ZQ76" password "x"\n',
    "sros md snmp user": (
        '/configure system security user-params local-user user "ZQ77" snmp authentication sha hash2 "ZQ25"\n'
    ),
    # L16: Junos XML/JSON and SR OS MD-CLI communities
    "junos xml": (
        "<snmp><community><name>ZQ1</name><authorization>read-only</authorization></community></snmp>\n"
        "<authentication-key>ZQ2</authentication-key>\n"
        "<plain-text-password-value>ZQ2b</plain-text-password-value>\n"
        "<secret>ZQ3</secret>\n<password>ZQ3b</password>\n"
    ),
    "junos json": (
        '"community" : [ { "name" : "ZQ4", "authorization" : "read-only" } ]\n'
        '"plain-text-password-value" : "ZQ5"\n"authentication-key" : "ZQ6"\n"secret": "$9$ZQ7"\n'
    ),
    "sros usm-community block": '    usm-community "ZQ33" {\n        group "x"\n    }\n',
    # L17: identifiers
    "huawei elabel": "[Slot_0]\nBarCode=ZQ40ABC123\nItem=x\nBarCode=2102312ZQ4\n",
    "cert show": (
        "Certificate Serial Number (hex): 0ZQ64\n"
        "Issuer: CN=ZQ66-CA, O=ZQCorp\nSubject: CN=ZQ67.example.org\n"
    ),
    "cert openssl": (
        "Certificate:\n    Data:\n        Serial Number:\n            ZQ61:aa:bb:cc:dd:ee:ff\n"
        "        Issuer: CN=ZQ62-CA, O=ZQCorp\n"
    ),
    "isakmp key table": (
        "Keyring      Hostname/Address                            Preshared Key\n\n"
        "default      192.0.2.1                                   ZQKEY1\n"
        "default      198.51.100.0/24                             ZQKEY2\n"
    ),
    "who": (
        "Line       User       Host(s)              Idle       Location\n"
        "*  0 con 0     ZQUSER21   idle                 00:00:00\n"
        "  2 vty 0      ZQUSER22   idle                 00:00:01 192.0.2.1\n"
    ),
    "junos users": (
        "USER     TTY      FROM              LOGIN@  IDLE WHAT\n"
        "ZQUSER23 u0       192.0.2.1         11:00AM     - -cli (cli)\n"
    ),
    "sros users": (
        "User                      Type  From          Login time   Idle time\n"
        "ZQUSER24                  SSH   192.0.2.1     01JAN2022 11:00 0d 00:00:00\n"
    ),
    "ros software id": "# software id = ZQ16-EFGH\n# serial number = ZQ17XYZ\n",
    "sros clei": "CLEI code              : ZQ54ABC\nSerial number          : ZQ55ABC\n",
    "chassis id": "snmp-server chassis-id ZQ41ABC\n",
}


@pytest.mark.parametrize("name", list(CASES))
def test_marker_removed_and_output_is_clean(name: str) -> None:
    out = Sanitizer().sanitize(CASES[name])
    assert MARK.findall(out) == [], out
    assert Sanitizer().sanitize(out) == out
    assert scan(out) == []


def test_neighbor_names_share_pseudonyms_with_the_hostname() -> None:
    text = (
        "hostname core-a\n"
        "Local Intf   Neighbor Dev                    Neighbor Intf   Exptime(s)\n"
        "GE0/0/1      core-b                          GE0/0/2         101\n"
        "core-b uptime is 1 day\n"
    )
    out = Sanitizer().sanitize(text)
    assert "core-a" not in out and "core-b" not in out
    assert out.splitlines()[2].split()[1] == "R2"
    assert out.splitlines()[3].startswith("R2 ")


def test_users_share_pseudonyms_across_forms() -> None:
    text = (
        "username ZQUSERX privilege 15 secret 9 $9$abc$def\n"
        "! Last configuration change at 11:00:00 UTC Tue Mar 1 2022 by ZQUSERX\n"
    )
    out = Sanitizer().sanitize(text)
    assert "ZQUSERX" not in out
    assert out.count("user1") == 2


def test_lone_delimiter_is_kept() -> None:
    out = Sanitizer().sanitize('header login information "\nZQ2 line\n"\n')
    assert out.splitlines()[0] == 'header login information "'
    assert out.splitlines()[2] == '"'


def test_bgp_communities_are_not_taken_for_secrets() -> None:
    assert Sanitizer().sanitize("      Community: 64500:100 no-export\n") == (
        "      Community: 64500:100 no-export\n"
    )


# raw inputs the independent scanner (no sanitizer detectors) must flag on its own
SCANNER_RAW = [
    "xr preamble",
    "ios preamble",
    "junos preamble",
    "huawei preamble",
    "configured from",
    "junos commit",
    "login success",
    "username prompt",
    "ssh -l",
    "ssh user@host",
    "junos set message",
    "junos hier message",
    "sros motd",
    "sros md motd",
    "ros print comment",
    "engine id output",
    "snmp-server user",
    "huawei usm-user",
    "junos security-name",
    "junos xml",
    "huawei elabel",
]


@pytest.mark.parametrize("name", SCANNER_RAW)
def test_scanner_flags_raw_input_on_its_own(name: str) -> None:
    from routerscope.sanitize._heuristics import all_hits

    assert list(all_hits(CASES[name])), "the independent scanner missed it"
