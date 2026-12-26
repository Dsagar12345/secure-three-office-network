"""Every check, on a config that has the mistake and on one that doesn't.

Some of these were false alarms in an earlier version. They came up in configs that other people
have published, and stay here so that they don't come back.
"""

import pytest

from checks import CHECKS, audit
from engine.network import Device, Network

VTY = "line vty 0 15\n access-class ADMINS in\n login local\n transport input ssh"
ADMINS = "ip access-list standard ADMINS\n permit 10.0.99.0 0.0.0.255"
ROUTER = f"hostname R1\nusername a secret 9 x\nip ssh version 2\n{ADMINS}\n{VTY}"
PORT = "interface FastEthernet0/1\n switchport access vlan 10\n switchport mode access\n"
TRUNK = "interface GigabitEthernet0/1\n switchport mode trunk\n"
BUNDLE = TRUNK + " channel-group 1 mode active\n"
OUTSIDE = "interface GigabitEthernet0/2\n ip address 203.0.113.2 255.255.255.252\n ip nat outside\n"
GUESTS = "interface GigabitEthernet0/0.20\n description Guests\n encapsulation dot1Q 20\n ip address 10.0.20.1 255.255.255.0\n"
SERVERS = "interface GigabitEthernet0/0.30\n encapsulation dot1Q 30\n ip address 10.0.30.1 255.255.255.0\n"
TUNNEL = "interface Tunnel1\n ip address 10.9.0.1 255.255.255.252\n tunnel source {}\n tunnel destination 198.51.100.2\n"
CRYPTO = "crypto map V 10 ipsec-isakmp\n set peer 198.51.100.2\n match address GRE\nip access-list extended GRE\n permit gre host 203.0.113.2 host 198.51.100.2\n"
OSPF = "router ospf 1\n network 10.0.0.0 0.255.255.255 area 0\n"
LINK = "interface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.252\n"

# {check: (configs with the mistake, configs without it)}
CASES = {
    "open-line": (["line vty 0 4\n no login"], ["line vty 0 4\n no login\n transport input none", "line vty 0 4\n password x\n login"]),
    "telnet": (
        ["line vty 0 4\n password x\n login", ROUTER.replace("input ssh", "input telnet ssh")],
        [ROUTER, "line vty 0 4\n login"],
    ),  # without a password, nobody can sign in at all
    "who-may-sign-in": (
        [
            ROUTER.replace(" access-class ADMINS in\n", ""),
            ROUTER.replace("permit 10.0.99.0 0.0.0.255", "permit any"),
            ROUTER.replace("0 15", "0 4") + "\nline vty 5 15\n login local\n transport input ssh",
        ],
        [ROUTER],
    ),
    "sign-in-fallback": (
        ["aaa new-model\naaa authentication login default group radius none"],
        ["aaa new-model\naaa authentication login default group radius local"],
    ),
    "locked-out": (
        ["aaa authentication login default group radius", "aaa authentication login default group tacacs+ local"],
        ["username a secret 9 x\naaa authentication login default group radius local"],
    ),
    "shared-password": (["line vty 0 4\n password x\n login"], [ROUTER]),
    "no-central-sign-in": (
        [
            ROUTER,
            ROUTER + "\naaa new-model\naaa authentication login default group radius local",
            ROUTER
            + "\naaa new-model\naaa authentication login default group radius local\nradius server S\n address ipv4 10.0.0.9 auth-port 1645",
        ],
        [
            ROUTER
            + "\naaa new-model\naaa authentication login default group radius local\nradius server S\n address ipv4 10.0.0.9 auth-port 1645\n key <radius-key>",
            ROUTER + "\naaa new-model\naaa authentication login default group radius local\nradius-server host 10.0.0.9 key x",
        ],
    ),
    "console": (["line con 0"], ["line con 0\n password x\n login", "aaa new-model\nline con 0"]),
    "open-enable": (["hostname R1"], ["enable secret 9 x"]),
    "aux": (["line aux 0"], ["line aux 0\n transport input none", "line aux 0\n no exec"]),
    "idle-session": (["line con 0\n exec-timeout 0 0", "line con 0\n exec-timeout 30 0"], ["line con 0\n exec-timeout 5 0", "line con 0"]),
    "password-guessing": ([ROUTER], [ROUTER + "\nlogin block-for 120 attempts 5 within 60", "line vty 0 4\n login"]),
    "sign-ins-not-logged": ([ROUTER + "\nlogin on-failure log"], [ROUTER + "\nlogin on-failure log\nlogin on-success log"]),
    "old-ssh": ([ROUTER.replace("ip ssh version 2\n", "")], [ROUTER]),
    "guessable-password": (
        [
            "enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0",
            "username a password 7 0822455D0A16",
            "crypto isakmp key Cisco123 address 1.2.3.4",
        ],
        ["enable secret 5 $1$mERr$aaaaaaaaaaaaaaaaaaaaaa", "enable secret <enable-secret>", "ip ssh version 2"],
    ),
    "readable-password": (
        ["enable password x7Hq", "username a privilege 15 password 7 0822455D0A16"],
        ["enable secret 5 $1$a$b", "service password-encryption"],
    ),
    "plain-keys": (["no service password-encryption"], ["service password-encryption"]),
    "old-hash": (["enable secret 5 $1$mERr$aaaaaaaaaaaaaaaaaaaaaa"], ["enable secret 9 $9$abc"]),
    "snmp": (["snmp-server community x RO"], ["snmp-server group g v3 priv"]),
    "web-server": (["ip http server"], ["no ip http server", "ip http secure-server"]),
    "old-services": (["service finger", "ip source-route"], ["no ip source-route"]),
    "no-banner": (
        ["hostname R1", "banner motd #Welcome!#"],
        ["banner motd #Authorized access only#", "banner motd ^C\nAuthorized\naccess only\n^C"],
    ),
    "no-logs": (["logging buffered 4096"], ["logging host 10.0.0.9", "logging 10.0.0.9"]),
    "logs-without-time": (["no service timestamps log datetime msec"], ["service timestamps log datetime msec"]),
    "clock": (["hostname R1"], ["ntp server 10.0.0.9", "ntp master 3"]),
    "clock-not-checked": (
        ["ntp server 10.0.0.9", "ntp server 10.0.0.9 key 1\nntp trusted-key 1\nntp authentication-key 1 md5 x"],
        ["ntp server 10.0.0.9 key 1\nntp trusted-key 1\nntp authentication-key 1 md5 x\nntp authenticate"],
    ),
    "tells-too-much": ([OUTSIDE, PORT], [OUTSIDE + " no cdp enable", PORT + "no cdp run", TRUNK]),
    "open-unused-port": (
        [PORT + "interface FastEthernet0/2\n!\n", "interface GigabitEthernet0/1\n no ip address\n"],
        [
            PORT + "interface FastEthernet0/2\n shutdown\n",
            "interface GigabitEthernet0/1\n no ip address\n shutdown\n",
            "interface GigabitEthernet0/0\n no ip address\n" + GUESTS,
        ],
    ),
    "may-become-trunk": (["interface FastEthernet0/1\n switchport access vlan 10\n"], [PORT, TRUNK]),
    "trunk-negotiates": ([TRUNK], [TRUNK + " switchport nonegotiate"]),
    "native-vlan": ([TRUNK, PORT + TRUNK + " switchport trunk native vlan 10"], [TRUNK + " switchport trunk native vlan 998"]),
    "trunk-carries-everything": ([TRUNK], [TRUNK + " switchport trunk allowed vlan 10,20"]),
    "etherchannel": ([TRUNK + " channel-group 1 mode on"], [TRUNK + " channel-group 1 mode active"]),
    "untrusted-bundle": (
        [
            BUNDLE + " ip dhcp snooping trust\nip dhcp snooping",
            BUNDLE + " ip arp inspection trust\nip arp inspection vlan 10\ninterface Port-channel1\n ip dhcp snooping trust",
        ],
        [
            BUNDLE + " ip dhcp snooping trust\nip dhcp snooping\ninterface Port-channel1\n ip dhcp snooping trust",
            BUNDLE + " ip dhcp snooping trust",
            TRUNK + " ip dhcp snooping trust\nip dhcp snooping",
        ],
    ),
    "vlan-1": (
        ["interface FastEthernet0/1\n switchport mode access", TRUNK + "interface Vlan1\n ip address 10.0.0.2 255.255.255.0"],
        [PORT + "interface Vlan1\n no ip address\n shutdown"],
    ),
    "any-computer": (
        [PORT, PORT + " switchport port-security maximum 1"],
        [PORT + " switchport port-security", PORT + " authentication port-control auto"],
    ),
    "fake-dhcp": (
        [
            PORT,
            PORT + "ip dhcp snooping",
            PORT + "ip dhcp snooping vlan 10",
            PORT + " ip dhcp snooping trust\nip dhcp snooping\nip dhcp snooping vlan 5-15",
        ],
        [PORT + "ip dhcp snooping\nip dhcp snooping vlan 5-15"],
    ),
    "fake-address": (
        [PORT, PORT + "ip arp inspection vlan 10"],
        [PORT + "ip arp inspection vlan 10\nip dhcp snooping\nip dhcp snooping vlan 10"],
    ),
    "fake-switch": (
        [PORT, PORT + "spanning-tree portfast bpduguard default", PORT + " spanning-tree bpdufilter enable"],
        [PORT + " spanning-tree bpduguard enable", PORT + " spanning-tree portfast\nspanning-tree portfast bpduguard default"],
    ),
    "flood": ([PORT, PORT + " storm-control broadcast level 10\nip dhcp snooping"], [PORT + " storm-control broadcast level 10"]),
    "old-spanning-tree": ([TRUNK + "spanning-tree mode pvst", TRUNK], [TRUNK + "spanning-tree mode rapid-pvst"]),
    "loop-guard": ([TRUNK + TRUNK.replace("0/1", "0/2")], [TRUNK + TRUNK.replace("0/1", "0/2") + "spanning-tree loopguard default", TRUNK]),
    "vtp": ([TRUNK], [TRUNK + "vtp mode transparent", PORT]),
    "guests-get-in": (
        [
            GUESTS + SERVERS,
            GUESTS + " ip access-group G out\n" + SERVERS + "ip access-list extended G\n deny ip any any",
            GUESTS + " ip access-group G in\n" + SERVERS + "ip access-list extended G\n remark only the internet",
            GUESTS
            + " ip access-group G in\n"
            + SERVERS
            + "ip access-list extended G\n deny ip any 10.0.31.0 0.0.0.255\n permit ip any any",
            GUESTS
            + " ip access-group G in\nip access-list extended G\n permit ip any any\n"
            + ROUTER.replace(" access-class ADMINS in\n", ""),
        ],
        [
            GUESTS
            + " ip access-group G in\n"
            + SERVERS
            + "ip access-list extended G\n permit udp any any eq domain\n deny ip any 10.0.0.0 0.255.255.255\n permit ip any any",
            GUESTS + SERVERS + " ip access-group S out\nip access-list extended S\n deny ip 10.0.20.0 0.0.0.255 any\n permit ip any any",
            GUESTS + " ip access-group G in\nip access-list extended G\n permit ip any any\n" + ROUTER,
        ],
    ),  # the sign-in has a list of its own
    "internet-gets-in": (
        [
            OUTSIDE,
            OUTSIDE + " ip access-group I in\nip access-list extended I\n permit ip any any",
            OUTSIDE + " ip access-group I in\nip access-list extended I\n permit tcp any any eq 22",
        ],
        [
            OUTSIDE
            + " ip access-group I in\nip access-list extended I\n permit esp any any\n permit tcp any any established\n permit ospf host 203.0.113.1 any",
            OUTSIDE
            + " ip access-group I in\nip access-list extended I\n permit tcp any host 203.0.113.2 eq 443\nip nat inside source static tcp 10.0.0.9 443 203.0.113.2 443",
        ],
    ),
    "fake-source": (
        [OUTSIDE + " ip access-group I in\nip access-list extended I\n permit tcp any any established", GUESTS],
        [
            OUTSIDE
            + " ip access-group I in\nip access-list extended I\n deny ip 10.0.0.0 0.255.255.255 any\n deny ip 172.16.0.0 0.15.255.255 any\n deny ip 192.168.0.0 0.0.255.255 any\n deny ip 127.0.0.0 0.255.255.255 any\n permit tcp any any established",
            GUESTS
            + " ip access-group G in\nip access-list extended G\n permit udp any eq bootpc any eq bootps\n permit ip 10.0.20.0 0.0.0.255 any",
        ],
    ),
    "missing-list": (
        [
            "interface Vlan10\n ip access-group X in",
            "interface Vlan10\n ip access-group X in\nip access-list extended X\n remark for the guests",
            "line vty 0 4\n access-class 10 in",
            "line vty 0 4\n access-class 10 in\naccess-list 10 remark administrators",
        ],
        ["interface Vlan10\n ip access-group 10 in\naccess-list 10 permit any"],
    ),
    "unused-list": (
        ["access-list 10 permit any"],
        [
            "access-list 10 permit any\nip nat inside source list 10 interface Gi0/2 overload",
            "ip access-list extended sl_def_acl\n deny tcp any any eq 22",
        ],
    ),
    "dead-rule": (
        [
            "ip access-list extended X\n permit ip any any\n deny tcp any any eq 23",
            "ip access-list extended X\n permit ip 10.0.0.0 0.0.0.127 any\n permit ip 10.0.0.128 0.0.0.127 any\n deny ip 10.0.0.0 0.0.0.255 any",
        ],
        [
            "ip access-list extended X\n deny tcp any any eq 23\n permit ip any any",
            "ip access-list extended X\n permit ip any any\n permit tcp any any",
            "ip access-list extended X\n deny ip any host 1.1.1.1\n permit ip any any\n deny ip any host 1.1.1.1",  # typed twice
            "ip access-list extended sl_def_acl\n deny tcp any any eq 22\n permit tcp any any eq 22",
        ],
    ),  # IOS makes this list
    "fake-router": (
        [
            OSPF + LINK,
            OSPF + LINK + " ip ospf message-digest-key 1 md5 x",
            OSPF + LINK + " ip ospf authentication message-digest",
            OSPF + GUESTS,
            "router eigrp 1\n network 10.0.0.0\n" + LINK,
            "router rip\n network 10.0.0.0\n" + LINK,
        ],
        [
            OSPF + LINK + " ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 x",
            OSPF + " passive-interface GigabitEthernet0/0\n" + LINK,
            "router ospf 1\n network 192.168.0.0 0.0.255.255 area 0\n" + LINK,
            OSPF + " passive-interface default\n" + LINK,
        ],
    ),
    "proxy-arp": ([LINK], [LINK + " no ip proxy-arp"]),
    "tunnel-in-the-clear": (
        [
            TUNNEL.format("GigabitEthernet0/2") + OUTSIDE,
            TUNNEL.format("GigabitEthernet0/2") + OUTSIDE + " crypto map V\n" + CRYPTO.replace("host 198.51.100.2", "host 198.51.100.9"),
        ],
        [
            TUNNEL.format("GigabitEthernet0/2") + OUTSIDE + " crypto map V\n" + CRYPTO,
            TUNNEL.format("203.0.113.2") + OUTSIDE + " crypto map V\n" + CRYPTO,
            TUNNEL.format("GigabitEthernet0/2") + "interface GigabitEthernet0/2\n ip address dhcp\n crypto map V\n" + CRYPTO,
            TUNNEL.format("GigabitEthernet0/2") + " tunnel protection ipsec profile P",
        ],
    ),
    "vpn-weak-encryption": (
        [
            "crypto ipsec transform-set T esp-3des esp-sha-hmac",
            "crypto isakmp policy 1\n authentication pre-share\ncrypto map V 1 ipsec-isakmp",
        ],  # the default is DES
        ["crypto isakmp policy 1\n encr aes 256\n hash sha256\n group 14\ncrypto ipsec transform-set T esp-aes 256 esp-sha256-hmac"],
    ),
    "vpn-old-encryption": (
        ["crypto ipsec transform-set T esp-aes esp-sha-hmac"],
        ["crypto ipsec transform-set T esp-aes 256 esp-sha256-hmac"],
    ),
    "vpn-key": (
        ["crypto isakmp key x9 address 0.0.0.0 0.0.0.0", "crypto isakmp key x9 address 1.1.1.1\ncrypto isakmp key x9 address 2.2.2.2"],
        ["crypto isakmp key x9 address 1.1.1.1\ncrypto isakmp key y7 address 2.2.2.2"],
    ),
    "vpn-no-pfs": (["crypto map V 1 ipsec-isakmp\n set peer 1.1.1.1"], ["crypto map V 1 ipsec-isakmp\n set pfs group14"]),
    "leak": (
        [TUNNEL.format("Gi0/2") + "ip route 0.0.0.0 0.0.0.0 203.0.113.1"],
        [TUNNEL.format("Gi0/2") + "ip route 0.0.0.0 0.0.0.0 203.0.113.1\nip route 10.0.0.0 255.0.0.0 Null0 250"],
    ),
}

# The same for checks that compare devices
HSRP = "ip routing\ninterface Vlan10\n ip address 10.0.10.{0} 255.255.255.0\n ip access-group X in\n standby 10 ip 10.0.10.1\nip access-list extended X\n permit udp host 10.0.10.{1} host 224.0.0.2 eq 1985\n deny ip any 10.0.0.0 0.255.255.255\n"
END = (
    "crypto isakmp policy 1\n encr aes\n group 5\ncrypto isakmp key {2} address 192.0.2.{1}\ncrypto ipsec transform-set T esp-aes esp-sha-hmac\n"
    "crypto map V 10 ipsec-isakmp\n set peer 192.0.2.77\n set peer 192.0.2.{1}\n set transform-set T\ninterface Gi0/2\n ip address 192.0.2.{0} 255.255.255.0\n crypto map V\n"
)
PAIRS = {
    "same-password": (
        [("enable secret 5 $1$mERr$aaaaaaaaaaaaaaaaaaaaaa",) * 2, ("enable password x7Hq", "line con 0\n password x7Hq")],
        [("enable password x7Hq", "enable password y7Hq"), ("enable secret <enable-secret>",) * 2],
    ),
    "second-gateway": (
        [
            (HSRP.format(2, 3) + " permit ip any any", HSRP.format(3, 2) + " deny ip any any"),
            (HSRP.format(2, 3), HSRP.format(3, 2).replace(" ip access-group X in\n", "")),
        ],
        [(HSRP.format(2, 3) + " permit ip any any", HSRP.format(3, 2) + " permit ip any any")],
    ),  # only the greetings to each other differ
    "vpn-ends-differ": (
        [
            (END.format(1, 2, "k"), END.format(2, 1, "other")),
            (END.format(1, 2, "k"), END.format(2, 1, "k").replace("group 5", "group 2")),
            (END.format(1, 2, "k"), END.format(2, 9, "k")),
        ],
        [(END.format(1, 2, "k"), END.format(2, 1, "k"))],
    ),
}


def finds(check, *configs):
    devices = [
        Device(text if "hostname" in text else f"hostname R{number}\n{text}", f"R{number}.cfg") for number, text in enumerate(configs, 1)
    ]
    return [finding.text for finding in audit(Network(devices)) if finding.check.name == check]


@pytest.mark.parametrize("check", CASES)
def test_check(check):
    bad, good = CASES[check]
    assert [config for config in bad if not finds(check, config)] == [], "has the mistake, but nothing was found"
    assert [(config, finds(check, config)) for config in good if finds(check, config)] == [], "a false alarm"


@pytest.mark.parametrize("check", PAIRS)
def test_check_that_compares_devices(check):
    bad, good = PAIRS[check]
    assert [pair for pair in bad if not finds(check, *pair)] == []
    assert [(pair, finds(check, *pair)) for pair in good if finds(check, *pair)] == []


def test_it_says_what_is_missing():
    """Half a protection looks like one, so the text has to name the other half."""
    guests = GUESTS + SERVERS + "ip access-list extended G\n deny ip 10.0.20.0 0.0.0.255 10.0.0.0 0.255.255.255\n permit ip any any"
    assert "There is a list for them, `G`, but nothing uses it." in finds("guests-get-in", guests)[0]
    assert (
        "`ntp trusted-key 1` is missing"
        in finds("clock-not-checked", "ntp server 10.0.0.9 key 1\nntp authenticate\nntp authentication-key 1 md5 x")[0]
    )
    assert "`ip arp inspection vlan` is missing" in finds("fake-address", PORT + TRUNK + " ip arp inspection trust")[0]
    assert "`ip dhcp snooping` is missing" in finds("fake-dhcp", PORT + "ip dhcp snooping vlan 10")[0]


def test_every_check_has_a_test():
    """The rest needs the plan, so test_audit.py tests it with the weak network."""
    assert set(CHECKS) - set(CASES) - set(PAIRS) == {"more-than-planned", "trunk-ends-differ", "spanning-tree-root", "may-become-root"}


@pytest.mark.parametrize("check", CHECKS.values(), ids=CHECKS)
def test_every_check_explains_itself(check):
    assert "**False alarms.**" in check.about
    assert len(check.title) < 70
    assert check.severity in ("critical", "high", "medium", "low")
