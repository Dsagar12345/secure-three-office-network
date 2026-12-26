"""The parts that the checks build on: reading configs, calculating with packets, and passwords."""

import ipaddress
import random

import pytest

from engine.config import Config, expand_range, full_name, without_ranges
from engine.lists import SERVICES, read_lists
from engine.packets import ALL, ANY, NONE, TCP, UDP, between, like, sent_by, to
from engine.passwords import decode, guess, hide, md5_crypt, read_secrets

# --- Configs ---


def test_a_copy_from_the_terminal_can_be_read():
    """People copy more than the config: what they typed, messages, and a banner of several lines."""
    config = Config("""R1#show running-config
Building configuration...

Current configuration : 1093 bytes
!
version 15.1
hostname R1
!
banner motd ^C
interface FastEthernet9/9
Authorized access only
^C
interface GigabitEthernet0/1\r
 description  To   the internet\r
 ip address 203.0.113.2 255.255.255.252
 duplex auto
%LINK-5-CHANGED: Interface GigabitEthernet0/1, changed state to up
!
end
R1#""")
    assert config.name == "R1"
    assert list(config.interfaces) == ["GigabitEthernet0/1"]
    port = config.interfaces["GigabitEthernet0/1"]
    assert port.find("description (.+)")[1] == "To the internet"
    assert str(port.address) == "203.0.113.2/30"
    assert "Authorized access only" in config.banners[0]


def test_names_of_ports():
    assert full_name("Gi0/1") == "GigabitEthernet0/1"
    assert full_name("fa0/1") == "FastEthernet0/1"
    assert expand_range("FastEthernet0/3 - 5, GigabitEthernet0/2") == [
        "FastEthernet0/3",
        "FastEthernet0/4",
        "FastEthernet0/5",
        "GigabitEthernet0/2",
    ]


def test_a_range_becomes_one_block_for_each_port():
    assert (
        without_ranges("interface range Fa0/1 - 2\n shutdown\n!\nend")
        == "interface FastEthernet0/1\n shutdown\n!\ninterface FastEthernet0/2\n shutdown\n!\n!\nend"
    )
    config = Config("hostname S\ninterface range Fa0/1 - 2\n shutdown")
    assert [port.is_on for port in config.interfaces.values()] == [False, False]


# --- Packets ---


def test_sets_of_packets():
    web = like("protocol", TCP) & like("to_port", 80)
    assert not web & like("protocol", UDP)
    assert to("10.0.0.0/8") - to("10.0.0.0/9") == to("10.128.0.0/9")
    assert between("to_port", 0, 1023) | between("to_port", 1024, 65535) == ANY
    assert ALL - ALL == NONE
    example = (web & sent_by("10.1.10.0/24") & to("10.1.30.10")).example()
    assert example["to_port"] == 80 and str(ipaddress.IPv4Address(example["target"])) == "10.1.30.10"


def first_match(rules, packet):
    """What IOS does, written down as simply as possible, to compare the calculation with."""
    for permit, protocol, source, from_ports, target, to_ports, answers in rules:
        fits = (
            (protocol is None or packet["protocol"] == protocol) and matches(source, packet["source"]) and matches(target, packet["target"])
        )
        fits = fits and packet["from_port"] in from_ports and packet["to_port"] in to_ports and (not answers or packet["answer"])
        if fits:
            return permit
    return False


def matches(address, number):
    start, wildcard = (int(ipaddress.IPv4Address(part)) for part in address)
    return (start ^ number) & ~wildcard & 0xFFFFFFFF == 0


ADDRESSES = [
    ("0.0.0.0", "255.255.255.255"),
    ("10.1.0.0", "0.0.255.255"),
    ("10.1.10.0", "0.0.0.255"),
    ("10.1.10.128", "0.0.0.127"),
    ("10.1.30.10", "0.0.0.0"),
    ("10.1.10.0", "0.0.0.254"),
    ("10.1.0.0", "0.0.254.255"),
    ("128.0.0.0", "127.255.255.255"),
]
PORTS = [
    ("", range(65536)),
    ("eq www", [80]),
    ("range 20 23", range(20, 24)),
    ("gt 1023", range(1024, 65536)),
    ("lt 1024", range(1024)),
    ("neq 80", [*range(80), *range(81, 65536)]),
]


@pytest.mark.parametrize("seed", range(150))
def test_lists_decide_like_ios(seed):
    """Random lists and packets at the edges of their rules. The calculation has to agree with going through the rules one by one."""
    pick = random.Random(seed)
    lines, rules = [], []
    for _ in range(pick.randint(3, 12)):
        permit, name = pick.random() < 0.6, pick.choice(["ip", "tcp", "tcp", "udp"])
        source, target = pick.choice(ADDRESSES), pick.choice(ADDRESSES)
        (from_text, from_ports), (to_text, to_ports) = (pick.choice(PORTS) if name != "ip" else PORTS[0] for _ in range(2))
        answers = name == "tcp" and pick.random() < 0.3
        lines.append(
            " ".join(
                f" {'permit' if permit else 'deny'} {name} {' '.join(source)} {from_text} {' '.join(target)} {to_text} {'established' if answers else ''}".split()
            )
        )
        rules.append((permit, {"tcp": TCP, "udp": UDP}.get(name), source, set(from_ports), target, set(to_ports), answers))
    access_list = read_lists(Config("ip access-list extended X\n " + "\n ".join(lines)))["X"]
    allowed, decided = access_list.allowed(), [0] * len(lines)
    for _ in range(150):
        near = lambda: (int(ipaddress.IPv4Address(pick.choice(ADDRESSES)[0])) + pick.choice([-1, 0, 1, 5, 127, 128, 255])) % 2**32  # noqa: E731
        packet = {
            "protocol": pick.choice([TCP, UDP]),
            "source": near(),
            "target": near(),
            "from_port": pick.choice([19, 20, 23, 24, 79, 80, 81, 1023, 1024]),
            "to_port": pick.choice([19, 20, 23, 24, 79, 80, 81, 1023, 1024]),
            "answer": 0,
        }
        packet["answer"] = int(packet["protocol"] == TCP and pick.random() < 0.5)
        assert (packet in allowed) == first_match(rules, packet), (lines, packet)
        for number, rule in enumerate(rules):
            if first_match([(True, *rule[1:])], packet):
                decided[number] += 1
                break
    for rule in access_list.dead_rules():
        assert decided[access_list.rules.index(rule)] == 0


def test_unknown_words_are_not_guessed():
    access_list = read_lists(
        Config("ip access-list extended X\n permit tcp any any eq blah\n permit ip any any time-range NIGHT\n permit ip any any log")
    )["X"]
    assert len(access_list.not_understood) == 2 and len(access_list.rules) == 1


def test_names_of_services():
    assert (SERVICES["www"], SERVICES["domain"], SERVICES["isakmp"], SERVICES["bootps"]) == (80, 53, 500, 67)


# --- Passwords ---


def test_type_7_is_only_a_code():
    assert decode("0822455D0A16") == "cisco"
    assert decode("02050D480809") == "cisco"  # the same password, hidden with another starting point


@pytest.mark.parametrize(
    "password, salt, stored",
    [  # made with: openssl passwd -1 -salt <salt> <password>
        ("cisco", "mERr", "$1$mERr$hx5rVt7rPNoS4wqbXKX7m0"),
        ("class", "mERr", "$1$mERr$9cTjUIEqNGurQiFU.ZeCi1"),
    ],
)
def test_type_5_is_calculated_like_openssl_does(password, salt, stored):
    assert md5_crypt(password, salt) == stored


def test_secrets_are_found_wherever_they_are():
    config = Config("""enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0
username admin privilege 15 password 7 0822455D0A16
username ravi secret 9 $9$abc
radius server S
 key 7 0822455D0A16
radius-server host 10.0.0.9 auth-port 1645 key cisco
crypto isakmp key Vpn@2024 address 0.0.0.0 0.0.0.0
interface GigabitEthernet0/0
 ip ospf message-digest-key 1 md5 x7Hq
line vty 0 4
 password cisco
key chain K
 key 1
service password-encryption
enable secret <enable-secret>""")
    found = [(secret.kind, secret.who, secret.form, guess(secret)) for secret in read_secrets(config)]
    assert found == [
        ("enable", "", "MD5", "cisco"),
        ("account", "admin", "code", "cisco"),
        ("account", "ravi", "strong", None),
        ("RADIUS", "", "code", "cisco"),
        ("RADIUS", "", "clear", "cisco"),
        ("VPN", "", "clear", "Vpn@2024"),
        ("OSPF", "", "clear", None),
        ("line", "", "clear", "cisco"),
    ]


@pytest.mark.parametrize(
    "line, shown",
    [
        ("enable secret 5 $1$mERr$hx5r", "enable secret 5 ********"),
        ("username a privilege 15 password 7 0822455D0A16", "username a privilege 15 password 7 ********"),
        ("radius-server host 10.0.0.9 auth-port 1645 key cisco", "radius-server host 10.0.0.9 auth-port 1645 key ********"),
        ("crypto isakmp key Vpn@2024 address 0.0.0.0 0.0.0.0", "crypto isakmp key ******** address 0.0.0.0 0.0.0.0"),
        ("ip ospf message-digest-key 1 md5 x7Hq", "ip ospf message-digest-key 1 md5 ********"),
        ("ntp authentication-key 1 md5 x7Hq", "ntp authentication-key 1 md5 ********"),
        ("snmp-server community public RO", "snmp-server community ******** RO"),
        ("password cisco", "password ********"),
        ("ntp server 10.0.0.9 key 1", "ntp server 10.0.0.9 key 1"),
        ("service password-encryption", "service password-encryption"),
        ("enable secret <enable-secret>", "enable secret <enable-secret>"),
    ],
)
def test_reports_hide_secrets(line, shown):
    assert hide(line) == shown
