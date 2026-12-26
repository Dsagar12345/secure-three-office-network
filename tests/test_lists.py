"""Does the script calculate access lists correctly? Batfish does the same on its own, so the two can check each other.

The lists are random, but always the same ones. Real lists would rarely have the rules that are
easy to get wrong, such as wildcards with holes, or two rules that together cover a third.
"""

import random
import re
from concurrent.futures import ThreadPoolExecutor

import pytest

pytest.importorskip("pybatfish")

from pybatfish.datamodel.flow import HeaderConstraints, MatchTcpFlags, TcpFlags  # noqa: E402

from engine.config import Config  # noqa: E402
from engine.lists import read_lists  # noqa: E402
from tests import readme  # noqa: E402
from tests.model import connect  # noqa: E402

LISTS, PACKETS = 1000, 300

ADDRESSES = [
    "any",
    "any",
    "host 10.1.30.10",
    "10.1.0.0 0.0.255.255",
    "10.1.10.0 0.0.0.255",
    "10.1.10.0 0.0.0.127",
    "10.1.10.128 0.0.0.127",
    "10.0.0.0 0.255.255.255",
    "host 10.1.10.5",
    "10.1.10.4 0.0.0.3",
    "10.1.10.0 0.0.0.254",
    "10.1.0.0 0.0.254.255",
    "192.168.0.0 0.0.255.255",
    "0.0.0.0 127.255.255.255",
    "128.0.0.0 127.255.255.255",
]
PORTS = [
    "",
    "",
    "",
    "eq www",
    "eq 443",
    "eq domain",
    "gt 1023",
    "lt 1024",
    "range 20 23",
    "range 80 443",
    "neq 80",
    "eq telnet",
    "range 0 65535",
]
MESSAGES = ["", "", "echo", "echo-reply", "unreachable", "port-unreachable", "ttl-exceeded"]


def random_rule(pick):
    action, protocol = pick(["permit", "permit", "deny"]), pick(["ip", "ip", "tcp", "tcp", "udp", "icmp", "gre", "esp", "ospf"])
    words = [action, protocol, pick(ADDRESSES), "", pick(ADDRESSES)]
    if protocol in ("tcp", "udp"):
        words[3] = pick(PORTS)
        words += [pick(PORTS), pick(["", "", "established"]) if protocol == "tcp" else ""]
    if protocol == "icmp":
        words.append(pick(MESSAGES))
    return " ".join(word for word in words if word)


def random_lists():
    """A config with nothing but lists. Every fifth one is a standard list, which only looks at the sender."""
    chance = random.Random(1)
    text = "hostname LISTS\n"
    for number in range(LISTS):
        if number % 5:
            kind, rules = "extended", [random_rule(chance.choice) for _ in range(chance.randint(3, 14))]
        else:
            kind = "standard"
            rules = [f"{chance.choice(['permit', 'deny'])} {chance.choice(ADDRESSES)}" for _ in range(chance.randint(2, 8))]
        text += f"ip access-list {kind} L{number}\n" + "".join(f" {rule}\n" for rule in dict.fromkeys(rules))  # IOS stores no rule twice
    return text + "end\n"


def random_packet(number):
    """A packet next to where a rule begins or ends, because that's where mistakes would show."""
    pick = random.Random(number).choice
    edges = [
        int.from_bytes(bytes(map(int, address.split("."))), "big") for rule in ADDRESSES for address in re.findall(r"[\d.]{7,}", rule)[:1]
    ]
    address = [edge + step for edge in edges for step in (-1, 0, 1, 3, 4, 5, 127, 128, 255, 256, 65535, 65536)]
    port = [near + step for near in (20, 23, 53, 80, 443, 1023) for step in (-1, 0, 1)] + [65535]
    packet = {
        "protocol": pick([6, 6, 6, 17, 17, 1, 1, 47, 50, 89, 2]),
        "answer": 0,
        "from_port": 0,
        "to_port": 0,
        "source": pick([a for a in address if 0 < a < 2**32 - 1]),
        "target": pick([a for a in address if 0 < a < 2**32 - 1]),
    }
    if packet["protocol"] in (6, 17):
        packet |= {"from_port": pick(port), "to_port": pick(port)}
    if packet["protocol"] == 6:
        packet["answer"] = pick([0, 1])
    if packet["protocol"] == 1:
        packet["from_port"], packet["to_port"] = pick([(0, 0), (8, 0), (3, 3), (3, 1), (11, 0), (5, 1)])
    return packet


def for_batfish(packet):
    """The same packet in Batfish's words."""
    words = {part: ".".join(map(str, packet[name].to_bytes(4, "big"))) for part, name in (("srcIps", "source"), ("dstIps", "target"))}
    words["ipProtocols"] = {6: "TCP", 17: "UDP", 1: "ICMP", 47: "GRE", 50: "ESP", 89: "OSPF", 2: "IGMP"}[packet["protocol"]]
    if packet["protocol"] in (6, 17):
        words |= {"srcPorts": str(packet["from_port"]), "dstPorts": str(packet["to_port"])}
    if packet["protocol"] == 6:
        flags = TcpFlags(ack=bool(packet["answer"]), syn=not packet["answer"])
        words["tcpFlags"] = [MatchTcpFlags(flags, useAck=True, useSyn=True, useRst=True, useFin=True)]
    if packet["protocol"] == 1:
        words |= {"icmpTypes": str(packet["from_port"]), "icmpCodes": str(packet["to_port"])}
    return HeaderConstraints(**words)


@pytest.fixture(scope="module")
def batfish(tmp_path_factory):
    session = connect("lists")
    folder = tmp_path_factory.mktemp("lists")
    (folder / "configs").mkdir()
    (folder / "configs" / "lists.cfg").write_text(random_lists(), encoding="utf-8")
    session.init_snapshot(str(folder), name="lists", overwrite=True)
    return session


@pytest.fixture(scope="module")
def lists():
    lists = read_lists(Config(random_lists()))
    assert not any(access_list.not_understood for access_list in lists.values())
    return lists


def test_the_same_rules_never_do_anything(batfish, lists):
    answer = batfish.q.filterLineReachability(ignoreComposites=True).answer().frame()
    # Batfish answers only once for lists with the same rules: "L165, L340".
    theirs = {(name, row.Unreachable_Line.strip()) for row in answer.itertuples() for name in re.findall(r"L\d+", str(row.Sources))}
    ours = {(name, rule.line.text) for name, access_list in lists.items() for rule in access_list.dead_rules()}
    rules = sum(len(access_list.rules) for access_list in lists.values())
    print(f"\n{rules} rules in {len(lists)} lists, {len(ours)} of them never do anything")
    assert ours == theirs
    assert readme.says(f"{len(lists):,} random lists with {rules:,} rules") and readme.says(
        f"the same {len(ours):,} rules that never do anything"
    )


def test_the_same_packets_get_through(batfish, lists):
    allowed = {name: access_list.allowed() for name, access_list in lists.items()}

    def compare(number):
        packet = random_packet(number)
        answer = batfish.q.testFilters(headers=for_batfish(packet)).answer().frame()
        assert len(answer) == len(lists)
        return [
            (row.Filter_Name, packet) for row in answer.itertuples() if (row.Action == "PERMIT") != (packet in allowed[row.Filter_Name])
        ]

    with ThreadPoolExecutor(4) as pool:
        different = [one for some in pool.map(compare, range(PACKETS)) for one in some]
    print(f"\n{PACKETS} packets, {len(lists)} lists, {PACKETS * len(lists)} answers, {len(different)} different")
    assert different == []
    assert readme.says(f"the same {PACKETS * len(lists):,} answers")
