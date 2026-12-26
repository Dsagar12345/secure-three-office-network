"""Does the network do what the plan says? Batfish works it out from the configs.

These tests need Batfish, see model.py. Without it, they are skipped.
"""

import collections
import functools
import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor

import pytest

pytest.importorskip("pybatfish")

from checks.ports import vlans_in  # noqa: E402
from checks.reach import gateways, too_much  # noqa: E402
from engine.network import Device, read_network  # noqa: E402
from tests import readme  # noqa: E402
from tests.model import CONFIGS, PLAN, START, Model, questions, read_configs  # noqa: E402
from tests.test_packet_tracer import make_script  # noqa: E402
from tests.test_repairs import repair_everything  # noqa: E402

GUESTS, STAFF = (sorted(name for name, host in PLAN.hosts.items() if host["zone"] == zone) for zone in ("guests", "staff"))
INSIDE = "10.0.0.0/8, 203.0.113.2, 203.0.113.6, 203.0.113.10"  # everything of ours, with the public addresses
SERVER = PLAN.hosts["DEL-SRV1"]["address"]


@pytest.fixture(scope="session")
def load():
    return functools.cache(lambda which: Model(read_configs(which), which))


@pytest.fixture(scope="session")
def after(load):
    return load("after")


def try_all(model, tries, snapshot=None):
    with ThreadPoolExecutor(4) as pool:
        return list(pool.map(lambda t: model.works(*t[0], snapshot=snapshot, **t[1]), tries))


def compare_with_plan(model):
    """Every computer tries everything: {(allowed, works): [(from, to), ...]}"""
    asked = list(questions())
    results = collections.defaultdict(list)
    for (source, target, *_, allowed), works in zip(
        asked, try_all(model, [((s, address, port, protocol), {}) for s, _, address, port, protocol, _ in asked])
    ):
        results[allowed, works].append((source, target))
    return results


def check_the_readme(results, column):
    works, open_doors = len(results[True, True]), len(results[False, True])
    assert readme.row("Connections that should work, and do")[column] == f"{works} of {works + len(results[True, False])}"
    assert readme.row("Connections that shouldn't work, but do")[column] == f"{open_doors} of {open_doors + len(results[False, False])}"


def test_everyone_reaches_what_the_plan_allows_and_nothing_else(after):
    results = compare_with_plan(after)
    assert results[True, False] == [], "should work, but doesn't"
    assert results[False, True] == [], "shouldn't work, but does"
    check_the_readme(results, 1)


def test_the_weak_network_works_but_is_open(load):
    results = compare_with_plan(load("before"))
    assert results[True, False] == []
    check_the_readme(results, 0)
    assert readme.says(f"every one of the {len(results[False, True])} forbidden connections")


def test_the_suggested_repairs_close_the_weak_network(load):
    """The audit suggests a repair for each problem. This types all of them into the weak network, which then has to do what the secured one does."""
    texts = {name: text for name, text in read_configs("before").items() if name not in PLAN.devices}
    for name, text in repair_everything()[0].items():
        # What only a person can fill in: which VLANs cross a trunk, and new passwords and keys
        text = re.sub(r"<[^>\n]+>", "Filled1n", text.replace("<the ones that the other end needs>", "1,10,20,30,98,99"))
        # IOS shows the encapsulation first, wherever it was typed. Batfish wants it there.
        texts[name] = re.sub(
            r"(interface \S+\.\d+\n(?: description .*\n)?)((?: (?!encapsulation).*\n)+)( encapsulation .*\n)", r"\1\3\2", text
        )
    model = Model(texts, "repaired")
    result = compare_with_plan(model)
    assert result[True, False] == []
    assert result[False, True] == []
    assert len(model.tunnels()) == 3


def number(address):
    return int(ipaddress.IPv4Address(address))


def test_the_audit_names_every_open_door(load):
    """Batfish follows a packet through the whole network. The audit only looks at one device at a time, but has to come to the same result."""
    model, network = load("before"), read_network(CONFIGS / "before", PLAN)

    def open_according_to_the_audit(source, address, port, protocol):
        ports = [22, 23] if port == 22 else [port]  # one switch there only knows telnet
        packets = [
            {
                "protocol": 6 if protocol == "TCP" else 17,
                "answer": 0,
                "source": number(PLAN.hosts[source]["address"]),
                "from_port": 50000,
                "target": number(address),
                "to_port": port,
            }
            for port in ports
        ]
        if source == "OUTSIDE":
            device, interface = network.addresses.get(address, (None, None))
            found = [device.let_in(interface)] if interface and device.zone(interface) == "internet" else []
        else:
            found = [
                too_much(device, interface)
                for device in network.devices.values()
                for interface in gateways(device)
                if interface.address.network == network_of(source)
            ]
        return any(packet in packets_there for packet in packets for packets_there in found)

    forbidden = [question for question in questions() if not question[-1]]
    tries = [((source, address, port, protocol), {}) for source, _, address, port, protocol, _ in forbidden]
    works = {q[:2] for q, yes in zip(forbidden, try_all(model, tries)) if yes}
    without_first_gateway = {q[:2] for q, yes in zip(forbidden, try_all(model, tries, model.without("DEL-CORE1"))) if yes}
    named = {q[:2] for q in forbidden if open_according_to_the_audit(q[0], *q[2:5])}
    assert works - named == set()
    # What only the audit sees: guests in Delhi get in as soon as the spare gateway takes over, because it has another list.
    # And packets do get to a guest's computer in Delhi, although the answers don't come back.
    assert {pair for pair in named - works if pair[1] != "DEL-GUEST"} - without_first_gateway <= {
        ("DEL-GUEST", "DEL-CORE1")
    }  # which is off


def network_of(host):
    return ipaddress.ip_network(PLAN.hosts[host]["address"] + "/24", strict=False)


@pytest.mark.parametrize("guest", GUESTS)
def test_no_packet_of_a_guest_gets_inside(after, guest):
    """Whatever a guest's computer sends, also with a forged address. Only its own gateway answers, and only a ping."""
    everywhere = "0.0.0.0/0"
    assert after.gets_through(guest, rf"({INSIDE}) \ {network_of(guest)}", srcIps=everywhere) is None
    own = rf"{network_of(guest)} \ {PLAN.hosts[guest]['address']}"
    assert after.gets_through(guest, own, ipProtocols="TCP", srcIps=everywhere) is None
    assert after.gets_through(guest, own, ipProtocols="UDP", dstPorts="!67", srcIps=everywhere) is None


@pytest.mark.parametrize("person", STAFF)
def test_staff_reach_the_intranet_and_each_other(after, person):
    rest = rf"({INSIDE}) \ ({', '.join(str(network_of(name)) for name in STAFF)}, {SERVER})"
    assert after.gets_through(person, rest, ipProtocols="TCP", tcpFlags=START) is None
    assert after.gets_through(person, rest, ipProtocols="ICMP", icmpTypes="!0") is None
    assert after.gets_through(person, rest, ipProtocols="!TCP, !ICMP") is None
    assert after.gets_through(person, SERVER, ipProtocols="TCP", dstPorts="!80, !443") is None
    assert after.gets_through(person, SERVER, ipProtocols="UDP", dstPorts="!53") is None


def test_the_server_only_answers(after):
    """If somebody takes it over, they can't go on from there."""
    others = rf"0.0.0.0/0 \ {SERVER}"
    assert after.gets_through("DEL-SRV1", others, ipProtocols="TCP", tcpFlags=START, srcIps="0.0.0.0/0") is None
    assert after.gets_through("DEL-SRV1", others, ipProtocols="UDP", srcPorts="!53, !1645") is None
    assert after.gets_through("DEL-SRV1", others, ipProtocols="ICMP", icmpTypes="!0") is None


def test_the_internet_only_answers(after):
    assert after.gets_through("OUTSIDE", INSIDE, ipProtocols="TCP", tcpFlags=START, srcIps="0.0.0.0/0") is None
    assert after.gets_through("OUTSIDE", INSIDE, ipProtocols="ICMP", icmpTypes="!0") is None
    assert after.gets_through("OUTSIDE", INSIDE, ipProtocols="!TCP, !ICMP") is None


def test_every_tunnel_is_encrypted(load):
    offices = {("DEL-R1", "MUM-R1"), ("BLR-R1", "DEL-R1"), ("BLR-R1", "MUM-R1")}
    assert load("after").tunnels() == offices


def test_devices_reach_their_server_and_their_clock(after):
    """Sign-ins (RADIUS), logs and time. If one of these is blocked, nobody notices until it's needed."""
    tries = []
    for name in PLAN.devices:
        for target, port, answer in ((SERVER, 1645, True), (SERVER, 514, False), ("10.1.255.1", 123, True)):
            if (name, port) != ("DEL-R1", 123):  # that one is the clock
                tries += [
                    ((name, target, port, "UDP"), {"source_address": address, "source_port": port, "answer": answer})
                    for address in after.asks_from(name, target)
                ]
    assert len(tries) >= 32
    assert [t for t, works in zip(tries, try_all(after, tries)) if not works] == []


@pytest.mark.parametrize("which", ["before", "after"])
def test_the_pings_in_packet_tracer_expect_the_right_thing(load, which):
    """The script for Packet Tracer tests the network with pings. Batfish has to agree with what it expects."""
    model, tests = load(which), make_script.pings(PLAN, which)
    with ThreadPoolExecutor(4) as pool:
        works = list(pool.map(lambda t: model.pings(t["from"], t["to"], t["address"]), tests))
    assert [test for test, real in zip(tests, works) if test["works"] != real] == []


# --- If something breaks ---

# Each office has one router with one cable to the internet, and each computer hangs on one switch.
# With these, something stops, so they are listed under "Limits" in the README.
NO_SPARE = {
    "DEL-R1",
    "DEL-SW1",
    "DEL-SW2",
    "MUM-R1",
    "MUM-SW1",
    "MUM-SW2",
    "BLR-R1",
    "BLR-SW1",
    "BLR-SW2",
    "DEL-R1 - ISP",
    "MUM-R1 - ISP",
    "BLR-R1 - ISP",
    "MUM-R1 - MUM-SW1",
    "BLR-R1 - BLR-SW1",
}


def failures(after):
    for name in PLAN.devices:
        yield name, name, []
    for one, two in PLAN.links:
        yield (
            f"{one[0]} - {two[0]}",
            None,
            [one, two] + [end for pair in after.tunnel_ends for end in pair if two[0] == "ISP" and end[0] == one[0]],
        )
    for one, two in after.tunnel_ends:
        yield f"tunnel {one[0]} - {two[0]}", None, [one, two]


def test_one_failure_stops_nothing_that_has_a_spare(after):
    asked = [question for question in questions() if question[-1]]
    stopped = collections.defaultdict(set)
    for name, device, ports in failures(after):
        snapshot = after.without(device, ports)
        results = try_all(after, [((s, address, port, protocol), {}) for s, _, address, port, protocol, _ in asked], snapshot)
        stopped[name] |= {f"{q[0]} -> {q[1]}" for q, works in zip(asked, results) if not works and q[1] != device}
    assert {name: broken for name, broken in stopped.items() if broken and name not in NO_SPARE} == {}
    assert {name for name in NO_SPARE if not stopped[name]} == set(), "these do have a spare, so the list is out of date"


# --- What Batfish doesn't look at ---


def test_every_computer_gets_an_address():
    """The way of a request for an address: through switches that let the answer back, to a gateway that passes it on, to a router that has a list of addresses."""
    devices = {name: Device(text, name, PLAN) for name, text in read_configs("after").items() if name in PLAN.devices}
    distance = {name: 0 for name, device in devices.items() if not device.is_switch or device.has("ip routing")}
    for _ in devices:
        for (one, _), (two, _) in PLAN.links:
            for near, far in ((one, two), (two, one)):
                if near in distance and far in devices:
                    distance[far] = min(distance.get(far, 99), distance[near] + 1)
    for host, about in PLAN.hosts.items():
        if not about.get("dhcp"):
            continue
        network = network_of(host)
        gateways = [
            (device, port)
            for device in devices.values()
            for port in device.interfaces.values()
            if port.address and port.address.network == network and distance[device.name] == 0
        ]
        assert gateways, host
        for device, port in gateways:
            helper = port.find(r"ip helper-address (\S+)")
            server = next((d for d in devices.values() if helper and helper[1] in d.own_addresses), device)
            pools = [
                pool.line
                for pool in server.find_all("ip dhcp pool ")
                if pool.line.has(rf"network {network.network_address} {network.netmask}")
            ]
            assert pools, f"{host}: {server.name} has no addresses for {network}"
            assert pools[0].has(rf"default-router {next(network.hosts())}$")
        for device in devices.values():
            vlan = next(p.vlan_number for d in devices.values() for p in d.user_ports if d.other_end(p) == host)
            if device.has("ip dhcp snooping$") and vlan in vlans_in(device, "ip dhcp snooping vlan"):
                assert device.has("no ip dhcp snooping information option"), (
                    f"{device.name}: the router throws away requests with option 82"
                )
                up = [port for port in device.trunks if distance.get(device.other_end(port), 99) < distance[device.name]]
                assert up and all(port.has("ip dhcp snooping trust") for port in up), (
                    f"{device.name}: the answer for {host} doesn't get through"
                )
                assert all(port.has("ip arp inspection trust") for port in up if vlan in vlans_in(device, "ip arp inspection vlan")), (
                    device.name
                )
