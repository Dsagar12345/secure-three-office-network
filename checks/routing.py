"""How the routers find their way.

Whoever can change the routes decides which way every packet takes.
"""

import ipaddress
import re

from checks import Problem, check, short
from engine.config import ADDRESS


def speakers(device):
    """The interfaces where the device talks to other routers: [(protocol, interface), ...]"""
    found = []
    for block in device.find_all(r"router (ospf|eigrp|rip)\b"):
        quiet = {one[1] for one in block.line.find_all(r"passive-interface (\S+)")}
        loud = {one[1] for one in block.line.find_all(r"no passive-interface (\S+)")}
        networks = [
            (int(ipaddress.IPv4Address(one[1])), int(ipaddress.IPv4Address(one[2])) if one[2] else None)
            for one in block.line.find_all(rf"network {ADDRESS}(?: {ADDRESS})?")
        ]
        for port in device.interfaces.values():
            if not port.address or not port.is_on or port.name.startswith("Loopback"):
                continue
            if port.name in quiet or "default" in quiet and port.name not in loud:
                continue
            address = int(port.address.ip)
            joined = any(
                address | wildcard == network | wildcard if wildcard is not None else address in _class(network)
                for network, wildcard in networks
            )
            if joined or port.has(rf"ip {block[1]} \d+ area"):
                found.append((block[1], block.line, port))
    return found


def _class(network):
    """The old classes A, B and C, which RIP and EIGRP use if there is no mask."""
    prefix = 8 if network >> 24 < 128 else 16 if network >> 24 < 192 else 24
    return range(network & ~(2 ** (32 - prefix) - 1), (network | 2 ** (32 - prefix) - 1) + 1)


@check("fake-router", "high", "Any computer can change the routes", stig="RT-000050", attack="T1557")
def fake_router(device):
    """Routers tell each other the way. If a laptop joins in, it can say that the way to the server leads through the laptop. So routers should only talk to each other where there are other routers (`passive-interface` for all the rest), and sign what they say with a key.

    It takes two commands on the interface: one with the key, and `ip ospf authentication message-digest`, which switches it on. With only the key, OSPF works as before, without checking anything.

    **False alarms.** None. Tunnels are left out, because IPsec already signs everything in them. If a tunnel isn't encrypted, `tunnel-in-the-clear` says so.
    """
    signed = {
        "ospf": r"ip ospf authentication message-digest",
        "eigrp": "ip authentication mode eigrp",
        "rip": "ip rip authentication mode md5",
    }
    crowd, key_only, open_ports = [], [], []
    for protocol, block, port in speakers(device):
        if port.name.startswith("Tunnel"):
            continue
        if port.has(signed[protocol]) or protocol == "ospf" and block.has(r"area \S+ authentication message-digest"):
            if protocol == "ospf" and not port.has("ip ospf message-digest-key"):
                yield Problem(
                    f"OSPF on {short([port])} has to be signed, but there is no key for it.",
                    [port],
                    f"interface {port.name}\n ip ospf message-digest-key 1 md5 <key>",
                    looks_safe=True,
                )
            continue
        if device.zone(port) not in (None, "internet"):
            crowd.append(port)
        else:
            (key_only if port.has("ip ospf message-digest-key") else open_ports).append(port)
    commands = "ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 <key>"
    if crowd:
        yield Problem(
            f"The device listens to routers on {short(crowd)}, where there are only computers.",
            crowd,
            "router ospf 1\n " + "\n ".join(f"passive-interface {port.name}" for port in crowd),
        )
    if key_only:
        yield Problem(
            f"There is a key for OSPF on {short(key_only)}, but nothing says that it has to be used.",
            key_only,
            "\n".join(f"interface {port.name}\n ip ospf authentication message-digest" for port in key_only),
            looks_safe=True,
        )
    if open_ports:
        yield Problem(
            f"Routers on {short(open_ports)} are believed without a key.",
            open_ports,
            "\n".join(f"interface {port.name}\n {commands}" for port in open_ports),
        )


@check("proxy-arp", "low", "The router answers for addresses that aren't there", stig="RT-000380", attack="T1557.002")
def proxy_arp(device):
    """With proxy ARP, a router says "that's me" when a computer looks for an address in another network. It is on by default, hides wrong settings on computers, and makes the network easier to explore.

    **False alarms.** Very old computers that don't know what a gateway is.
    """
    ports = [
        port
        for port in device.interfaces.values()
        if port.address and port.is_on and not port.has("no ip proxy-arp") and not re.match("Loopback|Tunnel", port.name)
    ]
    if ports and (not device.is_switch or device.has("ip routing")):
        yield Problem(
            f"Proxy ARP is on for {short(ports)}.", ports, "\n".join(f"interface {port.name}\n no ip proxy-arp" for port in ports)
        )
