"""Who can reach what.

An access list is only worth what it really lets through. These checks calculate that for all
possible packets, instead of looking for certain words in the config.
"""

import difflib
import functools
import re

from checks import Problem, check, listed, new_lists, short
from engine.config import ADDRESS
from engine.network import HARMLESS
from engine.packets import ALL, NONE, PRIVATE, TCP, UDP, between, like, sent_by, to

SIGN_IN = like("protocol", TCP) & between("to_port", 22, 23)
WEB = like("protocol", TCP) & (like("to_port", 80) | like("to_port", 443))
DNS = like("to_port", 53)
DHCP = like("protocol", UDP) & like("to_port", 67)
# OSPF, EIGRP and BGP with the provider. Whether they are signed is up to another check.
ROUTING = between("protocol", 88, 89) | like("protocol", TCP) & like("to_port", 179)
# GRE, ESP, AH, and the two ports where the ends of a VPN agree on keys
VPN = between("protocol", 47, 47) | between("protocol", 50, 51) | like("protocol", UDP) & (like("to_port", 500) | like("to_port", 4500))


@functools.cache
def planned(network, zone):
    """What the plan allows to this group of people."""
    if not network.plan:  # without a plan, everyone would agree that guests get the internet, and often DNS
        return (ALL - network.inside) | DNS
    hosts = network.plan.hosts.values()
    servers = to(*(host["address"] for host in hosts if host["zone"] == "servers"))
    places = {
        "staff": to(*(f"{host['address']}/24" for host in hosts if host["zone"] == "staff")),
        "web": servers & WEB,
        "dns": servers & DNS,
        "server": servers,
        "devices": network.own,
        "inside": network.inside - to(*(f"{host['address']}/24" for host in hosts if host["zone"] == "guests")),
        "internet": ALL - network.inside,
    }
    allowed = NONE
    for place in network.plan.access[zone]:
        allowed = allowed | places[place]
    if zone == "servers":  # what the services on the server answer: DNS and sign-ins
        allowed = allowed | like("protocol", UDP) & (
            like("from_port", 53) | between("from_port", 1645, 1646) | between("from_port", 1812, 1813)
        )
    return allowed


def gateways(device):
    """The interfaces where the traffic of a group of people arrives."""
    if device.is_switch and not device.has("ip routing"):
        return []
    return [port for port in device.interfaces.values() if port.address and port.is_on and device.zone(port) not in (None, "internet")]


def too_much(device, port):
    """What gets past the lists of this device although it shouldn't."""
    network, near, own = device.network, to(port.address.network), device.network.own
    exposed = network.exposed  # an address of a device is only worth something where the device answers
    fine = HARMLESS | DHCP | (near - exposed) | (own - exposed) | planned(network, device.zone(port))
    return device.let_in(port, ALL & sent_by(port.address.network)) - fine


def in_words(network, packets):
    """What somebody can reach with these packets."""
    found = []
    if network.plan:
        for zone, name in (
            ("servers", "the server"),
            ("staff", "the computers of staff"),
            ("management", "the administrators"),
            ("guests", "the computers of guests"),
        ):
            hosts = [host for host in network.plan.hosts.values() if host["zone"] == zone]
            offices = [network.plan.office(host) for host in hosts if packets & to(host["address"])]
            if offices:
                found.append(name + (f" in {listed(offices)}" if len(offices) < len(hosts) else ""))
    else:
        nets = {
            port.address.network
            for device in network.devices.values()
            for port in device.interfaces.values()
            if port.address and port.address.network.prefixlen < 30
        }
        found += [str(net) for net in sorted(nets) if packets & to(net) - network.own]
    devices = [name for name, device in network.devices.items() if packets & SIGN_IN & to(*device.own_addresses)]
    if devices:
        found.append(f"the sign-in of {listed(devices, 2)}")
    return listed(found) if found else f"more than they should, for example with {packets}"


def is_used(device, access_list):
    return any(
        f" {access_list.name} " in f"{line.text} "
        for block in device.lines
        for line in (block, *block.lines)
        if not line.text.startswith(("ip access-list ", "access-list ", "permit ", "deny ", "remark "))
    )


def forgotten(device, port):
    """A list that somebody has written for the computers behind this interface, but that isn't in use."""
    network = f"{port.address.network.network_address} {port.address.network.hostmask}"
    return next(
        (
            access_list
            for access_list in device.lists.values()
            if any(network in rule.line.text for rule in access_list.rules) and not is_used(device, access_list)
        ),
        None,
    )


def to_blame(device, port, packets):
    """The rules that let these packets in, or the interface if it has no list."""
    access_list = device.list_on(port, "in")
    if not access_list:
        return [port]
    return [rule.line for rule, decided in access_list.decide() if rule.permit and decided & packets]


@check("guests-get-in", "critical", "Guests can reach the company", stig="RT-000010", attack="T1021")
def guests_get_in(device):
    """The guests' network is for people whom nobody knows, on computers that nobody checks. They should get the internet and nothing else. The script takes everything that a computer in the guests' network could send, removes what the list on its gateway drops, and looks at what is left.

    **False alarms.** If another device on the way drops it. The script only looks at one device at a time. Also see [Packet Tracer's own mistakes](#packet-tracers-own-mistakes).

    **It needs** the plan, or a VLAN or port with "guest" in its name.
    """
    for port in gateways(device):
        if device.zone(port) == "guests" and (left := too_much(device, port)):
            wrong_way, written = port.find(r"ip access-group (\S+) out"), forgotten(device, port)
            text, lines = f"Guests on {short([port])} can reach {in_words(device.network, left)}.", to_blame(device, port, left)
            if wrong_way and not device.list_on(port, "in"):
                text, lines = f"{text} The list `{wrong_way[1]}` is on the way out, so it only sees the answers.", [wrong_way.line]
            elif written:
                text += f" There is a list for them, `{written.name}`, but nothing uses it."
            yield Problem(text, lines, new_lists.for_people(device, port), looks_safe=port.has("ip access-group") or written is not None)


@check("more-than-planned", "high", "Computers can reach more than the plan allows", stig="RT-000010", attack="T1021")
def more_than_planned(device):
    """One click on a bad attachment, and an attacker sits on somebody's computer. What they can do next depends on what that computer can reach. The plan (`network.toml`) says who may reach what, and this check reports everything beyond that.

    **False alarms.** If the plan is wrong or old. Then change the plan, and the tests will use the new one, too.

    **It needs** the plan.
    """
    if not device.plan:
        return
    for port in gateways(device):
        if device.zone(port) != "guests" and (left := too_much(device, port)):
            zone = {"staff": "Staff", "servers": "The server", "management": "Administrators"}[device.zone(port)]
            written = forgotten(device, port)
            yield Problem(
                f"{zone} on {short([port])} can also reach {in_words(device.network, left)}."
                + (f" There is a list for them, `{written.name}`, but nothing uses it." if written else ""),
                to_blame(device, port, left),
                new_lists.for_people(device, port),
                looks_safe=port.has("ip access-group") or written is not None,
            )


@check("internet-gets-in", "critical", "The internet can start connections to the inside", stig="RT-000240", attack="T1133")
def internet_gets_in(device):
    """A new address on the internet is found and tried by programs within minutes. The list on that interface should let in the VPN and the answers to what somebody inside has asked for, and nothing else.

    **False alarms.** If a firewall in front of the router does this. Services that the router passes on to a server (`ip nat inside source static`) are left out.

    **It misses** a VPN that is open to everyone, and packets that only pretend to be answers. A list can't remember who has asked.
    """
    for port in device.interfaces.values():
        if device.zone(port) != "internet" or not port.is_on or not port.address:
            continue
        published = to(
            *(found[1] for found in device.find_all(rf"ip nat inside source static (?:(?:tcp|udp) \S+ \d+ )?(?:\d\S+ )?{ADDRESS}"))
        )
        answers = like("protocol", UDP) & (like("from_port", 53) | like("from_port", 123))
        goal = to(*PRIVATE) | to(port.address.ip)
        left = (device.let_in(port, ALL) & goal) - HARMLESS - VPN - ROUTING - answers - published
        if not left:
            continue
        named = port.find(r"ip access-group (\S+) in")
        if not device.list_on(port, "in"):
            yield Problem(
                f"Nothing filters what comes in on {short([port])}.",
                [port],
                new_lists.for_internet(device, port),
                looks_safe=named is not None,
            )
        else:
            left = left.prefer(SIGN_IN, to(port.address.ip), sent_by("198.51.100.0/24"))
            yield Problem(
                f"The list on {short([port])} lets the internet in, for example {left}.",
                to_blame(device, port, left),
                new_lists.for_internet(device, port),
                looks_safe=True,
            )


@check("fake-source", "medium", "Packets may lie about where they come from", stig="RT-000270", attack="T1498.002")
def fake_source(device):
    """A packet from the internet can't really come from 10.1.99.50, and a guest's computer has no business sending as somebody else. Without a rule against it, such packets get past lists that trust an address. It is also how many attacks on others hide where they start.

    **False alarms.** Where the provider really uses private addresses.
    """
    outside = [port for port in device.interfaces.values() if device.zone(port) == "internet" and device.list_on(port, "in")]
    found = {}
    for port in outside:
        if left := device.let_in(port, ALL & sent_by(*PRIVATE, "127.0.0.0/8")) - VPN:
            found[port] = (left, "The internet can send packets that seem to come from inside, on")
    for port in gateways(device):
        if left := device.let_in(port, ALL - sent_by(port.address.network) - DHCP - to("224.0.0.0/4")):
            if not port.has("ip verify unicast"):
                found[port] = (left, "Computers can send with somebody else's address on")
    for text in dict.fromkeys(text for _, text in found.values()):
        ports = [port for port, (_, why) in found.items() if why == text]
        lines = [line for port in ports for line in to_blame(device, port, found[port][0])]
        new = "\n".join((new_lists.for_internet if port in outside else new_lists.for_people)(device, port) for port in ports)
        yield Problem(f"{text} {short(ports)}.", lines, new, looks_safe=any(device.list_on(port, "in") for port in ports))


@check("second-gateway", "high", "The spare gateway has other rules than the first", stig="RT-000010", attack="T1021", whole_network=True)
def second_gateway(network):
    """Two switches share the job of the gateway (HSRP), and if one fails, the other takes over within seconds. If somebody has changed the list on only one of them, the network suddenly lets through what it shouldn't, on a day when everyone is busy with something else. The script compares what the two lists allow, so they may be written differently.

    **False alarms.** None.
    """
    pairs = {}
    for device in network.devices.values():
        for port in device.interfaces.values():
            for found in port.find_all(r"(?:standby|vrrp) \d+ ip (\S+)"):
                pairs.setdefault(found[1], []).append((device, port))
    for address, partners in pairs.items():
        first, port = partners[0]
        for other, other_port in partners[1:]:
            for direction in ("in", "out"):
                lists = first.list_on(port, direction), other.list_on(other_port, direction)
                one, two = ((access_list.allowed() if access_list else ALL) - HARMLESS for access_list in lists)
                for loose, loose_port, strict, its_list, more in (
                    (first, port, other, lists[1], one - two),
                    (other, other_port, first, lists[0], two - one),
                ):
                    if more:
                        yield (
                            loose,
                            Problem(
                                f"{short([loose_port])} lets through what {strict.name} blocks, for example {more}. Both are the gateway {address}.",
                                [loose_port],
                                new_lists.copied(its_list, loose, loose_port, direction),
                                looks_safe=True,
                            ),
                        )


@check("missing-list", "critical", "A list is used, but doesn't exist or is empty", stig="RT-000010", attack="T1021")
def missing_list(device):
    """If an interface or a line uses a list that nobody has written, IOS doesn't complain. It lets everything through. A list without a single rule does the same. Usually the name has a typing error, or the list was deleted to write it again.

    **False alarms.** None.
    """
    for line in device.lines:
        for one in line.lines:
            for pattern in (r"ip access-group (\S+) (?:in|out)", r"access-class (\S+) (?:in|out)"):
                found = line.find(pattern)
                if found and found.line is one and found[1] not in device.lists:
                    empty = device.has(rf"(ip access-list \S+|access-list) {re.escape(found[1])}(?!\S)")
                    why = "has no rules" if empty else "doesn't exist"
                    near = [] if empty else difflib.get_close_matches(found[1], device.lists, 1)
                    admins = "".join(f"\n permit {network}" for network in new_lists.administrators(device.plan))
                    fix = (
                        f"{line.text}\n {one.text.replace(found[1], near[0])}"
                        if near
                        else (
                            f"ip access-list standard {found[1]}{admins}"
                            if one.text.startswith("access-class")
                            else f"ip access-list extended {found[1]}\n <its rules>"
                        )
                    )
                    yield Problem(
                        f"`{line.text}` uses the list `{found[1]}`, which {why}, so everything gets through."
                        + (f" Is it `{near[0]}`?" if near else ""),
                        [one],
                        fix,
                        looks_safe=True,
                    )


@check("unused-list", "low", "A list exists, but nothing uses it", stig="RT-000010")
def unused_list(device):
    """Somebody wrote it for a reason. Either it's left over, or the line that switches it on is missing.

    **False alarms.** Lists that are only there for a while, such as for debugging. Also see [Packet Tracer's own mistakes](#packet-tracers-own-mistakes).
    """
    for access_list in device.lists.values():
        if not is_used(device, access_list):
            yield Problem(
                f"Nothing uses the list `{access_list.name}`.",
                [access_list.line],
                "! Put it on an interface, or delete it.",
                looks_safe=True,
            )


@check("dead-rule", "medium", "A rule never does anything", stig="RT-000010", attack="T1021")
def dead_rule(device):
    """IOS reads a list from the top and stops at the first rule that fits. If the rules above already decide about everything that a rule fits, it never gets its turn. So a `deny` under a `permit ip any any` protects nobody. The script finds this also when it takes several rules together to cover the last one.

    **False alarms.** None. Rules that would decide the same as the ones above are left out, because they do no harm.
    """
    for access_list in device.lists.values():
        dead = {}
        for rule in access_list.dead_rules():
            above = access_list.decide()[: access_list.rules.index(rule)]
            to_blame = [other for other, decided in above if other.permit != rule.permit and decided & rule.packets]
            if to_blame:  # the last one, because until then the rule still had something left to decide
                dead.setdefault(to_blame[-1], []).append(rule)
        for above, rules in dead.items():
            yield Problem(
                f"In `{access_list.name}`, {len(rules)} rule{'s' if len(rules) > 1 else ''} below `{above.line.text}` never "
                + ("do" if len(rules) > 1 else "does")
                + " anything.",
                [above.line, *(rule.line for rule in rules)],
                "! Move them up, or make the rule above narrower.",
                looks_safe=not rules[0].permit,
            )
