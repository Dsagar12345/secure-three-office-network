"""Writes the access list that an interface should have, as commands to type in."""

import ipaddress

from engine.packets import PRIVATE

INSIDE = ["10.0.0.0 0.255.255.255", "172.16.0.0 0.15.255.255", "192.168.0.0 0.0.255.255"]


def in_ios(network):
    """10.1.10.0/24 -> '10.1.10.0 0.0.0.255'"""
    return f"{network.network_address} {network.hostmask}"


def networks(plan, zones, near=None):
    """The networks of these groups of people, except for the one that is near."""
    found = [ipaddress.ip_network(host["address"] + "/24", strict=False) for host in plan.hosts.values() if host["zone"] in zones]
    return [in_ios(one) for one in dict.fromkeys(found) if one != near]


def administrators(plan):
    """The networks from which people manage the devices, or a gap to fill in."""
    return (networks(plan, ["management"]) if plan else []) or ["<the administrators' network>"]


def put_on(device, port, name, rules, direction="in"):
    """The commands for a list, and for putting it on the interface."""
    commands = [f"no ip access-list extended {name}"] if name in device.lists else []
    commands += [f"ip access-list extended {name}", *(f" {rule}" for rule in rules), f"interface {port.name}"]
    if wrong_way := port.find(rf"ip access-group {name} {'out' if direction == 'in' else 'in'}$"):
        commands.append(f" no {wrong_way.line.text}")
    return "\n".join([*commands, f" ip access-group {name} {direction}"])


def inside(plan, zone, near):
    """What the plan allows these people to do inside, as rules."""
    me, may, rules = in_ios(near), plan.access[zone], []
    for server in [host["address"] for host in plan.hosts.values() if host["zone"] == "servers"]:
        if "web" in may:
            rules += [f"permit tcp {me} host {server} eq www", f"permit tcp {me} host {server} eq 443"]
        if "dns" in may:
            rules.append(f"permit udp {me} host {server} eq domain")
    if "staff" in may:
        rules += [f"permit ip {me} {one}" for one in networks(plan, ["staff"], near)]
    if zone == "servers":  # they only answer: over TCP, and as DNS and RADIUS
        rules += [f"permit tcp {me} any established", f"permit udp {me} eq domain any", f"permit udp {me} eq 1645 any"]
        rules.append(f"permit icmp {me} any echo-reply")
    elif zone != "guests":  # the answers to people who may go everywhere inside, such as administrators
        for one in networks(plan, [other for other, theirs in plan.access.items() if "inside" in theirs], near):
            rules += [f"permit tcp {me} {one} established", f"permit icmp {me} {one} echo-reply"]
    if "inside" in may:
        rules += [f"deny ip any {one}" for one in networks(plan, ["guests"], near)]
    return rules


def for_people(device, port):
    """The list for the people behind this interface. Without a plan, they are guests."""
    plan, near, zone = device.plan, port.address.network, device.zone(port)
    may = plan.access[zone] if plan else ["internet"]
    rules = ["permit udp host 0.0.0.0 eq bootpc host 255.255.255.255 eq bootps"]
    if port.has("standby "):  # the two gateways tell each other that they are alive
        rules.append(f"permit udp {in_ios(near)} host 224.0.0.2 eq 1985")
    if plan:
        rules += inside(plan, zone, near)
    if "internet" in may:
        if "inside" not in may:
            private = [ipaddress.ip_network(one) for one in PRIVATE]
            public = [address for address in device.network.addresses if not any(ipaddress.ip_address(address) in one for one in private)]
            rules += [f"deny ip any {one}" for one in (*INSIDE, *(f"host {address}" for address in public))]
        rules.append(f"permit ip {in_ios(near)} any")
    return put_on(device, port, f"FROM-{zone.upper()}", [*rules, "deny ip any any"])


def for_internet(device, port):
    """The VPN and the answers to what somebody inside has asked for, and nothing else."""
    me, rules = f"host {port.address.ip}" if port.address else "any", []  # the provider may hand out the address
    peers = {found[1] for entry in device.find_all(r"crypto map \S+ \d+ ") for found in entry.line.find_all(r"set peer (\d\S+)")}
    peers |= {found[1] for tunnel in device.interfaces.values() for found in tunnel.find_all(r"tunnel destination (\d\S+)")}
    for peer in sorted(peers):
        rules += [f"permit udp host {peer} {me} eq isakmp", f"permit esp host {peer} {me}", f"permit gre host {peer} {me}"]
    rules += [f"deny ip {one} any" for one in (*INSIDE, "127.0.0.0 0.255.255.255")]
    if device.has("ip nat inside source static"):
        rules.append("! Here, permit the services that you publish.")
    rules += [f"permit tcp any {me} established", f"permit udp any eq domain {me}", f"permit icmp any {me} echo-reply", "deny ip any any"]
    return put_on(device, port, "FROM-INTERNET", rules)


def copied(access_list, device, port, direction):
    """The same list that another device has."""
    rules = [rule.line.text.split(f"access-list {access_list.name} ")[-1] for rule in access_list.rules]
    return put_on(device, port, access_list.name, rules, direction)
