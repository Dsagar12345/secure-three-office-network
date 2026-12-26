"""The ports of the switches.

Every network socket in the office ends in a port of a switch, and so does the socket in the
meeting room. These checks ask what somebody could do who plugs in a laptop there.
"""

import re

from checks import Problem, check, listed, short


def by_channel(ports):
    """The ports of each EtherChannel: [('1', [port, port]), ...]"""
    channels = {}
    for port in ports:
        if found := port.find(r"channel-group (\d+)"):
            channels.setdefault(found[1], []).append(port)
    return list(channels.items())


def to_switches(device, *commands):
    """The commands for the ports that lead to other switches and to the router. Bundled cables count as one port."""
    single = [port for port in device.trunks if not port.has("channel-group")]
    parts = [on_ports(single, *commands)] if single else []
    parts += [on_bundle(number, *commands) for number, _ in by_channel([port for port in device.trunks if port not in single])]
    return "\n".join(parts) or "\n ".join(["interface <port to the router>", *commands])


def on_bundle(number, *commands):
    """The commands for bundled cables."""
    hint = f"! Packet Tracer doesn't know this for a bundle. There, type it on the ports, after: no channel-group {number}"
    return "\n ".join([f"{hint}\ninterface Port-channel{number}", *commands])


def snooping(device, vlans):
    """The commands that switch DHCP snooping on."""
    return f"ip dhcp snooping\nip dhcp snooping vlan {vlans}\nno ip dhcp snooping information option\n" + to_switches(
        device, "ip dhcp snooping trust"
    )


def on_ports(ports, *commands):
    """The commands for several ports, as few lines as possible."""
    names = [port.name for port in ports]
    head = f"interface {names[0]}" if len(names) == 1 else f"interface range {short(ports).replace('-', ' - ')}"
    return "\n ".join([head, *commands])


@check("open-unused-port", "medium", "Ports that nobody uses are on", stig="L2-000210", attack="T1200")
def open_unused_port(device):
    """A port that is on and connected to nothing waits for whoever plugs in first. Switched off, and in a VLAN that goes nowhere, it's of no use to anyone.

    **False alarms.** Without a plan, the script can't see what is plugged in. Then it only reports ports without any settings.
    """
    spare = [
        port
        for port in device.interfaces.values()
        if not device.is_switch
        and port.number
        and port.is_on
        and not port.address
        and re.match(r"\D+\d+(/\d+)+$", port.name)
        and not port.has("ip address|switchport|channel-group|bridge-group|pppoe")
        and not any(name.startswith(port.name + ".") for name in device.interfaces)
    ]
    if spare:
        yield Problem(
            f"{short(spare)} on this router {'has' if len(spare) == 1 else 'have'} no address, but {'is' if len(spare) == 1 else 'are'} on.",
            spare,
            on_ports(spare, "shutdown"),
        )
    if ports := device.unused_ports:
        yield Problem(
            f"{len(ports)} unused port{'s are' if len(ports) > 1 else ' is'} on: {short(ports)}.",
            ports[:1] if ports[0].number else [],
            on_ports(ports, "description Unused", "switchport access vlan 999", "switchport mode access", "shutdown"),
        )


@check("may-become-trunk", "high", "A computer can turn its port into a trunk", stig="L2-000250", attack="T1599")
def may_become_trunk(device):
    """A trunk carries all VLANs. Unless the config says `switchport mode access`, the port negotiates (DTP): if the other end asks for a trunk, it becomes one. A small program on a laptop can ask, and then it's in every VLAN of the company. `switchport access vlan 20` doesn't help, because that only counts while the port isn't a trunk.

    **False alarms.** Newer switches no longer negotiate by default.
    """
    ports = [
        port
        for port in device.ports
        if port.is_on and port.number and port not in device.unused_ports and not port.has("switchport mode (access|trunk)|channel-group")
    ]
    if ports:
        yield Problem(
            f"{short(ports)} will become a trunk if the other end asks.",
            ports,
            on_ports(ports, "switchport mode access", "switchport nonegotiate"),
            looks_safe=any(port.has("switchport access vlan") for port in ports),
        )


@check("trunk-negotiates", "low", "Trunks still negotiate", stig="L2-000200", attack="T1599")
def trunk_negotiates(device):
    """A trunk between two of your own switches has nothing to negotiate. `switchport nonegotiate` also stops the switch from telling everyone on the cable which VLAN domain it belongs to.

    **False alarms.** If the other end relies on the negotiation. In a network where all trunks are set by hand, none does.
    """
    ports = [port for port in device.trunks if not port.has("switchport nonegotiate")]
    if ports:
        yield Problem(f"{short(ports)} negotiate{'s' if len(ports) == 1 else ''}.", ports, on_ports(ports, "switchport nonegotiate"))


@check("native-vlan", "medium", "Trunks and computers share a VLAN", stig="L2-000260", attack="T1599")
def native_vlan(device):
    """Frames of the "native" VLAN cross a trunk without a label. That is VLAN 1 unless the config says otherwise. A computer in the same VLAN can put two labels on a frame: the first switch takes off the outer one, and the second switch delivers the frame to the VLAN on the inner one. So the native VLAN of the trunks should be one that nothing else uses.

    **False alarms.** None.
    """
    used = {port.vlan_number for port in device.user_ports} | {1}
    ports = [port for port in device.trunks if native(port) in used]
    if ports:
        routers = [
            (router, part)
            for port in ports
            for router, its_port in [far_end(device, port)]
            if router
            for part in [native_part(router, its_port)]
            if part
        ]
        yield Problem(
            f"The native VLAN of {short(ports)} is {listed(sorted({str(native(port)) for port in ports}))}.",
            ports,
            "\n".join(
                [
                    on_ports(ports, "switchport trunk native vlan 998"),
                    *(f"! on {router.name}\ninterface {part.name}\n encapsulation dot1Q {part.vlan_number}" for router, part in routers),
                ]
            ),
        )


def native(port):
    found = port.find(r"switchport trunk native vlan (\d+)")
    return int(found[1]) if found else 1


def far_end(device, port):
    """The device and the interface at the other end of a cable, or (None, None)."""
    name, its_port = device.plan.other_end.get((device.name, port.name), (None, None)) if device.plan else (None, None)
    other = device.network.devices.get(name)
    return (other, other.interfaces[its_port]) if other and its_port in other.interfaces else (None, None)


def parts(router, port):
    """A router has one part of its port for each VLAN, such as GigabitEthernet0/0.10."""
    return [part for name, part in router.interfaces.items() if name.startswith(f"{port.name}.")]


def native_part(router, port):
    """The part of a router's port that takes the frames without a label, or None."""
    return next((part for part in parts(router, port) if part.has(r"encapsulation dot1Q \d+ native")), None)


def carried(port):
    """The VLANs that a trunk lets through, as they are written, or None for all."""
    return ",".join(found[1] for found in port.find_all(r"switchport trunk allowed vlan (?:add )?(\S+)")) or None


@check("trunk-carries-everything", "medium", "Trunks carry VLANs that the other end doesn't need", stig="L2-000230", attack="T1599")
def trunk_carries_everything(device):
    """A trunk carries every VLAN unless the config lists them. Whoever takes over the switch at the far end is then in all of them, and every broadcast goes everywhere.

    **False alarms.** None.

    **It misses** a list that is longer than it needs to be.
    """
    ports = [port for port in device.trunks if not carried(port)]
    if ports:
        yield Problem(
            f"{short(ports)} carr{'ies' if len(ports) == 1 else 'y'} all VLANs.",
            ports,
            on_ports(ports, "switchport trunk allowed vlan <the ones that the other end needs>"),
        )


@check("trunk-ends-differ", "medium", "The two ends of a trunk don't match", attack="T1599", whole_network=True)
def trunk_ends_differ(network):
    """If one end is a trunk and the other one a port for a computer, only one VLAN gets across, and it may come out in another VLAN. The same happens if the native VLAN differs. If one end carries a VLAN and the other doesn't, that VLAN silently stops there. If one end of an EtherChannel is `on` and the other uses LACP, the channel doesn't come up, or makes a loop.

    **False alarms.** None. The script needs the plan for this, because it says which ports are connected.
    """
    for (name, port), (other_name, other_port) in network.plan.links if network.plan else []:
        device, other = network.devices.get(name), network.devices.get(other_name)
        one, two = (d and d.interfaces.get(p) for d, p in ((device, port), (other, other_port)))
        for (switch, trunk), (router, its_port) in (((device, one), (other, two)), ((other, two), (device, one))):
            if one and two and trunk in switch.trunks and not router.is_switch:
                part = native_part(router, its_port)
                if (
                    part
                    and part.vlan_number != native(trunk)
                    or not part
                    and native(trunk) in [p.vlan_number for p in parts(router, its_port)]
                ):
                    yield (
                        switch,
                        Problem(
                            f"{short([trunk])} and {router.name} {short([its_port])} have a different native VLAN: {native(trunk)} and "
                            f"{part.vlan_number if part else 'none'}.",
                            [trunk],
                        ),
                    )
            if one and two and trunk in switch.trunks and its_port in router.ports and its_port.has("switchport mode access"):
                yield switch, Problem(f"{short([trunk])} is a trunk, but {router.name} {short([its_port])} isn't.", [trunk])
        if not (one and two and one in device.trunks and two in other.trunks):
            continue
        for what, read in (("native VLAN", native), ("list of VLANs", carried), ("EtherChannel mode", channel_mode)):
            if read(one) != read(two):
                yield (
                    device,
                    Problem(f"{short([one])} and {other.name} {short([two])} have a different {what}: {read(one)} and {read(two)}.", [one]),
                )


def channel_mode(port):
    found = port.find(r"channel-group \d+ mode (\S+)")
    if not found:
        return "none"
    return {"active": "LACP", "passive": "LACP", "desirable": "PAgP", "auto": "PAgP"}.get(found[1], "on")


@check("etherchannel", "low", "Nothing checks the bundled cables")
def etherchannel(device):
    """With `mode on`, a switch uses the cables as one without asking the other end. If the other end doesn't agree, for example after a repair, frames go in circles or disappear. With LACP (`mode active`), both ends agree first.

    **False alarms.** None.
    """
    ports = [port for port in device.ports if channel_mode(port) == "on"]
    if ports:
        yield Problem(
            f"{short(ports)} are bundled without asking the other end.",
            ports,
            "\n".join(on_ports(some, f"channel-group {number} mode active") for number, some in by_channel(ports)),
        )


@check("untrusted-bundle", "medium", "Computers behind bundled cables are cut off")
def untrusted_bundle(device):
    """DHCP snooping and ARP inspection only accept answers from ports that are trusted. If cables are bundled (EtherChannel), the switch asks whether the bundle is trusted, and not its cables. If only the cables are, the computers behind them get no address. Then somebody switches the whole protection off, because "it breaks the network".

    Packet Tracer doesn't have these commands for a bundle. There, leave the cables separate, and spanning tree keeps one of them in reserve.

    **False alarms.** If all computers behind the bundle have addresses that were typed in by hand, DHCP snooping doesn't matter to them.
    """
    for number, ports in by_channel([port for port in device.ports if port.is_on and port.has("channel-group")]):
        bundle, missing = device.interfaces.get(f"Port-channel{number}"), []
        for protection, command in (("ip dhcp snooping$", "ip dhcp snooping trust"), ("ip arp inspection vlan", "ip arp inspection trust")):
            if device.has(protection) and any(port.has(command) for port in ports) and not (bundle and bundle.has(command)):
                missing.append(command)
        if missing:
            yield Problem(
                f"{short(ports)} are trusted, but Port-channel{number} isn't.",
                [port.find(missing[0]).line for port in ports if port.has(missing[0])],
                on_bundle(number, *missing),
            )


@check("vlan-1", "medium", "The default VLAN is in use", stig="L2-000220", attack="T1599")
def vlan_1(device):
    """Every port of a new switch is in VLAN 1, and so is everything that switches tell each other. Computers don't belong there, and the addresses for managing the switches even less.

    **False alarms.** None.
    """
    ports = [port for port in device.user_ports if port.vlan_number == 1 and port.lines]
    if ports:
        yield Problem(f"Computers on {short(ports)} are in VLAN 1.", ports, on_ports(ports, "switchport access vlan <number>"))
    managed = [port for port in device.interfaces.values() if port.vlan_number == 1 and port.address and port.is_on]
    if managed:
        yield Problem(
            f"{short(managed)} has the address {managed[0].address.ip}, so the devices are managed in VLAN 1.",
            managed,
            "! Give the devices a VLAN of their own, and:\ninterface Vlan1\n no ip address\n shutdown",
        )


@check("any-computer", "medium", "Any computer can plug in", stig="L2-000020", attack="T1200")
def any_computer(device):
    """With port security, a port remembers the first computer (`mac-address sticky`) and drops the frames of any other. That also stops the attack that fills the switch's table with invented addresses, after which it sends everything to everyone. An address can be copied, so 802.1X, where the computer has to sign in, is better. The script accepts both.

    `switchport port-security` alone switches it on. All other `port-security` commands only set it up, and that's easy to forget.

    **False alarms.** Ports for meeting rooms, where a new computer every hour is normal.
    """
    ports = [
        port
        for port in device.user_ports
        if not port.has(r"switchport port-security$|dot1x port-control auto|authentication port-control auto")
    ]
    for prepared in (True, False):
        some = [port for port in ports if port.has("switchport port-security ") == prepared]
        if some:
            yield Problem(
                f"{short(some)} "
                + ("have" if len(some) > 1 else "has")
                + (" settings for port security, but it isn't switched on." if prepared else " no port security."),
                some,
                on_ports(
                    some,
                    "switchport port-security",
                    "switchport port-security mac-address sticky",
                    "switchport port-security violation restrict",
                ),
                looks_safe=prepared,
            )


LAST_VLAN = 4094


def numbers(text):
    """'10,20-22' -> {10, 20, 21, 22}"""
    parts = re.findall(r"(\d+)(?:-(\d+))?", text)
    return {number for first, last in parts for number in range(int(first), min(int(last or first), LAST_VLAN) + 1)}


def vlans_in(device, command):
    """The VLANs in a command such as 'ip dhcp snooping vlan 10,20-22'."""
    return set().union(*(numbers(found[1]) for found in device.find_all(command + r" ([\d,-]+)$")))


@check("fake-dhcp", "high", "Any computer can hand out addresses", stig="L2-000130", attack="T1557.003")
def fake_dhcp(device):
    """A computer asks everyone for an address and believes the first answer, which also says where the internet is. An attacker who answers first is on the way of everything that computer sends. With DHCP snooping, the switch accepts such answers only from ports that it trusts.

    It needs two commands: `ip dhcp snooping`, and `ip dhcp snooping vlan` with the VLANs. With only one of them it does nothing. And a trusted port isn't checked at all.

    **False alarms.** In a VLAN where all addresses are typed in by hand, there is nobody to fool.
    """
    on, vlans = device.has("ip dhcp snooping$"), vlans_in(device, "ip dhcp snooping vlan")
    open_ports = [port for port in device.user_ports if not on or port.vlan_number not in vlans]
    if open_ports:
        half = on or bool(vlans)
        needed = ",".join(str(number) for number in sorted({port.vlan_number or 1 for port in open_ports}))
        yield Problem(
            f"Fake DHCP servers are not stopped on {short(open_ports)}"
            + ("." if not half else ", because `ip dhcp snooping vlan` is missing." if on else ", because `ip dhcp snooping` is missing."),
            open_ports,
            snooping(device, needed),
            looks_safe=half,
        )
    trusted = [port for port in device.user_ports if port.has("ip dhcp snooping trust")]
    if trusted:
        yield Problem(
            f"{short(trusted)} is trusted, although a computer is connected there.",
            [port.find("ip dhcp snooping trust").line for port in trusted],
            on_ports(trusted, "no ip dhcp snooping trust"),
            looks_safe=True,
        )


@check("fake-address", "medium", "Any computer can pretend to be the gateway", stig="L2-000150", attack="T1557.002")
def fake_address(device):
    """Computers ask on the network which hardware address belongs to the gateway, and believe any answer (ARP). So an attacker can say "that's me", and gets everything. Dynamic ARP inspection compares each answer with the list of addresses that DHCP snooping has seen, so it needs snooping to be on.

    **False alarms.** Computers whose address was typed in by hand aren't in that list. They need `arp access-list`, which Packet Tracer doesn't have.
    """
    vlans = vlans_in(device, "ip arp inspection vlan")
    seen = vlans_in(device, "ip dhcp snooping vlan") if device.has("ip dhcp snooping$") else set()
    ports = [port for port in device.user_ports if port.vlan_number not in vlans or port.has("ip arp inspection trust")]
    if ports:
        needed = sorted({port.vlan_number or 1 for port in ports})
        half, names = not vlans and any(port.has("ip arp inspection") for port in device.ports), ",".join(map(str, needed))
        first = "" if seen.issuperset(needed) else snooping(device, names) + "\n"
        yield Problem(
            f"Nothing checks who claims to be the gateway on {short(ports)}"
            + (", because `ip arp inspection vlan` is missing." if half else "."),
            ports,
            f"{first}ip arp inspection vlan {names}\n" + to_switches(device, "ip arp inspection trust"),
            looks_safe=bool(vlans) or half,
        )
    elif vlans - seen:
        yield Problem(
            "ARP inspection has nothing to compare with, because DHCP snooping is off for some of its VLANs.",
            [device.find("ip arp inspection vlan").line],
            snooping(device, ",".join(map(str, sorted(vlans)))),
            looks_safe=True,
        )


@check("fake-switch", "medium", "Any computer can act as a switch", stig="L2-000100", attack="T1557")
def fake_switch(device):
    """Switches agree among themselves which cables to use (spanning tree). If a computer joins in and claims to be the best switch, traffic takes its way. And if somebody plugs both ends of a cable into the wall, the network stops. BPDU guard switches a port off as soon as something there talks like a switch.

    `spanning-tree portfast bpduguard default` only counts for ports that have `portfast`. And `bpdufilter` is the opposite of a protection: the port ignores what the other end says, so it can't even notice a loop.

    **False alarms.** None.
    """
    for port in device.user_ports:
        if port.has("spanning-tree bpdufilter enable"):
            yield Problem(
                f"{short([port])} ignores other switches (`bpdufilter`), so it can't notice a loop.",
                [port.find("spanning-tree bpdufilter").line],
                f"interface {port.name}\n no spanning-tree bpdufilter enable\n spanning-tree bpduguard enable",
                looks_safe=True,
            )
    everywhere = device.has("spanning-tree portfast (edge )?bpduguard default")
    ports = [
        port
        for port in device.user_ports
        if not port.has("spanning-tree bpduguard enable|spanning-tree bpdufilter enable")
        and not (everywhere and port.has("spanning-tree portfast"))
    ]
    if ports:
        yield Problem(
            f"{short(ports)} "
            + ("don't" if len(ports) > 1 else "doesn't")
            + " notice when somebody connects a switch"
            + (", because the default only counts for ports with `portfast`." if everywhere else "."),
            ports,
            on_ports(ports, "spanning-tree portfast", "spanning-tree bpduguard enable"),
            looks_safe=everywhere,
        )


@check("flood", "low", "One computer can flood the network", stig="L2-000160", attack="T1498")
def flood(device):
    """Broadcasts go to everyone in the VLAN. A broken network card or a worm can send so many that nothing else gets through. `storm-control` puts a limit on it. A computer can also ask for one address after the other until there are none left, unless the port has `ip dhcp snooping limit rate`.

    **False alarms.** None.
    """
    for what, command in (
        ("broadcasts", "storm-control broadcast level 10"),
        ("requests for an address", "ip dhcp snooping limit rate 10"),
    ):
        ports = [port for port in device.user_ports if not port.has(command.rstrip(" 10"))]
        if ports and (what == "broadcasts" or device.has("ip dhcp snooping$")):
            yield Problem(f"There is no limit for {what} on {short(ports)}.", ports, on_ports(ports, command))


def priority(device, vlan):
    """What this switch says in the vote for the root of the spanning tree. The lowest wins."""
    for found in device.find_all(r"spanning-tree vlan (\S+) (?:priority (\d+)|root (primary|secondary))"):
        if vlan in numbers(found[1]):
            return int(found[2]) if found[2] else {"primary": 24576, "secondary": 28672}[found[3]]
    return 32768


@check("spanning-tree-root", "medium", "The wrong switch is in the middle", attack="T1557", whole_network=True)
def spanning_tree_root(network):
    """All traffic of a VLAN goes through one switch, the root of its spanning tree. If nobody has chosen one, the switch with the lowest hardware address wins, which is usually the oldest. It should be the one next to the router.

    **False alarms.** None. The script needs the plan for this, because it says where the router is.
    """
    if not network.plan:
        return
    for office in dict.fromkeys(device["office"] for device in network.plan.devices.values()):
        switches = [d for d in network.devices.values() if d.is_switch and d.plan and d.plan.devices[d.name]["office"] == office]
        near = [
            d
            for d in switches
            if any(
                other in network.devices and not network.devices[other].is_switch
                for port in d.interfaces.values()
                if (other := d.other_end(port))
            )
        ]
        vlans = sorted({port.vlan_number for d in switches for port in d.user_ports if port.vlan_number})
        chance = [vlan for vlan in vlans if min(priority(d, vlan) for d in switches) == 32768]
        wrong = {}
        for vlan in vlans:
            root = min(switches, key=lambda d: priority(d, vlan))
            if vlan not in chance and root not in near:
                wrong.setdefault(root.name, []).append(str(vlan))
        if near and chance:
            yield (
                near[0],
                Problem(
                    f"Nobody has chosen the root for VLAN {listed(map(str, chance))} in {office}, so it's up to chance.",
                    fix=f"spanning-tree vlan {','.join(map(str, chance))} priority 4096",
                ),
            )
        for name, vlans in wrong.items() if near else []:
            yield (
                network.devices[name],
                Problem(
                    f"This switch is the root for VLAN {listed(vlans)} in {office}, but {near[0].name} is the one next to the router.",
                    [network.devices[name].find("spanning-tree vlan").line],
                    f"no spanning-tree vlan {','.join(vlans)} priority\n! on {near[0].name}\nspanning-tree vlan {','.join(vlans)} priority 4096",
                ),
            )


@check("may-become-root", "low", "Any switch behind this one could take over", stig="L2-000090", attack="T1557", whole_network=True)
def may_become_root(network):
    """`spanning-tree guard root` closes a port when the switch behind it claims to be the root. It belongs on the ports of the root that lead to other switches.

    **False alarms.** Not on the cables between two core switches, where the other one should take over if the first one fails. The script leaves those out.
    """
    if not network.plan:
        return
    for device in network.devices.values():
        vlans = {port.vlan_number for d in network.devices.values() for port in d.user_ports if port.vlan_number}
        mine = min((priority(device, vlan) for vlan in vlans), default=32768)
        if not device.is_switch or mine == 32768:
            continue
        ports = []
        for port in device.trunks:
            other = network.devices.get(device.other_end(port))
            group = port.find(r"channel-group (\d+)")
            guarded = (
                port.has("spanning-tree guard root")
                or group
                and device.interfaces.get(f"Port-channel{group[1]}")
                and device.interfaces[f"Port-channel{group[1]}"].has("spanning-tree guard root")
            )
            if other and other.is_switch and not guarded and min((priority(other, vlan) for vlan in vlans), default=32768) == 32768:
                ports.append(port)
        if ports:
            yield (
                device,
                Problem(f"The switches behind {short(ports)} could become the root.", ports, on_ports(ports, "spanning-tree guard root")),
            )


@check("old-spanning-tree", "low", "After a broken cable, the network stops for half a minute", stig="L2-000180")
def old_spanning_tree(device):
    """The old spanning tree waits 30 to 50 seconds before it uses another cable. `rapid-pvst` needs about one.

    **False alarms.** None.
    """
    if device.trunks and not device.has("spanning-tree mode (rapid-pvst|mst)"):
        found = device.find("spanning-tree mode")
        yield Problem("The switch uses the old spanning tree.", [found.line] if found else [], "spanning-tree mode rapid-pvst")


@check("loop-guard", "low", "A half-broken cable can make a loop", stig="L2-000110")
def loop_guard(device):
    """If a cable still works in one direction only, a switch no longer hears the other one, thinks it's gone, and opens its spare cable. Then frames go in circles. With `spanning-tree loopguard default`, the port stays closed instead.

    **False alarms.** None.
    """
    if len(device.trunks) > 1 and not device.has("spanning-tree loopguard default"):
        yield Problem("Loop guard is off.", fix="spanning-tree loopguard default")


@check("vtp", "medium", "Another switch can delete all VLANs", stig="L2-000030", attack="T1565")
def vtp(device):
    """With VTP, switches copy the list of VLANs from each other, and the highest version number wins. An old switch from the shelf can have a higher number, and then all VLANs of the company are gone. In `transparent` mode, a switch keeps its own list.

    **False alarms.** If the network uses VTP version 3, which has a password and one switch in charge. The running config doesn't show that.
    """
    if device.trunks and not device.has("vtp mode (transparent|off)"):
        yield Problem("The switch takes over the VLANs of others (VTP).", fix="vtp mode transparent")
