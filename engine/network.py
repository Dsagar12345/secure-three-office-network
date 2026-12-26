"""What the checks need to know about a device: its ports, its addresses, and what is at the other end."""

import functools
import pathlib
import re

from engine.config import ADDRESS, Config, Interface, expand_range, full_name
from engine.lists import read_lists
from engine.packets import ALL, ANSWERS, ICMP, NONE, PRIVATE, TCP, UDP, like, sent_by, to

# The ports of each model. A config that somebody typed doesn't mention ports that are as they were
# in the box, but on a switch those are on.
MODELS = {
    "2911": "GigabitEthernet0/0 - 2",
    "2960-24TT": "FastEthernet0/1 - 24, GigabitEthernet0/1 - 2",
    "3650-24PS": "GigabitEthernet1/0/1 - 24, GigabitEthernet1/1/1 - 4",
}


class Device(Config):
    """One router or switch. Without a plan, it knows only what its config says."""

    def __init__(self, text, path, plan=None):
        super().__init__(text, path)
        self.plan = plan if plan and self.name in plan.devices else None
        self.lists = read_lists(self)
        if self.plan:
            for name in expand_range(MODELS.get(self.plan.devices[self.name]["model"], "")):
                self.interfaces.setdefault(name, Interface(name, None))
        # In "show running-config", a router's port always says something about an IP address.
        ports = [
            port
            for port in self.interfaces.values()
            if re.match(r"\D+\d+(/\d+)+$", port.name) and not port.has("no switchport|(no )?ip address")
        ]
        self.is_switch = len(ports) >= 8 or any(port.has("switchport") for port in ports)
        self.ports = ports if self.is_switch else []
        self.vlan_names = {}
        for found in self.find_all(r"vlan (\d+)$"):
            name = found.line.find(r"name (.+)")
            self.vlan_names[int(found[1])] = name[1] if name else ""

    @property
    def own_addresses(self):
        """All addresses of this device, also those that it shares with a partner."""
        found = [str(port.address.ip) for port in self.interfaces.values() if port.address]
        return found + [one[1] for port in self.interfaces.values() for one in port.find_all(rf"(?:standby|vrrp) \d+ ip {ADDRESS}")]

    def other_end(self, port):
        """The name of the device or computer at the other end of the cable, or None."""
        return self.plan.other_end.get((self.name, port.name), (None,))[0] if self.plan else None

    # --- Ports of a switch ---

    @property
    def trunks(self):
        return [port for port in self.ports if port.is_on and port.has("switchport mode trunk")]

    @property
    def user_ports(self):
        """Ports that are on and have a computer at the other end, as far as anyone can tell."""
        ports = [port for port in self.ports if port.is_on and not port.has("switchport mode trunk|channel-group")]
        if self.plan:
            return [port for port in ports if self.other_end(port) in self.plan.hosts]
        return [port for port in ports if port.has("switchport (access vlan|mode access)")]

    @property
    def unused_ports(self):
        ports = [port for port in self.ports if port.is_on]
        if self.plan:
            return [port for port in ports if not self.other_end(port)]
        return [port for port in ports if not port.lines]

    # --- Who is behind an interface ---

    def zone(self, port):
        """'staff', 'guests', 'internet' and so on, or None if nobody can tell."""
        if port.has("ip nat outside") or self.plan and self.other_end(port) in self.plan.provider:
            return "internet"
        vlan = port.vlan_number
        if self.plan:
            role = self.plan.vlans.get(vlan)
            return role if role in self.plan.access else None
        name = " ".join([self.vlan_names.get(vlan, ""), *(found[1] for found in port.find_all("description (.+)"))])
        return "guests" if re.search("guest|visitor", name, re.IGNORECASE) else None

    def list_on(self, port, direction):
        """The list that filters what comes "in" or goes "out" here. None if there is none, or if it doesn't exist."""
        found = port.find(rf"ip access-group (\S+) {direction}")
        return self.lists.get(found[1]) if found else None

    def let_in(self, port, packets=ALL):
        """Which of these packets get past the lists of this device, when they arrive at this interface."""
        access_list = self.list_on(port, "in")
        if access_list:
            packets = packets & access_list.allowed()
        for other in self.interfaces.values():
            access_list = self.list_on(other, "out")
            if access_list and other.address:
                there = packets & to(other.address.network)
                packets = (packets - there) | (there & access_list.allowed())
        return packets

    def answers(self):
        """What the device itself answers: sign-ins, SNMP and its web page. Each of them can have a list."""
        packets = NONE
        for found in self.find_all(r"line vty\b"):
            line, spoken = found.line, found.line.find("transport input (.+)")
            words = spoken[1].split() if spoken else ["all"]
            if "none" in words or not (self.has("aaa new-model|username ") or line.has("no login|password ")):
                continue
            ports = NONE
            for port, name in ((22, "ssh"), (23, "telnet")):
                if name in words or "all" in words:
                    ports = ports | like("protocol", TCP) & like("to_port", port)
            packets = packets | ports & self._allowed_by(line.find(r"access-class (\S+) in"))
        for found in self.find_all(r"snmp-server community (\S+)(?: view \S+)?(?i: (?:RO|RW))?(?: (\S+))?"):
            packets = packets | like("protocol", UDP) & like("to_port", 161) & self._allowed_by(found if found[2] else None, 2)
        if self.has("ip http server"):
            packets = packets | like("protocol", TCP) & like("to_port", 80)
        return packets

    def _allowed_by(self, found, part=1):
        """What a list allows that is mentioned in this line. No list, or one that doesn't exist, allows everything."""
        access_list = self.lists.get(found[part]) if found else None
        return access_list.allowed() if access_list else ALL

    # --- VPN and routing ---

    def start_of(self, tunnel):
        """The interface where the packets of a tunnel leave the device, or None."""
        source = tunnel.find(r"tunnel source (.+)")
        return source and next(
            (
                port
                for port in self.interfaces.values()
                if port.name == full_name(source[1]) or port.address and str(port.address.ip) == source[1]
            ),
            None,
        )

    def protected(self, tunnel):
        """Does IPsec encrypt what goes through this tunnel?"""
        if tunnel.has("tunnel protection ipsec"):
            return True
        port, target = self.start_of(tunnel), tunnel.find(rf"tunnel destination {ADDRESS}")
        crypto = port and port.find(r"crypto map (\S+)")
        if not crypto or not target:
            return False
        gre = ALL & like("protocol", 47) & to(target[1])
        if port.address:  # it may also get its address from the provider
            gre = gre & sent_by(port.address.ip)
        for entry in self.find_all(rf"crypto map {re.escape(crypto[1])} \d+ ipsec-isakmp"):
            address = entry.line.find(r"match address (\S+)")
            access_list = self.lists.get(address[1]) if address else None
            if access_list and gre & access_list.allowed():
                return True
        return False


class Network:
    """All devices together, for mistakes that only show when you compare them."""

    def __init__(self, devices, plan=None, nameless=()):
        self.devices = {}
        self.plan = plan
        self.nameless = nameless  # files that were left out, because no device says its name there
        for device in devices:
            if device.name in self.devices:  # nobody has given them a name, so all of them are called "Switch"
                device.name, device.plan = f"{device.name} ({pathlib.Path(device.path).name})", None
            self.devices[device.name] = device
            device.network = self

    @functools.cached_property
    def addresses(self):
        """All addresses of all devices: {'10.1.255.1': (device, interface), ...}"""
        return {
            str(port.address.ip): (device, port) for device in self.devices.values() for port in device.interfaces.values() if port.address
        }

    @functools.cached_property
    def own(self):
        """Packets to the devices themselves."""
        return to(*(address for device in self.devices.values() for address in device.own_addresses))

    @functools.cached_property
    def exposed(self):
        """Packets to the devices that get somewhere: to a sign-in, to SNMP or to the web page."""
        packets = NONE
        for device in self.devices.values():
            packets = packets | to(*device.own_addresses) & device.answers()
        return packets

    @functools.cached_property
    def inside(self):
        """Packets to anything that isn't the internet. Without a plan, that is every private network in the configs."""
        if self.plan:
            return ALL & (to(*PRIVATE) | self.own)
        networks = [str(port.address.network) for device in self.devices.values() for port in device.interfaces.values() if port.address]
        networks += [
            f"{route[1]}/{route[2]}" for device in self.devices.values() for route in device.find_all(r"ip route (\d\S+) (\d\S+) ")
        ]
        return ALL & (to(*networks) & to(*PRIVATE) | self.own)


def read(path):
    """The text in a file. PowerShell saves it as UTF-16, and some editors put a mark in front of UTF-8."""
    data = path.read_bytes()
    return data.decode("utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig", errors="replace")


def read_network(folder, plan=None):
    """All configs in a folder, or a single one."""
    folder = pathlib.Path(folder)
    paths = [folder] if folder.is_file() else sorted(path for path in folder.iterdir() if path.suffix.lower() in (".cfg", ".conf", ".txt"))
    devices = [Device(read(path), path, plan) for path in paths if path.is_file()]
    nameless = [device.path.name for device in devices if not device.has("hostname ")]
    devices = [device for device in devices if device.has("hostname ")]
    return Network(devices, plan if any(device.plan for device in devices) else None, nameless)


# What a list may let through without anyone starting anything new: answers, a request for an
# address, and what stays within the own network (gateways also tell each other that they are alive).
HARMLESS = ALL & (
    ANSWERS
    | like("protocol", ICMP) & (like("from_port", 0) | like("from_port", 3) | like("from_port", 11))
    | like("protocol", UDP) & like("from_port", 68) & like("to_port", 67) & to("255.255.255.255")
    | to("224.0.0.0/4")
)
