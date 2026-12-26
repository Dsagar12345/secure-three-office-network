"""Reads the config of a router or switch.

It takes what "show running-config" prints, also when it was copied out of a terminal, and the
files in configs/, which are written the same way but may use "interface range".
"""

import ipaddress
import pathlib
import re

# The first letters are enough for IOS, so "Gi0/1" and "GigabitEthernet0/1" are the same port.
KINDS = [
    "GigabitEthernet",
    "FastEthernet",
    "TenGigabitEthernet",
    "Ethernet",
    "Serial",
    "Tunnel",
    "Loopback",
    "Port-channel",
    "Vlan",
    "Null",
]
PORT = re.compile(r"([A-Za-z][A-Za-z-]*)\s*([\d/.]+)$")

# A copy from a terminal has more in it than the config: what was typed, messages, other output.
NOT_CONFIG = re.compile(r"^(\S+[#>]|\*|%|Building configuration|Current configuration|Using \d+ out of)")


def full_name(port):
    """'Gi0/1' -> 'GigabitEthernet0/1'"""
    match = PORT.match(port.strip())
    if not match:
        return port.strip()
    kind = next((k for k in KINDS if k.lower().startswith(match[1].lower())), match[1])
    return kind + match[2]


def expand_range(ports):
    """'FastEthernet0/3 - 5, GigabitEthernet0/2' -> the names of all four ports"""
    names = []
    for part in ports.split(","):
        first, _, last = part.partition("-") if "Port-channel" not in part else (part, "", "")
        first = full_name(first)
        names.append(first)
        if last.strip():
            start, number = re.match(r"(.*?)(\d+)$", first).groups()
            end = int(re.search(r"(\d+)$", last)[1])
            names += [f"{start}{n}" for n in range(int(number) + 1, end + 1)]
    return names


class Line:
    """One line of a config, and the lines below that belong to it."""

    def __init__(self, text, number):
        self.text = text
        self.number = number
        self.lines = []

    def __repr__(self):
        return f"{self.number}: {self.text}"

    def find(self, pattern):
        """The first line in this block that starts with the pattern, as a match, or None."""
        return next(iter(self.find_all(pattern)), None)

    def find_all(self, pattern):
        """All lines in this block that start with the pattern. Each match knows its line."""
        pattern = re.compile(pattern)
        found = []
        for line in self.lines:
            if match := pattern.match(line.text):
                found.append(Found(match, line))
        return found

    def has(self, pattern):
        return self.find(pattern) is not None


class Found:
    """A line that matched, with the parts of the pattern that were in brackets."""

    def __init__(self, match, line):
        self.match = match
        self.line = line

    def __getitem__(self, part):
        return self.match[part]


class Config(Line):
    """The whole config of one device."""

    def __init__(self, text, path="config"):
        super().__init__("", 0)
        self.path = path
        self.interfaces = {}
        self.banners = []
        self._read(text.replace("\r", ""))
        name = self.find(r"hostname (\S+)")
        self.name = name[1] if name else pathlib.Path(path).stem

    def _read(self, text):
        block = self
        end = None
        for number, raw in enumerate(text.split("\n"), 1):
            if end:  # a banner goes on until its last character comes again
                self.banners[-1] += " " + raw.strip()
                if end in raw:
                    end = None
                continue
            line = raw.strip()
            if not line or line.startswith("!") or (not raw.startswith(" ") and NOT_CONFIG.match(line)):
                continue
            if match := re.match(r"banner \w+ (\^C|\S)(.*)", line):
                self.banners.append(match[2])
                end = None if match[1] in match[2] else match[1]
            here = Line(re.sub(r"\s+", " ", line), number)
            if raw.startswith(" ") and block is not self:
                block.lines.append(here)
                continue
            self.lines.append(here)
            block = here
        for line in self.lines:
            if match := re.match(r"interface (range )?(.+)", line.text):
                for name in expand_range(match[2]) if match[1] else [full_name(match[2])]:
                    self.interfaces[name] = Interface(name, line)


class Interface(Line):
    """One port. The ports of a range share their lines, and a port without a line is as it came."""

    def __init__(self, name, line):
        super().__init__(f"interface {name}", line.number if line else 0)
        self.name = name
        self.lines = line.lines if line else []

    @property
    def is_on(self):
        return not self.has("shutdown")

    @property
    def address(self):
        """Address and network, such as 10.1.10.2/24, or None."""
        found = self.find(r"ip address (\d\S+) (\d\S+)")
        return ipaddress.ip_interface(f"{found[1]}/{found[2]}") if found else None

    @property
    def vlan_number(self):
        """The VLAN that this interface belongs to, or None."""
        found = re.match(r"Vlan(\d+)", self.name) or self.find(r"encapsulation dot1Q (\d+)")
        if not found and self.has("switchport (access|mode access)"):
            found = self.find(r"switchport access vlan (\d+)") or {1: 1}
        return int(found[1]) if found else None


def without_ranges(text):
    """The same config with one block for each port. Batfish and Packet Tracer want it that way."""
    result, block, names = [], [], None
    for line in text.split("\n") + ["!"]:
        if names is not None and line.startswith(" "):
            block.append(line)
            continue
        if names is not None:
            for name in names:
                result += [f"interface {name}", *block, "!"]
            names, block = None, []
        if match := re.match(r"interface range (.+)", line):
            names = expand_range(match[1])
        else:
            result.append(line)
    return "\n".join(result[:-1])
