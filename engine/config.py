"""Reads the config of a router or switch.

It takes what "show running-config" prints, also when it was copied out of a terminal, and the
files in configs/, which are written the same way but may use "interface range".
"""

import ipaddress
import pathlib
import re
import textwrap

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
RANGE = re.compile(r"([A-Za-z-]*[A-Za-z]\s*(?:\d+[/.])*)(\d+)(?:\s*-\s*\S*?(\d+))?$")
MOST_PORTS = 5000  # more than any device has. Without a limit, "Gi0/1 - 4000000000" fills the memory
LONGEST_LINE = 1000  # IOS stops at 254
ADDRESS = r"(\d+(?:\.\d+){3})(?!\S)"  # whatever fits here is a real address, because possible() has looked at it

# A copy from a terminal has more in it than the config: what was typed, messages, other output.
NOT_CONFIG = re.compile(r"^(\S+[#>]|\*|%|Building configuration|Current configuration|Using \d+ out of)")
MORE = re.compile(r" ?--More--( {9}| ?\x08+ *\x08*| ?\r *\r| ?)(\x1b\[[\d;]*[A-Za-z])*")  # when the screen is full

# These commands only stand inside a block, so a device always prints a space in front of them. Without
# it, for example after an email has cut it off, nobody can tell what belongs together any more.
INSIDE = [
    # a port
    r"switchport|shutdown$|description|encapsulation|channel-group|standby(?! bfd)|vrrp \d+|storm-control|cdp enable|lldp (transmit|receive)",
    r"ip (address|access-group|helper-address|proxy-arp|verify unicast|virtual-reassembly|ospf(?! name-lookup)|nat (inside|outside)$)",
    r"ip (dhcp snooping|arp inspection) (trust|limit)|ipv6 (address|enable)|spanning-tree (bpduguard|bpdufilter|guard|portfast(?!.* default))",
    r"crypto map \S+$|tunnel|duplex|speed|bandwidth|mtu|mac-address|clock rate",
    # an access list
    r"permit|deny|remark",
    # a line where people sign in
    r"login( local| authentication .*)?$|password(?! encryption| logging)|transport (input|output)|exec$|exec-timeout|access-class",
    r"logging synchronous",
    # a router, a VLAN, and a server that hands out addresses
    r"network|passive-interface|router-id|area|log-adjacency-changes|default-information|name|default-router|dns-server",
    # a VPN, and a sign-in server
    r"encr|encryption|hash|group \d+|authentication pre-share|set|match|key(?! chain| config-key)|address ipv[46]",
]
# And these never have one.
OUTSIDE = [
    r"hostname|interface|line (con|aux|vty)|router (ospf|eigrp|rip|bgp)|vlan \d+$|vtp|end$",
    r"username|enable (secret|password)|aaa|login (block-for|on-failure|on-success)|security passwords|(radius|tacacs)(-server| server)",
    r"service (password-encryption|timestamps|(tcp|udp)-small-servers|finger|config)|snmp-server|logging (host|buffered|\d\S*)|cdp run",
    r"ntp (server|peer|master|authenticate|authentication-key|trusted-key)|access-list|crypto (isakmp|ipsec (transform-set|profile)|map \S+ \d+)",
    r"ip (route|routing|http|ssh|domain|finger|bootp|source-route|identd|access-list|nat inside source|dhcp (pool|excluded-address))",
    r"ip (dhcp snooping|arp inspection)( vlan|$)|spanning-tree (mode|loopguard|portfast.* default|vlan \S+ (priority|root))",
]
INSIDE, OUTSIDE = (re.compile(rf"(no )?({'|'.join(commands)})(?![\w-])") for commands in (INSIDE, OUTSIDE))

# A person may type "int gi0/1" or "sw mode access", but a device always prints the whole words.
WHOLE = [
    "interface",
    "shutdown",
    "switchport mode",
    "switchport access",
    "switchport trunk",
    "ip address",
    "ip access-group",
    "ip access-list",
]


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
        found = RANGE.match(part.strip())
        if not found:
            raise ValueError(f"{part} is not a port")
        first, last = int(found[2]), int(found[3] or found[2])
        if not 0 <= last - first < MOST_PORTS - len(names):
            raise ValueError(f"{part} are too many ports, or none")
        names += [full_name(f"{found[1]}{number}") for number in range(first, last + 1)]
    return names


def readable(text):
    """The text without anything that only a terminal understands.

    Whoever can write into a config could otherwise use it to delete a line from the report while
    somebody reads it, or to make it look different from what it is.
    """
    text = MORE.sub("", text).replace("\r", "").replace("\x03", "^C")  # that's how some programs save the end of a banner
    text = "".join(c if c == "\n" or c.isprintable() else " " if c.isspace() else "\N{REPLACEMENT CHARACTER}" for c in text)
    if re.search("(?m)^ +hostname ", text):  # all lines are further to the right, for example in a copy out of a document
        first, _, rest = text.partition("\n")
        text = first.strip() + "\n" + textwrap.dedent(rest)
    return text


def is_short(text):
    """Did a person type this line, with only the first letters of a word?"""
    words = text.removeprefix("no ").split()
    for command in WHOLE:
        parts = command.split()
        typed = words[: len(parts)]
        if len(typed) == len(parts) and typed != parts and all(len(a) > 1 and b.startswith(a.lower()) for a, b in zip(typed, parts)):
            return command != "interface" or bool(re.search(r"\d$", text))  # without a number, it's the first line of a table
    return False


def possible(text, inside):
    """Can a device print this line here? Somebody may have typed 10.1.300.1 or the mask 255.255.225.0, or lost the space in front of it."""
    if is_short(text) or (OUTSIDE if inside else INSIDE).match(text):
        return False
    if re.match("(description|name|remark) ", text):
        return True
    if re.match(r"ip address \d\S*$", text):  # that's how other brands write it, with the mask as /24
        return False
    try:
        for address in re.findall(r"(?<!\S)\d+(?:\.\d+){3,}(?!\S)", text):
            ipaddress.IPv4Address(address)
        if found := re.match(r"ip (?:address|route) (\d\S+) (\d\S+)", text):
            ipaddress.IPv4Network(f"{found[1]}/{found[2]}", strict=False)
    except ValueError:
        return False
    return True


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
        self.left_out = []  # the lines that the script can't read. The report says so
        self.next_device = None  # where another device begins in the same file
        self._read(readable(text))
        name = self.find(r"hostname (\S+)")
        self.name = name[1] if name else pathlib.Path(path).stem

    def _read(self, text):
        block = self
        end = None
        for number, raw in enumerate(text.split("\n"), 1):
            if end:  # a banner goes on until its last character comes again
                self.banners[-1].append(raw.strip())
                if end in raw:
                    end = None
                continue
            line = raw.strip()
            if not line or line.startswith("!") or (not raw.startswith(" ") and NOT_CONFIG.match(line)):
                continue
            here = Line(re.sub(r"\s+", " ", line[:LONGEST_LINE]), number)
            inside = raw.startswith(" ") and block is not self
            if here.text.startswith("hostname ") and self.has("hostname "):
                self.next_device = here
                break
            if len(line) > LONGEST_LINE or not possible(here.text, inside):
                self.left_out.append(here)
                if not inside and not INSIDE.match(here.text):
                    block = here  # what belongs to it is left out, too
                continue
            if match := re.match(r"banner \w+ (\^C|\S)(.*)", line):
                self.banners.append([match[2]])
                banner, end = here, None if match[1] in match[2] else match[1]
            if inside:
                block.lines.append(here)
                continue
            self.lines.append(here)
            block = here
        if end:  # then everything after it is missing
            self.left_out.append(banner)
        self.banners = [" ".join(lines) for lines in self.banners]
        for line in self.lines:
            if match := re.match(r"interface (range )?(.+)", line.text):
                self._add_interfaces(line, match[2], match[1])

    def _add_interfaces(self, line, ports, are_many):
        try:
            names = expand_range(ports) if are_many else [full_name(ports)]
        except ValueError:
            names = []
        if not names or len(self.interfaces) + len(names) > MOST_PORTS:
            self.left_out.append(line)
            return
        for name in names:
            if name in self.interfaces:  # a device shows each port only once
                self.left_out.append(self.interfaces[name])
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
        return ipaddress.IPv4Interface(f"{found[1]}/{found[2]}") if found else None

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
