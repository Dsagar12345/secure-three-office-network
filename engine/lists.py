"""Works out what an access list really allows.

IOS reads a list from the top, and the first rule that fits decides. So a rule can look right and
do nothing, because a rule above it has already decided. Reading the rules one by one doesn't show
that, but calculating with sets of packets does.
"""

import ipaddress

from engine.packets import ALL, ANSWERS, ANY, NONE, between, like

PROTOCOLS = {
    "icmp": 1,
    "igmp": 2,
    "ipinip": 4,
    "tcp": 6,
    "udp": 17,
    "gre": 47,
    "esp": 50,
    "ahp": 51,
    "eigrp": 88,
    "ospf": 89,
    "nos": 94,
    "pim": 103,
    "pcp": 108,
}
SERVICES = {
    "echo": 7,
    "discard": 9,
    "daytime": 13,
    "chargen": 19,
    "ftp-data": 20,
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "time": 37,
    "nameserver": 42,
    "tacacs": 49,
    "domain": 53,
    "bootps": 67,
    "bootpc": 68,
    "tftp": 69,
    "gopher": 70,
    "finger": 79,
    "www": 80,
    "hostname": 101,
    "pop2": 109,
    "pop3": 110,
    "sunrpc": 111,
    "ident": 113,
    "nntp": 119,
    "ntp": 123,
    "netbios-ns": 137,
    "netbios-dgm": 138,
    "netbios-ss": 139,
    "snmp": 161,
    "snmptrap": 162,
    "bgp": 179,
    "irc": 194,
    "isakmp": 500,
    "biff": 512,
    "exec": 512,
    "login": 513,
    "who": 513,
    "cmd": 514,
    "syslog": 514,
    "lpd": 515,
    "talk": 517,
    "rip": 520,
    "uucp": 540,
    "klogin": 543,
    "kshell": 544,
    "non500-isakmp": 4500,
}
MESSAGES = {
    "echo-reply": (0, None),
    "unreachable": (3, None),
    "net-unreachable": (3, 0),
    "host-unreachable": (3, 1),
    "port-unreachable": (3, 3),
    "packet-too-big": (3, 4),
    "redirect": (5, None),
    "echo": (8, None),
    "time-exceeded": (11, None),
    "ttl-exceeded": (11, 0),
}


class Rule:
    def __init__(self, line, permit, packets):
        self.line = line
        self.permit = permit
        self.packets = packets


class AccessList:
    def __init__(self, name, line):
        self.name = name
        self.line = line
        self.rules = []
        self.not_understood = []

    def add(self, line, text, standard):
        words = text.split()
        if words and words[0].isdigit():  # "10 permit ...", the number is only for sorting
            words = words[1:]
        if words and words[0] in ("remark", "exit"):
            return
        if any(rule.line.text.split()[-len(words) :] == words for rule in self.rules):
            return  # typing a rule twice doesn't make IOS store it twice
        try:
            permit = {"permit": True, "deny": False}[words[0]]  # "evaluate" and "dynamic" can let packets through, too
            packets = _standard(words[1:]) if standard else _extended(words[1:])
        except (ValueError, IndexError, KeyError):
            self.not_understood.append(line)
            return
        self.rules.append(Rule(line, permit, ALL & packets))

    def decide(self):
        """The packets that each rule decides about, after the rules above it: [(rule, packets), ...]"""
        decided, left = [], ALL
        for rule in self.rules:
            decided.append((rule, left & rule.packets))
            left = left - rule.packets
        return decided

    def allowed(self):
        """All packets that this list lets through."""
        through = NONE
        for rule, packets in self.decide():
            if rule.permit:
                through = through | packets
        return through

    def dead_rules(self):
        """Rules that never decide anything, because the rules above have already decided."""
        return [rule for rule, packets in self.decide() if not packets]


def read_lists(config):
    """All access lists of a device: {'FROM-GUESTS': AccessList, '1': AccessList, ...}

    A list without rules isn't among them, because IOS treats it as if it weren't there and lets everything through.
    """
    lists = {}
    for found in config.find_all(r"ip access-list (standard|extended) (\S+)"):
        access_list = lists.setdefault(found[2], AccessList(found[2], found.line))
        for line in found.line.lines:
            access_list.add(line, line.text, found[1] == "standard")
    for found in config.find_all(r"access-list (\d+)(?!\S)(.*)"):
        number = int(found[1])
        access_list = lists.setdefault(found[1], AccessList(found[1], found.line))
        access_list.add(found.line, found[2], number < 100 or 1300 <= number < 2000)
    lists.pop("sl_def_acl", None)  # IOS makes this one by itself, for "login block-for"
    return {name: access_list for name, access_list in lists.items() if access_list.rules or access_list.not_understood}


def _standard(words):
    if len(words) == 1 or words[1] == "log":  # "permit 10.1.0.1" means "permit host 10.1.0.1"
        words = words if words[0] == "any" else ["host", *words]
    source, rest = _address("source", words)
    _nothing_left(rest)
    return source


def _extended(words):
    protocol, rest = words[0], words[1:]
    packets = ANY if protocol == "ip" else like("protocol", PROTOCOLS.get(protocol) or int(protocol))
    source, rest = _address("source", rest)
    from_port, rest = _ports("from_port", rest)
    target, rest = _address("target", rest)
    to_port, rest = _ports("to_port", rest)
    packets = packets & source & from_port & target & to_port
    if protocol == "icmp" and rest and (rest[0] in MESSAGES or rest[0].isdigit()):
        kind, code = MESSAGES.get(rest[0]) or (int(rest[0]), None)
        rest = rest[1:]
        if rest and rest[0].isdigit():
            code, rest = int(rest[0]), rest[1:]
        packets = packets & like("from_port", kind)
        if code is not None:
            packets = packets & like("to_port", code)
    if protocol == "tcp" and rest and rest[0] == "established":
        packets, rest = packets & ANSWERS, rest[1:]
    _nothing_left(rest)
    return packets


def _nothing_left(words):
    if words and words[0] not in ("log", "log-input"):
        raise ValueError(f"don't know {words[0]}")


def _address(part, words):
    """'any', 'host 10.1.0.1' or '10.1.0.0 0.0.255.255' -> the packets, and the words after it"""
    if words[0] == "any":
        return ANY, words[1:]
    if words[0] == "host":
        return like(part, int(ipaddress.IPv4Address(words[1]))), words[2:]
    address, wildcard = (int(ipaddress.IPv4Address(word)) for word in words[:2])
    return like(part, address, wildcard), words[2:]


def _ports(part, words):
    """'eq www', 'range 20 23' and so on -> the packets, and the words after it"""
    if not words or words[0] not in ("eq", "neq", "gt", "lt", "range"):
        return ANY, words
    kind, port, rest = words[0], _port(words[1]), words[2:]
    if kind == "range":
        return between(part, port, _port(rest[0])), rest[1:]
    if kind == "gt":
        return ANY - between(part, 0, port), rest
    if kind == "lt":
        return ANY - between(part, port, 65535), rest
    if kind == "neq":
        return ANY - like(part, port), rest
    packets = like(part, port)
    while rest and (rest[0].isdigit() or rest[0] in SERVICES):  # newer versions take several ports
        packets, rest = packets | like(part, _port(rest[0])), rest[1:]
    return packets, rest


def _port(word):
    return int(word) if word.isdigit() else SERVICES[word]
