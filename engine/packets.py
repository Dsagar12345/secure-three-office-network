"""Sets of packets, to calculate with all possible packets instead of trying some of them.

What a list looks at in a packet fits in 105 bits. A set of packets is a diagram of yes/no
questions about those bits: start at the top, answer one question after the other, and arrive at 1
if the packet is in the set, or at 0 if it isn't. Such a diagram stays small even when the set
holds billions of billions of packets. The technique is called a binary decision diagram (BDD).

Every diagram exists only once. So two sets hold the same packets exactly if they are the same
diagram, whichever way they were written down.
"""

import functools
import ipaddress

# Where each part of a packet starts, and how many bits it has.
PARTS = {
    "protocol": (0, 8),
    "answer": (8, 1),  # 1 for TCP packets that belong to a connection that is already there
    "target": (9, 32),
    "source": (41, 32),
    "from_port": (73, 16),  # for ICMP, the kind of message: 8 is a ping, 0 is its answer
    "to_port": (89, 16),  # for ICMP, the code
}
TCP, UDP, ICMP = 6, 17, 1
PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")  # never on the internet

# Each question is (bit, where to go if it is 0, where to go if it is 1). The first two places are
# the two ends, "not in the set" and "in the set".
_questions = [(999, 0, 0), (999, 1, 1)]
_places = {}


def _ask(bit, if_0, if_1):
    if if_0 == if_1:  # the answer doesn't matter, so don't ask
        return if_0
    question = (bit, if_0, if_1)
    if question not in _places:
        _places[question] = len(_questions)
        _questions.append(question)
    return _places[question]


@functools.cache
def _both(one, two):
    if one == 0 or two == 0:
        return 0
    if one == 1 or one == two:
        return two
    if two == 1:
        return one
    bit = min(_questions[one][0], _questions[two][0])
    one_0, one_1 = _questions[one][1:] if _questions[one][0] == bit else (one, one)
    two_0, two_1 = _questions[two][1:] if _questions[two][0] == bit else (two, two)
    return _ask(bit, _both(one_0, two_0), _both(one_1, two_1))


@functools.cache
def _not(one):
    if one < 2:
        return 1 - one
    bit, if_0, if_1 = _questions[one]
    return _ask(bit, _not(if_0), _not(if_1))


class Packets:
    """A set of packets. Works like Python's own sets: a & b, a | b, a - b, and "if a"."""

    def __init__(self, top):
        self.top = top

    def __and__(self, other):
        return Packets(_both(self.top, other.top))

    def __sub__(self, other):
        return Packets(_both(self.top, _not(other.top)))

    def __or__(self, other):
        return Packets(_not(_both(_not(self.top), _not(other.top))))

    def __bool__(self):
        return self.top != 0

    def __eq__(self, other):
        return self.top == other.top

    __hash__ = None

    def example(self):
        """One packet from the set: {'protocol': 6, 'target': 167837953, ...}"""
        bits, place = {}, self.top
        while place > 1:
            bit, if_0, if_1 = _questions[place]
            bits[bit] = int(if_0 == 0)
            place = if_1 if bits[bit] else if_0
        return {part: sum(bits.get(start + n, 0) << size - 1 - n for n in range(size)) for part, (start, size) in PARTS.items()}

    def __contains__(self, packet):
        """Is this packet, written like an example, in the set?"""
        place = self.top
        while place > 1:
            bit, if_0, if_1 = _questions[place]
            part, (start, size) = next((p, s) for p, s in PARTS.items() if s[0] <= bit < sum(s))
            place = if_1 if packet[part] >> start + size - 1 - bit & 1 else if_0
        return place == 1

    def prefer(self, *wishes):
        """The same set, but smaller, to get an example that people know."""
        packets = self
        for wish in wishes:
            packets = packets & wish or packets
        return packets

    def __str__(self):
        """One packet from the set, in words."""
        packet = self.prefer(_TCP, like("to_port", 443), ANY - _ENDS).example()
        protocol = {TCP: "TCP", UDP: "UDP", ICMP: "ICMP"}.get(packet["protocol"], f"IP protocol {packet['protocol']}")
        port = f", port {packet['to_port']}" if packet["protocol"] in (TCP, UDP) else ""
        source, target = (ipaddress.IPv4Address(packet[part]) for part in ("source", "target"))
        return f"{protocol} from {source} to {target}{port}"


NONE = Packets(0)
ANY = Packets(1)


def like(part, value, wildcard=0):
    """Packets that have this value in one of their parts. A 1 in the wildcard means "any bit"."""
    start, size = PARTS[part]
    if value >> size:
        raise ValueError(f"{value} is too big for {part}")
    place = 1
    for n in range(size):  # from the last bit to the first
        if not wildcard >> n & 1:
            place = _ask(start + size - 1 - n, 0, place) if value >> n & 1 else _ask(start + size - 1 - n, place, 0)
    return Packets(place)


def between(part, low, high):
    """Packets that have a value from low to high in one of their parts."""
    start, size = PARTS[part]
    if high >> size:
        raise ValueError(f"{high} is too big for {part}")
    at_least = at_most = 1
    for n in range(size):
        bit = start + size - 1 - n
        at_least = _ask(bit, 0, at_least) if low >> n & 1 else _ask(bit, at_least, 1)
        at_most = _ask(bit, 1, at_most) if high >> n & 1 else _ask(bit, at_most, 0)
    return Packets(at_least) & Packets(at_most)


def to(*networks):
    """Packets to one of these networks or addresses, such as '10.1.0.0/16' or '10.1.30.10'."""
    return functools.reduce(Packets.__or__, (_network("target", n) for n in networks), NONE)


def sent_by(*networks):
    return functools.reduce(Packets.__or__, (_network("source", n) for n in networks), NONE)


def _network(part, network):
    network = ipaddress.ip_network(network, strict=False)
    return like(part, int(network.network_address), int(network.hostmask))


_NO_PORTS = between("from_port", 0, 0) & between("to_port", 0, 0)
_TCP, _UDP, _ICMP = (like("protocol", number) for number in (TCP, UDP, ICMP))
_ENDS = like("target", 0, 0xFFFFFF00) | like("source", 0, 0xFFFFFF00)  # no computer has an address like 10.1.10.0
ANSWERS = _TCP & like("answer", 1)
_NOT_TCP = like("answer", 0)

# All packets that exist. Only TCP and UDP have ports, and only TCP knows whether it is an answer.
ALL = (
    _TCP
    | (_UDP & _NOT_TCP)
    | (_ICMP & _NOT_TCP & between("from_port", 0, 255) & between("to_port", 0, 255))
    | ((ANY - _TCP - _UDP - _ICMP) & _NOT_TCP & _NO_PORTS)
)
