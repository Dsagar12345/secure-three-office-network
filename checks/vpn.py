"""The VPN between the offices.

Two routers first agree on a key (IKE, `crypto isakmp`), and then encrypt what they send each
other (IPsec, `crypto ipsec`). Here, a GRE tunnel runs inside, because plain IPsec can't carry OSPF.
"""

import re

from checks import Problem, check, listed, short
from engine.passwords import read_secrets

# What each of the names is worth
WEAK = {
    "des": "DES",
    "3des": "3DES",
    "md5": "MD5",
    "1": "group 1",
    "2": "group 2",
    "esp-des": "DES",
    "esp-3des": "3DES",
    "esp-md5-hmac": "MD5",
    "ah-md5-hmac": "MD5",
    "esp-null": "no encryption at all",
}
OLD = {"sha": "SHA-1", "5": "group 5", "esp-sha-hmac": "SHA-1", "ah-sha-hmac": "SHA-1"}


def setting(block, name, default):
    """What a block says about this, or else the default, which a config doesn't show."""
    found = block.find(name + r" (.+)")
    return found[1] if found else default


def policies(device):
    """What the router offers for the first step: [(line, {what: value}), ...]"""
    found = []
    for policy in device.find_all(r"crypto isakmp policy (\d+)"):
        offer = {
            "encryption": setting(policy.line, "encr(?:yption)?", "des"),
            "hash": setting(policy.line, "hash", "sha"),
            "authentication": setting(policy.line, "authentication", "rsa-sig"),
            "group": setting(policy.line, "group", "1"),
        }
        found.append((policy.line, offer))
    return found


def judge(device, table):
    """Everything in the VPN that is in this table: {'3DES': [line, ...], ...}"""
    found = {}
    if not device.has("crypto map |crypto ipsec "):
        return found
    for line, policy in policies(device):
        for word in (policy["encryption"].split()[0], policy["hash"], policy["group"]):
            if word in table:
                found.setdefault(table[word], []).append(line)
    for transform in device.find_all(r"crypto ipsec transform-set \S+ (.+)"):
        for word in transform[1].split():
            if word in table:
                found.setdefault(table[word], []).append(transform.line)
    return found


POLICY = " encryption aes 256\n hash sha256\n group 14"
TRANSFORM = "esp-aes 256 esp-sha256-hmac"


def stronger(lines):
    """The same commands once more, but with strong encryption. IOS replaces the old ones."""
    return "\n".join(
        f"{line.text}\n{POLICY}"
        if line.text.startswith("crypto isakmp policy")
        else f"crypto ipsec transform-set {line.text.split()[3]} {TRANSFORM}"
        for line in lines
    )


def encrypt(device, tunnel):
    """The commands that add a tunnel to the crypto map, with everything that this needs."""
    port, target = device.start_of(tunnel), tunnel.find(r"tunnel destination (\d\S+)")
    if not (port and port.address and target):
        return f"interface {tunnel.name}\n tunnel protection ipsec profile <profile>"
    crypto = port.find(r"crypto map (\S+)$") or device.find(r"crypto map (\S+) \d+ ")
    name, transform = crypto[1] if crypto else "VPN", device.find(r"crypto ipsec transform-set (\S+) ")
    last = max((int(entry[1]) for entry in device.find_all(rf"crypto map {re.escape(name)} (\d+) ")), default=0)
    other, _ = device.network.addresses.get(target[1], (None, None))
    there = other.name if other else target[1]
    return "\n".join(
        [
            *([] if device.has("crypto isakmp policy ") else [f"crypto isakmp policy 10\n authentication pre-share\n{POLICY}"]),
            *(
                []
                if device.has(rf"crypto isakmp key .*address ({re.escape(target[1])}|0\.0\.0\.0)\b")
                else [f"crypto isakmp key <key-for-{there}> address {target[1]}"]
            ),
            *([] if transform else [f"crypto ipsec transform-set STRONG {TRANSFORM}"]),
            f"ip access-list extended VPN-TO-{there}\n permit gre host {port.address.ip} host {target[1]}",
            f"crypto map {name} {last + 10} ipsec-isakmp\n set peer {target[1]}\n set transform-set {transform[1] if transform else 'STRONG'}\n set pfs group14\n match address VPN-TO-{there}",
            *([] if port.has("crypto map ") else [f"interface {port.name}\n crypto map {name}"]),
            "! The other end needs the same, the other way round.",
        ]
    )


@check("tunnel-in-the-clear", "critical", "A tunnel between offices isn't encrypted", attack="T1040")
def tunnel_in_the_clear(device):
    """GRE only packs packets into other packets. It encrypts nothing, so everyone on the way can read along. A tunnel is protected if it has `tunnel protection ipsec`, or if a crypto map on the way out covers its packets. The script checks that for each tunnel, because a VPN that works for one office doesn't say anything about the next.

    **False alarms.** If something inside the tunnel is encrypted anyway, or if the cable between the offices is your own.
    """
    for port in device.interfaces.values():
        if port.has("tunnel destination") and port.is_on and not device.protected(port):
            crypto = device.has("crypto map ")
            yield Problem(
                f"{short([port])} is not encrypted" + (", because no crypto map covers it." if crypto else "."),
                [port],
                encrypt(device, port),
                looks_safe=crypto,
            )


@check("vpn-weak-encryption", "high", "The VPN uses encryption that can be broken", attack="T1040")
def vpn_weak_encryption(device):
    """DES and 3DES are too weak for today, MD5 is broken, and groups 1 and 2 are so small that a state can calculate the key. If the config doesn't say anything, IOS takes DES and group 1, so the script also reports what isn't written down.

    **False alarms.** None.
    """
    if found := judge(device, WEAK):
        lines = list({id(line): line for lines in found.values() for line in lines}.values())
        yield Problem(f"The VPN uses {listed(found, 6)}.", lines, stronger(lines), looks_safe=True)


@check("vpn-old-encryption", "low", "The VPN uses encryption that is getting old", attack="T1040")
def vpn_old_encryption(device):
    """Nobody has shown how to break SHA-1 in a VPN, or group 5. But both are no longer recommended, and a recording of today can be broken in ten years.

    **False alarms.** Packet Tracer knows nothing better. A real router should use SHA-256 and group 14 or higher.
    """
    if found := judge(device, OLD):
        lines = list({id(line): line for lines in found.values() for line in lines}.values())
        yield Problem(f"The VPN uses {listed(found, 6)}.", lines, stronger(lines))


@check("vpn-key", "high", "The key of the VPN fits every door", attack="T1133")
def vpn_key(device):
    """The two ends of a VPN prove who they are with a key that both know. With the address `0.0.0.0`, the router accepts that key from everyone on the internet. And if all offices share one key, a router stolen from the smallest office opens the way to all the others.

    **False alarms.** Offices without a fixed address need `0.0.0.0`. Then use certificates instead of a key.
    """
    peers = dict.fromkeys(
        peer[1] for entry in device.find_all(r"crypto map \S+ \d+ ") for peer in entry.line.find_all(r"set peer (\d\S+)")
    ) or ["<the-other-office>"]
    for found in device.find_all(r"crypto isakmp key (?:\d )?\S+ (address 0\.0\.0\.0.*)"):
        yield Problem(
            "The key is accepted from every address on the internet.",
            [found.line],
            "\n".join(
                [
                    f"no crypto isakmp key <the-old-key> {found[1]}",
                    *(f"crypto isakmp key <key-for-{peer.strip('<>')}> address {peer}" for peer in peers),
                ]
            ),
        )
    keys = {}
    for secret in read_secrets(device):
        if secret.kind == "VPN":
            keys.setdefault(secret.text or secret.value, []).append(secret.line)
    for lines in keys.values():
        if len(lines) > 1:
            yield Problem(f"{len(lines)} offices share the same key.", lines, "! Give every pair of offices a key of its own.")


@check("vpn-no-pfs", "medium", "One stolen key opens old recordings", attack="T1040")
def vpn_no_pfs(device):
    """With `set pfs`, the routers calculate a new, independent key every hour. Without it, all of them come from the first one, so whoever gets that can read everything that they have recorded.

    **False alarms.** None.
    """
    lines = [entry.line for entry in device.find_all(r"crypto map \S+ \d+ ipsec-isakmp") if not entry.line.has("set pfs")]
    lines += [entry.line for entry in device.find_all(r"crypto ipsec profile \S+") if not entry.line.has("set pfs")]
    if lines:
        yield Problem(
            f"{len(lines)} entr{'ies' if len(lines) > 1 else 'y'} of the crypto map {'have' if len(lines) > 1 else 'has'} no `set pfs`.",
            lines,
            "\n".join(f"{line.text}\n set pfs group14" for line in lines),
        )


@check("vpn-ends-differ", "high", "The two ends of the VPN don't match", whole_network=True)
def vpn_ends_differ(network):
    """Both routers need the same encryption, the same key and each other's address. If something differs, the tunnel doesn't come up, and the only sign is a line in the log. Or it takes a weaker offer that somebody has left there.

    **False alarms.** None. If the config of the other end isn't in the folder, there is nothing to compare.
    """
    entries = {device.name: device.find_all(r"crypto map (\S+) \d+ ipsec-isakmp") for device in network.devices.values()}
    for name, mine in entries.items():
        device = network.devices[name]
        for entry in mine:
            here = [
                str(port.address.ip)
                for port in device.interfaces.values()
                if port.address and port.has(rf"crypto map {re.escape(entry[1])}$")
            ]
            for peer in entry.line.find_all(r"set peer (\S+)"):
                other, port = network.addresses.get(peer[1], (None, None))
                if not here or not other or other.name <= name or not port.has("crypto map "):
                    continue
                back = [e for e in entries[other.name] if any(p[1] in here for p in e.line.find_all(r"set peer (\S+)"))]
                if not back:
                    yield device, Problem(f"{other.name} has no entry for the way back.", [entry.line])
                    continue
                differences = []
                if not any(one == two for _, one in policies(device) for _, two in policies(other)):
                    differences.append("no `crypto isakmp policy` in common")
                keys = [_key(device, peer[1]), _key(other, *here)]
                if all(key and key.text for key in keys) and keys[0].text != keys[1].text:
                    differences.append("different keys")
                for what, read in (("transform sets", _transforms), ("groups for `set pfs`", _pfs)):
                    if all(read(device, entry.line) != read(other, e.line) for e in back):
                        differences.append(f"different {what}")
                if differences:
                    yield device, Problem(f"This router and {other.name} have {listed(differences)}.", [entry.line])


def _key(device, *peers):
    for secret in read_secrets(device):
        found = secret.kind == "VPN" and re.search(r" address (\S+)", secret.line.text)
        if found and found[1] in (*peers, "0.0.0.0"):
            return secret
    return None


def _transforms(device, entry):
    names = entry.find(r"set transform-set (.+)")
    return [
        t[1] for name in (names[1].split() if names else []) for t in device.find_all(rf"crypto ipsec transform-set {re.escape(name)} (.+)")
    ]


def _pfs(device, entry):
    found = entry.find(r"set pfs(?: (\S+))?")
    return found and (found[1] or "group1")


@check("leak", "medium", "When the VPN is down, its traffic goes to the internet", attack="T1040")
def leak(device):
    """If a tunnel breaks, the route to the other office disappears. The router then takes the only one that is left, the default route, and sends the packets out to the internet, not encrypted. `ip route 10.0.0.0 255.0.0.0 Null0 250` throws them away instead. The 250 at the end means that it only counts while there is nothing better.

    **False alarms.** None.
    """
    tunnels = [port for port in device.interfaces.values() if port.has("tunnel destination")]
    default = device.find(r"ip route 0\.0\.0\.0 0\.0\.0\.0 ")
    if tunnels and default and not device.has(r"ip route \S+ \S+ Null0"):
        yield Problem(
            f"Without {short(tunnels)}, packets for the other offices go out to the internet.",
            [default.line],
            "ip route 10.0.0.0 255.0.0.0 Null0 250",
        )
