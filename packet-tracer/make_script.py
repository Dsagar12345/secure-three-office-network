"""Puts the whole network into one script that Cisco Packet Tracer can run.

    python packet-tracer/make_script.py after

It writes packet-tracer/build-after.js. docs/packet-tracer.md says what to do with it.

The configs in Git have placeholders such as <enable-secret> instead of passwords. This puts in
long random ones, different for each device, and keeps them in packet-tracer/secrets.toml. Git
ignores that file and the script, because both have the passwords in them.
"""

import json
import pathlib
import re
import secrets
import sys

import tomllib

HERE = pathlib.Path(__file__).parent
sys.path.insert(0, str(HERE.parent))

from engine import report  # noqa: E402
from engine.config import Config, without_ranges  # noqa: E402
from engine.network import read_network  # noqa: E402
from engine.plan import Plan  # noqa: E402

TYPES = {"2911": 0, "2960-24TT": 1, "3650-24PS": 16, "3560-24PS": 16, "PC-PT": 8, "Server-PT": 9}
SHARED = ["ospf-key", "ntp-key", "vpn-delhi-mumbai", "vpn-delhi-bengaluru", "vpn-mumbai-bengaluru"]
OWN = ["enable-secret", "emergency-password", "radius-key"]
PEOPLE = {"harpreet": "Harpreet Gill, head of IT", "nikhil": "Nikhil Joshi, IT support"}
# A server in Packet Tracer comes with everything switched on, and FTP lets in whoever types "cisco" twice.
# The network uses none of these, and this is how a script switches them off. For SFTP, it can't.
UNUSED = {
    "FtpServer": "setEnabled",
    "TftpServer": "setEnabled",
    "NtpServer": "setEnabled",
    "SmtpServer": "setEnable",
    "Pop3Server": "setEnable",
}


def write_private(path, text):
    """Other people on the same computer can't read this file, because there are passwords in it."""
    path.touch(0o600)
    path.chmod(0o600)
    path.write_text(text, encoding="utf-8")


def read_secrets(plan, path=HERE / "secrets.toml"):
    """The passwords. Those that don't exist yet are made up."""
    known = tomllib.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    wanted = {"people": PEOPLE, "shared": SHARED, **{device: OWN for device in plan.devices}}
    # OSPF only takes 16 characters, and 12 random bytes are exactly that.
    known = {
        group: {name: known.get(group, {}).get(name) or secrets.token_urlsafe(12) for name in names} for group, names in wanted.items()
    }
    text = "# Made by make_script.py. Git ignores this file.\n"
    for group, names in known.items():
        text += f"\n[{group}]\n" + "".join(f'{name} = "{password}"\n' for name, password in names.items())
    write_private(path, text)
    return known


def commands(text, passwords):
    """What has to be typed into a device, line by line."""
    lines = []
    for line in without_ranges(text).split("\n"):
        line = re.sub(r"^! once: ", "", line)  # commands that a config doesn't show afterwards
        if line.strip() and not line.strip().startswith("!") and line != "end":
            lines.append(re.sub(r"<([a-z-]+)>", lambda placeholder: passwords[placeholder[1]], line.rstrip()))
    return lines


def pings(plan, which):
    """What a ping between two computers should do. Packet Tracer tries them all after building."""
    targets = [
        (name, host["address"], {"servers": "server"}.get(host["zone"], host["zone"]))
        for name, host in plan.hosts.items()
        if host["zone"] != "outside"
    ]
    targets += [(name, device["address"], "devices") for name, device in plan.devices.items() if name.endswith(("R1", "SW2"))]
    tests = []
    for source, host in plan.hosts.items():
        if host["model"] != "PC-PT":
            continue
        may = plan.access[host["zone"]]
        for target, address, kind in targets:
            if target == source:
                continue
            works = kind in may or "inside" in may and kind != "guests"
            if which == "before":  # only one list works there, which keeps Delhi's guests and Delhi apart
                works = not (source == "DEL-GUEST" and address.startswith("10.1.") or target == "DEL-GUEST" and source.startswith("DEL-"))
            if host["zone"] == "outside" and kind != "internet":
                continue  # private addresses mean nothing on the internet
            tests.append({"from": source, "to": target, "address": address, "works": works})
        if host["zone"] == "outside":
            tests += [
                {"from": source, "to": f"{name}'s public address", "address": address, "works": which == "before"}
                for name, address in (("DEL-R1", "203.0.113.2"), ("MUM-R1", "203.0.113.6"), ("BLR-R1", "203.0.113.10"))
            ]
    return tests


def tunnels(plan, which):
    """The tunnels between the offices, and whether their packets should be encrypted."""
    network = read_network(HERE.parent / "configs" / which, plan)
    found = report.tunnels(network)
    for tunnel in found:
        ends = [port.find(r"tunnel destination (\S+)") for port in network.devices[tunnel["from"]].interfaces.values()]
        tunnel["peer"] = next(end[1] for end in ends if end and network.addresses[end[1]][0].name == tunnel["to"])
    return found


def make(which, passwords, plan):
    """Everything that build.js needs to know."""
    configs = {
        path.stem: path.read_text(encoding="utf-8")
        for path in [*sorted((HERE.parent / "configs" / which).glob("*.cfg")), HERE.parent / "configs" / "ISP.cfg"]
    }
    devices, clients = [], []
    for name, about in plan.everything.items():
        own = {**passwords["shared"], **passwords.get(name, {})}
        config = commands(configs[name], own)
        devices.append(
            {
                "name": name,
                "model": about["model"],
                "type": TYPES[about["model"]],
                "x": about["at"][0],
                "y": about["at"][1],
                "ours": name in plan.devices,
                "vpn": any(line.startswith("crypto isakmp") for line in config),
                "config": config,
            }
        )
        key = re.search(r"^radius-server host .* key (\S+)$|^radius server .*\n address .*\n key (\S+)$", "\n".join(config), re.MULTILINE)
        for port in Config(configs[name]).interfaces.values() if key else []:
            if port.address and port.address.ip.is_private and not str(port.address.ip).startswith("203."):
                clients.append({"address": str(port.address.ip), "name": name, "key": key[1] or key[2]})
    hosts = []
    for name, about in plan.hosts.items():
        near, outside = about["address"].rsplit(".", 1)[0] + ".", about["zone"] in ("internet", "outside")
        host = {
            "name": name,
            "model": about["model"],
            "type": TYPES[about["model"]],
            "x": about["at"][0],
            "y": about["at"][1],
            "dhcp": about.get("dhcp", False),
            "address": about["address"],
            "network": near,
            "gateway": near + "1",
            "dns": plan.hosts["WEB" if outside else "DEL-SRV1"]["address"],
        }
        if about["model"] == "Server-PT":
            host["names"] = {"www.example.com": plan.hosts["WEB"]["address"]}
            host["unused"] = [{"name": name, "off": off} for name, off in UNUSED.items()] if which == "after" else []
        if about["zone"] == "servers":
            host["names"]["intranet.corp.internal"] = about["address"]
            host["people"] = [{"name": person, "about": PEOPLE[person], "password": passwords["people"][person]} for person in PEOPLE]
            host["clients"] = clients
        hosts.append(host)
    cables = [
        {"from": one[0], "fromPort": one[1], "to": two[0], "toPort": two[1], "cross": is_switch(plan, one[0]) == is_switch(plan, two[0])}
        for one, two in [*plan.links, *((tuple(host["port"].split(" ")), (name, "FastEthernet0")) for name, host in plan.hosts.items())]
    ]
    notes = [
        {"x": device["at"][0] - 120, "y": device["at"][1] - 5, "text": device["office"]}
        for name, device in plan.devices.items()
        if name.endswith("-R1")
    ]
    folder = HERE.parent / "exported" / which
    folder.mkdir(parents=True, exist_ok=True)
    return {
        "devices": devices,
        "hosts": hosts,
        "cables": cables,
        "notes": notes,
        "tests": pings(plan, which),
        "tunnels": tunnels(plan, which),
        "passwords": [password for group in passwords.values() for password in group.values()],
        "folder": folder.resolve().as_posix(),
    }


def is_switch(plan, name):
    """Two switches need a crossed cable, and so do two of anything else. A switch and something else need a straight one."""
    return name in plan.everything and plan.everything[name]["model"] != "2911"


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("before", "after"):
        sys.exit("Which network? python packet-tracer/make_script.py before, or after")
    which, plan = sys.argv[1], Plan()
    data = json.dumps(make(which, read_secrets(plan), plan), indent=1)
    script = (HERE / "build.js").read_text(encoding="utf-8").replace("var PLAN = {};", f"var PLAN = {data};")
    target = HERE / f"build-{which}.js"
    write_private(target, script)
    print(f"Wrote {target.relative_to(HERE.parent)}. What to do with it: docs/packet-tracer.md")
    if which == "after":
        print("The passwords are in packet-tracer/secrets.toml.")


if __name__ == "__main__":
    main()
