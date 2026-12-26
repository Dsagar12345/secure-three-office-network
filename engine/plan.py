"""The plan of the network, from network.toml."""

import pathlib

import tomllib


class Plan:
    def __init__(self, path=pathlib.Path(__file__).parent.parent / "network.toml"):
        data = tomllib.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        self.devices = {name: device for name, device in data["devices"].items() if device["office"]}
        self.provider = [name for name in data["devices"] if name not in self.devices]
        self.everything = data["devices"]
        self.hosts = data["hosts"]
        self.access = data["access"]
        self.vlans = {int(number): role for number, role in data["vlans"].items()}
        # Every cable, as its two ends: (("DEL-SW1", "FastEthernet0/1"), ("DEL-STAFF", "FastEthernet0"))
        self.links = [tuple(tuple(end.split(" ")) for end in link) for link in data["cables"]["links"]]
        cables = [*self.links, *((tuple(host["port"].split(" ")), (name, "FastEthernet0")) for name, host in self.hosts.items())]
        self.other_end = {one: two for cable in cables for one, two in (cable, cable[::-1])}

    def office(self, host):
        """The office that a computer is in: the one of the switch that it's plugged into."""
        return self.everything[host["port"].split(" ")[0]]["office"]
