"""Loads a network into Batfish, and asks it who can reach what.

Batfish is a free program that works out from the configs alone what a network would do. Start it
first, and wait half a minute:

    docker run -d --name batfish -p 9996:9996 batfish/batfish
"""

import json
import logging
import os
import pathlib
import re
import socket
import tempfile

import pytest
from pybatfish.client.session import Session
from pybatfish.datamodel import Interface
from pybatfish.datamodel.flow import HeaderConstraints, MatchTcpFlags, PathConstraints, TcpFlags
from pybatfish.exception import BatfishException

from engine.config import Config, without_ranges
from engine.plan import Plan

logging.getLogger("pybatfish").setLevel(logging.ERROR)
CONFIGS = pathlib.Path(__file__).parent.parent / "configs"
PLAN = Plan()

# A packet that starts a TCP connection. Answers have another flag, and lists may let those through.
START = [MatchTcpFlags(TcpFlags(syn=True), useSyn=True, useAck=True, useRst=True)]


def connect(network):
    """Batfish, ready for questions. If it isn't running, the test is skipped, but not on GitHub."""
    try:
        socket.create_connection(("localhost", 9996), timeout=5).close()
    except OSError:
        if "CI" in os.environ:
            raise
        pytest.skip("Batfish isn't running, see tests/model.py")
    session = Session(host="localhost")
    session.set_network(network)
    return session


def read_configs(which):
    """The configs of one network, "before" or "after", and the provider's router."""
    return {path.stem: path.read_text(encoding="utf-8") for path in [*sorted((CONFIGS / which).glob("*.cfg")), CONFIGS / "ISP.cfg"]}


class Model:
    def __init__(self, configs, name):
        self.batfish = connect("three-offices")
        self.ask = self.batfish.q
        self.name = name
        self.configs = {device: without_ranges(text) for device, text in configs.items()}
        # As it is, to look at the VPN. Then with cables instead of tunnels, to look at the routes:
        # Batfish works out the routes before it switches the tunnels on, so none would cross them.
        self.with_tunnels = self._load("tunnels", self.configs, PLAN.other_end)
        configs, cables, self.tunnel_ends = self._cables_for_tunnels()
        self.normal = self._load("cables", configs, cables)
        self.addresses = {
            (device, port.name): str(port.address.ip)
            for device, text in configs.items()
            for port in Config(text).interfaces.values()
            if port.address
        }

    def _load(self, kind, configs, cables):
        with tempfile.TemporaryDirectory() as folder:
            folder = pathlib.Path(folder)
            for name in ("configs", "hosts", "batfish"):
                (folder / name).mkdir()
            for name, text in configs.items():
                # Batfish doesn't know this command, but it does know the route that it stands for.
                text = re.sub(r"(?m)^ip default-gateway ", "ip route 0.0.0.0 0.0.0.0 ", text)
                (folder / "configs" / f"{name}.cfg").write_text(text, encoding="utf-8")
            for name, host in PLAN.hosts.items():
                port = {"name": "FastEthernet0", "prefix": host["address"] + "/24", "gateway": host["address"].rsplit(".", 1)[0] + ".1"}
                (folder / "hosts" / f"{name}.json").write_text(json.dumps({"hostname": name, "hostInterfaces": {"FastEthernet0": port}}))
            edges = [
                {f"node{n}": {"hostname": end[0], "interfaceName": end[1]} for n, end in enumerate(cable, 1)} for cable in cables.items()
            ]
            (folder / "batfish" / "layer1_topology.json").write_text(json.dumps({"edges": edges}))
            return self.batfish.init_snapshot(str(folder), name=f"{self.name}-{kind}", overwrite=True)

    def _cables_for_tunnels(self):
        configs, cables, ends = {}, dict(PLAN.other_end), {}
        for name, text in self.configs.items():
            for port in Config(text).interfaces.values():
                if port.name.startswith("Tunnel") and port.address:
                    ends.setdefault(port.address.network, []).append((name, port.name.replace("Tunnel", "TenGigabitEthernet9/")))
            text = re.sub(
                r"(?m)^interface Tunnel(\d+)$",
                r"interface TenGigabitEthernet9/\1\n ip ospf cost 1000\n ip ospf network point-to-point",
                text,
            )
            configs[name] = re.sub(r"(?m)^ tunnel (source|destination).*\n", "", text)
        pairs = [pair for pair in ends.values() if len(pair) == 2]
        for one, two in pairs:
            cables[one], cables[two] = two, one
        return configs, cables, pairs

    def tunnels(self):
        """Which pairs of routers encrypt what they send each other: {("DEL-R1", "MUM-R1"), ...}"""
        sessions = self.ask.ipsecSessionStatus().answer(snapshot=self.with_tunnels).frame()
        # Batfish tries every key on every neighbour. It only matters that one of them fits.
        return {
            tuple(sorted((one.Node.upper(), str(one.Remote_Node).upper())))
            for one in sessions.itertuples()
            if one.Status == "IPSEC_SESSION_ESTABLISHED"
        }

    def works(self, source, address, port, protocol="TCP", snapshot=None, source_address=None, source_port=50000, answer=True):
        """Can this computer or device use this service? The answers have to find their way back, too, if there are any."""
        place = f"{source}[FastEthernet0]" if source in PLAN.hosts else source
        headers = HeaderConstraints(
            srcIps=source_address or PLAN.hosts[source]["address"],
            dstIps=address,
            ipProtocols=protocol,
            srcPorts=str(source_port),
            dstPorts=str(port),
        )
        try:
            trace = self.ask.bidirectionalTraceroute(startLocation=place, headers=headers).answer(snapshot=snapshot or self.normal).frame()
        except BatfishException as error:
            if "no active locations" in str(error):  # the switch that this computer is plugged into is off
                return False
            raise
        if trace.empty:
            return False
        there, back = trace.iloc[0].Forward_Traces, trace.iloc[0].Reverse_Traces
        return (
            bool(there)
            and all(one.disposition == "ACCEPTED" for one in there)
            and (not answer or bool(back) and all(one.disposition == "ACCEPTED" for one in back))
        )

    def pings(self, source, target, address):
        """Does a ping get an answer? Batfish sends the question back as the answer, so this looks at both on their own."""

        def arrives(place, sender, receiver, kind):
            headers = HeaderConstraints(srcIps=sender, dstIps=receiver, ipProtocols="ICMP", icmpTypes=str(kind), icmpCodes="0")
            traces = self.ask.traceroute(startLocation=place, headers=headers).answer(snapshot=self.normal).frame().iloc[0].Traces
            return all(trace.disposition == "ACCEPTED" for trace in traces)

        own = PLAN.hosts[source]["address"]
        if not arrives(f"{source}[FastEthernet0]", own, address, 8):
            return False
        # Answers from the internet go to the public address of the office. That works for all who may ask.
        return target == "WEB" or arrives(f"{target}[FastEthernet0]" if target in PLAN.hosts else target.split("'")[0], address, own, 0)

    def asks_from(self, device, address):
        """The addresses that a device puts on its own packets: those of the interfaces that lead there."""
        traces = (
            self.ask.traceroute(startLocation=device, headers=HeaderConstraints(dstIps=address))
            .answer(snapshot=self.normal)
            .frame()
            .iloc[0]
            .Traces
        )
        ports = {step.detail.outputInterface for trace in traces for step in trace.hops[0].steps if hasattr(step.detail, "outputInterface")}
        return sorted({self.addresses[device, port] for port in ports})

    def gets_through(self, source, to, **headers):
        """Searches all packets that this computer could send for one that arrives. None if there is none."""
        search = self.ask.reachability(
            pathConstraints=PathConstraints(startLocation=f"{source}[FastEthernet0]"),
            headers=HeaderConstraints(dstIps=to, **headers),
            actions="SUCCESS",
        )
        found = search.answer(snapshot=self.normal).frame()
        return str(found.iloc[0].Flow) if len(found) else None

    def without(self, device=None, ports=()):
        """The same network with a device or some cables switched off."""
        ports = [Interface(hostname=name.lower(), interface=port) for name, port in ports]
        return self.batfish.fork_snapshot(
            self.normal,
            f"{self.name}-failure",
            overwrite=True,
            deactivate_interfaces=ports,
            deactivate_nodes=[device.lower()] if device else [],
        )


def questions():
    """Every computer, and everything that it could try: (from, to, address, port, protocol, allowed)."""
    server = PLAN.hosts["DEL-SRV1"]["address"]
    targets = [
        ("web", "Intranet", server, 80, "TCP"),
        ("web", "Intranet, encrypted", server, 443, "TCP"),
        ("dns", "DNS", server, 53, "UDP"),
        ("server", "Remote desktop of the server", server, 3389, "TCP"),
        ("internet", "A website", PLAN.hosts["WEB"]["address"], 80, "TCP"),
    ]
    targets += [
        (host["zone"], name, host["address"], 445, "TCP") for name, host in PLAN.hosts.items() if host["zone"] in ("staff", "guests")
    ]
    targets += [("devices", name, device["address"], 22, "TCP") for name, device in PLAN.devices.items()]
    for source, host in PLAN.hosts.items():
        if host["zone"] == "internet":
            continue
        may = PLAN.access[host["zone"]]
        for kind, target, address, port, protocol in targets:
            if address != host["address"]:
                yield source, target, address, port, protocol, kind in may or "inside" in may and kind not in ("guests", "internet")
        if host["zone"] == "outside":
            for router, address in (("DEL-R1", "203.0.113.2"), ("MUM-R1", "203.0.113.6"), ("BLR-R1", "203.0.113.10")):
                yield source, f"{router}, public address", address, 22, "TCP", False
