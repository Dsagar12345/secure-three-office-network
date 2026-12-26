"""The checks, and what they find.

A check is a function that looks at one device, or at the whole network if a mistake only shows
when devices are compared. Its description is what docs/checks.md says about it.
"""

import importlib
import inspect
import re
from dataclasses import dataclass, field

SEVERITIES = ["critical", "high", "medium", "low"]
CHECKS = {}


@dataclass
class Check:
    name: str
    severity: str
    title: str
    stig: str  # the rule of the US military's checklist for Cisco devices, if there is one
    attack: str  # the technique in MITRE ATT&CK that it stops
    whole_network: bool
    function: callable

    @property
    def about(self):
        return inspect.getdoc(self.function)

    @property
    def group(self):
        """The first line of the file that the check is in."""
        return inspect.getmodule(self.function).__doc__.strip().split("\n")[0].rstrip(".")

    @property
    def module(self):
        """The rest of what that file says about itself."""
        return " ".join(inspect.getmodule(self.function).__doc__.strip().split("\n")[1:]).strip()


def check(name, severity, title, stig="", attack="", whole_network=False):
    def add(function):
        CHECKS[name] = Check(name, severity, title, stig, attack, whole_network, function)
        return function

    return add


@dataclass
class Problem:
    """What a check has found on one device."""

    text: str
    lines: list = field(default_factory=list)  # where in the config, empty if something is missing
    fix: str = ""  # the commands that repair it
    looks_safe: bool = False  # there is a setting against it, but it doesn't work


@dataclass
class Finding(Problem):
    check: Check = None
    device: object = None
    accepted: str = ""  # why somebody decided to live with it


def audit(network):
    """Everything that's wrong with this network, the worst first."""
    findings = []
    for one in CHECKS.values():
        if one.whole_network:
            found = one.function(network)
        else:
            found = ((device, problem) for device in network.devices.values() for problem in one.function(device))
        findings += [Finding(**vars(problem), check=one, device=device) for device, problem in found]
    return sorted(findings, key=lambda f: (SEVERITIES.index(f.check.severity), f.check.name, f.device.name))


def short(ports):
    """The ports as people write them: 'Fa0/3-24, Gi0/2'"""
    names = [re.sub(r"^(Gi|Fa|Te|Po|Tu|Lo|Vl)\D*", r"\1", port if isinstance(port, str) else port.name) for port in ports]
    names = [name.replace("Vl", "Vlan") for name in names]
    groups = []
    for name in names:
        start, number = re.match(r"(.*?)(\d*)$", name).groups()
        if groups and groups[-1][1] and number and groups[-1][0] == start and groups[-1][2] == int(number) - 1:
            groups[-1][2] = int(number)
        else:
            groups.append([start, number, int(number or 0)])
    return ", ".join(f"{start}{first}" + (f"-{last}" if last > int(first or 0) else "") for start, first, last in groups)


def sentence(text):
    return text[0].upper() + text[1:]


def listed(things, most=4):
    """'a, b and c', or 'a, b, c, d and 3 more'"""
    things = list(things)
    if len(things) > most + 1:
        things = [*things[:most], f"{len(things) - most} more"]
    return " and ".join([", ".join(things[:-1]), things[-1]] if len(things) > 1 else things)


# Each of these adds its checks to the list above, in the order of docs/checks.md.
for part in ("sign_in", "passwords", "services", "ports", "reach", "routing", "vpn"):
    importlib.import_module(f"checks.{part}")
