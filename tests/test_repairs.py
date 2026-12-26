"""Do the suggested repairs work? This types each one into the weak network, and looks whether the problem is gone."""

import functools
import re

import pytest

from checks import CHECKS, audit
from engine.config import full_name, without_ranges
from engine.network import Device, Network
from tests import readme
from tests.test_audit import PLAN, look_at

# A new value for these replaces the old one. Everything else can be there more than once.
ONE_VALUE = re.compile(
    r"(no )?(transport input|exec-timeout|switchport (?:mode|access vlan|trunk (?:native|allowed) vlan)|ip access-group|access-class|login(?= local$|$)|encr|hash|group|crypto ipsec transform-set \S+|"
    r"set (?:pfs|transform-set)|enable secret|username \S+|spanning-tree (?:mode|vlan \S+ priority)|channel-group|aaa authentication login default|"
    r"vtp mode|ntp server \S+|ip address|encapsulation dot1Q)\b"
)

# These say what to think about, because only a person can decide it.
ADVICE = {"guessable-password", "same-password", "dead-rule", "unused-list", "vlan-1"}


def blocks_of(text):
    """[(first line, [the lines below it]), ...], written the way IOS shows them"""
    blocks = []
    for line in without_ranges(text).replace("algorithm-type scrypt secret", "secret 9").replace(" encryption ", " encr ").split("\n"):
        if not line.strip() or line.strip().startswith("!"):
            continue
        if line.startswith(" ") and blocks:
            blocks[-1][1].append(line.strip())
        else:
            name = re.match(r"interface (.+)", line)
            blocks.append((f"interface {full_name(name[1])}" if name else line.strip(), []))
    return blocks


def set_line(lines, command):
    """What IOS does with a command: add it, replace the old value, or with "no", take it away."""
    if command.startswith("no "):
        gone = re.compile(re.sub(r"<[^>]+>", r"\\S+", re.escape(command[3:])) + r"\b")  # <the-old-key> stands for what is there
        kept = [line for line in lines if not gone.match(line)]
        return kept if len(kept) < len(lines) else [*lines, command]
    same = ONE_VALUE.match(command)
    return [
        line
        for line in lines
        if line != f"no {command}" and line != command and not (same and ONE_VALUE.match(line) and ONE_VALUE.match(line)[2] == same[2])
    ] + [command]


def type_in(text, commands):
    """The config of a device after somebody has typed these commands."""
    blocks = blocks_of(text)
    for first, below in blocks_of(commands):
        old = next((block for block in blocks if block[0] == first), None)
        if below or first.startswith(("interface ", "line ", "router ", "ip access-list ")):
            if not old:
                blocks.append(old := (first, []))
            lines = old[1]
            for command in below:
                lines[:] = set_line(lines, command) if not first.startswith("ip access-list") else [*lines, command]
        else:
            changed = set_line([block[0] for block in blocks], first)
            blocks = [block for block in blocks if block[0] in changed]
            blocks += [(line, []) for line in changed if line not in [block[0] for block in blocks]]
    return "\n".join("\n".join([first, *(f" {line}" for line in below)]) for first, below in blocks if first != "end") + "\nend\n"


def repair(texts, finding):
    """The network, with one repair typed in. A line "! on NAME" says that the rest is for another device."""
    name, commands = finding.device.name, {}
    for line in finding.fix.split("\n"):
        if other := re.match(r"! on (\S+)", line):
            name = other[1]
        commands.setdefault(name, []).append(line)
    for name, lines in commands.items():
        texts[name] = type_in(texts[name], "\n".join(lines))
    return Network([Device(text, WEAK.devices[name].path, PLAN) for name, text in texts.items()], PLAN)


def kinds(findings):
    """One finding for each check, device and first word, because the same repair doesn't have to be tried 200 times."""
    return {
        (finding.check.name, finding.device.name, finding.text.split(" ")[0]): finding
        for finding in findings
        if finding.check.name not in ADVICE
    }


WEAK, FOUND = look_at("before")
WEAK_CONFIGS = {name: device.path.read_text(encoding="utf-8") for name, device in WEAK.devices.items()}


@functools.cache
def repair_everything():
    """Types in one repair after the other until there is nothing new to do: ({device: config}, what is left, how many repairs)"""
    network, texts, tried = WEAK, dict(WEAK_CONFIGS), set()
    while todo := [f for f in audit(network) if f.check.name not in ADVICE and (f.check.name, f.device.name, f.text) not in tried]:
        tried.add((todo[0].check.name, todo[0].device.name, todo[0].text))
        network = repair(texts, todo[0])
    return texts, audit(network), len(tried)


@pytest.mark.parametrize("finding", kinds(FOUND).values(), ids=lambda finding: f"{finding.check.name}, {finding.device.name}")
def test_the_repair_works(finding):
    repaired = repair(dict(WEAK_CONFIGS), finding)
    left = [other.text for other in audit(repaired) if (other.check.name, other.device.name) == (finding.check.name, finding.device.name)]
    before = [other.text for other in FOUND if (other.check.name, other.device.name) == (finding.check.name, finding.device.name)]
    assert finding.text not in left and len(left) < len(before)


def test_all_repairs_together_leave_only_what_a_person_has_to_decide():
    texts, left, number = repair_everything()
    print(f"\n{number} repairs typed in. {sum(not finding.accepted for finding in FOUND)} problems before, {len(left)} after.")
    assert {finding.check.name for finding in left} <= ADVICE
    assert readme.says(
        f"all {number} repairs into the weak network. Afterwards, {len(left)} of its {sum(not finding.accepted for finding in FOUND)} problems are left"
    )


def test_only_advice_has_no_commands():
    without = {finding.check.name for finding in FOUND if all(line.startswith("!") for line in finding.fix.split("\n"))}
    assert without <= ADVICE
    assert ADVICE <= set(CHECKS)
