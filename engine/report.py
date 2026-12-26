"""Shows what the audit has found: in the console, as a page, as JSON, and as SARIF for GitHub."""

import html
import json
import os
import pathlib
import re
import sys
import textwrap

from checks import CHECKS, SEVERITIES, sentence
from engine.passwords import hide

REPO = "https://github.com/Dsagar12345/secure-three-office-network"
COLOURS = {"critical": "1;97;41", "high": "1;31", "medium": "1;33", "low": "36"}
# GitHub sorts alerts by this number. 9 and more is "critical", 7 and more is "high", and so on.
GITHUB = {"critical": ("error", "9.5"), "high": ("error", "8.0"), "medium": ("warning", "5.0"), "low": ("note", "2.0")}


def paint(text, severity):
    if not sys.stdout.isatty() or "NO_COLOR" in os.environ:
        return text
    return f"\033[{COLOURS[severity]}m{text}\033[0m"


def counted(number, thing):
    return f"{number} {thing}" + ("" if number == 1 else "s")


def place(finding):
    return finding.device.name + (f":{finding.lines[0].number}" if finding.lines and finding.lines[0].number else "")


def to_console(network, findings, details=False):
    """The critical ones in full, the others as one line for each check, unless somebody wants all details."""
    if os.name == "nt":
        os.system("")  # switches colours on in old Windows consoles
    width = min(os.get_terminal_size().columns, 130) if sys.stdout.isatty() else 130
    open_ones = [finding for finding in findings if not finding.accepted]
    for name in dict.fromkeys(finding.check.name for finding in open_ones):
        check, some = CHECKS[name], [finding for finding in open_ones if finding.check.name == name]
        print(f"\n{paint(f' {check.severity} ', check.severity)} {check.title} ({name})")
        if details or check.severity == "critical":
            for finding in some:
                print(
                    textwrap.fill(
                        finding.text.replace("`", ""), width, initial_indent=f"  {place(finding):15} ", subsequent_indent=" " * 18
                    )
                )
                if details and finding.fix:
                    print(textwrap.indent(finding.fix, " " * 20))
        else:
            print(
                textwrap.fill(
                    ", ".join(dict.fromkeys(finding.device.name for finding in some)), width, initial_indent="  ", subsequent_indent="  "
                )
            )
    accepted = [finding for finding in findings if finding.accepted]
    if accepted:
        print("\n accepted  Known, and there is a reason (exceptions.toml)")
        for name in dict.fromkeys(finding.check.name for finding in accepted):
            print(f"  {name}: " + ", ".join(dict.fromkeys(finding.device.name for finding in accepted if finding.check.name == name)))
    print("\n" + summary(network, findings))


def summary(network, findings):
    open_ones = [finding for finding in findings if not finding.accepted]
    text = f"{counted(len(network.devices), 'device')}, {counted(len(open_ones), 'problem')}"
    if open_ones:
        text += ": " + ", ".join(f"{n} {s}" for s in SEVERITIES if (n := sum(f.check.severity == s for f in open_ones)))
    looks_safe = sum(finding.looks_safe for finding in open_ones)
    text += "." + (f" {looks_safe} of them look protected, but aren't." if looks_safe > 1 else "")
    for device in network.devices.values():
        lost = [line for access_list in device.lists.values() for line in access_list.not_understood]
        if lost:
            text += f"\nThe script didn't understand {counted(len(lost), 'rule')} on {device.name} and left them out, such as line {lost[0].number}: {lost[0].text}"
    return text


def to_dict(finding):
    lines = [line for line in finding.lines if line.number]
    return {
        "check": finding.check.name,
        "severity": finding.check.severity,
        "device": finding.device.name,
        "text": finding.text,
        "looks_safe": finding.looks_safe,
        "accepted": finding.accepted,
        "lines": [{"number": line.number, "text": hide(line.text)} for line in lines],
        "fix": finding.fix,
    }


def to_json(findings, path):
    pathlib.Path(path).write_text(json.dumps([to_dict(finding) for finding in findings], indent=2), encoding="utf-8")


def to_sarif(findings, path):
    """GitHub shows these under Security > Code scanning, and next to the line in a pull request."""
    rules = [
        {
            "id": check.name,
            "shortDescription": {"text": check.title},
            "fullDescription": {"text": check.title},
            "help": {"text": check.about, "markdown": check.about},
            "properties": {
                "tags": ["security", *([check.attack] if check.attack else []), *([f"CISC-{check.stig}"] if check.stig else [])],
                "security-severity": GITHUB[check.severity][1],
            },
        }
        for check in CHECKS.values()
    ]
    results = [
        {
            "ruleId": finding.check.name,
            "level": GITHUB[finding.check.severity][0],
            "message": {"text": f"{finding.device.name}: {finding.text}" + (f"\n\nTo repair it:\n{finding.fix}" if finding.fix else "")},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": pathlib.Path(finding.device.path).as_posix()},
                        "region": {"startLine": max([1, *(line.number for line in finding.lines[:1])])},
                    }
                }
            ],
        }
        for finding in findings
        if not finding.accepted
    ]
    pathlib.Path(path).write_text(
        json.dumps(
            {
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [{"tool": {"driver": {"name": "audit.py", "informationUri": REPO, "rules": rules}}, "results": results}],
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def to_html(results, path):
    """A page that works on its own: a map of the network, and what is wrong with each device."""
    data = {
        "checks": {
            check.name: {"title": check.title, "severity": check.severity, "about": to_paragraphs(check)} for check in CHECKS.values()
        },
        "networks": {
            name: {
                "devices": list(network.devices),
                "findings": [to_dict(finding) for finding in findings],
                "tunnels": tunnels(network),
            }
            for name, (network, findings) in results.items()
        },
        "map": to_map(next(iter(results.values()))[0].plan),
    }
    page = (pathlib.Path(__file__).parent / "report.html").read_text(encoding="utf-8")
    text = json.dumps(data, separators=(",", ":")).replace("<", "\\u003c")  # so that nothing in a config can end the script
    pathlib.Path(path).write_text(page.replace("DATA", text, 1), encoding="utf-8")


def to_paragraphs(check):
    """The description of a check as HTML."""
    text = html.escape(check.about, quote=False)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    text = text.replace("](#", "](../docs/checks.md#").replace("](../", f"]({REPO}/blob/main/")  # the page has no other files with it
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', text)
    links = []
    if check.attack:
        links.append(f'<a href="https://attack.mitre.org/techniques/{check.attack.replace(".", "/")}/">MITRE ATT&amp;CK {check.attack}</a>')
    if check.stig:
        links.append(f"DISA STIG CISC-{check.stig}")
    return "".join(f"<p>{part}</p>" for part in [*text.split("\n\n"), ", ".join(links)] if part)


def tunnels(network):
    """Which routers have a tunnel between them, and whether it's encrypted at both ends."""
    found = {}
    for device in network.devices.values():
        for port in device.interfaces.values():
            target = port.find(r"tunnel destination (\S+)")
            other, _ = network.addresses.get(target[1], (None, None)) if target else (None, None)
            if other:
                pair = tuple(sorted((device.name, other.name)))
                found[pair] = found.get(pair, True) and device.protected(port)
    return [{"from": one, "to": two, "encrypted": encrypted} for (one, two), encrypted in found.items()]


def to_map(plan):
    """Where everything is on the map. Without a plan, there is no map."""
    if not plan:
        return None
    devices = [
        {"name": name, "x": device["at"][0], "y": device["at"][1], "about": device["model"] if name in plan.devices else "the provider"}
        for name, device in plan.everything.items()
    ]
    hosts = [
        {
            "name": name,
            "x": host["at"][0],
            "y": host["at"][1],
            "about": host["about"],
            "address": host["address"],
            "outside": host["zone"] in ("internet", "outside"),
        }
        for name, host in plan.hosts.items()
    ]
    offices = {}
    for one in [*devices, *hosts]:
        office = plan.everything[one["name"]]["office"] if one in devices else plan.office(plan.hosts[one["name"]])
        if office:
            half = 105 if one in devices else 70
            offices.setdefault(office, []).append((one["x"] - half, one["x"] + half, one["y"]))
    cables, seen = [], {}
    for one, two in [*plan.links, *((tuple(host["port"].split(" ")), (name, "")) for name, host in plan.hosts.items())]:
        pair = (one[0], two[0])
        cables.append({"from": pair[0], "to": pair[1], "shift": seen.get(pair, 0) * 7})  # two cables side by side
        seen[pair] = seen.get(pair, 0) + 1
    return {
        "width": max(one["x"] for one in [*devices, *hosts]) + 120,
        "height": max(one["y"] for one in [*devices, *hosts]) + 80,
        "devices": devices,
        "hosts": hosts,
        "cables": cables,
        "offices": [
            {
                "name": office,
                "x": min(left for left, _, _ in places),
                "width": max(right for _, right, _ in places) - min(left for left, _, _ in places),
                "y": min(y for _, _, y in places) - 50,
                "height": max(y for _, _, y in places) - min(y for _, _, y in places) + 115,
            }
            for office, places in offices.items()
        ],
    }


def explain(name):
    """What a check looks for and why, from its description in the code. "all" makes docs/checks.md."""

    def one(check):
        rules = [f"[{check.attack}](https://attack.mitre.org/techniques/{check.attack.replace('.', '/')}/)"] if check.attack else []
        rules += [f"CISC-{check.stig}"] if check.stig else []
        return (
            f"### {check.name}\n\n**{check.title}.** {sentence(check.severity)}"
            + (f", {', '.join(rules)}" if rules else "")
            + f".\n\n{check.about}\n"
        )

    if name != "all":
        return one(CHECKS[name])
    text = (pathlib.Path(__file__).parent / "checks_page.md").read_text(encoding="utf-8")
    for group in dict.fromkeys(check.group for check in CHECKS.values()):
        module = next(check.module for check in CHECKS.values() if check.group == group)
        text += f"\n## {group}\n\n{module}\n\n" + "\n".join(one(check) for check in CHECKS.values() if check.group == group)
    return text.rstrip()
