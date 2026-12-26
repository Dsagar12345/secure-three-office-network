"""Shows what the audit has found: in the console, as a page, as JSON, and as SARIF for GitHub."""

import base64
import hashlib
import html
import json
import os
import pathlib
import re
import sys
import textwrap

from checks import CHECKS, SEVERITIES, listed, sentence, short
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


def gaps(network):
    """What the script hasn't looked at. "0 problems" would be a lie if it didn't say so."""
    found = []
    for device in network.devices.values():
        lost = device.left_out + [line for access_list in device.lists.values() for line in access_list.not_understood]
        if lost:
            first = f"line {lost[0].number}"
            found.append(
                f"On {device.name}, the script didn't understand "
                + (f"{len(lost)} lines and left them out, such as {first}" if len(lost) > 1 else f"{first} and left it out")
                + f": {textwrap.shorten(hide(lost[0].text), 80)}"
            )
        if device.next_device:
            found.append(
                f"In the file of {device.name}, another device begins in line {device.next_device.number}: "
                f"{device.next_device.text.split()[1]}. The script left it out. Save each device in a file of its own."
            )
        if missing := [port for port in device.interfaces.values() if not port.number and device.other_end(port)]:
            found.append(
                f"The config of {device.name} doesn't mention {short(missing)}, but the plan has "
                f"{'cables' if len(missing) > 1 else 'a cable'} there, so some lines may be missing."
            )
    other = [name for name, device in network.devices.items() if device.has(r"(ASA|PIX) Version|feature \S")]
    if other:
        found.append(f"{listed(other)} use{'s' * (len(other) == 1)} something else than Cisco IOS, so the script gets a lot of it wrong.")
    if cut_off := [name for name, device in network.devices.items() if not (device.has("end$") or device.next_device or name in other)]:
        found.append(
            f"The config{'s' * (len(cut_off) > 1)} of {listed(cut_off)} stop{'s' * (len(cut_off) == 1)} "
            'without "end", so the last part may be missing.'
        )
    both = [
        name for name, device in network.devices.items() if any(port.has("ipv6 (address|enable)") for port in device.interfaces.values())
    ]
    if both:
        found.append(f"{listed(both)} also use{'s' if len(both) == 1 else ''} IPv6. The script only looks at IPv4.")
    if network.nameless:
        found.append(f'The script left out {listed(network.nameless)}, because there is no line with "hostname".')
    if network.plan and len(network.devices) > 1:
        if missing := [name for name in network.plan.devices if name not in network.devices]:
            found.append(f"The plan also has {listed(missing)}, but there is no config of {'them' if len(missing) > 1 else 'it'}.")
        if new := [name for name, device in network.devices.items() if not device.plan]:
            found.append(
                f"{listed(new)} {'are' if len(new) > 1 else 'is'} not in the plan, so the script doesn't know what is connected there."
            )
    return found


def summary(network, findings):
    open_ones = [finding for finding in findings if not finding.accepted]
    text = f"{counted(len(network.devices), 'device')}, {counted(len(open_ones), 'problem')}"
    if open_ones:
        text += ": " + ", ".join(f"{n} {s}" for s in SEVERITIES if (n := sum(f.check.severity == s for f in open_ones)))
    looks_safe = sum(finding.looks_safe for finding in open_ones)
    text += "." + (f" {looks_safe} of them look protected, but aren't." if looks_safe > 1 else "")
    return "\n".join([text, *gaps(network)])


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
                "gaps": gaps(network),
            }
            for name, (network, findings) in results.items()
        },
        "map": to_map(next(iter(results.values()))[0].plan),
    }
    page = (pathlib.Path(__file__).parent / "report.html").read_text(encoding="utf-8")
    script = page.partition("<script>")[2].partition("</script>")[0]
    page = page.replace("HASH", base64.b64encode(hashlib.sha256(script.encode()).digest()).decode(), 1)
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
