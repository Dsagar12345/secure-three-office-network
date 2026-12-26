"""The audit as a whole: on both networks, with its exceptions and its reports."""

import datetime
import json
import pathlib
import re
import subprocess
import sys

import pytest

import audit as program
from checks import CHECKS, audit
from engine import report
from engine.network import Device, Network, read_network
from engine.passwords import read_secrets
from engine.plan import Plan
from tests import readme

HERE = pathlib.Path(__file__).parent.parent
PLAN = Plan()


def look_at(which):
    network = read_network(HERE / "configs" / which, PLAN)
    findings = audit(network)
    program.accept(findings, HERE / "exceptions.toml")
    return network, findings


@pytest.fixture(scope="module")
def before():
    return look_at("before")


@pytest.fixture(scope="module")
def after():
    return look_at("after")


def test_the_secured_network_has_no_open_problem(after):
    assert [f"{finding.device.name}: {finding.text}" for finding in after[1] if not finding.accepted] == []


def test_every_exception_is_still_needed(after):
    """An exception for something that nobody finds any more only hides the next real problem."""
    network, findings = after
    for finding in findings:
        finding.accepted = ""
    unused = set()
    for exception in program.read_exceptions(HERE / "exceptions.toml"):
        found = {finding.device.name for finding in findings if finding.check.name == exception["check"]}
        if exception["devices"] == ["*"]:  # these only show in configs that come out of Packet Tracer
            continue
        unused |= {f"{exception['check']} on {device}" for device in set(exception["devices"]) - found}
    program.accept(findings, HERE / "exceptions.toml")
    assert unused == set()


# What somebody has put into the weak network, believing that it helps
LOOKS_SAFE = {
    ("missing-list", "MUM-R1"),
    ("missing-list", "DEL-CORE1"),
    ("missing-list", "DEL-CORE2"),  # a name with a typing error, and a list that nobody wrote
    ("guests-get-in", "BLR-R1"),
    ("guests-get-in", "DEL-CORE1"),  # one list is on the way out, the other only thinks of Delhi
    ("dead-rule", "DEL-R1"),
    ("internet-gets-in", "DEL-R1"),  # "only until the VPN works"
    ("second-gateway", "DEL-CORE2"),
    ("sign-in-fallback", "BLR-R1"),
    ("tunnel-in-the-clear", "MUM-R1"),
    ("tunnel-in-the-clear", "BLR-R1"),
    ("telnet", "DEL-R1"),
    ("who-may-sign-in", "DEL-R1"),
    ("telnet", "DEL-SW1"),
    ("who-may-sign-in", "DEL-SW1"),  # lines 5 to 15
    ("fake-router", "DEL-R1"),
    ("fake-router", "DEL-CORE1"),
    ("fake-router", "DEL-CORE2"),  # a key that nothing asks for
    ("fake-dhcp", "DEL-SW1"),
    ("fake-dhcp", "BLR-SW1"),
    ("any-computer", "DEL-SW1"),
    ("fake-switch", "DEL-SW1"),
    ("fake-switch", "BLR-SW2"),
    ("may-become-trunk", "DEL-SW1"),
    ("readable-password", "DEL-R1"),
    ("vpn-weak-encryption", "DEL-R1"),
}


def test_it_sees_through_everything_that_only_looks_safe(before):
    found = {(finding.check.name, finding.device.name) for finding in before[1] if finding.looks_safe}
    assert LOOKS_SAFE - found == set()


def test_the_weak_network_has_almost_every_problem(before):
    """What isn't there is tested in test_checks.py."""
    missing = set(CHECKS) - {finding.check.name for finding in before[1]}
    assert missing <= {
        "open-line",
        "locked-out",
        "old-services",
        "web-server",
        "open-enable",
        "unused-list",
        "vpn-ends-differ",
        "vpn-old-encryption",
        "trunk-ends-differ",
        "loop-guard",
        "may-become-root",
        "untrusted-bundle",
        "old-hash",
    }


def change(which, device, old, new):
    """The audit's new findings after one change to one config."""
    texts = {path.stem: path.read_text(encoding="utf-8") for path in (HERE / "configs" / which).glob("*.cfg")}
    assert old in texts[device]
    network = Network([Device(text.replace(old, new, 1) if name == device else text, name, PLAN) for name, text in texts.items()], PLAN)
    known = {(finding.check.name, finding.device.name, finding.text) for finding in look_at(which)[1]}
    return {
        (finding.check.name, finding.device.name)
        for finding in audit(network)
        if (finding.check.name, finding.device.name, finding.text) not in known
    }


@pytest.mark.parametrize(
    "device, old, new, expected",
    [
        ("DEL-SW1", "native vlan 998", "native vlan 1", {("native-vlan", "DEL-SW1"), ("trunk-ends-differ", "DEL-CORE1")}),
        ("BLR-SW1", " priority 4096", " priority 32768", {("spanning-tree-root", "BLR-SW1")}),
        (  # as it was in the first real run, when the guests got no address
            "MUM-SW2",
            " description To MUM-SW1\n",
            " description To MUM-SW1\n channel-group 1 mode active\n",
            {("untrusted-bundle", "MUM-SW2"), ("trunk-ends-differ", "MUM-SW1")},
        ),
        ("MUM-SW1", " spanning-tree guard root\n", "", {("may-become-root", "MUM-SW1")}),
        ("DEL-CORE2", " deny ip any 10.0.0.0 0.255.255.255\n", "", {("more-than-planned", "DEL-CORE2"), ("second-gateway", "DEL-CORE2")}),
        ("MUM-R1", "permit ip 10.2.20.0 0.0.0.255 any", "permit ip any any", {("fake-source", "MUM-R1"), ("dead-rule", "MUM-R1")}),
        ("BLR-R1", "set pfs group5", "set pfs group2", {("vpn-ends-differ", "BLR-R1")}),
        (
            "DEL-R1",
            " permit gre host 203.0.113.2 host 203.0.113.6\n",
            " permit gre host 203.0.113.2 host 203.0.113.7\n",
            {("tunnel-in-the-clear", "DEL-R1")},
        ),
        (  # DEL-SW1 has a trunk there
            "DEL-CORE1",
            " switchport trunk native vlan 998\n switchport trunk allowed vlan 10,20,99\n switchport mode trunk\n",
            " switchport access vlan 10\n switchport mode access\n",
            {("trunk-ends-differ", "DEL-SW1")},
        ),
    ],
)
def test_one_small_change_is_noticed(device, old, new, expected):
    assert change("after", device, old, new) == expected


# --- Deleting lines ---

# When one of these lines is missing, nothing gets weaker. Some only have a name in them. For some,
# IOS does the same without being told, or something stricter. And without the rest, something stops
# working, which is what tests/test_network.py is for.
HARMLESS = "|".join(
    [
        r"description .*|remark .*|name .*|no ip domain-lookup|ip domain-name .*|logging synchronous|log-adjacency-changes|router-id .*",
        r"deny ip any any|deny any|deny ip any 203\.0\.113\..*|no shutdown|no ip address|shutdown|hash sha|exec-timeout 5 0|ip ssh (time-out|authentication-retries) .*",
        r"passive-interface (Loopback0|GigabitEthernet0/2)|switchport port-security (violation restrict|mac-address sticky)|spanning-tree portfast|security passwords min-length 12",
        r"standby \d+ (ip|priority|preempt).*|no switchport|no passive-interface .*|network .*|default-information originate|ip routing|ip helper-address .*",
        r"ip address .*|encapsulation .*|ip nat (inside|outside)|ip default-gateway .*|ip route 0\.0\.0\.0 .*|ip dhcp excluded-address .*|default-router .*|dns-server .*",
        r"permit .*|tunnel destination .*|crypto isakmp key .*|set peer .*|ip dhcp snooping trust|ip arp inspection trust|no ip dhcp snooping information option",
    ]
)


def protects_nothing(line, block):
    """Settings of ports that are switched off, that a port and its EtherChannel both have, or that a port for computers doesn't need."""
    return line.startswith(" switchport") and (
        "\n shutdown" in block
        or block.startswith("interface Port-channel")
        or line == " switchport mode trunk"
        and "\n channel-group" in block
        or line == " switchport nonegotiate"
        and "\n switchport mode access" in block
    )


def protecting_lines(device):
    """The lines of a secured config that somebody would have to notice if they were gone: [(number, line), ...]"""
    text = (HERE / "configs" / "after" / f"{device}.cfg").read_text(encoding="utf-8")
    lines, found = text.split("\n"), []
    for number, line in enumerate(lines):
        if not line.startswith(" "):
            end = next((n for n in range(number + 1, len(lines)) if not lines[n].startswith(" ")), len(lines))
            block = "\n".join(lines[number:end])
            if end > number + 1:  # the first line of a block. Without it, the rest makes no sense
                continue
        if not line.strip() or line.strip().startswith("!") or re.match("hostname|end$", line) or re.fullmatch(HARMLESS, line.strip()):
            continue
        if (
            protects_nothing(line, block) or device == "DEL-R1" and line in ("ntp authenticate", "ntp trusted-key 1")
        ):  # this one is the clock
            continue
        found.append((number, line))
    return found


@pytest.mark.parametrize("device", PLAN.devices)
def test_no_line_can_be_deleted_unnoticed(device, after):
    """Deletes each protecting line of the secured config, one at a time. The audit has to notice each time."""
    devices = after[0].devices
    known = {(finding.check.name, finding.device.name, finding.text) for finding in after[1]}
    lines = devices[device].path.read_text(encoding="utf-8").split("\n")
    unnoticed = []
    for number, line in protecting_lines(device):
        changed = Device("\n".join(lines[:number] + lines[number + 1 :]), devices[device].path, PLAN)
        network = Network([changed if name == device else other for name, other in devices.items()], PLAN)
        if not {(finding.check.name, finding.device.name, finding.text) for finding in audit(network)} - known:
            unnoticed.append(f"{number + 1}: {line}")
        Network(list(devices.values()), PLAN)  # so that the others know each other again
    assert unnoticed == []


# When nothing is left in one of these, something stops working, but nothing gets weaker. A tunnel without
# settings sends nothing, and nobody reaches a VLAN without an address.
HARMLESS_BLOCKS = r"vlan \d+|line con 0|router ospf 1|ip dhcp pool .+|ip access-list standard NAT|interface (Tunnel\d+|Loopback0|Vlan1|Vlan9[89]|Port-channel1)"


@pytest.mark.parametrize("device", PLAN.devices)
def test_no_block_can_be_emptied_unnoticed(device, after):
    """Deletes everything inside one block of the secured config at a time. An empty list lets everything through, for example."""
    devices = after[0].devices
    known = {(finding.check.name, finding.device.name, finding.text) for finding in after[1]}
    blocks = re.split(r"\n(?! )", devices[device].path.read_text(encoding="utf-8"))
    unnoticed = []
    for number, block in enumerate(blocks):
        name = block.partition("\n")[0]
        only_carries_others = name == "interface GigabitEthernet0/0" and "no ip address" in block  # it has a part for each VLAN
        if name == block or only_carries_others or re.fullmatch(HARMLESS_BLOCKS, name):
            continue
        changed = Device("\n".join([*blocks[:number], name, *blocks[number + 1 :]]), devices[device].path, PLAN)
        network = Network([changed if other.name == device else other for other in devices.values()], PLAN)
        if not {(finding.check.name, finding.device.name, finding.text) for finding in audit(network)} - known:
            unnoticed.append(name)
        Network(list(devices.values()), PLAN)  # so that the others know each other again
    assert unnoticed == []


# --- Exceptions ---


def test_an_exception_ends_on_its_date(tmp_path, after):
    path = tmp_path / "exceptions.toml"
    path.write_text(
        '[[exception]]\ncheck = "vpn-old-encryption"\ndevices = ["DEL-R1"]\nreason = "for now"\nuntil = 2027-06-30\n', encoding="utf-8"
    )
    for day, accepted in ((datetime.date(2027, 6, 30), "for now"), (datetime.date(2027, 7, 1), "")):
        findings = audit(after[0])
        program.accept(findings, path, today=day)
        assert next(f.accepted for f in findings if f.check.name == "vpn-old-encryption" and f.device.name == "DEL-R1") == accepted


@pytest.mark.parametrize(
    "text", ['[[exception]]\ncheck = "telent"\ndevices = ["*"]\nreason = "x"', '[[exception]]\ncheck = "telnet"\ndevices = ["*"]']
)
def test_an_exception_needs_a_real_check_and_a_reason(tmp_path, text):
    (tmp_path / "exceptions.toml").write_text(text, encoding="utf-8")
    with pytest.raises(SystemExit):
        program.accept([], tmp_path / "exceptions.toml")


# --- The program and its reports ---


def run(*arguments):
    return subprocess.run(
        [sys.executable, HERE / "audit.py", *map(str, arguments)], capture_output=True, text=True, encoding="utf-8", cwd=HERE
    )


def test_the_readme_has_the_right_numbers(before, after):
    for column, (network, findings) in enumerate((before, after)):
        there = [finding for finding in findings if not finding.accepted]
        tunnels = report.tunnels(network)
        assert readme.row("Problems that the script finds")[column] == str(len(there))
        assert readme.row("Critical ones")[column] == str(sum(finding.check.severity == "critical" for finding in there))
        assert readme.row("Protections that are there, but do nothing")[column] == str(sum(finding.looks_safe for finding in there))
        assert readme.row("Tunnels that are encrypted")[column] == f"{sum(tunnel['encrypted'] for tunnel in tunnels)} of {len(tunnels)}"
    assert readme.says(f"The secured network has {sum(bool(finding.accepted) for finding in after[1])} more findings")
    assert readme.says(f"Its {len(CHECKS)} checks")
    assert readme.says(f"each of the {sum(len(protecting_lines(device)) for device in PLAN.devices)} lines")


def test_the_page_about_the_checks_is_up_to_date():
    page = (HERE / "docs" / "checks.md").read_text(encoding="utf-8")
    assert page.strip() == report.explain("all").strip(), "run: python audit.py --explain all > docs/checks.md"


def test_it_ends_with_an_error_only_if_something_is_wrong():
    assert run("configs/after").returncode == 0
    assert run("configs/before").returncode == 1
    assert run("configs/before/BLR-SW2.cfg", "--fail-on", "critical").returncode == 1
    assert "There are no configs" in run("docs").stderr
    assert "There is no" in run("nowhere").stderr


def test_it_works_without_a_plan(tmp_path):
    """On somebody else's network, there is no network.toml that knows the devices."""
    (tmp_path / "R9.txt").write_text(
        (HERE / "configs/before/BLR-R1.cfg").read_text(encoding="utf-8").replace("BLR-R1", "R9"), encoding="utf-8"
    )
    result = run(tmp_path, "--html", tmp_path / "report.html")
    assert "Guests on Gi0/0.20 can reach" in result.stdout
    assert '"map":null' in (tmp_path / "report.html").read_text(encoding="utf-8")


def test_no_report_shows_a_password(tmp_path):
    files = [tmp_path / name for name in ("report.html", "findings.json", "findings.sarif")]
    result = run("configs/before", "--details", "--html", files[0], "--json", files[1], "--sarif", files[2])
    values = {
        secret.value
        for path in (HERE / "configs/before").glob("*.cfg")
        for secret in read_secrets(Device(path.read_text(encoding="utf-8"), path))
    }
    assert {"Vpn@2024", "0822455D0A16", "Ospf@Delhi#7419"} <= values
    for text in (result.stdout, *(path.read_text(encoding="utf-8") for path in files)):
        assert [value for value in values - {"cisco", "admin123"} if value in text] == []
        assert "password cisco" not in text and "key cisco" not in text and "admin123" not in text


def test_nothing_in_a_config_can_run_in_the_page(tmp_path):
    (tmp_path / "R9.cfg").write_text(
        'hostname R9</script><script>alert(1)</script>\nline vty 0 4\n no login\n description "><img src=x>', encoding="utf-8"
    )
    run(tmp_path, "--html", tmp_path / "report.html")
    page = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert page.count("</script>") == 2 and "<img" not in page


def test_github_gets_what_it_needs(tmp_path):
    run("configs/before", "configs/after", "--sarif", tmp_path / "findings.sarif")
    log = json.loads((tmp_path / "findings.sarif").read_text(encoding="utf-8"))["runs"][0]
    rules = {rule["id"]: rule for rule in log["tool"]["driver"]["rules"]}
    assert set(rules) == set(CHECKS)
    for result in log["results"]:
        place = result["locations"][0]["physicalLocation"]
        text = (HERE / place["artifactLocation"]["uri"]).read_text(encoding="utf-8").split("\n")
        assert 1 <= place["region"]["startLine"] <= len(text)
        assert (
            result["level"]
            == {"9.5": "error", "8.0": "error", "5.0": "warning", "2.0": "note"}[rules[result["ruleId"]]["properties"]["security-severity"]]
        )
