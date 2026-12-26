"""Files that are damaged, and files that somebody has made to fool the script.

A config comes from a device, and an attacker may have been there first. So nothing in it may stop
the audit, hide a finding, do something in the console or in the browser, or bring out a password.
And whatever the script can't read, it has to say. Otherwise "0 problems" would mean nothing.
"""

import base64
import contextlib
import hashlib
import io
import pathlib
import random
import re
import subprocess
import sys

import pytest

from checks import audit
from engine import report
from engine.config import Config
from engine.network import read_network
from engine.plan import Plan

HERE = pathlib.Path(__file__).parent.parent
SWITCH = "hostname SW1\n" + "".join(f"interface FastEthernet0/{n}\n switchport mode access\n" for n in range(1, 10))
ROUTER = "hostname R1\ninterface GigabitEthernet0/0\n ip address 10.1.1.1 255.255.255.0\n"


def run(folder, *arguments):
    return subprocess.run(
        [sys.executable, HERE / "audit.py", folder, *arguments], capture_output=True, text=True, encoding="utf-8", timeout=60
    )


def look_at(folder, plan=None):
    network = read_network(folder, plan)
    findings, said = audit(network), io.StringIO()
    with contextlib.redirect_stdout(said):
        report.to_console(network, findings, details=True)
    report.to_json(findings, folder / "findings.json")
    report.to_sarif(findings, folder / "findings.sarif")
    if network.devices:
        report.to_html({"network": (network, findings)}, folder / "report.html")
    return network, findings, said.getvalue()


# --- What the script can't read, it says ---


@pytest.mark.parametrize(
    "text, line",
    [
        (ROUTER + " ip address 10.1.300.1 255.255.255.0", "ip address 10.1.300.1 255.255.255.0"),
        (ROUTER + "ip route 10.2.0.0 255.255.225.0 10.1.1.2", "ip route 10.2.0.0 255.255.225.0 10.1.1.2"),
        ("hostname R1\ninterface Ethernet1/1\n ip address 10.1.1.1/24", "ip address 10.1.1.1/24"),
        (ROUTER + "ip access-list extended A\n permit tcp any any eq 70000", "permit tcp any any eq 70000"),
        (ROUTER + "ip access-list extended A\n permit ip object-group A any", "permit ip object-group A any"),
        (ROUTER + "ip access-list extended A\n permit ip any any\n evaluate REPLIES", "evaluate REPLIES"),
        (ROUTER + "ip access-list extended A\n permit ip any any\n 20", "20"),
        (ROUTER + "access-list 100 dynamic LOCK permit ip any any", "access-list 100 dynamic LOCK permit ip any any"),
        (ROUTER + "access-list 100", "access-list 100"),
        (SWITCH + "interface range FastEthernet0/1 - 4294967295\n shutdown", "interface range FastEthernet0/1 - 4294967295"),
        (SWITCH + "interface range FastEthernet0/9 - 2\n shutdown", "interface range FastEthernet0/9 - 2"),
        (SWITCH + "interface FastEthernet0/3\n shutdown", "interface FastEthernet0/3"),
        (ROUTER + "banner motd #hello\nsnmp-server community public RW", "banner motd #hello"),
        (ROUTER + "crypto isakmp key x7HqPq9 address 203.0.113.999", "crypto isakmp key ******** address 203.0.113.999"),
        (ROUTER + "ip access-list extended A\n permit ip any any " + "log " * 500, "permit ip any any log log log"),
        (ROUTER + "ip access-list extended A\npermit ip any any\n deny ip any any", "permit ip any any"),
        (SWITCH + "interface FastEthernet0/11\nswitchport mode trunk", "switchport mode trunk"),
        (SWITCH + " snmp-server community public RW", "snmp-server community ********"),
        (SWITCH + "int fa0/11\n switchport mode trunk", "int fa0/11"),
        (SWITCH + "Interface FastEthernet0/11\n switchport mode trunk", "Interface FastEthernet0/11"),
        (SWITCH + "interface FastEthernet0/11\n sw mode access", "sw mode access"),
        (ROUTER + "interface GigabitEthernet0/1\n ip add 10.1.2.1 255.255.255.0", "ip add 10.1.2.1 255.255.255.0"),
        (ROUTER + "interface GigabitEthernet0/1\n no shut", "no shut"),
    ],
)
def test_it_names_a_line_that_it_left_out(tmp_path, text, line):
    (tmp_path / "x.cfg").write_text(text, encoding="utf-8")
    for said in (look_at(tmp_path)[2], (tmp_path / "report.html").read_text(encoding="utf-8")):
        assert f"left it out: {line}" in said


def test_it_says_what_else_is_missing(tmp_path):
    for path in (HERE / "configs" / "after").glob("BLR-*.cfg"):
        (tmp_path / path.name).write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
    assert "The plan also has DEL-R1, DEL-CORE1, DEL-CORE2, DEL-SW1 and 4 more, but there is no config of them." in run(tmp_path).stdout
    (tmp_path / "NEW.txt").write_text(ROUTER + " ipv6 address 2001:db8::1/64", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("call the provider", encoding="utf-8")
    (tmp_path / "folder.txt").mkdir()
    said = run(tmp_path).stdout
    assert "R1 is not in the plan" in said
    assert "R1 also uses IPv6. The script only looks at IPv4." in said
    assert 'The script left out notes.txt, because there is no line with "hostname".' in said


@pytest.mark.parametrize("which", ["before", "after"])
def test_it_names_every_line_in_the_wrong_place(which):
    """A line that has lost its space, or has one too many, could hide a problem. The others still have to belong together."""
    harmless = "no ip domain-lookup|ip domain-name|ip default-gateway|no ip dhcp snooping information|banner|hostname"
    for path in (HERE / "configs" / which).glob("*.cfg"):
        lines = path.read_text(encoding="utf-8").split("\n")
        whole = Config("\n".join(lines))
        for i, line in enumerate(lines):
            if not line or line.startswith("!") or re.match(harmless, line):
                continue
            moved = line.strip() if line.startswith(" ") else f" {line}"
            config = Config("\n".join([*lines[:i], moved, *lines[i + 1 :]]))
            assert [lost.number for lost in config.left_out] == [i + 1], line
            assert [one.text for one in config.lines if one.number != i + 1] == [one.text for one in whole.lines if one.number != i + 1]


def test_a_config_from_an_email_is_not_taken_for_a_whole_one(tmp_path):
    """Emails and chats often cut off the spaces at the start of the lines."""
    for path in (HERE / "configs" / "after").glob("*.cfg"):
        (tmp_path / path.name).write_text(re.sub("(?m)^ +", "", path.read_text(encoding="utf-8")), encoding="utf-8")
    network, _, said = look_at(tmp_path, Plan())
    assert len(network.devices) == 11
    assert [name for name in network.devices if not re.search(rf"On {name}, the script didn't understand \d+ lines", said)] == []


def screens(text, more):
    """A terminal stops after each screen. What it writes then ends up in the copy, too."""
    return "".join((more if i and i % 22 == 0 else "") + line + "\n" for i, line in enumerate(text.split("\n")))


COPIES = {
    "out of a document": lambda text: re.sub("(?m)^", "    ", text).strip(),
    "with tabs": lambda text: re.sub("(?m)^", "\t", text),
    "from Windows": lambda text: text.replace("\n", "\r\n"),
    "screen by screen": lambda text: screens(text, " --More-- " + "\b" * 9 + " " * 8 + "\b" * 9),
    "screen by screen, without backspaces": lambda text: screens(text, " --More-- " + " " * 8),
    "screen by screen, with returns": lambda text: screens(text, " --More-- \r" + " " * 10 + "\r"),
    "screen by screen, on lines of their own": lambda text: screens(text, " --More-- \n"),
}


@pytest.mark.parametrize("copy", COPIES.values(), ids=COPIES)
def test_such_a_copy_is_as_good_as_the_config(tmp_path, copy):
    for path in (HERE / "configs" / "before").glob("*.cfg"):
        (tmp_path / path.name).write_text(copy(path.read_text(encoding="utf-8")), encoding="utf-8", newline="")
    network, findings, _ = look_at(tmp_path, Plan())
    assert [(f.check.name, f.device.name, f.text) for f in findings] == [
        (f.check.name, f.device.name, f.text) for f in audit(read_network(HERE / "configs" / "before", Plan()))
    ]
    assert report.gaps(network) == []


def test_it_says_if_a_config_is_cut_off(tmp_path):
    text = (HERE / "configs" / "after" / "MUM-R1.cfg").read_text(encoding="utf-8")
    (tmp_path / "x.cfg").write_text(text[: len(text) // 2], encoding="utf-8")
    assert 'The config of MUM-R1 stops without "end"' in look_at(tmp_path)[2]


def test_it_says_if_a_port_is_missing(tmp_path):
    text = (HERE / "configs" / "after" / "BLR-SW1.cfg").read_text(encoding="utf-8")
    (tmp_path / "x.cfg").write_text(re.sub(r"interface range FastEthernet0/23 - 24\n( .*\n)+", "", text), encoding="utf-8")
    assert "The config of BLR-SW1 doesn't mention Fa0/23-24, but the plan has cables there" in look_at(tmp_path, Plan())[2]


def test_it_says_if_it_does_not_know_the_kind_of_device(tmp_path):
    (tmp_path / "x.cfg").write_text(
        ": Saved\nASA Version 9.6(1)\nhostname FW1\ninterface GigabitEthernet1/1\n nameif outside", encoding="utf-8"
    )
    assert report.gaps(look_at(tmp_path)[0]) == ["FW1 uses something else than Cisco IOS, so the script gets a lot of it wrong."]


def test_it_says_if_there_is_another_device_in_the_file(tmp_path):
    (tmp_path / "x.cfg").write_text(ROUTER + "end\n" + SWITCH + "snmp-server community public RW\nend\n", encoding="utf-8")
    network, findings, said = look_at(tmp_path)
    assert "In the file of R1, another device begins in line 5: SW1." in said
    assert "snmp" not in {finding.check.name for finding in findings}, "the switch's problem isn't the router's"


def test_nothing_is_left_out_of_the_two_networks():
    for which in ("before", "after"):
        assert report.gaps(read_network(HERE / "configs" / which, Plan())) == []


# --- What it can read, it must not lose ---


def test_devices_with_the_same_name_are_all_checked(tmp_path):
    """In many networks, half of the switches are called "Switch"."""
    (tmp_path / "1.txt").write_text(SWITCH + "snmp-server community public RW", encoding="utf-8")
    (tmp_path / "2.txt").write_text(SWITCH, encoding="utf-8")
    network, findings, _ = look_at(tmp_path)
    assert list(network.devices) == ["SW1", "SW1 (2.txt)"]
    assert "snmp" in {finding.check.name for finding in findings}


def test_folders_with_the_same_name_all_count(tmp_path):
    for place, more in (("one", "snmp-server community public RW"), ("two", "")):
        (tmp_path / place / "configs").mkdir(parents=True)
        (tmp_path / place / "configs" / "x.cfg").write_text(ROUTER + more, encoding="utf-8")
    result = run(tmp_path / "one" / "configs", tmp_path / "two" / "configs", "--json", tmp_path / "findings.json", "--fail-on", "high")
    assert result.returncode == 1 and '"snmp"' in (tmp_path / "findings.json").read_text(encoding="utf-8")


def test_our_exceptions_are_not_for_other_networks(tmp_path):
    """Their reasons are only true here, such as "nothing is connected to it"."""
    (tmp_path / "x.cfg").write_text(ROUTER + "enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0\nline aux 0", encoding="utf-8")
    for arguments in ([], ["--plan", "none"]):
        said = run(tmp_path, *arguments).stdout
        assert "(old-hash)" in said and "(aux)" in said and "accepted" not in said


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_it_reads_what_windows_saves(tmp_path, encoding):
    """In PowerShell, "ssh ... > R1.txt" makes a file in UTF-16."""
    (tmp_path / "x.txt").write_text("hostname R1\nip http server\n", encoding=encoding)
    assert "web-server" in {finding.check.name for finding in look_at(tmp_path)[1]}


def test_a_password_can_be_the_name_of_the_account(tmp_path):
    (tmp_path / "x.cfg").write_text(ROUTER + "username admin password admin", encoding="utf-8")
    assert {"guessable-password", "readable-password"} <= {finding.check.name for finding in look_at(tmp_path)[1]}


def test_the_provider_may_hand_out_the_address(tmp_path):
    (tmp_path / "x.cfg").write_text(
        "hostname R1\nip access-list extended IN\n permit ip any any\n"
        "interface GigabitEthernet0/1\n ip address dhcp\n ip nat outside\n ip access-group IN in",
        encoding="utf-8",
    )
    fixes = {finding.check.name: finding.fix for finding in look_at(tmp_path)[1]}
    assert "permit tcp any any established" in fixes["fake-source"]


# --- Nothing in a config does anything ---


def test_nothing_reaches_the_console_but_text(tmp_path):
    """Whoever can write a description could otherwise delete a line in the console, or turn it around."""
    text = "hostname R1\x1b[2K\x1b[1A\nline vty 0 4\n no login\n description \u202eon si ti\x07\nsnmp-server community \x9b8mpublic\x00 RW"
    (tmp_path / "x.cfg").write_text(text, encoding="utf-8")
    said = look_at(tmp_path)[2]
    assert "open-line" in said and all(letter.isprintable() or letter == "\n" for letter in said)


def test_a_banner_may_end_with_a_control_character():
    """Some programs save ^C as the character that the key really sends."""
    config = Config("banner motd \x03\nOnly for authorized people\n\x03\nip http server")
    assert config.has("ip http server") and "authorized" in config.banners[0] and config.left_out == []


HOSTILE = {
    "billions of VLANs": """ip dhcp snooping
ip dhcp snooping vlan 1-4294967295
ip arp inspection vlan ,,5-
spanning-tree vlan 1-99999999999 priority 4096""",
    "passwords that aren't any": """username a password 7 ZZ
username b password 7 9
username c secret 5 $1$$
enable secret 5 $1$
enable password 7 9912""",
    "tunnels to nowhere": """interface Tunnel1
 tunnel source Tunnel1
 tunnel destination dynamic
crypto isakmp key x address
crypto map M 1 ipsec-isakmp
 set peer x""",
    "numbers that are too long": "line con 0\n exec-timeout " + "9" * 900 + "\nusername x secret " + "1" * 100000 + "x",
    "addresses of other brands": "router ospf 1\n network 10.0.0.0/8 area 0\n network 1.2.3.4.5 0.0.0.0 area 0",
    "a port with half a name": """interface GigabitEthernet0/1.
 ip address 10.9.9.9 255.255.255.0
 standby 1 ip nowhere
 channel-group mode on""",
    "a banner without an end": "banner motd #" + "\nx" * 200000,
    "a long list": "\n".join(f"access-list 100 permit tcp host 10.{n % 251}.{n % 241}.{n % 239} any eq {n * 7}" for n in range(1000)),
}


@pytest.mark.parametrize("what", HOSTILE)
def test_nothing_in_a_config_can_stop_it(tmp_path, what):
    (tmp_path / "x.cfg").write_text(SWITCH + "ip http server\n" + HOSTILE[what], encoding="utf-8")
    result = run(tmp_path, "--html", tmp_path / "report.html")
    assert result.stderr == "" and "(web-server)" in result.stdout


@pytest.mark.parametrize("seed", range(8))
def test_random_damage_never_stops_it(tmp_path, seed):
    """Swaps, deletes, repeats and garbles words and lines, 40 times for each seed."""
    chance = random.Random(seed)
    configs = [sorted((HERE / "configs" / which).glob("*.cfg")) for which in ("before", "after")]
    garbage = (
        "0 -1 4294967296 10.1.1.999 1.2.3.4.5 10.1.1.0/24 255.0.255.0 dynamic any ^C $1$ ZZ 1- , 10,,20 Null0 Gi0/0. ( [a *x \u0661 \u00b2"
    )
    garbage = [*garbage.split(" "), "", "\x1b[2J", "\u202e", "A" * 2000]
    for attempt in range(40):
        folder = tmp_path / str(attempt)
        folder.mkdir()
        files = chance.choice(configs)
        for path in chance.sample(files, chance.randint(1, len(files))):
            lines = path.read_text(encoding="utf-8").split("\n")
            for _ in range(chance.choice((0, 1, 5, 25))):
                here, there = chance.randrange(len(lines)), chance.randrange(len(lines))
                words = lines[here].split(" ")
                words[chance.randrange(len(words))] = chance.choice(garbage)
                lines[here] = chance.choice(
                    [" ".join(words), "", lines[there], lines[here][: chance.randrange(30)], lines[here].strip(), " " + lines[here]]
                )
            (folder / path.name).write_text("\n".join(lines[: chance.choice((None, None, None, len(lines) // 2))]), encoding="utf-8")
        look_at(folder, chance.choice((Plan(), None)))


# --- No report shows a password ---

WITH_SECRETS = """enable password SECRET
enable secret level 7 5 SECRET
username bob password SECRET with blanks
username bob privilege 15 view V secret 9 SECRET
snmp-server community SECRET view V RW 10
snmp-server host 10.1.1.999 version 2c SECRET
snmp-server user bob G v3 auth sha SECRET priv aes 128 SECRET 10.1.1.999
radius-server key 7 SECRET
radius-server host 10.1.1.999 auth-port 1812 acct-port 1813 key SECRET
tacacs-server host 10.1.1.999 key SECRET
crypto isakmp key 6 SECRET address 0.0.0.0 0.0.0.0
crypto isakmp key SECRET address 10.1.1.999
ntp authentication-key 1 md5 SECRET 7
ip ftp password 7 SECRET
key config-key password-encrypt SECRET
archive
 path ftp://bob:SECRET@10.1.1.1/
crypto keyring K
 pre-shared-key address 10.1.1.999 key SECRET
crypto ikev2 keyring K
 pre-shared-key local 6 SECRET
aaa server radius dynamic-author
 client 10.1.1.999 server-key SECRET
key chain K
 key-string 7 SECRET
interface GigabitEthernet0/1
 ip ospf message-digest-key 1 md5 7 SECRET
 ip ospf authentication-key SECRET
 standby 1 authentication SECRET
 standby 2 authentication md5 key-string SECRET
 ip nhrp authentication SECRET
 ppp chap password 0 SECRET
router ospf 1
 area 1 virtual-link 10.1.1.999 message-digest-key 1 md5 SECRET
router bgp 65001
 neighbor 10.1.1.999 password 7 SECRET
line vty 0 4
 password 7 SECRET"""


@pytest.mark.parametrize("line", [line for line in WITH_SECRETS.split("\n") if "SECRET" in line])
def test_a_line_never_shows_its_secret(tmp_path, line):
    """The report only shows some lines, but any of them could be damaged, and then it says which one it was."""
    (tmp_path / "x.cfg").write_text(ROUTER + line.strip() + "\n" + line.strip() + " 10.1.1.999", encoding="utf-8")
    assert "didn't understand" in look_at(tmp_path)[2]
    for path in tmp_path.iterdir():
        assert path.suffix == ".cfg" or "SECRET" not in path.read_text(encoding="utf-8")


def test_no_report_shows_a_secret(tmp_path):
    (tmp_path / "x.cfg").write_text(ROUTER + WITH_SECRETS, encoding="utf-8")
    assert "SECRET" not in look_at(tmp_path)[2]
    for path in tmp_path.iterdir():
        assert path.suffix == ".cfg" or "SECRET" not in path.read_text(encoding="utf-8")


def test_the_page_runs_its_own_script_and_nothing_else(tmp_path):
    """If a mistake ever lets something from a config into the page, the browser still refuses to run it."""
    (tmp_path / "x.cfg").write_text(ROUTER, encoding="utf-8")
    look_at(tmp_path)
    page = (tmp_path / "report.html").read_text(encoding="utf-8")
    script = re.search("<script>(.*)</script>", page, re.DOTALL)[1]
    allowed = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert f"default-src 'none'; script-src 'sha256-{allowed}'; style-src 'unsafe-inline';" in page
    assert not re.search(r"<(link|img|iframe|script src)|@import|url\(", page)
