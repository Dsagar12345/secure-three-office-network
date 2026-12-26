"""Does the script for Packet Tracer build the right network? And does Packet Tracer know every command?

Packet Tracer itself can't run in a test. So the script runs in a stand-in that is as strict as the
real one, and the commands are looked up in Cisco's own list of what Packet Tracer 9.2 knows.
"""

import html.parser
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import urllib.error
import urllib.request

import pytest

from engine.config import without_ranges
from engine.plan import Plan

HERE = pathlib.Path(__file__).parent
CONFIGS = HERE.parent / "configs"
PLAN = Plan()
spec = importlib.util.spec_from_file_location("make_script", HERE.parent / "packet-tracer" / "make_script.py")
make_script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make_script)


# --- The script ---


@pytest.fixture(scope="module")
def passwords(tmp_path_factory):
    return make_script.read_secrets(PLAN, tmp_path_factory.mktemp("secrets") / "secrets.toml")


@pytest.fixture
def build(tmp_path, passwords):
    if not shutil.which("node"):
        pytest.skip("Node.js isn't installed")

    def run(which="after", **settings):
        data = make_script.make(which, passwords, PLAN)
        script = (
            (HERE.parent / "packet-tracer" / "build.js")
            .read_text(encoding="utf-8")
            .replace("var PLAN = {};", f"var PLAN = {json.dumps(data)};")
        )
        (tmp_path / "build.js").write_text(script, encoding="utf-8")
        ran = subprocess.run(
            ["node", HERE / "fake_packet_tracer.js", tmp_path / "build.js", json.dumps({"power": "module", **settings})],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        result = json.loads(ran.stdout)
        result["devices"] = {device["name"]: device for device in result["devices"]}
        return result

    return run


@pytest.mark.parametrize("which", ["before", "after"])
def test_it_builds_the_whole_network(build, which):
    result = build(which)
    assert set(result["devices"]) == {*PLAN.everything, *PLAN.hosts}
    assert {(tuple(cable[0:2]), tuple(cable[2:4])) for cable in result["cables"]} | {
        (tuple(cable[2:4]), tuple(cable[0:2])) for cable in result["cables"]
    } == set(PLAN.other_end.items())
    title, text, _ = result["messages"][-1]
    tests = len(make_script.pings(PLAN, which)) + len(make_script.tunnels(PLAN, which))
    assert title == "Done" and text.startswith(f"{tests} of {tests} tests")
    for name, host in PLAN.hosts.items():
        assert result["devices"][name]["ip"].rsplit(".", 1)[0] == host["address"].rsplit(".", 1)[0]
        assert bool(result["devices"][name].get("dhcp")) == host.get("dhcp", False)


def test_it_looks_whether_the_tunnels_encrypt(build):
    """A tunnel also works without encryption. So a ping between two offices doesn't prove anything."""
    log = build("before")["files"]["C:/exported/tests.log"]
    assert "ok     The tunnel from BLR-R1 to DEL-R1: encrypted" in log and "ok     The tunnel from BLR-R1 to MUM-R1: NOT encrypted" in log
    result = build(license="never", runs=2)
    log = result["files"]["C:/exported/tests.log"]
    assert log.count("WRONG  The tunnel from") == 3 and "ok     DEL-STAFF -> MUM-STAFF: works" in log
    assert "DEL-R1 doesn't know: crypto isakmp policy 10 | encryption aes 256 | hash sha and 14 more" in log
    assert "crypto isakmp key *** address 203.0.113.6" in "".join(result["log"])


def test_no_password_gets_into_a_message(build, passwords):
    result = build(license="never", refuse="secret", runs=2)
    said = "".join(result["log"]) + str(result["messages"]) + result["files"]["C:/exported/tests.log"]
    assert not any(password in said for group in passwords.values() for password in group.values())


def test_every_line_gets_typed_and_saved(build, passwords):
    result = build()
    for name in PLAN.devices:
        wanted = [
            line
            for line in without_ranges((CONFIGS / "after" / f"{name}.cfg").read_text(encoding="utf-8")).split("\n")
            if line.strip() and not line.strip().startswith("!") and line != "end"
        ]
        saved, known = result["files"][f"C:/exported/{name}.txt"], {**passwords["shared"], **passwords[name]}
        for line in wanted:
            assert re.sub("<([a-z-]+)>", lambda found, known=known: known[found[1]], line) + "\n" in saved, name
        assert "crypto key generate rsa general-keys modulus 2048\n" in saved


def test_the_server_knows_every_device(build, passwords):
    """A device may ask from any of its addresses, so the server has to know them all, with the right key."""
    server = build()["devices"]["DEL-SRV1"]
    assert {person[0] for person in server["people"]} == set(make_script.PEOPLE)
    keys = {client[0]: client[3] for client in server["clients"]}
    for name, device in PLAN.devices.items():
        assert keys[device["address"]] == passwords[name]["radius-key"]
    assert {"10.0.12.2", "10.0.23.1", "10.0.13.2", "10.0.23.2", "10.1.0.1", "10.1.0.5", "10.1.30.2", "10.1.30.3"} <= set(keys)


@pytest.mark.parametrize("server", ["DEL-SRV1", "WEB"])
def test_services_that_nobody_uses_are_off(build, server):
    """Packet Tracer switches everything on in a new server, and FTP takes "cisco" as the name and the password."""
    off = dict.fromkeys(["FtpServer", "TftpServer", "NtpServer", "SmtpServer", "Pop3Server"], False)
    assert build()["devices"][server]["services"] == off
    assert build("before")["devices"][server]["services"] == {}  # the weak network has them as they come


@pytest.mark.parametrize("blind", [False, True])
def test_without_power_it_says_what_to_do_and_then_goes_on(build, blind):
    """Even if it can't see the power supply that somebody has put in."""
    result = build(power="never", byHand=True, runs=2, blind=blind)
    first, second = result["messages"]
    assert "DEL-CORE1 and DEL-CORE2 need a power supply" in first[1]
    assert second[0] == "Done"
    assert len(result["devices"]) == 22 and len(result["cables"]) * 2 == len(PLAN.other_end)


def test_without_a_license_it_says_what_to_type(build):
    result = build(license="never", byHand=True, runs=2)
    first, second = result["messages"]
    assert "DEL-R1 and MUM-R1 and BLR-R1 can't encrypt yet" in first[1]
    assert "license boot module c2900 technology-package securityk9, yes, end, write memory, reload" in first[2]
    assert second[0] == "Done"


@pytest.mark.parametrize("settings", [{"power": "device"}, {"slow": True}, {"runs": 2}, {"impatient": True}, {"runs": 2, "expired": True}])
def test_it_finds_another_way(build, settings):
    result = build(**settings)
    assert [message[0] for message in result["messages"]] == ["Done"] * settings.get("runs", 1)
    assert len(result["devices"]) == 22 and len(result["cables"]) * 2 == len(PLAN.other_end) and len(result["notes"]) == 3


def test_a_router_that_is_still_locked_gets_replaced(build):
    """Its console asks who is there, so nobody can accept the license any more."""
    assert build(runs=2)["removed"] == []
    assert build(runs=2, expired=True)["removed"] == ["DEL-R1", "MUM-R1", "BLR-R1"]


@pytest.mark.parametrize(("answer", "removed", "done"), [("yes", 22, 2), ("no", 0, 2), ("cancel", 0, 1)])
def test_start_asks_what_to_do_with_a_network_that_is_there(build, answer, removed, done):
    result = build(runs=2, button="Start", answer=answer)
    assert "There is already a network in this file" in [message[0] for message in result["messages"]]
    assert [message[0] for message in result["messages"]].count("Done") == done
    assert len(result["removed"]) == removed and len(result["devices"]) == 22 and len(result["notes"]) == 3


def test_guests_behind_bundled_cables_get_no_address(build, monkeypatch):
    """Packet Tracer can't trust bundled cables, as the first real run has shown. So nobody may bundle them again."""
    real = make_script.commands
    bundled = " channel-group 1 mode active"
    monkeypatch.setattr(
        make_script,
        "commands",
        lambda text, passwords: [
            more for line in real(text, passwords) for more in ([line, bundled] if line == " description To MUM-SW1" else [line])
        ],
    )
    assert "MUM-GUEST got no address" in build()["messages"][-1][2]


def test_it_says_what_went_wrong(build):
    title, text, details = build(refuse="storm-control", broken="DEL-SRV1")["messages"][-1]
    assert title == "Done, but not everything worked"
    assert "DEL-SW1 doesn't know: storm-control broadcast level 10" in details
    assert "WRONG  DEL-ADMIN -> DEL-SRV1: blocked" in details


def test_without_privileges_it_says_which_boxes_to_tick(build):
    result = build(forbidden=True)
    assert result["devices"] == {} and "Tick all boxes at the bottom of the General tab" in result["log"][-1]


def test_it_ends_with_a_result_even_if_it_may_not_save(build):
    title, text, details = build(locked=True)["messages"][-1]
    assert title == "Done, but not everything worked"
    assert text.startswith("105 of 105 tests") and "The configs can't be saved: Error: Access denied" in details


def test_the_debug_window_shows_how_far_it_is(build):
    steps = [line[:6] for line in build()["log"] if re.match(r"\d of 5", line)]
    assert steps == ["1 of 5", "2 of 5", "3 of 5", "4 of 5", "5 of 5"]


def test_passwords_are_long_random_and_never_the_same(passwords):
    every = [password for group in passwords.values() for password in group.values()]
    assert len(every) == len(set(every)) == 2 + 5 + 3 * 11
    assert all(re.fullmatch(r"[\w-]{16}", password) for password in every)


def test_the_guide_has_the_right_numbers(passwords):
    guide, data = (HERE.parent / "docs" / "packet-tracer.md").read_text(encoding="utf-8"), make_script.make("after", passwords, PLAN)
    assert f"adds the {len(data['devices'])} routers and switches and the {len(data['hosts'])} computers" in guide
    assert f"about {round(sum(len(device['config']) for device in data['devices']), -2):,} commands" in guide
    tests = len(data["tests"]) + len(data["tunnels"])
    assert f"with {len(data['tests'])} pings" in guide and f"{tests} of {tests} tests" in guide


def test_it_is_old_javascript():
    """Packet Tracer doesn't know anything newer than ES5."""
    script = (HERE.parent / "packet-tracer" / "build.js").read_text(encoding="utf-8")
    code = re.sub(r"//.*|\"[^\"\n]*\"", "", script)
    assert not re.search(r"=>|`|\b(let|const|class|async|await)\b|\.\.\.", code)


# --- The commands ---

REFERENCE = "https://tutorials.ptnetacad.net/help/default/commandReference/"
PAGES = {
    "2911": "2900_universal_security_15.1.html",
    "2960-24TT": "2960_15.0_SE4.html",
    "3650-24PS": "3650_daneli_16.3.2.html",
    "3560-24PS": "3560_advip_12.2_46.html",
}

# Which part of the page has the commands that belong under a line
PARTS = [
    (r"interface GigabitEthernet\S+\.\d+", "GigabitEthernet Interface Mode"),
    (r"interface GigabitEthernet", "GigabitEthernet (Switch )?Interface Mode"),
    (r"interface FastEthernet", "FastEthernet (Switch )?Interface Mode"),
    (r"interface Vlan", "Vlan Interface Mode"),
    (r"interface Port-channel", "Port Channel Interface Mode"),
    (r"interface Loopback", "Loopback Interface Mode"),
    (r"interface Tunnel", "Tunnel Interface Mode"),
    (r"line con", "Console Terminal Line Mode"),
    (r"line aux", "Standard Asynchronous Line Mode"),
    (r"line vty", "Virtual Terminal Line Mode"),
    (r"router ospf", "OSPF Routing Protocol Mode"),
    (r"ip access-list", "Access-List Mode"),
    (r"ip dhcp pool", "DHCP Pool Configuration Mode"),
    (r"crypto (isakmp policy|map)", "ISAKMP Protection Suite Mode"),
    (r"vlan \d", "VLAN Configuration Mode"),
]

# Cisco's list leaves these out, but Packet Tracer knows them: RADIUS, VLANs on a router, and extended
# access lists.
NOT_IN_THE_LIST = [
    ("2911|3650", r"radius server \S+|address ipv4 \S+ auth-port 1645|key \S+"),
    ("2911|2960", r"radius-server host \S+ auth-port 1645 key \S+"),
    ("2911", r"encapsulation dot1Q \d+( native)?"),
    (
        "",
        r"(permit|deny) (ip|tcp|udp|icmp|esp|gre) (any|host \S+|\S+ \S+)( eq \S+)? (any|host \S+|\d\S+ \d\S+)( eq \S+| established| echo| echo-reply)?",
    ),
]


class Reference(html.parser.HTMLParser):
    """Cisco's page for one model, as nested lists: {part: [[command, [what can follow]], ...]}"""

    def __init__(self, page):
        super().__init__()
        self.parts, self.stack, self.title = {}, [], None
        self.feed(page)

    def handle_starttag(self, tag, attributes):
        if tag == "p" and "MainHeading2" in (dict(attributes).get("class") or ""):
            self.title, self.stack = "", []
        elif tag == "ul" and self.parts:
            self.stack.append(self.stack[-1][-1][1] if self.stack and self.stack[-1] else self.parts[list(self.parts)[-1]])
        elif tag == "li" and self.stack:
            self.stack[-1].append(["", []])

    def handle_endtag(self, tag):
        if tag == "p" and self.title is not None:
            self.parts.setdefault(self.title.strip(), [])
            self.parts[self.title.strip()] = self.parts.pop(self.title.strip())  # the last one is the current one
            self.title = None
        elif tag == "ul" and self.stack:
            self.stack.pop()

    def handle_data(self, data):
        if self.title is not None:
            self.title += data
        elif self.stack and self.stack[-1]:
            self.stack[-1][-1][0] += data

    def knows(self, part, command):
        return any(fits(nodes, command.split()) for name, nodes in self.parts.items() if re.fullmatch(part, name))


def fits(nodes, words):
    """Can these words be read along the branches of the tree?"""
    for text, following in nodes:
        for used in lengths(re.findall(r"\[[^\]]*\]|\{[^}]*\}|\S+", text.replace("Hostname or A.B.C.D", "WORD")), words):
            if used == len(words) or following and fits(following, words[used:]):
                return True
    return False


def lengths(pattern, words):
    """How many words can a part such as 'A.B.C.D [<1-255>]' stand for?"""
    if not pattern:
        return {0}
    return {first + rest for first in word_lengths(pattern[0], words) for rest in lengths(pattern[1:], words[first:])}


def word_lengths(part, words):
    if part in ("{OMITTED}", "LINE"):
        return {len(words)}
    if part[0] in "[{":
        found = set().union(*(lengths(choice.split(), words) for choice in part[1:-1].split("|")))
        return found | {0} if part[0] == "[" else found
    if not words:
        return set()
    word = words[0]
    if number := re.fullmatch(r"<([\d.]+)-([\d.]+)>", part):
        return {1} if re.fullmatch(r"\d+(\.\d+)?", word) and float(number[1]) <= float(word) <= float(number[2]) else set()
    if port := re.match(r"([A-Za-z-]+)<", part):
        return {1} if re.match(port[1] + r"\d", word) else set()
    if part == "A.B.C.D":
        return {1} if re.fullmatch(r"\d+(\.\d+){3}", word) else set()
    return {1} if part == "WORD" or part.lower() == word.lower() else set()


@pytest.fixture(scope="session")
def references(request):
    """Cisco's pages, downloaded once. They belong to Cisco, so they aren't in this repo."""
    pages = {}
    for model, name in PAGES.items():
        key = f"packet-tracer/{name}"
        page = request.config.cache.get(key, None)
        if page is None:
            try:
                with urllib.request.urlopen(REFERENCE + name, timeout=60) as answer:
                    page = answer.read().decode("utf-8", "replace")
            except (urllib.error.URLError, TimeoutError) as error:
                pytest.skip(f"Can't download Cisco's list of commands: {error}")
            request.config.cache.set(key, page)
        pages[model] = Reference(page)
    return pages


@pytest.mark.parametrize("which", ["before", "after"])
def test_packet_tracer_knows_every_command(references, which):
    unknown, asked = [], 0
    for path in [*sorted((CONFIGS / which).glob("*.cfg")), CONFIGS / "ISP.cfg"]:
        model, part = PLAN.everything[path.stem]["model"], None
        for line in without_ranges(path.read_text(encoding="utf-8")).split("\n"):
            line = re.sub(r"^! once: ", "", line)
            command = line.strip()
            if not command or command.startswith("!") or command == "end":
                continue
            if not line.startswith(" "):
                inside = next((part for pattern, part in PARTS if re.match(pattern, command)), None)
                part = "Global Configuration Mode"
            asked += 1
            # Cisco writes "interface Vlan 10" and "console", where a config has "Vlan10" and "con"
            spaced = re.sub(r"\b(Vlan|Loopback|Tunnel|Port-channel|Null|FastEthernet|GigabitEthernet)(\d)", r"\1 \2", command).replace(
                "line con ", "line console "
            )
            numbers = re.sub(r"(Ethernet\d)/", r"\1 ", command)
            known = any(references[model].knows(part or "", text) for text in (command, spaced, numbers))
            exported = any(re.match(models, model) and re.fullmatch(pattern, command) for models, pattern in NOT_IN_THE_LIST)
            if not known and not exported:
                unknown.append(f"{path.stem} ({model}): {command}")
            if not line.startswith(" "):
                part = inside
    assert unknown == []
    assert asked > 500
