"""What the devices tell others, and what they write down.

Logs with the right time are often the only way to find out later what happened.
"""

import re

from checks import Problem, check, short


@check("snmp", "high", "Everyone who knows one word can read the device", stig="ND-001130", attack="T1602.001")
def snmp(device):
    """In versions 1 and 2c of SNMP, the "community" is a password that crosses the network in plain text. With RO, it shows the whole device: addresses, neighbours, routes. With RW, it can change the config. `public` and `private` are what everybody tries first. Version 3 has names, passwords and encryption.

    **False alarms.** Some old monitoring programs know nothing else. Then the community should at least be long and random, with a list of who may use it.
    """
    for found in device.find_all(r"snmp-server community (\S+)(?: view \S+)?(?i: (RO|RW))?"):
        write, known = (found[2] or "").upper() == "RW", found[1].lower() in ("public", "private", "cisco")
        yield Problem(
            "Whoever knows the SNMP community can "
            + ("change the config" if write else "read almost everything about this device")
            + (", and it's the word that everybody tries first." if known else "."),
            [found.line],
            f"no snmp-server community {found[1] if known else '<the-old-word>'}",
        )


@check("web-server", "medium", "The device has a web page without encryption", stig="ND-000470", attack="T1040")
def web_server(device):
    """`ip http server` lets people sign in with a browser, in plain text. Holes in this web page have given attackers whole devices more than once, the last big one in 2023 (CVE-2023-20198).

    **False alarms.** None. On many switches it is simply on by default.
    """
    if found := device.find("ip http server"):
        yield Problem("`ip http server` is on.", [found.line], "no ip http server\nno ip http secure-server")


@check("old-services", "low", "Services from the 1980s are on", stig="ND-000470", attack="T1498")
def old_services(device):
    """Small servers such as `finger`, `echo` and `chargen` are of no use today, except to attackers. The same goes for packets that choose their own way (`ip source-route`).

    **False alarms.** None.
    """
    found = device.find_all(r"(service (tcp-small-servers|udp-small-servers|finger|config)|ip (finger|bootp server|source-route|identd))$")
    if found:
        yield Problem(
            "Nobody needs " + " and ".join(f"`{one.line.text}`" for one in found) + ".",
            [one.line for one in found],
            "\n".join(f"no {one.line.text}" for one in found),
        )


@check("no-banner", "low", "Nothing says that access is restricted", stig="ND-000160")
def no_banner(device):
    """A banner stops nobody. But it can matter in court whether somebody could know that they weren't allowed in. "Welcome" is the wrong word.

    **False alarms.** The script looks for words such as "authorized", "restricted" and "prohibited", so it doesn't understand a warning in another language.
    """
    banners = device.find_all(r"banner (motd|login)")
    if not any(
        re.search(r"authori[sz]ed|prohibited|restricted|forbidden|private|warning|only", banner, re.IGNORECASE) for banner in device.banners
    ):
        yield Problem(
            "The banner doesn't say who may sign in." if banners else "There is no banner.",
            [found.line for found in banners],
            "banner motd #Authorized access only. Everything you do here is logged.#",
        )


@check("no-logs", "medium", "Nobody else has a copy of the logs", stig="ND-001450", attack="T1070")
def no_logs(device):
    """A device keeps a few pages of logs in its own memory. A restart deletes them, and so does an attacker. A log server keeps a copy.

    **False alarms.** None.
    """
    if not device.has(r"logging (host )?\d"):
        servers = [host["address"] for host in device.plan.hosts.values() if host["zone"] == "servers"] if device.plan else []
        yield Problem("Logs stay on the device.", fix=f"logging host {servers[0] if servers else '<address>'}")


@check("logs-without-time", "low", "The logs don't say when", stig="ND-000280")
def logs_without_time(device):
    """Without `service timestamps log datetime msec`, a log line carries no date.

    **False alarms.** None.
    """
    if not device.has(r"service timestamps log datetime"):
        yield Problem("Log messages have no date and time.", fix="service timestamps log datetime msec")


@check("clock", "low", "The clock may be wrong", stig="ND-001030")
def clock(device):
    """After a restart, a device without a battery thinks that it's March 1993. Then the logs of two devices can't be put in order, and certificates look expired.

    **False alarms.** None.
    """
    if not device.has("ntp (server|master|peer)"):
        yield Problem("Nothing sets the clock.", fix="ntp server <address>")


@check("clock-not-checked", "low", "Anyone can set the clock", stig="ND-001150", attack="T1565")
def clock_not_checked(device):
    """Time comes in packets that anyone can send. With a key, the device accepts only its own server. That takes four commands. If one of them is missing, the device accepts either every answer or none.

    **False alarms.** Public time servers rarely offer keys. An own server inside is better anyway.
    """
    servers = device.find_all(r"ntp (server|peer) (\S+)(?: key (\d+))?")
    steps = {
        "ntp authentication-key 1 md5 <key>": device.has("ntp authentication-key "),
        "ntp trusted-key 1": device.has("ntp trusted-key "),
        "ntp authenticate": device.has("ntp authenticate$"),
        **{f"ntp server {server[2]} key 1": bool(server[3]) for server in servers},
    }
    if servers and not all(steps.values()):
        missing = [command for command, there in steps.items() if not there]
        nothing = len(missing) == len(steps)
        ours = {other.name: other for server in servers if (other := device.network.addresses.get(server[2], (None, None))[0])}
        there = "".join(
            f"\n! on {name}\nntp authentication-key 1 md5 <key>"
            for name, other in ours.items()
            if not other.has("ntp authentication-key 1 ")
        )
        yield Problem(
            "The time from "
            + " and ".join(server[2] for server in servers)
            + (" is accepted without a check." if nothing else f" isn't checked, because `{missing[0]}` is missing."),
            [server.line for server in servers],
            "\n".join(missing) + there,
            looks_safe=not nothing,
        )
    for server in servers:
        other, _ = device.network.addresses.get(server[2], (None, None))
        if server[3] and other and not other.has(f"ntp authentication-key {server[3]} "):
            yield Problem(
                f"{other.name} doesn't know key {server[3]}, so its time is never accepted.",
                [server.line],
                f"! on {other.name}\nntp authentication-key {server[3]} md5 <key>",
            )


@check("tells-too-much", "low", "The device introduces itself to strangers", stig="RT-000370", attack="T1016")
def tells_too_much(device):
    """Once a minute, CDP tells everyone on the cable the name, the model, the version of IOS and the address of the device. That is handy between your own switches. A guest shouldn't know it, and neither should the internet.

    **False alarms.** Cisco phones need CDP on their port.
    """
    if device.has("no cdp run"):
        return
    outside = [port for port in device.interfaces.values() if port.is_on and device.zone(port) == "internet"] + device.user_ports
    ports = [port for port in outside if not port.has("no cdp enable")]
    if ports:
        yield Problem(
            f"CDP is on where computers or the internet are: {short(ports)}.",
            ports,
            "\n".join(f"interface {port.name}\n no cdp enable" for port in ports),
        )
