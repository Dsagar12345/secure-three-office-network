"""Who can sign in to the devices.

A device has "lines" where people can sign in: the console port, sometimes an extra port called
aux, and 16 virtual lines (vty) for sign-ins over the network.
"""

from checks import Problem, check, new_lists
from engine.packets import PRIVATE, sent_by

# Old devices write this as: radius-server host <address> auth-port 1645 key <key>
SERVER = "radius server <name>\n address ipv4 <address> auth-port 1645\n key <key>"


def lines(device, kind="vty"):
    return [found.line for found in device.find_all(rf"line {kind}\b")]


def open_to_nobody(device, line):
    """No sign-in is possible here, whatever somebody types."""
    if line.has("transport input none|no exec"):
        return True
    if device.has("aaa new-model") or line.has("no login"):
        return False
    if line.has("login local"):
        return not device.has("username ")
    return not line.has("password ")  # IOS then says "Password required, but none set"


def reachable(device):
    """The virtual lines where somebody can sign in."""
    return [line for line in lines(device) if not open_to_nobody(device, line)]


def speaks_telnet(line):
    allowed = line.find("transport input (.+)")
    return not allowed or "telnet" in allowed[1] or "all" in allowed[1]


@check("open-line", "critical", "Anyone can sign in without a password", attack="T1133")
def open_line(device):
    """`no login` on a virtual line means that nobody is asked for a password. With `aaa new-model`, `none` as the first method means the same.

    **False alarms.** None, unless something in front of the device keeps everybody out.
    """
    for line in reachable(device):
        if line.has("no login") and not device.has("aaa new-model"):
            yield Problem(f"`{line.text}` doesn't ask for a password.", [line, line.find("no login").line], f"{line.text}\n login local")
    for found in device.find_all(r"aaa authentication login \S+ none"):
        yield Problem(
            "The first method for signing in is `none`, so everybody is let in.",
            [found.line],
            "aaa authentication login default group radius local",
        )


@check("telnet", "high", "Passwords for the device cross the network in plain text", stig="ND-001210", attack="T1040")
def telnet(device):
    """Telnet encrypts nothing. Whoever can listen on the way, for example by pretending to be the gateway, reads the password while an administrator types it. IOS allows telnet unless the config says `transport input ssh`.

    **False alarms.** None. A line where nobody can sign in at all is left out.
    """
    lines = [line for line in reachable(device) if speaks_telnet(line)]
    if lines:
        safe = len(lines) < len(reachable(device))
        yield Problem(
            "Telnet is allowed on "
            + " and ".join(f"`{line.text}`" for line in lines)
            + (", although the other lines only take SSH." if safe else "."),
            lines,
            "\n".join(f"{line.text}\n transport input ssh" for line in lines),
            looks_safe=safe,
        )


@check("who-may-sign-in", "high", "Everyone may try to sign in, not only the administrators", stig="ND-000140", attack="T1110")
def who_may_sign_in(device):
    """`access-class` says which addresses may reach the sign-in. Without it, a guest or a hacked computer can try passwords all day. A connection can land on any of the 16 virtual lines, so the list has to be on all of them.

    **False alarms.** If a firewall in front of the device already does this. The script can't see it.

    **It misses** a list that lets in more than the administrators, if there is no plan that says who they are.
    """
    reach = reachable(device)
    without = [line for line in reach if not line.has("access-class ")]
    admins = [host["address"] for host in device.plan.hosts.values() if host["zone"] == "management"] if device.plan else []
    allowed = sent_by(*(f"{address}/24" for address in admins)) if admins else sent_by(*PRIVATE)
    rules = "".join(f"\n permit {network}" for network in new_lists.administrators(device.plan))
    if without:
        protected = len(without) < len(reach)
        yield Problem(
            " and ".join(f"`{line.text}`" for line in without)
            + (" has" if len(without) == 1 else " have")
            + " no `access-class`, "
            + ("and a connection can land there, too." if protected else "so anyone who can reach the device can try passwords."),
            without,
            "\n".join(
                [f"ip access-list standard MANAGEMENT-ONLY{rules}", *(f"{line.text}\n access-class MANAGEMENT-ONLY in" for line in without)]
            ),
            looks_safe=protected,
        )
    for line in reach:
        found = line.find(r"access-class (\S+) in")
        access_list = found and device.lists.get(found[1])
        if access_list and access_list.allowed() - allowed:
            yield Problem(
                f"The list `{access_list.name}` on `{line.text}` also lets in others than the administrators.",
                [found.line, access_list.line],
                f"no ip access-list standard {access_list.name}\nip access-list standard {access_list.name}{rules}",
            )


@check("sign-in-fallback", "high", "When the sign-in server is off, everybody gets in", stig="ND-000490", attack="T1133")
def sign_in_fallback(device):
    """`aaa authentication login default group radius none` asks the server, and if the server doesn't answer, lets everybody in. An attacker only has to keep the server busy. The last method should be `local`, which asks for an account on the device itself.

    **False alarms.** None.
    """
    for found in device.find_all(r"aaa authentication login (\S+) .+ none$"):
        yield Problem(
            "If the server doesn't answer, `none` lets everybody in without a password.",
            [found.line],
            found.line.text.replace(" none", " local"),
            looks_safe=True,
        )


@check("locked-out", "low", "When the sign-in server is off, nobody gets in", stig="ND-000490")
def locked_out(device):
    """Without a second method, not even an administrator can sign in while the server or the way to it is broken, which is just when it's needed.

    **False alarms.** None.
    """
    for found in device.find_all(r"aaa authentication login \S+ group \S+( group \S+)*$"):
        yield Problem("If the server doesn't answer, nobody can sign in.", [found.line], found.line.text + " local")
    if device.has("aaa authentication login .* local") and not device.has("username "):
        yield Problem(
            "The second method is a local account, but there is none.",
            [device.find("aaa authentication login .* local").line],
            "username emergency secret <a long password>",
        )


@check("shared-password", "medium", "Everybody signs in with the same password", attack="T1078")
def shared_password(device):
    """With `password` and `login` on a line there are no names, only one password for all. Nobody can say later who changed something, and when somebody leaves, the password has to change on every device.

    **False alarms.** None.
    """
    if device.has("aaa new-model"):
        return
    shared = [line for line in reachable(device) if line.has("password ") and not line.has("login local|no login")]
    if shared:
        yield Problem(
            "One password for everybody on " + " and ".join(f"`{line.text}`" for line in shared) + ".",
            shared,
            "username <name> secret <a long password>\n" + "\n".join(f"{line.text}\n login local" for line in shared),
        )


@check("no-central-sign-in", "medium", "Accounts are not managed in one place", stig="ND-001370", attack="T1078")
def no_central_sign_in(device):
    """Without a RADIUS or TACACS+ server, each device has its own accounts. When somebody leaves the company, one of them is always forgotten.

    **False alarms.** With two or three devices, a server may not be worth it.
    """
    asks = device.find("aaa authentication login .* group (radius|tacacs)")
    if reachable(device) and not (device.has("aaa new-model") and asks):
        yield Problem(
            "Nobody asks a server who may sign in.", fix="aaa new-model\naaa authentication login default group radius local\n" + SERVER
        )
    servers = device.find_all(r"(radius|tacacs)-server host|(radius|tacacs) server ")
    if asks and not servers:
        yield Problem("The config says that a server decides who may sign in, but not which one.", [asks.line], SERVER, looks_safe=True)
    for server in servers:
        if server[2] and not (server.line.has("address ipv4 ") and (server.line.has("key ") or device.has(f"{server[2]}-server key "))):
            yield Problem(
                f"`{server.line.text}` has no address or no key, so nobody can sign in with it.", [server.line], SERVER, looks_safe=True
            )


@check("console", "medium", "Whoever plugs into the console is signed in", attack="T1200")
def console(device):
    """The console port asks for nothing unless the config says so. That matters most in small offices, where the switch often sits in a room that everyone can enter.

    **False alarms.** If the device is in a locked room, this is less urgent.
    """
    for line in lines(device, "con"):
        if not device.has("aaa new-model") and not line.has("login"):
            yield Problem("`line con 0` doesn't ask for a password.", [line], "line con 0\n login local")


@check("open-enable", "medium", "Everyone who is signed in may change everything", attack="T1548")
def open_enable(device):
    """`enable` opens the mode in which everything can be changed. Without `enable secret`, the console opens it without asking.

    **False alarms.** None.
    """
    if not device.has("enable (secret|password)"):
        yield Problem("There is no `enable secret`.", fix="enable secret <a long password>")


@check("aux", "low", "The extra console port is open", stig="RT-000230", attack="T1200")
def aux(device):
    """Routers have a second console port that was made for modems. Nobody uses it any more, so nobody would notice something plugged into it.

    **False alarms.** If a modem really is connected there, for emergencies.
    """
    for line in lines(device, "aux"):
        if not line.has("no exec|transport input none"):
            yield Problem("`line aux 0` is not switched off.", [line], "line aux 0\n transport input none\n no exec")


@check("idle-session", "medium", "A forgotten session stays open", stig="ND-000720", attack="T1563")
def idle_session(device):
    """An administrator goes to lunch, and the window is still signed in. `exec-timeout 0 0` keeps it open for ever. IOS closes it after 10 minutes if the config says nothing. The military's checklist wants 5.

    **False alarms.** None. The script only reports more than 10 minutes.
    """
    for line in lines(device, "con") + reachable(device):
        found = line.find(r"exec-timeout (\d{1,9})(?: (\d{1,9}))?$")
        minutes = found and int(found[1]) + int(found[2] or 0) / 60
        if found and (minutes == 0 or minutes > 10):
            yield Problem(
                f"A session on `{line.text}` stays open " + ("for ever." if minutes == 0 else f"for {minutes:.0f} minutes."),
                [found.line],
                f"{line.text}\n exec-timeout 5 0",
            )


@check("password-guessing", "medium", "Nothing slows down password guessing", stig="ND-000150", attack="T1110.001")
def password_guessing(device):
    """`login block-for 120 attempts 5 within 60` closes the sign-in for two minutes after five wrong passwords. Without it, a program can try thousands.

    **False alarms.** A sign-in server can also lock an account after some wrong passwords. The script can't see that.
    """
    if reachable(device) and not device.has("login block-for "):
        yield Problem("There is no limit for wrong passwords.", fix="login block-for 120 attempts 5 within 60\nlogin on-failure log")


@check("sign-ins-not-logged", "low", "Nobody sees who tries to sign in", stig="ND-001260", attack="T1110")
def sign_ins_not_logged(device):
    """`login on-failure log` and `login on-success log` write a line for each sign-in. Without them, a thousand wrong passwords in the night leave no trace.

    **False alarms.** The sign-in server may write its own log. The script can't see that.
    """
    missing = [command for command in ("login on-failure log", "login on-success log") if not device.has(command)]
    if reachable(device) and missing:
        yield Problem(
            " and ".join(f"`{command}`" for command in missing) + (" is" if len(missing) == 1 else " are") + " missing.",
            fix="\n".join(missing),
        )


@check("old-ssh", "medium", "The old version of SSH is still allowed", stig="ND-001200", attack="T1557")
def old_ssh(device):
    """Somebody on the way can read and change what goes through SSH version 1. IOS accepts it next to version 2, unless the config says `ip ssh version 2`.

    **False alarms.** Very new versions of IOS no longer know version 1.
    """
    if any(line.find("transport input (ssh|all|telnet ssh)") for line in reachable(device)) and not device.has("ip ssh version 2"):
        yield Problem("SSH version 1 is not switched off.", fix="ip ssh version 2")
