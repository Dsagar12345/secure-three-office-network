"""Passwords and keys.

IOS can store a password in several ways. Type 0 is the password as it is. Type 7 looks encrypted,
but is only a code that anyone can undo. Type 5 is a hash, which has to be guessed, and types 8
and 9 are hashes that are much slower to guess.
"""

from checks import Problem, check, listed, sentence
from engine.passwords import guess, read_secrets


@check("guessable-password", "critical", "The password is one that everybody tries first", stig="ND-000550", attack="T1110.001")
def guessable_password(device):
    """The script tries [a short list](../engine/common_passwords.txt) of passwords that are in every Cisco course, in every list for guessing, or made from a season and a year. For a hash, it calculates the same hash for each of them.

    **False alarms.** None. The password is in the list.

    **It misses** every other weak password. A real attacker's list has millions of entries.
    """
    names = tuple(device.network.devices)
    found = [secret for secret in read_secrets(device) if guess(secret, names)]
    if found:
        yield Problem(
            sentence(f"{listed(dict.fromkeys(secret.name for secret in found))} can be guessed in a second."),
            [secret.line for secret in found],
            '! Use long random ones, for example from: python -c "import secrets; print(secrets.token_urlsafe(16))"',
        )


@check("readable-password", "high", "The config shows the password", stig="ND-000620", attack="T1552.001")
def readable_password(device):
    """Configs end up in backups, in emails and on the screen while somebody watches. `enable password` and `username ... password` keep the password itself, or the type 7 code, which many websites undo in a second. `secret` stores a hash instead.

    Keys for RADIUS, the VPN and OSPF are not reported here. The device has to know them, so it can't store only a hash.

    **False alarms.** None.
    """
    found = [
        secret
        for secret in read_secrets(device)
        if secret.kind in ("enable", "account") and secret.form in ("clear", "code") and "password" in secret.line.text
    ]
    if found:
        coded = all(secret.form == "code" for secret in found)
        yield Problem(
            sentence(listed(secret.name for secret in found))
            + (" is" if len(found) == 1 else " are")
            + " in the config, "
            + ("in a code that anyone can undo." if coded else "for everyone to read."),
            [secret.line for secret in found],
            "\n".join(
                "no enable password\nenable secret <a long password>"
                if secret.kind == "enable"
                else f"no username {secret.who}\nusername {secret.who} secret <a long password>"
                for secret in found
            ),
            looks_safe=coded,
        )


@check("plain-keys", "low", "Keys can be read over somebody's shoulder", stig="ND-000620", attack="T1552.001")
def plain_keys(device):
    """`service password-encryption` turns the passwords and keys that are left in plain text into the type 7 code. That stops nobody who has the config, but it helps against a quick look at the screen.

    **False alarms.** Packet Tracer shows some keys in plain text even when this is on, so the script only looks at the setting.
    """
    if not device.has("service password-encryption"):
        yield Problem("`service password-encryption` is off.", fix="service password-encryption")


@check("old-hash", "low", "The password is stored as an old kind of hash", stig="ND-000620", attack="T1110.002")
def old_hash(device):
    """Type 5 is MD5 with 1,000 rounds. One graphics card tries millions of passwords per second against it. Types 8 and 9 were made to slow that down.

    **False alarms.** Old devices, and the routers in Packet Tracer, know nothing better. Then only a long password helps.
    """
    found = [secret for secret in read_secrets(device) if secret.form == "MD5"]
    if found:
        yield Problem(
            sentence(listed(secret.name for secret in found)) + (" is" if len(found) == 1 else " are") + " stored as MD5 (type 5).",
            [secret.line for secret in found],
            "enable algorithm-type scrypt secret <a long password>",
        )


@check("same-password", "medium", "One password opens several devices", attack="T1078", whole_network=True)
def same_password(network):
    """Somebody who gets one password then has all the devices. The script compares passwords that it can read or guess, and hashes that are exactly the same.

    **False alarms.** None.

    **It misses** two hashes of the same password that were made with different salts, which is what real devices do. Packet Tracer always uses the same salt.
    """
    where = {}
    for device in network.devices.values():
        for secret in read_secrets(device):
            if secret.opens_device:
                where.setdefault(guess(secret, tuple(network.devices)) or secret.text or secret.value, {}).setdefault(
                    device.name, []
                ).append(secret)
    for devices in where.values():
        if len(devices) > 1:
            for name, secrets in devices.items():
                names = list(dict.fromkeys(secret.name for secret in secrets))
                yield (
                    network.devices[name],
                    Problem(
                        sentence(
                            f"{listed(names)} also open{'s' if len(names) == 1 else ''} {listed(other for other in devices if other != name)}."
                        ),
                        [secret.line for secret in secrets],
                        "! Give every device its own password.",
                    ),
                )
