"""Finds the passwords and keys in a config, and what can be done with them."""

import functools
import hashlib
import pathlib
import re
from typing import NamedTuple

# Type 7 is a code and not encryption: every character is mixed with one from this fixed text.
CODE = b"dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87"
COMMON = (pathlib.Path(__file__).parent / "common_passwords.txt").read_text(encoding="utf-8").split()

SECRETS = [
    ("enable", r"enable (?:password|secret)(?: level \d+)? (.+)"),
    ("account", r"username (?P<who>\S+)(?: privilege \d+)? (?:password|secret) (.+)"),
    ("line", r"password (.+)"),
    ("RADIUS", r"(?:radius|tacacs)-server .*?key (.+)"),
    ("RADIUS", r"key (.+)"),
    ("VPN", r"crypto isakmp key (?:(?P<form>\d) )?(\S+) address"),
    ("OSPF", r"ip ospf message-digest-key \d+ md5 (.+)"),
    ("OSPF", r"ip ospf authentication-key (.+)"),
    ("clock", r"ntp authentication-key \d+ md5 (\S+)"),
]


class Secret(NamedTuple):
    kind: str  # what it opens: "enable", "account", "line", "RADIUS", "VPN", "OSPF" or "clock"
    who: str  # the name of the account, if it is one
    form: str  # "clear", "code" for type 7, "MD5" for type 5, or "strong"
    value: str
    line: object

    @property
    def opens_device(self):
        return self.kind in ("enable", "account", "line")

    @property
    def text(self):
        """The password itself, if it can be read."""
        if self.form == "clear":
            return self.value
        return decode(self.value) if self.form == "code" else None

    @property
    def name(self):
        return {"enable": "the enable password", "account": f"the password of `{self.who}`", "line": "the password of the line"}.get(
            self.kind, f"the {self.kind} key"
        )


def read_secrets(device):
    secrets = []
    for line in device.lines:
        for one in (line, *line.lines):
            for kind, pattern in SECRETS:
                inside = one is not line
                if (
                    inside != (kind in ("line", "OSPF") or pattern.startswith("key"))
                    or pattern.startswith("key")
                    and not line.text.startswith("radius server")
                ):
                    continue
                if match := re.match(pattern, one.text):
                    words = [word for word in match.groups() if word and word != match.groupdict().get("who")]
                    words = " ".join(words).split()
                    form = words.pop(0) if len(words) > 1 and words[0].isdigit() else "0"
                    if words[0].startswith("<"):  # a placeholder in a file that has no real passwords
                        continue
                    form = {"0": "clear", "7": "code", "5": "MD5"}.get(form, "strong")
                    secrets.append(Secret(kind, match.groupdict().get("who") or "", form, words[0], one))
    return secrets


def decode(code):
    """'0822455D0A16' -> 'cisco'"""
    start, hidden = int(code[:2]), bytes.fromhex(code[2:])
    return bytes(byte ^ CODE[(start + n) % len(CODE)] for n, byte in enumerate(hidden)).decode("latin-1")


@functools.cache
def guess(secret, names=()):
    """Is it one of the passwords that everybody tries first? Returns it, or None."""
    if secret.text is not None:
        easy = {password.lower() for password in COMMON} | {name.lower() for name in names}
        return secret.text if secret.text.lower() in easy else None
    if secret.form == "MD5":
        _, _, salt, _ = secret.value.split("$")
        return next((password for password in (*COMMON, *names) if md5_crypt(password, salt) == secret.value), None)
    return None


@functools.cache
def md5_crypt(password, salt):
    """What "enable secret" stores (type 5). The 1,000 rounds are there to make guessing slower."""
    password, salt = password.encode(), salt.encode()
    other = hashlib.md5(password + salt + password).digest()
    start = password + b"$1$" + salt + (other * (len(password) // 16 + 1))[: len(password)]
    bits = len(password)
    while bits:
        start += b"\0" if bits & 1 else password[:1]
        bits >>= 1
    digest = hashlib.md5(start).digest()
    for n in range(1000):
        step = (password if n % 2 else digest) + (salt if n % 3 else b"") + (password if n % 7 else b"") + (digest if n % 2 else password)
        digest = hashlib.md5(step).digest()
    letters = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    result = ""
    for a, b, c in ((0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)):
        number = digest[a] << 16 | digest[b] << 8 | digest[c]
        for _ in range(4):
            result += letters[number & 63]
            number >>= 6
    number = digest[11]
    return f"$1${salt.decode()}${result}{letters[number & 63]}{letters[number >> 6]}"


def hide(text):
    """A line of a config without the passwords and keys in it, so that a report can be shown to others."""
    if re.match("ntp (server|peer) ", text):  # that one only has the number of a key
        return text
    words = r"(?:password|secret)(?: level \d+)?(?: \d)?|\bkey(?: \d)?|md5|authentication-key(?: \d)?|community"
    return re.sub(
        rf"({words}) (?!address|\d+ md5|md5|chain|generate)(\S+)",
        lambda found: found[0] if found[2].startswith("<") else f"{found[1]} ********",
        text,
    )
