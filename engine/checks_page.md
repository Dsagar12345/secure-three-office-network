# The checks

What each check looks for, why it matters, what can fool it and what it misses. This text comes from the code, so change it there, and then run `python audit.py --explain all > docs/checks.md`.

## How the script works

**It only reads.** It takes the output of `show running-config`, never signs in to a device and never changes one. So it can't see what isn't in the config, such as an old version of IOS or a socket in the lobby.

**It compares devices.** Many mistakes only show in two configs at once: a VPN with another key at each end, one password for all switches, or guests who are locked out by one gateway and let in by the spare one.

**It calculates what an access list really allows.** If only the protocol, the addresses and the ports count, there are 2^104 different packets. Nobody can try them all, and trying a few is guessing. So the script turns each list into a [binary decision diagram](https://en.wikipedia.org/wiki/Binary_decision_diagram), which holds all packets at once. Then it can ask: is there any packet from a guest that gets to the server? If there is, it can show one.

**It asks whether a protection works, not only whether it's there.** A list that isn't on any interface, a rule below another one that has already decided, or DHCP snooping without a VLAN look right in the config, but do nothing. The report marks them with "looks protected, but isn't".

**It doesn't repeat passwords.** It says which password it could read or guess, but not what it is. In the report, passwords in lines from the config are replaced with `********`.

**It says what it hasn't looked at.** That can be a line that it doesn't understand or that has lost the space in front of it, a config that stops in the middle, a file without a hostname, a device that is in the plan but has no config, or IPv6. The report names all of them under the number of problems, because otherwise "0 problems" would mean nothing.

## Who may reach what

[network.toml](../network.toml) says what each VLAN is for, who may start a connection to what, and which cable goes where. For another network, write another one, or use `--plan none`. Without a plan, the script takes a VLAN for guests if it has "guest" or "visitor" in its name, and leaves out the checks that need to know more.

## How bad is it?

| | |
| --- | --- |
| critical | Somebody without an account gets into a device or into the company's network, or everybody can read what goes over the internet |
| high | The same, but it takes one more step, such as a computer inside the office |
| medium | It makes another mistake worse, or it needs a cable in the right place |
| low | Good housekeeping, which helps to notice an attack or to understand it later |

To live with a finding, write it into [exceptions.toml](../exceptions.toml) with a reason, and with a date if it shouldn't be forgotten. It no longer counts then, but the report still shows it.

Under the name of each check are the technique in [MITRE ATT&CK](https://attack.mitre.org) that it stops, and the number of the rule in the checklists of the US military for Cisco devices (DISA STIG, "CISC-..."). If there is none, they don't have it.

## Packet Tracer's own mistakes

Packet Tracer sometimes leaves a line out when it prints or saves a config. Then the script is wrong, too:

- **Lists on the VLANs of a layer-3 switch.** Some versions don't show `ip access-group` there, although the list works. The script then says that a list exists but nothing uses it. Look at `show access-lists` on the device: if the numbers behind the rules grow, the list works.
- **The key for the clock.** A 2960 loses `ntp authentication-key` when a saved file is opened again. Here, the script is right: the time isn't checked any more until somebody types the key again.
