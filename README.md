# Secure three-office network

[![Tests](https://github.com/Dsagar12345/secure-three-office-network/actions/workflows/tests.yml/badge.svg)](https://github.com/Dsagar12345/secure-three-office-network/actions/workflows/tests.yml)

A company network for three offices in Cisco Packet Tracer, and a Python script that finds weak settings in its routers and switches. The network comes in two versions: set up in a hurry, with the mistakes that real networks have, and secured. The script reads the configs, compares the devices with each other, and writes the commands that repair what it finds.

[![The report about the weak network: 306 problems on 11 devices, a map of the three offices, and one VPN tunnel that is not encrypted](docs/report.png)](https://dsagar12345.github.io/secure-three-office-network/)

[Open the report](https://dsagar12345.github.io/secure-three-office-network/) to click through both versions.

## The network

Delhi, Mumbai and Bengaluru have 11 routers and switches together. Three tunnels through the internet connect them. The plan in [network.toml](network.toml) says who may start a connection to whom:

| Who | What they can reach |
| --- | --- |
| Staff | Staff in all offices, the intranet and the internet |
| Guests | The internet, and nothing of ours |
| The server | Nothing. It only answers. |
| Administrators | Everything except the computers of guests. Nobody else reaches the sign-in of a router or switch. |
| The internet | Nothing |

![The network in Cisco Packet Tracer: three routers, eight switches and the provider, and the computers of staff, guests and the administrator](docs/packet-tracer.png)

This is [three-offices.pkt](packet-tracer/three-offices.pkt), 25 seconds after opening it. The orange dots at the computers turn green a little later. The ones between the switches stay, because those cables wait in reserve.

Delhi has two core switches, and two cables from each switch to the next. If one of them breaks, everybody can go on working. [docs/design.md](docs/design.md) shows the addresses, which attack each setting stops, and what happens when something breaks.

## Results

<!-- results -->
| | Set up in a hurry | Secured |
| --- | ---: | ---: |
| Problems that the script finds | 306 | 0 |
| Critical ones | 23 | 0 |
| Protections that are there, but do nothing | 35 | 0 |
| Tunnels that are encrypted | 2 of 3 | 3 of 3 |
| Connections that should work, and do | 41 of 41 | 41 of 41 |
| Connections that shouldn't work, but do | 116 of 150 | 0 of 150 |
<!-- end results -->

The last two rows don't come from the script, but from [Batfish](https://batfish.org), an independent program that works out from the configs where a packet can go. The secured network has 16 more findings that it has to live with, mostly because Packet Tracer doesn't know something better. Each has a reason in [exceptions.toml](exceptions.toml).

For every problem, the report explains the danger, shows the line, and writes the repair:

![Guests in Bengaluru can reach the company, because their access list is on the way out. Below are the commands that repair it](docs/repair.png)

Some repairs have a gap, such as `<key>`, for something that only a person can choose. A test fills these in and types all 312 repairs into the weak network. Afterwards, 16 of its 306 problems are left, because they need a decision, such as a new password for each device. And Batfish finds that the network does exactly what the secured one does.

## What I found

- **Half a protection looks like a whole one.** 35 problems in the weak network are settings that somebody typed in, but that do nothing. Guests have an access list, but it is on the way out instead of in. The list for the internet has a typo in its name, so the router lets everything through. DHCP snooping is on, but for no VLAN. Whoever only looks whether the setting is there finds it, and moves on.
- **The spare can hide a hole.** In Delhi, two switches share the job of the gateway, and only the first one has a list for guests. As long as it works, nobody notices. When it fails, guests reach the server.
- **A VPN that works isn't always encrypted.** In the weak network, Mumbai and Bengaluru reach each other without any trouble. But nobody has added that tunnel to the encryption, so everything in it crosses the internet in plain text. Then the same happened to me. In the first run in Packet Tracer, the routers refused the license for encryption, and all three offices still reached each other. Every ping between them looked fine. The script found it in the configs that the routers had saved.
- **A protection can lock out the wrong people.** In the same run, guests in two offices got no address. Their switch only lets addresses in through cables that it trusts, but two cables were bundled, and Packet Tracer can't trust a bundle. Neither the script nor Batfish had warned me. Now the script has a check for it.
- **"Blocked" can also mean that nobody is there.** The run also pinged an address in Delhi that no computer had. A test that expects no answer is always happy with that. Now it asks each computer for its real address first.
- **A repair can break something else.** Trunks shouldn't use VLAN 1, so the script changes that. An earlier version changed only the switch and not the router at the other end, and nobody could manage the switches of two offices any more. Each repair was right when tested alone. It only showed when a test typed in all of them.
- **An audit only sees what it looks at.** The script reads routers and switches. So nobody noticed that the server in Delhi also had FTP, TFTP and mail switched on, and that FTP let in whoever types `cisco` twice. In Packet Tracer, every new server comes like that. Only administrators could reach it, but nobody needed it. Now it's off.
- **The auditor needs an audit, too.** A line as common as `username admin password admin` stopped the script. If two switches were both called "Switch", it only checked one of them, and said nothing. And it believed that an access list without any rules blocks everything, although IOS then lets everything through. This came out when I read my own code like an attacker, and damaged configs at random, thousands of times. Now the tests damage some after every change, and the report says what it has left out.
- **Weak passwords are normal in labs.** The script also ran on the configs of 533 devices from 23 public Packet Tracer projects. 217 of them have a password, and on 113 of these, it guessed one.

## How do I know that it's right?

- **In the real program.** On 26 December 2026, the script built the secured network in Packet Tracer 9.2 from nothing. All 102 pings did what the plan says, and all 3 tunnels were encrypted. The script and Batfish also looked at the configs that the 11 devices had saved, and found no open problem.
- **The access lists.** The script calculates what a list allows, for all packets at once. On 1,000 random lists with 7,718 rules, it gives the same 300,000 answers as Batfish, and finds the same 1,533 rules that never do anything.
- **The whole network.** The script names every one of the 116 forbidden connections that Batfish finds.
- **What it would miss.** The tests delete each of the 515 lines that protect the secured network, one at a time. They also empty whole access lists and ports. The script notices every time.
- **False alarms.** Of its almost 7,000 findings in the public projects, 100 were picked at random and compared with the config. 99 were right. The wrong one comes from Packet Tracer, which [leaves out a line](docs/checks.md#packet-tracers-own-mistakes) when it prints the config of a layer-3 switch.

## Run it

You need [Python](https://www.python.org/downloads/) 3.11 or newer, and nothing else for the script. In Command Prompt:

```
git clone https://github.com/Dsagar12345/secure-three-office-network
cd secure-three-office-network
python audit.py configs/before configs/after --html report.html
```

Then open `report.html`.

**Your own network.** Save what `show running-config` prints on each device as a text file, all in one folder, and run `python audit.py that-folder --plan none --html report.html`. The script never signs in to a device and sends nothing anywhere.

**The network in Packet Tracer.** Open [three-offices.pkt](packet-tracer/three-offices.pkt) with version 9.2 to look around. To build it yourself, `python packet-tracer/make_script.py after` makes a script that adds all devices, types in the configs, tests the network with 102 pings, and looks whether the tunnels encrypt. [docs/packet-tracer.md](docs/packet-tracer.md) shows each step.

**The tests.** Without Batfish, the tests that need it are skipped.

```
pip install -r tests/requirements.txt
docker run -d -p 9996:9996 batfish/batfish
python -m pytest
```

On GitHub, they run after every change. If a change opens a hole in the secured network, GitHub shows the finding next to the line.

### If something goes wrong

- **"No module named tomllib".** Python is older than 3.11. `python --version` shows which one you have.
- **It didn't understand some lines.** They have probably lost the spaces in front of them, for example in an email. Or somebody has typed them, such as `int gi0/1`. Save again what `show running-config` prints.
- **The config stops without "end".** Then the copy isn't complete. Type `terminal length 0` first, so that the device prints everything at once.
- **It says that something is missing, but the device has it.** In Packet Tracer, see [its own mistakes](docs/checks.md#packet-tracers-own-mistakes).

## What is in the repo

| | |
| --- | --- |
| [audit.py](audit.py) | The script |
| [checks](checks) | Its 64 checks. [docs/checks.md](docs/checks.md) explains each one, and says what can fool it. |
| [engine](engine) | Reads the configs, calculates the access lists and makes the report |
| [network.toml](network.toml) | The plan: who may reach what, and which cable goes where |
| [configs](configs) | The configs of both versions |
| [packet-tracer](packet-tracer) | The finished network, and the script that builds it in Packet Tracer |
| [tests](tests) | What has to work, and what mustn't |

## Limits

- The script knows Cisco IOS, as on the routers and switches here. It doesn't know Nexus, ASA firewalls or other brands.
- It only sees the config. An old version of IOS with a known hole looks fine to it.
- It only looks at IPv4. If a device also uses IPv6, the report says so.
- It looks at the lists of one device at a time. If another device on the way drops something, it still reports it.
- Packet Tracer doesn't know newer encryption, so the VPN uses SHA-1 and Diffie-Hellman group 5. [What real devices should use instead](docs/design.md#what-i-would-do-on-real-devices)
- Each office has one router and one line to the internet. If one of them breaks, that office is cut off.
