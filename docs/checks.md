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

## Who can sign in to the devices

A device has "lines" where people can sign in: the console port, sometimes an extra port called aux, and 16 virtual lines (vty) for sign-ins over the network.

### open-line

**Anyone can sign in without a password.** Critical, [T1133](https://attack.mitre.org/techniques/T1133/).

`no login` on a virtual line means that nobody is asked for a password. With `aaa new-model`, `none` as the first method means the same.

**False alarms.** None, unless something in front of the device keeps everybody out.

### telnet

**Passwords for the device cross the network in plain text.** High, [T1040](https://attack.mitre.org/techniques/T1040/), CISC-ND-001210.

Telnet encrypts nothing. Whoever can listen on the way, for example by pretending to be the gateway, reads the password while an administrator types it. IOS allows telnet unless the config says `transport input ssh`.

**False alarms.** None. A line where nobody can sign in at all is left out.

### who-may-sign-in

**Everyone may try to sign in, not only the administrators.** High, [T1110](https://attack.mitre.org/techniques/T1110/), CISC-ND-000140.

`access-class` says which addresses may reach the sign-in. Without it, a guest or a hacked computer can try passwords all day. A connection can land on any of the 16 virtual lines, so the list has to be on all of them.

**False alarms.** If a firewall in front of the device already does this. The script can't see it.

**It misses** a list that lets in more than the administrators, if there is no plan that says who they are.

### sign-in-fallback

**When the sign-in server is off, everybody gets in.** High, [T1133](https://attack.mitre.org/techniques/T1133/), CISC-ND-000490.

`aaa authentication login default group radius none` asks the server, and if the server doesn't answer, lets everybody in. An attacker only has to keep the server busy. The last method should be `local`, which asks for an account on the device itself.

**False alarms.** None.

### locked-out

**When the sign-in server is off, nobody gets in.** Low, CISC-ND-000490.

Without a second method, not even an administrator can sign in while the server or the way to it is broken, which is just when it's needed.

**False alarms.** None.

### shared-password

**Everybody signs in with the same password.** Medium, [T1078](https://attack.mitre.org/techniques/T1078/).

With `password` and `login` on a line there are no names, only one password for all. Nobody can say later who changed something, and when somebody leaves, the password has to change on every device.

**False alarms.** None.

### no-central-sign-in

**Accounts are not managed in one place.** Medium, [T1078](https://attack.mitre.org/techniques/T1078/), CISC-ND-001370.

Without a RADIUS or TACACS+ server, each device has its own accounts. When somebody leaves the company, one of them is always forgotten.

**False alarms.** With two or three devices, a server may not be worth it.

### console

**Whoever plugs into the console is signed in.** Medium, [T1200](https://attack.mitre.org/techniques/T1200/).

The console port asks for nothing unless the config says so. That matters most in small offices, where the switch often sits in a room that everyone can enter.

**False alarms.** If the device is in a locked room, this is less urgent.

### open-enable

**Everyone who is signed in may change everything.** Medium, [T1548](https://attack.mitre.org/techniques/T1548/).

`enable` opens the mode in which everything can be changed. Without `enable secret`, the console opens it without asking.

**False alarms.** None.

### aux

**The extra console port is open.** Low, [T1200](https://attack.mitre.org/techniques/T1200/), CISC-RT-000230.

Routers have a second console port that was made for modems. Nobody uses it any more, so nobody would notice something plugged into it.

**False alarms.** If a modem really is connected there, for emergencies.

### idle-session

**A forgotten session stays open.** Medium, [T1563](https://attack.mitre.org/techniques/T1563/), CISC-ND-000720.

An administrator goes to lunch, and the window is still signed in. `exec-timeout 0 0` keeps it open for ever. IOS closes it after 10 minutes if the config says nothing. The military's checklist wants 5.

**False alarms.** None. The script only reports more than 10 minutes.

### password-guessing

**Nothing slows down password guessing.** Medium, [T1110.001](https://attack.mitre.org/techniques/T1110/001/), CISC-ND-000150.

`login block-for 120 attempts 5 within 60` closes the sign-in for two minutes after five wrong passwords. Without it, a program can try thousands.

**False alarms.** A sign-in server can also lock an account after some wrong passwords. The script can't see that.

### sign-ins-not-logged

**Nobody sees who tries to sign in.** Low, [T1110](https://attack.mitre.org/techniques/T1110/), CISC-ND-001260.

`login on-failure log` and `login on-success log` write a line for each sign-in. Without them, a thousand wrong passwords in the night leave no trace.

**False alarms.** The sign-in server may write its own log. The script can't see that.

### old-ssh

**The old version of SSH is still allowed.** Medium, [T1557](https://attack.mitre.org/techniques/T1557/), CISC-ND-001200.

Somebody on the way can read and change what goes through SSH version 1. IOS accepts it next to version 2, unless the config says `ip ssh version 2`.

**False alarms.** Very new versions of IOS no longer know version 1.

## Passwords and keys

IOS can store a password in several ways. Type 0 is the password as it is. Type 7 looks encrypted, but is only a code that anyone can undo. Type 5 is a hash, which has to be guessed, and types 8 and 9 are hashes that are much slower to guess.

### guessable-password

**The password is one that everybody tries first.** Critical, [T1110.001](https://attack.mitre.org/techniques/T1110/001/), CISC-ND-000550.

The script tries [a short list](../engine/common_passwords.txt) of passwords that are in every Cisco course, in every list for guessing, or made from a season and a year. For a hash, it calculates the same hash for each of them.

**False alarms.** None. The password is in the list.

**It misses** every other weak password. A real attacker's list has millions of entries.

### readable-password

**The config shows the password.** High, [T1552.001](https://attack.mitre.org/techniques/T1552/001/), CISC-ND-000620.

Configs end up in backups, in emails and on the screen while somebody watches. `enable password` and `username ... password` keep the password itself, or the type 7 code, which many websites undo in a second. `secret` stores a hash instead.

Keys for RADIUS, the VPN and OSPF are not reported here. The device has to know them, so it can't store only a hash.

**False alarms.** None.

### plain-keys

**Keys can be read over somebody's shoulder.** Low, [T1552.001](https://attack.mitre.org/techniques/T1552/001/), CISC-ND-000620.

`service password-encryption` turns the passwords and keys that are left in plain text into the type 7 code. That stops nobody who has the config, but it helps against a quick look at the screen.

**False alarms.** Packet Tracer shows some keys in plain text even when this is on, so the script only looks at the setting.

### old-hash

**The password is stored as an old kind of hash.** Low, [T1110.002](https://attack.mitre.org/techniques/T1110/002/), CISC-ND-000620.

Type 5 is MD5 with 1,000 rounds. One graphics card tries millions of passwords per second against it. Types 8 and 9 were made to slow that down.

**False alarms.** Old devices, and the routers in Packet Tracer, know nothing better. Then only a long password helps.

### same-password

**One password opens several devices.** Medium, [T1078](https://attack.mitre.org/techniques/T1078/).

Somebody who gets one password then has all the devices. The script compares passwords that it can read or guess, and hashes that are exactly the same.

**False alarms.** None.

**It misses** two hashes of the same password that were made with different salts, which is what real devices do. Packet Tracer always uses the same salt.

## What the devices tell others, and what they write down

Logs with the right time are often the only way to find out later what happened.

### snmp

**Everyone who knows one word can read the device.** High, [T1602.001](https://attack.mitre.org/techniques/T1602/001/), CISC-ND-001130.

In versions 1 and 2c of SNMP, the "community" is a password that crosses the network in plain text. With RO, it shows the whole device: addresses, neighbours, routes. With RW, it can change the config. `public` and `private` are what everybody tries first. Version 3 has names, passwords and encryption.

**False alarms.** Some old monitoring programs know nothing else. Then the community should at least be long and random, with a list of who may use it.

### web-server

**The device has a web page without encryption.** Medium, [T1040](https://attack.mitre.org/techniques/T1040/), CISC-ND-000470.

`ip http server` lets people sign in with a browser, in plain text. Holes in this web page have given attackers whole devices more than once, the last big one in 2023 (CVE-2023-20198).

**False alarms.** None. On many switches it is simply on by default.

### old-services

**Services from the 1980s are on.** Low, [T1498](https://attack.mitre.org/techniques/T1498/), CISC-ND-000470.

Small servers such as `finger`, `echo` and `chargen` are of no use today, except to attackers. The same goes for packets that choose their own way (`ip source-route`).

**False alarms.** None.

### no-banner

**Nothing says that access is restricted.** Low, CISC-ND-000160.

A banner stops nobody. But it can matter in court whether somebody could know that they weren't allowed in. "Welcome" is the wrong word.

**False alarms.** The script looks for words such as "authorized", "restricted" and "prohibited", so it doesn't understand a warning in another language.

### no-logs

**Nobody else has a copy of the logs.** Medium, [T1070](https://attack.mitre.org/techniques/T1070/), CISC-ND-001450.

A device keeps a few pages of logs in its own memory. A restart deletes them, and so does an attacker. A log server keeps a copy.

**False alarms.** None.

### logs-without-time

**The logs don't say when.** Low, CISC-ND-000280.

Without `service timestamps log datetime msec`, a log line carries no date.

**False alarms.** None.

### clock

**The clock may be wrong.** Low, CISC-ND-001030.

After a restart, a device without a battery thinks that it's March 1993. Then the logs of two devices can't be put in order, and certificates look expired.

**False alarms.** None.

### clock-not-checked

**Anyone can set the clock.** Low, [T1565](https://attack.mitre.org/techniques/T1565/), CISC-ND-001150.

Time comes in packets that anyone can send. With a key, the device accepts only its own server. That takes four commands. If one of them is missing, the device accepts either every answer or none.

**False alarms.** Public time servers rarely offer keys. An own server inside is better anyway.

### tells-too-much

**The device introduces itself to strangers.** Low, [T1016](https://attack.mitre.org/techniques/T1016/), CISC-RT-000370.

Once a minute, CDP tells everyone on the cable the name, the model, the version of IOS and the address of the device. That is handy between your own switches. A guest shouldn't know it, and neither should the internet.

**False alarms.** Cisco phones need CDP on their port.

## The ports of the switches

Every network socket in the office ends in a port of a switch, and so does the socket in the meeting room. These checks ask what somebody could do who plugs in a laptop there.

### open-unused-port

**Ports that nobody uses are on.** Medium, [T1200](https://attack.mitre.org/techniques/T1200/), CISC-L2-000210.

A port that is on and connected to nothing waits for whoever plugs in first. Switched off, and in a VLAN that goes nowhere, it's of no use to anyone.

**False alarms.** Without a plan, the script can't see what is plugged in. Then it only reports ports without any settings.

### may-become-trunk

**A computer can turn its port into a trunk.** High, [T1599](https://attack.mitre.org/techniques/T1599/), CISC-L2-000250.

A trunk carries all VLANs. Unless the config says `switchport mode access`, the port negotiates (DTP): if the other end asks for a trunk, it becomes one. A small program on a laptop can ask, and then it's in every VLAN of the company. `switchport access vlan 20` doesn't help, because that only counts while the port isn't a trunk.

**False alarms.** Newer switches no longer negotiate by default.

### trunk-negotiates

**Trunks still negotiate.** Low, [T1599](https://attack.mitre.org/techniques/T1599/), CISC-L2-000200.

A trunk between two of your own switches has nothing to negotiate. `switchport nonegotiate` also stops the switch from telling everyone on the cable which VLAN domain it belongs to.

**False alarms.** If the other end relies on the negotiation. In a network where all trunks are set by hand, none does.

### native-vlan

**Trunks and computers share a VLAN.** Medium, [T1599](https://attack.mitre.org/techniques/T1599/), CISC-L2-000260.

Frames of the "native" VLAN cross a trunk without a label. That is VLAN 1 unless the config says otherwise. A computer in the same VLAN can put two labels on a frame: the first switch takes off the outer one, and the second switch delivers the frame to the VLAN on the inner one. So the native VLAN of the trunks should be one that nothing else uses.

**False alarms.** None.

### trunk-carries-everything

**Trunks carry VLANs that the other end doesn't need.** Medium, [T1599](https://attack.mitre.org/techniques/T1599/), CISC-L2-000230.

A trunk carries every VLAN unless the config lists them. Whoever takes over the switch at the far end is then in all of them, and every broadcast goes everywhere.

**False alarms.** None.

**It misses** a list that is longer than it needs to be.

### trunk-ends-differ

**The two ends of a trunk don't match.** Medium, [T1599](https://attack.mitre.org/techniques/T1599/).

If one end is a trunk and the other one a port for a computer, only one VLAN gets across, and it may come out in another VLAN. The same happens if the native VLAN differs. If one end carries a VLAN and the other doesn't, that VLAN silently stops there. If one end of an EtherChannel is `on` and the other uses LACP, the channel doesn't come up, or makes a loop.

**False alarms.** None. The script needs the plan for this, because it says which ports are connected.

### etherchannel

**Nothing checks the bundled cables.** Low.

With `mode on`, a switch uses the cables as one without asking the other end. If the other end doesn't agree, for example after a repair, frames go in circles or disappear. With LACP (`mode active`), both ends agree first.

**False alarms.** None.

### untrusted-bundle

**Computers behind bundled cables are cut off.** Medium.

DHCP snooping and ARP inspection only accept answers from ports that are trusted. If cables are bundled (EtherChannel), the switch asks whether the bundle is trusted, and not its cables. If only the cables are, the computers behind them get no address. Then somebody switches the whole protection off, because "it breaks the network".

Packet Tracer doesn't have these commands for a bundle. There, leave the cables separate, and spanning tree keeps one of them in reserve.

**False alarms.** If all computers behind the bundle have addresses that were typed in by hand, DHCP snooping doesn't matter to them.

### vlan-1

**The default VLAN is in use.** Medium, [T1599](https://attack.mitre.org/techniques/T1599/), CISC-L2-000220.

Every port of a new switch is in VLAN 1, and so is everything that switches tell each other. Computers don't belong there, and the addresses for managing the switches even less.

**False alarms.** None.

### any-computer

**Any computer can plug in.** Medium, [T1200](https://attack.mitre.org/techniques/T1200/), CISC-L2-000020.

With port security, a port remembers the first computer (`mac-address sticky`) and drops the frames of any other. That also stops the attack that fills the switch's table with invented addresses, after which it sends everything to everyone. An address can be copied, so 802.1X, where the computer has to sign in, is better. The script accepts both.

`switchport port-security` alone switches it on. All other `port-security` commands only set it up, and that's easy to forget.

**False alarms.** Ports for meeting rooms, where a new computer every hour is normal.

### fake-dhcp

**Any computer can hand out addresses.** High, [T1557.003](https://attack.mitre.org/techniques/T1557/003/), CISC-L2-000130.

A computer asks everyone for an address and believes the first answer, which also says where the internet is. An attacker who answers first is on the way of everything that computer sends. With DHCP snooping, the switch accepts such answers only from ports that it trusts.

It needs two commands: `ip dhcp snooping`, and `ip dhcp snooping vlan` with the VLANs. With only one of them it does nothing. And a trusted port isn't checked at all.

**False alarms.** In a VLAN where all addresses are typed in by hand, there is nobody to fool.

### fake-address

**Any computer can pretend to be the gateway.** Medium, [T1557.002](https://attack.mitre.org/techniques/T1557/002/), CISC-L2-000150.

Computers ask on the network which hardware address belongs to the gateway, and believe any answer (ARP). So an attacker can say "that's me", and gets everything. Dynamic ARP inspection compares each answer with the list of addresses that DHCP snooping has seen, so it needs snooping to be on.

**False alarms.** Computers whose address was typed in by hand aren't in that list. They need `arp access-list`, which Packet Tracer doesn't have.

### fake-switch

**Any computer can act as a switch.** Medium, [T1557](https://attack.mitre.org/techniques/T1557/), CISC-L2-000100.

Switches agree among themselves which cables to use (spanning tree). If a computer joins in and claims to be the best switch, traffic takes its way. And if somebody plugs both ends of a cable into the wall, the network stops. BPDU guard switches a port off as soon as something there talks like a switch.

`spanning-tree portfast bpduguard default` only counts for ports that have `portfast`. And `bpdufilter` is the opposite of a protection: the port ignores what the other end says, so it can't even notice a loop.

**False alarms.** None.

### flood

**One computer can flood the network.** Low, [T1498](https://attack.mitre.org/techniques/T1498/), CISC-L2-000160.

Broadcasts go to everyone in the VLAN. A broken network card or a worm can send so many that nothing else gets through. `storm-control` puts a limit on it. A computer can also ask for one address after the other until there are none left, unless the port has `ip dhcp snooping limit rate`.

**False alarms.** None.

### spanning-tree-root

**The wrong switch is in the middle.** Medium, [T1557](https://attack.mitre.org/techniques/T1557/).

All traffic of a VLAN goes through one switch, the root of its spanning tree. If nobody has chosen one, the switch with the lowest hardware address wins, which is usually the oldest. It should be the one next to the router.

**False alarms.** None. The script needs the plan for this, because it says where the router is.

### may-become-root

**Any switch behind this one could take over.** Low, [T1557](https://attack.mitre.org/techniques/T1557/), CISC-L2-000090.

`spanning-tree guard root` closes a port when the switch behind it claims to be the root. It belongs on the ports of the root that lead to other switches.

**False alarms.** Not on the cables between two core switches, where the other one should take over if the first one fails. The script leaves those out.

### old-spanning-tree

**After a broken cable, the network stops for half a minute.** Low, CISC-L2-000180.

The old spanning tree waits 30 to 50 seconds before it uses another cable. `rapid-pvst` needs about one.

**False alarms.** None.

### loop-guard

**A half-broken cable can make a loop.** Low, CISC-L2-000110.

If a cable still works in one direction only, a switch no longer hears the other one, thinks it's gone, and opens its spare cable. Then frames go in circles. With `spanning-tree loopguard default`, the port stays closed instead.

**False alarms.** None.

### vtp

**Another switch can delete all VLANs.** Medium, [T1565](https://attack.mitre.org/techniques/T1565/), CISC-L2-000030.

With VTP, switches copy the list of VLANs from each other, and the highest version number wins. An old switch from the shelf can have a higher number, and then all VLANs of the company are gone. In `transparent` mode, a switch keeps its own list.

**False alarms.** If the network uses VTP version 3, which has a password and one switch in charge. The running config doesn't show that.

## Who can reach what

An access list is only worth what it really lets through. These checks calculate that for all possible packets, instead of looking for certain words in the config.

### guests-get-in

**Guests can reach the company.** Critical, [T1021](https://attack.mitre.org/techniques/T1021/), CISC-RT-000010.

The guests' network is for people whom nobody knows, on computers that nobody checks. They should get the internet and nothing else. The script takes everything that a computer in the guests' network could send, removes what the list on its gateway drops, and looks at what is left.

**False alarms.** If another device on the way drops it. The script only looks at one device at a time. Also see [Packet Tracer's own mistakes](#packet-tracers-own-mistakes).

**It needs** the plan, or a VLAN or port with "guest" in its name.

### more-than-planned

**Computers can reach more than the plan allows.** High, [T1021](https://attack.mitre.org/techniques/T1021/), CISC-RT-000010.

One click on a bad attachment, and an attacker sits on somebody's computer. What they can do next depends on what that computer can reach. The plan (`network.toml`) says who may reach what, and this check reports everything beyond that.

**False alarms.** If the plan is wrong or old. Then change the plan, and the tests will use the new one, too.

**It needs** the plan.

### internet-gets-in

**The internet can start connections to the inside.** Critical, [T1133](https://attack.mitre.org/techniques/T1133/), CISC-RT-000240.

A new address on the internet is found and tried by programs within minutes. The list on that interface should let in the VPN and the answers to what somebody inside has asked for, and nothing else.

**False alarms.** If a firewall in front of the router does this. Services that the router passes on to a server (`ip nat inside source static`) are left out.

**It misses** a VPN that is open to everyone, and packets that only pretend to be answers. A list can't remember who has asked.

### fake-source

**Packets may lie about where they come from.** Medium, [T1498.002](https://attack.mitre.org/techniques/T1498/002/), CISC-RT-000270.

A packet from the internet can't really come from 10.1.99.50, and a guest's computer has no business sending as somebody else. Without a rule against it, such packets get past lists that trust an address. It is also how many attacks on others hide where they start.

**False alarms.** Where the provider really uses private addresses.

### second-gateway

**The spare gateway has other rules than the first.** High, [T1021](https://attack.mitre.org/techniques/T1021/), CISC-RT-000010.

Two switches share the job of the gateway (HSRP), and if one fails, the other takes over within seconds. If somebody has changed the list on only one of them, the network suddenly lets through what it shouldn't, on a day when everyone is busy with something else. The script compares what the two lists allow, so they may be written differently.

**False alarms.** None.

### missing-list

**A list is used, but doesn't exist or is empty.** Critical, [T1021](https://attack.mitre.org/techniques/T1021/), CISC-RT-000010.

If an interface or a line uses a list that nobody has written, IOS doesn't complain. It lets everything through. A list without a single rule does the same. Usually the name has a typing error, or the list was deleted to write it again.

**False alarms.** None.

### unused-list

**A list exists, but nothing uses it.** Low, CISC-RT-000010.

Somebody wrote it for a reason. Either it's left over, or the line that switches it on is missing.

**False alarms.** Lists that are only there for a while, such as for debugging. Also see [Packet Tracer's own mistakes](#packet-tracers-own-mistakes).

### dead-rule

**A rule never does anything.** Medium, [T1021](https://attack.mitre.org/techniques/T1021/), CISC-RT-000010.

IOS reads a list from the top and stops at the first rule that fits. If the rules above already decide about everything that a rule fits, it never gets its turn. So a `deny` under a `permit ip any any` protects nobody. The script finds this also when it takes several rules together to cover the last one.

**False alarms.** None. Rules that would decide the same as the ones above are left out, because they do no harm.

## How the routers find their way

Whoever can change the routes decides which way every packet takes.

### fake-router

**Any computer can change the routes.** High, [T1557](https://attack.mitre.org/techniques/T1557/), CISC-RT-000050.

Routers tell each other the way. If a laptop joins in, it can say that the way to the server leads through the laptop. So routers should only talk to each other where there are other routers (`passive-interface` for all the rest), and sign what they say with a key.

It takes two commands on the interface: one with the key, and `ip ospf authentication message-digest`, which switches it on. With only the key, OSPF works as before, without checking anything.

**False alarms.** None. Tunnels are left out, because IPsec already signs everything in them. If a tunnel isn't encrypted, `tunnel-in-the-clear` says so.

### proxy-arp

**The router answers for addresses that aren't there.** Low, [T1557.002](https://attack.mitre.org/techniques/T1557/002/), CISC-RT-000380.

With proxy ARP, a router says "that's me" when a computer looks for an address in another network. It is on by default, hides wrong settings on computers, and makes the network easier to explore.

**False alarms.** Very old computers that don't know what a gateway is.

## The VPN between the offices

Two routers first agree on a key (IKE, `crypto isakmp`), and then encrypt what they send each other (IPsec, `crypto ipsec`). Here, a GRE tunnel runs inside, because plain IPsec can't carry OSPF.

### tunnel-in-the-clear

**A tunnel between offices isn't encrypted.** Critical, [T1040](https://attack.mitre.org/techniques/T1040/).

GRE only packs packets into other packets. It encrypts nothing, so everyone on the way can read along. A tunnel is protected if it has `tunnel protection ipsec`, or if a crypto map on the way out covers its packets. The script checks that for each tunnel, because a VPN that works for one office doesn't say anything about the next.

**False alarms.** If something inside the tunnel is encrypted anyway, or if the cable between the offices is your own.

### vpn-weak-encryption

**The VPN uses encryption that can be broken.** High, [T1040](https://attack.mitre.org/techniques/T1040/).

DES and 3DES are too weak for today, MD5 is broken, and groups 1 and 2 are so small that a state can calculate the key. If the config doesn't say anything, IOS takes DES and group 1, so the script also reports what isn't written down.

**False alarms.** None.

### vpn-old-encryption

**The VPN uses encryption that is getting old.** Low, [T1040](https://attack.mitre.org/techniques/T1040/).

Nobody has shown how to break SHA-1 in a VPN, or group 5. But both are no longer recommended, and a recording of today can be broken in ten years.

**False alarms.** Packet Tracer knows nothing better. A real router should use SHA-256 and group 14 or higher.

### vpn-key

**The key of the VPN fits every door.** High, [T1133](https://attack.mitre.org/techniques/T1133/).

The two ends of a VPN prove who they are with a key that both know. With the address `0.0.0.0`, the router accepts that key from everyone on the internet. And if all offices share one key, a router stolen from the smallest office opens the way to all the others.

**False alarms.** Offices without a fixed address need `0.0.0.0`. Then use certificates instead of a key.

### vpn-no-pfs

**One stolen key opens old recordings.** Medium, [T1040](https://attack.mitre.org/techniques/T1040/).

With `set pfs`, the routers calculate a new, independent key every hour. Without it, all of them come from the first one, so whoever gets that can read everything that they have recorded.

**False alarms.** None.

### vpn-ends-differ

**The two ends of the VPN don't match.** High.

Both routers need the same encryption, the same key and each other's address. If something differs, the tunnel doesn't come up, and the only sign is a line in the log. Or it takes a weaker offer that somebody has left there.

**False alarms.** None. If the config of the other end isn't in the folder, there is nothing to compare.

### leak

**When the VPN is down, its traffic goes to the internet.** Medium, [T1040](https://attack.mitre.org/techniques/T1040/).

If a tunnel breaks, the route to the other office disappears. The router then takes the only one that is left, the default route, and sends the packets out to the internet, not encrypted. `ip route 10.0.0.0 255.0.0.0 Null0 250` throws them away instead. The 250 at the end means that it only counts while there is nothing better.

**False alarms.** None.
