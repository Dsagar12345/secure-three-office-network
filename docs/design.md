# How the network is built

The configs are in [configs/after](../configs/after), with a comment above everything that isn't obvious. This page says why they look the way they do.

## Addresses

| | Delhi | Mumbai | Bengaluru |
| --- | --- | --- | --- |
| Router (2911) | DEL-R1 | MUM-R1 | BLR-R1 |
| Core switches (3650) | DEL-CORE1, DEL-CORE2 | | |
| Switches for computers (2960) | DEL-SW1, DEL-SW2 | MUM-SW1, MUM-SW2 | BLR-SW1, BLR-SW2 |
| Staff, VLAN 10 | 10.1.10.0/24 | 10.2.10.0/24 | 10.3.10.0/24 |
| Guests, VLAN 20 | 10.1.20.0/24 | 10.2.20.0/24 | 10.3.20.0/24 |
| Servers, VLAN 30 | 10.1.30.0/24 | | |
| Switches and administrators, VLAN 99 | 10.1.99.0/24 | 10.2.99.0/24 | 10.3.99.0/24 |
| Address on the internet | 203.0.113.2 | 203.0.113.6 | 203.0.113.10 |

The second number says which office it is, and the third one what the network is for. So "guests may not go to 10.0.0.0/8" is one short rule, and it already covers an office that opens next year.

## What stops what

| What somebody could try | What stops it |
| --- | --- |
| Read what goes from office to office | Three tunnels, encrypted with AES-256. Each pair of offices has a key of its own. If a tunnel breaks, its traffic is thrown away instead of going out in plain text. |
| Look around as a guest | The first gateway only lets guests to the internet, and not to any address of ours. |
| Take over the server | Staff only reach its web page and DNS. Services that nobody uses are off, such as FTP. |
| Go on from the server | It may only answer. It can't start a connection to anything. |
| Plug a laptop into a free socket | Ports that nobody uses are off, and in a VLAN that leads nowhere. |
| Unplug a computer and take its place | The port remembers the first computer and drops everything from another one (port security). |
| Hand out wrong addresses | Only the cable to the router may do that (DHCP snooping). |
| Pretend to be the gateway | The switch compares every answer with the addresses that were really handed out (ARP inspection). |
| Pretend to be a switch | The port switches itself off (BPDU guard), and never turns into a trunk. |
| Jump into another VLAN with two labels on one frame | The trunks use VLAN 998 for frames without a label, and nothing else is in it. |
| Guess an administrator's password | Only the administrators' network reaches the sign-in, and only with SSH. After five wrong passwords, the routers and core switches close it for two minutes. |
| Use the account of somebody who has left | Accounts are on the server (RADIUS), so one place is enough to delete them. Each device also has an account for emergencies, which only works while the server doesn't answer. |
| Change the routes | Routers only talk to routers, and sign what they say (OSPF with a key). |
| Delete the traces | Every device sends its logs to the server right away. The time in them is signed, too. |

## When something breaks

| What breaks | What happens |
| --- | --- |
| One of the core switches in Delhi | The other one takes over as the gateway (HSRP) and finds the other offices by itself (OSPF). |
| A cable between two switches, or from Delhi's router to a core | There is a second one. |
| A tunnel | The traffic takes the way through the third office. |
| The server | Administrators use the account for emergencies. |
| A router, a cable to the internet, the one cable between a branch's router and its switch, or a switch for computers | What hangs on it is cut off. There is no spare. |

[The tests](../tests/test_network.py) switch off each device, each cable and each tunnel, one at a time, and check that everything with a spare goes on.

## Some decisions

- **Why GRE inside IPsec?** The kind of IPsec that Packet Tracer knows can't carry OSPF. Somebody would have to type all routes by hand, and nothing would find another way when a tunnel breaks. So a GRE tunnel carries everything, and IPsec encrypts the tunnel.
- **Why are the lists at the first gateway?** What isn't allowed is dropped before it has crossed anything. And each list only has to know one group of people.
- **Why are the routers' public addresses in the lists?** The same router has an address inside and one outside. A rule that only blocks the inside address leaves the other door open.
- **Why does Mumbai's list have one more rule for DHCP?** After half of the time, a computer asks for its address again, but now directly at the router. In Mumbai and Bengaluru, the router is also the gateway, so the list lets that through. In Delhi, the router is behind the core switches, and the list drops it. A little later, the computer asks everyone instead, and that works.
- **Why aren't the two cables between Mumbai's switches bundled?** They were. But a switch with DHCP snooping only lets addresses in through ports that it trusts, and Packet Tracer can't trust a bundle. So in the first real run, guests in Mumbai and Bengaluru got no address. Now one cable carries everything, and spanning tree keeps the other one in reserve. The core switches in Delhi don't check addresses, so their cables are still bundled.
- **Why does the clock have a key?** With a wrong clock, the logs of two devices can't be compared. Without a key, anyone could set it.

## What I would do on real devices

Packet Tracer doesn't know everything that real ones do.

| Here | On real devices |
| --- | --- |
| VPN with SHA-1 and Diffie-Hellman group 5 | IKEv2 with SHA-256 and group 19 or higher |
| Passwords stored as MD5 | `enable algorithm-type scrypt secret`, and the same for the accounts |
| Port security, which believes an address that can be copied | 802.1X, where each computer has to sign in |
| Two separate cables between the switches of a branch, and one of them only waits | Both bundled with LACP, and `ip dhcp snooping trust` on the bundle |
| OSPF and the clock signed with MD5 | SHA-256 |
| Lists that can't remember who has asked, so they let in everything that looks like an answer | A firewall that remembers it |
| Only IPv4 | Computers also speak IPv6, even if nobody has set it up. So a laptop could offer itself as the IPv6 router. `ipv6 nd raguard` on the ports stops that. |
| One server for the intranet, sign-ins and logs | One for each, and a second one for the sign-ins |
| One line to the internet for each office | Two, from different providers |
