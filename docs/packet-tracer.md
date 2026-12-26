# The network in Packet Tracer

[three-offices.pkt](../packet-tracer/three-offices.pkt) is the finished network. Open it with version 9.2, and give it a minute until the dots on the cables are green. The ones that stay orange belong to cables that wait in reserve. For the sign-in of a router or switch, look up a name and its password on DEL-SRV1 under **Services > AAA**. For `enable`, you have to build the network yourself, because the devices only have a hash of that password.

All passwords and keys in this file are public. They were made up for it, so don't use them for anything else.

The rest of this page is about building it yourself, with passwords that only you know. One script does it all. It adds the 12 routers and switches and the 10 computers, connects them, types about 2,500 commands, waits until the network is up, tests it with 102 pings, looks whether the 3 tunnels really encrypt, and saves the config that each device really has.

## What you need

- [Cisco Packet Tracer](https://www.netacad.com/resources/lab-downloads) 9.2. It's free with an account at Cisco Networking Academy.
- Python 3.11 or newer.

## Build it

1. Make the script and copy it. The last line puts it on the clipboard.

   ```
   python packet-tracer\make_script.py after
   type packet-tracer\build-after.js | clip
   ```

   `after` is the secured network, and `before` is the weak one. Without Windows, open the file in an editor and copy everything.

2. Open Packet Tracer, and save the empty file under a name of your choice (**File > Save As**).
3. Choose **Extensions > Scripting > Edit File Script Module**. Every file has such a module, and it can start right away. A "New PT Script Module" can't: it has to be exported and added first.
4. On the **General** tab, scroll all the way down to **Security Privileges** and tick all the boxes. The script needs them to add devices, type commands and save files.
5. On the **Script Engine** tab, click on `main.js` in the list on the left. If the list is empty, click **+** first. Delete what is in the editor, and paste the script. Its last line is `if (turn > 1) { start(); }`.
6. Click **Debug**. The window that opens shows what the script is doing. Then click **Start**.
7. DEL-CORE1 and DEL-CORE2 come without a power supply. The script tries to add one, and shows a message if Packet Tracer doesn't let it. Then do this for each of the two: click on it, open the **Physical** tab, and drag **AC-POWER-SUPPLY** from the list on the left into one of the two empty slots at the back of the switch. If you can't click on the switches, close the scripting window first. Then click **Run File** in the scripting window, and the script continues where it stopped.
8. Leave Packet Tracer alone until it says "Done". This can take ten minutes or more. Most of it is the pings, because one that is blocked has to wait until its time is up.
9. At the end, it asks where the configs should go. Take the folder that it suggests, `exported\after`. The last message should say "105 of 105 tests did what they should."
10. Click on DEL-SRV1, open the **Services** tab, choose **SFTP**, and switch it off. Then do the same on WEB. Packet Tracer switches it on in every new server, with `cisco` as the name and the password. The script switches off everything else that nobody uses, but it can't reach this one.
11. Go back to the **Script Engine** tab, click **Stop**, remove the script from the list on the left, and untick all boxes on the **General** tab. Then save the file. Otherwise the script stays in the file, with all the passwords, and starts again whenever somebody opens it.

You can run the script again at any time. **Start** asks whether to build the network again from nothing. **Run File** goes on with what is there, and types the commands once more.

## Check what the devices really have

```
python audit.py exported\after
```

This is the same audit as for the files in `configs`, but now of what the devices in Packet Tracer answer to `show running-config`. If it says that a list exists but nothing uses it, see [Packet Tracer's own mistakes](checks.md#packet-tracers-own-mistakes).

## Try it by hand

The passwords are in `packet-tracer\secrets.toml`. The script made them up on your computer, and Git ignores the file.

| Where | What to do | What should happen |
| --- | --- | --- |
| DEL-ADMIN, Desktop > Command Prompt | `ssh -l harpreet 10.2.99.11` | You are signed in to a switch in Mumbai. It asked the server in Delhi whether the password is right. |
| DEL-STAFF, Desktop > Command Prompt | The same command | No answer. Only administrators reach the sign-in. |
| DEL-STAFF, Desktop > Web Browser | `intranet.corp.internal` | The page of the server in Delhi. It also works from Mumbai and Bengaluru, through the VPN. |
| MUM-GUEST, Desktop > Web Browser | `10.1.30.10`, then `www.example.com` | The intranet doesn't open. The internet does. |
| DEL-R1, CLI | `show crypto ipsec sa` | The number after "pkts encaps" grows with every ping to another office. These packets were encrypted. |
| DEL-CORE1, CLI | `show access-lists` | How often each rule was used. |
| DEL-STAFF, then DEL-CORE1 | Start `ping -t 198.51.100.10`. Then, on the Physical tab of DEL-CORE1, drag all power supplies back to the list | A few pings get lost. Then DEL-CORE2 takes over. |
| A new PC | Connect it to DEL-SW1, port Fa0/1, instead of DEL-STAFF | It gets no address. In `show port-security` on DEL-SW1, the number of violations grows. |

On the CLI of a device, sign in as `harpreet` or `nikhil`, then type `enable` and the `enable-secret` of that device.

## If something goes wrong

- **"Run File" is grey.** The script isn't running yet. Click **Start**.
- **Nothing happens.** Look at the last line in the debug window. If there is none, the script may not be complete: its last line has to be `if (turn > 1) { start(); }`. A screenshot replaces what is on the clipboard, so copy the script again after you have taken one.
- **"... does not have the necessary privilege".** Click **Stop**, tick all the boxes at the bottom of the General tab, and click **Start**. Boxes that you tick while the script is running don't count.
- **"EVENT_MANAGER is not defined".** Packet Tracer says this about itself when a module starts. It doesn't matter.
- **"... can't encrypt yet".** The script types the license for the VPN at the console of each router. If that doesn't work, the message says what to type by hand.
- **"... doesn't know: ..."** A device refused these commands. Every command is in Cisco's list for Packet Tracer 9.2, so check your version under Help > About.
- **A ping is WRONG.** Run the script again. The VPN and the addresses sometimes need longer than the script waits.
- **It worked, but not after you opened the file again.** Packet Tracer forgets some settings when it saves, such as the key for the clock on the 2960. Run the script again.

## How it was tested

On 26 December 2026, the script built the secured network in Packet Tracer 9.2.0 on Windows 11. 105 of 105 tests did what they should, and the audit of the exported configs found no open problem. Batfish says the same about them as about the files in `configs`: all 41 connections that should work do, and none of the 150 that shouldn't.

The file `three-offices.pkt` comes from this run. Afterwards, the services that nobody uses were switched off in it, the names of the offices were moved, and what was left of the script was removed. The picture in the [README](../README.md) shows this file in Packet Tracer. The script now switches off the services and moves the names by itself, but that part has only run in the stand-in so far.

Packet Tracer needs a person who signs in, so GitHub can't repeat that. The tests there do two other things:

- They run the script in [a stand-in](../tests/fake_packet_tracer.js) for Packet Tracer. It refuses unknown devices, ports and functions, and it has the same quirks that the real program showed in the first run. With the script of that time, it fails at the same 5 pings.
- They look up every command in [Cisco's own list](https://tutorials.ptnetacad.net/help/default/commandReference/2900_universal_security_15.1.html) of what Packet Tracer 9.2 knows, for the right model and the right place. A few commands are missing in that list. The real devices took them all.
