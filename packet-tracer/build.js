// Builds the network in Cisco Packet Tracer, tests it with pings, and saves the configs that the
// devices really run. make_script.py puts the devices, cables and configs into the line below.
// docs/packet-tracer.md says how to run it.
//
// It can run as often as you like: what is already there stays. Every step goes on if something
// fails, and the message at the end says what did. The debug window shows how far it is.
// Packet Tracer only knows JavaScript from 2009.

var PLAN = {};

var ROUTER = 0, SWITCH = 1, PC = 8, SERVER = 9, LAYER_3_SWITCH = 16;  // Packet Tracer's numbers
var STRAIGHT = 8100, CROSS = 8101;
var POWER_SUPPLY = "AC-POWER-SUPPLY", POWER_SLOT = 4;

var net, workspace;
var problems = [];
var results = [];
var turn = (typeof turn === "number" ? turn : 0) + 1;  // counts how often this file has run since "Start"
var askedForPower = typeof askedForPower === "boolean" && askedForPower;  // "Run File" keeps this, too

function say(text) {
    try { dprint(text + "\n"); } catch (e) { /* only shows in the debug window */ }
}

function attempt(what, action) {
    var reason = "";
    try {
        if (action() !== false) { return true; }
    } catch (e) {
        reason = ": " + e;
    }
    problems.push(what + reason);
    say("PROBLEM " + what + reason);
    return false;
}

// --- Devices and cables ---

function addDevice(plan) {
    if (net.getDevice(plan.name)) { return; }
    attempt(plan.name + " can't be added", function () {
        var device = net.getDevice(workspace.addDevice(plan.type, plan.model, plan.x, plan.y));
        if (!device) { return false; }
        device.setName(plan.name);
        if (plan.config) { device.skipBoot(); }
    });
}

// Looks through all slots of a device until "found" says yes. Modules can have slots, too: the power
// supplies of a 3650 belong in the last two slots of its third module, which are "2/4" and "2/5".
function findSlot(module, path, found) {
    for (var i = 0; i < module.getSlotCount(); i++) {
        var inside = null;
        try { inside = module.getModuleAt(i); } catch (e) { /* an empty slot */ }
        if (found(module, i, path + i, inside) || (inside && findSlot(inside, path + i + "/", found))) { return true; }
    }
    return false;
}

function hasPowerSupply(device) {
    return findSlot(device.getRootModule(), "", function (module, i, path, inside) {
        try { return inside.getDescriptor().getModel() === POWER_SUPPLY; } catch (e) { return false; }
    });
}

// A 3650 comes without a power supply. If the script can't add one, people have to drag it in.
function addPowerSupply(plan) {
    var device = net.getDevice(plan.name);
    if (!device) { return true; }
    if (!hasPowerSupply(device)) {
        device.setPower(false);  // Packet Tracer only changes modules while the device is off
        findSlot(device.getRootModule(), "", function (module, i, path) {
            try {
                if (Number(module.getSlotTypeAt(i)) !== POWER_SLOT) { return false; }
                if (!device.addModule(path, POWER_SLOT, POWER_SUPPLY)) { module.addModuleAt(POWER_SUPPLY, i); }
            } catch (e) { /* the next slot, then */ }
            return hasPowerSupply(device);
        });
    }
    if (!device.getPower()) { device.setPower(true); }
    device.skipBoot();
    return hasPowerSupply(device);
}

function hasCable(plan) {
    var port = net.getDevice(plan.from) && net.getDevice(plan.from).getPort(plan.fromPort);
    return !!(port && port.getLink());
}

function addCable(plan) {
    if (hasCable(plan)) { return; }
    attempt("The cable from " + plan.from + " " + plan.fromPort + " to " + plan.to + " " + plan.toPort + " can't be added", function () {
        return workspace.createLink(plan.from, plan.fromPort, plan.to, plan.toPort, plan.cross ? CROSS : STRAIGHT);
    });
}

// --- Configs ---

// Types one command. "mode" is where: "enable", "global", or "" for wherever we are.
function type(device, command, mode) {
    var answer = device.enterCommand(command, mode);
    var status = answer.first !== undefined ? answer.first : answer[0];
    var output = String(answer.second !== undefined ? answer.second : answer[1]);
    return {ok: Number(status) === 0 && output.indexOf("% Invalid") < 0, output: output};
}

// The 2911 can only encrypt after somebody has accepted the license for it and restarted it.
var LICENSE = "license boot module c2900 technology-package securityk9";

function canEncrypt(device) {
    return type(device, "crypto isakmp policy 10", "global").ok;
}

function restart(device) {
    device.setPower(false);
    device.setPower(true);
    device.skipBoot();
}

function unlockVpn(plan) {
    var device = net.getDevice(plan.name);
    if (!device || canEncrypt(device)) { return; }
    attempt(plan.name + " doesn't accept the license for the VPN", function () {
        type(device, LICENSE, "global");
        type(device, "yes", "");
        type(device, "write memory", "enable");
        restart(device);
        if (canEncrypt(device)) { return true; }
        // The same again on the console, as a person would do it.
        var line = device.getCommandLine();
        line.enterCommand("");
        if (String(line.getPrompt()).indexOf("yes/no") >= 0) { line.enterCommand("no"); }
        ["", "enable", "configure terminal", LICENSE, "yes", "end", "write memory", ""].forEach(function (text) { line.enterCommand(text); });
        restart(device);
        return canEncrypt(device);
    });
}

function configure(plan) {
    var device = net.getDevice(plan.name);
    if (!device) { return; }
    device.skipBoot();
    type(device, "!", "global");
    var refused = [];
    for (var i = 0; i < plan.config.length; i++) {
        var line = plan.config[i];
        var answer = type(device, line, line.charAt(0) === " " ? "" : "global");
        if (answer.output.indexOf("[yes/no]") >= 0) { type(device, "no", ""); }  // it asks whether to replace the old SSH key
        line = line.replace(/^ +/, "");
        if (!answer.ok && refused.indexOf(line) < 0) { refused.push(line); }
    }
    type(device, "write memory", "enable");
    say(plan.name + " is set up");
    if (refused.length) {
        problems.push(plan.name + " doesn't know: " + refused.slice(0, 3).join(" | ") + (refused.length > 3 ? " and " + (refused.length - 3) + " more" : ""));
        say("PROBLEM " + plan.name + " doesn't know: " + refused.join(" | "));
    }
}

// --- Computers ---

function setUpHost(plan) {
    var device = net.getDevice(plan.name);
    if (!device) { return; }
    attempt(plan.name + " can't be set up", function () {
        if (plan.dhcp) {
            device.setDhcpFlag(false);
            device.setDhcpFlag(true);
            return;
        }
        var port = device.getPort("FastEthernet0");
        port.setIpSubnetMask(plan.address, "255.255.255.0");
        port.setDefaultGateway(plan.gateway);
        port.setDnsServerIp(plan.dns);
    });
}

function setUpServer(plan) {
    var device = net.getDevice(plan.name);
    if (!device) { return; }
    for (var name in plan.names) {
        attempt(plan.name + " doesn't take the name " + name, function () {
            device.getProcess("DnsServer").setEnable(true);
            device.getProcess("DnsServer").addARecordToNameServerDb(name, plan.names[name]);
        });
    }
    if (!plan.people) { return; }
    attempt(plan.name + " can't check sign-ins", function () {
        var radius = device.getProcess("AcsServer");
        radius.enableACSServerService(true);
        plan.people.forEach(function (one) { radius.addToUserMap(one.name, one.about, one.password); });
        plan.clients.forEach(function (one) { radius.addToClientMap(one.address, 1, one.name, one.key); });
    });
    attempt(plan.name + " doesn't collect logs", function () { device.getProcess("SyslogServer").setEnable(true); });
}

function hasAddress(plan) {
    return String(net.getDevice(plan.name).getPort("FastEthernet0").getIpAddress()).indexOf(plan.network) === 0;
}

// --- Tests ---

// The command prompt of a computer keeps what it has printed, also from earlier runs of this script.
function printed(test) {
    return String(net.getDevice(test.from).getCommandLine().getOutput()).split("Pinging " + test.address + " ");
}

function ping(test) {
    test.before = printed(test).length;
    net.getDevice(test.from).getCommandLine().enterCommand("ping " + test.address);
}

// How many of the four pings were answered, or -1 while it is still trying.
function answered(test) {
    var parts = printed(test);
    var found = parts.length > test.before && parts[parts.length - 1].match(/Received = (\d)/);
    return found ? Number(found[1]) : -1;
}

// --- Everything, one step after the other, with pauses in which Packet Tracer can work ---

var todo = [];

function then(step, pause) {
    todo.push({run: step, pause: pause || 20});
}

function announce(what) {
    then(function () { say(what); });
}

// Does something after a pause, unless somebody has clicked "Run File" in the meantime.
function afterPause(pause, action) {
    var mine = turn;
    setTimeout(function () { if (mine === turn) { action(); } }, pause);
}

function next() {
    var step = todo.shift();
    if (!step) { return; }
    attempt("A step failed", step.run);
    afterPause(step.pause, next);
}

// Spanning tree, OSPF and the VPN need a minute or two. The button for that jumps 30 seconds.
function letTimePass(times) {
    for (var i = 0; i < times; i++) {
        then(function () { ipc.appWindow().getRealtimeToolbar().fastForwardTime(); }, 700);
    }
}

function build() {
    var isNew = !hasCable(PLAN.cables[0]);  // the names of the offices come right before the first cable
    var switches = PLAN.devices.filter(function (d) { return d.model.indexOf("3650") === 0; });
    announce("1 of 5: adding " + PLAN.devices.length + " routers and switches and " + PLAN.hosts.length + " computers, and connecting them");
    PLAN.devices.concat(PLAN.hosts).forEach(function (d) { then(function () { addDevice(d); }); });
    then(function () {
        var dark = switches.filter(function (d) { return !addPowerSupply(d); });
        if (!dark.length) { return; }
        var names = dark.map(function (d) { return d.name; }).join(" and ");
        if (askedForPower) { say("The script sees no power supply in " + names + ", and goes on anyway"); return; }
        askedForPower = true;
        todo = [];  // without power, nothing else makes sense
        tell("One step for you", names + " need" + (dark.length === 1 ? "s" : "") + " a power supply.",
            "For each: click on it, open the Physical tab, and drag " + POWER_SUPPLY + " from the list on the left into an empty slot at the back of the switch. After that, or if it already has one, click Run File in the scripting window. The script continues here.");
    });
    if (isNew) { PLAN.notes.forEach(function (n) { then(function () { workspace.addNote(n.x, n.y, 1, n.text); }); }); }
    PLAN.cables.forEach(function (c) { then(function () { addCable(c); }); });
    announce("2 of 5: accepting the license for the VPN, and restarting the routers");
    PLAN.devices.forEach(function (d) { if (d.vpn) { then(function () { unlockVpn(d); }, 300); } });
    announce("3 of 5: typing in the configs");
    PLAN.devices.forEach(function (d) { then(function () { configure(d); }, 100); });
    PLAN.hosts.forEach(function (h) { then(function () { setUpServer(h); }); });
    PLAN.hosts.forEach(function (h) { if (!h.dhcp) { then(function () { setUpHost(h); }); } });
    announce("4 of 5: waiting until the devices have found each other");
    letTimePass(4);
    // Last, because the switches only trust addresses that they have seen being handed out.
    var clients = PLAN.hosts.filter(function (h) { return h.dhcp; });
    clients.forEach(function (h) { then(function () { setUpHost(h); }, 1500); });
    letTimePass(2);
    clients.forEach(function (h) { then(function () { if (!hasAddress(h)) { setUpHost(h); } }, 1500); });
    letTimePass(2);
    then(function () {
        clients.forEach(function (h) { if (!hasAddress(h)) { problems.push(h.name + " got no address"); say("PROBLEM " + h.name + " got no address"); } });
        say("5 of 5: testing with " + PLAN.tests.length + " pings. This takes the longest");
        test(PLAN.tests.slice());
    });
}

// Each computer can only run one ping at a time, so each round has one test for each of them.
function test(waiting) {
    if (!waiting.length) { save(); return; }
    var busy = {}, round = [], later = [];
    waiting.forEach(function (t) {
        if (busy[t.from]) { later.push(t); } else { busy[t.from] = true; round.push(t); }
    });
    round.forEach(function (t) { attempt("No ping from " + t.from, function () { ping(t); }); });
    var started = new Date().getTime();
    (function look() {
        var open = round.filter(function (t) { return answered(t) < 0; });
        if (open.length && new Date().getTime() - started < 60000) { afterPause(500, look); return; }
        round.forEach(function (t) {
            var works = answered(t) > 0;
            // The first packets are often lost while the VPN comes up, so what should work gets a second try.
            if (t.works && !works && !t.again) { t.again = true; later.push(t); return; }
            results.push((works === t.works ? "ok     " : "WRONG  ") + t.from + " -> " + t.to + (works ? ": works" : ": blocked"));
            say(results[results.length - 1]);
        });
        test(later);
    })();
}

// After "write memory", the startup config is the complete running config.
function save() {
    var folder = "";
    attempt("The configs can't be saved", function () {
        folder = ipc.systemFileManager().getSelectedDirectory("Where should the configs of the devices go?", PLAN.folder);
    });
    if (folder) {
        PLAN.devices.filter(function (d) { return d.ours; }).forEach(function (d) {
            attempt("The config of " + d.name + " wasn't saved", function () {
                type(net.getDevice(d.name), "write memory", "enable");
                var lines = net.getDevice(d.name).getStartupFile();
                var text = [];
                for (var i = 0; i < lines.length; i++) { text.push(lines[i]); }
                return text.length > 20 && ipc.systemFileManager().writePlainTextToFile(folder + "/" + d.name + ".txt", text.join("\n") + "\n");
            });
        });
        attempt("tests.log wasn't saved", function () {
            return ipc.systemFileManager().writePlainTextToFile(folder + "/tests.log", results.concat(problems).join("\n") + "\n");
        });
    }
    var wrong = results.filter(function (r) { return r.indexOf("WRONG") === 0; });
    tell(problems.length || wrong.length ? "Done, but not everything worked" : "Done",
        (results.length - wrong.length) + " of " + results.length + " pings did what they should. " + (problems.length ? problems.length + " problems." : ""),
        wrong.concat(problems).slice(0, 12).join("\n") + (folder ? "\nThe configs are in " + folder : ""));
}

function tell(title, text, details) {
    say(title + ". " + text + " " + details);
    try {
        ipc.appWindow().showMessageBox(title, text, details, 1, 0x400, 0x400, 0x400);
    } catch (e) { /* the debug window has it, too */ }
}

// "Start" runs this file and then calls main(). Timers and events only work from then on, so
// nothing may happen before. "Run File" runs the file again, but doesn't call main().
function start() {
    try {
        net = ipc.network();
        workspace = ipc.appWindow().getActiveWorkspace().getLogicalWorkspace();
    } catch (e) { say(String(e)); }
    if (!net || !workspace) {
        say("STOPPED. This script isn't allowed to do anything yet. Click Stop. Tick all boxes at the bottom of the General tab, under Security Privileges. Then click Start.");
        return;
    }
    build();
    next();
}

function main() {
    if (turn === 1) { start(); }
}

function cleanUp() {}

if (turn > 1) { start(); }
