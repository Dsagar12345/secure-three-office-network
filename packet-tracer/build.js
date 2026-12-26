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
var OK = 0x400, YES = 0x4000, NO = 0x10000, CANCEL = 0x400000;  // the buttons of a message

var net, workspace;
var problems = [];
var results = [];
var turn = (typeof turn === "number" ? turn : 0) + 1;  // counts how often this file has run since "Start"
var asked = typeof asked === "object" && asked || {};  // what it has asked people to do. "Run File" keeps this, too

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

// If the script can't do something, a person has to do it, and then clicks "Run File". It only asks once.
function askFor(what, text, details) {
    if (asked[what]) { say("Still: " + text + " The script goes on anyway"); return; }
    asked[what] = true;
    todo = [];
    tell("One step for you", text, details + " click Run File in the scripting window. The script continues here.");
}

// --- Devices and cables ---

var added = {};  // the devices that are new, so there is no config in them yet

function addDevice(plan) {
    if (net.getDevice(plan.name)) { return; }
    attempt(plan.name + " can't be added", function () {
        var device = net.getDevice(workspace.addDevice(plan.type, plan.model, plan.x, plan.y));
        if (!device) { return false; }
        device.setName(plan.name);
        if (plan.config) { device.skipBoot(); }
        added[plan.name] = true;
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

// Messages end up in log files and screenshots.
function hidePasswords(text) {
    PLAN.passwords.forEach(function (password) { text = text.split(password).join("***"); });
    return text;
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
        line = hidePasswords(line.replace(/^ +/, ""));
        if (!answer.ok && refused.indexOf(line) < 0) { refused.push(line); }
    }
    type(device, "write memory", "enable");
    say(plan.name + " is set up");
    if (refused.length) {
        problems.push(plan.name + " doesn't know: " + refused.slice(0, 3).join(" | ") + (refused.length > 3 ? " and " + (refused.length - 3) + " more" : ""));
        say("PROBLEM " + plan.name + " doesn't know: " + refused.join(" | "));
    }
}

// --- The license for the VPN ---

// The 2911 can only encrypt after somebody has accepted the license for it and restarted it. Packet
// Tracer only takes that from the console. So the script looks what a router shows there, and types
// what a person would type. The question comes a moment after the command, and a "yes" that is typed
// before it gets lost. So there is a pause after every line.
var LICENSE = "license boot module c2900 technology-package securityk9";
var locked = [];  // the routers that can't encrypt yet
var lastTyped = 0;

function canEncrypt(name) {
    return type(net.getDevice(name), "crypto isakmp policy 10", "global").ok;
}

// A router with a config asks who is there. So if one is still locked, a new one takes its place.
function findLocked(routers) {
    routers.forEach(function (d) {
        if (!net.getDevice(d.name) || canEncrypt(d.name)) { return; }
        locked.push({name: d.name, plan: d});
        if (!added[d.name]) { workspace.removeDevice(d.name); }
    });
}

function nextLine(router, shows) {
    if (shows.indexOf("[yes/no]") >= 0) {
        if (!router.asked) { return "no"; }  // whether to set it up with a dialog
        router.accepted = true;
        return "yes";
    }
    if (shows.indexOf("[confirm]") >= 0) { router.restarts = true; return ""; }
    if (shows.indexOf("(config") >= 0) {
        if (router.accepted) { return "end"; }
        router.asked = true;
        return LICENSE;
    }
    if (/>\s*$/.test(shows)) { return "enable"; }
    if (/#\s*$/.test(shows)) {
        if (!router.accepted) { return "configure terminal"; }
        if (router.saved) { return "reload"; }
        router.saved = true;
        return "write memory";
    }
    return "";  // "Press RETURN to get started"
}

function unlock() {
    var waiting = locked.filter(function (r) { return !r.restarts; });
    waiting.forEach(function (r) {
        var line = net.getDevice(r.name).getCommandLine();
        line.enterCommand(nextLine(r, String(line.getPrompt())));
        lastTyped = new Date().getTime();
    });
    return !waiting.length;
}

function isBooting(plan) {
    var device = net.getDevice(plan.name);
    return !!device && device.isBooting();
}

// It takes a moment until a router begins to restart.
function haveRestarted() {
    return !locked.length || new Date().getTime() - lastTyped > 5000 && !locked.some(isBooting);
}

function checkLicense() {
    locked = locked.filter(function (r) { net.getDevice(r.name).skipBoot(); return !canEncrypt(r.name); });
    if (!locked.length) { return; }
    locked.forEach(function (r) { say("The console of " + r.name + ": ..." + String(net.getDevice(r.name).getCommandLine().getOutput()).slice(-500)); });
    askFor("license", names(locked) + " can't encrypt yet.",
        "For each: click on it, open the CLI tab, and press Enter. If it asks a question, answer no. Then type these lines, with Enter after each: enable, configure terminal, " +
        LICENSE + ", yes, end, write memory, reload. Press Enter once more. When all have restarted,");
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
    if (!device || !plan.names) { return; }  // the other computers don't have services
    for (var name in plan.names) {
        attempt(plan.name + " doesn't take the name " + name, function () {
            device.getProcess("DnsServer").setEnable(true);
            device.getProcess("DnsServer").addARecordToNameServerDb(name, plan.names[name]);
        });
    }
    plan.unused.forEach(function (service) {
        attempt("The " + service.name + " of " + plan.name + " is still on", function () { device.getProcess(service.name)[service.off](false); });
    });
    if (!plan.people) { return; }
    attempt(plan.name + " can't check sign-ins", function () {
        var radius = device.getProcess("AcsServer");
        radius.enableACSServerService(true);
        plan.people.forEach(function (one) { radius.addToUserMap(one.name, one.about, one.password); });
        plan.clients.forEach(function (one) { radius.addToClientMap(one.address, 1, one.name, one.key); });
    });
    attempt(plan.name + " doesn't collect logs", function () { device.getProcess("SyslogServer").setEnable(true); });
}

function addressOf(plan) {
    return String(net.getDevice(plan.name).getPort("FastEthernet0").getIpAddress());
}

function hasAddress(plan) {
    return addressOf(plan).indexOf(plan.network) === 0;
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

// The same step again and again until it returns true, but not forever.
function until(step, tries, pause) {
    then(function again() {
        tries -= 1;
        if (!step() && tries) { todo.unshift({run: again, pause: pause}); }
    }, pause);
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

function names(plans) {
    return plans.map(function (d) { return d.name; }).join(" and ");
}

function build(old) {
    var isNew = !hasCable(PLAN.cables[0]);  // the names of the offices come right before the first cable
    var routers = PLAN.devices.filter(function (d) { return d.vpn; });
    old.forEach(function (d) { then(function () { workspace.removeDevice(d.name); }); });
    then(function () {}, 1000);
    announce("1 of 5: adding " + PLAN.devices.length + " routers and switches and " + PLAN.hosts.length + " computers");
    PLAN.devices.concat(PLAN.hosts).forEach(function (d) { then(function () { addDevice(d); }); });
    then(function () {
        var dark = PLAN.devices.filter(function (d) { return d.model.indexOf("3650") === 0 && !addPowerSupply(d); });
        if (!dark.length) { return; }
        askFor("power", names(dark) + " need" + (dark.length === 1 ? "s" : "") + " a power supply.",
            "For each: click on it, open the Physical tab, and drag " + POWER_SUPPLY + " from the list on the left into an empty slot at the back of the switch. After that, or if it already has one,");
    });
    announce("2 of 5: accepting the license for the VPN, and restarting the routers");
    until(function () { return !routers.some(isBooting); }, 90, 1000);
    then(function () { findLocked(routers); }, 1000);
    then(function () { locked.forEach(function (r) { addDevice(r.plan); }); }, 1000);
    until(unlock, 60, 500);
    until(haveRestarted, 90, 1000);
    then(checkLicense);
    announce("3 of 5: connecting them, and typing in the configs");
    if (isNew) { PLAN.notes.forEach(function (n) { then(function () { workspace.addNote(n.x, n.y, 1, n.text); }); }); }
    PLAN.cables.forEach(function (c) { then(function () { addCable(c); }); });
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
        clients.forEach(function (h) {
            if (!hasAddress(h)) { problems.push(h.name + " got no address"); say("PROBLEM " + h.name + " got no address"); return; }
            // With two routers that pass on the question, a computer can get another address than the first one.
            PLAN.tests.forEach(function (t) { if (t.to === h.name) { t.address = addressOf(h); } });
        });
        say("5 of 5: testing with " + PLAN.tests.length + " pings. This takes the longest");
        test(PLAN.tests.slice());
    });
}

function report(right, text) {
    results.push((right ? "ok     " : "WRONG  ") + text);
    say(results[results.length - 1]);
}

// A tunnel also works without encryption, so a ping can't tell. The router counts what it has encrypted.
function lookInto(tunnel) {
    var device = net.getDevice(tunnel.from);
    type(device, "terminal length 0", "enable");
    var parts = type(device, "show crypto ipsec sa", "enable").output.split("current_peer ");
    var encrypts = parts.some(function (part) { return part.split(/\s/)[0] === tunnel.peer && /#pkts encaps: *[1-9]/.test(part); });
    report(encrypts === tunnel.encrypted, "The tunnel from " + tunnel.from + " to " + tunnel.to + (encrypts ? ": encrypted" : ": NOT encrypted"));
}

// Each computer can only run one ping at a time, so each round has one test for each of them.
function test(waiting) {
    if (!waiting.length) {
        PLAN.tunnels.forEach(function (t) { attempt("Can't look into the tunnel from " + t.from + " to " + t.to, function () { lookInto(t); }); });
        save();
        return;
    }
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
            report(works === t.works, t.from + " -> " + t.to + (works ? ": works" : ": blocked"));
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
        (results.length - wrong.length) + " of " + results.length + " tests did what they should. " + (problems.length ? problems.length + " problems." : ""),
        wrong.concat(problems).slice(0, 12).join("\n") + (folder ? "\nThe configs are in " + folder : ""));
}

function tell(title, text, details) {
    say(title + ". " + text + " " + details);
    try {
        ipc.appWindow().showMessageBox(title, text, details, 1, OK, OK, OK);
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
    var old = PLAN.devices.concat(PLAN.hosts).filter(function (d) { return net.getDevice(d.name); });
    if (turn === 1 && old.length) {
        var choice = askAbout(old);
        if (choice === CANCEL) { return; }
        if (choice !== YES) { old = []; }
    } else {
        old = [];
    }
    build(old);
    next();
}

// "Start" can find a network that is already there. "Run File" always goes on with what is there.
function askAbout(old) {
    try {
        return Number(ipc.appWindow().showMessageBox("There is already a network in this file", "Remove it, and build it again from nothing?",
            "Yes removes " + old.length + " devices and everything that is in them. No keeps them, and types all commands once more.", 4, YES | NO | CANCEL, YES, CANCEL));
    } catch (e) { return NO; }
}

function main() {
    if (turn === 1) { start(); }
}

function cleanUp() {}

if (turn > 1) { start(); }
