// A stand-in for Packet Tracer, to test packet-tracer/build.js without it. It only knows the
// functions of Packet Tracer's real API that the script uses, and throws on anything else.
//
//     node fake_packet_tracer.js build-after.js '{"power": "never"}'
//
// It prints what happened as JSON. As in Packet Tracer, "Start" runs the file and then main(), and
// "Run File" runs the file again in the same engine. Before main(), timers don't work.
"use strict";
const fs = require("fs");
const vm = require("vm");

const [, , path, wishes] = process.argv;
const settings = JSON.parse(wishes || "{}");
const source = fs.readFileSync(path, "utf8");
const devices = {}, cables = [], notes = [], messages = [], files = {}, log = [], removed = [];
let clock = 0, timers = [];

// Reading anything that Packet Tracer doesn't have is an error, as it is there.
const strict = (name, object) => new Proxy(object, {
    get(target, key) {
        if (typeof key === "symbol" || key in target) { return target[key]; }
        throw new Error(name + " has no " + String(key));
    }
});

function makeDevice(type, model) {
    const isIos = type === 0 || type === 1 || type === 16;
    const me = {name: model + "-" + Object.keys(devices).length, type, model, ports: {}, power: true, modules: {}, typed: [], saved: null,
        licensed: false, asked: "", console: "dialog", booted: 0, awake: clock + 100, printed: "", ip: "0.0.0.0", people: [], clients: [], names: {}, services: {}, dark: model.startsWith("3650")};
    const port = (name) => strict("Port", {
        getLink: () => cables.find((c) => (c[0] === me.name && c[1] === name) || (c[2] === me.name && c[3] === name)) || null,
        getIpAddress: () => me.ip,
        setIpSubnetMask: (ip, mask) => { if (mask !== "255.255.255.0") { throw new Error("mask"); } me.ip = ip; },
        setDefaultGateway: (ip) => { me.gateway = ip; },
        setDnsServerIp: (ip) => { me.dns = ip; },
    });
    // Packet Tracer keeps modules inside of modules. These are the slots of a 3650, as Packet Tracer
    // describes them: 18 and 32 are built in, 30 is for optical modules, and 4 is for power supplies.
    const BUILT_IN = 18;
    const module = (path, slots) => strict("Module", {
        getDescriptor: () => strict("ModuleDescriptor", {getModel: () => me.modules[path] || ""}),
        getSlotCount: () => slots.length,
        getSlotTypeAt: (i) => (Array.isArray(slots[i]) ? BUILT_IN : slots[i]),
        getModuleAt: (i) => {
            const there = path + (path && "/") + i;
            if (!Array.isArray(slots[i]) && (!me.modules[there] || settings.blind)) { throw new Error("invalid vector subscript"); }
            return module(there, Array.isArray(slots[i]) ? slots[i] : []);
        },
        addModuleAt: (what, i) => settings.power === "module" && addModule(path + (path && "/") + i, slots[i], what),
    });
    const root = module("", me.dark ? [[], [32, 32], [30, 30, 30, 30, 4, 4]] : [[]]);
    const addModule = (path, kind, what) => {
        if (me.power || kind !== 4 || !/^2\/[45]$/.test(path) || me.modules[path]) { return false; }
        me.modules[path] = what;
        me.dark = false;
        return true;
    };
    me.api = strict("Device", {
        setName: (name) => { delete devices[me.name]; me.name = name; devices[name] = me; },
        getPort: (name) => port(name),
        getRootModule: () => root,
        addModule: (path, kind, what) => settings.power === "device" && addModule(path, kind, what),
        getPower: () => me.power,
        setPower: (on) => { me.power = on; me.awake = clock + 100; },
        isBooting: () => clock < me.booted,
        skipBoot: () => { if (!isIos) { throw new Error("no boot"); } me.booted = 0; },
        enterCommand: (line, mode) => ({first: 0, second: "", ...command(me, line, mode)}),
        getStartupFile: () => me.saved || [],
        setDhcpFlag: (on) => { me.dhcp = on; if (on) { me.ip = askForAddress(me); } },
        getCommandLine: () => strict("TerminalLine", {
            getPrompt: () => PROMPTS[me.console],
            enterCommand: (line) => {
                if (isIos) { atConsole(me, line); return; }
                const address = line.split(" ")[1];
                me.printed += "C:\\>" + line + "\nPinging " + address + " with 32 bytes of data:\n";
                me.tries = me.tries || {};
                me.tries[address] = (me.tries[address] || 0) + 1;
                setTimeoutFake(() => { me.printed += "Packets: Sent = 4, Received = " + (reaches(me, address) ? 3 : 0) + ", Lost\n"; }, 5000);
            },
            getOutput: () => me.printed,
        }),
        getProcess: (name) => strict(name, {
            FtpServer: {setEnabled: (on) => { me.services.FtpServer = on; }},
            TftpServer: {setEnabled: (on) => { me.services.TftpServer = on; }},
            NtpServer: {setEnabled: (on) => { me.services.NtpServer = on; }},
            SmtpServer: {setEnable: (on) => { me.services.SmtpServer = on; }},
            Pop3Server: {setEnable: (on) => { me.services.Pop3Server = on; }},
            DnsServer: {setEnable: () => {}, addARecordToNameServerDb: (name, ip) => { me.names[name] = ip; return true; }},
            SyslogServer: {setEnable: () => { me.logs = true; }},
            AcsServer: {enableACSServerService: () => {}, addToUserMap: (...a) => { me.people.push(a); return true; }, addToClientMap: (...a) => { me.clients.push(a); return true; }},
        }[name]),
    });
    devices[me.name] = me;
    return me;
}

// The console of a router. Whatever doesn't fit gets lost, as in Packet Tracer. That also happens to
// a "yes" right after the command for the license, because the question comes a moment later.
const LICENSE = "license boot module c2900 technology-package securityk9";
const PROMPTS = {
    "dialog": "Would you like to enter the initial configuration dialog? [yes/no]: ", "press return": "", "user": "Router>", "enable": "Router#",
    "global": "Router(config)#", "license": "ACCEPT? [yes/no]: ", "reload": "Proceed with reload? [confirm]", "sign-in": "Username: ",
};
const CONSOLE = {
    "dialog": {"no": "press return"},
    "press return": {"": "user"},
    "user": {"enable": "enable"},
    "enable": {"configure terminal": "global", "write memory": "enable", "reload": "reload"},
    "global": {[LICENSE]: "license", "end": "enable"},
    "license": {"yes": "global"},
};

function atConsole(me, line) {
    if (clock < me.booted || clock < me.awake) { return; }
    if (me.console !== "sign-in" && me.typed.includes("aaa new-model")) { me.console = "sign-in"; }
    if (me.console === "license" && line === "yes") { me.accepted = true; }
    if (me.console === "enable" && line === "write memory") { me.nextTime = me.accepted; me.saved = me.typed.slice(); }
    if (me.console === "reload" && line === "") {
        me.licensed = Boolean(me.nextTime) && settings.license !== "never";
        me.booted = clock + 20000;
        me.console = me.saved ? "press return" : "dialog";
        return;
    }
    me.console = (CONSOLE[me.console] || {})[line] || me.console;
    me.awake = clock + 100;
}

// What a router has encrypted for each neighbour in its crypto map
function encrypted(me) {
    const peers = me.typed.filter((line) => line.startsWith(" set peer ")).map((line) => line.split(" ")[3]);
    return peers.map((peer) => "   current_peer " + peer + " port 500\n   #pkts encaps: 12, #pkts encrypt: 12, #pkts digest: 0\n").join("");
}

function command(me, line, mode) {
    if (me.dark || !me.power) { throw new Error("no power"); }
    if (clock < me.booted) { throw new Error("still booting"); }
    if (me.asked) { me.asked = ""; return {}; }
    if (mode === "enable") { if (line === "write memory") { me.saved = me.typed.slice(); } return {second: line === "show crypto ipsec sa" ? encrypted(me) : ""}; }
    // If a router doesn't know a command, it doesn't know what belongs under it, either.
    if (!line.startsWith(" ")) { me.lost = /^crypto (isakmp|ipsec|map)/.test(line) && !me.licensed; }
    if (me.lost || (/^ crypto map/.test(line) && !me.licensed)) { return {first: 2, second: "% Invalid input detected"}; }
    if (settings.refuse && line.includes(settings.refuse)) { return {first: 2, second: "% Invalid input detected at '^' marker."}; }
    if ((mode === "global") === line.startsWith(" ")) { throw new Error("wrong mode for: " + line); }
    if (line.startsWith("crypto key generate") && me.typed.includes(line)) { me.asked = "key"; return {second: "Do you really want to replace them? [yes/no]: "}; }
    if (line !== "!") { me.typed.push(line); }
    return {};
}

// The answer to a computer that asks for an address comes from its router. A switch with DHCP snooping
// only lets it in through a port that it trusts, and Packet Tracer doesn't trust ports that are bundled.
function askForAddress(me) {
    const [port, first] = cables.filter((c) => c.includes(me.name)).map((c) => (c[0] === me.name ? [c[3], c[2]] : [c[1], c[0]]))[0] || [];
    const under = (device, name) => {
        const start = device.typed.lastIndexOf("interface " + name) + 1, rest = device.typed.slice(start);
        const end = rest.findIndex((line) => !line.startsWith(" "));
        return start ? rest.slice(0, end < 0 ? undefined : end) : [];
    };
    const vlan = first && (under(devices[first], port).join("\n").match(/switchport access vlan (\d+)/) || [])[1];
    const seen = [first], routers = [];
    for (const name of seen) {
        const device = devices[name];
        if (!device) { continue; }
        if (device.type !== 1) { routers.push(name); continue; }
        const checks = device.typed.includes("ip dhcp snooping") && device.typed.some((line) => new RegExp("^ip dhcp snooping vlan (.*,)?" + vlan + "(,|$)").test(line));
        for (const c of cables) {
            const [mine, other] = c[0] === name ? [c[1], c[2]] : c[2] === name ? [c[3], c[0]] : [];
            const its = other ? under(device, mine) : [];
            if (!other || seen.includes(other) || ![0, 1, 16].includes(devices[other].type)) { continue; }
            if (checks && (!its.includes(" ip dhcp snooping trust") || its.some((line) => line.includes("channel-group")))) { continue; }
            seen.push(other);
        }
    }
    // Two routers that both pass on the question get two answers, and the computer takes the second one.
    const address = plan.hosts.find((host) => host.name === me.name).address;
    return routers.length ? address.replace(/\d+$/, (last) => Number(last) + routers.length - 1) : "0.0.0.0";
}

// The plan says what should work. The first ping through a new VPN gets lost, as in reality.
let plan;
function reaches(me, address) {
    const at = (test) => (devices[test.to] && devices[test.to].ip !== "0.0.0.0" ? devices[test.to].ip : test.address);
    const test = plan.tests.find((t) => t.from === me.name && at(t) === address);
    return test && me.ip !== "0.0.0.0" && test.works && (!settings.slow || me.tries[address] > 1) && settings.broken !== test.to;
}

let engine = null, ready = false;
function setTimeoutFake(action, pause) {
    if (!ready) { throw new Error("EVENT_MANAGER is not defined"); }
    timers.push({at: clock + pause, action, order: timers.length});
}

const ipc = strict("IPC", {
    network: () => {
        if (settings.forbidden) { throw new Error('IPC Call ERROR: IPC - ExApp or Script Module does not have the necessary privilege for IPC call "network"'); }
        return strict("Network", {getDevice: (name) => (devices[name] ? devices[name].api : null)});
    },
    appWindow: () => strict("AppWindow", {
        getActiveWorkspace: () => strict("Workspace", {getLogicalWorkspace: () => strict("LogicalWorkspace", {
            addDevice: (type, model) => makeDevice(type, model).name,
            createLink: (...cable) => { if (!devices[cable[0]] || !devices[cable[2]]) { return false; } cables.push(cable); return true; },
            removeDevice: (name) => {
                if (!devices[name]) { return false; }
                delete devices[name];
                removed.push(name);
                cables.splice(0, cables.length, ...cables.filter((c) => c[0] !== name && c[2] !== name));
                return true;
            },
            addNote: (x, y, layer, text) => { notes.push(text); return "id"; },
        })}),
        getRealtimeToolbar: () => strict("RealtimeToolbar", {fastForwardTime: () => { clock += 30000; }}),
        showMessageBox: (title, text, details, ...rest) => {
            if (rest.length !== 4) { throw new Error("arguments"); }
            messages.push([title, text, details]);
            const answer = {yes: 0x4000, no: 0x10000, cancel: 0x400000}[settings.answer || "no"];
            return rest[1] & answer ? answer : 0x400;
        },
    }),
    systemFileManager: () => strict("SystemFileManager", {
        getSelectedDirectory: () => { if (settings.locked) { throw new Error("Access denied"); } return settings.cancel ? "" : "C:/exported"; },
        writePlainTextToFile: (name, text) => { files[name] = text; return true; },
    }),
});

function press(button) {
    if (button === "Start") {
        engine = vm.createContext({ipc, dprint: (text) => log.push(text), setTimeout: setTimeoutFake, Date: class { getTime() { return clock; } }});
        ready = false;
    }
    vm.runInContext(source, engine);
    plan = engine.PLAN;
    ready = true;
    if (button === "Start") { engine.main(); }
}

function wait(steps) {
    for (; timers.length && steps; steps--) {
        timers.sort((a, b) => a.at - b.at || a.order - b.order);
        const timer = timers.shift();
        clock = Math.max(clock, timer.at);
        timer.action();
    }
}

press("Start");
if (settings.impatient) { wait(40); press("Run File"); }
wait(Infinity);
if (settings.byHand) {
    for (const one of Object.values(devices)) {
        if (one.dark) { one.dark = false; one.modules["2/5"] = "AC-POWER-SUPPLY"; }
        if (one.model === "2911") { one.licensed = true; }
    }
}
if (settings.expired) { for (const one of Object.values(devices)) { one.licensed = false; } }
for (let again = 1; again < (settings.runs || 1); again++) { press(settings.button || "Run File"); wait(Infinity); }
console.log(JSON.stringify({
    devices: Object.values(devices).map(({name, model, typed, saved, ip, dhcp, gateway, dns, people, clients, names, logs, services}) => ({name, model, typed, saved, ip, dhcp, gateway, dns, people, clients, names, logs, services})),
    cables, notes, messages, files, log, removed, minutes: clock / 60000,
}));
