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
const devices = {}, cables = [], notes = [], messages = [], files = {}, log = [];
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
        licensed: false, asked: "", mode: "", printed: "", ip: "0.0.0.0", people: [], clients: [], names: {}, dark: model.startsWith("3650")};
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
        setPower: (on) => { me.power = on; if (on && me.pending) { me.licensed = true; } },
        skipBoot: () => { if (!isIos) { throw new Error("no boot"); } },
        enterCommand: (line, mode) => ({first: 0, second: "", ...command(me, line, mode)}),
        getStartupFile: () => me.saved || [],
        setDhcpFlag: (on) => { me.dhcp = on; if (on && me.wire) { me.ip = me.wire; } },
        getCommandLine: () => strict("TerminalLine", {
            getPrompt: () => (me.booted ? "Router#" : "Continue with configuration dialog? [yes/no]: "),
            enterCommand: (line) => { if (isIos) { if (line === "no") { me.booted = true; } if (line.startsWith("license")) { me.console = true; } if (line === "yes" && me.console) { me.pending = true; } return; } const address = line.split(" ")[1]; me.printed += "C:\\>" + line + "\nPinging " + address + " with 32 bytes of data:\n";
                me.tries = me.tries || {}; me.tries[address] = (me.tries[address] || 0) + 1;
                setTimeoutFake(() => { me.printed += "Packets: Sent = 4, Received = " + (reaches(me, address) ? 3 : 0) + ", Lost\n"; }, 5000); },
            getOutput: () => me.printed,
        }),
        getProcess: (name) => strict(name, {
            DnsServer: {setEnable: () => {}, addARecordToNameServerDb: (name, ip) => { me.names[name] = ip; return true; }},
            SyslogServer: {setEnable: () => { me.logs = true; }},
            AcsServer: {enableACSServerService: () => {}, addToUserMap: (...a) => { me.people.push(a); return true; }, addToClientMap: (...a) => { me.clients.push(a); return true; }},
        }[name]),
    });
    devices[me.name] = me;
    return me;
}

function command(me, line, mode) {
    if (me.dark || !me.power) { throw new Error("no power"); }
    if (me.asked) { const asked = me.asked; me.asked = ""; if (asked === "license" && line === "yes" && settings.license !== "console") { me.pending = true; } return {}; }
    if (line.startsWith("license boot")) { me.asked = "license"; return {second: "ACCEPT? [yes/no]: "}; }
    if (mode === "enable") { if (line === "write memory") { me.saved = me.typed.slice(); } return {}; }
    if (/^crypto (isakmp|ipsec|map)/.test(line) && !me.licensed) { return {first: 2, second: "% Invalid input detected"}; }
    if (settings.refuse && line.includes(settings.refuse)) { return {first: 2, second: "% Invalid input detected at '^' marker."}; }
    if ((mode === "global") === line.startsWith(" ")) { throw new Error("wrong mode for: " + line); }
    if (line.startsWith("crypto key generate") && me.typed.includes(line)) { me.asked = "key"; return {second: "Do you really want to replace them? [yes/no]: "}; }
    if (line !== "!") { me.typed.push(line); }
    return {};
}

// The plan says what should work. The first ping through a new VPN gets lost, as in reality.
let plan;
function reaches(me, address) {
    const test = plan.tests.find((t) => t.from === me.name && t.address === address);
    return test.works && (!settings.slow || me.tries[address] > 1) && settings.broken !== test.to;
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
            addNote: (x, y, layer, text) => { notes.push(text); return "id"; },
        })}),
        getRealtimeToolbar: () => strict("RealtimeToolbar", {fastForwardTime: () => { clock += 30000; }}),
        showMessageBox: (title, text, details, ...rest) => { if (rest.length !== 4) { throw new Error("arguments"); } messages.push([title, text, details]); return 0x400; },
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
        for (const host of plan.hosts) { if (devices[host.name]) { devices[host.name].wire = host.address; } }
    }
}

press("Start");
if (settings.impatient) { wait(40); press("Run File"); }
wait(Infinity);
if (settings.byHand) { for (const one of Object.values(devices)) { if (one.dark) { one.dark = false; one.modules["2/5"] = "AC-POWER-SUPPLY"; } } }
for (let again = 1; again < (settings.runs || 1); again++) { press(settings.button || "Run File"); wait(Infinity); }
console.log(JSON.stringify({
    devices: Object.values(devices).map(({name, model, typed, saved, ip, dhcp, gateway, dns, people, clients, names, logs}) => ({name, model, typed, saved, ip, dhcp, gateway, dns, people, clients, names, logs})),
    cables, notes, messages, files, log, minutes: clock / 60000,
}));
