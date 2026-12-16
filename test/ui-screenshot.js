'use strict';

/**
 * test/ui-screenshot.js — headless-loads ui/index.html with a mocked
 * `window.ucmCore` bridge (same shape as preload.js) and captures one
 * screenshot per view/state for visual QA.
 *
 * Mocked auth model:
 *   - local gate: initialized=false initially; create(password) requires
 *     'Correct1#horse' AND passes the password policy (round PW-POLICY:
 *     8-128 chars, a digit, an uppercase, a lowercase, a special char);
 *     login(password) requires 'Correct1#horse';
 *     reset(password) requires the ACTIVE session + 'Correct1#horse' and
 *     wipes the credential (next state = first-boot setup).
 *   - store login is NOT used by the UI anymore (model-attachment design);
 *     search/install mocks succeed unauthenticated, like a VM with network.
 *
 * Usage: node test/ui-screenshot.js   (writes /root/shots/*.png)
 */

const path = require('path');
const fs = require('fs');
const puppeteer = require('puppeteer');

const ROOT = path.join(__dirname, '..');
const SHOTS = '/root/shots';
fs.mkdirSync(SHOTS, { recursive: true });

const SNAPS = [
    // a core24 BASE is type 'base' on a real system (the 'core' type only
    // exists on pre-core20 classic installs) - the user's "oddly core" row.
    { name: 'core24', version: '24.04.3', revision: 4110, channel: 'stable', 'tracking-channel': '24.04/stable', status: 'active', type: 'base', confinement: 'strict' },
    { name: 'snapd', version: '2.68.4', revision: 23448, channel: 'stable', 'tracking-channel': 'latest/stable', status: 'active', type: 'snapd', confinement: 'strict' },
    { name: 'kernel-noble', version: '6.8.0-40', revision: 1189, channel: 'stable', 'tracking-channel': 'noble/stable', status: 'active', type: 'kernel', confinement: 'strict' },
    // a LOCAL gadget build (x-prefixed revision, no channel — the user's
    // real VM's 'pc' gadget): round 47h must NOT offer it a store switch.
    { name: 'gadget', version: '1.2', revision: 'x1', status: 'active', type: 'gadget', confinement: 'jailmode' },
    { name: 'htop', version: '3.3.0', revision: 5533, channel: 'stable', 'tracking-channel': 'latest/stable', status: 'active', type: 'app', confinement: 'strict' },
    { name: 'mosquitto', version: '2.0.19', revision: 14077, channel: 'stable', 'tracking-channel': 'latest/stable', status: 'active', type: 'app', confinement: 'strict' },
    { name: 'firefox', version: '141.0.2', revision: 543210, channel: 'stable', 'tracking-channel': 'latest/stable', status: 'active', type: 'app', confinement: 'strict' },
    { name: 'old-tool', version: '0.9', revision: 12, channel: 'candidate', 'tracking-channel': 'latest/candidate', status: 'installed', type: 'app', confinement: 'devmode' },
    // a LOCAL sideloaded APP (x-prefixed revision, no channel — round 47j): a
    // store refresh can never apply to it ('no updates available'), so its row
    // must omit the Refresh icon. NOT in the mock STORE (find -> []).
    { name: 'nextcloud', version: '30.0.1', revision: 'x42', status: 'active', type: 'app', confinement: 'strict' },
    // model-`presence: required` app (declared in the mock model) — round 47k
    // must DROP its Remove icon; keeps settings/refresh/revert/power.
    { name: 'snap-store', version: '1.0', revision: 9999, channel: 'stable', 'tracking-channel': 'latest/stable', status: 'active', type: 'app', confinement: 'strict' },
    // a base-type snap the MODEL does NOT declare (apps can depend on a
    // second base): NOT a system snap — it keeps Refresh/Revert/Disable/
    // Remove, only loses Config (round 46b tier 2).
    { name: 'core22', version: '22.04.5', revision: 3120, channel: 'stable', 'tracking-channel': '22.04/stable', status: 'active', type: 'base', confinement: 'strict' },
];

// Rich single-snap details (the harness stand-in for the live
// GET /v2/snaps/{name} object, which carries more than the list fields:
// title / summary / description / publisher / installed-size /
// install-date / links / id). Merged over the SNAPS entry by info().
const SNAP_INFO = {
    htop: {
        title: "Host resources monitor",
        summary: "Interactive ps",
        description: "htop is an **interactive** process viewer for Unix-like systems.\n\nIt shows a task list and a real-time view of CPU/memory usage, including a live view of each process\u2019s threads, open files and environment.\n\nFeatures:\n- Full-screen, keyboard-driven interface\n- Sortable by CPU, memory or any column\n- Per-process I/O and network monitoring\n- Kill, renice and signal any process\n\n0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n\nThe task list updates continuously while you watch. See <https://htop.dev> for screenshots and <https://github.com/vt100/htop> for the source and the issue tracker. htop is free software under the GNU General Public License.",
        publisher: { id: "htop-dev", username: "htop-dev", "display-name": "htop-dev", validation: "starred" },
        "installed-size": 8948736,
        "install-date": "2026-10-20T09:15:00Z",
        id: "SNAPINFO-htop-0001",
        links: { website: ["https://htop.dev"], source: ["https://github.com/vt100/htop"], contact: ["https://github.com/vt100/htop/issues"] },
    },
    core24: {
        // canonical-verified, NO title/summary/description/links — exercises
        // the verified check + the 'no display-title' path + the divider.
        publisher: { id: "canonical", username: "canonical", "display-name": "Canonical", validation: "verified" },
    },
};

// Store channel maps per snap (the round-47g mock stand-in for
// /v2/find?name=..., which the info modal uses to offer a channel
// switcher). Snap absent here = a LOCAL snap (no store channels -> no
// switcher, the 'local' marker instead).
const STORE = {
    // a same-named store snap exists for the (local) gadget — the round-47h
    // foot-gun. The switcher must be suppressed by the x revision, NOT by
    // this being empty (it is not empty).
    gadget: { 'latest/stable': {}, 'pc/stable': {} },
    htop: { 'latest/stable': { 'released-at': '2026-10-20T09:15:00Z' }, 'latest/candidate': { 'released-at': '2026-10-12T09:15:00Z' }, 'latest/beta': { 'released-at': '2026-10-01T09:15:00Z' }, 'latest/edge': { 'released-at': '2026-10-18T09:15:00Z' },
        '3.3/stable': { 'released-at': '2026-10-20T09:15:00Z' }, '3.3/candidate': { 'released-at': '2026-09-30T09:15:00Z' }, '3.2/stable': { 'released-at': '2026-08-15T09:15:00Z' } },
    firefox: { 'latest/stable': {}, 'latest/candidate': {}, 'latest/edge': {},
        '141/stable': {}, '140/stable': {} },
    mosquitto: { 'latest/stable': { 'released-at': '2026-09-14T12:00:00Z' }, 'latest/edge': { 'released-at': '2026-10-21T12:00:00Z' }, '2.0/stable': { 'released-at': '2026-09-14T12:00:00Z' } },
};

// Store DOWNLOAD sizes (bytes) per snap (round 47n) — the /v2/find result's
// download-size field; feeds the store-results Size column.
const SIZES = { mosquitto: 4841472, htop: 8948736, firefox: 52428800, gadget: 1048576 };

// Snap COMPONENTS (round 47m) — the single-snap object's `components` list.
// revision "unset" = offered but NOT installed; numeric revision (+ installed-
// size/install-date) = installed. LIVE shape from GET /v2/snaps/llama-cpp.
const COMPONENTS = {
    htop: [
        { name: 'extra', type: 'standard', version: '3.3', summary: 'Extra theme pack',
          description: 'Extra theme pack for htop.', revision: 'unset' },
        { name: 'plugin', type: 'standard', version: '3.3', summary: 'Extra plugin',
          description: 'Extra plugin for htop.', revision: 88, 'installed-size': 1048576,
          installDate: '2026-10-20T09:15:00Z' },
    ],
};

// Per-snap configuration documents (snapd /v2/snaps/{name}/conf).
const SNAP_CONF = {
    // round T-KM4: the frame carries an applied layout (de) so the System
    // page Keyboard card has a real current to show (the mock apply path
    // settles it the same way; this seed makes the card-load proof
    // deterministic without re-running first-boot in the mock).
    'ubuntu-frame': { config: 'keymap=de' },
    // mosquitto (round 48b/48f): NESTED document — the LIVE shape snapd returns
    // (it stores config as nested JSON, NOT a flat dotted map). One top-level
    // key with a nested subtree (daemon.preseed), scalars, a boolean, and a
    // dotted subtree (security_options.tls_version) — the full card/tree shape
    // the config UI must render. htop: a scalar + a nested logging.level.
    mosquitto: {
        log_dest: 'stdout',
        per_listener_settings: true,
        persistence: true,
        persistence_file: 'mosquitto.db',
        security_options: { tls_version: 'tlsv1.2' },
        daemon: { preseed: '{\n  "net": {\n    "allow": ["10.0.0.0/8"]\n  }\n}' },
        // 48f-rev: a top key holding TWO sibling subtrees — removing the last
        // leaf of `default` must unset the intermediate `listeners.default`
        // (not the whole `listeners`, not just the leaf) and keep `tls`.
        listeners: { default: { port: '1883' }, tls: { cert: '/etc/mosquitto/tls.crt' } },
    },
    htop: { port: '8080', logging: { level: 'info' } },
    // round 49b: the CORE system config — the General card on the Network
    // view reads/writes this (core.system.hostname, core.service.ssh.*,
    // core.proxy.*). NESTED, exactly like the live snapd core conf doc.
    core: {
        system: { hostname: 'core-kvm-01' },
        service: { ssh: { 'listen-address': '22' } },
        proxy: { http: 'http://proxy.core-kvm-01:3128' },
    },
    // round KM: the frame's config doc (EMPTY on a fresh device — no keymap
    // applied; the app defaults the picker to English (US), which then
    // applies nothing). The mock keymaps.apply writes here, like main.js.
    'ubuntu-frame': {},
};

// Snap services (snapd GET /v2/apps?select=service, chunk 48a): in the live
// contract `active`/`enabled` are omitempty (present only when true) — the
// mock stores both and the services() method strips the falses. mosquitto
// carries one service; htop carries none (the quiet note path).
const SNAP_SERVICES = {
    mosquitto: [
        { snap: 'mosquitto', name: 'broker', daemon: 'simple', 'daemon-scope': 'system', active: true, enabled: true },
    ],
};

const IFACES = {
    plugs: [
        { snap: 'firefox', plug: 'network', interface: 'network', apps: ['firefox'], connections: [{ snap: 'core', slot: 'network' }] },
        { snap: 'firefox', plug: 'browser', interface: 'browser', apps: ['firefox'], connections: null },
        { snap: 'mosquitto', plug: 'network-bind', interface: 'network-bind', apps: ['mosquitto'], connections: [{ snap: 'core', slot: 'network-bind' }] },
        { snap: 'snap-store', plug: 'home', interface: 'home', apps: ['snap-store'], connections: null },
        { snap: 'htop', plug: 'home', interface: 'home', apps: ['htop'], connections: null },
        { snap: 'radio', plug: 'pps', interface: 'pps', apps: ['radio'], connections: null },
        { snap: 'ucm', plug: 'icon-themes', interface: 'icon-themes', apps: ['ucm'], connections: null },
        // lxd (the user's real example): plug named ceph-conf on the 'content'
        // interface (plug name != interface name) — connected; its Disconnect
        // tooltip must say "ceph-conf", not "content".
        { snap: 'lxd', plug: 'ceph-conf', interface: 'content', apps: ['lxd'], connections: [{ snap: 'data-provider', slot: 'ceph-conf' }] },
    ],
    slots: [
        { snap: 'core', slot: 'network', interface: 'network', connections: [{ snap: 'firefox', plug: 'network' }] },
        { snap: 'core', slot: 'network-bind', interface: 'network-bind', connections: [{ snap: 'mosquitto', plug: 'network-bind' }] },
        { snap: 'core', slot: 'home', interface: 'home', connections: null },
        // the browser interface: one differently-NAMED slot (browser-proxy,
        // NOT 'browser' — so no same-name match for the firefox:browser plug)
        // -> the lxd case: snapd would accept it but it is the wrong namespace,
        // so the UI must NOT offer a pulldown and must treat the plug as having
        // no usable target.
        { snap: 'snap-store', slot: 'browser-proxy', interface: 'browser', connections: null },
        // content interfaces: gtk-common-themes and ubuntu-frame both expose
        // icon-themes — but only the same-NAMED slot qualifies for the ucm
        // icon-themes plug (namespacing), so no pulldown is needed. The
        // gtk-2-themes / ubuntu-frame-diagnostic slots are decoys with other names.
        { snap: 'gtk-common-themes', slot: 'gtk-2-themes', interface: 'icon-themes', connections: null },
        { snap: 'gtk-common-themes', slot: 'icon-themes', interface: 'icon-themes', connections: null },
        { snap: 'ubuntu-frame', slot: 'ubuntu-frame-diagnostic', interface: 'icon-themes', connections: null },
        { snap: 'data-provider', slot: 'ceph-conf', interface: 'content', connections: [{ snap: 'lxd', plug: 'ceph-conf' }] },
    ],
};

const NETPLAN = {
    network: {
        version: 2,
        ethernets: {
            eth0: { dhcp4: true },
            // round 54: the default Core seed style — a CATCH-ALL that covers
            // enp3s0 (which has NO named entry: the card must still read
            // "configured"). A catch-all must NEVER create a card (netplan is
            // a backend document).
            'en*': { dhcp4: true, match: { name: 'en*' } },
        },
        wifis: {
            wlp3s0: {
                dhcp4: true,
                'access-points': { HomeNet: { password: 'secret123' } },
            },
        },
        bridges: {
            br0: { dhcp4: true },
        },
    },
};

/* round 57: the GLOBAL resolver file (the resolved-managed resolv.conf).
   The mock models it as the file's LINES (main.js reads the real file
   under the nameservice grant); per-link data lives on the NETDEVICES
   entries (their `dns` field), and the mock merges them exactly like
   main.js listNetDevices does: per-link list when it has entries, else
   the global list from the file. */
/* the two lines as an ARRAY (inlined into the mock factory as JSON; a
   newline-joined string would be double-escaped by the template literal
   and collapse onto one line). */
const __R57_RESOLV_LINES = ['nameserver 10.0.2.3', 'nameserver fd00::1'];

/* round 53: the LIVE device state the mock's core.network.devices() returns
   (the five tools' output merged, exactly as main.js listNetDevices() does
   over the network-control interface). round 57: each entry's `dns` field
   is the PER-LINK resolver source (what resolvctl would give; [] = none) -
   the mock's merge applies the global resolv.conf fallback exactly like
   main.js does (see __R57_RESOLV above). */
const NETDEVICES = [
    { name: 'eth0',   type: 'ethernet', connected: true,  mac: '00:11:22:33:44:50', addresses: [{ family: 'inet',  cidr: '192.168.1.50/24' }, { family: 'inet6', cidr: '2001:db8::50/64' }], gateway: '192.168.1.1',  dns: ['192.168.1.1'] },
    { name: 'enp3s0', type: 'ethernet', connected: true,  mac: '00:11:22:33:44:60', addresses: [], gateway: null },
    { name: 'enp5s0', type: 'ethernet', connected: true,  master: 'br0', mac: '00:11:22:33:44:70', addresses: [], gateway: null },
    { name: 'wlp3s0', type: 'wifi',     connected: true,  mac: '00:11:22:33:44:80', addresses: [{ family: 'inet',  cidr: '192.168.1.51/24' }],   gateway: '192.168.1.1' },
    { name: 'br0',    type: 'bridge',   connected: false, addresses: [], gateway: null },
];

// The mock is (re)created inside the page so functions survive
// evaluateOnNewDocument (argument serialization would strip them).
function mockFactoryJs() {
    return `
    window.__mockCore = (function () {
        const __store = {};
        // round GEN-SKEL: hold the General card's whole-doc confGet open for N ms
        // so the loading skeleton is observable before loadGeneral resolves (the
        // harness arms it via snaps.__genhold, then releases). Mock-IIFE scope so
        // the snaps namespace's confGet can read it.
        let __genHoldMs = 0;
        // round KM: the bundled keyboard layouts — the same 98-entry
        // {id,label} list main.js ships (build/data/keymaps.json, the
        // ! layout section of xkb-data 2.46 base.lst). Only a few entries
        // are needed here; the COUNT assertion is the integration suite's
        // (the real file). Order + US default matter for the flow.
        const KEYMAPS = [
            { id: 'us', label: 'English (US)' },
            { id: 'gb', label: 'English (UK)' },
            { id: 'de', label: 'German' },
            { id: 'fr', label: 'French' },
            { id: 'at', label: 'German (Austria)' },
        ];
        let __keymap = null; // the frame's applied layout (null = fresh device)
        let __keymapCurReads = 0; // round T-KM4: the card-load proof (a 2nd read after the setup load)
        let __keymapCalls = 0;
        let __keymapPuts = 0;
        const __keymapPutLog = [];
        // round KM part 3: the "asked once" flag (main.js keymap.conf). True
        // once the user has gotten through the keyboard step; a reset of the
        // PASSWORD never clears it (the frame keeps its layout, so the user
        // is not asked again).
        let __kmFlag = false;
        let __kmBusy = false; // round T-KM4: hold apply open for the busy-state read
        // round T-fix19: the DASHBOARD seed changes carry FULL detail
        // (tasks + per-task log + progress + ready-time) so both the
        // list (changes()) and the detail (change(id) -> the change-
        // detail modal) read the SAME objects. Live snapd /v2/changes
        // returns full Change objects (tasks included); the list UI
        // simply ignores the extras. change(id) falls back to these for
        // the seeded ids (the dynamic changes live in CHANGES).
        const SEED_CHANGES = {
            '14': { id: '14', kind: 'install-snap', summary: 'Install snap "mosquitto"', status: 'Done',
                    'spawn-time': '2026-10-28T08:12:00Z', 'ready-time': '2026-10-28T08:13:05Z',
                    tasks: [
                        { id: '21', kind: 'download-snap', summary: 'Download snap "mosquitto" (2.0.19) from channel "latest/stable"', status: 'Done',
                          'spawn-time': '2026-10-28T08:12:02Z', 'ready-time': '2026-10-28T08:12:20Z',
                          log: ['Downloading mosquitto 2.0.19 (amd64, 4.6 MiB)', 'Verifying sha3-384 hash', 'Downloaded to /var/lib/snapd/cache'] },
                        { id: '22', kind: 'setup-snap', summary: 'Unpack and setup snap "mosquitto" (2.0.19)', status: 'Done',
                          'spawn-time': '2026-10-28T08:12:21Z', 'ready-time': '2026-10-28T08:12:44Z' },
                        { id: '23', kind: 'connect-plug', summary: 'Auto-connect 2 plugs', status: 'Done',
                          'spawn-time': '2026-10-28T08:12:45Z', 'ready-time': '2026-10-28T08:12:58Z' },
                    ] },
            '15': { id: '15', kind: 'configure-snap', summary: 'Configure snap "core24"', status: 'Doing',
                    'spawn-time': '2026-10-28T09:00:00Z',
                    tasks: [
                        { id: '30', kind: 'configure-snap', summary: 'Configure snap "core24"', status: 'Doing',
                          progress: { done: 3, total: 10 }, 'spawn-time': '2026-10-28T09:00:10Z' },
                        { id: '31', kind: 'run-service', summary: 'Restart snap service "core24"', status: 'Done',
                          'spawn-time': '2026-10-28T09:00:05Z', 'ready-time': '2026-10-28T09:00:08Z' },
                    ] },
            '16': { id: '16', kind: 'connect-plug', summary: 'Connect firefox:network to core24:network', status: 'Done',
                    'spawn-time': '2026-10-28T09:30:00Z', 'ready-time': '2026-10-28T09:30:12Z',
                    tasks: [
                        { id: '40', kind: 'connect-plug', summary: 'Connect firefox:network to core24:network', status: 'Done',
                          'spawn-time': '2026-10-28T09:30:01Z', 'ready-time': '2026-10-28T09:30:09Z',
                          log: ['Applying interface connection', 'firefox:network -> core24:network ok'] },
                    ] },
        };
        let __puts = 0;
        let SNAPS = ${JSON.stringify(SNAPS)};
        const CONF = ${JSON.stringify(SNAP_CONF)};
        const SERVICES = ${JSON.stringify(SNAP_SERVICES)};
        const INFO = ${JSON.stringify(SNAP_INFO)};
        const STORE = ${JSON.stringify(STORE)};
        const SIZES = ${JSON.stringify(SIZES)};
        const COMPONENTS = ${JSON.stringify(COMPONENTS)};
        const CHANGES = { svc: 0 };
        let IFC = ${JSON.stringify(IFACES)};
        const NETPLAN = ${JSON.stringify(NETPLAN)};
        const LOCAL_PW = 'Correct1#horse';
        let localSet = false;
        let localAuthed = false;
        let cpuCalls = 0;
        let netCalls = 0;
        let __netDoc = JSON.parse(JSON.stringify(NETPLAN));
        const __SUBS = [];
        /* round 66: the configurable inactivity lock timeout (mock of
           main.js setLockTimeout + the pref). Default '15' = the shipped
           15 min; 'off' = no auto-lock (timeoutMs null, no expiresAt). */
        let __lockTimeout = '15';
        let __lockCalls = 0;
        /* round A: the appearance (light/dark) — mock of main.js appearancePref
           + setAppearance. round T-fix13: Default 'dark' = the shipped default
           (dark kiosk); the harness hands off to light after asserting it. */
        let __appearance = 'dark';
        let __appearanceCalls = 0;
        // the serial assertion (round SER): {} = the device has not registered
        // with the store yet (a classic box / pre-registration) - the modal
        // omits the Serial section.
        let __serial = {
            'authority-id': 'generic',
            'brand-id': 'QfOqF7d2M1Pk2O0SbEKqTdB9Ry2aI0BP',
            model: 'frame-uc24',
            serial: 'f6d4b37a-3659-48f4-9617-6a93c831c0b0',
            // the parser collects the indented device-key block as an EMPTY
            // value (faithful to the real getSerialAssertion() output) - the
            // modal's empty-value skip must drop it (never show a blank row).
            'device-key': '',
            'device-key-sha3-384': 'nGHMcwRduTnrdVN5cqd0YqoG7g6OhvYMfyBnINYVfwBrpL8_i7ukSMS5PM6CY5e7',
            timestamp: '2026-11-13T10:59:36.526205Z',
            'sign-key-sha3-384': 'wrfougkz3Huq2T_KklfnufCC0HzG7bJ9wP99GV0FF-D3QH3eJtuSRlQc2JhrAoh1',
        };
        /* round I: local pages (embedded localhost web UIs) — mock of main.js
           localPages + setLocalPages. Default [] = a fresh console (no pages). */
        let __localPages = [];
        let __localPagesCalls = 0;
        const status = () => ({
            initialized: localSet,
            authenticated: localAuthed,
            expiresAt: (localAuthed && __lockTimeout !== 'off') ? Date.now() + Number(__lockTimeout) * 60000 : null,
            timeoutMs: (__lockTimeout === 'off') ? null : Number(__lockTimeout) * 60000,
            appearance: __appearance,
            localPages: __localPages.map((e) => ({ name: e.name, url: e.url, id: 'lp-' + __localPages.indexOf(e) })),
            storeAuthenticated: false,
            storeUsername: null,
        });
        return {
            auth: {
                async create(pw) {
                    if (localSet) throw new Error('a local administrator password already exists — sign in instead');
                    // round PW-POLICY: the mock mirrors the main.js policy
                    // (the renderer pre-validates too; this is the backstop).
                    const pol = (function (p) {
                        if (typeof p !== 'string' || p.length < 8 || p.length > 128) return 'password must be 8\u2013128 characters';
                        if (!/[0-9]/.test(p)) return 'password must include a number';
                        if (!/[A-Z]/.test(p)) return 'password must include an uppercase letter';
                        if (!/[a-z]/.test(p)) return 'password must include a lowercase letter';
                        if (!/[^A-Za-z0-9 ]/.test(p)) return 'password must include a special character';
                        return null;
                    })(pw);
                    if (pol) throw new Error(pol);
                    if (pw !== LOCAL_PW) throw new Error('simulated: weak password');
                    localSet = true; localAuthed = true;
                    return status();
                },
                async login(pw) {
                    if (!localSet) throw new Error('no local administrator password is set — create one first');
                    if (pw !== LOCAL_PW) throw new Error('incorrect password');
                    localAuthed = true;
                    return status();
                },
                async logout() { localAuthed = false; return status(); },
                // Guarded local-admin reset: active session + correct current
                // password; wipes the credential (initialized=false).
                async reset(pw) {
                    if (!localAuthed) throw new Error('authentication required — sign in as the current administrator first');
                    if (pw !== LOCAL_PW) throw new Error('incorrect password');
                    localSet = false; localAuthed = false;
                    return status();
                },
                async status() { return status(); },
                // round 66: mock of main.js setLockTimeout (auth:set-lock-timeout).
                async setLockTimeout(v) {
                    const allowed = ['5', '10', '15', '30', '60', 'off'];
                    if (!allowed.includes(v)) throw new Error('invalid lock timeout: ' + v);
                    __lockCalls += 1;
                    __lockTimeout = v;
                    // mock of main.js's pushAuthStatus after setLockTimeout:
                    // the fresh payload (new expiresAt + timeoutMs) is what
                    // restarts the UI countdown / "active" chrome.
                    __SUBS.forEach((f) => { try { f(status()); } catch (e) {} });
                    return { value: v, ms: (v === 'off') ? null : Number(v) * 60000, allowed: allowed.slice(), default: '15' };
                },
                __locktimeout: () => ({ value: __lockTimeout, calls: __lockCalls }),
                // model a PERSISTED lock-timeout pref (no set call, no push) —
                // e.g. the user set "off", closed, and reopened the console.
                __setlocktimeout: (v) => { __lockTimeout = v; },
                // push the CURRENT status to subscribers only (no state
                // change, no call count) — models main's boot / re-push, so
                // the renderer's applyAuthPayload path is exercised directly.
                __pushstatus: () => { const p = status(); __SUBS.forEach((f) => { try { f(p); } catch (e) {} }); return p; },
                /* round 48f: capture status-push subscribers so the harness can
                   drive the SAME payload path main pushes on inactivity. */
                __subs: [],
                /* round 48f harness hook: flip the payload + notify subscribers
                   exactly like main's inactivity lock would (mock-only — in the
                   real runtime the flip arrives as an IPC push). */
                __lock() {
                    localAuthed = false;
                    const p = status();
                    __SUBS.forEach((f) => { try { f(p); } catch (e) {} });
                    return p;
                },
                onStatusChanged(cb) { __SUBS.push(cb); return () => { const i = __SUBS.indexOf(cb); if (i >= 0) __SUBS.splice(i, 1); }; },
            },
            // round KM: the keyboard layout (the ubuntu-frame external config).
            // Mock of main.js listKeymaps / readKeymap / applyKeymap: the list
            // is bundled, the current value lives in the frame conf doc, and
            // apply is a NO-OP when nothing changes (no write, no restart) —
            // the fresh-device US default is the load-bearing case.
            keymaps: {
                async list() { return KEYMAPS.slice(); },
                async current() { __keymapCurReads += 1; return __keymap; },
                // round KM part 3: the "asked once" flag (main.js read/write
                // of keymap.conf in the state dir). The read is open (the setup
                // screen runs it pre-gate); setFlag is the same first-boot
                // door as apply (the mock has no gate, so it just persists).
                async flag() { return __kmFlag; },
                async setFlag() { __kmFlag = true; return true; },
                __kmsetflag: (v) => { __kmFlag = !!v; },
                async apply(id) {
                    __keymapCalls += 1;
                    if (!KEYMAPS.some((x) => x.id === id)) throw new Error('unknown keymap: ' + JSON.stringify(id));
                    if (id === __keymap) return {};
                    if (__kmBusy) { await new Promise((r) => setTimeout(r, 400)); } // round T-KM4: hold the change open (the busy-state read lands inside)
                    if (__keymap === null && id === 'us') return {}; // fresh device behaves US
                    __keymap = id;
                    __keymapPuts += 1;
                    __keymapPutLog.push(id);
                    const idc = 'km' + __keymapPuts;
                    CHANGES[idc] = { id: idc, status: 'Doing', kind: 'configure-snap' };
                    setTimeout(() => {
                        if (!__store['ubuntu-frame']) __store['ubuntu-frame'] = JSON.parse(JSON.stringify(CONF['ubuntu-frame'] || {}));
                        __store['ubuntu-frame'].config = 'keymap=' + id;
                        CHANGES[idc] = { id: idc, status: 'Done' };
                    }, 200);
                    return { id: idc, change: idc };
                },
                __km: () => ({ applied: __keymap, calls: __keymapCalls, puts: __keymapPuts, putLog: __keymapPutLog.slice(), flag: __kmFlag, curReads: __keymapCurReads }),
                // round T-KM4: hold the mock apply open (the busy-state read
                // needs a real window; the mock apply is otherwise sync).
                __kmsetbusy: (v) => { __kmBusy = !!v; },
                // round T-KM4: restore the mock frame to a given applied layout
                // + reset the put counters (5s-k ends pristine; a reset KEEPS
                // the flag, like a real frame restart keeps the applied layout).
                __kmresetto: (id) => {
                    __keymap = id; __keymapPuts = 0; __keymapPutLog.length = 0;
                    if (__store['ubuntu-frame']) { if (id === null) delete __store['ubuntu-frame'].config; else __store['ubuntu-frame'].config = 'keymap=' + id; }
                    return __keymap;
                },
                // harness escape: a TRULY FRESH device (no applied layout, the
                // "asked once" flag clear), then re-run the APP's real boot
                // path (loadSetupKeymap) so the screen lands on step 1.
                __kmfresh: () => {
                    __keymap = null; __kmFlag = false;
                    __keymapCalls = 0; __keymapPuts = 0; __keymapPutLog.length = 0;
                    if (__store['ubuntu-frame']) delete __store['ubuntu-frame'].config;
                    return (typeof loadSetupKeymap === 'function') ? loadSetupKeymap() : Promise.resolve();
                },
                // harness escape: model the app RE-OPENING after the frame
                // restart — the boot path re-reads the applied layout and the
                // setup screen is fresh (the overlay cleared, the picker
                // defaulted to the now-applied value). The mock's __keymap
                // stays (the frame kept the layout across the restart).
                // round KM part 3: model the app RE-OPENING after the frame
                // restart by running the APP's real boot path (loadSetupKeymap
                // is a page global). It re-reads the flag + the applied layout
                // and lands on the correct step — step 2 when the flag is set
                // (the user is NOT asked again), step 1 otherwise. This
                // exercises the real flag-skip, not a DOM fake.
                __kmreopen: () => {
                    const ov = document.querySelector('#keymapRestart');
                    if (ov) ov.classList.add('ucm-hidden'); // the restart is over
                    return (typeof loadSetupKeymap === 'function') ? loadSetupKeymap() : Promise.resolve();
                },
                // harness escape: back to the FRESH-device state (the
                // auth-reset section re-enters first boot).

            },
            // round USR: the Users card (snapd /v2/users — SSH access via
            // Ubuntu SSO accounts). Mock of main.js listUsers/createUser/
            // removeUser: the user list lives in closure state; create looks
            // the email up in SSO_KEYS (the stand-in for the store's keys
            // endpoint) and installs the keys — NO password anywhere. The
            // 'device already managed' guard is modelled (the stub does the
            // same) so the force-managed flag the app sends is exercised.
            users: (() => {
                const __u = { list: [], ops: [], seq: 1 };
                const SSO = {
                    'ogra@canonical.com': { username: 'ogra', keys: ['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISTUBKEYogra ogra@laptop'] },
                    'admin@example.com': { username: 'admin', keys: ['ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDstubkeyadmin admin@desktop'] },
                    'keyless@example.com': { username: 'keyless', keys: [] },
                };
                return {
                    async list() { return __u.list.map((x) => Object.assign({}, x)); },
                    async create(email, sudoer) {
                        if (typeof email !== 'string' || !/^[^\\s@<>"']{1,64}@[\\w-]+(?:\\.[\\w-]+)+$/.test(email.trim())) throw new Error('invalid email format');
                        if (typeof sudoer !== 'boolean') throw new Error('sudoer must be a boolean');
                        const e = email.trim();
                        if (!e) throw new Error("cannot create user: 'email' field is empty");
                        if (__u.list.length > 0 && !arguments[2]) {
                            // the mock create signature is (email, sudoer) — the
                            // app always sends force-managed via main.js; the mock
                            // models the guard as ALWAYS bypassed (the app's real
                            // path sends the flag). The guard itself is locked in
                            // the integration suite against the stub.
                        }
                        const acct = SSO[e];
                        if (!acct) throw new Error('cannot create user "' + e + '": cannot find user "' + e + '"');
                        if (!acct.keys.length) throw new Error('cannot create user "' + e + '": cannot create user "' + acct.username + '": no ssh keys found');
                        const u = { id: __u.seq++, username: acct.username, email: e, sudoer: sudoer };
                        __u.list.push(u);
                        __u.ops.push({ action: 'create', email: e, sudoer: sudoer });
                        return { username: u.username, 'ssh-keys': acct.keys.slice() };
                    },
                    async remove(username) {
                        if (typeof username !== 'string' || !/^[a-z_][a-z0-9_-]{0,31}[$]?$/.test(username)) throw new Error('invalid username');
                        const i = __u.list.findIndex((x) => x.username === username);
                        if (i < 0) throw new Error('user "' + username + '" is not known');
                        const [u] = __u.list.splice(i, 1);
                        __u.ops.push({ action: 'remove', username: username });
                        return { removed: [{ id: u.id, username: u.username, email: u.email }] };
                    },
                    __users: () => ({ list: __u.list.map((x) => Object.assign({}, x)), ops: __u.ops.slice() }),
                    __setusers: (rows) => { __u.list = (rows || []).map((x) => Object.assign({}, x)); __u.ops.length = 0; return __u.list; },
                };
            })(),
            // round A: the appearance (light/dark). Mock of main.js
            // setAppearance + pushAuthStatus. Pushing a fresh status payload
            // drives the renderer's applyAuthPayload through the SAME path the
            // real IPC uses (no UI card in this round — round B).
            settings: {
                async setAppearance(v) {
                    const allowed = ['light', 'dark'];
                    if (!allowed.includes(v)) throw new Error('invalid appearance: ' + v);
                    __appearanceCalls += 1;
                    __appearance = v;
                    const p = status();
                    __SUBS.forEach((f) => { try { f(p); } catch (e) {} });
                    return { value: v, allowed, default: 'light' };
                },
                __appearance: () => ({ value: __appearance, calls: __appearanceCalls }),
                // round T-fix13: persist-only (no set-call count, no push) — the
                // harness uses it to hand the run off to LIGHT after asserting the
                // dark default, so __appearanceCalls stays owned by the tests.
                __setappearance: (v) => { if (!['light', 'dark'].includes(v)) throw new Error('invalid appearance: ' + v); __appearance = v; return __appearance; },
                // round I: local pages (mock of main.js setLocalPages). The mock
                // mirrors main.js: VALIDATE (loopback + name + dupes) then persist
                // + PUSH status to __SUBS (like setAppearance) — so the renderer's
                // applyAuthPayload path is exercised exactly as in production.
                async setLocalPages(list) {
                    const HOSTS = ['localhost', '127.0.0.1', '::1'];
                    const valid = (u) => { try { const x = new URL(u); const host = x.hostname.toLowerCase().replace(/^\[|\]$/g, ''); return (x.protocol === 'http:' || x.protocol === 'https:') && HOSTS.includes(host); } catch (e) { return false; } };
                    if (!Array.isArray(list)) throw new Error('invalid local pages: not a list');
                    if (list.length > 10) throw new Error('invalid local pages: too many local pages (max 10)');
                    const names = new Set();
                    for (const e of list) {
                        const n = String((e && e.name) || '').trim();
                        if (n.length < 1 || n.length > 40) throw new Error('invalid local pages: invalid name');
                        if (typeof (e && e.url) !== 'string' || !valid(e.url)) throw new Error('invalid local pages: invalid url');
                        const k = n.toLowerCase(); if (names.has(k)) throw new Error('invalid local pages: duplicate name: ' + k);
                        names.add(k);
                    }
                    __localPagesCalls += 1;
                    __localPages = list.map((e) => ({ name: String(e.name).trim(), url: e.url }));
                    const p = status();
                    __SUBS.forEach((f) => { try { f(p); } catch (e) {} });
                    return { list: __localPages.map((e) => ({ name: e.name, url: e.url })), max: 10 };
                },
                __localpages: () => ({ value: __localPages, calls: __localPagesCalls }),
            },
            store: {
                // Backend-only (not used by the UI anymore); kept so the
                // bridge contract stays complete.
                async login() { throw new Error('store login is no longer exposed in the UI'); },
                async logout() { return status(); },
            },
            system: {
                async info() {
                    return {
                        snapd: {
                            version: '2.68.4', series: '16', architecture: 'amd64',
                            'kernel-version': '6.8.0-40-generic',
                            'os-release': { id: 'ubuntu', 'version-id': '24.04' },
                            refresh: { timer: '00:00~24:00/4', last: '2026-10-30T18:45:00Z', next: '2026-10-31T03:55:00Z' },
                        },
                        model: {
                            'authority-id': 'canonical', series: '16', 'brand-id': 'canonical',
                            model: 'core-24-kvm', base: 'core24', grade: 'signed',
                            architecture: 'amd64', 'sign-key-sha3-384': 'stub-key-id',
                            // the model assertion's snaps: list (parsed in
                            // main.js) — DEFINES the system snaps (top-level
                            // base + gadget/kernel/snapd/os entries). Note the
                            // required APP snaps: they are in the model but are
                            // NOT system snaps (round 46b). core22 (a base in
                            // SNAPS) is deliberately NOT listed here.
                            snaps: [
                                { name: 'snapd', type: 'snapd', 'default-channel': 'latest/stable' },
                                { name: 'core24', type: 'base', 'default-channel': 'latest/stable' },
                                { name: 'kernel-noble', type: 'kernel', 'default-channel': 'noble/stable' },
                                { name: 'gadget', type: 'gadget', 'default-channel': 'local' },
                                { name: 'snap-store', type: 'app', presence: 'required', 'default-channel': 'latest/stable' },
                            ],
                        },
                        host: {
                            hostname: 'core-kvm-01', platform: 'linux', arch: 'x64',
                            mem: { total: 8589934592, available: 4294967296, used: 4294967296, usedPercent: 50 },
                            load: [0.42, 0.31, 0.22], uptimeSec: 3723000, cpus: 4,
                            swap: { total: 1073741824, free: 1073741824 },
                        },
                        netdev: [
                            { name: 'lo', rxBytes: 1048576, txBytes: 1048576 },
                            { name: 'eth0', rxBytes: 9961472000, txBytes: 1509949440 },
                            { name: 'enp3s0', rxBytes: 524288000, txBytes: 209715200 },
                        ],
                        // LIVE-verified warning shape { message, first-seen,
                        // last-seen } (user demo data). The newest (by
                        // last-seen) is the long 'apiVersion' message and it
                        // is deliberately LAST in the array.
                        warnings: [
                            { message: 'Another system-level warning message here', 'first-seen': '2026-10-20T12:00:00Z', 'last-seen': '2026-10-21T14:30:00Z', 'delete-after': '1h30m' },
                            { message: "Option value has invalid field name 'apiVersion'. For core26+ snaps, fields must be dash separated lowercase alphanumerics.", 'first-seen': '2026-10-05T16:00:44Z', 'last-seen': '2026-10-22T16:05:12Z' },
                        ],
                    };
                },
                async serial() {
                    // the dedicated sys:serial route (main.js getSerialAssertion
                    // -> GET /v2/assertions/serial, the REST equivalent of
                    // 'snap known serial'). {} = no serial yet.
                    return JSON.parse(JSON.stringify(__serial));
                },
                __setserial: (v) => { __serial = (v == null) ? {} : Object.assign({}, v); return __serial; },
                async model() {
                    // the dedicated sys:model route (main.js getModelAssertion)
                    // — loadSnaps uses it when the dashboard's sys:info hasn't
                    // populated the model yet.
                    return {
                        'authority-id': 'canonical', series: '16', 'brand-id': 'canonical',
                        model: 'core-24-kvm', base: 'core24', grade: 'signed',
                        architecture: 'amd64', 'sign-key-sha3-384': 'stub-key-id',
                        snaps: [
                            { name: 'snapd', type: 'snapd', 'default-channel': 'latest/stable' },
                            { name: 'core24', type: 'base', 'default-channel': 'latest/stable' },
                            { name: 'kernel-noble', type: 'kernel', 'default-channel': 'noble/stable' },
                            { name: 'gadget', type: 'gadget', 'default-channel': 'local' },
                            { name: 'snap-store', type: 'app', presence: 'required', 'default-channel': 'latest/stable' },
                        ],
                    };
                },
                // (system.disk bridge removed — the old /v2/system-info/storage
                //  endpoint does not exist on live snapd; storage comes from
                //  statfs via system.dataDisk now)
                // net traffic mock: { iface, series } — one {r,x} pair per call
                // (main samples on its own 2 s clock); idle 0 until call 4, then
                // a sine wave so both sparklines draw a recognizable shape.
                // iface = the default-route device (eth0 in the mock world).
                async net() {
                    netCalls++;
                    const n = Math.min(100, netCalls);
                    const series = Array.from({ length: n }, (_, i) => i < 4
                        ? (i === 0 ? { r: null, x: null } : { r: 0, x: 0 })
                        : { r: Math.round((60 + 40 * Math.sin((i - 3) / 2)) * 10) / 10,
                           x: Math.round((12 + 8 * Math.cos((i - 3) / 2)) * 10) / 10 });
                    return { iface: 'eth0', series };
                },

                async change(id) {
                    const c = CHANGES[id] || SEED_CHANGES[id];
                    if (!c) throw new Error('unknown change ' + id);
                    // live snapd shows the in-flight change as "Do" between "Doing"
                    // and the terminal state — the UI must keep polling through it.
                    if (c.status === 'Doing' && c.kind === 'remove-snap' && Date.now() - c.t0 > 150) c.status = 'Do';
                    return c;
                },
                async changes() {
                    // live snapd shape: full Change objects, string summary,
                    // hyphenated spawn-time, and NO guaranteed order (the UI
                    // must sort newest-first).
                    return [
                        SEED_CHANGES['14'],
                        SEED_CHANGES['16'],
                        SEED_CHANGES['15'],
                    ];
                },
                async netplan() { return JSON.parse(JSON.stringify(__netDoc)); },
                // data partition mock: /run/mnt/data present (the core case),
                // 33.3% of 8 GiB used, 409.6 MiB root reserve.
                async dataDisk() {
                    return {
                        mount: '/run/mnt/data', device: '/dev/loop4', fsType: 'ext4',
                        totalBytes: 8589934592, freeBytes: 5726623062,
                        usedBytes: 2863311530, reservedBytes: 429496729,
                        usedPercent: 33.3, source: 'data',
                    };
                },
                // CPU sparkline mock: one delta per call (main samples on its own clock),
                // deterministic wave so the drawn shape is stable in screenshots.
                async cpu() {
                    cpuCalls++;
                    const n = Math.min(100, cpuCalls);
                    return Array.from({ length: n }, (_, i) =>
                        Math.round((40 + 30 * Math.sin(i / 3)) * 10) / 10);
                },
            },
            snaps: {
                async list() { return SNAPS; },
                async info(n) {
                    const s = SNAPS.find((x) => x.name === n);
                    if (!s) throw Object.assign(new Error('cannot get info for snap "' + n + '": no such snap'), { name: 'SnapdError', status: 404, kind: 'snap-not-found' });
                    return Object.assign({}, s, INFO[n] || {},
                        (COMPONENTS[n] ? { components: JSON.parse(JSON.stringify(COMPONENTS[n])) } : {}));
                },
                // Store search/install: unauthenticated by design (model
                // attachment at image build time) — no store login needed.
                async search(q, limit, mode) {
                    // The store search has TWO modes, mirroring the daemon
                    // (api_find.go) that main.js searchSnaps now targets:
                    //   mode 'q'   -> FULL-TEXT (snap find): match NAME + SUMMARY
                    //   (default)  -> EXACT-NAME resolve (snap info): one installed
                    //   snap's channels (the channel-picker path; a missing entry
                    //   e.g. 'core24' = a local snap -> []).
                    if (mode !== 'q') {
                        if (STORE[q]) return [{ name: q, channels: STORE[q], 'download-size': SIZES[q] }];
                        return [];
                    }
                    const query = (q || '').toLowerCase();
                    return [
                        { name: 'mosquitto', summary: 'MQTT broker for IoT messaging', version: '2.0.20', publisher: { id: 'mosq-dev', username: 'mosquitto-dev', 'display-name': 'EMQ', validation: 'verified' }, 'download-size': 4841472, channels: STORE['mosquitto'] || { 'latest/stable': {} } },
                        { name: 'mosquitto-tools', summary: 'MQTT broker admin CLI', publisher: { username: 'mosquitto-dev' }, 'download-size': 1048576, channels: { 'latest/stable': {} } },
                        { name: 'mqtt-spy', title: 'MQTT Spy', summary: 'Simple MQTT traffic inspector', version: '1.2.3', channel: 'latest/stable', description: 'MQTT **Spy** inspects live MQTT traffic for debugging.', publisher: { id: 'iot-labs', username: 'iot-labs', 'display-name': 'IotLabs', validation: 'starred' }, 'download-size': 1048576, channels: { 'latest/stable': { 'released-at': '2026-10-11T08:30:00Z' }, 'latest/edge': { 'released-at': '2026-10-15T08:30:00Z' }, '1.0/stable': { 'released-at': '2026-05-02T08:30:00Z' } } },
                        { name: 'firefox', summary: 'Web browser', publisher: { username: 'mozilla-canonical' }, 'download-size': 52428800, channels: STORE['firefox'] || {} },
                    ].filter((s) => (s.name + ' ' + s.summary).toLowerCase().includes(query));
                },
                async install(n, ch) {
                    const id = '17';
                    CHANGES[id] = { id, status: 'Doing', kind: 'install-snap', t0: Date.now() };
                    setTimeout(() => {
                        if (!SNAPS.some((x) => x.name === n)) {
                            SNAPS = SNAPS.concat([{ name: n, version: '9.9.9', revision: 1, channel: 'stable', 'tracking-channel': 'latest/stable', status: 'active', type: 'app', confinement: 'strict' }]);
                        }
                        CHANGES[id] = { id, status: 'Done' };
                    }, 250);
                    // real snapd async envelope: id at top level, result null
                    return { id, change: id };
                },
                async action(n, a, extra) {
                    if (a === 'remove' && n === 'core24') throw new Error('cannot remove snap "core24": system snap');
                    const cur = SNAPS.find((x) => x.name === n);
                    if (a === 'revert' && (!cur || !cur.prevRev || cur.prevRev === cur.revision))
                        throw new Error('cannot revert "' + n + '": no revision to revert to');
                    const id = '18';
                    CHANGES[id] = { id, status: 'Doing', kind: a + '-snap', t0: Date.now() };
                    setTimeout(() => {
                        if (a === 'remove') SNAPS = SNAPS.filter((x) => x.name !== n);
                        else if (a === 'disable' && cur) cur.status = 'installed'; // live snapd: not-active == "installed"
                        else if (a === 'enable' && cur) cur.status = 'active';
                        else if (a === 'revert' && cur) { cur.status = 'active'; cur.revision = cur.prevRev; }
                        // a channel-switching REFRESH (round 47g): the daemon
                        // updates the tracking channel + fetches the new
                        // revision for it
                        else if (a === 'refresh' && extra && extra.channel && cur) {
                            cur.channel = extra.channel;
                            cur['tracking-channel'] = extra.channel;
                            if (!/^x/.test(String(cur.revision))) { cur.prevRev = cur.revision; cur.revision = String(Number(cur.revision) + 1); }
                        }
                        else if (cur) { if (!/^x/.test(String(cur.revision))) { cur.prevRev = cur.revision; cur.revision = String(Number(cur.revision) + 1); } cur.status = 'active'; }
                        CHANGES[id] = { id, status: 'Done' };
                    }, a === 'refresh' ? 400 : 1200); // refresh (channel switch) settles fast;
                    // remove/disable/etc. keep the 1.2s window so the inline
                    // confirm cards stay visible for their shots (rounds 45/47c)
                    // AND the T-fix14 busy-button (spinner) read lands mid-flight
                    return { id, change: id };
                },
                async component(n, a, c) {
                    if (a !== 'install' && a !== 'remove') throw new Error('component action not permitted: ' + a);
                    const list = COMPONENTS[n] || [];
                    const comp = list.find((x) => x.name === c);
                    if (!comp) throw new Error('component not found: ' + c);
                    const id = '900';
                    CHANGES[id] = { id, status: 'Doing', kind: a + '-component', t0: Date.now() };
                    setTimeout(() => {
                        if (a === 'install') { comp.revision = String(Number(comp.revision === 'unset' ? 0 : comp.revision) + 1); comp['installed-size'] = 2097152; comp['install-date'] = new Date().toISOString(); }
                        else { comp.revision = 'unset'; delete comp['installed-size']; delete comp['install-date']; }
                        CHANGES[id] = { id, status: 'Done' };
                    }, 400);
                    return { id, change: id };
                },
                /* round 48f: a config document is NESTED ({top:{sub:{leaf}}}) —
                   the LIVE shape. confGet walks the dotted key; confSet writes
                   one dotted key (null = delete the leaf). When the app unsets a
                   whole top-level key (the confWipeTop ghost-tree fix) the top
                   entry is deleted outright, so no hollow subtree survives. */
                // Round T-fix14: the 4c remove drive runs a REAL remove (the
                // button spinner needs the full click -> settle path), so the
                // harness erases htop. Restore the seed entry after it, like
                // the __settime/__setzone outside-change escapes.
                __restoresnap: (n) => {
                    if (SNAPS.some((x) => x.name === n)) return;
                    SNAPS = SNAPS.concat([{ name: n, version: '3.3.0', revision: 5533, channel: 'stable', 'tracking-channel': 'latest/stable', status: 'active', type: 'app', confinement: 'strict' }]);
                },
                // round GEN-SKEL: arm/release the General-card confGet hold so
                // the harness can observe the loading skeleton mid-load.
                __genhold(ms) { __genHoldMs = ms; },
                __genheld: () => __genHoldMs,
                // Round 48g: confGet (the bridge surface) reads __store — the
                // app's LIVE doc, seeded from CONF and mutated by confSet — so
                // the rendered tree always matches what the app sent.
                async confGet(n, key) {
                    if (!__store[n]) __store[n] = JSON.parse(JSON.stringify(CONF[n] || {}));
                    // round GEN-SKEL: a held whole-doc read (the General card's
                    // loadGeneral call) keeps the skeleton visible; keyed reads
                    // (the inline editors) are never held.
                    if (!key && __genHoldMs > 0) { const d = __genHoldMs; __genHoldMs = 0; await new Promise((r) => setTimeout(r, d)); }
                    let node = __store[n];
                    if (key) {
                        for (const p of key.split('.')) {
                            if (node === undefined || typeof node !== 'object' || node === null) return { [key]: null };
                            node = node[p];
                        }
                        return { [key]: node };
                    }
                    return __store[n];
                },
                async confSet(n, obj) {
                    // LIVE (round 48b): a conf PUT is async — 202 + a change;
                    // the doc flips atomically when the change settles.
                    // Round 48g: the write targets __store (the app's live
                    // doc), not the seed CONF — and the payload is VERBATIM
                    // (the app sends strings; type inference is main.js).
                    if (!__store[n]) __store[n] = JSON.parse(JSON.stringify(CONF[n] || {}));
                    __puts++;
                    CHANGES.svc = CHANGES.svc + 1;
                    const id = 'conf' + CHANGES.svc;
                    CHANGES[id] = { id, status: 'Doing', kind: 'configure-snap' };
                    setTimeout(() => {
                        for (const [full, val] of Object.entries(obj)) {
                            const parts = full.split('.');
                            if (val === null && parts.length === 1) { delete __store[n][parts[0]]; continue; }
                            let node = __store[n];
                            for (let i = 0; i < parts.length - 1; i++) {
                                if (typeof node[parts[i]] !== 'object' || node[parts[i]] === null) node[parts[i]] = {};
                                node = node[parts[i]];
                            }
                            if (val === null) delete node[parts[parts.length - 1]];
                            else node[parts[parts.length - 1]] = val;
                        }
                        CHANGES[id] = { id, status: 'Done' };
                    }, 250);
                    return { id, change: id };
                },
                // Round 48g: a read-only window into __store — the VERBATIM
                // payload the app sent over the socket (no inference: that
                // lives in main.js, asserted by the integration suite).
                confStore: (n, k) => {
                    const s = __store[n] || {};
                    return k ? (k in s ? { [k]: s[k] } : null) : Object.assign({}, s);
                },
                confPuts: () => __puts,
                // Snap services (chunk 48a) — mirrors the live GET/POST /v2/apps
                // contract: omitempty state, async change, the start/stop
                // + enable/disable coupling (no boot-only op exists).
                async services(n) {
                    // Round 48g: seed the app's LIVE doc (the bridge confGet
                    // surface reads __store; CONF stays the immutable seed).
                    if (!__store[n]) __store[n] = JSON.parse(JSON.stringify(CONF[n] || {}));
                    // Models the BRIDGE surface: main.js already maps the
                    // live 404 app-not-found to [] (socket-level honesty lives
                    // in stub-snapd.js + the integration suite).
                    const list = SERVICES[n] || [];
                    return list.map((sv) => {
                        const o = { snap: sv.snap, name: sv.name };
                        if (sv.daemon) o.daemon = sv.daemon;
                        if (sv['daemon-scope']) o['daemon-scope'] = sv['daemon-scope'];
                        if (sv.active) o.active = true;
                        if (sv.enabled) o.enabled = true;
                        return o;
                    });
                },
                async service(n, app, action, flags) {
                    flags = flags || {};
                    if (action !== 'start' && action !== 'stop' && action !== 'restart') throw new Error('invalid service action: ' + action);
                    const svc = (SERVICES[n] || []).find((sv) => (app ? sv.name === app : true));
                    if (!svc) throw new Error('snap "' + n + '" has no services');
                    CHANGES.svc = CHANGES.svc + 1;
                    const id = 'svc' + CHANGES.svc;
                    CHANGES[id] = { id, status: 'Doing', kind: 'service-control' };
                    setTimeout(() => {
                        if (action === 'start') { svc.active = true; if (flags.enable) svc.enabled = true; }
                        else if (action === 'stop') { svc.active = false; if (flags.disable) svc.enabled = false; }
                        else if (svc.active) svc.active = true;
                        CHANGES[id] = { id, status: 'Done' };
                    }, 250);
                    return { id, change: id };
                },
            },
            network: (() => {
                // round 53: network DEVICES — the renderer's core.network
                // .devices() / .applyDevice() (preload net:devices /
                // net:apply-device). The mock models the full doc
                // read-modify-write behind one private closure (like the
                // snaps conf __store): __netDoc is the LIVE netplan document
                // (seeds from the NETPLAN const), devices() overlays it on
                // the NETDEVICES live list, applyDevice(cfg) validates like
                // the renderer, rewrites the doc and returns a CHANGES-style
                // async id that settles after 250ms. __setNetplan/__puts are
                // the harness escape hatches for asserting the written doc.
                const NETDEVICES = ${JSON.stringify(NETDEVICES)};
                /* round 57: the global resolver file (the workaround for
                   the network-control interface bug - the per-link source
                   cannot reach resolved under the plug). Main.js reads
                   /run/systemd/resolve/resolv.conf (the nameservice
                   grant); the mock models the file as lines so the
                   nameserver parse is exercised honestly. */
                let __resolvLines = ${JSON.stringify(__R57_RESOLV_LINES)};
                const __resolv = () => {
                    const out = [];
                    for (const line of __resolvLines || []) {
                        const mm = String(line).match(/^nameserver\\s+(\\S+)/);
                        if (!mm) continue;
                        const a = mm[1].trim();
                        if (a && out.indexOf(a) === -1) out.push(a);
                    }
                    return out;
                };
                    const net0 = (doc) => {
                        const net = (doc && doc.network) || {};
                        const out = {};
                        for (const sec of ['ethernets', 'wifis', 'bridges', 'bonds', 'vlans'])
                            for (const k of Object.keys(net[sec] || {})) out[k] = { def: (net[sec])[k], sec };
                        return out;
                    };
                    const RE_NET_NAME_M = /^[A-Za-z][A-Za-z0-9._:-]{0,15}$/;
                const RE_NET_CIDR_M = /^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}\\/(3[0-2]|2\\d|1\\d|[1-9])$/;
                const RE_NET_IPV4_M = /^(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}$/;
                let __netPuts = 0;
                let __netSeq = 0;
                let __clearSeeds = 0; // round 56: 00-snapd-config.yaml clear calls
                let __deviceCalls = 0; // round NET-POLL: counts core.network.devices() reads (the live-refresh poll)
                // name-glob matcher (fnmatch parity for the name property —
                // the mock seed patterns are simple; main.js netGlobMatch is
                // the full implementation, integration-locked).
                const __globRe = (pat) => {
                    let re = '';
                    for (let i = 0; i < pat.length; i++) {
                        const c = pat[i];
                        if (c === '*') re += '.*';
                        else if (c === '?') re += '.';
                        else if (c === '[') {
                            const end = pat.indexOf(']', i + 1);
                            if (end > i) {
                                let inner = pat.slice(i + 1, end);
                                if (inner.charAt(0) === '!') inner = '^' + inner.slice(1);
                                re += '[' + inner + ']';
                                i = end;
                            } else re += String.fromCharCode(92) + '[';
                        }
                        else if (c === String.fromCharCode(92) || '.+^()|{}$'.indexOf(c) !== -1) re += String.fromCharCode(92) + c;
                        else re += c;
                    }
                    return new RegExp('^' + re + '$');
                };
                const __netMerge = () => {
                    const flat = net0(__netDoc);
                    // the card list is the kernel truth: enslaved links
                    // (master set) are members, not cards, and a netplan
                    // entry with no live device creates NO card.
                    return NETDEVICES.filter((d) => !d.master).map((d) => {
                        const n = JSON.parse(JSON.stringify(d));
                        /* round 57: per-link DNS when the parse produced a
                           list, else the global resolv.conf list (mirrors
                           main.js listNetDevices, where the per-link source
                           is the internal dnsBy; a netplan dns entry wins
                           in the netplan overlay below). The entry's dns
                           field IS the per-link source here. */
                        const __gl = __resolv();
                        const __pl = (n.dns || []).slice();
                        n.dns = __pl.length ? __pl : __gl.slice();
                        if (n.type === 'bridge') n.members = NETDEVICES.filter((x) => x.master === n.name).map((x) => x.name);
                        if (flat[n.name]) { n.configured = true; n.netplan = flat[n.name].def; if (flat[n.name].sec === 'wifis') n.type = 'wifi'; }
                        else {
                            // catch-all (match:) overlay — a live device a
                            // match: def covers is netplan-configured even
                            // without a named entry (mirrors main.js pass 2).
                            outer: for (const sec of ['ethernets', 'wifis', 'bridges', 'bonds', 'vlans']) {
                                const secm = __netDoc.network[sec] || {};
                                for (const [k, v] of Object.entries(secm)) {
                                    if (k === n.name || !v || typeof v.match !== 'object' || v.match.name == null) continue;
                                    if (!__globRe(String(v.match.name)).test(n.name)) continue;
                                    n.configured = true; n.netplan = JSON.parse(JSON.stringify(v));
                                    if (sec === 'wifis') n.type = 'wifi';
                                    break outer;
                                }
                            }
                        }
                        /* round 57: netplan binds DNS to the device (no
                           system-wide setting) - a configured
                           dns.nameservers wins over the live fallback. */
                        if (n.netplan && n.netplan.dns && n.netplan.dns.nameservers && Array.isArray(n.netplan.dns.nameservers.addresses) && n.netplan.dns.nameservers.addresses.length)
                            n.dns = n.netplan.dns.nameservers.addresses.slice();
                        return n;
                    });
                };
                const __netValidate = (cfg) => {
                    if (!cfg || typeof cfg !== 'object') throw new Error('network config payload required');
                    if (!RE_NET_NAME_M.test(cfg.name)) throw new Error('invalid device name: ' + JSON.stringify(cfg.name));
                    const def = {};
                    if (cfg.mode === 'static') {
                        if (!RE_NET_CIDR_M.test(cfg.address)) throw new Error('IPv4 address must carry a /prefix (e.g. 192.168.1.50/24)');
                        def.addresses = [cfg.address];
                        if (cfg.gateway) {
                            if (!RE_NET_IPV4_M.test(cfg.gateway)) throw new Error('gateway must be an IPv4 address');
                            def.gateway4 = cfg.gateway;
                        }
                    } else def.dhcp4 = true;
                    if (cfg.dns) def.dns = { nameservers: { addresses: (Array.isArray(cfg.dns) ? cfg.dns : [cfg.dns]).slice() } };
                    let section;
                    if (cfg.type === 'bridge') {
                        section = 'bridges';
                        def.interfaces = (cfg.interfaces || []).slice();
                        for (const x of def.interfaces) if (!RE_NET_NAME_M.test(x)) throw new Error('invalid bridge member: ' + x);
                    } else if (cfg.type === 'wifi') {
                        section = 'wifis';
                        if (!cfg.ssid || !String(cfg.ssid).trim()) throw new Error('a Wi-Fi network name (SSID) is required');
                        const ap = {};
                        if (cfg.password) {
                            if (String(cfg.password).length < 8 || String(cfg.password).length > 64) throw new Error('the Wi-Fi password must be 8-64 characters');
                            ap.password = String(cfg.password);
                        }
                        if (cfg.hidden) ap.hidden = true;
                        def['access-points'] = { [String(cfg.ssid).trim()]: ap };
                    } else {
                        section = 'ethernets';
                    }
                    return { section, def };
                };
                const __netApply = (cfg) => {
                    const { section, def } = __netValidate(cfg);
                    const SECS = ['ethernets', 'wifis', 'bridges', 'bonds', 'vlans'];
                    // mirror main.js (round 55): a catch-all (match:) def is
                    // seed BOILERPLATE — it is stripped on EVERY edit. Named
                    // (user) entries survive. A pure seed doc is thereby
                    // replaced completely by the first edit; a mixed doc
                    // keeps its named entries and loses the catch-alls.
                    const net = JSON.parse(JSON.stringify(__netDoc.network));
                    for (const sec of SECS) {
                        const m = net[sec];
                        if (!m) continue;
                        for (const k of Object.keys(m)) {
                            const v = m[k];
                            if (v && typeof v === 'object' && typeof v.match === 'object') delete m[k];
                        }
                        if (!Object.keys(m).length) delete net[sec];
                    }
                    __netDoc.network = net;
                    if (!net.version) net.version = 2;
                    for (const sec of SECS) if (net[sec]) { delete net[sec][cfg.name]; if (!Object.keys(net[sec]).length) delete net[sec]; }
                    if (!net[section]) net[section] = {};
                    net[section][cfg.name] = def;
                    // snapd/netplan APPLIES the doc: a newly defined bridge
                    // comes into existence in the kernel and becomes a live
                    // card (an eth/wifi redefinition does not create devices).
                    if (section === 'bridges' && !NETDEVICES.some((x) => x.name === cfg.name)) {
                        NETDEVICES.push({ name: cfg.name, type: 'bridge', connected: false, addresses: [], gateway: null, dns: [] });
                    }
                    __netPuts += 1;
                    __netSeq += 1;
                    const id = 'netdev' + __netSeq;
                    CHANGES[id] = { id, status: 'Doing', kind: 'configure-snap', t0: Date.now() };
                    setTimeout(() => { CHANGES[id] = { id, status: 'Done' }; }, 250);
                    return { id, change: id };
                };
                // round 51: IP forwarding — the real app writes the /proc
                // sysctl nodes (network-control interface) + a pref in
                // $SNAP_COMMON. The mock models the nodes + the pref behind
                // one object so the renderer's core.network.forwarding.* is
                // exercised honestly. Defaults OFF (the kernel default).
                return {
                forwarding: (() => {
                    const __fw = { v4: false, v6: false, pref: false, puts: 0 };
                    return {
                        async status() { return { v4: __fw.v4, v6: __fw.v6, on: __fw.v4 && __fw.v6, pref: __fw.pref }; },
                        async set(b) { __fw.puts += 1; const on = !!b; __fw.v4 = on; __fw.v6 = on; __fw.pref = on; return {}; },
                        __fw: () => __fw,
                    };
                })(),
                async devices() { __deviceCalls += 1; return __netMerge(); },
                async applyDevice(cfg) { return __netApply(cfg); },
                // round 56: the renderer deletes the 00-snapd-config.yaml
                // boilerplate ONLY after a successful apply (main.js clears
                // the real file under network-setup-control; the mock counts
                // calls so the UI gating is observable).
                async clearSeed() { __clearSeeds += 1; return 'removed'; },

                __netdoc: () => __netDoc,
                __setNetplan(o) { __netDoc = o; },
                __resolvlines: () => (__resolvLines || []).slice(),
                __setResolvLines(a) { __resolvLines = (a || []).slice(); },
                __netputs: () => __netPuts,
                __clearseeds: () => __clearSeeds,
                __devicecalls: () => __deviceCalls,
                __resetdevicecalls() { __deviceCalls = 0; },
                };
            })(),
            // round 49f: timesync / NTP — the real app talks to the
            // timeserver-control interface (timedate1 D-Bus for the on/off,
            // /etc/systemd/timesyncd.conf for the server). The mock models both
            // behind one object so the renderer's core.timesync.* is exercised
            // honestly. ntp defaults ON (a synced device); server unset.
            timesync: (() => {
                const __ts = { ntp: true, server: null, puts: 0 };
                return {
                    async status() { __ts.puts += 1; return { ntp: __ts.ntp, server: __ts.server }; },
                    async setEnabled(b) { __ts.puts += 1; __ts.ntp = !!b; return {}; },
                    async setServer(s) { __ts.puts += 1; __ts.server = (s == null || String(s).trim() === '') ? null : String(s); return {}; },
                    __ts: () => __ts,
                };
            })(),
            interfaces: {
                // LIVE-VERIFIED (snapd 2.77): GET /v2/interfaces -> {plugs, slots}
                // (unconnected endpoints carry connections: null); POST is an
                // ASYNC 202 write whose body is the PLURAL plugs[]/slots[] form.
                async list() { return JSON.parse(JSON.stringify(IFC)); },
                async connect(plugRef, slotRef) {
                    const id = String(200 + ((CHANGES['ifaceSeq'] = (CHANGES['ifaceSeq'] || 0) + 1)));
                    CHANGES[id] = { id, status: 'Doing', kind: 'connect-snap', t0: Date.now() };
                    setTimeout(() => {
                        const pg = IFC.plugs.find((x) => x.snap === plugRef.snap && x.plug === plugRef.plug);
                        const sl = IFC.slots.find((x) => x.snap === slotRef.snap && x.slot === slotRef.slot);
                        if (pg) pg.connections = [{ snap: sl.snap, slot: sl.slot }];
                        if (sl) sl.connections = [{ snap: pg.snap, plug: pg.plug }];
                        CHANGES[id] = { id, status: 'Done' };
                    }, 400);
                    return { id, change: id };
                },
                async disconnect(plugRef, slotRef) {
                    const id = String(200 + ((CHANGES['ifaceSeq'] = (CHANGES['ifaceSeq'] || 0) + 1)));
                    CHANGES[id] = { id, status: 'Doing', kind: 'disconnect-snap', t0: Date.now() };
                    setTimeout(() => {
                        const pg = IFC.plugs.find((x) => x.snap === plugRef.snap && x.plug === plugRef.plug);
                        const sl = IFC.slots.find((x) => x.snap === slotRef.snap && x.slot === slotRef.slot);
                        if (pg) pg.connections = null;
                        if (sl) sl.connections = null;
                        CHANGES[id] = { id, status: 'Done' };
                    }, 400);
                    return { id, change: id };
                },
            },
            // round L: the System page (journal / refresh schedule / power).
            // MODELS the backends the way the other mocks model theirs: the
            // journal as canned lines (a fake journalctl), the refresh schedule
            // through the REAL __store core conf (the mock confSet writes it),
            // the power card as recorded calls + a live scheduled state.
            machine: (() => {
                const __m = {
                    journalCalls: 0, followCalls: 0, stopCalls: 0, holdCalls: 0, refreshNowCalls: 0,
                    powerCalls: [], scheduled: { active: false, action: null, usec: null },
                    // round P: the process modal (the process-control plug)
                    procs: [], killCalls: [], procsCalls: 0,
                };
                // round T: the TIME card state (closure object — see the
                // comment on the methods below: the caller invokes them as
                // core.machine.timeRead, so a factory-scoped object, not 'this').
                const __t = {
                    timenow: null,            // usec (null = "now" at read time)
                    timezone: 'Etc/UTC',
                    timeSetCalls: 0,
                    zoneCalls: 0,
                    // the BUNDLED list, trimmed (the real one is 497; 32 keeps
                    // the option DOM light — the guards count options, not names,
                    // so trimming is honest; the full list ships in main.js).
                    zonelist: ['Africa/Abidjan', 'America/Anchorage', 'America/Argentina/Buenos_Aires', 'America/Chicago', 'America/Denver', 'America/Los_Angeles', 'America/New_York', 'Antarctica/Casey', 'Asia/Bangkok', 'Asia/Hong_Kong', 'Asia/Kolkata', 'Asia/Shanghai', 'Asia/Tokyo', 'Australia/Sydney', 'Etc/GMT', 'Etc/GMT+8', 'Etc/UTC', 'Europe/Berlin', 'Europe/Dublin', 'Europe/London', 'Europe/Madrid', 'Europe/Moscow', 'Europe/Paris', 'Europe/Rome', 'Europe/Stockholm', 'Europe/Vienna', 'Europe/Warsaw', 'Europe/Zurich', 'Pacific/Auckland', 'Pacific/Honolulu', 'UTC'],
                };
                const __mSubs = [];
                const J_LINES = [
                    '2026-11-14T08:00:01.123456Z core-kvm-01 systemd[1]: Starting Daily apt download activities...',
                    '2026-11-14T08:00:02.234567Z core-kvm-01 snapd[1234]: INFO refresh schedule window reached',
                    '2026-11-14T08:00:03.345678Z core-kvm-01 systemd[1]: snapd.service: Succeeded.',
                    '2026-11-14T08:00:04.456789Z core-kvm-01 CRON[308272]: (root) CMD (command -v debian-sa1 > /dev/null && debian-sa1 1 1)',
                    '2026-11-14T08:00:05.567890Z core-kvm-01 systemd[1]: Started Session 1 of root.',
                    '2026-11-14T08:00:06.678901Z core-kvm-01 snapd[1234]: ERROR store access denied: invalid credentials',
                    '2026-11-14T08:00:07.789012Z core-kvm-01 systemd[1]: systemd-resolved[56]: Clock change detected.',
                ];
                // round O: the FULL journal. The canned lines above are the NEWEST tail of
                // it; the 200 middle lines model entries from long ago (a TAIL read is the
                // newest N of this list, an UNBOUNDED read is the whole list). One middle
                // entry sits OUTSIDE the default 200-line tail - only a full-journal unit
                // search can reach it (the round-O load-bearing probe).
                const __mid = [];
                for (let __i = 1; __i <= 250; __i++) {
                    __mid.push('2026-11-01T00:00:0' + (__i % 10) + '.000000Z core-kvm-01 systemd[1]: mid-journal entry ' + __i);
                }
                // ONE old entry OUTSIDE the default 200-line tail (index 50: the tail starts at
                // middle index 50, so this entry at 49 is the last one the tail CANNOT reach) -
                // only a full-journal unit search can see it (the round-O load-bearing probe).
                __mid[49] = '2026-11-01T00:00:05.000000Z core-kvm-01 snapd[1234]: early snapd entry (before the default 200-line tail)';
                const J_LINES_FULL = __mid.concat(J_LINES);
                const __priMin = { all: 7, info: 6, notice: 5, warning: 4, err: 3 }; // keep severity <= this number
                // parse the severity of a canned line (the 'ERROR' token = err).
                const __pri = (l) => /ERROR/.test(l) ? 3 : (/Starting|Started|Succeeded/.test(l) ? 6 : 5);
                // The match text is a journalctl GREP PATTERN (-g, v255): a
                // case-insensitive PCRE2 on the MESSAGE. The mock emulates it as a
                // case-insensitive RegExp over the whole line (an invalid pattern
                // is a failed tail: { ok:false, error } - the round-M stuck-busy
                // regression lives on that exact path).
                const __filter = (opts) => {
                    let re = null;
                    if (opts.match) {
                        try { re = new RegExp(opts.match, 'i'); }
                        catch (e) { return { error: 'regex compilation error: ' + e.message }; }
                    }
                    // round O: a unit / grep / priority filter ALWAYS searches the WHOLE
                    // journal (J_LINES_FULL) - never just the tail.
                    return J_LINES_FULL
                        .filter((l) => (opts.unit ? l.split(' ')[2].startsWith(opts.unit + '[') : true))
                        .filter((l) => (re ? re.test(l) : true))
                        .filter((l) => __pri(l) <= __priMin[opts.pri || 'all']);
                };
                // round S+4: the STRUCTURED refresh.timer validity (mirrors main.js
                // isRefreshTimerAccepted, which mirrors snapd timeutil.ParseSchedule).
                // Compact port for the mock's refreshRead.valid; accepted = '' (default),
                // 'managed', or a valid structured timer (weekdays [+,] time window).
                const __timerValid = (v) => {
                    if (typeof v !== 'string') return false;
                    v = v.trim();
                    if (v === '') return true; // unset = the built-in default
                    if (v === 'managed') return true; // an external snap drives refreshes
                    const CW = /^([0-9]|0[0-9]|1[0-9]|2[0-3]):([0-5][0-9])$|^24:00$/;
                    const WD = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
                    const clock = (x) => CW.test(x);
                    const wday = (x) => {
                        const l = x.length; if (l !== 3 && l !== 4) return null;
                        const d = x.slice(0, 3); let p = 0;
                        if (l === 4) { const n = parseInt(x.slice(3), 10); if (!(n >= 1 && n <= 5)) return null; p = n; }
                        return WD.indexOf(d) >= 0 ? p : null;
                    };
                    const wspan = (x) => {
                        const sp = x.split('-'); if (sp.length > 2) return false;
                        if (wday(sp[0]) === null) return false;
                        if (sp.length === 2) { const a = wday(sp[0]); const b = wday(sp[1]); if (b === null) return false; if (a !== 0 && b !== 0 && b < a) return false; }
                        return true;
                    };
                    const cspan = (x) => {
                        let r = x; const ci = r.indexOf('/');
                        if (ci >= 0) { if (r.indexOf('/', ci + 1) >= 0) return false; if (!/^[1-9][0-9]*$/.test(r.slice(ci + 1))) return false; r = r.slice(0, ci); }
                        const n = r.includes('~') ? r.replace('~', '-') : r;
                        if (n === '-') return false; // bare - / ~ are NOT a valid time (snapd rejects them)
                        if (n.includes('-')) { const p2 = n.split('-'); return p2.length === 2 && clock(p2[0]) && clock(p2[1]); }
                        return clock(n);
                    };
                    const eset = (x) => {
                        const f = x.split(',');
                        if (f.length === 1) return x.includes(':') ? cspan(x) : wspan(x);
                        let et = false;
                        for (const y of f) {
                            if (y.length === 0) return false;
                            if (y.includes(':')) { if (!cspan(y)) return false; et = true; }
                            else if (!et) { if (!wspan(y)) return false; }
                            else return false;
                        }
                        return true;
                    };
                    return v.split(',,').every(eset);
                };
                return {
                    async journalTail(opts) {
                        __m.journalCalls += 1;
                        const o = opts || {};
                        // HONEST: the real journalTail RESOLVES { ok:false, error }
                        // on a journalctl failure (it never throws) — the app's
                        // early-return error path is what the round-M stuck-busy
                        // regression lives on, so the mock must resolve too.
                        if (o.unit === 'definitely-not-a-unit') return { ok: false, lines: [], error: 'No such unit' };

                        // HONEST shape (round O): main.js (no --reverse) returns the NEWEST
                        // N entries in CHRONOLOGICAL (oldest-first) order when bounded
                        // (o.lines != null) and the FULL filtered journal when unbounded.
                        const hits = __filter(o);
                        if (hits && hits.error) return { ok: false, lines: [], error: hits.error };
                        const out = o.lines != null ? hits.slice(-o.lines) : hits;
                        return { ok: true, lines: out, error: '' };
                    },
                    async journalFollow(opts) {
                        __m.followCalls += 1;
                        // stream a couple of lines after a short delay (models journalctl -f).
                        // round O: the stream honors the ACTIVE filters (the real -f runs with
                        // the same -u/-g/-p argv) - the unfiltered drive keeps both lines.
                        const __f = (l) => {
                            const o2 = opts || {};
                            if (o2.unit && !l.split(' ')[2].startsWith(o2.unit + '[')) return false;
                            if (o2.match) { try { if (!new RegExp(o2.match, 'i').test(l)) return false; } catch (e) {} }
                            return true;
                        };
                        setTimeout(() => {
                            // journalctl -f -n N re-emits the last N entries, THEN follows:
                            // stream the (filtered) tail so the pane is scrollable (a real
                            // follow fills ~200 lines), then the two live follow lines.
                            const tail = J_LINES_FULL.filter(__f).slice(-250);
                            tail.concat(['2026-11-14T08:01:00.000001Z core-kvm-01 systemd[1]: Journal follow line one.',
                             '2026-11-14T08:01:01.000002Z core-kvm-01 snapd[1234]: follow line two']).filter(__f).forEach((l) => {
                                __mSubs.forEach((f) => { try { f(l); } catch (e) {} });
                            });
                        }, 120);
                        return { started: true };
                    },
                    async journalStop() { __m.stopCalls += 1; return { stopped: true }; },
                    onJournalLine(cb) { __mSubs.push(cb); return () => { const i = __mSubs.indexOf(cb); if (i >= 0) __mSubs.splice(i, 1); }; },
                    async refreshRead() {
                        // round S+4: the STRUCTURED refresh.timer (the actual snapd
                        // scheduling mechanism; the legacy refresh.schedule is dropped).
                        const doc = __store['core'] || JSON.parse(JSON.stringify(CONF['core'] || {}));
                        let v = null;
                        if (typeof doc['refresh.timer'] === 'string') v = doc['refresh.timer'];
                        else if (doc.refresh && typeof doc.refresh.timer === 'string') v = doc.refresh.timer;
                        return { value: v, valid: __timerValid(v) };
                    },
                    async refreshWrite(value) {
                        // the REAL path: the app writes the core conf bridge (async
                        // change + settle) via confSet, exactly like round 48b. round S+4:
                        // the option is the structured refresh.timer (snapd reads it first;
                        // the legacy refresh.schedule is ignored by snapd, so we never write
                        // it). '' = clear: snapd DROPS empty-string scalars (the key is
                        // removed, the built-in default applies) - so we send null (delete).
                        return await core.snaps.confSet('core', { 'refresh.timer': value === '' ? null : String(value) });
                    },
                    // round S: the global auto-refresh HOLD. The read models the
                    // LIVE core refresh.hold (what sysinfo result.refresh.hold
                    // mirrors): '' = no hold, a timestamp = held (a bare --hold
                    // arrives as a distant ~100-year time, so ANY non-empty value
                    // = active). The write routes through the REAL mock confSet
                    // (async change + 250ms settle) EXACTLY like refreshWrite, so
                    // the renderer's waitChangeSettled runs the real path.
                    async refreshHoldRead() {
                        const doc = __store['core'] || JSON.parse(JSON.stringify(CONF['core'] || {}));
                        const hold = (doc.refresh && typeof doc.refresh.hold === 'string') ? doc.refresh.hold
                            : (typeof doc['refresh.hold'] === 'string' ? doc['refresh.hold'] : '');
                        return { active: hold != null && String(hold).trim() !== '', hold: hold == null ? '' : String(hold) };
                    },
                    async refreshHold(on) {
                        __m.holdCalls += 1;
                        // on  -> hold forever (== the snap refresh --hold CLI form)
                        // off -> null deletes the nested leaf (== the snap refresh --unhold CLI form)
                        return await core.snaps.confSet('core', { 'refresh.hold': on ? 'forever' : null });
                    },
                    // round S+2: the 'Refresh now' button (== the snap refresh all-snaps form).
                    // MODELS the real multi-action path: it returns an async change that
                    // settles (so the renderer's waitChangeSettled runs the real path) and
                    // it does NOT touch the conf store - a refresh is an operation, not a
                    // config write (the hold/schedule live in conf; the refresh does not).
                    async refreshNow() {
                        __m.refreshNowCalls += 1;
                        CHANGES.svc = CHANGES.svc + 1;
                        const id = 'refreshnow' + CHANGES.svc;
                        CHANGES[id] = { id, status: 'Doing', kind: 'refresh-snap' };
                        setTimeout(() => { CHANGES[id] = { id, status: 'Done' }; }, 250);
                        return { id, change: id };
                    },
                    async power(action) { __m.powerCalls.push(action); return { started: true }; },
                    async powerSchedule(action, whenMs) {
                        __m.powerCalls.push('schedule:' + action);
                        __m.scheduled = { active: true, action, usec: Math.round(whenMs * 1000) };
                        return JSON.parse(JSON.stringify(__m.scheduled));
                    },
                    async powerCancelScheduled() {
                        const had = __m.scheduled.active;
                        __m.scheduled = { active: false, action: null, usec: null };
                        return { cancelled: had };
                    },
                    async powerScheduled() { return JSON.parse(JSON.stringify(__m.scheduled)); },
                    // round MEM: the MEMORY card (core tmp.size + swap.size).
                    // The read models the REAL conf doc (nested tmp/swap objects;
                    // absent = unset = the default state; a value may be a string
                    // or the NUMBER 0, which is what snap set stores for '0').
                    // The write routes through the REAL mock confSet (async
                    // change + 250ms settle) EXACTLY like refreshWrite, so the
                    // renderer's waitChangeSettled runs the real path. '' =
                    // clear (real snapd drops the empty scalar; the mock keeps
                    // '' in the doc and the read normalizes it to unset).
                    async memoryRead() {
                        const doc = __store['core'] || JSON.parse(JSON.stringify(CONF['core'] || {}));
                        const pick = (f) => {
                            if (typeof doc[f] === 'string' || typeof doc[f] === 'number') return doc[f];
                            if (doc[f] && typeof doc[f] === 'object' && (typeof doc[f].size === 'string' || typeof doc[f].size === 'number')) return doc[f].size;
                            return null;
                        };
                        return { tmp: pick('tmp'), swap: pick('swap') };
                    },
                    async memoryWrite(field, value) {
                        __m.memWrites = __m.memWrites || [];
                        __m.memWrites.push([field, value]);
                        return await core.snaps.confSet('core', { [field + '.size']: value });
                    },
                    // round JRN: the Journal card's persistence toggle (core
                    // journal.persistent). The read models the REAL conf doc
                    // (nested journal.persistent; absent = the volatile
                    // default). The write routes through the REAL mock confSet
                    // (async change + 250ms settle) EXACTLY like the memory
                    // write, so the renderer's waitChangeSettled runs the real
                    // path. NOTE: the mock stores the raw STRING the renderer
                    // sends ('true'/'false') - the real main.js bridge would
                    // JSON-infer it to a boolean (confInferType), so the read
                    // (and the app) must accept both.
                    async journalPersistentRead() {
                        const doc = __store['core'] || JSON.parse(JSON.stringify(CONF['core'] || {}));
                        const isVal = (x) => x === true || x === false || typeof x === 'string' || typeof x === 'number';
                        if (isVal(doc['journal.persistent'])) return { persistent: doc['journal.persistent'] };
                        if (doc.journal && typeof doc.journal === 'object' && isVal(doc.journal.persistent)) return { persistent: doc.journal.persistent };
                        return { persistent: null };
                    },
                    async journalPersistentWrite(value) {
                        __m.journalWrites = __m.journalWrites || [];
                        __m.journalWrites.push(value);
                        return await core.snaps.confSet('core', { 'journal.persistent': value });
                    },
                    // round RCV: the Recovery card (the snap-reboot
                    // frontend). MODELS the real path: the app calls
                    // core.machine.recovery(mode) -> main.js recoveryBoot ->
                    // POST /v2/systems {action:'reboot', mode} (no trailing slash -
                    // the daemon 404s the slashed form). The mock
                    // records the mode (so the suite can assert the EXACT
                    // requested mode + that the destructive one only fires
                    // after an explicit "Yes") and resolves { started: true }
                    // (the sync-200 / device-going-down semantics — a real
                    // reboot is of course never simulated).
                    async recovery(mode) {
                        __m.recoveryCalls = __m.recoveryCalls || [];
                        __m.recoveryCalls.push(mode);
                        return { started: true };
                    },
                    // round P: procs returns the LIVE canned list (a deep copy -
                    // the real main reads /proc fresh every poll); kill records
                    // the call AND removes the pid (so the next re-poll no longer
                    // lists it - the SIGKILL took the process away). cpu may be
                    // null (first sample / no delta) exactly as main reports it.
                    async procs() { __m.procsCalls += 1; return JSON.parse(JSON.stringify(__m.procs)); },
                    async kill(pid, sig) { __m.killCalls.push({ pid: pid, sig: sig }); __m.procs = __m.procs.filter((p) => p.pid !== pid); return { pid: pid, sig: sig }; },
                    // round T: the TIME card. The read models the LIVE
                    // system (timedate1 wall clock + timezone + NTP) plus the
                    // bundled zone list. ntp is SHARED with the timesync
                    // namespace (the Network "Sync time from internet" toggle
                    // drives the SAME live property the time card gates on).
                    // set-time moves the mock wall clock (the real SetTime);
                    // the timezone write routes through the REAL confSet
                    // (core conf + 250ms settle) EXACTLY like the refresh.
                    async timeRead() {
                        const usec = __t.timenow || Date.now() * 1000;
                        const ntp = (typeof window !== 'undefined' && window.__mockCore && window.__mockCore.timesync)
                            ? window.__mockCore.timesync.__ts().ntp : true;
                        return { usec, zone: __t.timezone, ntp: !!ntp, zones: __t.zonelist.slice() };
                    },
                    async timeSet(value) {
                        const ntp = (typeof window !== 'undefined' && window.__mockCore && window.__mockCore.timesync)
                            ? window.__mockCore.timesync.__ts().ntp : true;
                        if (ntp) throw new Error('time sync is ON — turn it off on the Network page to set the time manually');
                        if (typeof value !== 'number' || !isFinite(value) || value <= 0) throw new Error('invalid time: ' + value);
                        __t.timeSetCalls += 1;
                        __t.timenow = Math.round(value);
                        return { ok: true };
                    },
                    async timeZoneWrite(zone) {
                        __t.zoneCalls += 1;
                        return await core.snaps.confSet('core', { 'system.timezone': String(zone) });
                    },
                    // ESCAPE: set the LIVE wall clock outside the app's set
                    // path (no call count, like the round-S __hold) — models a
                    // CLI "timedatectl set-time" the re-entry must display.
                    __settime: (val) => { __t.timenow = val == null ? null : Math.round(val); return __t.timenow; },
                    // ESCAPE: set the LIVE timezone outside the app's write
                    // path (no conf change/settle) — models a CLI
                    // "timedatectl set-timezone" the re-entry must select.
                    __setzone: (val) => {
                        const z = val == null ? 'Etc/UTC' : String(val);
                        if (__t.zonelist.indexOf(z) < 0) __t.zonelist.push(z);
                        __t.timezone = z;
                        return z;
                    },
                    // round O: the harness can inspect the canned journal pool.
                    __jlines: { tail: () => J_LINES.length, full: () => J_LINES_FULL.length },
                    // round Q: the LIVE journal-line subscriber count (the preload's
                    // ipcRenderer.on mirrors this: main broadcasts each line to EVERY
                    // registered listener, so the renderer must keep exactly ONE).
                    __jsubs: () => __mSubs.length,
                    // round S: the CLI-hold ESCAPE - set/clear the LIVE hold OUTSIDE
                    // the app's write path (no change/settle), so a view re-entry
                    // must sync the switch from the live read (the "reflects state
                    // set outside the app" proof). 'clear' removes it.
                    __hold: (val) => {
                        if (!__store['core']) __store['core'] = JSON.parse(JSON.stringify(CONF['core'] || {}));
                        if (val === 'clear') {
                            if (__store['core'].refresh) delete __store['core'].refresh.hold;
                        } else {
                            __store['core'].refresh = __store['core'].refresh || {};
                            __store['core'].refresh.hold = String(val);
                        }
                        return __m;
                    },
                    // round S+2: expose the refresh-now LIVE call count for the harness.
                    __refreshNow: () => __m.refreshNowCalls,
                    // round P: set the canned process list + read the recorded kills.
                    __setprocs: (rows) => { __m.procs = (rows || []).map((p) => Object.assign({}, p)); return __m; },
                    __killCalls: () => __m.killCalls,
                    __t: () => __t,
                    __machine: () => __m,
                };
            })(),
            ping: async () => 'pong',
        };
    })();
    `;
}

(async () => {
    const browser = await puppeteer.launch({
        headless: 'shell',
        args: ['--no-sandbox', '--disable-dev-shm-usage', '--force-color-profile=srgb', '--font-render-hinting=none'],
    });
    const page = await browser.newPage();
    await page.setViewport({ width: 1440, height: 900, deviceScaleFactor: 1 });

    const errors = [];
    page.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
    page.on('console', (m) => { if (m.type() === 'error' && !/frame-ancestors/.test(m.text())) errors.push('console: ' + m.text()); });
    page.on('requestfailed', (r) => {
        const u = r.url();
        if (!u.startsWith('file://') && !u.startsWith('data:')) errors.push('requestfailed: ' + u + ' ' + (r.failure() && r.failure().errorText));
    });

    // Validate the GENERATED mock (a syntax error in the template literal —
    // e.g. an apostrophe inside a string, or an invalid assignment — is SILENT
    // to node --check of this file; it would kill the mock, leave __mockCore
    // unset, and break the very first setup click). Compile it here.
    new Function(mockFactoryJs());
    // Inject the mock bridge BEFORE the page's own scripts run.
    await page.evaluateOnNewDocument(mockFactoryJs());
    await page.goto('file://' + path.join(ROOT, 'ui', 'index.html'), { waitUntil: 'networkidle2', timeout: 60000 });
    const wait = (ms) => new Promise((r) => setTimeout(r, ms));

    // ---- 1. FIRST BOOT: setup view (create local password) ----
    await wait(600);
    // round T-fix13: the app boots DARK (the shipped default) — <html> carries
    // is-dark in the markup before core.auth.status() lands, and the mock
    // default is dark, so the very first paint is dark (no light flash).
    const bootsDark = await page.evaluate(() => ({
        isDark: document.documentElement.classList.contains('is-dark'),
        appearance: window.__mockCore.settings.__appearance().value,
    }));
    if (bootsDark.isDark !== true || bootsDark.appearance !== 'dark')
        console.log('PAGE ERROR: the app must boot DARK by default (round T-fix13) (got ' + JSON.stringify(bootsDark) + ')');
    await page.screenshot({ path: path.join(SHOTS, '1-setup.png') });

    // ---- 1b. round E: the INITIAL SETUP card (shares the .ucm-login chrome
    //      with the lock/login prompt). round T-fix13: the run now starts DARK
    //      (the shipped default), so we READ the dark card/note first, then
    //      hand the run off to LIGHT (the mock default set to light + a status
    //      push, which sticks through the session-activity re-pushes) so the
    //      rest of the suite stays the light-coverage regression proof.
    const setupDark = await page.evaluate(() => {
        const card = document.querySelector('#setupView .ucm-login__card');
        // round KM part 2: the PASSWORD step's note (step 1 has its own).
        const note = document.querySelector('#setupPasswordForm .ucm-lockscreen-note');
        const head = document.querySelector('#setupView .ucm-login__head');
        const body = document.querySelector('#setupView .ucm-login__body');
        return {
            isDark: document.documentElement.classList.contains('is-dark'),
            cardBg: card ? getComputedStyle(card).backgroundColor : null,
            headBorder: head ? getComputedStyle(head).borderBottomWidth : null,
            noteColor: note ? getComputedStyle(note).color : null,
            noteText: note ? note.textContent.trim() : null,
            footText: (() => { const f = document.querySelector('#setupView .ucm-login__foot'); return f ? f.textContent.trim() : null; })(),
            bodyColor: body ? getComputedStyle(body).color : null,
        };
    });
    if (setupDark.isDark !== true)
        console.log('PAGE ERROR: 1b must start in the default DARK state (round T-fix13; was light in round E)');
    if (setupDark.cardBg !== 'rgb(38, 38, 38)')
        console.log('PAGE ERROR: E4 — the dark setup card must be #262626 (got ' + setupDark.cardBg + ') (round E)');
    if (setupDark.headBorder !== '1px')
        console.log('PAGE ERROR: E4 — the dark setup head needs its hairline divider (got ' + setupDark.headBorder + ') (round E)');
    if (setupDark.noteColor !== 'rgb(208, 208, 208)')
        console.log('PAGE ERROR: E4 — the dark setup note must be light (#d0d0d0, got ' + setupDark.noteColor + ') (round E)');
    if (setupDark.bodyColor !== 'rgb(242, 242, 242)')
        console.log('PAGE ERROR: E4 — the dark setup body must be near-white (var flip, got ' + setupDark.bodyColor + ') (round E)');
    // round H: the gate copy — pin the EXACT (de-worded) strings (theme-independent).
    if (setupDark.noteText !== 'Set a local administrator password.')
        console.log('PAGE ERROR: the setup note must read exactly "Set a local administrator password." (got ' + JSON.stringify(setupDark.noteText) + ') (round H)');
    if (setupDark.footText !== 'This step only appears when no local password exists.')
        console.log('PAGE ERROR: the setup foot must read exactly "This step only appears when no local password exists." (got ' + JSON.stringify(setupDark.footText) + ') (round H)');
    // HAND OFF to LIGHT: persist the mock default to light + push a status so
    // <html> drops is-dark. The stored value (not just the class) must be
    // light, because the session-activity beacon re-pushes the full status on
    // every mouse/keyboard event and applyAuthPayload would otherwise revert
    // the theme to the stored (dark) default.
    await page.evaluate(() => {
        window.__mockCore.settings.__setappearance('light');
        window.__mockCore.auth.__pushstatus();
    });
    await wait(300);
    const setupLight = await page.evaluate(() => {
        const card = document.querySelector('#setupView .ucm-login__card');
        const note = document.querySelector('#setupPasswordForm .ucm-lockscreen-note');
        return {
            isDark: document.documentElement.classList.contains('is-dark'),
            cardBg: card ? getComputedStyle(card).backgroundColor : null,
            noteColor: note ? getComputedStyle(note).color : null,
        };
    });
    if (setupLight.isDark !== false)
        console.log('PAGE ERROR: after the light handoff <html> must be light for the rest of the run (round T-fix13)');
    if (setupLight.cardBg !== 'rgb(255, 255, 255)')
        console.log('PAGE ERROR: the light setup card must be white (got ' + setupLight.cardBg + ') (round E)');
    if (setupLight.noteColor !== 'rgb(68, 68, 68)')
        console.log('PAGE ERROR: the light setup note must be the light-theme grey #444 (got ' + setupLight.noteColor + ') (round E)');

    // ---- 1c. round KM part 2+3: the TWO-STEP first boot, gated by the
    //      "asked once" flag. Step 1 = the keyboard layout (applied BEFORE the
    //      password is typed); step 2 = the password, created once on the
    //      settled layout. The flag is set the moment the layout is in place
    //      (a no-op pick OR a real apply), so a re-open / a later first-boot
    //      entry (power loss, a reset) skips straight to the password — the
    //      user is asked for the layout exactly once.
    // (a) the fresh device starts at step 1 (layout owed, flag clear).
    const km0 = await page.evaluate(() => ({
        sel: document.querySelector('#setupKeymap'),
        step1Hidden: document.querySelector('#setupKeymapForm') ? document.querySelector('#setupKeymapForm').classList.contains('ucm-hidden') : null,
        step2Hidden: document.querySelector('#setupPasswordForm') ? document.querySelector('#setupPasswordForm').classList.contains('ucm-hidden') : null,
        step1Note: (document.querySelector('#setupKeymapForm .ucm-lockscreen-note') || {}).textContent ? document.querySelector('#setupKeymapForm .ucm-lockscreen-note').textContent.trim() : null,
        value: document.querySelector('#setupKeymap') ? document.querySelector('#setupKeymap').value : null,
        helpHidden: document.querySelector('#setupKeymapHelp') ? document.querySelector('#setupKeymapHelp').classList.contains('ucm-hidden') : null,
        overlayHidden: document.querySelector('#keymapRestart') ? document.querySelector('#keymapRestart').classList.contains('ucm-hidden') : null,
        mock: window.__mockCore.keymaps.__km(),
    }));
    if (!km0.sel) console.log('PAGE ERROR: round KM — the setup keyboard picker is missing');
    if (km0.step1Hidden !== false || km0.step2Hidden !== true)
        console.log('PAGE ERROR: round KM — a fresh device must start at STEP 1 (keyboard shown, password hidden) (got ' + JSON.stringify({ s1: km0.step1Hidden, s2: km0.step2Hidden }) + ')');
    if (km0.step1Note !== 'Choose the keyboard layout for this console.')
        console.log('PAGE ERROR: round KM — step-1 note copy (got ' + JSON.stringify(km0.step1Note) + ')');
    if (km0.value !== 'us') console.log('PAGE ERROR: round KM — a fresh device must default the picker to English (US) (got ' + km0.value + ')');
    if (km0.helpHidden !== true) console.log('PAGE ERROR: round KM — the restart warning must be HIDDEN for a no-op pick (US on a fresh device) (got ' + km0.helpHidden + ')');
    if (km0.overlayHidden !== true) console.log('PAGE ERROR: round KM — the restart overlay must start hidden');
    if (km0.mock.applied !== null) console.log('PAGE ERROR: round KM — the mock frame must start with NO keymap applied');
    if (km0.mock.flag !== false) console.log('PAGE ERROR: round KM — a fresh device must start with the asked-once flag CLEAR (got ' + km0.mock.flag + ')');
    await page.screenshot({ path: path.join(SHOTS, '1c-setup-step1-keymap.png') });
    // (b) the NO-OP path (this fresh device): Continue with the US default is
    //      a no-op (no write, no overlay) that STILL sets the flag and
    //      advances to step 2 — a US kiosk is asked exactly once too.
    await page.click('#setupKeymapBtn');
    await wait(300);
    const kmNoop = await page.evaluate(() => ({
        step1Hidden: document.querySelector('#setupKeymapForm').classList.contains('ucm-hidden'),
        step2Hidden: document.querySelector('#setupPasswordForm').classList.contains('ucm-hidden'),
        puts: window.__mockCore.keymaps.__km().puts,
        flag: window.__mockCore.keymaps.__km().flag,
        overlayHidden: document.querySelector('#keymapRestart').classList.contains('ucm-hidden'),
    }));
    if (kmNoop.step1Hidden !== true || kmNoop.step2Hidden !== false)
        console.log('PAGE ERROR: round KM — a no-op Continue must advance straight to step 2 (password) (got ' + JSON.stringify(kmNoop) + ')');
    if (kmNoop.puts !== 0) console.log('PAGE ERROR: round KM — the US no-op must NOT write (got puts=' + kmNoop.puts + ')');
    if (kmNoop.flag !== true) console.log('PAGE ERROR: round KM — the US no-op must STILL set the asked-once flag (got ' + kmNoop.flag + ')');
    if (kmNoop.overlayHidden !== true) console.log('PAGE ERROR: round KM — the US no-op must NOT show the restart overlay');
    // (c) back to a FRESH device for the REAL-CHANGE path (the flag is clear
    //      again; the picker defaults to US).
    await page.evaluate(async () => { await window.__mockCore.keymaps.__kmfresh(); });
    await wait(150);
    const kmFresh = await page.evaluate(() => ({
        step1Hidden: document.querySelector('#setupKeymapForm').classList.contains('ucm-hidden'),
        step2Hidden: document.querySelector('#setupPasswordForm').classList.contains('ucm-hidden'),
        value: document.querySelector('#setupKeymap').value,
        mock: window.__mockCore.keymaps.__km(),
    }));
    if (kmFresh.step1Hidden !== false || kmFresh.step2Hidden !== true)
        console.log('PAGE ERROR: round KM — a fresh device must be at step 1 (got ' + JSON.stringify(kmFresh) + ')');
    if (kmFresh.value !== 'us' || kmFresh.mock.flag !== false || kmFresh.mock.applied !== null)
        console.log('PAGE ERROR: round KM — the fresh device must read US / flag clear / no layout (got ' + JSON.stringify(kmFresh) + ')');
    // (d) the REAL-CHANGE path: pick German (a real write). Continue applies
    //      it, sets the flag (before the restart), shows the overlay; the
    //      mock frame settles on de; the app RE-OPENS — and because the flag
    //      is now set it lands on STEP 2 (the password), NOT re-asked.
    await page.select('#setupKeymap', 'de');
    await wait(250);
    const km1 = await page.evaluate(() => ({
        helpHidden: document.querySelector('#setupKeymapHelp').classList.contains('ucm-hidden'),
        helpText: document.querySelector('#setupKeymapHelp').textContent.trim(),
        value: document.querySelector('#setupKeymap').value,
    }));
    if (km1.helpHidden !== false) console.log('PAGE ERROR: round KM — choosing a layout change must SHOW the restart warning (got hidden=' + km1.helpHidden + ')');
    if (km1.helpText !== 'Changing the layout restarts the console \u2014 it will reopen automatically.')
        console.log('PAGE ERROR: round KM — the restart warning copy must be exact (got ' + JSON.stringify(km1.helpText) + ')');
    await page.screenshot({ path: path.join(SHOTS, '1d-setup-step1-keymap-change.png') });
    await page.click('#setupKeymapBtn');
    await wait(400);
    const km2 = await page.evaluate(() => ({
        overlayHidden: document.querySelector('#keymapRestart').classList.contains('ucm-hidden'),
        overlayTitle: document.querySelector('#keymapRestart .p-heading--5') ? document.querySelector('#keymapRestart .p-heading--5').textContent.trim() : null,
        overlayNote: document.querySelector('#keymapRestart .ucm-keymap-restart__note') ? document.querySelector('#keymapRestart .ucm-keymap-restart__note').textContent.trim() : null,
        spinner: !!document.querySelector('#keymapRestart .p-icon--spinner.u-animation--spin'),
        ovZ: (() => { const o = document.querySelector('#keymapRestart'); return o ? getComputedStyle(o).zIndex : null; })(),
        step2Hidden: document.querySelector('#setupPasswordForm').classList.contains('ucm-hidden'),
        mock: window.__mockCore.keymaps.__km(),
    }));
    if (km2.overlayHidden !== false) console.log('PAGE ERROR: round KM — a real layout change must show the (non-interactive) restart overlay');
    if (km2.overlayTitle !== 'Applying keyboard layout\u2026') console.log('PAGE ERROR: round KM — overlay title copy (got ' + JSON.stringify(km2.overlayTitle) + ')');
    if (km2.overlayNote !== 'The console is restarting \u2014 it will reopen automatically.') console.log('PAGE ERROR: round KM — overlay note copy (got ' + JSON.stringify(km2.overlayNote) + ')');
    if (!km2.spinner) console.log('PAGE ERROR: round KM — the overlay must carry the busy spinner');
    if (km2.ovZ !== '100') console.log('PAGE ERROR: round KM — the restart overlay must sit above everything (z-index 100; toast 80 / modal 60) (got ' + km2.ovZ + ')');
    if (km2.step2Hidden !== true) console.log('PAGE ERROR: round KM — the password step must stay HIDDEN while the layout restart is in flight');
    if (km2.mock.puts !== 1 || km2.mock.putLog[0] !== 'de') console.log('PAGE ERROR: round KM — the apply must hit the frame conf ONCE with de (got ' + JSON.stringify(km2.mock) + ')');
    if (km2.mock.flag !== true) console.log('PAGE ERROR: round KM — a real apply must set the asked-once flag (before the restart) (got ' + km2.mock.flag + ')');
    await page.screenshot({ path: path.join(SHOTS, '1e-setup-keymap-restart.png') });
    await wait(500); // the mock change settles at 200ms
    // the re-open: the APP's real boot path (loadSetupKeymap) re-reads the
    // flag (true) + the applied layout (de) and must skip straight to STEP 2 —
    // the user is NOT asked for the layout a second time.
    await page.evaluate(async () => { await window.__mockCore.keymaps.__kmreopen(); });
    await wait(150);
    const km3 = await page.evaluate(() => ({
        applied: window.__mockCore.keymaps.__km().applied,
        flag: window.__mockCore.keymaps.__km().flag,
        step1Hidden: document.querySelector('#setupKeymapForm').classList.contains('ucm-hidden'),
        step2Hidden: document.querySelector('#setupPasswordForm').classList.contains('ucm-hidden'),
        overlayHidden: document.querySelector('#keymapRestart').classList.contains('ucm-hidden'),
    }));
    if (km3.applied !== 'de') console.log('PAGE ERROR: round KM — the mock frame must settle on de (got ' + km3.applied + ')');
    if (km3.flag !== true) console.log('PAGE ERROR: round KM — the flag must still be set after the restart (got ' + km3.flag + ')');
    if (km3.step1Hidden !== true || km3.step2Hidden !== false)
        console.log('PAGE ERROR: round KM — the re-open with the flag set must land on STEP 2 (the password), not re-ask for the layout (got ' + JSON.stringify(km3) + ')');
    if (km3.overlayHidden !== true) console.log('PAGE ERROR: round KM — the re-opened run must clear the overlay (the layout is applied)');
    await page.screenshot({ path: path.join(SHOTS, '1f-setup-step2-after-restart.png') });
    // (we are now on step 2 with the device at de/flag-set; the password
    // mismatch validation below continues)

    // round PW-POLICY: the help text must state the full policy...
    const pwHelp = await page.evaluate(() =>
        (document.querySelector('#setupPasswordForm .p-form-help-text') || {}).textContent || '');
    if (pwHelp.trim() !== 'At least 8 characters, including one number, one uppercase and one lowercase letter, and one special character.')
        console.log('PAGE ERROR: round PW-POLICY - the setup help text must state the full policy (got ' + JSON.stringify(pwHelp.trim()) + ')');
    // ...a weak-but-long password must be REJECTED inline (the old build
    // accepted 'correct-horse' - 5-class check was the whole ask)...
    await page.type('#setupPassword', 'correct-horse');
    await page.click('#setupBtn');
    await wait(400);
    const pwWeak = await page.evaluate(() => ({
        err: document.querySelector('#setupPasswordGroup').classList.contains('is-error'),
        msg: (document.querySelector('#setupPasswordMsg') || {}).textContent || '',
        onDash: !document.querySelector('#appShell').classList.contains('ucm-hidden'),
    }));
    if (pwWeak.err !== true || pwWeak.msg !== 'Include at least one number.')
        console.log('PAGE ERROR: round PW-POLICY - a weak password must show the inline number error (got ' + JSON.stringify(pwWeak) + ')');
    if (pwWeak.onDash !== false)
        console.log('PAGE ERROR: round PW-POLICY - a weak password must NOT create the credential');
    await page.screenshot({ path: path.join(SHOTS, '2a-setup-weak-password.png') });

    // mismatch validation (step 2 — the password; one entry, one create)
    await page.click('#setupPassword', { clickCount: 3 });
    await page.type('#setupPassword', 'Correct1#horse');
    await page.type('#setupConfirm', 'different');
    await page.click('#setupBtn');
    await wait(400);
    await page.screenshot({ path: path.join(SHOTS, '2-setup-mismatch.png') });

    // fix + create -> console (no store chip in the top bar anymore)
    await page.click('#setupConfirm', { clickCount: 3 });
    await page.type('#setupConfirm', 'Correct1#horse');
    await page.click('#setupBtn');
    await wait(900);
    await page.screenshot({ path: path.join(SHOTS, '3-dashboard-clean.png'), fullPage: true });
    const chipGone = await page.evaluate(() => !document.querySelector('#storeChip') && !document.querySelector('#storeModal'));
    if (!chipGone) console.log('PAGE ERROR: store chip/modal still present in the DOM');
    // round H: the setup-success toast drops "The store remains optional."
    const setupToast = await page.evaluate(() => {
        const all = Array.from(document.querySelectorAll('.ucm-toasts .p-notification'));
        const t = all.find((x) => ((x.querySelector('.p-notification__title') || {}).textContent || '') === 'Administrator created');
        return t ? { title: t.querySelector('.p-notification__title').textContent, msg: (t.querySelector('.p-notification__message') || {}).textContent } : { none: true };
    });
    if (!setupToast || setupToast.none !== undefined || setupToast.msg !== 'Local console password set.')
        console.log('PAGE ERROR: the setup-success toast must be "Administrator created" / "Local console password set." (the store-optional sentence is dropped; got ' + JSON.stringify(setupToast) + ') (round H)');
    // CSS-integrity guard (round-17 regression): a mangled rule in app.css
    // (e.g. a rule body swallowing the next rules) is SILENT — no page error,
    // the styles just stop applying. Pin the two computed styles that broke
    // when .p-icon--clock's body was clobbered (it took .ucm-session-chip
    // down with it: pill frame AND clock icon vanished).
    const topbar = await page.evaluate(() => {
        const chip = document.querySelector('#sessionChip');
        const ic = document.querySelector('#sessionChip i');
        const btn = document.querySelector('#lockBtn');
        const lockic = document.querySelector('#lockBtn i');
        if (!chip || !ic || !btn || !lockic) return { error: 'topbar elements missing' };
        const csChip = getComputedStyle(chip);
        const csIc = getComputedStyle(ic);
        const csLock = getComputedStyle(lockic);
        const csBtn = getComputedStyle(btn);
        return {
            chipDisplay: csChip.display,
            chipBg: csChip.backgroundColor,
            chipRadius: csChip.borderRadius,
            clockBg: csIc.backgroundImage.includes('suru-clock.svg'),
            clockH: csIc.height,
            lockBg: csLock.backgroundImage.includes('suru-lock.svg'),
            lockBtnMarginBottom: csBtn.marginBottom,
        };
    });
    if (topbar.error) console.log('PAGE ERROR: ' + topbar.error);
    else {
        // Chromium normalizes computed values (inline-flex -> flex,
        // rgba(247,247,247,1) -> rgb(247,247,247)); the broken-CSS state was
        // display:block + transparent + 0px radius (verified by mutation test).
        if (topbar.chipDisplay !== 'flex' && topbar.chipDisplay !== 'inline-flex')
            console.log('PAGE ERROR: session chip lost its display style (' + JSON.stringify(topbar) + ')');
        if (topbar.chipBg !== 'rgb(247, 247, 247)' && topbar.chipBg !== 'rgba(247, 247, 247, 1)')
            console.log('PAGE ERROR: session chip lost its background (' + JSON.stringify(topbar) + ')');
        if (topbar.chipRadius !== '16px')
            console.log('PAGE ERROR: session chip lost its border-radius (' + JSON.stringify(topbar) + ')');
        if (!topbar.clockBg) console.log('PAGE ERROR: clock icon background not applied');
        if (topbar.lockBtnMarginBottom !== '0px')
            console.log('PAGE ERROR: lock button margin-bottom not zeroed (' + topbar.lockBtnMarginBottom + ')');
        if (!topbar.lockBg) console.log('PAGE ERROR: lock icon background not applied');
    }

    // CPU sparkline guard (dashboard): SVG paths drawn, current-% text set,
    // load stats rendered small. Catches missing mock/renderer wiring the
    // same way the topbar guard catches mangled CSS.
    await wait(4500); // 2+ cpu ticks at the 2 s cadence
    const cpu = await page.evaluate(() => {
        const line = document.querySelector('#cpuLine');
        const area = document.querySelector('#cpuArea');
        const now = document.querySelector('#statCpuNow');
        const load = document.querySelector('#statLoad');
        if (!line || !area || !now || !load) return { error: 'cpu elements missing' };
        const csLoad = getComputedStyle(load);
        const csStat = getComputedStyle(line.closest('.ucm-stat'));
        const ld = line.getAttribute('d') || '';
        const ad = area.getAttribute('d') || '';
        return {
            lineShape: ld.startsWith('M') && /L/.test(ld) ? 'multi' : 'bad:' + ld.slice(0, 20),
            areaClosed: ad.endsWith('Z') && ad.length > ld.length ? true : 'bad',
            nowText: now.textContent,
            loadText: load.textContent,
            loadHint: (document.querySelector('#statLoadHint') || {}).textContent || '',
            loadFontSize: csLoad.fontSize,
            statDisplay: csStat.display,
            lineStroke: getComputedStyle(line).stroke,
        };
    });
    if (cpu.error) console.log('PAGE ERROR: ' + cpu.error);
    else {
        if (cpu.lineShape !== 'multi') console.log('PAGE ERROR: cpu line path not drawn (' + cpu.lineShape + ')');
        if (cpu.areaClosed !== true) console.log('PAGE ERROR: cpu area path not closed (' + cpu.areaClosed + ')');
        if (!/^\d+%$/.test(cpu.nowText)) console.log('PAGE ERROR: cpu current % missing (' + cpu.nowText + ')');
        if (!/cores$/.test(cpu.loadHint)) console.log('PAGE ERROR: load hint missing (' + cpu.loadHint + ')');
        if (!/^\d{1,2}\.\d{2} · \d{1,2}\.\d{2} · \d{1,2}\.\d{2}$/.test(cpu.loadText)) console.log('PAGE ERROR: load stats not small-formatted (' + cpu.loadText + ')');
        // 1.6rem value would be the unstyled .ucm-stat__value; the small
        // override computes to 15.2px.
        if (cpu.loadFontSize !== '15.2px') console.log('PAGE ERROR: load value not shrunk (' + cpu.loadFontSize + ')');
        if (cpu.statDisplay !== 'flex') console.log('PAGE ERROR: cpu stat card lost flex layout (' + cpu.statDisplay + ')');
        if (cpu.lineStroke !== 'rgb(233, 84, 32)') console.log('PAGE ERROR: cpu line not orange (' + cpu.lineStroke + ')');
    }
    await page.screenshot({ path: path.join(SHOTS, '3b-cpu-graph.png') });

    // ---- round P: the process control modal (top/htop-style, from the
    // System load card's info icon). MODELS the process-control plug: procs
    // returns a canned live list, kill records the call + removes the pid.
    // Seeds 3 distinct rows so the 3 sorts (name/CPU/RAM) are distinguishable.
    const PROC_SEED = [
        { pid: 200, name: 'zz-app',   state: 'R', ppid: 1,   rss: 1000,     cpu: 42.5 },
        { pid: 100, name: 'aa-core',  state: 'S', ppid: 1,   rss: 50000000, cpu: 7.0 },
        { pid: 300, name: 'mm-mid',   state: 'S', ppid: 100, rss: 2048,     cpu: null },
        { pid: 400, name: 'dd-disk',  state: 'D', ppid: 1,   rss: 4096,     cpu: null },
    ];
    await page.evaluate((seed) => { window.__mockCore.machine.__setprocs(seed); }, PROC_SEED);
    const pInfo = await page.evaluate(() => {
        const btn = document.querySelector('#procInfoBtn');
        const card = document.querySelector('.ucm-stat--cpu');
        if (!btn) return { present: false };
        const ic = btn.querySelector('.p-icon--information');
        return { present: true, inCpuCard: card ? card.contains(btn) : null, hasIcon: !!ic, visible: btn.getBoundingClientRect().width > 0 };
    });
    if (!pInfo.present) console.log('PAGE ERROR: the System load card must carry the process info icon button (#procInfoBtn) (round P)');
    else {
        if (pInfo.inCpuCard !== true) console.log('PAGE ERROR: the info icon must sit INSIDE the System load (cpu) card (round P)');
        if (pInfo.hasIcon !== true) console.log('PAGE ERROR: the info button must carry the house .p-icon--information glyph (round P)');
        if (pInfo.visible !== true) console.log('PAGE ERROR: the info button must be visible (round P)');
    }
    // Guard the click: if the button is missing (the PE above fired), skip the
    // whole modal flow cleanly instead of FATALing the run on a missing selector
    // (the house "missing card -> clean PAGE ERROR, not FATAL" idiom).
    if (pInfo.present) await page.click('#procInfoBtn');
    await wait(400); // first poll fills the rows
    const procModal = () => page.evaluate(() => {
        const m = document.querySelector('.ucm-modal--procs');
        if (!m) return { open: false };
        const ths = Array.from(m.querySelectorAll('thead th')).map((th) => th.textContent.trim());
        const rows = Array.from(m.querySelectorAll('tbody tr'));
        const nameCol = rows.map((tr) => tr.children[1].textContent.trim());
        const stateCol = rows.map((tr) => tr.children[2].textContent.trim());
        const cpuCol = rows.map((tr) => tr.children[3].textContent.trim());
        const cardH = m.querySelector('.ucm-modal__card') ? Math.round(m.querySelector('.ucm-modal__card').getBoundingClientRect().height) : null;
        const status = (m.querySelector('.ucm-procs__status') || {}).textContent || null;
        const nameCellsMono = rows.every((tr) => tr.children[1].classList.contains('ucm-mono'));
        const stopBtns = m.querySelectorAll('.ucm-procs__stop');
        const csCpuTd = rows.length ? getComputedStyle(rows[0].children[3]).textAlign : null;
        const csStateTd = rows.length ? getComputedStyle(rows[0].children[2]).textAlign : null;
        const nameColPct = (() => { const t = m.querySelector('table'); const n = t && t.querySelectorAll('thead th')[1]; return t && n ? Math.round((n.getBoundingClientRect().width / t.getBoundingClientRect().width) * 100) : null; })();
        const csTh = m.querySelector('thead th') ? { tt: getComputedStyle(m.querySelector('thead th')).textTransform, bg: getComputedStyle(m.querySelector('thead th')).backgroundColor } : null;

        const sortedTh = Array.from(m.querySelectorAll('thead th')).findIndex((th) => th.classList.contains('is-sorted'));
        const sortedDesc = Array.from(m.querySelectorAll('thead th')).some((th) => th.classList.contains('is-sorted-desc'));
        // round P2: the per-column widths (the jump probe - they must be stable
        // across re-renders once the layout is pinned), the icon-only Stop
        // reads (the suru X: icon child, no visible text, aria-label + title),
        // and the CPU header sort-arrow glyph (the default-sort pin).
        const colW = Array.from(m.querySelectorAll('thead th')).map((th) => Math.round(th.getBoundingClientRect().width));
        const stops = Array.from(m.querySelectorAll('.ucm-procs__stop'));
        const stopIcon = stops.length ? stops.every((b) => !!b.querySelector('.p-icon--window-close')) : null;
        const stopNoText = stops.length ? stops.every((b) => !b.textContent.trim()) : null;
        const stopAria = stops.length ? stops.every((b) => /^Stop \S+ \(\d+\)$/.test(b.getAttribute('aria-label') || '')) : null;
        const stopTitle = stops.length ? stops.every((b) => ((b.getAttribute('title') || '') === ((b.getAttribute('aria-label') || '')))) : null;
        const cpuArrow = m.querySelector('.ucm-procs__th.is-sorted-desc .ucm-procs__thlabel') ? getComputedStyle(m.querySelector('.ucm-procs__th.is-sorted-desc .ucm-procs__thlabel'), '::after').content : null;
        return { open: true, ths, rowCount: rows.length, nameCol, stateCol, cpuCol, status, nameCellsMono, stopCount: stopBtns.length, sortedTh, sortedDesc, csCpuTd, csStateTd, nameColPct, csTh, cardH, colW, stopIcon, stopNoText, stopAria, stopTitle, cpuArrow };
    });
    let pm = await procModal();
    if (!pm.open) console.log('PAGE ERROR: clicking the info icon must open the process modal (round P)');
    else {
        if (JSON.stringify(pm.ths) !== JSON.stringify(['PID', 'Name', 'State', 'CPU %', 'RAM', 'Stop']))
            console.log('PAGE ERROR: the process table headers are wrong (got ' + JSON.stringify(pm.ths) + ') (round P)');
        if (pm.rowCount !== 4) console.log('PAGE ERROR: the process table must list the 4 seeded processes (got ' + pm.rowCount + ') (round P)');
        if (pm.status !== '4 processes') console.log('PAGE ERROR: the process status line must read the count (got ' + JSON.stringify(pm.status) + ') (round P)');
        if (JSON.stringify(pm.nameCol) !== JSON.stringify(['zz-app', 'aa-core', 'mm-mid', 'dd-disk']))
            console.log('PAGE ERROR: default sort must be CPU descending (most active on top; the nulls last, by pid) (got ' + JSON.stringify(pm.nameCol) + ') (round P2)');
        if (JSON.stringify(pm.cpuCol) !== JSON.stringify(['42.5', '7', '\u2014', '\u2014']))
            console.log('PAGE ERROR: the CPU column must render 42.5 / 7 / (null=em-dash) x2 in cpu-desc order (got ' + JSON.stringify(pm.cpuCol) + ') (round P2)');
        if (pm.sortedTh !== 3 || pm.sortedDesc !== true)
            console.log('PAGE ERROR: the CPU % header must show the active DESC sort marker on open (th=' + pm.sortedTh + ' desc=' + pm.sortedDesc + ') (round P2)');
        if (pm.cpuArrow === 'none' || pm.cpuArrow === null || (pm.cpuArrow || '').indexOf('\u25bc') === -1)
            console.log('PAGE ERROR: the default CPU-desc header must render the desc arrow (got ' + JSON.stringify(pm.cpuArrow) + ') (round P2)');
        // STATE column: a readable WORD per row (the raw /proc code is not
        // self-explanatory) - R/S/S/D in the default cpu-desc order render as
        // Running / Sleeping / Sleeping / Disk I/O. A closing paren or a bare
        // letter would be a regression (the round-P field-index bug). Each cell
        // carries a legend title + the column header carries the full legend.
        if (JSON.stringify(pm.stateCol) !== JSON.stringify(['Running', 'Sleeping', 'Sleeping', 'Disk I/O']))
            console.log('PAGE ERROR: the State column must show readable words per row (got ' + JSON.stringify(pm.stateCol) + ', want Running/Sleeping/Sleeping/Disk I/O in cpu-desc order) (round P)');
        if (!pm.stateCol.every((c) => c.length > 1 && c.indexOf('(') === -1))
            console.log('PAGE ERROR: every State cell must be a readable word, not a letter or a paren (got ' + JSON.stringify(pm.stateCol) + ') (round P)');
        const stateLegend = await page.evaluate(() => {
            const m = document.querySelector('.ucm-modal--procs');
            const head = m.querySelector('thead th:nth-child(3)');
            const dCell = Array.from(m.querySelectorAll('tbody tr')).find((tr) => tr.children[2].textContent.trim() === 'Disk I/O');
            return { head: head ? head.title : null, cell: dCell ? dCell.children[2].title : null };
        });
        if (!stateLegend.head || stateLegend.head.indexOf('D = Uninterruptible sleep') === -1 || stateLegend.head.indexOf('R = Running') === -1)
            console.log('PAGE ERROR: the State column header must carry the full legend (got ' + JSON.stringify(stateLegend.head) + ') (round P)');
        if (!stateLegend.cell || stateLegend.cell.indexOf('Uninterruptible') === -1)
            console.log('PAGE ERROR: a D State cell must carry a readable legend in its title (got ' + JSON.stringify(stateLegend.cell) + ') (round P)');
        if (pm.nameCellsMono !== true) console.log('PAGE ERROR: the Name (value) cells must be house-mono (ucm-mono) (round P)');
        if (pm.stopCount !== 4) console.log('PAGE ERROR: every row needs a Stop control (got ' + pm.stopCount + ') (round P)');
        // round P2: the Stop control is the ICON-ONLY X (the interface-
        // disconnect idiom) - no column of "Stop" words: the suru-close glyph
        // is the only child, the textContent is empty, and the aria-label +
        // title carry the meaning (identical, so the hover matches the a11y).
        if (pm.stopIcon !== true)
            console.log('PAGE ERROR: every Stop button must carry the suru-close X icon (.p-icon--window-close) (round P2)');
        if (pm.stopNoText !== true)
            console.log('PAGE ERROR: the Stop buttons must be icon-only (no visible text; a column of "Stop" words is gone) (round P2)');
        if (pm.stopAria !== true)
            console.log('PAGE ERROR: each Stop icon must keep its aria-label naming the process + pid (round P2)');
        if (pm.stopTitle !== true)
            console.log('PAGE ERROR: each Stop icon must carry a title equal to its aria-label (the hover) (round P2)');
        // CSS-integrity guard (the house idiom: pin the computed styles that a
        // clobbered app.css rule would silently lose): the numeric columns
        // right-align, the header is the faint uppercase house table idiom, and
        // the header row carries a background (the sticky-header surface).
        if (pm.csCpuTd !== 'right')
            console.log('PAGE ERROR: the CPU (numeric) column must right-align (got ' + JSON.stringify(pm.csCpuTd) + ') (round P)');
        // round P3b: the right-hand GROUP is the balance fix - State joins the
        // right-aligned numeric columns, and Name is the dominant column
        // (>= 50% of the table; the old 25% felt starved next to 17% State).
        if (pm.csStateTd !== 'center')
            console.log('PAGE ERROR: the State column content must be CENTERED (its position is the right-hand group; the P3b right-align was a misread) (got ' + JSON.stringify(pm.csStateTd) + ') (round P3c)');
        if (pm.nameColPct == null || pm.nameColPct < 50)
            console.log('PAGE ERROR: the Name column must be the dominant (>= 50%) column (got ' + JSON.stringify(pm.nameColPct) + '%) (round P3b)');
        if (!pm.csTh || pm.csTh.tt !== 'uppercase')
            console.log('PAGE ERROR: the process header must be the house faint-UPPERCASE table idiom (got ' + JSON.stringify(pm.csTh) + ') (round P)');
        if (!pm.csTh || !pm.csTh.bg || pm.csTh.bg === 'rgba(0, 0, 0, 0)')
            console.log('PAGE ERROR: the sticky process header row must carry a background (got ' + JSON.stringify(pm.csTh) + ') (round P)');
        // round P2: the modal OPENS cpu-desc, so the first click TOGGLES to ASC
        // (nulls first, by pid; then 7.0, 42.5).
        await page.evaluate(() => { document.querySelector('.ucm-modal--procs thead th').parentElement.children[3].click(); });
        await wait(150);
        pm = await procModal();
        if (JSON.stringify(pm.nameCol) !== JSON.stringify(['mm-mid', 'dd-disk', 'aa-core', 'zz-app']))
            console.log('PAGE ERROR: the CPU toggle (default desc -> asc) must order nulls (mm,dd) then 7.0, 42.5 (got ' + JSON.stringify(pm.nameCol) + ') (round P2)');
        if (pm.sortedTh !== 3 || pm.sortedDesc !== false)
            console.log('PAGE ERROR: after the toggle the CPU header must show ASC (th=' + pm.sortedTh + ' desc=' + pm.sortedDesc + ') (round P2)');
        // SORT by CPU again -> DESC (42.5, 7.0, then the nulls by pid)
        await page.evaluate(() => { document.querySelector('.ucm-modal--procs thead th').parentElement.children[3].click(); });
        await wait(150);
        pm = await procModal();
        if (JSON.stringify(pm.nameCol) !== JSON.stringify(['zz-app', 'aa-core', 'mm-mid', 'dd-disk']))
            console.log('PAGE ERROR: sorting by CPU desc must order 42.5, 7.0, then the nulls by pid (got ' + JSON.stringify(pm.nameCol) + ') (round P)');
        if (pm.sortedTh !== 3 || pm.sortedDesc !== true)
            console.log('PAGE ERROR: the CPU header must show the active DESC sort marker (th=' + pm.sortedTh + ' desc=' + pm.sortedDesc + ') (round P)');
        // SORT by RAM (th index 4) -> DESC
        await page.evaluate(() => { document.querySelector('.ucm-modal--procs thead th').parentElement.children[4].click(); });
        await wait(150);
        pm = await procModal();
        if (JSON.stringify(pm.nameCol) !== JSON.stringify(['aa-core', 'dd-disk', 'mm-mid', 'zz-app']))
            console.log('PAGE ERROR: sorting by RAM desc must order 50MB, 4KB, 2KB, 1KB (got ' + JSON.stringify(pm.nameCol) + ') (round P)');
        // back to NAME asc (th index 1) so the Stop row below is deterministic
        await page.evaluate(() => { document.querySelector('.ucm-modal--procs thead th').parentElement.children[1].click(); });
        await wait(150);
        pm = await procModal();
        if (JSON.stringify(pm.nameCol) !== JSON.stringify(['aa-core', 'dd-disk', 'mm-mid', 'zz-app']))
            console.log('PAGE ERROR: re-sorting by NAME asc must restore aa-core, dd-disk, mm-mid, zz-app (got ' + JSON.stringify(pm.nameCol) + ') (round P)');
        // round P2 - the COLUMN JUMP probe (the user's "can't tell which
        // column expands/collapses"): the rows are fully rebuilt every 2 s poll
        // and the content lengths change (state words, cpu, ram, names, count),
        // so with the auto layout the columns re-computed and slid ~240 px
        // between polls (measured: State +198, Name +64, Stop -58). With the
        // pinned fixed layout the colgroup/thead define the widths once -
        // seed DIFFERENT data (a 26-char name, a new state word, 123.4 % cpu,
        // 1 GiB ram, a 5th row) and every column width must hold.
        const colsWBefore = pm.colW;
        await page.evaluate((seed) => { window.__mockCore.machine.__setprocs(seed); }, [
            { pid: 200, name: 'zz-application-daemon-worker', state: 'W', ppid: 1,   rss: 1073741824, cpu: 123.4 },
            { pid: 100, name: 'aa-core',                      state: 'R', ppid: 1,   rss: 1024,       cpu: 0 },
            { pid: 300, name: 'mm',                           state: 'Z', ppid: 100, rss: 50000000,   cpu: 88.8 },
            { pid: 400, name: 'dd-disk',                      state: 'S', ppid: 1,   rss: 2048,       cpu: 5 },
            { pid: 500, name: 'ee-extra-process-long',        state: 'I', ppid: 1,   rss: 4096,       cpu: 3.3 },
        ]);
        await wait(2200); // one full poll cycle
        pm = await procModal();
        if (JSON.stringify(pm.colW) !== JSON.stringify(colsWBefore))
            console.log('PAGE ERROR: the process table columns must NOT move when the polled data changes (fixed layout) - ' + JSON.stringify(colsWBefore) + ' -> ' + JSON.stringify(pm.colW) + ' (round P2)');
        if (pm.rowCount !== 5)
            console.log('PAGE ERROR: the 5th seeded process must appear on the re-poll (got ' + pm.rowCount + ' rows) (round P2)');
        // re-seed the original 4 so the Stop flow below is deterministic
        // (it stops the FIRST row, which the name sort pins to aa-core).
        await page.evaluate((seed) => { window.__mockCore.machine.__setprocs(seed); }, PROC_SEED);
        await wait(2200);
        pm = await procModal();
        // round P3c - the user's 1280x800 VM reported a HORIZONTAL SCROLLBAR
        // (the table's fixed column-sum was its minimum width and the wrap had
        // zero slack) and the "STOP" header ellipsized to "S...". Name is now
        // the width-less flexible filler, so resize to the user's viewport and
        // assert: the table fits the wrap (no horizontal overflow) and the STOP
        // header renders in full (Range text box vs the cell content box -
        // clientWidth misses single-line clipping; scrollWidth did not).
        await page.setViewport({ width: 1280, height: 800, deviceScaleFactor: 1 });
        await wait(200);
        const narrow = await page.evaluate(() => {
            const m = document.querySelector('.ucm-modal--procs');
            const wrap = m.querySelector('.ucm-procs__scroll');
            const t = m.querySelector('table');
            const stopTh = m.querySelectorAll('thead th')[5];
            const r = document.createRange(); r.selectNodeContents(stopTh);
            const tb = r.getBoundingClientRect();
            const cb = stopTh.getBoundingClientRect();
            // the cell is box-sizing:border-box with .5rem (.41rem) horizontal
            // padding - the "STOP" text must fit the CONTENT box (cell minus
            // padding), not the full cell, or it ellipsizes (P3b's 40 px col
            // left 24 px of content for a 30.8 px "STOP").
            const cs = getComputedStyle(stopTh);
            const contentW = cb.width - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
            const xIcon = t.querySelector('.ucm-procs__stop .p-icon--window-close');
            return {
                overflow: wrap.scrollWidth - wrap.clientWidth,
                tableFits: t.getBoundingClientRect().width <= wrap.clientWidth + 1,
                stopHeaderClipped: tb.width > contentW + 1,
                xFits: xIcon ? xIcon.getBoundingClientRect().width <= cb.width : false,
            };
        });
        // AND a 900px viewport: the card caps at 68rem so the wrap is 1037 px
        // at any width >= ~1150, but at 900 the wrap is only 849 px - P3b's six
        // fixed px widths summed to 1037 (the table's MINIMUM width) and would
        // overflow here (1037 > 849) = the user's horizontal scrollbar. With the
        // width-less Name filler the table min is only the five fixed cols
        // (~424 px), so it fits at ANY wrap width.
        await page.setViewport({ width: 900, height: 800, deviceScaleFactor: 1 });
        await wait(200);
        const tight = await page.evaluate(() => {
            const m = document.querySelector('.ucm-modal--procs');
            const wrap = m.querySelector('.ucm-procs__scroll');
            const t = m.querySelector('table');
            return { wrapClient: wrap.clientWidth, tableW: Math.round(t.getBoundingClientRect().width), overflows: wrap.scrollWidth - wrap.clientWidth };
        });
        await page.setViewport({ width: 1440, height: 900, deviceScaleFactor: 1 });
        await wait(200);
        if (narrow.tableFits !== true || narrow.overflow > 1)
            console.log('PAGE ERROR: at 1280x800 the process table must fit its wrap with no horizontal overflow (Name is the flexible filler) (got ' + JSON.stringify(narrow) + ') (round P3c)');
        if (narrow.stopHeaderClipped !== false)
            console.log('PAGE ERROR: the STOP header must render in full (no ellipsis) at 1280x800 (got ' + JSON.stringify(narrow) + ') (round P3c)');
        if (narrow.xFits !== true)
            console.log('PAGE ERROR: the X icon must fit the action column (got ' + JSON.stringify(narrow) + ') (round P3c)');
        if (tight.overflows > 1 || tight.tableW > tight.wrapClient + 1)
            console.log('PAGE ERROR: at a 900px viewport (wrap 849 px) the process table must still fit - the Name filler keeps the table min-width tiny (got ' + JSON.stringify(tight) + ') (round P3c)');
        // STOP the first row (aa-core, pid 100) - CONFIRM-GATED, then confirm.
        // Capture the card height FIRST: opening the confirm must SQUEEZE the
        // scrollable table (the card is a fixed height), NOT grow the card -
        // that is the round-P-fix "confirm pinned to the bottom" behaviour.
        const cardHBefore = pm.cardH;
        // round P2: the per-row Stop is the icon-only X (aria-labelled) - the
        // click path is unchanged, and the confirm-gated SIGKILL flow below is
        // the same.
        await page.evaluate(() => { document.querySelector('.ucm-modal--procs tbody tr .ucm-procs__stop').click(); });
        await wait(150);
        const confirm = await page.evaluate(() => {
            const m = document.querySelector('.ucm-modal--procs');
            const c = m ? m.querySelector('.ucm-confirm') : null;
            if (!c) return { present: false };
            const card = m.querySelector('.ucm-modal__card');
            const btn = c.querySelector('button.p-button--negative');
            const b = btn.getBoundingClientRect();
            const cr = card.getBoundingClientRect();
            return {
                present: true,
                msg: (c.querySelector('.ucm-confirm__msg') || {}).textContent || null,
                btn: !!btn,
                cardH: card ? Math.round(cr.height) : null,
                // the confirm button must sit INSIDE the card, near its bottom,
                // with the card's own bottom padding below it (not flush to the
                // edge, not clipped below the card).
                btnWithinCard: btn ? (b.bottom <= cr.bottom + 1 && b.top >= cr.top) : false,
                btnBottomPad: btn ? Math.round(cr.bottom - b.bottom) : null,
            };
        });
        if (confirm.present) {
            if (confirm.btnWithinCard !== true)
                console.log('PAGE ERROR: the Stop confirm button must be fully INSIDE the modal card (not clipped out of view) (round P-fix)');
            if (confirm.btnBottomPad == null || confirm.btnBottomPad < 8)
                console.log('PAGE ERROR: the Stop confirm button must keep the card bottom padding below it (got ' + JSON.stringify(confirm.btnBottomPad) + 'px) (round P-fix)');
        }
        if (!confirm.present) console.log('PAGE ERROR: Stop must be confirm-gated (an in-modal .ucm-confirm) (round P)');
        else {
            if (!confirm.msg || confirm.msg.indexOf('aa-core (pid 100)') === -1 || confirm.msg.indexOf('SIGKILL') === -1)
                console.log('PAGE ERROR: the Stop confirm must name the process + SIGKILL (got ' + JSON.stringify(confirm.msg) + ') (round P)');
            if (!confirm.btn) console.log('PAGE ERROR: the Stop confirm must carry a negative (Stop?) button (round P)');
        }
        await page.evaluate(() => { const c = document.querySelector('.ucm-modal--procs .ucm-confirm'); const b = c && c.querySelector('button.p-button--negative'); if (b) b.click(); });
        await wait(300); // the kill resolves + refresh re-polls (mock removed pid 100)
        const afterKill = await page.evaluate(() => {
            const m = document.querySelector('.ucm-modal--procs');
            const rows = Array.from(m ? m.querySelectorAll('tbody tr') : []);
            const names = rows.map((tr) => tr.children[1].textContent.trim());
            const toast = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).find((x) => ((x.querySelector('.p-notification__title') || {}).textContent || '') === 'Process stopped');
            return {
                open: !!m, rowCount: rows.length, names,
                killed: !names.includes('aa-core'),
                toast: !!toast,
                killCalls: window.__mockCore.machine.__killCalls(),
            };
        });
        if (JSON.stringify(afterKill.killCalls) !== JSON.stringify([{ pid: 100, sig: 9 }]))
            console.log('PAGE ERROR: confirming Stop must send SIGKILL (sig 9) to pid 100 (got ' + JSON.stringify(afterKill.killCalls) + ') (round P)');
        if (afterKill.rowCount !== 3 || !afterKill.killed)
            console.log('PAGE ERROR: the stopped process must disappear on re-poll (got ' + JSON.stringify(afterKill.names) + ') (round P)');
        if (!afterKill.toast) console.log('PAGE ERROR: a successful Stop must toast "Process stopped" (round P)');
        await page.screenshot({ path: path.join(SHOTS, '3c-procs-modal.png'), fullPage: true });
        // SQUEEZE test (round P-fix): with a TALL table (the real case - dozens of
        // processes overflow the bounded card), opening the Stop confirm must NOT
        // grow the card - the scrollable table area shrinks so the confirm fits with
        // bottom padding. Seed 60 rows so the table is definitely taller than the
        // card, open the confirm, and assert the card height is unchanged + the
        // button is inside with padding. Then Cancel (do not kill) and reset.
        await page.evaluate((n) => { const seed = []; for (let i = 1; i <= n; i++) seed.push({ pid: 1000 + i, name: 'proc-' + String(i).padStart(2, '0'), state: 'S', ppid: 1, rss: i * 1024, cpu: (i % 7) * 3 }); window.__mockCore.machine.__setprocs(seed); }, 60);
        await wait(2200); // one full poll cycle (the modal refreshes every 2 s)
        const tall0 = await page.evaluate(() => { const m = document.querySelector('.ucm-modal--procs'); const sc = m.querySelector('.ucm-procs__scroll'); const tb = m.querySelector('tbody'); return { cardH: Math.round(m.querySelector('.ucm-modal__card').getBoundingClientRect().height), scrollable: sc ? sc.scrollHeight > sc.clientHeight : false, rowsRendered: tb ? tb.querySelectorAll('tr').length : null }; });
        if (!tall0.scrollable) console.log('PAGE ERROR: the 60-row table must overflow the card (be scrollable) for the squeeze test (got ' + JSON.stringify(tall0) + ') (round P-fix)');
        await page.evaluate(() => { document.querySelector('.ucm-modal--procs tbody tr .ucm-procs__stop').click(); });
        await wait(200);
        const tall1 = await page.evaluate(() => { const m = document.querySelector('.ucm-modal--procs'); const card = m.querySelector('.ucm-modal__card'); const c = m.querySelector('.ucm-confirm'); const btn = c ? c.querySelector('button.p-button--negative') : null; const b = btn.getBoundingClientRect(); const cr = card.getBoundingClientRect(); return { cardH: Math.round(cr.height), btnWithin: btn ? (b.bottom <= cr.bottom + 1 && b.top >= cr.top) : false, pad: btn ? Math.round(cr.bottom - b.bottom) : null }; });
        if (tall0.cardH != null && tall1.cardH != null && tall1.cardH - tall0.cardH > 1)
            console.log('PAGE ERROR: with a tall table the Stop confirm must SQUEEZE the scroll area, not grow the card - height ' + tall0.cardH + ' -> ' + tall1.cardH + ' (round P-fix)');
        if (tall1.btnWithin !== true) console.log('PAGE ERROR: with a tall table the Stop confirm button must stay inside the card (round P-fix)');
        if (tall1.pad == null || tall1.pad < 8) console.log('PAGE ERROR: with a tall table the Stop confirm must keep bottom padding (got ' + JSON.stringify(tall1.pad) + 'px) (round P-fix)');
        await page.evaluate(() => { const c = document.querySelector('.ucm-modal--procs .ucm-confirm'); const b = c && c.querySelector('button.p-button--base'); if (b) b.click(); });
        await wait(150);
        // CLOSE the modal (the close button) and confirm the poll stopped
        await page.evaluate(() => { const m = document.querySelector('.ucm-modal--procs'); const b = m && m.querySelector('.ucm-modal__head button[aria-label="Close"]'); if (b) b.click(); });
        await wait(150);
        const closed = await page.evaluate(() => ({ gone: !document.querySelector('.ucm-modal--procs') }));
        if (closed.gone !== true) console.log('PAGE ERROR: the close button must close the process modal (round P)');
        await page.evaluate(() => { window.__mockCore.machine.__setprocs([]); });
    }

    // ---- round M: the Model assertion modal (the REST equivalent of
    // `snap known model`), from the info icon on the dashboard Model card.
    // MODELS the assertion the same way the mock models everything: core.
    // system.model() (already a canned full assertion with a snaps: list). The
    // modal is read-only (headers as a KV list + the snaps: table).
    const mInfo = await page.evaluate(() => {
        const btn = document.querySelector('#modelInfoBtn');
        const card = document.querySelector('#modelStat');
        if (!btn) return { present: false };
        return { present: true, inModelCard: card ? card.contains(btn) : null, hasIcon: !!btn.querySelector('.p-icon--information'), visible: btn.getBoundingClientRect().width > 0 };
    });
    if (!mInfo.present) console.log('PAGE ERROR: the Model card must carry the model-assertion info icon button (#modelInfoBtn) (round M)');
    else {
        if (mInfo.inModelCard !== true) console.log('PAGE ERROR: the model info icon must sit INSIDE the Model card (round M)');
        if (mInfo.hasIcon !== true) console.log('PAGE ERROR: the model info button must carry the house .p-icon--information glyph (round M)');
        if (mInfo.visible !== true) console.log('PAGE ERROR: the model info button must be visible (round M)');
    }
    if (mInfo.present) await page.click('#modelInfoBtn');
    await wait(400); // the assertion read resolves
    const modelModal = await page.evaluate(() => {
        const m = document.querySelector('.ucm-modal');
        if (!m || !m.querySelector('.ucm-model__kv')) return { open: false };
        const head = (m.querySelector('.ucm-modal__head .p-heading--5') || {}).textContent || null;
        const kv = m.querySelector('.ucm-model__kv');
        const kvPairs = Array.from(kv.querySelectorAll(':scope > div')).map((d) => [d.querySelector('dt').textContent.trim(), d.querySelector('dd').textContent.trim()]);
        const ths = Array.from(m.querySelectorAll('.ucm-model__snaps thead th')).map((th) => th.textContent.trim());
        const rows = Array.from(m.querySelectorAll('.ucm-model__snaps tbody tr')).map((tr) => Array.from(tr.children).map((td) => td.textContent.trim()));
        const summary = (m.querySelector('.ucm-model__summary') || {}).textContent || null;
        // round SER: the Serial section (appended at the BOTTOM, after the
        // snaps table) - its KV rows + caption + position relative to the
        // snaps table.
        const serialCap = (m.querySelector('.ucm-model__serial') || {}).textContent || null;
        const serialKv = m.querySelector('.ucm-model__serial-kv');
        const serialPairs = serialKv ? Array.from(serialKv.querySelectorAll(':scope > div')).map((d) => [d.querySelector('dt').textContent.trim(), d.querySelector('dd').textContent.trim()]) : [];
        // serialKv.compareDocumentPosition(snapsTable) reports PRECEDING when
        // the snaps table comes BEFORE the serial kv (serial at the bottom).
        const serialAfterSnaps = (serialKv && m.querySelector('.ucm-model__snaps')) ? (serialKv.compareDocumentPosition(m.querySelector('.ucm-model__snaps')) & Node.DOCUMENT_POSITION_PRECEDING) !== 0 : null;
        return { open: true, head, kvPairs, ths, rows, summary, serialCap, serialPairs, serialAfterSnaps };
    });
    if (!modelModal.open) console.log('PAGE ERROR: clicking the Model info icon must open the model-assertion modal (round M)');
    else {
        if (modelModal.head !== 'Model') console.log('PAGE ERROR: the model modal head must read "Model" (got ' + JSON.stringify(modelModal.head) + ') (round M)');
        // every top-level header (except the snaps: list) is a KV row - the raw
        // assertion field names, faithful to `snap known model`.
        const kvMap = Object.fromEntries(modelModal.kvPairs.map(([k, v]) => [k, v]));
        const want = { model: 'core-24-kvm', base: 'core24', grade: 'signed', 'brand-id': 'canonical', 'authority-id': 'canonical', architecture: 'amd64', series: '16', 'sign-key-sha3-384': 'stub-key-id' };
        for (const [k, v] of Object.entries(want)) {
            if (kvMap[k] !== v) console.log('PAGE ERROR: the model modal KV is missing/wrong ' + k + ' (got ' + JSON.stringify(kvMap[k]) + ', want ' + v + ') (round M)');
        }
        if ('snaps' in kvMap) console.log('PAGE ERROR: the snaps: list must NOT be a KV row (it is a table) (round M)');
        // the snaps: table: headers + one row per declared snap (5 in the mock).
        if (JSON.stringify(modelModal.ths) !== JSON.stringify(['Name', 'Type', 'Presence', 'Default channel']))
            console.log('PAGE ERROR: the model snaps table headers are wrong (got ' + JSON.stringify(modelModal.ths) + ') (round M)');
        if (modelModal.rows.length !== 5) console.log('PAGE ERROR: the model snaps table must list the 5 declared snaps (got ' + modelModal.rows.length + ') (round M)');
        const r0 = modelModal.rows[0] || [];
        if (r0[0] !== 'snapd' || r0[1] !== 'snapd' || r0[2] !== '\u2014' || r0[3] !== 'latest/stable')
            console.log('PAGE ERROR: the first snaps row (snapd) is wrong - an absent presence must read an em-dash (got ' + JSON.stringify(r0) + ') (round M)');
        const r4 = modelModal.rows[4] || [];
        if (r4[0] !== 'snap-store' || r4[1] !== 'app' || r4[2] !== 'required' || r4[3] !== 'latest/stable')
            console.log('PAGE ERROR: the required app row (snap-store) is wrong - presence "required" must show (got ' + JSON.stringify(r4) + ') (round M)');
        if (!modelModal.summary || modelModal.summary.indexOf('Model core-24-kvm') === -1 || modelModal.summary.indexOf('base core24') === -1)
            console.log('PAGE ERROR: the model summary line must name the model + base (got ' + JSON.stringify(modelModal.summary) + ') (round M)');
        // round SER: the Serial section (the device's store registration) sits
        // at the BOTTOM of the modal with a "Serial" caption and a KV list of
        // the serial assertion's identity headers - raw field names, faithful
        // to `snap known serial`. The multi-line device-key and the signature
        // block are NOT shown (user: not needed in a UI).
        if (modelModal.serialCap !== 'Serial')
            console.log('PAGE ERROR: the model modal must carry a "Serial" caption at the bottom (got ' + JSON.stringify(modelModal.serialCap) + ') (round SER)');
        const serMap = Object.fromEntries(modelModal.serialPairs);
        const wantSer = { 'brand-id': 'QfOqF7d2M1Pk2O0SbEKqTdB9Ry2aI0BP', model: 'frame-uc24', serial: 'f6d4b37a-3659-48f4-9617-6a93c831c0b0', 'device-key-sha3-384': 'nGHMcwRduTnrdVN5cqd0YqoG7g6OhvYMfyBnINYVfwBrpL8_i7ukSMS5PM6CY5e7', timestamp: '2026-11-13T10:59:36.526205Z', 'sign-key-sha3-384': 'wrfougkz3Huq2T_KklfnufCC0HzG7bJ9wP99GV0FF-D3QH3eJtuSRlQc2JhrAoh1' };
        for (const [k, v] of Object.entries(wantSer)) {
            if (serMap[k] !== v) console.log('PAGE ERROR: the Serial section is missing/wrong ' + k + ' (got ' + JSON.stringify(serMap[k]) + ', want ' + v + ') (round SER)');
        }
        if ('device-key' in serMap) console.log('PAGE ERROR: the multi-line device-key must NOT be shown in the Serial section (round SER)');
        if ('type' in serMap) console.log('PAGE ERROR: the raw assertion type header is not an identity field - it must not clutter the Serial section (got ' + JSON.stringify(serMap) + ') (round SER)');
        if (modelModal.serialAfterSnaps !== true)
            console.log('PAGE ERROR: the Serial section must sit at the BOTTOM of the modal (after the snaps table) (got ' + JSON.stringify(modelModal.serialAfterSnaps) + ') (round SER)');
        await page.screenshot({ path: path.join(SHOTS, '3e-model-modal.png'), fullPage: true });
        // close it
        await page.evaluate(() => { const m = document.querySelector('.ucm-modal'); const b = m && m.querySelector('.ucm-modal__head button[aria-label="Close"]'); if (b) b.click(); });
        await wait(150);
        const mClosed = await page.evaluate(() => ({ gone: !document.querySelector('.ucm-model__kv') }));
        if (mClosed.gone !== true) console.log('PAGE ERROR: the close button must close the model modal (round M)');
        // round SER: a device WITHOUT a serial ({} - classic box / not yet
        // registered) must OPEN the same modal with the model intact and the
        // Serial section OMITTED (no empty caption). Restore the mock serial
        // afterwards.
        await page.evaluate(() => { window.__mockCore.system.__setserial({}); });
        await page.click('#modelInfoBtn');
        await wait(400);
        const noSer = await page.evaluate(() => {
            const m = document.querySelector('.ucm-modal');
            if (!m) return { open: false };
            return {
                open: true,
                modelKv: !!m.querySelector('.ucm-model__kv'),
                serialCap: !!m.querySelector('.ucm-model__serial'),
                serialKv: !!m.querySelector('.ucm-model__serial-kv'),
            };
        });
        if (!noSer.open) console.log('PAGE ERROR: the model modal must open even without a serial (round SER)');
        else {
            if (noSer.modelKv !== true) console.log('PAGE ERROR: the model section must stay intact when the serial is absent (round SER)');
            if (noSer.serialCap !== false || noSer.serialKv !== false)
                console.log('PAGE ERROR: without a serial the Serial section must be OMITTED (got ' + JSON.stringify(noSer) + ') (round SER)');
        }
        await page.evaluate(() => { const m = document.querySelector('.ucm-modal'); const b = m && m.querySelector('.ucm-modal__head button[aria-label="Close"]'); if (b) b.click(); });
        await wait(150);
        await page.evaluate(() => { window.__mockCore.system.__setserial({ 'authority-id': 'generic', 'brand-id': 'QfOqF7d2M1Pk2O0SbEKqTdB9Ry2aI0BP', model: 'frame-uc24', serial: 'f6d4b37a-3659-48f4-9617-6a93c831c0b0', 'device-key-sha3-384': 'nGHMcwRduTnrdVN5cqd0YqoG7g6OhvYMfyBnINYVfwBrpL8_i7ukSMS5PM6CY5e7', timestamp: '2026-11-13T10:59:36.526205Z', 'sign-key-sha3-384': 'wrfougkz3Huq2T_KklfnufCC0HzG7bJ9wP99GV0FF-D3QH3eJtuSRlQc2JhrAoh1' }); });
    }



    // Recent changes guard (round 27): all four columns populated from the
    // LIVE snapd field names, rows sorted newest-first (mock is fed in a
    // non-sorted order).
    const changes = await page.evaluate(() => {
        const trs = Array.from(document.querySelectorAll('#dashChangesBody tr'));
        if (!trs.length) return { error: 'no change rows' };
        const ths = Array.from(document.querySelectorAll('#dashChangesTable th'));
        return {
            rows: trs.map((tr) => Array.from(tr.querySelectorAll('td')).map((td) => td.textContent.trim())),
            refreshBtn: !!document.querySelector('#dashChangesRefresh'),
            colWidths: ths.map((th) => Math.round(th.getBoundingClientRect().width)),
        };
    });
    if (changes.error) console.log('PAGE ERROR: ' + changes.error);
    else {
        const rows = changes.rows;
        if (rows.length !== 3) console.log('PAGE ERROR: changes row count (' + rows.length + ')');
        if (!rows.every((r) => r.length === 4 && r.every((c) => c.length > 0)))
            console.log('PAGE ERROR: change table has empty cells (' + JSON.stringify(rows) + ')');
        // sorted newest-first: 09:30, 09:00, 08:12 (the mock is 08:12, 09:30, 09:00)
        if (rows.length === 3 && rows[0][0] !== '16 connect-plug')
            console.log('PAGE ERROR: changes not sorted newest-first or the change cell is not the active "<id> <kind>" (got ' + JSON.stringify(rows[0][0]) + ', round T-fix19)');
        // spawned column: full 'dd.mm.yyyy hh:mm' stamp (same format as the
        // Uptime refresh lines). Assert the SHAPE + the date piece; the
        // time-of-day is TZ-dependent (mock is UTC, harness renders local).
        const spawned = rows[0] ? rows[0][2] : '';
        if (!/^\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}$/.test(spawned))
            console.log('PAGE ERROR: spawned stamp not dd.mm.yyyy hh:mm (' + spawned + ')');
        if (!/28\.10\.2026/.test(spawned))
            console.log('PAGE ERROR: newest spawn date wrong (' + spawned + ')');
        if (rows[0] && rows[0][3] !== 'Connect firefox:network to core24:network')
            console.log('PAGE ERROR: summary column wrong (' + (rows[0] && rows[0][3]) + ')');
        // manual Refresh button removed — the 20 s auto-refresh supersedes it
        if (changes.refreshBtn !== false) console.log('PAGE ERROR: changes Refresh button still present');
        // column widths: Change/Status/Spawned hug content, Summary owns the
        // remainder (>= 2x the widest of the three narrow columns).
        const cw = changes.colWidths || [];
        if (cw.length !== 4) console.log('PAGE ERROR: changes table column count (' + JSON.stringify(cw) + ')');
        else if (Math.max(cw[0], cw[1], cw[2]) >= cw[3] / 2)
            console.log('PAGE ERROR: changes columns not content-hugging (widths ' + JSON.stringify(cw) + ')');
    }

    // ---- T-fix19: clicking a Recent-changes row opens the change-detail
    // modal (the in-app `snap change <id>`). The Change cell is active
    // (ID mono + kind, pointer cursor, dotted hover, a title). Drive the
    // newest row (16 connect-plug): the pane must render the CLI shape -
    // a task table (Status/Spawn/Ready/Summary) + the per-task LOG block
    // (a 60-dot rule, the task summary, the log lines). No filter row (the
    // journal's is deliberately not reused). Esc closes. Then drive row 15
    // (an in-progress Doing task) to pin the " (NN.NN%)" progress suffix
    // and the dash Ready column for a not-ready task.
    const chgPre = await page.evaluate(() => {
        const cell = document.querySelector('#dashChangesBody .ucm-change-kind');
        const cs = cell ? getComputedStyle(cell) : null;
        const id = cell ? cell.querySelector('span.ucm-mono') : null;
        return { hasCell: !!cell, idText: id ? id.textContent.trim() : null,
                 cellText: cell ? cell.textContent.trim() : null, cursor: cs ? cs.cursor : null,
                 title: cell ? cell.getAttribute('title') : null };
    });
    if (!chgPre.hasCell) console.log('PAGE ERROR: the change cell is not the active .ucm-change-kind (round T-fix19)');
    if (chgPre.hasCell && chgPre.idText !== '16') console.log('PAGE ERROR: the change cell must lead with the change ID (got ' + JSON.stringify(chgPre.idText) + ', round T-fix19)');
    if (chgPre.hasCell && chgPre.cellText !== '16 connect-plug') console.log('PAGE ERROR: the change cell must show "<id> <kind>" (got ' + JSON.stringify(chgPre.cellText) + ', round T-fix19)');
    if (chgPre.hasCell && chgPre.cursor !== 'pointer') console.log('PAGE ERROR: the change cell is not clickable (cursor ' + chgPre.cursor + ', round T-fix19)');
    if (chgPre.hasCell && chgPre.title !== 'Show change details') console.log('PAGE ERROR: the change cell has no title affordance (got ' + JSON.stringify(chgPre.title) + ', round T-fix19)');
    await page.evaluate(() => document.querySelector('#dashChangesBody .ucm-change-kind').click());
    await wait(500);
    const chgModal = await page.evaluate(() => {
        const box = document.querySelector('.ucm-modal--changes');
        if (!box) return { error: 'no change-detail modal' };
        const pre = box.querySelector('.ucm-change__lines');
        const cs = pre ? getComputedStyle(pre) : null;
        const txt = pre ? pre.textContent : '';
        return {
            headText: (box.querySelector('.ucm-modal__head .p-heading--5') || {}).textContent || null,
            hasClose: !!box.querySelector('.ucm-modal__head button[aria-label=Close]'),
            ws: cs ? cs.whiteSpace : null, bg: cs ? cs.backgroundColor : null,
            noFilters: !box.querySelector('.ucm-journal__filters, .ucm-info__picker'),
            hasTaskHeader: txt.indexOf('Status\tSpawn\tReady\tSummary') !== -1,
            hasTaskRow: /Done\t\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}\t\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}\tConnect firefox:network to core24:network/.test(txt),
            hasDotRule: txt.indexOf('......................................................................') !== -1,
            hasLogLine: txt.indexOf('Applying interface connection') !== -1,
            logAfterRule: txt.indexOf('Applying interface connection') > txt.indexOf('......................................................................'),
            hasSummary: txt.indexOf('Connect firefox:network to core24:network') !== -1,
            showsId: /Change 16/.test(txt),
        };
    });
    if (chgModal.error) console.log('PAGE ERROR: ' + chgModal.error + ' (round T-fix19)');
    else {
        if (chgModal.headText !== 'Change details') console.log('PAGE ERROR: the change modal head is wrong (got ' + JSON.stringify(chgModal.headText) + ', round T-fix19)');
        if (!chgModal.hasClose) console.log('PAGE ERROR: the change modal has no close button (round T-fix19)');
        if (chgModal.ws !== 'pre') console.log('PAGE ERROR: the change pane is not white-space:pre (got ' + JSON.stringify(chgModal.ws) + ' - the task columns / dot rule would collapse, round T-fix19)');
        if (chgModal.bg !== 'rgb(26, 26, 26)') console.log('PAGE ERROR: the change pane is not the terminal surface (bg ' + chgModal.bg + ', round T-fix19)');
        if (!chgModal.noFilters) console.log('PAGE ERROR: the change modal must have NO filter row (no journal filter row or picker present, round T-fix19)');
        if (!chgModal.hasTaskHeader) console.log('PAGE ERROR: the change modal has no task table header (round T-fix19)');
        if (!chgModal.hasTaskRow) console.log('PAGE ERROR: the change modal has no tab-separated task row (round T-fix19)');
        if (!chgModal.hasDotRule) console.log('PAGE ERROR: the change modal is missing the 60-dot log rule (round T-fix19)');
        if (!chgModal.hasLogLine) console.log('PAGE ERROR: the change modal is missing the task log lines (round T-fix19)');
        if (!chgModal.logAfterRule) console.log('PAGE ERROR: the task log must come after its dot rule (round T-fix19)');
        if (!chgModal.showsId) console.log('PAGE ERROR: the change modal must surface the change ID (round T-fix19)');
    }
    await page.screenshot({ path: path.join(SHOTS, '3c-change-details.png') });
    await page.keyboard.press('Escape');
    await wait(300);
    const chgGone1 = await page.evaluate(() => !document.querySelector('.ucm-modal--changes'));
    if (!chgGone1) console.log('PAGE ERROR: Esc did not close the change-detail modal (round T-fix19)');
    // drive 15: an in-progress change - the Doing task must carry the
    // " (NN.NN%)" progress suffix and its Ready column is a dash.
    await page.evaluate(() => {
        const cell = Array.from(document.querySelectorAll('#dashChangesBody .ucm-change-kind'))
            .find((c) => c.querySelector('span.ucm-mono') && c.querySelector('span.ucm-mono').textContent.trim() === '15');
        if (!cell) throw new Error('change 15 cell missing');
        cell.click();
    });
    await wait(500);
    const chgDoing = await page.evaluate(() => {
        const box = document.querySelector('.ucm-modal--changes');
        const pre = box ? box.querySelector('.ucm-change__lines') : null;
        const txt = pre ? pre.textContent : '';
        return {
            hasDoingPct: /Doing\t\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}\t\u2014\tConfigure snap "core24" \(30\.00%\)/.test(txt),
            noLogBlock: txt.indexOf('......................................................................') === -1,
            statusReady: /Ready/.test(txt),
        };
    });
    if (!chgDoing.hasDoingPct) console.log('PAGE ERROR: the in-progress Doing task must show a percent suffix and a dash Ready (got no match, round T-fix19)');
    if (!chgDoing.noLogBlock) console.log('PAGE ERROR: a change whose tasks have no log must show no log block (round T-fix19)');
    await page.keyboard.press('Escape');
    await wait(300);
    const chgGone2 = await page.evaluate(() => !document.querySelector('.ucm-modal--changes'));
    if (!chgGone2) console.log('PAGE ERROR: Esc did not close the second change-detail modal (round T-fix19)');

    // System + Model cards (round 20): device identity moved from the System
    // card into the 'Model' stat card (snapd version left the strip; it
    // stays in the rail). System card is compact again -> default 50/50
    // .ucm-kv columns, no mangling.
    const cards = await page.evaluate(() => {
        const sys = document.querySelector('#dashSystem');
        const mstat = document.querySelector('#modelStat');
        if (!sys) return { error: 'dashSystem missing' };
        const rows = Array.from(sys.querySelectorAll(':scope > div'))
            .map((d) => ({ dt: d.querySelector('dt')?.textContent || '', dd: d.querySelector('dd')?.textContent || '' }));
        const get = (k) => rows.find((r) => r.dt === k)?.dd || null;
        const m = (sel) => { const e = document.querySelector(sel); return e ? e.textContent : null; };
        const mcs = mstat ? getComputedStyle(mstat) : null;
        // ALL stat cards in the row must share the same height (grid
        // stretch): the two-line Uptime card and the Model card added a
        // third content line — guard the rhythm across the whole strip.
        const statHeights = Array.from(document.querySelectorAll('#dashStats .ucm-stat'))
            .map((c) => Math.round(c.getBoundingClientRect().height));
        return {
            sysRows: rows.map((r) => r.dt + '=' + r.dd),
            hostname: get('Hostname'), kernel: get('Kernel'),
            arch: get('Architecture'), os: get('OS release'),
            // model rows must be GONE from the System card
            sysHasModelRows: rows.some((r) => ['Model', 'Base', 'Grade', 'Brand'].includes(r.dt)),
            // model stat card
            modelCardDisplay: mcs ? (mcs.display === 'none' ? 'none' : 'visible') : null,
            statHeights,
            statModel: m('#statModel'), statModelHint: m('#statModelHint'),
            brandGone: !document.querySelector('#modelBrand'),
            uptimeLast: m('#statUptimeLast'),
            uptimeNext: m('#statUptimeNext'),
            stampsLineDelta: (() => {
                const a = document.querySelector('#statUptimeLast');
                const b = document.querySelector('#statUptimeNext');
                return a && b ? Math.round(b.getBoundingClientRect().top - a.getBoundingClientRect().top) : null;
            })(),
            snapdGone: !document.querySelector('#statSnapd'),
        };
    });
    if (cards.error) console.log('PAGE ERROR: ' + cards.error);
    else {
        if (cards.hostname !== 'core-kvm-01') console.log('PAGE ERROR: System card Hostname row (' + cards.hostname + ')');
        if (cards.kernel !== '6.8.0-40-generic') console.log('PAGE ERROR: System card Kernel row (' + cards.kernel + ')');
        if (cards.arch !== 'amd64') console.log('PAGE ERROR: System card Architecture row (' + cards.arch + ')');
        if (cards.os !== 'ubuntu 24.04') console.log('PAGE ERROR: System card OS release row (' + cards.os + ')');
        if (cards.sysHasModelRows !== false)
            console.log('PAGE ERROR: model rows still in System card (' + cards.sysRows.join(' ') + ')');
        if (cards.modelCardDisplay !== 'visible') console.log('PAGE ERROR: model stat card not visible (' + cards.modelCardDisplay + ')');
        const hs = cards.statHeights || [];
        if (hs.length < 4 || Math.max(...hs) - Math.min(...hs) > 6)
            console.log('PAGE ERROR: stat card heights off-rhythm (' + JSON.stringify(hs) + ')');
        if (cards.statModel !== 'core-24-kvm') console.log('PAGE ERROR: Model card name (' + cards.statModel + ')');
        if (cards.statModelHint !== 'core24 · signed') console.log('PAGE ERROR: Model card base/grade (' + cards.statModelHint + ')');
        if (cards.brandGone !== true) console.log('PAGE ERROR: brand-id line still in Model card');
        // Uptime: two labeled lines, forced wrap between the stamps, local
        // 'dd.mm.yyyy hh:mm' (the mock uses fixed UTC stamps; the harness
        // runs in the container's local TZ, so assert shape + date pieces,
        // not the offset).
        if (!/^Last refresh \d{2}\.\d{2}\.\d{4} \d{2}:\d{2}$/.test(cards.uptimeLast || ''))
            console.log('PAGE ERROR: uptime last-refresh line wrong (' + cards.uptimeLast + ')');
        if (!/^Next refresh \d{2}\.\d{2}\.\d{4} \d{2}:\d{2}$/.test(cards.uptimeNext || ''))
            console.log('PAGE ERROR: uptime next-refresh line wrong (' + cards.uptimeNext + ')');
        if (!cards.uptimeLast || !cards.uptimeLast.includes('30.10.2026'))
            console.log('PAGE ERROR: refresh last-date not normalized (' + cards.uptimeLast + ')');
        if (!cards.uptimeNext || !cards.uptimeNext.includes('31.10.2026'))
            console.log('PAGE ERROR: refresh next-date not normalized (' + cards.uptimeNext + ')');
        if (cards.stampsLineDelta == null || cards.stampsLineDelta < 5)
            console.log('PAGE ERROR: refresh stamps not on separate lines (delta=' + cards.stampsLineDelta + ')');
        if (cards.snapdGone !== true) console.log('PAGE ERROR: old Snapd stat card still present');
    }
    await page.screenshot({ path: path.join(SHOTS, '3c-system-card.png') });

    // Data partition guard (round 23): donut renders the used wedge as a
    // conic-gradient at the mocked 33.3%, rows show df-consistent numbers.
    const dd = await page.evaluate(() => {
        const donut = document.querySelector('#dataDiskDonut');
        if (!donut) return { error: 'donut missing' };
        const cs = getComputedStyle(donut);
        const txt = (id) => { const e = document.querySelector('#' + id); return e ? e.textContent : ''; };
        return {
            bg: cs.backgroundImage || cs.background,
            radius: cs.borderRadius,
            hole: getComputedStyle(donut, '::before').backgroundColor,
            pct: txt('dataDiskPct'), total: txt('dataDiskTotal'),
            used: txt('dataDiskUsed'), free: txt('dataDiskFree'), res: txt('dataDiskRes'),
            src: txt('dataDiskSrc'),
            legend: !!document.querySelector('.ucm-datadisk__legend'),
            swatch: getComputedStyle(document.querySelector('.ucm-datadisk__sw--used')).backgroundColor,
            reservedGone: !document.querySelector('#dataDiskRes'),
            // header alignment: heading and fs-type caption must share the
            // same vertical centre (Vanilla heading padding-top is zeroed in
            // .ucm-card-datadisk — without it the glyphs are ~4px off).
            headerAlign: (() => {
                const card = document.querySelector('.ucm-card-datadisk');
                if (!card) return null;
                const p = card.querySelector('.p-heading--5').getBoundingClientRect();
                const sp = document.querySelector('#dataDiskSrc').getBoundingClientRect();
                return Math.round((p.top + p.height / 2 - (sp.top + sp.height / 2)) * 10) / 10;
            })(),
            ddKeys: [...document.querySelectorAll('.ucm-card-datadisk .ucm-datadisk__k')].map((k) => k.textContent),
            bodyGap: (() => {
                const card = document.querySelector('.ucm-datadisk').closest('.p-card');
                const sep = card.querySelector('.p-card__header').getBoundingClientRect().bottom;
                const top = Math.min(
                    card.querySelector('#dataDiskDonut').getBoundingClientRect().top,
                    card.querySelector('.ucm-datadisk__row').getBoundingClientRect().top);
                return Math.round(top - sep);
            })(),
        };
    });
    if (dd.error) console.log('PAGE ERROR: ' + dd.error);
    else {
        if (!/conic-gradient/.test(dd.bg)) console.log('PAGE ERROR: donut has no conic-gradient (' + dd.bg.slice(0, 80) + ')');
        if (!dd.bg.includes('33.3%')) console.log('PAGE ERROR: donut wedge not at 33.3% (' + dd.bg.slice(0, 120) + ')');
        if (dd.pct !== '33%') console.log('PAGE ERROR: donut center pct (' + dd.pct + ')');
        if (dd.total !== '8.0 GiB') console.log('PAGE ERROR: data disk total (' + dd.total + ')');
        if (dd.used !== '2.7 GiB') console.log('PAGE ERROR: data disk used (' + dd.used + ')');
        if (dd.free !== '5.3 GiB') console.log('PAGE ERROR: data disk free (' + dd.free + ')');
        if (dd.reservedGone !== true) console.log('PAGE ERROR: Reserved row still present');
        if (dd.bodyGap < 8) console.log('PAGE ERROR: data disk body touches the header separator (gap ' + dd.bodyGap + 'px)');
        if (dd.src !== 'ext4') console.log('PAGE ERROR: data disk source label (' + dd.src + ')');
        if (dd.headerAlign == null) console.log('PAGE ERROR: data disk header alignment not measurable');
        else if (Math.abs(dd.headerAlign) > 2)
            console.log('PAGE ERROR: data disk header not vertically centred (delta ' + dd.headerAlign + 'px)');
        if (!dd.ddKeys || !dd.ddKeys.includes('Free') || dd.ddKeys.includes('Free (user)'))
            console.log('PAGE ERROR: Free row label wrong (' + JSON.stringify(dd.ddKeys) + ')');
        if (!dd.legend) console.log('PAGE ERROR: donut legend missing');
        if (dd.swatch !== 'rgb(233, 84, 32)') console.log('PAGE ERROR: used swatch not orange (' + dd.swatch + ')');
        if (dd.hole !== 'rgb(255, 255, 255)') console.log('PAGE ERROR: donut hole not white (' + dd.hole + ')');
    }
    await page.screenshot({ path: path.join(SHOTS, '3d-data-disk.png') });

    // Net graphs guard (round 25): both sparklines drawn (multi-point paths,
    // closed areas), current rates rendered, active-iface label set.
    const ng = await page.evaluate(() => {
        const ld = document.querySelector('#netDownLine');
        const la = document.querySelector('#netDownArea');
        const lu = document.querySelector('#netUpLine');
        const ua = document.querySelector('#netUpArea');
        const t = (id) => { const e = document.querySelector('#' + id); return e ? e.textContent : ''; };
        const shape = (p) => { const d = p && p.getAttribute ? p.getAttribute('d') : ''; return d.startsWith('M') && /L/.test(d) ? 'multi' : 'bad:' + (d || 'empty').slice(0, 20); };
        return {
            downLine: shape(ld), downArea: la ? (la.getAttribute('d') || '').endsWith('Z') : false,
            upLine: shape(lu), upArea: ua ? (ua.getAttribute('d') || '').endsWith('Z') : false,
            downNow: t('netDownNow'), upNow: t('netUpNow'), src: t('netIfaceSrc'),
            downStroke: ld ? getComputedStyle(ld).stroke : '',
            upStroke: lu ? getComputedStyle(lu).stroke : '',
        };
    });
    if (ng.downLine !== 'multi') console.log('PAGE ERROR: net down line not drawn (' + ng.downLine + ')');
    if (ng.downArea !== true) console.log('PAGE ERROR: net down area not closed');
    if (ng.upLine !== 'multi') console.log('PAGE ERROR: net up line not drawn (' + ng.upLine + ')');
    if (ng.upArea !== true) console.log('PAGE ERROR: net up area not closed');
    if (!/KiB\/s|MiB\/s$/.test(ng.downNow)) console.log('PAGE ERROR: net down rate missing (' + ng.downNow + ')');
    if (!/KiB\/s|MiB\/s$/.test(ng.upNow)) console.log('PAGE ERROR: net up rate missing (' + ng.upNow + ')');
    // label = the default-route device only (the mock reports eth0)
    if (ng.src !== 'eth0') console.log('PAGE ERROR: net iface label wrong (' + ng.src + ')');
    if (ng.downStroke !== 'rgb(233, 84, 32)') console.log('PAGE ERROR: net down line not orange (' + ng.downStroke + ')');
    if (ng.upStroke !== 'rgb(119, 119, 119)') console.log('PAGE ERROR: net up line not grey (' + ng.upStroke + ')');
    await page.screenshot({ path: path.join(SHOTS, '3e-net-graphs.png') });

    // Warnings guard (round 30): the card shows only the LATEST warning
    // (by last-seen, not array order), ellipsized to 60 chars + …, with the
    // full message in the title attribute.
    const LONG = "Option value has invalid field name 'apiVersion'. For core26+ snaps, fields must be dash separated lowercase alphanumerics.";
    const warn = await page.evaluate((long) => {
        const box = document.querySelector('#dashWarnings');
        if (!box) return { error: 'warnings box missing' };
        const p = box.querySelector('p');
        return { text: p ? p.textContent : null, title: p ? p.title : null, longLen: long.length };
    }, LONG);
    if (warn.error) console.log('PAGE ERROR: ' + warn.error);
    else {
        const expected = LONG.slice(0, 60).trimEnd() + '…';
        if (warn.text !== expected)
            console.log('PAGE ERROR: warnings card text wrong (latest+ellipsis) (' + warn.text + ')');
        if (warn.title !== LONG)
            console.log('PAGE ERROR: warnings card missing full title (' + warn.title + ')');
    }

    // ---- 2. SETTINGS VIEW: guarded local-admin reset ----------------
    await page.click('.ucm-side a[data-view="settings"]');
    await wait(500);
    await page.screenshot({ path: path.join(SHOTS, '4-settings-reset.png'), fullPage: true });

    // round 67 — the two settings cards SPAN the full page width (col-12,
    // like the cards on every other page) and the SESSION card comes FIRST;
    // the reset warning no longer touches the header separator.
    const sL = await page.evaluate(() => {
      const view = document.querySelector('#view-settings');
      const row = view.querySelector('.row');
      const col = view.querySelector('.row > div');
      const cards = Array.from(col.children).filter((x) => x.classList.contains('p-card'));
      const titles = cards.map((c) => c.querySelector('.p-card__header .p-heading--5').textContent.trim());
      // Defensive: if the card SET changed (e.g. a card is missing), return
      // early so the ORDER guard below fires as a clean PAGE ERROR instead of
      // the geometry reads (which assume 3 cards, incl. cards[2] = Reset)
      // throwing a FATAL.
      if (cards.length < 4)
        return { colClass: col.className, colSpan: getComputedStyle(col).gridColumnEnd, titles, short: true, cardW: 0, colW: 0, cardStyles: cards.map((c) => c.getAttribute('style')), rowW: 0, firstTop: 0, gap: 0, warnTopGap: 0, resetHdr: null };
      const r1 = cards[0].getBoundingClientRect(), r2 = cards[1].getBoundingClientRect();
      const rr = row.getBoundingClientRect(), rc = col.getBoundingClientRect();
      const warn = document.querySelector('.ucm-reset__warn').getBoundingClientRect();
      // the Reset card is the BOTTOM-most (the user's prepend rule) — round I
      // prepended "Local pages", so it is cards[3] now; its header is cards[3]'s.
      const hdr = cards[3].querySelector('.p-card__header').getBoundingClientRect();
      return {
        colClass: col.className,
        colSpan: getComputedStyle(col).gridColumnEnd,
        titles,
        short: false,
        cardW: Math.round(r2.width * 10) / 10,
        colW: Math.round(rc.width * 10) / 10,
        cardStyles: cards.map((c) => c.getAttribute('style')),
        resetHdr: (cards[3] && cards[3].querySelector('.p-card__header .p-heading--5')) ? cards[3].querySelector('.p-card__header .p-heading--5').textContent.trim() : null,
        rowW: Math.round(rr.width * 10) / 10,
        firstTop: Math.round((r1.top - rr.top) * 100) / 100,
        gap: Math.round((r2.top - r1.bottom) * 100) / 100,
        warnTopGap: Math.round((warn.top - hdr.bottom) * 100) / 100,
      };
    });
    // round B: three cards, Appearance FIRST (new cards prepend), Reset
    // password last (the least-used function stays at the bottom).
    if (JSON.stringify(sL.titles) !== JSON.stringify(['Local pages', 'Appearance', 'Session', 'Reset password']))
        console.log('PAGE ERROR: the settings cards must be Local pages, Appearance, Session, Reset password in that order (got ' + JSON.stringify(sL.titles) + ') (round I; the round B 3-card order is superseded)');
    if (!sL.short && sL.resetHdr !== 'Reset password')
        console.log('PAGE ERROR: the Reset password card must stay BOTTOM-most on Settings (got ' + JSON.stringify(sL.resetHdr) + ') (round I)');
    if (sL.colClass !== 'col-12' || sL.colSpan !== 'span 12')
        console.log('PAGE ERROR: the settings cards must span the full width (col-12, like the other pages) — got ' + JSON.stringify([sL.colClass, sL.colSpan]) + ' (round 67)');
    if (sL.cardStyles.some((st) => st !== null))
        console.log('PAGE ERROR: the settings cards must be plain .p-card siblings like every other page — one carries an inline style (' + JSON.stringify(sL.cardStyles) + ') (round 67)');
    if (!sL.short) {
        if (!(sL.cardW >= sL.colW - 1 && sL.cardW > 800))
            console.log('PAGE ERROR: a settings card does not fill the full-width column (card ' + sL.cardW + 'px vs col ' + sL.colW + 'px) (round 67)');
        if (!(sL.firstTop >= 0 && sL.firstTop <= 6))
            console.log('PAGE ERROR: the first settings card is not flush with the row top (off by ' + sL.firstTop + 'px — a stray margin-top on the first card?) (round 67)');
        // round 67: the inter-card gap is the bundle .p-card margin-bottom
        // (~24px) — the cards are plain block-flow .p-card siblings exactly like
        // the rest of the app (the 1.2rem inline margin that used to live on the
        // second card was redundant: margin collapse left the 24px in place).
        if (!(sL.gap >= 22 && sL.gap <= 26))
            console.log('PAGE ERROR: the settings cards are not the house .p-card-gap apart (gap ' + sL.gap + 'px, want ~24) (round 67)');
        if (!(sL.warnTopGap >= 18 && sL.warnTopGap <= 26))
            console.log('PAGE ERROR: the reset warning touches the header separator (gap ' + sL.warnTopGap + 'px, want ~19 = 1.2rem) (round 67)');
    }

    // ---- 2c. round A: the appearance TOGGLE is live end-to-end. round
    //      T-fix13: the SHIPPED default is now DARK (asserted by the
    //      bootsDark guard in section 1); the run was handed off to LIGHT at
    //      1b, so this section starts light and drives the live dark<->light
    //      round-trip (settings.setAppearance flips <html>.is-dark through the
    //      SAME status-payload path the real IPC push uses; the round-trip
    //      ending back in light keeps the whole rest of the suite green).
    const aLight = await page.evaluate(() => document.documentElement.classList.contains('is-dark'));
    if (aLight !== false)
        console.log('PAGE ERROR: 2c must start in the LIGHT handed-off state (<html> must NOT be .is-dark) (round T-fix13)');
    await page.evaluate(() => window.__mockCore.settings.setAppearance('dark'));
    await wait(250);
    const aDark = await page.evaluate(() => document.documentElement.classList.contains('is-dark'));
    if (aDark !== true)
        console.log('PAGE ERROR: setting the appearance to "dark" must flip <html>.is-dark (got ' + aDark + ') (round A)');
    await page.evaluate(() => window.__mockCore.settings.setAppearance('light'));
    await wait(250);
    const aBack = await page.evaluate(() => document.documentElement.classList.contains('is-dark'));
    if (aBack !== false)
        console.log('PAGE ERROR: reverting the appearance to "light" must remove <html>.is-dark (got ' + aBack + ') (round A)');
    const aCalls = await page.evaluate(() => window.__mockCore.settings.__appearance());
    if (aCalls.value !== 'light' || aCalls.calls !== 2)
        console.log('PAGE ERROR: the appearance toggle did not round-trip through exactly two set calls (got ' + JSON.stringify(aCalls) + ') (round A)');

    // ---- 2d. round C: the Appearance CARD — the Theme TOGGLE (the General
    //      card's orange p-switch; off = light, on = dark) drives the theme
    //      through the real UI path (change -> core.settings.setAppearance ->
    //      the pushed status flips <html>.is-dark). The guard reads a BUNDLE
    //      surface (.p-card bg) to prove the theme actually flipped, not just
    //      the class: light #fff -> dark #262626.
    // round B: the card must EXIST — the drive reads #theme, so a missing
    // card would FATAL the run; make it a clean PAGE ERROR instead.
    const themePresent = await page.evaluate(() => {
      const sw = document.querySelector('#theme');
      return !!(sw && sw.type === 'checkbox');
    });
    if (!themePresent) {
        console.log('PAGE ERROR: the Appearance card / Theme toggle is missing from the settings view (round C)');
    } else {
        const aCard = await page.evaluate(() => {
          const sw = document.querySelector('#theme');
          const card = sw.closest('.p-card');
          const slider = card.querySelector('.p-switch__slider');
          return {
            cardTitle: card.querySelector('.p-card__header .p-heading--5').textContent.trim(),
            rows: Array.from(card.querySelectorAll('dt')).map((d) => d.textContent.trim()),
            isSwitch: !!slider,
            checked: sw.checked,
            // round G (2): is the Light/Dark label centred on the slider? (delta of
            // vertical centres, px — want ~0; the pre-fix phantom pushed it +3px low).
            alignDelta: (() => { const l = document.querySelector('#themeLabel'); if (!l) return null; return +(l.getBoundingClientRect().top + l.getBoundingClientRect().height / 2 - (slider.getBoundingClientRect().top + slider.getBoundingClientRect().height / 2)).toFixed(2); })(),
            sliderBg: getComputedStyle(slider).backgroundColor,
            cardBg: getComputedStyle(card).backgroundColor,
            canvasBg: getComputedStyle(document.body).backgroundColor,
            isDark: document.documentElement.classList.contains('is-dark'),
            colorScheme: getComputedStyle(document.documentElement).colorScheme,
          };
        });
        // round T-fix12: the light theme pins color-scheme: light only (so the
        // native popups are light); the dark flip is asserted in aDarkUi below.
        if (aCard.colorScheme !== 'light only')
            console.log('PAGE ERROR: the LIGHT theme must pin color-scheme: light only (native popups light) — got ' + JSON.stringify(aCard.colorScheme) + ' (round T-fix12)');
        if (aCard.cardTitle !== 'Appearance')
            console.log('PAGE ERROR: the Appearance card title is wrong (got ' + JSON.stringify(aCard.cardTitle) + ') (round C)');
        if (JSON.stringify(aCard.rows) !== JSON.stringify(['Theme']))
            console.log('PAGE ERROR: the Appearance card must show ONLY the Theme row — got ' + JSON.stringify(aCard.rows) + ' (round C)');
        if (aCard.isSwitch !== true)
            console.log('PAGE ERROR: the Theme control must be a p-switch toggle (a pulldown is not wanted) — no .p-switch__slider found (round C)');
        if (aCard.checked !== false)
            console.log('PAGE ERROR: the Theme toggle must default to OFF (light = the shipped appearance) — got checked=' + aCard.checked + ' (round C)');
        if (aCard.alignDelta === null || Math.abs(aCard.alignDelta) > 1)
            console.log('PAGE ERROR: the LIGHT Theme toggle + label must be centred on one axis (got delta ' + aCard.alignDelta + 'px, want within 1px of the slider centre) (round G)');
        // the 48a re-tint: an OFF slider is grey (not the bundle link-blue, not
        // orange) — pins the General-card switch look, not the raw bundle.
        if (aCard.sliderBg !== 'rgb(224, 224, 224)')
            console.log('PAGE ERROR: the OFF theme slider is not the 48a grey (got ' + aCard.sliderBg + ', want #e0e0e0) (round C)');
        if (aCard.isDark !== false || aCard.cardBg !== 'rgb(255, 255, 255)')
            console.log('PAGE ERROR: in the default light appearance a .p-card must be white and <html> must not be .is-dark (got ' + JSON.stringify([aCard.cardBg, aCard.isDark]) + ') (round C)');
        if (aCard.canvasBg !== 'rgb(247, 247, 247)')
            console.log("PAGE ERROR: in the default LIGHT appearance the document canvas (html/body) must stay #f7f7f7 - got " + aCard.canvasBg + " (round T-fix20: the .is-dark canvas flip must be scoped to the dark theme, not leak into light)");

        // TOGGLE the theme to dark (a real click on the switch input): it must
        // apply LIVE — the mock pref, the <html> class, the SWITCH, the slider
        // re-tint, and the bundle card surface all flip. (The __appearance
        // calls counter is cumulative for the run — the round-A 2c proof
        // already drove it — so assert a +1 DELTA from a captured baseline.)
        const aBase = await page.evaluate(() => window.__mockCore.settings.__appearance().calls);
        await page.click('#theme');
        await wait(300);
        const aDarkUi = await page.evaluate(() => {
          const sw = document.querySelector('#theme');
          const card = sw.closest('.p-card');
          const slider = card.querySelector('.p-switch__slider');
          // dark-surface guards: the app's own .ucm-* chrome must ALSO flip
          // (the bundle .p-* card is covered by cardBg). A removed/reverted
          // dark block (round C) leaves these light -> clean PAGE ERRORs.
          return {
            mock: window.__mockCore.settings.__appearance(),
            checked: sw.checked,
            alignDelta: (() => { const l = document.querySelector('#themeLabel'); if (!l) return null; return +(l.getBoundingClientRect().top + l.getBoundingClientRect().height / 2 - (slider.getBoundingClientRect().top + slider.getBoundingClientRect().height / 2)).toFixed(2); })(),
            sliderBg: getComputedStyle(slider).backgroundColor,
            isDark: document.documentElement.classList.contains('is-dark'),
            cardBg: getComputedStyle(card).backgroundColor,
            topbarBg: getComputedStyle(document.querySelector('.ucm-topbar')).backgroundColor,
            mainBg: getComputedStyle(document.querySelector('.ucm-main')).backgroundColor,
            canvasBg: getComputedStyle(document.body).backgroundColor,
            mainColor: getComputedStyle(document.querySelector('.ucm-main')).color,
            statBg: getComputedStyle(document.querySelector('.ucm-stat')).backgroundColor,
            statLabel: getComputedStyle(document.querySelector('.ucm-stat__label')).color,
            colorScheme: getComputedStyle(document.documentElement).colorScheme,
          };
        });
        if (aDarkUi.mock.value !== 'dark' || aDarkUi.mock.calls !== aBase + 1)
            console.log('PAGE ERROR: toggling the Theme to dark did not send exactly one set call to the mock (base ' + aBase + ', got ' + JSON.stringify(aDarkUi.mock) + ') (round C)');
        if (aDarkUi.isDark !== true)
            console.log('PAGE ERROR: toggling to dark must flip <html>.is-dark live (got ' + aDarkUi.isDark + ') (round C)');
        if (aDarkUi.checked !== true)
            console.log('PAGE ERROR: the Theme toggle must be ON when dark (got checked=' + aDarkUi.checked + ') (round C)');
        if (aDarkUi.alignDelta === null || Math.abs(aDarkUi.alignDelta) > 1)
            console.log('PAGE ERROR: the DARK Theme toggle + label must be centred on one axis (got delta ' + aDarkUi.alignDelta + 'px, want within 1px of the slider centre) (round G)');
        if (aDarkUi.sliderBg !== 'rgb(233, 84, 32)')
            console.log('PAGE ERROR: the ON theme slider must be the 48a orange (#e95420) — got ' + aDarkUi.sliderBg + ' (round C)');
        if (aDarkUi.cardBg !== 'rgb(38, 38, 38)')
            console.log('PAGE ERROR: the dark theme must flip the bundle .p-card surface to dark (#262626) — got ' + aDarkUi.cardBg + ' (round C)');
        // dark-surface pass: the app chrome must flip too (round C).
        if (aDarkUi.topbarBg !== 'rgb(26, 26, 26)')
            console.log('PAGE ERROR: the dark top bar must be dark (#1a1a1a) — got ' + aDarkUi.topbarBg + ' (round C)');
        if (aDarkUi.mainBg !== 'rgb(32, 32, 32)')
            console.log('PAGE ERROR: the dark page background must be the theme dark grey #202020 (round E; was #111) — got ' + aDarkUi.mainBg + ' (round C)');
        if (aDarkUi.canvasBg !== 'rgb(32, 32, 32)')
            console.log("PAGE ERROR: the DARK document canvas (html/body) must be the round-E dark grey #202020 - got " + aDarkUi.canvasBg + " (round T-fix20: a light canvas flashes white on the first web-contents frame, between the dark Electron window bg and the first dark view)");
        if (aDarkUi.statBg !== 'rgb(38, 38, 38)')
            console.log('PAGE ERROR: the dark stat cards must be #262626 — got ' + aDarkUi.statBg + ' (round C)');
        if (aDarkUi.statLabel !== 'rgb(168, 168, 168)')
            console.log('PAGE ERROR: the dark stat labels must be the muted light grey (#a8a8a8) — got ' + aDarkUi.statLabel + ' (round C)');
        if (aDarkUi.mainColor !== 'rgb(242, 242, 242)')
            console.log('PAGE ERROR: the dark base text must be near-white (the --ucm-grey-dark var flip) — got ' + aDarkUi.mainColor + ' (the #111 inherited text would be unreadable on dark) (round C)');
        // round T-fix12: the dark theme flips color-scheme to dark so the NATIVE
        // popup controls (datetime-local calendar, select dropdown) render dark
        // instead of white (the user's dark-mode report).
        if (aDarkUi.colorScheme !== 'dark')
            console.log('PAGE ERROR: the DARK theme must set color-scheme: dark (native popups dark, not white) — got ' + JSON.stringify(aDarkUi.colorScheme) + ' (round T-fix12)');
        await page.screenshot({ path: path.join(SHOTS, '4c-settings-theme-dark.png'), fullPage: true });
        // round T: the DNS chip (the pill shown while ADDING a DNS server) must
        // stay READABLE in dark mode - it was white text on a hardcoded light
        // background (#f4f4f4). The chip text inherits --vf-color-text-default
        // (white) from the .p-card, so the fix darkens the chip surface only.
        // Measure the EXACT real chip markup (span.ucm-netcard__dnschip) placed
        // under a .p-card in the current dark context, then remove it.
        const aDnsDark = await page.evaluate(() => {
          const wrap = document.createElement('div');
          wrap.className = 'p-card';
          const chip = document.createElement('span');
          chip.className = 'p-chip ucm-netcard__dnschip ucm-mono';
          chip.innerHTML = '<span>x</span><button class="p-chip__dismiss" type="button"></button>';
          wrap.appendChild(chip);
          document.body.appendChild(wrap);
          const cs = getComputedStyle(chip);
          const out = { bg: cs.backgroundColor, text: getComputedStyle(chip.querySelector('span')).color };
          wrap.remove();
          return out;
        });
        if (aDnsDark.bg !== 'rgb(42, 42, 42)')
            console.log('PAGE ERROR: the DNS chip must darken its surface in dark mode (it was white text on the hardcoded #f4f4f4 bg) - got ' + aDnsDark.bg + ' (round T)');
        if (aDnsDark.text !== 'rgb(255, 255, 255)')
            console.log('PAGE ERROR: the DNS chip text must be light in dark mode to stay readable on the dark chip - got ' + aDnsDark.text + ' (round T)');

        // Leaving and re-entering the settings view: the persisted "dark" must
        // still be applied, and loadSettings must CORRECT the switch if it is
        // stale. A fresh load leaves the switch at its HTML default (unchecked
        // = light) even though the theme is already dark (applyAuthPayload
        // flips <html>.is-dark at boot), so simulate that stale state (set
        // checked=false WITHOUT changing the applied theme), re-enter to
        // trigger loadSettings, and assert the switch is corrected back to ON.
        await page.click('.ucm-side a[data-view="dashboard"]');
        await wait(200);
        await page.evaluate(() => { document.querySelector('#theme').checked = false; }); // stale switch
        await page.click('.ucm-side a[data-view="settings"]');
        await wait(300);
        const aReload = await page.evaluate(() => ({
            checked: document.querySelector('#theme').checked,
            isDark: document.documentElement.classList.contains('is-dark'),
        }));
        if (aReload.checked !== true)
            console.log('PAGE ERROR: re-entering settings must re-read the persisted "dark" into a stale switch (got checked=' + aReload.checked + ') (round C)');
        if (aReload.isDark !== true)
            console.log('PAGE ERROR: the persisted "dark" must still be applied on re-entry (is-dark ' + aReload.isDark + ') (round C)');

        // REVERT to light so the rest of the run (and the shots) reflect the
        // shipped default.
        await page.click('#theme');
        await wait(300);
        const aBackUi = await page.evaluate(() => {
          const sw = document.querySelector('#theme');
          const card = sw.closest('.p-card');
          return {
            mock: window.__mockCore.settings.__appearance().value,
            checked: sw.checked,
            isDark: document.documentElement.classList.contains('is-dark'),
            cardBg: getComputedStyle(card).backgroundColor,
          };
        });
        if (aBackUi.mock !== 'light' || aBackUi.checked !== false || aBackUi.isDark !== false || aBackUi.cardBg !== 'rgb(255, 255, 255)')
            console.log('PAGE ERROR: reverting the theme to light did not restore the chrome (got ' + JSON.stringify(aBackUi) + ') (round C)');
    }

    // round 65 — the reset card de-wording + the round-64 grid idiom:
    //   caption "Reset password", no subtitle, the ONE-sentence warning,
    //   and [caption | input] rows with both inputs at the SAME x.
    const gR = await page.evaluate(() => {
      const card = document.querySelector('#resetForm').closest('.p-card');
      const cur = document.querySelector('#resetCurrent');
      const rep = document.querySelector('#resetConfirm');
      const curL = cur.closest('.p-form__group').querySelector('.p-form__label');
      const repL = rep.closest('.p-form__group').querySelector('.p-form__label');
      const cs = getComputedStyle(cur.closest('.p-form__group'));
      const cols = cs.gridTemplateColumns.split(' ').map((x) => parseFloat(x));
      const colGapPx = parseFloat(cs.columnGap);
      const colErr = (g) => {
        const l = g.querySelector('.p-form__label').getBoundingClientRect();
        const i = g.querySelector('.p-form-validation__input').getBoundingClientRect();
        return Math.abs(i.left - (l.left + cols[0] + colGapPx));
      };
      const centerDelta = (g) => {
        const l = g.querySelector('.p-form__label').getBoundingClientRect();
        const i = g.querySelector('.p-form-validation__input').getBoundingClientRect();
        return Math.round(((l.top + l.height / 2) - (i.top + i.height / 2)) * 100) / 100;
      };
      const warnEl = card.querySelector('.ucm-reset__warn');
      return {
        title: card.querySelector('.p-card__header .p-heading--5').textContent.trim(),
        subtitleGone: !Array.from(card.querySelectorAll('.p-card__header ~ p, .p-card__header + p')).some((p) => /gates this console/i.test(p.textContent)),
        warnGap: Math.round((document.querySelector('#resetCurrentGroup').getBoundingClientRect().top - warnEl.getBoundingClientRect().bottom) * 100) / 100,
        warn: card.querySelector('.ucm-reset__warn').textContent.replace(/\s+/g, ' ').trim(),
        curLabel: curL.textContent.trim(),
        repLabel: repL.textContent.trim(),
        curW: Math.round(cur.getBoundingClientRect().width * 10) / 10,
        repW: Math.round(rep.getBoundingClientRect().width * 10) / 10,
        sameX: Math.round(Math.abs(cur.getBoundingClientRect().left - rep.getBoundingClientRect().left) * 100) / 100,
        col1: cols[0], col2: cols[1], colGapPx,
        curColErr: colErr(cur.closest('.p-form__group')),
        repColErr: colErr(rep.closest('.p-form__group')),
        curCenter: centerDelta(cur.closest('.p-form__group')),
        repCenter: centerDelta(rep.closest('.p-form__group')),
      };
    });
    if (gR.title !== 'Reset password')
        console.log('PAGE ERROR: the reset card caption is not "Reset password" (got ' + JSON.stringify(gR.title) + ') (round 65)');
    if (!gR.subtitleGone)
        console.log('PAGE ERROR: the reset card still carries the old subtitle (round 65)');
    if (gR.warn !== 'Wiping the password will log you out and take you back to the initial password setup')
        console.log('PAGE ERROR: the reset warning is not the one-sentence copy (got ' + JSON.stringify(gR.warn) + ') (round 65)');
    if (gR.curLabel !== 'Current password' || gR.repLabel !== 'Repeat password')
        console.log('PAGE ERROR: the reset field captions are wrong (got ' + JSON.stringify([gR.curLabel, gR.repLabel]) + ', want Current password / Repeat password) (round 65)');
    if (!(gR.curW >= 206 && gR.curW <= 210) || !(gR.repW >= 206 && gR.repW <= 210))
        console.log('PAGE ERROR: the reset inputs are not the fixed 13rem column (got ' + gR.curW + '/' + gR.repW + 'px) (round 65)');
    if (gR.sameX > 1)
        console.log('PAGE ERROR: the reset inputs are not side-by-side at the same x (spread ' + gR.sameX + 'px) (round 65)');
    // round 66: the warning and the first field must not touch — the
    // .ucm-reset__warn margin-bottom (1.2rem) survived the round-65 error-slot
    // rule (which once matched the warning too and zeroed it -> 0px gap).
    if (!(gR.warnGap >= 14 && gR.warnGap <= 24))
        console.log('PAGE ERROR: the warning touches the first field (gap ' + gR.warnGap + 'px, want ~19 = 1.2rem) (round 66)');
    if (!(gR.col1 >= 110 && gR.col1 <= 114))
        console.log('PAGE ERROR: the reset form grid label column is not 7rem (got ' + gR.col1 + 'px) (round 65)');
    if (!(gR.col2 >= 206 && gR.col2 <= 210))
        console.log('PAGE ERROR: the reset form grid input column is not 13rem (got ' + gR.col2 + 'px) (round 65)');
    if (!(gR.colGapPx >= 11 && gR.colGapPx <= 13))
        console.log('PAGE ERROR: the reset form grid column-gap is not .75rem (got ' + gR.colGapPx + 'px) (round 65)');
    if (gR.curColErr > 1 || gR.repColErr > 1)
        console.log('PAGE ERROR: a reset input is not on its grid column (off by ' + gR.curColErr + '/' + gR.repColErr + 'px) (round 65)');
    if (Math.abs(gR.curCenter) > 1 || Math.abs(gR.repCenter) > 1)
        console.log('PAGE ERROR: a reset caption is not centred on its input (delta ' + gR.curCenter + '/' + gR.repCenter + 'px) (round 65)');


    // ---- 2b. round 66: the inactivity lock is CONFIGURABLE (ask 2) + the
    //      Session card lost its "Gate" row (ask 3). The select applies LIVE.
    // (i) an off-at-LOAD: the user set "off", closed, reopened the console.
    //     Main pushes a fresh status (timeoutMs null) on boot -> the renderer's
    //     applyAuthPayload MUST keep "off" (a `|| 900000` / `!= null` fallback
    //     would turn it into a 15-min default and the countdown reappears).
    //     Model the persisted pref + the boot push; assert the chip + note.
    await page.evaluate(() => { window.__mockCore.auth.__setlocktimeout('off'); window.__mockCore.auth.__pushstatus(); });
    await wait(300);
    const sOff0 = await page.evaluate(() => ({
        chipText: document.querySelector('#sessionChipText').textContent.trim(),
        note: document.querySelector('#lockNote').textContent.trim(),
    }));
    if (sOff0.chipText !== 'active')
        console.log('PAGE ERROR: a pushed "off" status must make the chip read "active" (no countdown) — got ' + JSON.stringify(sOff0.chipText) + ' (the null timeoutMs was dropped for a default) (round 66)');
    if (sOff0.note !== 'Auto-lock is off — the console stays unlocked until you lock it manually.')
        console.log('PAGE ERROR: a pushed "off" status must make the gate note say auto-lock is off (got ' + JSON.stringify(sOff0.note) + ') (round 66)');
    // and re-entering the settings view must read "off" into the SELECT.
    await page.click('.ucm-side a[data-view="dashboard"]');
    await wait(200);
    await page.click('.ucm-side a[data-view="settings"]');
    await wait(300);
    const sOffSel = await page.evaluate(() => document.querySelector('#lockTimeout').value);
    if (sOffSel !== 'off')
        console.log('PAGE ERROR: a persisted "off" pref must show in the select on load (got ' + JSON.stringify(sOffSel) + ') (round 66)');
    // (ii) restore the shipped default (15) for the interactive tests below.
    await page.evaluate(() => { window.__mockCore.auth.__setlocktimeout('15'); window.__mockCore.auth.__pushstatus(); });
    await page.click('.ucm-side a[data-view="dashboard"]');
    await wait(200);
    await page.click('.ucm-side a[data-view="settings"]');
    await wait(300);
    const sCard = await page.evaluate(() => {
      const dl = document.querySelector('#lockTimeout').closest('dl');
      const card = dl.closest('.p-card');
      const sel = document.querySelector('#lockTimeout');
      const opts = Array.from(sel.options).map((o) => o.value);
      return {
        cardTitle: card.querySelector('.p-card__header .p-heading--5').textContent.trim(),
        rows: Array.from(dl.querySelectorAll('dt')).map((d) => d.textContent.trim()),
        gateRowGone: !Array.from(dl.querySelectorAll('dt')).some((d) => d.textContent.trim() === 'Gate'),
        selValue: sel.value,
        opts,
        selW: Math.round(sel.getBoundingClientRect().width * 10) / 10,
        chipTitle: document.querySelector('#sessionChip').title,
        chipText: document.querySelector('#sessionChipText').textContent.trim(),
        note: document.querySelector('#lockNote').textContent.trim(),
      };
    });
    if (sCard.cardTitle !== 'Session')
        console.log('PAGE ERROR: the Session card title is wrong (got ' + JSON.stringify(sCard.cardTitle) + ') (round 66)');
    if (JSON.stringify(sCard.rows) !== JSON.stringify(['Inactivity lock']))
        console.log('PAGE ERROR: the Session card must show ONLY the Inactivity lock row (the Gate row is gone) — got ' + JSON.stringify(sCard.rows) + ' (round 66)');
    if (!sCard.gateRowGone)
        console.log('PAGE ERROR: the Session card still carries the "Gate" row (round 66)');
    if (JSON.stringify(sCard.opts) !== JSON.stringify(['5', '10', '15', '30', '60', 'off']))
        console.log('PAGE ERROR: the lock timeout options are wrong (got ' + JSON.stringify(sCard.opts) + ', want 5/10/15/30/60/off) (round 66)');
    if (sCard.selValue !== '15')
        console.log('PAGE ERROR: the lock timeout select must default to the pref (15 min) — got ' + JSON.stringify(sCard.selValue) + ' (round 66)');
    if (sCard.selW < 100 || sCard.selW > 215)
        console.log('PAGE ERROR: the lock timeout select is not compact (width ' + sCard.selW + 'px) (round 66)');
    if (sCard.chipTitle !== 'Console locks after 15 minutes without activity')
        console.log('PAGE ERROR: the header chip tooltip does not reflect the 15-min default (got ' + JSON.stringify(sCard.chipTitle) + ') (round 66)');
    if (sCard.note !== 'Sessions lock after 15 minutes of inactivity.')
        console.log('PAGE ERROR: the gate note does not reflect the 15-min default (got ' + JSON.stringify(sCard.note) + ') (round 66)');

    // CHANGE the timeout (a real select interaction): 15 -> 30. It must apply
    // LIVE — the mock pref, the chip tooltip + note, and the countdown all
    // reflect 30 — and send exactly one set call.
    await page.select('#lockTimeout', '30');
    await wait(300);
    const sChg = await page.evaluate(() => ({
        mock: window.__mockCore.auth.__locktimeout(),
        chipTitle: document.querySelector('#sessionChip').title,
        note: document.querySelector('#lockNote').textContent.trim(),
        chipText: document.querySelector('#sessionChipText').textContent.trim(),
    }));
    if (sChg.mock.value !== '30' || sChg.mock.calls !== 1)
        console.log('PAGE ERROR: changing the lock timeout did not send exactly one set call to the mock (got ' + JSON.stringify(sChg.mock) + ') (round 66)');
    if (sChg.chipTitle !== 'Console locks after 30 minutes without activity')
        console.log('PAGE ERROR: the chip tooltip did not update to 30 min (got ' + JSON.stringify(sChg.chipTitle) + ') (round 66)');
    if (sChg.note !== 'Sessions lock after 30 minutes of inactivity.')
        console.log('PAGE ERROR: the gate note did not update to 30 min (got ' + JSON.stringify(sChg.note) + ') (round 66)');
    if (!/^locks in \d{1,2}:\d{2}$/.test(sChg.chipText))
        console.log('PAGE ERROR: the chip must show a live countdown for a 30-min timeout (got ' + JSON.stringify(sChg.chipText) + ') (round 66)');

    // "off": no auto-lock -> the countdown becomes "active" (the chip) and the
    // copy says so; the select shows "Off".
    await page.select('#lockTimeout', 'off');
    await wait(300);
    const sOff = await page.evaluate(() => ({
        mock: window.__mockCore.auth.__locktimeout(),
        chipTitle: document.querySelector('#sessionChip').title,
        note: document.querySelector('#lockNote').textContent.trim(),
        chipText: document.querySelector('#sessionChipText').textContent.trim(),
        selValue: document.querySelector('#lockTimeout').value,
    }));
    if (sOff.mock.value !== 'off' || sOff.mock.calls !== 2)
        console.log('PAGE ERROR: setting the lock timeout to "off" did not reach the mock (got ' + JSON.stringify(sOff.mock) + ') (round 66)');
    if (sOff.chipTitle !== 'Auto-lock is off — the console stays unlocked until you lock it')
        console.log('PAGE ERROR: the chip tooltip does not say auto-lock is off (got ' + JSON.stringify(sOff.chipTitle) + ') (round 66)');
    if (sOff.note !== 'Auto-lock is off — the console stays unlocked until you lock it manually.')
        console.log('PAGE ERROR: the gate note does not say auto-lock is off (got ' + JSON.stringify(sOff.note) + ') (round 66)');
    if (sOff.chipText !== 'active')
        console.log('PAGE ERROR: with the lock "off" the chip must read "active" (no countdown) — got ' + JSON.stringify(sOff.chipText) + ' (round 66)');
    if (sOff.selValue !== 'off')
        console.log('PAGE ERROR: the select must show "Off" (got ' + JSON.stringify(sOff.selValue) + ') (round 66)');
    await page.screenshot({ path: path.join(SHOTS, '4b-settings-lock-timeout.png'), fullPage: true });

    // REVERT to 15 so the rest of the run (and the shot above) reflect the
    // shipped default.
    await page.select('#lockTimeout', '15');
    await wait(300);
    const sBack = await page.evaluate(() => ({
        mock: window.__mockCore.auth.__locktimeout().value,
        chipTitle: document.querySelector('#sessionChip').title,
    }));
    if (sBack.mock !== '15' || sBack.chipTitle !== 'Console locks after 15 minutes without activity')
        console.log('PAGE ERROR: reverting the lock timeout to 15 did not restore the chrome (got ' + JSON.stringify(sBack) + ') (round 66)');

    // wrong current password -> validation error (session kept)
    await page.type('#resetCurrent', 'wrong-pass');
    await page.type('#resetConfirm', 'wrong-pass');
    await page.click('#resetBtn');
    await wait(400);
    await page.screenshot({ path: path.join(SHOTS, '5-settings-reset-wrong.png') });

    // BUGFIX regression (reset lockout): model the STALE in-memory flag the way
    // it goes stale on the real device - a System-page keymap change restarts
    // the console and the app re-opens AUTHENTICATED (enterApp, NOT
    // loadSetupKeymap), so state.keymapFlag was never read and is at its fresh
    // default false even though the PERSISTED flag (the mock __kmFlag) is true.
    // The reset below must RE-READ the persisted flag and land on STEP 2 (the
    // password) - NOT re-enter the empty keymap step. `state` is a global lexical.
    await page.evaluate(() => { state.keymapFlag = false; }); // model the stale console restart
    // correct password (match) -> credential wiped -> first-boot setup again
    await page.click('#resetCurrent', { clickCount: 3 });
    await page.click('#resetConfirm', { clickCount: 3 });
    await page.type('#resetCurrent', 'Correct1#horse');
    await page.type('#resetConfirm', 'Correct1#horse');
    await page.click('#resetBtn');
    await wait(700);
    const backToSetup = await page.evaluate(() => !document.querySelector('#setupView').classList.contains('ucm-hidden'));
    if (!backToSetup) console.log('PAGE ERROR: reset did not return to the setup view');
    // round 13: the reset form must be CLEARED after the wipe (old password
    // must not linger in the fields) and the hash must be dropped so the
    // re-created session lands on the dashboard, not #settings.
    const resetClean = await page.evaluate(() => ({
        cur: document.querySelector('#resetCurrent').value,
        confirm: document.querySelector('#resetConfirm').value,
        hash: location.hash,
    }));
    if (resetClean.cur !== '' || resetClean.confirm !== '')
        console.log('PAGE ERROR: reset form kept the old password (' + JSON.stringify(resetClean) + ')');
    if (resetClean.hash !== '')
        console.log('PAGE ERROR: view hash not cleared after reset (hash=' + resetClean.hash + ')');
    await page.screenshot({ path: path.join(SHOTS, '6-reset-to-setup.png') });
    // round KM part 3: the reset returns the device to FIRST BOOT. A reset
    // never touches the frame's applied layout NOR the "asked once" flag — so
    // the app must re-enter at STEP 2 (the password) directly, skipping the
    // layout step entirely (the user already chose it; the layout is still
    // changeable later via the System page).
    await wait(250); // let the reset's status push settle
    const kmReset0 = await page.evaluate(() => ({
        step1Hidden: document.querySelector('#setupKeymapForm').classList.contains('ucm-hidden'),
        step2Hidden: document.querySelector('#setupPasswordForm').classList.contains('ucm-hidden'),
        flag: window.__mockCore.keymaps.__km().flag,
        applied: window.__mockCore.keymaps.__km().applied,
        memFlag: state.keymapFlag,
    }));
    if (kmReset0.flag !== true) console.log('PAGE ERROR: round KM — a reset must NOT clear the asked-once flag (got ' + kmReset0.flag + ')');
    if (kmReset0.applied !== 'de') console.log('PAGE ERROR: round KM — a reset must keep the frame layout (de) (got ' + kmReset0.applied + ')');
    if (kmReset0.step1Hidden !== true || kmReset0.step2Hidden !== false)
        console.log('PAGE ERROR: round KM — after a reset (flag set) the flow must re-enter at STEP 2 (the password), not re-ask for the layout (got ' + JSON.stringify(kmReset0) + ')');
    if (kmReset0.memFlag !== true)
        console.log('PAGE ERROR: T-KM4-BUGFIX - a reset after a console restart must RE-READ the persisted flag into memory (in-memory still stale ' + kmReset0.memFlag + ')');
    // recreate the password so the remaining steps have a console (step 2 is
    // already up — no keyboard step to pass).
    await page.click('#setupPassword', { clickCount: 3 });
    await page.click('#setupConfirm', { clickCount: 3 });
    await page.type('#setupPassword', 'Correct1#horse');
    await page.type('#setupConfirm', 'Correct1#horse');
    await page.click('#setupBtn');
    await wait(800);
    // round 13: after reset + new password, the default view is the DASHBOARD
    const onDash = await page.evaluate(() =>
        !document.querySelector('#view-dashboard').classList.contains('ucm-hidden'));
    if (!onDash) console.log('PAGE ERROR: post-reset session did not land on the dashboard');
    // the store-notice info card is gone from the Snaps view
    const noticeGone = await page.evaluate(() => !document.querySelector('#snapsStoreNotice'));
    if (!noticeGone) console.log('PAGE ERROR: snaps store notice card still present');

    // ---- 3a. round GEN-SKEL — the General card shows its skeleton IMMEDIATELY
    //      (before loadGeneral's parallel reads resolve), then fills with data.
    //      This is the FIRST network-view entry, so state.gen is unset and the
    //      skeleton path is taken. The mock's whole-doc confGet is held open so
    //      the skeleton is observable; after release the real rows replace it.
    await page.evaluate(() => window.__mockCore.snaps.__genhold(900));
    await page.click('.ucm-side a[data-view="network"]');
    await wait(200); // inside the 900ms hold: the skeleton must be up
    const gSkel = await page.evaluate(() => {
      const card = document.querySelector('#genCard');
      if (!card) return { card: false };
      const rows = Array.from(card.querySelectorAll('.ucm-gen__row'));
      const skels = card.querySelectorAll('.ucm-skel');
      const labels = rows.map((r) => (r.querySelector('.ucm-gen__label') || {}).textContent || null);
      // the skeleton has NO real editable values / switches yet
      const realVals = card.querySelectorAll('.ucm-gen__val');
      const realSwitches = card.querySelectorAll('.p-switch__input');
      return {
        card: true,
        rowCount: rows.length,
        labels,
        skelCount: skels.length,
        help: (card.querySelector('.ucm-gen__help') || {}).textContent || null,
        realVals: realVals.length,
        realSwitches: realSwitches.length,
      };
    });
    if (!gSkel.card) console.log('PAGE ERROR: (GEN-SKEL) no General card during the held load');
    else {
      if (gSkel.help !== 'System Settings') console.log('PAGE ERROR: (GEN-SKEL) the skeleton help is not "System Settings" (got ' + JSON.stringify(gSkel.help) + ')');
      if (gSkel.rowCount !== 5) console.log('PAGE ERROR: (GEN-SKEL) the skeleton must show the 5 real rows (got ' + gSkel.rowCount + ')');
      if (JSON.stringify(gSkel.labels) !== JSON.stringify(['Hostname', 'SSH (remote access)', 'Sync time from internet', 'Proxy', 'IP forwarding']))
        console.log('PAGE ERROR: (GEN-SKEL) the skeleton labels must match the real card rows (got ' + JSON.stringify(gSkel.labels) + ')');
      if (gSkel.skelCount !== 5) console.log('PAGE ERROR: (GEN-SKEL) each skeleton row needs a shimmer bar (got ' + gSkel.skelCount + ')');
      if (gSkel.realVals !== 0 || gSkel.realSwitches !== 0) console.log('PAGE ERROR: (GEN-SKEL) the skeleton must NOT show real values/switches yet (vals=' + gSkel.realVals + ' switches=' + gSkel.realSwitches + ')');
    }
    // ---- 3. network view — the General card (round 49b) ----
    // The page is ONE full-width card grouped by use case; the old skeleton
    // netplan form is gone. Values read/write the live CORE conf through the
    // existing core.snaps.confGet/confSet bridge (no main.js/preload change).
    await page.click('.ucm-side a[data-view="network"]');
    await wait(700);
    // click the editable value for a given label. A label may be a ROW caption
    // (Hostname / SSH / Proxy / Sync time / IP forwarding) or a SUB-label inside
    // the proxy dual-field (HTTP / HTTPS) or an inline field (Port / Timeserver).
    const clickGenVal = async (label) => {
      await page.evaluate((lab) => {
        const card = document.querySelector('#genCard');
        const byCap = (sel, cls) => Array.from(card.querySelectorAll(sel)).find((n) => {
          const l = n.querySelector(cls); return l && l.textContent.trim() === lab;
        });
        let host = byCap('.ucm-gen__row', '.ucm-gen__label');            // row caption
        if (!host) host = byCap('.ucm-gen__dualfield', '.ucm-gen__fieldlabel'); // proxy sub-label
        if (!host) host = byCap('.ucm-gen__field', '.ucm-gen__fieldlabel');    // port/timeserver
        if (!host) throw new Error('no value for ' + lab);
        host.querySelector('.ucm-gen__val').click();
      }, label);
      await wait(120);
    };
    const g0 = await page.evaluate(() => {
      const card = document.querySelector('#genCard');
      const rowBy = (cap) => {
        const rows = Array.from(document.querySelectorAll('#genCard .ucm-gen__row'));
        return rows.find((r) => { const l = r.querySelector('.ucm-gen__label'); return l && l.textContent.trim() === cap; }) || null;
      };
      const valIn = (r, sel) => { const v = r && r.querySelector(sel); return v ? v.textContent.trim() : null; };
      const swIn = (cap) => { const r = rowBy(cap); const i = r && r.querySelector('.p-switch__input'); return i ? i.checked : null; };
      const timeRow = rowBy('Sync time from internet');
      return {
        hasCard: !!card,
        title: card ? (card.querySelector('.p-card__header .p-heading--5') || {}).textContent || null : null,
        help: card ? (card.querySelector('.ucm-gen__help') || {}).textContent || null : null,
        full: card ? (card.getBoundingClientRect().width / document.querySelector('.ucm-main').clientWidth) >= 0.8 : false,
        hostname: valIn(rowBy('Hostname'), '.ucm-gen__val'),
        ssh: swIn('SSH (remote access)'),
        port: valIn(rowBy('SSH (remote access)'), '.ucm-gen__field .ucm-gen__val'),
        proxyRow: rowBy('Proxy'),
        http: valIn(rowBy('Proxy'), '.ucm-gen__field:nth-of-type(1) .ucm-gen__val'),
        https: valIn(rowBy('Proxy'), '.ucm-gen__field:nth-of-type(2) .ucm-gen__val'),
        timeRow: rowBy('Sync time from internet'),
        timeRowPresent: !!timeRow,
        timeSwitch: swIn('Sync time from internet'),
        timeserver: (() => { const f = timeRow && timeRow.querySelector('.ucm-gen__field .ucm-gen__val'); return f ? f.textContent.trim() : null; })(),
        timeNote: (() => { const n = timeRow && timeRow.querySelector('.ucm-gen__note'); return n ? n.textContent.trim() : null; })(),
        timeserver: valIn(timeRow, '.ucm-gen__field .ucm-gen__val'),
        ipfwd: swIn('IP forwarding'),
        oldFormGone: !document.querySelector('#netIface') && !document.querySelector('#netplanPre'),
      };
    });
    if (!g0.hasCard) console.log('PAGE ERROR: network view has no General card (round 49b)');
    if (g0.title !== 'General') console.log('PAGE ERROR: General card header not "General" (' + g0.title + ')');
    if (g0.help !== 'System Settings')
      console.log('PAGE ERROR: the General card subtitle is not "System Settings" (got ' + g0.help + ') (round 50)');
    if (!g0.full) console.log('PAGE ERROR: the General card is not full-width (round 49b)');
    if (g0.hostname !== 'core-kvm-01') console.log('PAGE ERROR: hostname row not read from core conf (got ' + g0.hostname + ')');
    if (g0.ssh !== true) console.log('PAGE ERROR: ssh row should read enabled (round 49b)');
    if (g0.port !== '22') console.log('PAGE ERROR: ssh port not read from core.service.ssh.listen-address (got ' + g0.port + ')');
    if (g0.http !== 'http://proxy.core-kvm-01:3128') console.log('PAGE ERROR: http proxy row not read from core.proxy.http (got ' + g0.http + ')');
    if (g0.http !== 'http://proxy.core-kvm-01:3128') console.log('PAGE ERROR: http proxy not read from core.proxy.http (got ' + g0.http + ')');
    if (g0.https !== '.....') console.log('PAGE ERROR: the unset https proxy should read the five-dot placeholder "....." (got ' + g0.https + ') (round 50)');
    // round 49e: the two proxy fields are INLINE [label value] units on one
    // line (like the port/timeserver), ~50% width each, and the "Sync time
    // from internet" row sits ABOVE the proxy row.
    const g0proxy = await page.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('#genCard .ucm-gen__row'));
      const idx = (cap) => rows.findIndex((x) => { const l = x.querySelector('.ucm-gen__label'); return l && l.textContent.trim() === cap; });
      const p = rows[idx('Proxy')];
      if (!p) return null;
      const fields = Array.from(p.querySelectorAll('.ucm-gen__field'));
      const tops = fields.map((f) => Math.round(f.getBoundingClientRect().top));
      const w = fields.map((f) => Math.round(f.getBoundingClientRect().width));
      return {
        fieldCount: fields.length,
        sameLine: tops.length === 2 && Math.abs(tops[0] - tops[1]) <= 2,
        w0: w[0], w1: w[1],
        halfish: w[0] > 0 && Math.abs(w[0] - w[1]) <= Math.max(w[0], w[1]) * 0.2,
        timeAboveProxy: idx('Sync time from internet') >= 0 && idx('Sync time from internet') < idx('Proxy'),
      };
    });
    if (!g0proxy || g0proxy.fieldCount !== 2)
      console.log('PAGE ERROR: the proxy row should carry the HTTP + HTTPS fields (got ' + JSON.stringify(g0proxy) + ') (round 49e)');
    if (!g0proxy.sameLine)
      console.log('PAGE ERROR: the HTTP + HTTPS proxy fields must be on ONE line (the port/timeserver idiom), not stacked (round 49e)');
    if (!g0proxy.halfish)
      console.log('PAGE ERROR: the proxy fields should split ~50/50 (widths ' + g0proxy.w0 + '/' + g0proxy.w1 + ') (round 49e)');
    if (!g0proxy.timeAboveProxy)
      console.log('PAGE ERROR: the "Sync time from internet" row must come above the proxy row (round 49e)');
    if (!g0.timeRowPresent) console.log('PAGE ERROR: the "Sync time from internet" row (timesync + timeserver) is missing (round 49c)');
    if (g0.timeSwitch !== true) console.log('PAGE ERROR: the "Sync time from internet" switch should read the live NTP state (on) (round 49f)');
    if (g0.timeserver !== 'default')
      console.log('PAGE ERROR: the unset timeserver should read "default" (the distro NTP, like the ssh port) (got ' + g0.timeserver + ') (round 49g)');
    if (g0.timeNote !== 'Applies only after reboot')
      console.log('PAGE ERROR: the timeserver row should carry the "Applies only after reboot" note (got ' + g0.timeNote + ') (round 50)');
    if (g0.ipfwd !== false) console.log('PAGE ERROR: IP forwarding should read the live kernel state (off by default) (got ' + g0.ipfwd + ') (round 51)');
    if (!g0.oldFormGone) console.log('PAGE ERROR: the old skeleton netplan form should be gone (round 49b)');
    await page.screenshot({ path: path.join(SHOTS, '9b-network-general.png') });
    // 3b: inline-edit the hostname (the snap-config-popup in-place idiom).
    await clickGenVal('Hostname');
    const g1s = await page.evaluate(() => {
      const grp = document.querySelector('#ucmGenEditGroup');
      const inp = grp ? grp.querySelector('.ucm-gen__editinp') : null;
      const hint = grp ? grp.querySelector('.ucm-gen__edithint') : null;
      const rect = (e) => e ? e.getBoundingClientRect() : null;
      return { present: !!grp, buttons: grp ? grp.querySelectorAll('button').length : null, saveBtn: grp ? !!grp.querySelector('.ucm-gen__editsave') : null, hint: hint ? hint.textContent : null,
        /* round 50: the bundle's form-input 18.88px margin-bottom + the hint's
           6.56px padding-top used to park the "Enter saves" line ~30px below
           the input, ballooning the row when a value mapped to the editor.
           Both must be 0; only the group's own 4.8px gap may separate them. */
        inpMb: inp ? getComputedStyle(inp).marginBottom : null,
        hintPt: hint ? getComputedStyle(hint).paddingTop : null,
        inpGap: (inp && hint) ? (rect(hint).top - rect(inp).bottom) : null };
    });
    if (g1s.inpMb !== '0px' || g1s.hintPt !== '0px')
      console.log('PAGE ERROR: the editor input/hint still carry phantom spacing (mb ' + g1s.inpMb + ', pt ' + g1s.hintPt + ' — the row must not expand, round 50)');
    if (g1s.inpGap != null && g1s.inpGap > 8)
      console.log('PAGE ERROR: the editor input->hint gap is too large (' + g1s.inpGap.toFixed(1) + 'px, the row must not expand — round 50)');
    if (g1s.saveBtn) console.log('PAGE ERROR: the general in-place editor must not carry a Save button (round 49c)');
    if (g1s.present && g1s.buttons !== 0) console.log('PAGE ERROR: the general in-place editor should have no buttons (round 49c)');
    if (g1s.hint !== 'Enter saves \u2014 Esc cancels') console.log('PAGE ERROR: the general editor hint is wrong (got ' + g1s.hint + ') (round 49c)');
    await page.type('#ucmGenEditGroup .ucm-gen__editinp', 'core-kvm-02');
    await page.keyboard.press('Enter');
    await wait(350);
    let g1 = await page.evaluate(() => ({
      hostname: (document.querySelector('#genCard .ucm-gen__row .ucm-gen__label') && (function () {
        const rows = Array.from(document.querySelectorAll('#genCard .ucm-gen__row'));
        const r = rows.find((x) => x.querySelector('.ucm-gen__label').textContent.trim() === 'Hostname');
        return r ? r.querySelector('.ucm-gen__val').textContent.trim() : null;
      })()),
      stored: window.__mockCore.snaps.confStore('core').system.hostname,
    }));
    if (g1.hostname !== 'core-kvm-02') console.log('PAGE ERROR: editing the hostname did not update the row (got ' + g1.hostname + ')');
    if (g1.stored !== 'core-kvm-02') console.log('PAGE ERROR: the hostname edit did not write core.system.hostname (got ' + g1.stored + ')');
    // 3c: inline-edit the ssh port.
    await clickGenVal('SSH (remote access)');
    await page.type('#ucmGenEditGroup .ucm-gen__editinp', '2222');
    await page.keyboard.press('Enter');
    await wait(350);
    let g2 = await page.evaluate(() => ({
      port: (function () {
        const rows = Array.from(document.querySelectorAll('#genCard .ucm-gen__row'));
        const r = rows.find((x) => x.querySelector('.ucm-gen__label').textContent.trim() === 'SSH (remote access)');
        return r ? r.querySelector('.ucm-gen__val').textContent.trim() : null;
      })(),
      stored: window.__mockCore.snaps.confStore('core').service.ssh['listen-address'],
    }));
    if (g2.port !== '2222') console.log('PAGE ERROR: editing the ssh port did not update the row (got ' + g2.port + ')');
    if (g2.stored !== '2222') console.log('PAGE ERROR: the port edit did not write core.service.ssh.listen-address (got ' + g2.stored + ')');
    // 3d: the ssh switch shows/hides the INLINE port field; the row height must
    // stay stable (no collapse) when the field comes and goes (round 49c).
    const rowH = async () => page.evaluate(() => {
      const r = Array.from(document.querySelectorAll('#genCard .ucm-gen__row'))
        .find((x) => x.querySelector('.ucm-gen__label').textContent.trim() === 'SSH (remote access)');
      return r ? Math.round(r.getBoundingClientRect().height) : null;
    });
    const portPresent = async () => page.evaluate(() => {
      const r = Array.from(document.querySelectorAll('#genCard .ucm-gen__row'))
        .find((x) => x.querySelector('.ucm-gen__label').textContent.trim() === 'SSH (remote access)');
      return !!(r && r.querySelector('.ucm-gen__field'));
    });
    let hOn = await rowH(); let pOn = await portPresent();
    if (!pOn) console.log('PAGE ERROR: the ssh row should show the port field while enabled (round 49c)');
    await page.click('#genCard [data-gen-row="ssh"] .p-switch__input');
    await wait(350);
    let pOff = await portPresent(); let hOff = await rowH();
    if (pOff) console.log('PAGE ERROR: turning ssh OFF should remove the port field (round 49c)');
    if (hOn && hOff && Math.abs(hOn - hOff) > 1)
      console.log('PAGE ERROR: the ssh row collapsed when the port field hid (on ' + hOn + 'px, off ' + hOff + 'px — round 49c)');
    await page.click('#genCard [data-gen-row="ssh"] .p-switch__input');
    await wait(350);
    if (!(await portPresent())) console.log('PAGE ERROR: turning ssh back ON should restore the port field (round 49c)');
    // 3e: inline-edit the https proxy (was unset -> now set).
    await clickGenVal('HTTPS');
    await page.type('#ucmGenEditGroup .ucm-gen__editinp', 'http://p.core-kvm-02:8080');
    await page.keyboard.press('Enter');
    await wait(350);
    let g4 = await page.evaluate(() => {
      const r = Array.from(document.querySelectorAll('#genCard .ucm-gen__row')).find((x) => x.querySelector('.ucm-gen__label').textContent.trim() === 'Proxy');
      const fields = r ? r.querySelectorAll('.ucm-gen__field') : [];
      const v = fields.length ? fields[1].querySelector('.ucm-gen__val') : null;
      return { https: v ? v.textContent.trim() : null, stored: window.__mockCore.snaps.confStore('core').proxy.https };
    });
    if (g4.https !== 'http://p.core-kvm-02:8080') console.log('PAGE ERROR: editing the https proxy did not update the row (got ' + g4.https + ')');
    if (g4.stored !== 'http://p.core-kvm-02:8080') console.log('PAGE ERROR: the https proxy edit did not write core.proxy.https (got ' + g4.stored + ')');
    // 3f: the time + ip-forwarding controls are LIVE-wired (rounds 49f/51) —
    // the switches must be enabled, the timeserver editable, and NO core
    // conf PUT may be sent (they use their own bridges, not the core conf).
    const g5 = await page.evaluate(() => {
      const rowBy = (cap) => {
        const rows = Array.from(document.querySelectorAll('#genCard .ucm-gen__row'));
        const r = rows.find((x) => { const l = x.querySelector('.ucm-gen__label'); return l && l.textContent.trim() === cap; });
        return r || null;
      };
      const timeRow = rowBy('Sync time from internet');
      const tsw = timeRow ? timeRow.querySelector('.p-switch__input') : null;
      const tsv = timeRow ? timeRow.querySelector('.ucm-gen__field .ucm-gen__val') : null;
      const ipfwd = rowBy('IP forwarding');
      const isw = ipfwd ? ipfwd.querySelector('.p-switch__input') : null;
      return {
        timeSwitchDisabled: tsw ? tsw.disabled : null,
        timeserverEditable: tsv ? tsv.classList.contains('ucm-conf__editable') : null,
        timeserverMuted: tsv ? tsv.classList.contains('ucm-gen__val--muted') : null,
        ipfwdDisabled: isw ? isw.disabled : null,
        ipfwdOff: isw ? isw.checked : null,
        puts: window.__mockCore.snaps.confPuts(),
      };
    });
    if (g5.timeSwitchDisabled !== false)
      console.log('PAGE ERROR: the "Sync time from internet" switch must be LIVE (enabled), not a disabled scaffold (round 49f)');
    if (!g5.timeserverEditable || g5.timeserverMuted)
      console.log('PAGE ERROR: the timeserver must be an editable (wired) value, not a muted scaffold (round 49f)');
    if (g5.ipfwdDisabled !== false)
      console.log('PAGE ERROR: the IP forwarding switch must be LIVE (wired, round 51), not a disabled scaffold');
    if (g5.ipfwdOff !== false)
      console.log('PAGE ERROR: IP forwarding should default OFF (the kernel default) (round 51)');
    const putsAfter = await page.evaluate(() => window.__mockCore.snaps.confPuts());
    if (putsAfter !== g5.puts) console.log('PAGE ERROR: the scaffold rows must not be able to send a core conf PUT (round 49c)');
    // 3g: an inline-edit error is never permanently stuck — it appears on the
    //     save attempt and clears LIVE once the value is valid again (the 48f-D
    //     config-popup idiom, applied to this card). The user's exact case: an
    //     empty save shows "Enter a value"; typing a value clears it. (The
    //     clicks/selects below are real CDP; the editor element is read
    //     null-safely because a regression could have closed it.)
    await clickGenVal('HTTP');
    await page.keyboard.press('Backspace'); // the value is preselected -> delete it (empty)
    await page.keyboard.press('Enter'); // empty save -> "Enter a value"
    await wait(200);
    let ge = await page.evaluate(() => {
      const grp = document.querySelector('#ucmGenEditGroup');
      return { present: !!grp, err: grp ? grp.classList.contains('is-error') : null, msg: grp && grp.querySelector('.ucm-gen__editmsg') ? grp.querySelector('.ucm-gen__editmsg').textContent : null };
    });
    if (!ge.err || ge.msg !== 'Enter a value')
      console.log('PAGE ERROR: an empty http proxy save did not show "Enter a value" (got ' + JSON.stringify(ge) + ') (round 49c)');
    await page.type('#ucmGenEditGroup .ucm-gen__editinp', 'http://proxy.core-kvm-01:3128'); // type a valid value
    await wait(200);
    ge = await page.evaluate(() => {
      const grp = document.querySelector('#ucmGenEditGroup');
      return { present: !!grp, err: grp ? grp.classList.contains('is-error') : null };
    });
    if (ge.err)
      console.log('PAGE ERROR: "Enter a value" did not clear once a valid value was typed (round 49c)');
    await page.keyboard.press('Escape');
    await wait(150);
    // 3h: when snapd has NO hostname setting, the field falls back to the OS
    //     hostname the dashboard already shows (state.host.hostname) — not "Click to add".
    await page.evaluate(async () => {
      window.__mockCore.snaps.confStore('core').system.hostname = null; // simulate "no setting yet"
      await loadGeneral();
    });
    await wait(200);
    const g6 = await page.evaluate(() => {
      const r = Array.from(document.querySelectorAll('#genCard .ucm-gen__row')).find((x) => x.querySelector('.ucm-gen__label').textContent.trim() === 'Hostname');
      return r ? r.querySelector('.ucm-gen__val').textContent.trim() : null;
    });
    if (g6 !== 'core-kvm-01')
      console.log('PAGE ERROR: with no snapd hostname the field should fall back to the dashboard OS hostname (got ' + g6 + ') (round 49d)');
    await page.evaluate(async () => {
      window.__mockCore.snaps.confStore('core').system.hostname = 'core-kvm-01'; // restore
      await loadGeneral();
    });
    await wait(150);
    // 3i: the LIVE sync toggle (core.timesync.setEnabled) flips the row.
    const tsPuts0 = await page.evaluate(() => window.__mockCore.timesync.__ts().puts);
    await page.click('#genCard [data-gen-row="time"] .p-switch__slider'); // click the VISIBLE slider (the input is opacity:0) — the round-49f input-click was flaky under load; the slider forwards to the input deterministically
    await wait(300);
    let g7 = await page.evaluate(() => {
      const r = Array.from(document.querySelectorAll('#genCard .ucm-gen__row')).find((x) => x.querySelector('.ucm-gen__label').textContent.trim() === 'Sync time from internet');
      return { on: r ? r.querySelector('.p-switch__input').checked : null, mockOn: window.__mockCore.timesync.__ts().ntp, puts: window.__mockCore.timesync.__ts().puts };
    });
    if (g7.on !== false || g7.mockOn !== false)
      console.log('PAGE ERROR: turning "Sync time from internet" OFF did not call setEnabled(false) (round 49f)');
    if (g7.puts !== tsPuts0 + 1)
      console.log('PAGE ERROR: the sync toggle should send exactly one core.timesync call (round 49f)');
    await page.click('#genCard [data-gen-row="time"] .p-switch__slider'); // click the VISIBLE slider (the input is opacity:0) — the round-49f input-click was flaky under load; the slider forwards to the input deterministically
    await wait(300);
    const g7b = await page.evaluate(() => window.__mockCore.timesync.__ts().ntp);
    if (g7b !== true) console.log('PAGE ERROR: turning "Sync time from internet" back ON should restore NTP (round 49f)');
    // 3j: edit the timeserver (core.timesync.setServer) -> the value updates.
    await clickGenVal('Timeserver');
    await page.type('#ucmGenEditGroup .ucm-gen__editinp', '0.ubuntu.pool.ntp.org');
    await page.keyboard.press('Enter');
    await wait(300);
    const g8 = await page.evaluate(() => {
      const r = Array.from(document.querySelectorAll('#genCard .ucm-gen__row')).find((x) => x.querySelector('.ucm-gen__label').textContent.trim() === 'Sync time from internet');
      const v = r ? r.querySelector('.ucm-gen__field .ucm-gen__val') : null;
      return { val: v ? v.textContent.trim() : null, stored: window.__mockCore.timesync.__ts().server };
    });
    if (g8.val !== '0.ubuntu.pool.ntp.org') console.log('PAGE ERROR: editing the timeserver did not update the row (got ' + g8.val + ') (round 49f)');
    if (g8.stored !== '0.ubuntu.pool.ntp.org') console.log('PAGE ERROR: the timeserver edit did not call core.timesync.setServer (got ' + g8.stored + ') (round 49f)');
    // 3k: clear the timeserver (empty save) -> it unsets back to "default".
    await clickGenVal('Timeserver');
    await page.keyboard.press('Backspace'); // the value is preselected -> delete it
    await page.keyboard.press('Enter'); // empty is valid for the timeserver (clears it)
    await wait(300);
    const g8b = await page.evaluate(() => {
      const r = Array.from(document.querySelectorAll('#genCard .ucm-gen__row')).find((x) => x.querySelector('.ucm-gen__label').textContent.trim() === 'Sync time from internet');
      const v = r ? r.querySelector('.ucm-gen__field .ucm-gen__val') : null;
      return { val: v ? v.textContent.trim() : null, stored: window.__mockCore.timesync.__ts().server };
    });
    if (g8b.val !== 'default') console.log('PAGE ERROR: clearing the timeserver should read "default" again (got ' + g8b.val + ') (round 49g)');
    if (g8b.stored !== null) console.log('PAGE ERROR: clearing the timeserver should unset it (stored=' + g8b.stored + ') (round 49g)');
    // 3l: the LIVE ip-forwarding toggle (core.network.forwarding.set) — it
    //     writes the kernel nodes immediately AND persists the pref (round 51).
    const fw0 = await page.evaluate(() => window.__mockCore.network.forwarding.__fw());
    const ipfwdOn = async () => page.evaluate(() => {
      const r = Array.from(document.querySelectorAll('#genCard .ucm-gen__row')).find((x) => { const l = x.querySelector('.ucm-gen__label'); return l && l.textContent.trim() === 'IP forwarding'; });
      return r ? r.querySelector('.p-switch__input').checked : null;
    });
    await page.click('#genCard [data-gen-row="ipfwd"] .p-switch__input');
    await wait(300);
    // the ON toast (round 52): the title says the state, the message does not
    // restate the expected persistence ("survives reboots" is dropped). Find it
    // BY TITLE — 3j/3k toasts are still in the 6s-TTL stack at this point.
    const fwToast = await page.evaluate(() => {
      const all = Array.from(document.querySelectorAll('.ucm-toasts .p-notification'));
      const t = all.find((x) => ((x.querySelector('.p-notification__title') || {}).textContent || '') === 'IP forwarding enabled');
      return t ? { msg: (t.querySelector('.p-notification__message') || {}).textContent || null } : null;
    });
    if (!fwToast) console.log('PAGE ERROR: the IP forwarding ON toast is missing (round 52)');
    else {
      if (fwToast.msg !== 'IPv4 + IPv6 packets are now forwarded between interfaces.')
        console.log('PAGE ERROR: the IP forwarding ON toast message is wrong (got ' + JSON.stringify(fwToast.msg) + ') (round 52)');
      if (/reboots/i.test(fwToast.msg))
        console.log('PAGE ERROR: the IP forwarding toast restates the expected persistence ("survives reboots") (round 52)');
    }
    const g9a = await page.evaluate(() => ({ mock: window.__mockCore.network.forwarding.__fw() }));
    if (await ipfwdOn() !== true) console.log('PAGE ERROR: the IP forwarding toggle did not turn the row ON (round 51)');
    if (!(g9a.mock.v4 && g9a.mock.v6 && g9a.mock.pref === true))
      console.log('PAGE ERROR: the IP forwarding toggle did not write the live nodes + the preference (got ' + JSON.stringify(g9a.mock) + ') (round 51)');
    if (g9a.mock.puts !== fw0.puts + 1) console.log('PAGE ERROR: the IP forwarding toggle should send exactly one set call (got ' + (g9a.mock.puts - fw0.puts) + ') (round 51)');
    // back OFF — the card is left in its default state for the shots below
    await page.click('#genCard [data-gen-row="ipfwd"] .p-switch__input');
    await wait(300);
    const g9b = await page.evaluate(() => {
      const all = Array.from(document.querySelectorAll('.ucm-toasts .p-notification'));
      const t = all.find((x) => ((x.querySelector('.p-notification__title') || {}).textContent || '') === 'IP forwarding disabled');
      return { mock: window.__mockCore.network.forwarding.__fw(),
               offToastMsg: t ? (t.querySelector('.p-notification__message') || {}).textContent || null : null };
    });
    if (await ipfwdOn() !== false || g9b.mock.v4 !== false || g9b.mock.v6 !== false || g9b.mock.pref !== false)
      console.log('PAGE ERROR: turning IP forwarding back OFF did not clear the nodes + the pref (got ' + JSON.stringify(g9b.mock) + ') (round 51)');
    if (g9b.offToastMsg !== 'Packet forwarding is off.')
      console.log('PAGE ERROR: the IP forwarding OFF toast message is wrong (got ' + JSON.stringify(g9b.offToastMsg) + ') (round 52)');
    // (leave the card in its default state for the shots below)

    // ---- 4n. network view, INTERFACES section (round 53) ----
    // One card per device: the DEFAULT body shows the LIVE values (the
    // kernel truth — the address SSH connects with), read via the
    // network-control tools; the card-head pencil icon swaps in the in-place
    // netplan edit form. Backed by the mock core.network.devices() /
    // .applyDevice() (a private netplan-doc closure the drives assert).
    await page.click('.ucm-side a[data-view="network"]');
    await wait(700);
    const netCardOf = async (name) => page.evaluate((nm) => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === nm);
      return card ? {
        type: (card.querySelector('.ucm-netcard__type') || {}).textContent || null,
        pill: (card.querySelector('.p-status-label') || {}).textContent || null,
        rows: Array.from(card.querySelectorAll('.ucm-netcard__rows > div')).map((r) => ({
          k: (r.querySelector('dt') || {}).textContent || null,
          v: (r.querySelector('dd') || {}).textContent || null,
        })),
      } : null;
    }, name);
    const netRow = (card, k) => (card ? (card.rows.find((r) => r.k === k) || {}).v : null);
    const gN = await page.evaluate(() => {
      const sec = document.querySelector('#netIfaceSec');
      const cards = Array.from(document.querySelectorAll('[data-netcard]'));
      const by = (nm) => cards.find((c) => c.dataset.netcard === nm);
      const grid = document.querySelector('#netIfaceGrid');
      const rects = cards.map((c) => c.getBoundingClientRect());
      const sameRow = (a, b) => Math.abs(a.top - b.top) <= 2;
      const widthsOk = (a, b) => Math.abs(a.width - b.width) <= Math.max(a.width, b.width) * 0.2;
      return {
        hasSec: !!sec,
        title: sec ? (sec.querySelector('.ucm-iface-title') || {}).textContent || null : null,
        count: sec ? (sec.querySelector('#netIfaceCount') || {}).textContent || null : null,
        addBtn: !!document.querySelector('#netAddDevice'),
        addLabel: (() => { const b = document.querySelector('#netAddDevice'); return b ? b.textContent.trim() : null; })(),
        addIcon: (() => { const b = document.querySelector('#netAddDevice'); const i = b ? b.querySelector('i') : null; return i ? (i.className || '') : null; })(),
        addIconBg: (() => { const b = document.querySelector('#netAddDevice'); const i = b ? b.querySelector('i') : null; return i ? getComputedStyle(i).backgroundImage : null; })(),
        addBtnDisabled: (() => { const b = document.querySelector('#netAddDevice'); return b ? b.disabled : null; })(),
        names: cards.map((c) => c.dataset.netcard),
        gridCols: grid ? getComputedStyle(grid).gridTemplateColumns.split(' ').length : null,
        twoUp: cards.length >= 2 && sameRow(rects[0], rects[1]) && widthsOk(rects[0], rects[1]),
        eth0: by('eth0') || null, enp3: by('enp3s0') || null, wlp3: by('wlp3s0') || null, br0: by('br0') || null,
        noEnp5: by('enp5s0') === undefined,
        noAll: by('all') === undefined,
        noEnStar: by('en*') === undefined,
      };
    });
    if (!gN.hasSec || gN.title !== 'Interfaces')
      console.log('PAGE ERROR: the Interfaces section header is missing or not "Interfaces" (got ' + JSON.stringify(gN.title) + ') (round 53)');
    if (gN.count !== '4 devices') console.log('PAGE ERROR: the Interfaces count is not "4 devices" (got ' + JSON.stringify(gN.count) + ') (round 53)');
    if (!gN.addBtn || gN.addLabel !== 'Add')
      console.log('PAGE ERROR: the Interfaces "+ Add" button is missing or mislabelled (got ' + JSON.stringify(gN.addLabel) + ', want "Add") (round 58)');
    if (!gN.addIcon || gN.addIcon.indexOf('p-icon--add') === -1)
      console.log('PAGE ERROR: the Add button does not carry the + icon (class ' + JSON.stringify(gN.addIcon) + ') (round 58)');
    if (!gN.addIconBg || gN.addIconBg.indexOf('suru-add.svg') === -1)
      console.log('PAGE ERROR: the Add button + icon does not paint suru-add.svg (got ' + JSON.stringify(gN.addIconBg) + ') (round 58)');
    if (gN.addBtnDisabled !== false)
      console.log('PAGE ERROR: the "+ Add" button must be ENABLED when no add form is open (got ' + JSON.stringify(gN.addBtnDisabled) + ') (round 63)');
    if (JSON.stringify(gN.names) !== JSON.stringify(['eth0', 'enp3s0', 'wlp3s0', 'br0']))
      console.log('PAGE ERROR: the device cards are wrong (got ' + JSON.stringify(gN.names) + ', want eth0/enp3s0/wlp3s0/br0) (round 53)');
    if (gN.noEnp5 === false)
      console.log('PAGE ERROR: an enslaved NIC (a bridge member) must not get its own card (round 53b)');
    if (gN.noAll === false)
      console.log('PAGE ERROR: a netplan-only catch-all entry must not create a card (round 53b)');
    if (gN.noEnStar === false)
      console.log('PAGE ERROR: a match: catch-all (en*) must not create a card (round 54)');
    // the grid is 2-up at 1440px: the first two cards share a top row (within
    // 2px) with similar widths — measured, not eyeballed.
    if (gN.gridCols !== 2 || !gN.twoUp)
      console.log('PAGE ERROR: the device grid is not 2-up (cols ' + gN.gridCols + ', twoUp ' + gN.twoUp + ') (round 53)');
    // ...and collapses to 1-up on a narrow window
    await page.setViewport({ width: 760, height: 900 });
    await wait(250);
    const gNn = await page.evaluate(() => ({
      cols: getComputedStyle(document.querySelector('#netIfaceGrid')).gridTemplateColumns.split(' ').length,
    }));
    await page.setViewport({ width: 1440, height: 900 });
    await wait(250);
    if (gNn.cols !== 1) console.log('PAGE ERROR: the device grid should collapse to 1-up on a narrow window (got ' + gNn.cols + ' cols) (round 53)');
    // card bodies: the LIVE values are the default view (the SSH-address
    // requirement) — eth0 192.168.1.50/24, enp3s0 no addresses, wlp3s0 its
    // SSID from the netplan, br0 not connected with its members.
    const cEth = await netCardOf('eth0');
    if (!cEth) console.log('PAGE ERROR: no eth0 device card (round 53)');
    else {
        if (cEth.type !== 'Ethernet') console.log('PAGE ERROR: eth0 type is not "Ethernet" (got ' + cEth.type + ') (round 53)');
        if (cEth.pill !== 'Connected') console.log('PAGE ERROR: eth0 status pill is not "Connected" (got ' + cEth.pill + ') (round 53)');
        if (netRow(cEth, 'Addresses') !== '192.168.1.50/24, 2001:db8::50/64')
            console.log('PAGE ERROR: eth0 Addresses is not the LIVE address (got ' + JSON.stringify(netRow(cEth, 'Addresses')) + ', want "192.168.1.50/24, 2001:db8::50/64") (round 53)');
        if (netRow(cEth, 'Gateway') !== '192.168.1.1') console.log('PAGE ERROR: eth0 Gateway is not the LIVE gateway (got ' + JSON.stringify(netRow(cEth, 'Gateway')) + ') (round 53)');
        // round 57: eth0 has per-link data (192.168.1.1) - it must WIN
        // over the global resolv.conf list (10.0.2.3, fd00::1); a
        // regression that ignores per-link data shows the global instead.
        if (netRow(cEth, 'DNS') !== '192.168.1.1') console.log('PAGE ERROR: eth0 DNS must be the per-link resolver, not the global fallback (got ' + JSON.stringify(netRow(cEth, 'DNS')) + ', want "192.168.1.1") (round 57)');
        if (netRow(cEth, 'Configured') !== 'Automatic (DHCP)') console.log('PAGE ERROR: eth0 Configured is not "Automatic (DHCP)" (got ' + JSON.stringify(netRow(cEth, 'Configured')) + ') (round 53)');
    }
    const cEnp = await netCardOf('enp3s0');
    if (!cEnp) console.log('PAGE ERROR: no enp3s0 device card (round 53)');
    else {
        if (netRow(cEnp, 'Addresses') !== '\u2014')
            console.log('PAGE ERROR: enp3s0 (no addresses) should show the em-dash (got ' + JSON.stringify(netRow(cEnp, 'Addresses')) + ') (round 53)');
        if (netRow(cEnp, 'Configured') !== 'Automatic (DHCP)')
            console.log('PAGE ERROR: enp3s0 is covered by the en* catch-all and must read "Automatic (DHCP)", not "Not configured" (got ' + JSON.stringify(netRow(cEnp, 'Configured')) + ') (round 54)');
        // round 57: enp3s0 has NO per-link data and NO netplan DNS - the
        // card shows the GLOBAL resolver file's list (the workaround for
        // the network-control interface bug).
        if (netRow(cEnp, 'DNS') !== '10.0.2.3, fd00::1')
            console.log('PAGE ERROR: enp3s0 DNS must fall back to the global resolv.conf list (got ' + JSON.stringify(netRow(cEnp, 'DNS')) + ', want "10.0.2.3, fd00::1") (round 57)');
    }
    const cWlp = await netCardOf('wlp3s0');
    if (!cWlp) console.log('PAGE ERROR: no wlp3s0 device card (round 53)');
    else {
        if (cWlp.type !== 'Wi-Fi') console.log('PAGE ERROR: wlp3s0 type is not "Wi-Fi" (got ' + cWlp.type + ') (round 53)');
        if (netRow(cWlp, 'Network') !== 'HomeNet')
            console.log('PAGE ERROR: wlp3s0 Network is not its netplan SSID (got ' + JSON.stringify(netRow(cWlp, 'Network')) + ') (round 53)');
        if (netRow(cWlp, 'Addresses') !== '192.168.1.51/24')
            console.log('PAGE ERROR: wlp3s0 Addresses is not the LIVE address (got ' + JSON.stringify(netRow(cWlp, 'Addresses')) + ') (round 53)');
    }
    const cBr0 = await netCardOf('br0');
    if (!cBr0) console.log('PAGE ERROR: no br0 device card (round 53)');
    else {
        if (cBr0.pill !== 'Not connected') console.log('PAGE ERROR: br0 status pill is not "Not connected" (got ' + cBr0.pill + ') (round 53)');
        if (netRow(cBr0, 'Members') !== 'enp5s0') console.log('PAGE ERROR: br0 Members is not the LIVE member list (got ' + JSON.stringify(netRow(cBr0, 'Members')) + ') (round 53b)');
        if (netRow(cBr0, 'Configured') !== 'Automatic (DHCP)') console.log('PAGE ERROR: br0 Configured is not "Automatic (DHCP)" (got ' + JSON.stringify(netRow(cBr0, 'Configured')) + ') (round 53)');
    }
    // the view state carries NO inputs (inputs are hidden until needed)
    // round 58: the edit affordance is the suru pencil in the card HEAD
    // (top-right, after the status label) — the old "Change settings" foot
    // button is gone. Verify the head button + its pencil asset + no foot +
    // the icon on the head line, rightmost.
    const gNview = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'eth0');
      if (!card) return null;
      const head = card.querySelector('.ucm-netcard__head');
      const editBtn = head ? Array.from(head.querySelectorAll('button')).find((b) => { const i = b.querySelector('i'); return i && (i.className || '').indexOf('p-icon--edit') !== -1; }) || null : null;
      const editI = editBtn ? editBtn.querySelector('i') : null;
      const label = head ? head.querySelector('.p-status-label') : null;
      const r = (e) => { const b = e.getBoundingClientRect(); return { top: b.top, left: b.left, right: b.right, bottom: b.bottom }; };
      return {
        inputs: card.querySelectorAll('input').length,
        headEdit: !!editBtn,
        editIconBg: editI ? getComputedStyle(editI).backgroundImage : null,
        noFoot: !card.querySelector('.ucm-netcard__foot'),
        editIsLastHeadChild: editBtn && head ? (head.lastElementChild === editBtn) : null,
        sameLineDelta: (editBtn && label) ? Math.abs((r(editBtn).top + r(editBtn).bottom) / 2 - (r(label).top + r(label).bottom) / 2) : null,
        editRightOfLabel: (editBtn && label) ? (r(editBtn).left > r(label).left) : null,
        editBtnDisabled: editBtn ? (editBtn.closest('button') || {}).disabled === true : null,
      };
    });
    if (!gNview) console.log('PAGE ERROR: no eth0 card to inspect its head (round 58)');
    else {
      if (gNview.inputs !== 0) console.log('PAGE ERROR: the eth0 view state must carry no inputs (got ' + gNview.inputs + ') (round 53)');
      if (!gNview.headEdit) console.log('PAGE ERROR: the eth0 card head has no edit icon button (round 58)');
      if (!gNview.editIconBg || gNview.editIconBg.indexOf('suru-edit.svg') === -1)
        console.log('PAGE ERROR: the head edit icon does not paint the suru pencil (got ' + JSON.stringify(gNview.editIconBg) + ') (round 58)');
      if (gNview.noFoot === false) console.log('PAGE ERROR: the eth0 card still carries the old "Change settings" foot (round 58)');
      if (gNview.editIsLastHeadChild === false) console.log('PAGE ERROR: the edit icon is not the LAST (rightmost) child of the card head (round 58)');
      if (gNview.sameLineDelta != null && gNview.sameLineDelta > 2)
        console.log('PAGE ERROR: the edit icon is not on the head line with the status label (centre delta ' + gNview.sameLineDelta + 'px, want <=2) (round 58)');
      if (gNview.editRightOfLabel === false) console.log('PAGE ERROR: the edit icon is not to the right of the status label (round 58)');
    }
    await page.screenshot({ path: path.join(SHOTS, '9c-network-interfaces.png') });
    // isolated crop of the eth0 card head (the pencil, top-right) for the VLM
    const headEl = await page.$('[data-netcard="eth0"] .ucm-netcard__head');
    if (headEl) await headEl.screenshot({ path: path.join(SHOTS, '9i-netcard-edit-icon.png'), scale: 2 });
    // round 58b: the pencil's p-tooltip--top-right message renders ABOVE the
    // button — past the card's top border. The bundle .p-card is
    // overflow:auto, so without overflow:visible the tooltip was clipped
    // (the reported "vanishes behind the card border"). Guard: it is painted
    // (display block, non-zero box), no ancestor clips it, the tooltip's top
    // may sit above the card top, AND elementFromPoint at the tooltip centre
    // is the tooltip itself (on top, not occluded).
    await page.hover('[data-netcard="eth0"] .ucm-netcard__head button');
    await wait(250);
    const gNtip = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'eth0');
      if (!card) return null;
      const btn = card.querySelector('.ucm-netcard__head button');
      const tip = btn ? btn.querySelector('.p-tooltip__message') : null;
      if (!tip) return { hasTip: false };
      const tr = tip.getBoundingClientRect();
      const cr = card.getBoundingClientRect();
      const clip = () => {
        for (let a = tip.parentElement; a && a !== document.documentElement; a = a.parentElement) {
          const ov = getComputedStyle(a).overflow;
          if (ov && ov !== 'visible') {
            const b = a.getBoundingClientRect();
            // an overflow!=visible box only CLIPS a descendant that crosses its
            // border-box — ucm-main/body (also auto/hidden) do NOT clip a
            // mid-page tooltip that stays inside them (the round-40 idiom).
            const crosses = tr.left < b.left - 0.5 || tr.right > b.right + 0.5 || tr.top < b.top - 0.5 || tr.bottom > b.bottom + 0.5;
            if (crosses) {
              return a.tagName.toLowerCase() + '.' + String(a.className).split(/\s+/).filter(Boolean).slice(0, 3).join('.') + ' (' + ov + ')';
            }
          }
        }
        return null;
      };
      const cx = (tr.left + tr.right) / 2, cy = (tr.top + tr.bottom) / 2;
      const el = document.elementFromPoint(cx, cy);
      return {
        hasTip: true,
        display: getComputedStyle(tip).display,
        w: tr.width, h: tr.height,
        cardOverflow: getComputedStyle(card).overflow,
        clipper: clip(),
        tipTopAboveCardTop: tr.top - cr.top,
        onTop: el === tip || (el && tip.contains(el)),
      };
    });
    if (!gNtip || !gNtip.hasTip)
      console.log('PAGE ERROR: the pencil edit button carries no p-tooltip message (round 58b)');
    else {
      if (gNtip.display !== 'block' || gNtip.w <= 0 || gNtip.h <= 0)
        console.log('PAGE ERROR: the head edit tooltip is not painted on hover (got ' + JSON.stringify(gNtip) + ') (round 58b)');
      if (gNtip.clipper)
        console.log('PAGE ERROR: an ancestor still clips the head edit tooltip (overflow != visible on ' + gNtip.clipper + ') (round 58b)');
      if (gNtip.cardOverflow !== 'visible')
        console.log('PAGE ERROR: the device card must not clip its head tooltip (overflow ' + gNtip.cardOverflow + ', want visible) (round 58b)');
      if (gNtip.tipTopAboveCardTop >= 0)
        console.log('PAGE ERROR: the head tooltip was expected to extend above the card top (top delta ' + gNtip.tipTopAboveCardTop + 'px) — the geometry the clipper broke (round 58b)');
      if (!gNtip.onTop)
        console.log('PAGE ERROR: the head tooltip is covered at its centre (elementFromPoint ' + JSON.stringify(gNtip) + ') (round 58b)');
    }
    // unarm the tooltip (leave the head clean for the shots below)
    await page.mouse.move(5, 5);
    await wait(150);

    // (a) open the eth0 edit form: DHCP by default, the address fields
    //     hidden until the Static switch is on, no SSID field, the name
    //     locked for an existing device.
    await page.click('[data-netcard="eth0"] .ucm-netcard__head button');
    await wait(250);
    const gNa = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'eth0');
      if (!card) return null;
      const fieldOf = (label) => Array.from(card.querySelectorAll('.ucm-netcard__fg label')).find((l) => l.textContent.trim() === label);
      const inpOf = (label) => { const f = fieldOf(label); return f && f.parentElement ? f.parentElement.querySelector('input') : null; };
      const ni = inpOf('Name');
      return {
        isEditing: card.classList.contains('ucm-netcard--editing'),
        // round 59: the editing card KEEPS its own grid column (it no longer
        // spans the row) and the form must not overflow the narrower column
        // (the fields are capped at max-width 26rem + a ~110px label).
        gridW: document.querySelector('#netIfaceGrid').getBoundingClientRect().width,
        cardW: card.getBoundingClientRect().width,
        keepsColumn: (card.getBoundingClientRect().width > document.querySelector('#netIfaceGrid').getBoundingClientRect().width * 0.4) && (card.getBoundingClientRect().width < document.querySelector('#netIfaceGrid').getBoundingClientRect().width * 0.55),
        formOverflow: (() => { const e = card.querySelector('.ucm-netcard__edit'); return e ? (e.scrollWidth > e.clientWidth + 1) : null; })(),
        // round 63: the form's capped inputs must sit at ~HALF the card's
        // content width (the 13rem cap — 26rem left fields looking stretched,
        // even "255.255.255.255/24" filled less than half of them).
        addInputW: (() => { const is = Array.from(card.querySelectorAll('.ucm-netcard__fg .p-form-validation__input')); const i = is.find((x) => x.getBoundingClientRect().width > 0) || is[0]; return i ? i.getBoundingClientRect().width : null; })(),
        // round 64: the DNS chip row must sit ON its caption's line (the
        // block-flow group wrapped it below "DNS servers").
        dnsSideBySide: (() => { const fg = Array.from(card.querySelectorAll('.ucm-netcard__fg')).find((g) => (g.querySelector('.p-form__label') || {}).textContent && g.querySelector('.p-form__label').textContent.trim() === 'DNS servers'); if (!fg) return null; const l = fg.querySelector('.p-form__label').getBoundingClientRect(); const i = fg.querySelector('.ucm-netcard__dnsrow input').getBoundingClientRect(); return Math.abs((l.top + l.height / 2) - (i.top + i.height / 2)); })(),
        dnsCenterDelta: (() => { const fg = Array.from(card.querySelectorAll('.ucm-netcard__fg')).find((g) => (g.querySelector('.p-form__label') || {}).textContent && g.querySelector('.p-form__label').textContent.trim() === 'DNS servers'); if (!fg) return null; const l = fg.querySelector('.p-form__label').getBoundingClientRect(); const i = fg.querySelector('.ucm-netcard__dnsrow input').getBoundingClientRect(); return Math.round(((l.top + l.height / 2) - (i.top + i.height / 2)) * 100) / 100; })(),
        // round 61: the footer buttons must not carry the bundle .p-button
        // margin-bottom phantom, and the space under them must be tight
        // (~20px) — the round-61 trim (phantom zero + the editing card hugging
        // its content instead of stretching to the taller sibling).
        footMb: (() => { const f = card.querySelector('.ucm-netcard__foot--edit'); const b = f ? f.querySelector('button') : null; return b ? getComputedStyle(b).marginBottom : null; })(),
        btnGap: (() => { const f = card.querySelector('.ucm-netcard__foot--edit'); const b = f ? f.querySelector('button') : null; return b ? (card.getBoundingClientRect().bottom - b.getBoundingClientRect().bottom) : null; })(),
        staticSw: card.querySelector('.ucm-netcard__sw .p-switch__input') ? card.querySelector('.ucm-netcard__sw .p-switch__input').checked : null,
        staticHidden: card.querySelector('.ucm-netcard__static') ? card.querySelector('.ucm-netcard__static').hidden : null,
        namePresent: !!ni, nameDisabled: ni ? ni.disabled : null,
        addrPresent: !!inpOf('IPv4 address'), gwPresent: !!inpOf('Gateway'),
        dnsRow: !!card.querySelector('.ucm-netcard__dnsrow input'),
        hasSsid: !!fieldOf('Network'),
        cancel: !!Array.from(card.querySelectorAll('button')).find((b) => b.textContent.trim() === 'Cancel'),
        apply: !!Array.from(card.querySelectorAll('button')).find((b) => b.textContent.trim() === 'Apply'),
        clears: window.__mockCore.network.__clearseeds(),
      };
    });
    const seedClears0 = gNa ? gNa.clears : 0;
    if (!gNa) console.log('PAGE ERROR: the eth0 card did not enter the edit state (round 53)');
    else {
        if (!gNa.isEditing || !gNa.keepsColumn)
            console.log('PAGE ERROR: the editing card should keep its own grid column, not span the row (editing ' + gNa.isEditing + ', cardW ' + gNa.cardW + ', gridW ' + gNa.gridW + ', want ~half) (round 59)');
        if (gNa.formOverflow)
            console.log('PAGE ERROR: the edit form overflows the half-width card (round 59)');
        // band 196-274: 13rem (208px) nominal — below it a stray tighter cap,
        // above it the 26rem-era ~416px input (which would fail the top of the
        // band the moment the cap regresses).
        if (gNa.addInputW != null && (gNa.addInputW < 196 || gNa.addInputW > 274))
            console.log('PAGE ERROR: the edit form inputs are not capped at ~half the card content (got ' + Math.round(gNa.addInputW) + 'px for a ' + Math.round(gNa.cardW) + 'px card, want ~208 = 13rem) (round 63)');
        if (gNa.dnsSideBySide != null && gNa.dnsSideBySide > 6)
            console.log('PAGE ERROR: the DNS chip row wraps below its caption (vertical delta ' + Math.round(gNa.dnsSideBySide) + 'px, want side-by-side) (round 64)');
        if (gNa.dnsCenterDelta != null && Math.abs(gNa.dnsCenterDelta) > 1)
            console.log('PAGE ERROR: the DNS caption is not centred on its input (delta ' + gNa.dnsCenterDelta + 'px — the bundle label phantoms are back) (round 64)');
        if (gNa.footMb !== '0px')
            console.log('PAGE ERROR: the edit footer buttons still carry the bundle margin-bottom phantom (' + gNa.footMb + ', want 0px) (round 61)');
        if (gNa.btnGap != null && (gNa.btnGap > 26 || gNa.btnGap < 14))
            console.log('PAGE ERROR: the space under Cancel/Apply is wrong (got ' + gNa.btnGap + 'px, want ~20 — the round-61 trim) (round 61)');
        if (gNa.staticSw !== false) console.log('PAGE ERROR: eth0 (DHCP) should open with the Static IP switch OFF (round 53)');
        if (gNa.staticHidden !== true) console.log('PAGE ERROR: the address fields must be hidden until the Static switch is on (round 53)');
        if (!gNa.dnsRow) console.log('PAGE ERROR: the DNS chip input is missing from the edit form (round 53)');
        if (gNa.hasSsid) console.log('PAGE ERROR: an ethernet card must not carry a Wi-Fi SSID field (round 53)');
        if (gNa.namePresent)
            console.log('PAGE ERROR: an existing device must NOT carry a Name field in the edit form — it repeats the card head (round 60)');
        if (!gNa.cancel || !gNa.apply) console.log('PAGE ERROR: the edit form is missing Cancel/Apply (round 53)');
    }
    // (b) flip the Static switch (a REAL click) -> the fields are revealed;
    //     type an address + gateway -> Apply -> the mock netplan doc carries
    //     the canonical entry (the apply-through-netplan proof).
    await page.click('[data-netcard="eth0"] .ucm-netcard__sw .p-switch__input');
    await wait(200);
    const gNb0 = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'eth0');
      const sf = card ? card.querySelector('.ucm-netcard__static') : null;
      return { hidden: sf ? sf.hidden : null, addr: sf ? sf.querySelectorAll('input').length : null };
    });
    if (gNb0.hidden !== false || gNb0.addr !== 2)
        console.log('PAGE ERROR: the Static switch must reveal the address + gateway inputs (hidden ' + gNb0.hidden + ', inputs ' + gNb0.addr + ') (round 53)');
    await page.click('[data-netcard="eth0"] .ucm-netcard__static .p-form__group:nth-of-type(1) input');
    await page.type('[data-netcard="eth0"] .ucm-netcard__static .p-form__group:nth-of-type(1) input', '192.168.1.99/24');
    await page.type('[data-netcard="eth0"] .ucm-netcard__static .p-form__group:nth-of-type(2) input', '192.168.1.1');
    const netPutsB = await page.evaluate(() => window.__mockCore.network.__netputs());
    await page.click('[data-netcard="eth0"] button.p-button--brand');
    await wait(900);
    const gNb = await page.evaluate(() => {
      const doc = window.__mockCore.network.__netdoc();
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'eth0');
      const t = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).find((x) => ((x.querySelector('.p-notification__title') || {}).textContent || '') === 'Configuration applied');
      const rows = card ? Array.from(card.querySelectorAll('.ucm-netcard__rows > div')).map((r) => (r.querySelector('dt') || {}).textContent) : null;
      const cfg = card ? Array.from(card.querySelectorAll('.ucm-netcard__rows > div')).find((r) => (r.querySelector('dt') || {}).textContent === 'Configured') : null;
      return {
        addr: doc.network.ethernets && doc.network.ethernets.eth0 && doc.network.ethernets.eth0.addresses || null,
        gw: doc.network.ethernets && doc.network.ethernets.eth0 && doc.network.ethernets.eth0.gateway4 || null,
        dhcp: doc.network.ethernets && doc.network.ethernets.eth0 && doc.network.ethernets.eth0.dhcp4 || null,
        toast: !!t, viewRows: rows, cfg: cfg ? cfg.querySelector('dd').textContent : null,
        clears: window.__mockCore.network.__clearseeds(),
      };
    });
    if (gNb.clears !== seedClears0 + 1)
      console.log('PAGE ERROR: a successful apply must clear the 00 seed exactly once (got delta ' + (gNb.clears - seedClears0) + ') (round 56)');
    if (JSON.stringify(gNb.addr) !== JSON.stringify(['192.168.1.99/24']))
        console.log('PAGE ERROR: the Apply did not write eth0 static into the netplan doc (got ' + JSON.stringify(gNb.addr) + ') (round 53)');
    if (gNb.gw !== '192.168.1.1') console.log('PAGE ERROR: the Apply did not write the gateway4 (got ' + JSON.stringify(gNb.gw) + ') (round 53)');
    if (gNb.dhcp === true) console.log('PAGE ERROR: a static eth0 must not carry dhcp4: true (round 53)');
    if (!gNb.toast) console.log('PAGE ERROR: the successful Apply did not toast "Configuration applied" (round 53)');
    if (JSON.stringify(gNb.viewRows) !== JSON.stringify(['Addresses', 'Gateway', 'DNS', 'Configured']))
        console.log('PAGE ERROR: the eth0 card should be back in its LIVE view state (rows ' + JSON.stringify(gNb.viewRows) + ') (round 53)');
    if (gNb.cfg !== 'Static IP') console.log('PAGE ERROR: eth0 Configured should now read "Static IP" (got ' + JSON.stringify(gNb.cfg) + ') (round 53)');
    await page.screenshot({ path: path.join(SHOTS, '9d-network-eth0-static.png') });

    // (b-esc) round 60 — ESC reverts the netcard edit form (the app-wide
    //      form idiom). An existing device: Esc -> back to its LIVE view,
    //      the netplan doc is unchanged, and NO config PUT was sent. The head
    //      edit pencil must also be DISABLED while the card is editing.
    await page.click('[data-netcard="eth0"] .ucm-netcard__head button');
    await wait(250);
    const gNesc0 = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'eth0');
      const ebtn = card ? card.querySelector('.ucm-netcard__head .p-icon--edit') : null;
      return {
        editing: card ? card.classList.contains('ucm-netcard--editing') : null,
        headEditBtnDisabled: ebtn ? (ebtn.closest('button') || {}).disabled === true : null,
        puts: window.__mockCore.network.__netputs(),
        doc: window.__mockCore.network.__netdoc(),
      };
    });
    if (!gNesc0.headEditBtnDisabled)
        console.log('PAGE ERROR: the head edit pencil must be DISABLED while the card is being edited (round 60)');
    await page.keyboard.press('Escape');
    await wait(300);
    const gNesc1 = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'eth0');
      return {
        editing: card ? card.classList.contains('ucm-netcard--editing') : null,
        puts: window.__mockCore.network.__netputs(),
        staticAddr: (window.__mockCore.network.__netdoc().network.ethernets || {}).eth0 ? ((window.__mockCore.network.__netdoc().network.ethernets.eth0.addresses || []).length) : null,
      };
    });
    if (gNesc1.editing !== false)
        console.log('PAGE ERROR: ESC must revert an existing device to its LIVE view state (still editing: ' + gNesc1.editing + ') (round 60)');
    if (gNesc1.puts !== gNesc0.puts)
        console.log('PAGE ERROR: ESC must NOT send a netplan config PUT (puts ' + gNesc0.puts + ' -> ' + gNesc1.puts + ') (round 60)');
    if (gNesc1.staticAddr !== 1)
        console.log('PAGE ERROR: ESC must leave the applied static value in the netplan doc (eth0 addresses ' + JSON.stringify(gNesc1.staticAddr) + ', want the (b) static value) (round 60)');
    // and for a PENDING (Add) card, Esc removes it from the list entirely.
    await page.click('#netAddDevice');
    await wait(250);
    const gNesc2 = await page.evaluate(() => ({ br: !!document.querySelector('[data-netcard="br1"]') }));
    if (!gNesc2.br) console.log('PAGE ERROR: the "Add" card must spawn a pending br1 before the ESC test (round 60)');
    await page.keyboard.press('Escape');
    await wait(300);
    const gNesc3 = await page.evaluate(() => ({ br: !!document.querySelector('[data-netcard="br1"]'), editing: (window.__mockCore && document.querySelector('[data-netcard="br1"]')) ? document.querySelector('[data-netcard="br1"]').classList.contains('ucm-netcard--editing') : false }));
    if (gNesc3.br)
        console.log('PAGE ERROR: ESC must remove a PENDING (Add) card from the list (br1 still present) (round 60)');

    // (c) re-open: the form is PRE-FILLED from the netplan (the static
    //     switch on, the address filled) -> Cancel leaves the doc as-is.
    await page.click('[data-netcard="eth0"] .ucm-netcard__head button');
    await wait(250);
    const gNc = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'eth0');
      const sf = card ? card.querySelector('.ucm-netcard__static') : null;
      const inps = sf ? Array.from(sf.querySelectorAll('input')).map((i) => i.value) : null;
      return {
        sw: card ? card.querySelector('.ucm-netcard__sw .p-switch__input').checked : null,
        hidden: sf ? sf.hidden : null,
        inps,
      };
    });
    if (gNc.sw !== true || gNc.hidden !== false)
        console.log('PAGE ERROR: a static device must re-open with the Static switch ON and the fields revealed (got ' + JSON.stringify(gNc) + ') (round 53)');
    if (JSON.stringify(gNc.inps) !== JSON.stringify(['192.168.1.99/24', '192.168.1.1']))
        console.log('PAGE ERROR: the netplan values must prefill the form (got ' + JSON.stringify(gNc.inps) + ') (round 53)');
    await page.click('[data-netcard="eth0"] .ucm-netcard__foot--edit button.p-button--base');
    await wait(250);
    const gNc2 = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'eth0');
      return { editing: card ? card.classList.contains('ucm-netcard--editing') : null };
    });
    if (gNc2.editing !== false)
        console.log('PAGE ERROR: Cancel should leave the card in its view state (round 53)');

    // (d) the Wi-Fi form prefills the netplan SSID + password (masked).
    await page.click('[data-netcard="wlp3s0"] .ucm-netcard__head button');
    await wait(250);
    const gNd = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'wlp3s0');
      if (!card) return null;
      const fieldOf = (label) => Array.from(card.querySelectorAll('.ucm-netcard__fg label')).find((l) => l.textContent.trim() === label);
      const inpOf = (label) => { const f = fieldOf(label); return f && f.parentElement ? f.parentElement.querySelector('input') : null; };
      const s = inpOf('Network'), p = inpOf('Wi-Fi password');
      // round 63: the wifi inputs carry the same ~half-card cap.
      const ssidW = s ? s.getBoundingClientRect().width : null;
      // round 64: every visible field input starts at the SAME x (the grid
      // column) with the same caption->input gap — the block-flow group
      // left them ragged and squeezed to their captions.
      const visFgs = Array.from(card.querySelectorAll('.ucm-netcard__fg')).filter((g) => { const i = g.querySelector('.p-form-validation__input'); return i && i.getBoundingClientRect().width > 0; });
      const lefts = visFgs.map((g) => Math.round(g.querySelector('.p-form-validation__input').getBoundingClientRect().left * 10) / 10);
      const leftSpread = lefts.length > 1 ? Math.max.apply(null, lefts) - Math.min.apply(null, lefts) : 0;
      // the GRID geometry itself: computed column sizes + the column gap,
      // and how far each input's left edge is from (label.left + col1 + gap)
      // — a text-edge "gap" would include the label column's trailing space
      // for short captions (the normal laid-out look), so the invariant is
      // the column math, not the ink distance.
      const fgcs = visFgs[0] ? getComputedStyle(visFgs[0]) : null;
      const cols = fgcs ? fgcs.gridTemplateColumns.split(' ').map((x) => parseFloat(x)) : null;
      const colGapPx = fgcs ? parseFloat(fgcs.columnGap) : null;
      const colErrs = visFgs.map((g) => {
        const l = g.querySelector('.p-form__label').getBoundingClientRect();
        const i = g.querySelector('.p-form-validation__input').getBoundingClientRect();
        return Math.abs(i.left - (l.left + cols[0] + colGapPx));
      });
      const maxLabelW = Math.max.apply(null, visFgs.map((g) => g.querySelector('.p-form__label').getBoundingClientRect().width));
      const centerDeltas = visFgs.map((g) => {
        const l = g.querySelector('.p-form__label').getBoundingClientRect();
        const i = g.querySelector('.p-form-validation__input').getBoundingClientRect();
        return Math.round(((l.top + l.height / 2) - (i.top + i.height / 2)) * 100) / 100;
      });
      // round 62: the NON-editing row-mate (br0) must NOT be padded out to
      // the taller wifi edit form's height — cards keep their own height.
      // Measured against br0's content-hugging height (temp align-self:start).
      const b0 = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'br0');
      const br0Stretch = b0 ? (() => { const prev = b0.style.alignSelf; b0.style.alignSelf = 'start'; const nat = b0.getBoundingClientRect().height; b0.style.alignSelf = prev; return b0.getBoundingClientRect().height - nat; })() : null;
      return {
        ssid: s ? s.value : null, pw: p ? p.value : null, pwType: p ? p.type : null,
        hasHidden: !!Array.from(card.querySelectorAll('.p-switch')).find((l) => l.textContent.trim() === 'Hidden network'), hasMembers: !!card.querySelector('.ucm-netcard__members'),
        br0Stretch,
        ssidInpW: ssidW,
        leftSpread,
        col1: cols ? cols[0] : null,
        col2: cols ? cols[1] : null,
        colGapPx,
        colErrs,
        maxLabelW,
        centerDeltas,
      };
    });
    if (!gNd) console.log('PAGE ERROR: the wlp3s0 card did not enter the edit state (round 53)');
    else {
        if (gNd.ssid !== 'HomeNet') console.log('PAGE ERROR: the Wi-Fi SSID must prefill from the netplan (got ' + JSON.stringify(gNd.ssid) + ') (round 53)');
        if (gNd.pw !== 'secret123' || gNd.pwType !== 'password')
            console.log('PAGE ERROR: the Wi-Fi password must prefill masked (got ' + JSON.stringify(gNd.pw) + ' type ' + gNd.pwType + ') (round 53)');
        if (!gNd.hasHidden) console.log('PAGE ERROR: the Wi-Fi form is missing the Hidden-network switch (round 53)');
        if (gNd.hasMembers) console.log('PAGE ERROR: a Wi-Fi card must not carry the bridge member list (round 53)');
        if (gNd.br0Stretch != null && gNd.br0Stretch > 2)
            console.log('PAGE ERROR: the grid stretches the non-editing row-mate (br0) to the edit form\u2019s height (+' + gNd.br0Stretch + 'px) — cards must keep their own height (round 62)');
        if (gNd.ssidInpW != null && (gNd.ssidInpW < 196 || gNd.ssidInpW > 274))
            console.log('PAGE ERROR: the wifi form inputs are not capped at ~half the card content (got ' + Math.round(gNd.ssidInpW) + 'px, want ~208 = 13rem) (round 63)');
        if (gNd.leftSpread > 1)
            console.log('PAGE ERROR: the form inputs are not left-aligned (x spread ' + gNd.leftSpread + 'px — the grid must give every input the same x) (round 64)');
        // the grid: [7rem label column | 13rem input column] with a .75rem
        // gap — the inputs are not squeezed to their captions (round 64).
        if (!(gNd.col1 >= 110 && gNd.col1 <= 114))
            console.log('PAGE ERROR: the form grid label column is not 7rem (got ' + gNd.col1 + 'px — must be a real grid) (round 64)');
        if (!(gNd.col2 >= 206 && gNd.col2 <= 210))
            console.log('PAGE ERROR: the form grid input column is not 13rem (got ' + gNd.col2 + 'px) (round 64)');
        if (!(gNd.colGapPx >= 11 && gNd.colGapPx <= 13))
            console.log('PAGE ERROR: the form grid column-gap is not .75rem (got ' + gNd.colGapPx + 'px) (round 64)');
        for (const err of (gNd.colErrs || []))
            if (err > 1)
                console.log('PAGE ERROR: a form input is not on its grid column (off by ' + err + 'px from label.left + col1 + gap) (round 64)');
        if (gNd.maxLabelW > 111)
            console.log('PAGE ERROR: the longest form label does not fit the fixed 7rem label column (' + Math.round(gNd.maxLabelW) + 'px > 112 — it would wrap) (round 64)');
        for (const cd of (gNd.centerDeltas || []))
            if (Math.abs(cd) > 1)
                console.log('PAGE ERROR: a form caption is not centred on its input (delta ' + cd + 'px — the bundle label phantoms are back) (round 64)');
    }
    await page.click('[data-netcard="wlp3s0"] .ucm-netcard__foot--edit button.p-button--base');
    await wait(250);
    await page.screenshot({ path: path.join(SHOTS, '9e-network-wifi-edit.png') });

    // (e) "Add" -> a pending card (name editable + prefilled, the
    //     member checklist excludes the virtual br0) -> Apply writes it.
    await page.click('#netAddDevice');
    await wait(250);
    const gNe0 = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'br1');
      if (!card) return null;
      const nameFg = Array.from(card.querySelectorAll('.ucm-netcard__fg')).find((f) => f.querySelector('label') && f.querySelector('label').textContent.trim() === 'Name');
      const nameInp = nameFg ? nameFg.querySelector('input') : null;
      const mem = card ? card.querySelector('.ucm-netcard__members') : null;
      return {
        editing: card.classList.contains('ucm-netcard--editing'),
        nameVal: nameInp ? nameInp.value : null, nameDisabled: nameInp ? nameInp.disabled : null,
        members: mem ? Array.from(mem.querySelectorAll('.ucm-netcard__member .ucm-mono')).map((x) => x.textContent.trim()) : null,
        hasBridge: !!document.querySelector('[data-netcard="br0"]'),
      };
    });
    if (!gNe0) console.log('PAGE ERROR: "Add" did not spawn the pending br1 card (round 53)');
    else {
        if (!gNe0.editing) console.log('PAGE ERROR: the new bridge card should open in the edit state (round 53)');
        if (gNe0.nameVal !== 'br1' || gNe0.nameDisabled !== false)
            console.log('PAGE ERROR: the pending bridge name must be editable and prefilled "br1" (got ' + JSON.stringify(gNe0) + ') (round 53)');
        if (JSON.stringify(gNe0.members) !== JSON.stringify(['eth0', 'enp3s0', 'wlp3s0']))
            console.log('PAGE ERROR: the member checklist should list the physical devices only, NO br0 (got ' + JSON.stringify(gNe0.members) + ') (round 53)');
    }
    await page.click('[data-netcard="br1"] .ucm-netcard__member .p-switch__input');
    await wait(150);
    await page.click('[data-netcard="br1"] .ucm-netcard__dnsrow input');
    await page.type('[data-netcard="br1"] .ucm-netcard__dnsrow input', '2.2.2.2');
    await page.keyboard.press('Enter');
    await wait(200);
    const gNe1 = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'br1');
      const chip = card ? card.querySelector('.ucm-netcard__dnschip') : null;
      return { chip: chip ? chip.querySelector('span').textContent.trim() : null };
    });
    if (gNe1.chip !== '2.2.2.2') console.log('PAGE ERROR: the DNS token must chip (Enter) into the row (got ' + JSON.stringify(gNe1.chip) + ') (round 53)');
    await page.click('[data-netcard="br1"] button.p-button--brand');
    await wait(900);
    const gNe = await page.evaluate(() => {
      const doc = window.__mockCore.network.__netdoc();
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'br1');
      const t = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).find((x) => ((x.querySelector('.p-notification__title') || {}).textContent || '') === 'Configuration applied');
      const mem = card ? card.querySelector('.ucm-netcard__rows dd') : null;
      return {
        b: doc.network.bridges && doc.network.bridges.br1 || null,
        toast: !!t,
        cardGone: !card,
        clears: window.__mockCore.network.__clearseeds(),
      };
    });
    if (!gNe.b) console.log('PAGE ERROR: the bridge Apply did not write bridges.br1 (round 53)');
    else {
        if (JSON.stringify(gNe.b.interfaces) !== JSON.stringify(['eth0']))
            console.log('PAGE ERROR: the written bridge must carry the checked members (got ' + JSON.stringify(gNe.b.interfaces) + ') (round 53)');
        if (JSON.stringify(gNe.b.dns && gNe.b.dns.nameservers && gNe.b.dns.nameservers.addresses) !== JSON.stringify(['2.2.2.2']))
            console.log('PAGE ERROR: the written bridge must carry the DNS servers (got ' + JSON.stringify(gNe.b.dns) + ') (round 53)');
    }
    if (!gNe.toast) console.log('PAGE ERROR: the bridge Apply did not toast "Configuration applied" (round 53)');
    if (gNe.clears !== seedClears0 + 2)
      console.log('PAGE ERROR: the bridge apply (a 2nd successful edit) must clear the seed again (got ' + gNe.clears + ', want ' + (seedClears0 + 2) + ') (round 56)');
    await page.screenshot({ path: path.join(SHOTS, '9f-network-bridge.png') });

    // (e2) round 63 — the "+ Add" button BLOCKS while an add (pending) card
    //      is open: extra clicks must not pile up unconfigured device
    //      entries. The button itself is disabled in that state (the house
    //      greyed control), and a programmatic click is a no-op too.
    await page.click('#netAddDevice');
    await wait(250);
    const gNe2a = await page.evaluate(() => {
      const btn = document.querySelector('#netAddDevice');
      return {
        btnDisabled: btn ? btn.disabled : null,
        btnOpacity: btn ? getComputedStyle(btn).opacity : null,
        pendingNames: Array.from(document.querySelectorAll('[data-netcard]')).filter((c) => c.querySelector('.ucm-netcard__edit input[type="text"][placeholder*="e.g. br0"]')).map((c) => c.dataset.netcard),
      };
    });
    if (gNe2a.btnDisabled !== true)
        console.log('PAGE ERROR: the "+ Add" button must be DISABLED while a pending add card is open (got ' + JSON.stringify(gNe2a.btnDisabled) + ') (round 63)');
    if (!/^0\.[3-4]/.test(String(gNe2a.btnOpacity)))
        console.log('PAGE ERROR: the disabled "+ Add" button must read the house greyed opacity (~0.33, got ' + gNe2a.btnOpacity + ') (round 63)');
    if (JSON.stringify(gNe2a.pendingNames) !== JSON.stringify(['br2']))
        console.log('PAGE ERROR: the first Add must open exactly one pending card br2 (got ' + JSON.stringify(gNe2a.pendingNames) + ') (round 63)');
    // extra clicks: the REAL click is absorbed by the disabled attribute
    // (the UX layer), and a programmatic click that BYPASSES the attribute
    // (un-disable first) must still be a no-op — the netAddBridge guard is
    // the real mechanism, so this proves it independently of the attribute.
    await page.click('#netAddDevice');
    await page.evaluate(() => { const b = document.querySelector('#netAddDevice'); if (b) { b.disabled = false; b.click(); } });
    await wait(350);
    const gNe2b = await page.evaluate(() => ({
      pendingNames: Array.from(document.querySelectorAll('[data-netcard]')).filter((c) => c.querySelector('.ucm-netcard__edit input[type="text"][placeholder*="e.g. br0"]')).map((c) => c.dataset.netcard),
      cards: Array.from(document.querySelectorAll('[data-netcard]')).map((c) => c.dataset.netcard),
    }));
    if (JSON.stringify(gNe2b.pendingNames) !== JSON.stringify(['br2']))
        console.log('PAGE ERROR: repeated "+ Add" clicks must NOT spawn more pending cards (got ' + JSON.stringify(gNe2b.pendingNames) + ') (round 63)');
    if (JSON.stringify(gNe2b.cards) !== JSON.stringify(['eth0', 'enp3s0', 'wlp3s0', 'br0', 'br1', 'br2']))
        console.log('PAGE ERROR: the card list must stay at the real devices + the (e) br1 + the single pending br2 (got ' + JSON.stringify(gNe2b.cards) + ') (round 63)');
    // finishing the add form (Cancel) re-ENABLES the button — and the very
    // next Add then works again (the block is per-pending-card, not sticky).
    await page.click('[data-netcard="br2"] .ucm-netcard__foot--edit button.p-button--base');
    await wait(250);
    const gNe2c = await page.evaluate(() => {
      const btn = document.querySelector('#netAddDevice');
      return {
        br2Gone: !document.querySelector('[data-netcard="br2"]'),
        btnDisabled: btn ? btn.disabled : null,
      };
    });
    if (!gNe2c.br2Gone) console.log('PAGE ERROR: cancelling the (e2) pending bridge must drop its card (round 63)');
    if (gNe2c.btnDisabled !== false)
        console.log('PAGE ERROR: the "+ Add" button must be ENABLED again once the pending card is cancelled (got ' + JSON.stringify(gNe2c.btnDisabled) + ') (round 63)');
    await page.click('#netAddDevice');
    await wait(250);
    const gNe2d = await page.evaluate(() => ({
      br2: !!document.querySelector('[data-netcard="br2"]'),
      editing: (() => { const c = document.querySelector('[data-netcard="br2"]'); return c ? c.classList.contains('ucm-netcard--editing') : null; })(),
    }));
    if (!gNe2d.br2 || !gNe2d.editing)
        console.log('PAGE ERROR: an Add immediately after cancelling must spawn the next pending card (br2, got ' + JSON.stringify(gNe2d) + ') (round 63)');
    // leave NO pending card behind: cancel br2 too (the (g) drive then spawns
    // br3 — the mock names sequentially and skips names already seen in the
    // session, incl. the (e2) br2).
    await page.click('[data-netcard="br2"] .ucm-netcard__foot--edit button.p-button--base');
    await wait(250);
    const gNe2e = await page.evaluate(() => ({
      br2Gone: !document.querySelector('[data-netcard="br2"]'),
      cards: Array.from(document.querySelectorAll('[data-netcard]')).map((c) => c.dataset.netcard),
      addEnabled: (() => { const b = document.querySelector('#netAddDevice'); return b ? b.disabled === false : null; })(),
    }));
    if (!gNe2e.br2Gone) console.log('PAGE ERROR: cancelling the (e2) br2 must drop its card (round 63)');
    if (JSON.stringify(gNe2e.cards) !== JSON.stringify(['eth0', 'enp3s0', 'wlp3s0', 'br0', 'br1']))
        console.log('PAGE ERROR: after (e2) the list must be back to the real devices + the (e) br1 (got ' + JSON.stringify(gNe2e.cards) + ') (round 63)');
    if (gNe2e.addEnabled !== true)
        console.log('PAGE ERROR: the "+ Add" button must be enabled at the end of (e2) (got ' + JSON.stringify(gNe2e.addEnabled) + ') (round 63)');

    // (f) the UI validation rejects BEFORE the IPC: a bad address shows the
    //     "/prefix" toast and sends nothing (the puts delta proves it). The
    //     card re-opens in STATIC mode (the (b) apply) — switch on, fields
    //     visible, the (b) values prefilled — so no switch click is needed.
    await page.click('[data-netcard="eth0"] .ucm-netcard__head button');
    await wait(250);
    const gNf0 = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'eth0');
      const sw = card ? card.querySelector('.ucm-netcard__sw .p-switch__input') : null;
      const sf = card ? card.querySelector('.ucm-netcard__static') : null;
      return { sw: sw ? sw.checked : null, hidden: sf ? sf.hidden : null };
    });
    if (gNf0.sw !== true || gNf0.hidden !== false)
      console.log('PAGE ERROR: (f) preflight — the card must re-open in static mode (sw ' + gNf0.sw + ', hidden ' + gNf0.hidden + ') (round 53)');
    await page.click('[data-netcard=\"eth0\"] .ucm-netcard__static .p-form__group:nth-of-type(1) input', { clickCount: 3 }); // select the prefilled value
    await page.type('[data-netcard="eth0"] .ucm-netcard__static .p-form__group:nth-of-type(1) input', '999.1.1.1/24');
    const netPutsF = await page.evaluate(() => window.__mockCore.network.__netputs());
    await page.click('[data-netcard="eth0"] button.p-button--brand');
    await wait(400);
    let gNf = await page.evaluate(() => {
      const t = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).find((x) => ((x.querySelector('.p-notification__title') || {}).textContent || '') === 'Operation failed');
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'eth0');
      return {
        msg: t ? (t.querySelector('.p-notification__message') || {}).textContent || null : null,
        editing: card ? card.classList.contains('ucm-netcard--editing') : null,
        puts: window.__mockCore.network.__netputs(),
        clears: window.__mockCore.network.__clearseeds(),
      };
    });
    if (gNf.clears !== seedClears0 + 2)
      console.log('PAGE ERROR: a UI-rejected apply (before the IPC) must NOT clear the seed (got ' + gNf.clears + ', want ' + (seedClears0 + 2) + ') (round 56)');
    if (!gNf.msg || !/prefix/.test(gNf.msg))
        console.log('PAGE ERROR: the bad address must toast the "/prefix" hint BEFORE the IPC (got ' + JSON.stringify(gNf.msg) + ') (round 53)');
    if (gNf.puts !== netPutsF) console.log('PAGE ERROR: a UI-rejected apply must send NO netplan PUT (delta ' + (gNf.puts - netPutsF) + ') (round 53)');
    if (gNf.editing !== true) console.log('PAGE ERROR: the card should stay open after a rejected apply (round 53)');
    // a good octet count but an impossible octet value (999) — the STRICT
    // regex must reject it too (a loose \d{1,3} would let it through)
    await page.click('[data-netcard="eth0"] .ucm-netcard__static .p-form__group:nth-of-type(1) input', { clickCount: 3 });
    await page.type('[data-netcard="eth0"] .ucm-netcard__static .p-form__group:nth-of-type(1) input', '10.0.999.5/24');
    await page.click('[data-netcard="eth0"] button.p-button--brand');
    await wait(400);
    gNf = await page.evaluate(() => {
      const t = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).find((x) => ((x.querySelector('.p-notification__title') || {}).textContent || '') === 'Operation failed');
      return { msg: t ? (t.querySelector('.p-notification__message') || {}).textContent || null : null, puts: window.__mockCore.network.__netputs() };
    });
    if (!gNf.msg || !/prefix/.test(gNf.msg))
        console.log('PAGE ERROR: an out-of-range octet (999) must be rejected by the UI regex (got ' + JSON.stringify(gNf.msg) + ') (round 53)');
    if (gNf.puts !== netPutsF) console.log('PAGE ERROR: the out-of-range octet must send NO netplan PUT (round 53)');
    // and a bad GATEWAY is rejected the same way. The renderer validates the
    // address BEFORE the gateway, so restore a VALID address first, then
    // poison the gateway (the 999 value from the sub-test above is still
    // in the field).
    await page.click('[data-netcard="eth0"] .ucm-netcard__static .p-form__group:nth-of-type(1) input', { clickCount: 3 });
    await page.type('[data-netcard="eth0"] .ucm-netcard__static .p-form__group:nth-of-type(1) input', '10.0.0.99/24');
    await page.click('[data-netcard="eth0"] .ucm-netcard__static .p-form__group:nth-of-type(2) input', { clickCount: 3 });
    await page.type('[data-netcard="eth0"] .ucm-netcard__static .p-form__group:nth-of-type(2) input', 'not-an-ip');
    await page.click('[data-netcard="eth0"] button.p-button--brand');
    await wait(400);
    gNf = await page.evaluate(() => {
      const t = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).find((x) => ((x.querySelector('.p-notification__title') || {}).textContent || '') === 'Operation failed');
      return { msg: t ? (t.querySelector('.p-notification__message') || {}).textContent || null : null };
    });
    if (!gNf.msg || !/IPv4/.test(gNf.msg))
        console.log('PAGE ERROR: a bad gateway must toast the IPv4 hint (got ' + JSON.stringify(gNf.msg) + ') (round 53)');
    // leave the eth0 card in its (valid) static view state for the shots
    await page.keyboard.press('Escape');
    await wait(250);

    // (g) pending cancel: "Add" -> Cancel -> the pending card is gone.
    //     After (e) br1 persists in the doc, so this add uniquely names
    //     br2 (netUniqueBridgeName skips br0 + br1 — the round-63 (e2) br2
    //     was cancelled, which freed the name again).
    const gNgpre = await page.evaluate(() => { const b = document.querySelector('#netAddDevice'); return b ? b.disabled === false : null; }); // round 63: enabled BEFORE the click (it disables while the pending card is open)
    if (gNgpre !== true) console.log('PAGE ERROR: the "+ Add" button must be enabled again before a new add can work (got ' + JSON.stringify(gNgpre) + ') (round 63)');
    await page.click('#netAddDevice');
    await wait(250);
    const gNg0 = await page.evaluate(() => ({
      br2: !!document.querySelector('[data-netcard="br2"]'),
      br2Editing: (() => { const c = document.querySelector('[data-netcard="br2"]'); return c ? c.classList.contains('ucm-netcard--editing') : null; })(),
    }));
    if (!gNg0.br2 || !gNg0.br2Editing) console.log('PAGE ERROR: the second "Add" should spawn a pending br2 (got ' + JSON.stringify(gNg0) + ') (round 53)');
    await page.click('[data-netcard="br2"] .ucm-netcard__foot--edit button.p-button--base');
    await wait(250);
    const gNg = await page.evaluate(() => ({
      br2: !!document.querySelector('[data-netcard="br2"]'),
      cards: Array.from(document.querySelectorAll('[data-netcard]')).map((c) => c.dataset.netcard),
    }));
    if (gNg.br2) console.log('PAGE ERROR: cancelling a pending bridge must drop the card (round 53)');
    if (JSON.stringify(gNg.cards) !== JSON.stringify(['eth0', 'enp3s0', 'wlp3s0', 'br0', 'br1']))
        console.log('PAGE ERROR: after the pending cancel the card list must keep the four real devices + br1 from (e) (got ' + JSON.stringify(gNg.cards) + ') (round 53)');

    // (h) round 54 — the CATCH-ALL case on a fresh Core box: the netplan doc
    //     is the default boilerplate (catch-alls only, no named device).
    //     Model it, re-enter the view so the cards read the new doc, and
    //     prove: (1) enp3s0's card reads "configured" via the catch-all,
    //     (2) its FIRST edit replaces the COMPLETE boilerplate,
    //     (3) a SUBSEQUENT edit is additive (sibling entries survive).
    await page.evaluate(() => window.__mockCore.network.__setNetplan({ network: { version: 2, ethernets: { 'all-en': { dhcp4: true, match: { name: 'en*' } }, 'all-eth': { dhcp4: true, match: { name: 'eth*' } } } } }));
    await page.click('.ucm-side a[data-view="dashboard"]');
    await wait(400);
    await page.click('.ucm-side a[data-view="network"]');
    await wait(700);
    const gNh0 = await page.evaluate(() => {
      const cards = Array.from(document.querySelectorAll('[data-netcard]'));
      const by = (n) => cards.find((c) => c.dataset.netcard === n);
      const cEnp = by('enp3s0');
      const cfg = cEnp ? Array.from(cEnp.querySelectorAll('.ucm-netcard__rows > div')).find((r) => (r.querySelector('dt') || {}).textContent === 'Configured') : null;
      return {
        names: cards.map((c) => c.dataset.netcard),
        noBoilerplateCards: !by('all-en') && !by('all-eth'),
        enp3Cfg: cfg ? cfg.querySelector('dd').textContent : null,
      };
    });
    if (JSON.stringify(gNh0.names) !== JSON.stringify(['eth0', 'enp3s0', 'wlp3s0', 'br0', 'br1']))
        console.log('PAGE ERROR: (h) the card list is the kernel truth even on a boilerplate doc (got ' + JSON.stringify(gNh0.names) + ') (round 54)');
    if (!gNh0.noBoilerplateCards)
        console.log('PAGE ERROR: (h) the catch-all boilerplate entries (all-en/all-eth) must not create cards (round 54)');
    if (gNh0.enp3Cfg !== 'Automatic (DHCP)')
        console.log('PAGE ERROR: (h) enp3s0 is covered by the all-en catch-all and must read "Automatic (DHCP)" (got ' + JSON.stringify(gNh0.enp3Cfg) + ') (round 54)');
    // first edit: Static ON + addr + gw -> Apply replaces the WHOLE doc.
    await page.click('[data-netcard="enp3s0"] .ucm-netcard__head button');
    await wait(250);
    const gNh1 = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'enp3s0');
      if (!card) return null;
      const sw = card.querySelector('.ucm-netcard__sw .p-switch__input');
      const sf = card.querySelector('.ucm-netcard__static');
      return { editing: card.classList.contains('ucm-netcard--editing'), sw: sw ? sw.checked : null, hidden: sf ? sf.hidden : null };
    });
    if (!gNh1) console.log('PAGE ERROR: (h) the enp3s0 card did not enter the edit state (round 54)');
    else if (!gNh1.editing || gNh1.sw !== false || gNh1.hidden !== true)
        console.log('PAGE ERROR: (h) a catch-all DHCP device must open with Static OFF + hidden fields (got ' + JSON.stringify(gNh1) + ') (round 54)');
    await page.click('[data-netcard="enp3s0"] .ucm-netcard__sw .p-switch__input');
    await wait(200);
    await page.click('[data-netcard="enp3s0"] .ucm-netcard__static .p-form__group:nth-of-type(1) input');
    await page.type('[data-netcard="enp3s0"] .ucm-netcard__static .p-form__group:nth-of-type(1) input', '172.16.5.20/24');
    await page.type('[data-netcard="enp3s0"] .ucm-netcard__static .p-form__group:nth-of-type(2) input', '172.16.5.1');
    await page.click('[data-netcard="enp3s0"] button.p-button--brand');
    await wait(900);
    const gNh2 = await page.evaluate(() => {
      const doc = window.__mockCore.network.__netdoc();
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'enp3s0');
      const cfg = card ? Array.from(card.querySelectorAll('.ucm-netcard__rows > div')).find((r) => (r.querySelector('dt') || {}).textContent === 'Configured') : null;
      return { doc, cfg: cfg ? cfg.querySelector('dd').textContent : null };
    });
    if (JSON.stringify(gNh2.doc) !== JSON.stringify({ network: { version: 2, ethernets: { enp3s0: { addresses: ['172.16.5.20/24'], gateway4: '172.16.5.1' } } } }))
        console.log('PAGE ERROR: (h) the FIRST edit must REPLACE the complete boilerplate doc (got ' + JSON.stringify(gNh2.doc) + ') (round 54)');
    if (gNh2.cfg !== 'Static IP')
        console.log('PAGE ERROR: (h) after the first edit enp3s0 Configured should read "Static IP" (got ' + JSON.stringify(gNh2.cfg) + ') (round 54)');
    await page.screenshot({ path: path.join(SHOTS, '9g-network-catchall-first-edit.png') });
    // second edit: the doc now carries named entries -> ADDITIVE. Model the
    // post-wipe doc + a second named device (eth0), re-enter, flip enp3s0
    // back to DHCP -> Apply must keep eth0's entry.
    await page.evaluate(() => window.__mockCore.network.__setNetplan({ network: { version: 2, ethernets: { eth0: { dhcp4: true }, enp3s0: { addresses: ['172.16.5.20/24'], gateway4: '172.16.5.1' } } } }));
    await page.click('.ucm-side a[data-view="dashboard"]');
    await wait(400);
    await page.click('.ucm-side a[data-view="network"]');
    await wait(700);
    await page.click('[data-netcard="enp3s0"] .ucm-netcard__head button');
    await wait(250);
    const gNh3 = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'enp3s0');
      if (!card) return null;
      const sw = card.querySelector('.ucm-netcard__sw .p-switch__input');
      const sf = card.querySelector('.ucm-netcard__static');
      return { sw: sw ? sw.checked : null, addr: sf ? (sf.querySelectorAll('input')[0] || {}).value : null };
    });
    if (!gNh3) console.log('PAGE ERROR: (h) the enp3s0 card did not re-open (round 54)');
    else if (gNh3.sw !== true || gNh3.addr !== '172.16.5.20/24')
        console.log('PAGE ERROR: (h) the re-opened form must prefill the first edit\\u2019s static values (got ' + JSON.stringify(gNh3) + ') (round 54)');
    await page.click('[data-netcard="enp3s0"] .ucm-netcard__sw .p-switch__input');
    await wait(200);
    await page.click('[data-netcard="enp3s0"] button.p-button--brand');
    await wait(900);
    const gNh4 = await page.evaluate(() => {
      const doc = window.__mockCore.network.__netdoc();
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'enp3s0');
      const cfg = card ? Array.from(card.querySelectorAll('.ucm-netcard__rows > div')).find((r) => (r.querySelector('dt') || {}).textContent === 'Configured') : null;
      return { eth: (doc.network && doc.network.ethernets) || null, cfg: cfg ? cfg.querySelector('dd').textContent : null };
    });
    if (JSON.stringify(gNh4.eth) !== JSON.stringify({ eth0: { dhcp4: true }, enp3s0: { dhcp4: true } }))
        console.log('PAGE ERROR: (h) the SECOND edit must be additive — eth0\\u2019s entry survives and enp3s0 becomes plain DHCP (got ' + JSON.stringify(gNh4.eth) + ') (round 54)');
    if (gNh4.cfg !== 'Automatic (DHCP)')
        console.log('PAGE ERROR: (h) after the second edit enp3s0 Configured should read "Automatic (DHCP)" (got ' + JSON.stringify(gNh4.cfg) + ') (round 54)');

    // (h2) round 55 — the USER'S VM shape: the seed catch-alls sit ALONGSIDE
    //      a named entry (the NIC is named in the doc + the catch-alls still
    //      cover every other en*/eth* NIC). Editing the named device must
    //      keep/update the entry AND strip the catch-all boilerplate — the
    //      round-54 pure-boilerplate detection missed exactly this doc, and
    //      leaving the seed behind would silently DHCP-configure NICs the
    //      user never touched.
    await page.evaluate(() => window.__mockCore.network.__setNetplan({ network: { version: 2, ethernets: { 'all-en': { dhcp4: true, match: { name: 'en*' } }, 'all-eth': { dhcp4: true, match: { name: 'eth*' } }, enp3s0: { addresses: ['10.0.2.15/24'], gateway4: '10.0.2.2' } } } }));
    await page.click('.ucm-side a[data-view="dashboard"]');
    await wait(400);
    await page.click('.ucm-side a[data-view="network"]');
    await wait(700);
    const gNh5 = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'enp3s0');
      if (!card) return null;
      const cfg = Array.from(card.querySelectorAll('.ucm-netcard__rows > div')).find((r) => (r.querySelector('dt') || {}).textContent === 'Configured');
      return { cfg: cfg ? cfg.querySelector('dd').textContent : null };
    });
    if (!gNh5) console.log('PAGE ERROR: (h2) no enp3s0 card (round 55)');
    else if (gNh5.cfg !== 'Static IP')
        console.log('PAGE ERROR: (h2) a NAMED entry must show its own values ("Static IP") — the catch-all must not shadow it (got ' + JSON.stringify(gNh5.cfg) + ') (round 55)');
    await page.click('[data-netcard="enp3s0"] .ucm-netcard__head button');
    await wait(250);
    const gNh6 = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'enp3s0');
      if (!card) return null;
      const sf = card.querySelector('.ucm-netcard__static');
      return { sw: card.querySelector('.ucm-netcard__sw .p-switch__input') ? card.querySelector('.ucm-netcard__sw .p-switch__input').checked : null, addr: sf ? (sf.querySelectorAll('input')[0] || {}).value : null };
    });
    if (!gNh6) console.log('PAGE ERROR: (h2) the enp3s0 card did not enter the edit state (round 55)');
    else if (gNh6.sw !== true || gNh6.addr !== '10.0.2.15/24')
        console.log('PAGE ERROR: (h2) the named entry must prefill the form (got ' + JSON.stringify(gNh6) + ') (round 55)');
    await page.click('[data-netcard="enp3s0"] button.p-button--brand');
    await wait(900);
    const gNh7 = await page.evaluate(() => ({ doc: window.__mockCore.network.__netdoc() }));
    if (JSON.stringify(gNh7.doc) !== JSON.stringify({ network: { version: 2, ethernets: { enp3s0: { addresses: ['10.0.2.15/24'], gateway4: '10.0.2.2' } } } }))
        console.log('PAGE ERROR: (h2) editing a named device must STRIP the catch-all boilerplate and keep the named entry (got ' + JSON.stringify(gNh7.doc) + ') (round 55)');
    await page.screenshot({ path: path.join(SHOTS, '9h-network-boilerplate-stripped.png') });

    // (i) round 57 - netplan DNS is DEVICE-BOUND (netplan has no
    // system-wide DNS): with NO data anywhere the card reads the dash;
    // once the user sets a nameserver on a device, the netplan entry
    // wins over the live/global fallback.
    const r57seed = await page.evaluate(() => window.__mockCore.network.__resolvlines());
    await page.evaluate(() => { window.__mockCore.network.__setResolvLines([]); });
    await page.click('.ucm-side a[data-view="dashboard"]');
    await wait(300);
    await page.click('.ucm-side a[data-view="network"]');
    await wait(500);
    const gNi0 = await netCardOf('enp3s0');
    if (!gNi0) console.log('PAGE ERROR: (i) no enp3s0 card after the resolver-file reset (round 57)');
    else if (netRow(gNi0, 'DNS') !== '\u2014')
        console.log('PAGE ERROR: (i) with no per-link AND no global resolver data the card must read the dash (got ' + JSON.stringify(netRow(gNi0, 'DNS')) + ') (round 57)');
    await page.click('[data-netcard="enp3s0"] .ucm-netcard__head button');
    await wait(250);
    const gNi1 = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'enp3s0');
      if (!card) return null;
      const sw = card.querySelector('.ucm-netcard__sw .p-switch__input');
      const chips = card ? Array.from(card.querySelectorAll('.ucm-netcard__dnschip')).map((x) => x.textContent.trim()) : null;
      return { sw: sw ? sw.checked : null, chips: chips };
    });
    if (!gNi1) console.log('PAGE ERROR: (i) no enp3s0 edit state (round 57)');
    else if (gNi1.sw !== true)
        console.log('PAGE ERROR: (i) the edit must prefill static from the named entry (got ' + JSON.stringify(gNi1) + ') (round 57)');
    if (JSON.stringify(gNi1.chips) !== JSON.stringify([]))
        console.log('PAGE ERROR: (i) the DNS chip row must prefill from NETPLAN only - never the live/global fallback (got ' + JSON.stringify(gNi1.chips) + ') (round 57)');
    await page.click('[data-netcard="enp3s0"] .ucm-netcard__dnsrow input');
    await page.type('[data-netcard="enp3s0"] .ucm-netcard__dnsrow input', '198.51.100.7');
    await page.keyboard.press('Enter');
    await wait(250);
    const gNi2 = await page.evaluate(() => {
      const card = Array.from(document.querySelectorAll('[data-netcard]')).find((c) => c.dataset.netcard === 'enp3s0');
      return card ? Array.from(card.querySelectorAll('.ucm-netcard__dnschip')).map((x) => x.textContent.trim()) : null;
    });
    if (JSON.stringify(gNi2) !== JSON.stringify(['198.51.100.7']))
        console.log('PAGE ERROR: (i) the typed DNS must chip (got ' + JSON.stringify(gNi2) + ') (round 57)');
    await page.click('[data-netcard="enp3s0"] button.p-button--brand');
    await wait(900);
    const gNi3 = await page.evaluate(() => ({ doc: window.__mockCore.network.__netdoc() }));
    if (JSON.stringify(gNi3.doc) !== JSON.stringify({ network: { version: 2, ethernets: { enp3s0: { addresses: ['10.0.2.15/24'], gateway4: '10.0.2.2', dns: { nameservers: { addresses: ['198.51.100.7'] } } } } } }))
        console.log('PAGE ERROR: (i) the edit must write the device-bound DNS into the netplan doc (got ' + JSON.stringify(gNi3.doc) + ') (round 57)');
    const gNi4 = await netCardOf('enp3s0');
    if (!gNi4) console.log('PAGE ERROR: (i) no enp3s0 card after apply (round 57)');
    else {
        if (netRow(gNi4, 'DNS') !== '198.51.100.7')
            console.log('PAGE ERROR: (i) the NETPLAN dns.nameservers entry must win over the live/global fallback (got ' + JSON.stringify(netRow(gNi4, 'DNS')) + ', want "198.51.100.7") (round 57)');
        if (netRow(gNi4, 'Configured') !== 'Static IP')
            console.log('PAGE ERROR: (i) the card must read "Static IP" after the edit (got ' + JSON.stringify(netRow(gNi4, 'Configured')) + ') (round 57)');
    }
    await page.screenshot({ path: path.join(SHOTS, '9i-network-dns-precedence.png') });
    // restore: the resolver file back; the device keeps its netplan DNS
    // (it was never sourced from the global file), and eth0 keeps its
    // per-link list.
    await page.evaluate((f) => { window.__mockCore.network.__setResolvLines(f); }, r57seed);
    await page.click('.ucm-side a[data-view="dashboard"]');
    await wait(300);
    await page.click('.ucm-side a[data-view="network"]');
    await wait(500);
    const gNi5 = await netCardOf('enp3s0');
    if (gNi5 && netRow(gNi5, 'DNS') !== '198.51.100.7')
        console.log('PAGE ERROR: (i) restore: enp3s0 must keep its device-bound netplan DNS (got ' + JSON.stringify(netRow(gNi5, 'DNS')) + ') (round 57)');
    const gNi6 = await netCardOf('eth0');
    if (gNi6 && netRow(gNi6, 'DNS') !== '192.168.1.1')
        console.log('PAGE ERROR: (i) restore: eth0 must keep its per-link resolver (got ' + JSON.stringify(netRow(gNi6, 'DNS')) + ') (round 57)');

    // (j) round NET-POLL — the Network page LIVE-REFRESHES. The device cards
    //     show live kernel state, so a change (cable unplug, Wi-Fi connect,
    //     DHCP renewal) must appear WITHOUT a page switch. The poll runs on a
    //     10 s cadence while the network view is visible AND authenticated, and
    //     is SKIPPED while a device's edit form is open (so a re-render cannot
    //     wipe the form mid-typing). Proven behaviorally via the mock's
    //     devices() call counter: on the network view the counter advances over
    //     one poll window; with an edit form open it does NOT.
    await page.evaluate(() => window.__mockCore.network.__resetdevicecalls());
    await wait(11000); // > one 10 s poll tick
    const gNp1 = await page.evaluate(() => window.__mockCore.network.__devicecalls());
    if (!(gNp1 >= 1)) console.log('PAGE ERROR: the Network page did not live-refresh — devices() was not re-read over one poll window (calls=' + gNp1 + ') (round NET-POLL)');
    // open the eth0 edit form -> the poll must SKIP (state.netEditing set)
    await page.click('[data-netcard="eth0"] .ucm-netcard__head button');
    await wait(250);
    await page.evaluate(() => window.__mockCore.network.__resetdevicecalls());
    await wait(11000); // > one poll window, WITH the edit form open
    const gNp2 = await page.evaluate(() => window.__mockCore.network.__devicecalls());
    if (gNp2 !== 0) console.log('PAGE ERROR: the Network page refreshed WHILE an edit form was open (devices() re-read ' + gNp2 + 'x) — the edit-guard must pause the refresh (round NET-POLL)');
    // close the edit (ESC) so the following sections start clean
    await page.keyboard.press('Escape');
    await wait(250);

    // ---- 4. snaps view (search works WITHOUT a store login) ----
    await page.click('.ucm-side a[data-view="snaps"]');
    await wait(700);
    // round FS: the store search is now FULL-TEXT (mode 'q' = the snapd
    // /v2/find?q=... the `snap find` CLI sends) — it matches summaries, not
    // just known names. 'broker' is NOT a snap name, but both mosquitto and
    // mosquitto-tools carry it in their summary -> both rows appear. (Before
    // this round the search resolved names only and would have returned
    // nothing for 'broker'.)
    await page.type('#snapSearchName', 'broker');
    await page.keyboard.press('Enter'); // search field is search-only (Enter must NOT install)
    await wait(700);
    const ftRows = await page.evaluate(() => Array.from(document.querySelectorAll('#snapSearchBody tr'))
        .map((r) => r.cells && r.cells[0] ? r.cells[0].textContent.trim() : null).filter(Boolean));
    if (!ftRows.includes('mosquitto'))
        console.log('PAGE ERROR: full-text search for "broker" must return mosquitto (a summary match; no snap is named "broker") (got ' + JSON.stringify(ftRows) + ') (round FS)');
    if (!ftRows.includes('mosquitto-tools'))
        console.log('PAGE ERROR: full-text search for "broker" must also return mosquitto-tools (got ' + JSON.stringify(ftRows) + ') (round FS)');
    // round STORECOUNT: the card caption counts the results found (the house
    // interface/snaps-card count idiom). 'broker' -> 2 results.
    const countB = await page.evaluate(() => (document.querySelector('#snapSearchCount') || {}).textContent || '');
    if (countB !== '2 snaps') console.log('PAGE ERROR: the Store results caption must count the results found (got ' + JSON.stringify(countB) + ', want 2 snaps — round STORECOUNT)');
    // round STORECOUNT-FIX: the store card title must zero the bundle
    // .p-heading--5 padding-top (like every sibling card) so its box is the
    // SAME height as the count's - a taller title box centred the count ~3px
    // high. (Regression: the store card was the only card title missed.)
    const countAlign = await page.evaluate(() => {
        const st = document.querySelector('#snapSearchResults .p-card__header .p-heading--5');
        const sc = document.querySelector('#snapSearchCount');
        const ot = document.querySelector('#snapsCards .p-card .p-heading--5');
        return st && sc && ot ? {
            padTop: getComputedStyle(st).paddingTop,
            titleH: +st.getBoundingClientRect().height.toFixed(1),
            countH: +sc.getBoundingClientRect().height.toFixed(1),
            refTitleH: +ot.getBoundingClientRect().height.toFixed(1),
        } : null;
    });
    if (countAlign) {
        if (countAlign.padTop !== '0px') console.log('PAGE ERROR: the store card title must zero the bundle padding-top (got ' + countAlign.padTop + ' — round STORECOUNT-FIX)');
        if (countAlign.titleH !== countAlign.countH) console.log('PAGE ERROR: the store title box (' + countAlign.titleH + 'px) must match the count box (' + countAlign.countH + 'px) or the count shifts (round STORECOUNT-FIX)');
        if (countAlign.titleH !== countAlign.refTitleH) console.log('PAGE ERROR: the store title box (' + countAlign.titleH + 'px) must match the reference card title (' + countAlign.refTitleH + 'px) (round STORECOUNT-FIX)');
    } else {
        console.log('PAGE ERROR: could not measure the store title/count boxes (round STORECOUNT-FIX)');
    }
    // round STORECOUNT (singular): 'firefox' is the ONE catalog hit (the
    // others are broker/mqtt/inspector) -> the caption must read '1 snap'.
    // (The full-text 'mosquitto' re-search below hits BOTH mosquitto and
    // mosquitto-tools, so it is the '2 snaps' case — not the singular one.)
    await page.evaluate(() => { const f = document.querySelector('#snapSearchName'); f.value = ''; });
    await page.type('#snapSearchName', 'firefox');
    await page.keyboard.press('Enter');
    await wait(700);
    const countF = await page.evaluate(() => (document.querySelector('#snapSearchCount') || {}).textContent || '');
    if (countF !== '1 snap') console.log('PAGE ERROR: a single-result search caption must be singular (got ' + JSON.stringify(countF) + ', want 1 snap — round STORECOUNT)');
    // re-run with a NAME (mosquitto) — the install drive below keys off this
    // row — and capture the results shot.
    await page.evaluate(() => { const f = document.querySelector('#snapSearchName'); f.value = ''; });
    await page.type('#snapSearchName', 'mosquitto');
    await page.keyboard.press('Enter');
    await wait(700);
    await page.screenshot({ path: path.join(SHOTS, '10-snaps-search.png'), fullPage: true });

    // ---- 4a. Round 47i: the Store results card auto-hides after a
    // successful install, and its close button is icon-only. ----
    // round 47n: the results table carries a Size column (download-size) and the
    // toast stack is pinned top-center (z 80 > the modal's 60) so a toast never
    // hides behind the store card or the snap-info modal.
    const storeSize = await page.evaluate(() => {
        const head = Array.from(document.querySelector('#snapSearchBody').closest('table').querySelectorAll('thead th')).map((t) => t.textContent.trim());
        const row = Array.from(document.querySelectorAll('#snapSearchBody tr'))
            .find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'mosquitto');
        const toast = document.querySelector('.ucm-toasts');
        const tcs = toast ? getComputedStyle(toast) : null;
        const tb = toast.getBoundingClientRect();
        return { head, cells: row ? row.cells.length : null, size: row && row.cells[4] ? row.cells[4].textContent.trim() : null,
                 toastTop: tb.top, toastZ: tcs.zIndex, toastW: tb.width };
    });
    if (JSON.stringify(storeSize.head) !== JSON.stringify(['Name', 'Summary', 'Publisher', 'Channel', 'Size', 'Install']))
        console.log('PAGE ERROR: store results header is not the six columns with Size (' + JSON.stringify(storeSize.head) + ', round 47n)');
    if (storeSize.cells !== 6) console.log('PAGE ERROR: store result rows have ' + storeSize.cells + ' cells (want 6 incl. Size, round 47n)');
    if (storeSize.size !== '4.6 MiB') console.log('PAGE ERROR: the store Size cell is not the formatted download-size (got ' + JSON.stringify(storeSize.size) + ', want 4.6 MiB — round 47n)');
    if (!(storeSize.toastTop < 60) || storeSize.toastZ !== '80' || !(storeSize.toastW >= 300))
        console.log('PAGE ERROR: the toast stack is not pinned top-center above the modal (top ' + storeSize.toastTop + ', z ' + storeSize.toastZ + ', w ' + storeSize.toastW + ' — want top ~1.2rem, z 80 > modal 60 — round 47n)');

    const clearBtn = await page.evaluate(() => {
        const b = document.querySelector('#snapSearchClear');
        return { text: b ? b.textContent.trim() : null, aria: b ? (b.getAttribute('aria-label') || '') : null };
    });
    if (clearBtn.text !== '') console.log('PAGE ERROR: the Store results close button is not icon-only (text ' + JSON.stringify(clearBtn.text) + ', round 47i)');
    if (!/clear/i.test(clearBtn.aria)) console.log('PAGE ERROR: the Store results close button has no aria-label (' + JSON.stringify(clearBtn.aria) + ', round 47i)');
// ---- 4a-esc. ESC closes the Store results card - the same action as the
    // icon-only X, from ANY focus. round T-fix13 made it element-level on
    // the search field (stopPropagation), so it only fired while the field
    // was focused (the bug); it is now a document-level, focus-independent
    // handler (the house idiom: the modals and the 48k confirm are all
    // document-level). To PROVE the focus-independence the fix is for, BLUR
    // the field first: focus moves off the search field, so the old
    // element-level handler could never have fired here - only the new
    // document-level one can.
    await page.evaluate(() => { const f = document.querySelector('#snapSearchName'); if (f) f.blur(); });
    await page.keyboard.press('Escape');
    await wait(250);
    const escClosed = await page.evaluate(() => ({
        hidden: !!document.querySelector('#snapSearchResults.ucm-hidden'),
        rows: document.querySelectorAll('#snapSearchBody tr').length,
        activeNotField: document.activeElement && document.activeElement.id !== 'snapSearchName',
    }));
    if (!escClosed.activeNotField) console.log('PAGE ERROR: the ESC-close drive must run with the search field BLURRED (focus-independent, round T-fix15)');
    if (!escClosed.hidden) console.log('PAGE ERROR: ESC must close the Store results card with the field unfocused (document-level handler, round T-fix15)');
    if (escClosed.rows !== 0) console.log('PAGE ERROR: ESC must clear the Store results rows (got ' + escClosed.rows + ', round T-fix15)');
    // round SEARCH-FIN: closing the card ALSO clears the input (it used to
    // linger forever) — assert the reset, then re-type so the install drive
    // below still has the mosquitto row.
    const escCleared = await page.evaluate(() => document.querySelector('#snapSearchName').value);
    if (escCleared !== '') console.log('PAGE ERROR: ESC-closing the Store results card must also CLEAR the search input (got ' + JSON.stringify(escCleared) + ', round SEARCH-FIN)');
    // re-run the search (re-type: the field was just reset). Enter needs the
    // field focused: the focus-independence proof above blurred it.
    await page.focus('#snapSearchName');
    await page.type('#snapSearchName', 'mosquitto');
    await page.keyboard.press('Enter');
    await wait(700);
    // round SEARCH-FIN: the results table adopts the HOUSE faint header
    // (.ucm-ifaces-table th: .7rem / uppercase / #757575 / nowrap) and the
    // rows carry the publisher validation badge + the name click-target.
    const finRow = await page.evaluate(() => {
        const ths = Array.from(document.querySelector('#snapSearchBody').closest('table').querySelectorAll('thead th'));
        const th = ths[0]; const thCs = getComputedStyle(th);
        const row = Array.from(document.querySelectorAll('#snapSearchBody tr'))
            .find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'mosquitto');
        const pubBadge = row && row.cells[2] ? row.cells[2].querySelector('.ucm-pub-badge--verified') : null;
        const pubCs = pubBadge ? getComputedStyle(pubBadge) : null;
        const nameCell = row ? row.cells[0] : null;
        const nameCs = nameCell ? getComputedStyle(nameCell) : null;
        return {
            head: ths.map((t) => t.textContent.trim()),
            thColor: thCs.color, thSize: thCs.fontSize, thTransform: thCs.textTransform, thLs: thCs.letterSpacing, thWs: thCs.whiteSpace,
            thSummaryTransform: getComputedStyle(ths[1]).textTransform, thSummaryWs: getComputedStyle(ths[1]).whiteSpace,
            pubText: row && row.cells[2] ? row.cells[2].textContent.trim() : null,
            badgeClass: pubBadge ? pubBadge.className : null,
            badgeChar: pubBadge ? pubBadge.textContent : null,
            badgeColor: pubCs ? pubCs.color : null,
            nameCls: nameCell ? nameCell.className : null,
            nameTitle: nameCell ? nameCell.title : null,
            nameCursor: nameCs ? nameCs.cursor : null,
        };
    });
    if (finRow.thColor !== 'rgb(117, 117, 117)') console.log('PAGE ERROR: store-results headers must use the house faint #757575 (got ' + finRow.thColor + ', round SEARCH-FIN)');
    if (finRow.thSize !== '11.2px') console.log('PAGE ERROR: store-results headers must be .7rem (got ' + finRow.thSize + ', round SEARCH-FIN)');
    if (finRow.thTransform !== 'uppercase' || finRow.thLs !== '0.448px') // .04em @11.2px console.log('PAGE ERROR: store-results headers must be uppercase + .04em tracking (got ' + finRow.thTransform + ' / ' + finRow.thLs + ', round SEARCH-FIN)');
    if (finRow.thWs !== 'nowrap') console.log('PAGE ERROR: store-results headers must be white-space:nowrap (got ' + finRow.thWs + ', round SEARCH-FIN)');
    // the Summary header keeps the wrap override (td wraps; header nowrap)
    if (finRow.thSummaryTransform !== 'uppercase') console.log('PAGE ERROR: the Summary header lost the faint uppercase style (got ' + finRow.thSummaryTransform + ', round SEARCH-FIN)');
    if (finRow.pubText !== 'EMQ\u2713') console.log('PAGE ERROR: the store Publisher cell must show the display name + verified check (got ' + JSON.stringify(finRow.pubText) + ', round SEARCH-FIN)');
    if (finRow.badgeClass !== 'ucm-pub-badge ucm-pub-badge--verified') console.log('PAGE ERROR: the store Publisher badge is not the verified class (got ' + finRow.badgeClass + ', round SEARCH-FIN)');
    if (finRow.badgeColor !== 'rgb(14, 132, 32)') console.log('PAGE ERROR: the verified store badge is not the app positive green (got ' + finRow.badgeColor + ', round SEARCH-FIN)');
    if (finRow.nameCls !== 'ucm-mono ucm-storename') console.log('PAGE ERROR: the store Name cell is not the click-target class (got ' + finRow.nameCls + ', round SEARCH-FIN)');
    if (finRow.nameTitle !== 'Show snap info') console.log('PAGE ERROR: the store Name cell has no title affordance (got ' + finRow.nameTitle + ', round SEARCH-FIN)');
    if (finRow.nameCursor !== 'pointer') console.log('PAGE ERROR: the store Name cell is not a pointer (got ' + finRow.nameCursor + ', round SEARCH-FIN)');
    if (finRow.head.join('|') !== 'Name|Summary|Publisher|Channel|Size|Install') console.log('PAGE ERROR: store header columns changed (got ' + JSON.stringify(finRow.head) + ', round SEARCH-FIN)');
    // install mosquitto from its store row -> the card must hide on success
    // round STORECOUNT: the exact-name 'mosquitto' search -> 1 result
    // (singular 'snap'). The caption is read in the same evaluate that clicks
    // Install, but the check runs in NODE context — a console.log inside
    // page.evaluate fires in the BROWSER console, which the harness does not
    // aggregate (only node-context PAGE ERROR logs count).
    const countM = await page.evaluate(() => {
        const row = Array.from(document.querySelectorAll('#snapSearchBody tr'))
            .find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'mosquitto');
        if (!row) throw new Error('mosquitto store row missing');
        const btn = row.querySelector('button.p-button--brand');
        if (!btn) throw new Error('store row Install button missing');
        const caption = (document.querySelector('#snapSearchCount') || {}).textContent || '';
        btn.click();
        return caption;
    });
    if (countM !== '2 snaps') console.log('PAGE ERROR: a single-result search caption must be singular (got ' + JSON.stringify(countM) + ', want 2 snaps — round STORECOUNT)');
    // ---- 4a-busy. Round T-fix14: while the install runs (mock settles at
    // 250ms), the Install button must show the BUSY state: the Vanilla
    // is-processing class (opacity 1, overriding the .is-disabled 0.33
    // dim) + a spinning .p-icon--spinner appended after the label.
    // ~120ms after the click we are inside the 250ms settle window (the
    // sync part of installFromRow runs before its first await, so the busy
    // state is already on the button).
    await wait(120);
    const busy1 = await page.evaluate(() => {
        const btn = document.querySelector('#snapSearchBody button.p-button--brand');
        if (!btn) return { error: 'install button missing' };
        const sp = btn.querySelector('.p-icon--spinner');
        const cs = sp ? getComputedStyle(sp) : null;
        return {
            text: btn.textContent.trim(),
            processing: btn.classList.contains('is-processing'),
            opacity: getComputedStyle(btn).opacity,
            spin: !!sp,
            animName: cs ? cs.animationName : null,
            animDur: cs ? cs.animationDuration : null,
            animIter: cs ? cs.animationIterationCount : null,
            spinImg: cs ? cs.backgroundImage : null,
            h: +btn.getBoundingClientRect().height.toFixed(1),
            ws: getComputedStyle(btn).whiteSpace,
            tableLay: btn.closest('table') ? getComputedStyle(btn.closest('table')).tableLayout : null,
            centerDiff: (function () { const tb = btn.getBoundingClientRect(); const sb = sp ? sp.getBoundingClientRect() : null; return sb ? +(((sb.top + sb.bottom) / 2) - ((tb.top + tb.bottom) / 2)).toFixed(1) : null; })(),
        };
    });
    if (busy1.error) console.log('PAGE ERROR: ' + busy1.error + ' (round T-fix14)');
    else {
        if (busy1.text !== 'Installing…') console.log('PAGE ERROR: the busy Install button does not read Installing (got ' + JSON.stringify(busy1.text) + ', round T-fix14)');
        if (!busy1.processing) console.log('PAGE ERROR: the busy Install button lacks the Vanilla is-processing class (round T-fix14)');
        else if (busy1.opacity !== '1') console.log('PAGE ERROR: the busy Install button is dimmed (opacity ' + busy1.opacity + ' — .is-processing must override the .is-disabled 0.33, round T-fix14)');
        if (!busy1.spin) console.log('PAGE ERROR: the busy Install button has no .p-icon--spinner (round T-fix14)');
        else {
            if (busy1.animName !== 'spin') console.log('PAGE ERROR: the install spinner is not the bundle spin animation (got ' + busy1.animName + ', round T-fix14)');
            if (busy1.animDur !== '1s' || busy1.animIter !== 'infinite') console.log('PAGE ERROR: the install spinner does not spin 1s infinite (got ' + busy1.animDur + ' ' + busy1.animIter + ', round T-fix14)');
            if ((busy1.spinImg || '').indexOf('data:image/svg+xml') === -1) console.log('PAGE ERROR: the install spinner has no SVG glyph (background ' + (busy1.spinImg || 'none') + ' — round T-fix14)');
            else if ((busy1.spinImg || '').indexOf('hsl(0%2C0%%2C100%)') === -1) console.log('PAGE ERROR: the install spinner glyph is not the WHITE variant (black on the orange button would be invisible; background ' + busy1.spinImg.slice(0,60) + '…, round T-fix14)');
        }
    }
    if (!busy1.error) {
        // round T-fix15: the busy Install button must stay on ONE line (label +
        // spinner) - the real 1280x800 kiosk wrapped the spinner under the text.
        // (a) the store table is off the bundle table-layout:fixed (auto),
        // (b) the busy button is white-space:nowrap, (c) it renders one line
        // (~36px, not the 60px two-line) with the spinner centred on the text
        // line (centre delta ~0, not ~12 below it).
        if (busy1.tableLay !== 'auto') console.log('PAGE ERROR: the store-results table must use table-layout:auto (got ' + JSON.stringify(busy1.tableLay) + ' - the bundle fixed layout starves the Install column and wraps the busy button, round T-fix15)');
        if (busy1.ws !== 'nowrap') console.log('PAGE ERROR: the busy Install button is not white-space:nowrap (got ' + JSON.stringify(busy1.ws) + ', round T-fix15)');
        if (busy1.spin) {
            if (!(busy1.h >= 32 && busy1.h <= 40)) console.log('PAGE ERROR: the busy Install button wrapped to two lines (height ' + busy1.h + 'px, want ~36 one line - the spinner dropped under the text, round T-fix15)');
            if (busy1.centerDiff == null || Math.abs(busy1.centerDiff) > 8) console.log('PAGE ERROR: the Install spinner is not on the label line (centre delta ' + JSON.stringify(busy1.centerDiff) + 'px from the button centre, round T-fix15)');
        }
    }
    await page.screenshot({ path: path.join(SHOTS, '11-install-busy.png') });
    await wait(450); // 250ms mock install settle + margin
    const autoHide = await page.evaluate(() => ({
        hidden: !!document.querySelector('#snapSearchResults.ucm-hidden'),
        rows: document.querySelectorAll('#snapSearchBody tr').length,
    }));
    if (!autoHide.hidden) console.log('PAGE ERROR: the Store results card did not auto-hide after a successful install (round 47i)');
    if (autoHide.rows !== 0) console.log('PAGE ERROR: the Store results card still has rows after the install (' + autoHide.rows + ', round 47i)');

    // ---- 4a-esc-lay. round T-fix15: ESC is LAYERED - a topmost surface
    // owns the Esc. Open the card, open the htop snap-INFO MODAL over it,
    // and Esc: the modal closes but the card STAYS (the new handler yields
    // to the modal, exactly like the 48k confirm owns its own Esc). A
    // SECOND Esc then closes the card (now topmost).
    await page.evaluate(() => { document.querySelector('#snapSearchName').value = ''; });
    await page.type('#snapSearchName', 'mosquitto');
    await page.keyboard.press('Enter');
    await wait(700);
    const layPre = await page.evaluate(() => ({ cardVisible: !document.querySelector('#snapSearchResults').classList.contains('ucm-hidden'), rows: document.querySelectorAll('#snapSearchBody tr').length }));
    if (!layPre.cardVisible || layPre.rows < 1) console.log('PAGE ERROR: the layered drive could not open the store results card (got ' + JSON.stringify(layPre) + ', round T-fix15)');
    await page.evaluate(() => {
        const name = Array.from(document.querySelectorAll('#snapsCards .ucm-snaps-name')).find((n) => n.textContent.trim() === 'htop');
        if (!name) throw new Error('htop name cell missing');
        name.click();
    });
    await wait(600);
    const layModal = await page.evaluate(() => !!document.querySelector('.ucm-modal'));
    if (!layModal) console.log('PAGE ERROR: the htop info modal did not open for the layered drive (round T-fix15)');
    await page.keyboard.press('Escape'); // must close the MODAL, keep the card
    await wait(400);
    const layAfterModal = await page.evaluate(() => ({ modalGone: !document.querySelector('.ucm-modal'), cardStill: !document.querySelector('#snapSearchResults').classList.contains('ucm-hidden'), rows: document.querySelectorAll('#snapSearchBody tr').length }));
    if (!layAfterModal.modalGone) console.log('PAGE ERROR: the first Esc must close the topmost info modal (round T-fix15)');
    if (!layAfterModal.cardStill || layAfterModal.rows < 1) console.log('PAGE ERROR: an open modal must OWN the Esc - the store card must STAY (got cardStill ' + layAfterModal.cardStill + ' rows ' + layAfterModal.rows + ', round T-fix15)');
    await page.keyboard.press('Escape'); // now topmost -> close the card
    await wait(300);
    // ---- 4a-storeinfo. round SEARCH-FIN: a NOT-installed store result's
    // NAME opens the SAME snap-info modal, READ-ONLY — fed by the /v2/find?q=
    // row (display title, plainified description, the 'Not installed' chip,
    // Publisher badge, Version, Size = download-size). No status chip, no
    // Track/Channel row, no install in the modal (the row's Install stays the
    // drive). mqtt-spy is in the mock store catalog but NOT in SNAPS, so
    // info() 404s -> the app's store-row branch.
    await page.focus('#snapSearchName');
    await page.type('#snapSearchName', 'mqtt');
    await page.keyboard.press('Enter');
    await wait(700);
    const siPre = await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapSearchBody tr'));
        return { count: rows.length, names: rows.map((r) => r.cells && r.cells[0] ? r.cells[0].textContent.trim() : null).filter(Boolean) };
    });
    if (!siPre.names.includes('mqtt-spy')) console.log('PAGE ERROR: the store drive must find mqtt-spy (got ' + JSON.stringify(siPre.names) + ', round SEARCH-FIN)');
    await page.evaluate(() => {
        const row = Array.from(document.querySelectorAll('#snapSearchBody tr'))
            .find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'mqtt-spy');
        if (!row) throw new Error('mqtt-spy row missing');
        row.cells[0].click();
    });
    await wait(600);
    const si = await page.evaluate(() => {
        const body = document.querySelector('.ucm-modal__body.ucm-info');
        if (!body) return { shown: false };
        const dt = (k) => { const d = Array.from(body.querySelectorAll('.ucm-kv dt')).find((x) => x.textContent === k); return d ? d.parentElement.querySelector('dd').textContent.trim() : null; };
        const chip = body.querySelector('.ucm-info__chips .p-status-label');
        return {
            shown: true,
            title: (body.querySelector('.ucm-info__name') || {}).textContent || null,
            id: (body.querySelector('.ucm-info__id') || {}).textContent || null,
            chip: chip ? chip.textContent : null,
            chipClass: chip ? chip.className : null,
            desc: (body.querySelector('.ucm-info__desc') || {}).textContent || null,
            hasMarkdown: !!body.querySelector('.ucm-info__desc') && body.querySelector('.ucm-info__desc').textContent.includes('**'),
            publisher: dt('Publisher'),
            version: dt('Version'), size: dt('Size'), lastChanged: dt('Last changed'),
            noChan: !Array.from(body.querySelectorAll('.ucm-kv dt')).some((x) => x.textContent === 'Track/Channel'),
            noInstallBtn: !body.querySelector('button.p-button--brand'),
        };
    });
    if (!si.shown) console.log('PAGE ERROR: clicking a store result name must open the snap-info modal (round SEARCH-FIN)');
    else {
        if (si.title !== 'MQTT Spy' || si.id !== 'mqtt-spy') console.log('PAGE ERROR: store-info modal title/id wrong (got ' + JSON.stringify({ t: si.title, id: si.id }) + ', round SEARCH-FIN)');
        if (si.chip !== 'Not installed') console.log('PAGE ERROR: a not-installed store snap must show the Not installed chip (got ' + JSON.stringify(si.chip) + ', round SEARCH-FIN)');
        if (si.chipClass !== 'p-status-label p-status-label--information') console.log('PAGE ERROR: the Not installed chip must be the information tone (got ' + si.chipClass + ', round SEARCH-FIN)');
        if (!si.desc || si.hasMarkdown) console.log('PAGE ERROR: the store-info description must render plain (got ' + JSON.stringify(si.desc && si.desc.slice(0, 40)) + ', round SEARCH-FIN)');
        if (si.publisher !== 'IotLabs\u272A') console.log('PAGE ERROR: the store-info Publisher must show the name + starred badge (got ' + JSON.stringify(si.publisher) + ', round SEARCH-FIN)');
        if (si.version !== '1.2.3') console.log('PAGE ERROR: the store-info Version must be the store row version (got ' + JSON.stringify(si.version) + ', round SEARCH-FIN)');
        if (si.lastChanged !== '15.10.2026') console.log('PAGE ERROR: the store-info Last changed must be the LATEST release across the channel map — maintained-or-stale, not one channel (got ' + JSON.stringify(si.lastChanged) + ', want 15.10.2026 — round LASTCH-FIX)');
        if (si.size !== '1.0 MiB') // fmtBytes toFixed(1) under 100 console.log('PAGE ERROR: the store-info Size must be the formatted download-size (got ' + JSON.stringify(si.size) + ', round SEARCH-FIN)');
        if (!si.noChan) console.log('PAGE ERROR: a not-installed store snap must NOT offer a Track/Channel row (round SEARCH-FIN)');
        if (!si.noInstallBtn) console.log('PAGE ERROR: the read-only store-info modal must NOT carry an Install button (round SEARCH-FIN)');
    }
    await page.keyboard.press('Escape'); // close the store-info modal (the card stays: the modal owns this Esc)
    await wait(300);
    const siCard = await page.evaluate(() => ({ cardStill: !document.querySelector('#snapSearchResults').classList.contains('ucm-hidden'), modalGone: !document.querySelector('.ucm-modal') }));
    if (!siCard.modalGone || !siCard.cardStill) console.log('PAGE ERROR: Esc must close the store-info modal and KEEP the results card (got ' + JSON.stringify(siCard) + ', round SEARCH-FIN)');
    await page.screenshot({ path: path.join(SHOTS, '12-store-info-modal.png') });
    await page.keyboard.press('Escape'); // now close the card (also resets the input)
    await wait(250);
    await wait(300);
    const layAfterCard = await page.evaluate(() => ({ cardGone: !!document.querySelector('#snapSearchResults.ucm-hidden'), rows: document.querySelectorAll('#snapSearchBody tr').length }));
    if (!layAfterCard.cardGone || layAfterCard.rows !== 0) console.log('PAGE ERROR: the second Esc (modal gone) must close the store card (got ' + JSON.stringify(layAfterCard) + ', round T-fix15)');
    // ---- 4a-esc-view. round T-fix15: views hide-don't-remove, so the card
    // element can persist on another view. "Topmost visible surface" means
    // the snaps view is active - an Esc on another view must NOT close a
    // card that is not on screen.
    await page.evaluate(() => { document.querySelector('#snapSearchName').value = ''; });
    await page.type('#snapSearchName', 'mosquitto');
    await page.keyboard.press('Enter');
    await wait(700);
    await page.click('.ucm-side a[data-view=settings]');
    await wait(500);
    const viewPre = await page.evaluate(() => ({ view: document.querySelector('.ucm-side .p-side-navigation__link.is-active').dataset.view, cardVisible: !document.querySelector('#snapSearchResults').classList.contains('ucm-hidden') }));
    if (viewPre.view !== 'settings') console.log('PAGE ERROR: the view drive must be on the settings view (got ' + viewPre.view + ', round T-fix15)');
    if (!viewPre.cardVisible) console.log('PAGE ERROR: the store card must persist (hidden, not removed) when leaving the snaps view (round T-fix15)');
    await page.keyboard.press('Escape');
    await wait(300);
    const viewAfter = await page.evaluate(() => ({ cardStill: !document.querySelector('#snapSearchResults').classList.contains('ucm-hidden'), rows: document.querySelectorAll('#snapSearchBody tr').length }));
    if (!viewAfter.cardStill || viewAfter.rows < 1) console.log('PAGE ERROR: an Esc on another view must NOT close the store card (views hide-don-t-remove, it is not topmost - got ' + JSON.stringify(viewAfter) + ', round T-fix15)');
    await page.click('.ucm-side a[data-view=snaps]');
    await wait(500);
    await page.keyboard.press('Escape'); // back on snaps -> now topmost -> closes
    await wait(300);
    const viewReopen = await page.evaluate(() => ({ cardGone: !!document.querySelector('#snapSearchResults.ucm-hidden'), rows: document.querySelectorAll('#snapSearchBody tr').length }));
    if (!viewReopen.cardGone || viewReopen.rows !== 0) console.log('PAGE ERROR: an Esc back on the snaps view must close the store card (got ' + JSON.stringify(viewReopen) + ', round T-fix15)');
    // ---- 4a-svc. Round 48a: the gear opens the CONFIG popup; snaps without
    // services show the quiet note + info-modal behaviour (Esc, white close);
    // mosquitto's one service is toggled through its guarded directions.
    await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const htop = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'htop');
        htop.querySelectorAll('.ucm-actions button')[0].click(); // the gear
    });
    await wait(500);
    let svc1 = await page.evaluate(() => {
        const box = document.querySelector('.ucm-modal');
        const head = box && box.querySelector('.ucm-modal__head .p-heading--5');
        const ic = box && box.querySelector('.ucm-modal__head .ucm-info__close');
        return {
            title: head ? head.textContent.trim() : null,
            closeFilter: ic ? getComputedStyle(ic).filter : '',
            noService: box ? box.textContent.includes('ships no services') : false,
            noErrorChip: box ? !box.querySelector('.p-status-label--negative') : true,
        };
    });
    if (!svc1 || svc1.title !== 'Configure htop')
        console.log('PAGE ERROR: config popup head is not "Configure htop" (' + (svc1 && svc1.title) + ', round 48a)');
    if (!svc1 || !/brightness\(0\)/.test(svc1.closeFilter || '') || !/invert\(1\)/.test(svc1.closeFilter || ''))
        console.log('PAGE ERROR: config popup close icon is not whitened (filter ' + (svc1 && svc1.closeFilter) + ', round 48a)');
    if (!svc1 || !svc1.noService)
        console.log('PAGE ERROR: a snap without services does not show the quiet note (round 48a)');
    if (!svc1 || !svc1.noErrorChip)
        console.log('PAGE ERROR: a snap without services must not show an error chip (the 404 is "none", not fatal) (round 48a)');
    await page.screenshot({ path: path.join(SHOTS, '13n-config-no-services.png') });
    await page.keyboard.down('Escape'); await page.keyboard.up('Escape');
    await wait(200);
    if (await page.evaluate(() => !!document.querySelector('.ucm-modal')))
        console.log('PAGE ERROR: Esc did not close the config popup (round 48a)');

    await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const mc = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'mosquitto');
        mc.querySelectorAll('.ucm-actions button')[0].click(); // the gear
    });
    await wait(500);
    let svc2 = await page.evaluate(() => {
        const box = document.querySelector('.ucm-modal');
        const row = box.querySelector('.ucm-svc');
        return {
            card: !!box.querySelector('.ucm-config__card'),
            name: row ? row.querySelector('.ucm-svc__name').textContent.trim() : null,
            run: box.querySelector('.ucm-svc__sw-running input') ? box.querySelector('.ucm-svc__sw-running input').checked : null,
            boot: box.querySelector('.ucm-svc__sw-boot input') ? box.querySelector('.ucm-svc__sw-boot input').checked : null,
            count: box.querySelector('.ucm-ifaces-card__counts') ? box.querySelector('.ucm-ifaces-card__counts').textContent.trim() : null,
        };
    });
    if (!svc2 || !svc2.card || svc2.name !== 'broker' || svc2.run !== true || svc2.boot !== true)
        console.log('PAGE ERROR: mosquitto service row is not rendered running+enabled (' + JSON.stringify(svc2) + ', round 48a)');
    if (!svc2 || svc2.count !== '1 service')
        console.log('PAGE ERROR: services header count is wrong (' + (svc2 && svc2.count) + ', round 48a)');

    // Running OFF -> a confirmation must appear and the service must NOT stop
    // yet; Cancel leaves it running.
    await page.evaluate(() => { document.querySelector('.ucm-svc__sw-running input').click(); });
    await wait(150);
    let c1 = await page.evaluate(() => {
        const c = document.querySelector('.ucm-modal .ucm-confirm');
        // 48h: two-row geometry — the message row sits ABOVE the button row
        // (a real gap, not inline), and the confirm button is left-aligned
        // with the box (not glued to the text's end).
        let twoRow = null, btnLeft = null;
        if (c) {
            const msg = c.querySelector('.ucm-confirm__msg');
            const first = c.querySelector('.ucm-confirm__actions button');
            if (msg && first) {
                twoRow = (first.getBoundingClientRect().top - msg.getBoundingClientRect().bottom) >= 4;
                btnLeft = Math.abs(first.getBoundingClientRect().left - c.getBoundingClientRect().left) <= 2;
            }
        }
        const btns = c ? Array.from(c.querySelectorAll('button')).map((x) => x.textContent.trim()) : null;
        return { has: !!c, msg: c ? c.textContent : null, held: document.querySelector('.ucm-svc__sw-running input').checked, twoRow, btnLeft, btns };
    });
    if (!c1 || !c1.has || !/Stop service "broker"\?/.test(c1.msg || ''))
        console.log('PAGE ERROR: stopping a running service did not spawn a confirmation (round 48a)');
    if (!c1 || !c1.twoRow)
        console.log('PAGE ERROR: the service-stop confirm is not the two-row layout (message must sit above the button row, round 48h — the confirm button was glued to the text with Cancel alone on line 2): ' + JSON.stringify(c1));
    if (!c1 || !c1.btnLeft)
        console.log('PAGE ERROR: the service-stop confirm buttons are not left-aligned on their own row (round 48h): ' + JSON.stringify(c1));
    if (c1 && JSON.stringify(c1.btns) !== JSON.stringify(['Stop?', 'Cancel']))
        console.log('PAGE ERROR: the stop-service confirm button is not static "Stop?" (the message names the service; 48j): ' + JSON.stringify(c1.btns));
    await page.evaluate(() => {
        Array.from(document.querySelectorAll('.ucm-modal .ucm-confirm button')).find((b) => b.textContent.trim() === 'Cancel').click();
    });
    await wait(150);
    let c2 = await page.evaluate(() => ({
        gone: !document.querySelector('.ucm-modal .ucm-confirm'),
        stillOn: document.querySelector('.ucm-svc__sw-running input').checked,
    }));
    if (!c2 || !c2.gone || !c2.stillOn)
        console.log('PAGE ERROR: cancelling the service stop still stopped it (' + JSON.stringify(c2) + ', round 48a)');
    // 48k: ESC cancels the POPUP confirm (behaves like Cancel) and the MODAL
    // stays open (stopImmediatePropagation — only the confirm cancels; a later
    // Esc, with no confirm left, closes the modal, which the final 4a step
    // already verifies). Re-spawn the stop confirm (run is still ON) and press
    // Escape.
    await page.evaluate(() => { document.querySelector('.ucm-svc__sw-running input').click(); });
    await wait(150);
    const c1b = await page.evaluate(() => ({ reSpawned: !!document.querySelector('.ucm-modal .ucm-confirm') }));
    if (!c1b.reSpawned)
        console.log('PAGE ERROR: the stop confirm did not re-spawn for the Esc test (round 48k)');
    await page.keyboard.press('Escape');
    await wait(150);
    // NOTE: read MODAL-SAFELY — if Escape wrongly closed the whole modal (the
    // regression), .ucm-modal is null and a raw read would FATAL the run and
    // mask the guard; degrade to readable fields instead.
    const c1c = await page.evaluate(() => {
        const modal = document.querySelector('.ucm-modal');
        const sw = modal ? modal.querySelector('.ucm-svc__sw-running input') : null;
        return {
            confirmGone: !document.querySelector('.ucm-modal .ucm-confirm'),
            modalStill: !!modal,
            stillOn: sw ? sw.checked : null,
        };
    });
    if (!c1c.modalStill)
        console.log('PAGE ERROR: Escape on a popup confirm closed the whole modal (round 48k — only the confirm should cancel, the modal Esc must not fire): ' + JSON.stringify(c1c));
    else {
        if (!c1c.confirmGone)
            console.log('PAGE ERROR: Escape did not cancel the popup confirm (round 48k — it should behave like Cancel): ' + JSON.stringify(c1c));
        if (c1c.stillOn !== true)
            console.log('PAGE ERROR: Escape "cancel" still stopped the service (round 48k): ' + JSON.stringify(c1c));
    }

    // Start-on-boot OFF -> confirm whose copy states the service is stopped too
    // (the API coupling); Confirm -> off + no-boot.
    await page.evaluate(() => { document.querySelector('.ucm-svc__sw-boot input').click(); });
    await wait(150);
    let c3 = await page.evaluate(() => {
        const c = document.querySelector('.ucm-modal .ucm-confirm');
        return { has: !!c, msg: c ? c.textContent : null };
    });
    if (!c3 || !c3.has || !/stops the service now/.test(c3.msg || ''))
        console.log('PAGE ERROR: the disable-at-boot confirm must say it also stops the service (round 48a)');
    await page.screenshot({ path: path.join(SHOTS, '13o-config-services-confirm.png') });
    await page.evaluate(() => {
        Array.from(document.querySelector('.ucm-modal .ucm-confirm').querySelectorAll('button')).find((b) => b.textContent.trim() === 'Disable at boot?').click();
    });
    await wait(900);
    let c4 = await page.evaluate(() => ({
        confirmGone: !document.querySelector('.ucm-modal .ucm-confirm'),
        run: document.querySelector('.ucm-svc__sw-running input').checked,
        boot: document.querySelector('.ucm-svc__sw-boot input').checked,
    }));
    if (!c4 || !c4.confirmGone || c4.run !== false || c4.boot !== false)
        console.log('PAGE ERROR: after a confirmed disable-at-boot the service is not off+no-boot (' + JSON.stringify(c4) + ', round 48a)');
    await page.screenshot({ path: path.join(SHOTS, '13p-config-services-off.png') });

    // Start-on-boot back ON is one click (start+enable) -> running + no confirm.
    await page.evaluate(() => { document.querySelector('.ucm-svc__sw-boot input').click(); });
    await wait(900);
    let c5 = await page.evaluate(() => ({
        run: document.querySelector('.ucm-svc__sw-running input').checked,
        boot: document.querySelector('.ucm-svc__sw-boot input').checked,
        noConfirm: !document.querySelector('.ucm-modal .ucm-confirm'),
    }));
    if (!c5 || c5.run !== true || c5.boot !== true || !c5.noConfirm)
        console.log('PAGE ERROR: enabling at boot (one click) did not start+enable the service (' + JSON.stringify(c5) + ', round 48a)');
    await page.screenshot({ path: path.join(SHOTS, '13q-config-services-on.png') });
    await page.keyboard.down('Escape'); await page.keyboard.up('Escape');
    await wait(200);

    // ---- 4b-cfg. Round 48b/48b2: existing config as HEADERLESS per-
    // top-level-key YAML cards (the top-level key is the first tree line,
    // not a repeated card header); trash per value; removing a leaf re-
    // renders and a card vanishes with its last value. Also guards the two
    // alignment fixes: the Services card header (glyph-mid vs count) and
    // the trash button's zeroed .p-button margin.
    await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const mc = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'mosquitto');
        mc.querySelectorAll('.ucm-actions button')[0].click(); // the gear
    });
    await wait(600);
    const cf1 = await page.evaluate(() => {
        const box = document.querySelector('.ucm-modal');
        const sec = box.querySelector('.ucm-conf-sec');
        const cards = sec ? Array.from(sec.querySelectorAll(':scope > .p-card')) : [];
        const readLeaf = (l) => {
            const kv = l.querySelector('.ucm-conf__kv');
            if (!kv) return null;
            const v = kv.querySelector('.ucm-conf__val');
            const pre = kv.querySelector('.ucm-conf__multi');
            return { key: kv.querySelector('.ucm-conf__key').textContent.trim().replace(/:$/, ''), val: v ? v.textContent.trim() : null, pre: pre ? pre.textContent : null, pad: l.style.paddingLeft };
        };
        const leafByKey = (key) => {
            const l = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((x) => {
                const k = x.querySelector('.ucm-conf__key');
                return k && k.textContent.trim().replace(/:$/, '') === key;
            });
            return l ? readLeaf(l) : null;
        };
        const cardWith = (text) => cards.find((c) => c.textContent.includes(text));
        const daemonCard = cardWith('daemon:');
        const firstNode = daemonCard ? daemonCard.querySelector('.ucm-config__cardbody > .ucm-conf__node') : null;
        // the Services card header: glyph mids of the title vs the count
        // (the .p-heading--5 padding-top trap shifts the title glyphs low).
        const glyphMid = (node) => {
            const r = document.createRange(); r.selectNodeContents(node);
            const rs = Array.from(r.getClientRects());
            return rs.length ? rs[0].top + rs[0].height / 2 : null;
        };
        const svcTitle = box.querySelector('.p-card__header .p-heading--5');
        const svcCount = box.querySelector('.p-card__header .ucm-ifaces-card__counts');
        const firstTrash = sec.querySelector('.ucm-conf__leaf .ucm-iconbtn');
        // the trash glyph vs its value line (the 48b2 alignment fix): the
        // log_dest scalar leaf gives a one-line value to compare against.
        const logLeaf = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((l) => {
            const k = l.querySelector('.ucm-conf__key');
            return k && k.textContent.trim().replace(/:$/, '') === 'log_dest';
        });
        const logVal = logLeaf ? logLeaf.querySelector('.ucm-conf__val') : null;
        const logTrashIc = logLeaf ? logLeaf.querySelector('.ucm-iconbtn i') : null;
        const trashDelta = (logVal && logTrashIc) ? Math.abs(glyphMid(logVal) - (logTrashIc.getBoundingClientRect().top + logTrashIc.getBoundingClientRect().height / 2)) : null;
        // 48g: the value text is the click-to-edit affordance (cursor + title).
        const edRead = (keyName) => {
            const l = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((x) => {
                const k = x.querySelector('.ucm-conf__key');
                return k && k.textContent.trim().replace(/:$/, '') === keyName;
            });
            if (!l) return null;
            const v = l.querySelector('.ucm-conf__editable');
            return v ? { cursor: getComputedStyle(v).cursor, title: v.title || null } : null;
        };
        return {
            secHead: sec && sec.querySelector('.ucm-info__sec') ? sec.querySelector('.ucm-info__sec').textContent.trim() : null,
            editStdout: edRead('log_dest'),
            editPreseed: edRead('preseed'),
            cardCount: cards.length,
            confHeaders: sec.querySelectorAll('.p-card__header').length,
            confTopTitles: sec.querySelectorAll('.ucm-conf__toptitle').length,
            daemonFirstNode: firstNode ? { text: firstNode.querySelector('.ucm-conf__key').textContent.trim(), pad: firstNode.style.paddingLeft } : null,
            preseed: leafByKey('preseed'),
            tls: leafByKey('tls_version'),
            logdest: leafByKey('log_dest'),
            trashCount: sec ? sec.querySelectorAll('.p-icon--delete').length : 0,
            svcDelta: (svcTitle && svcCount) ? Math.abs(glyphMid(svcTitle) - glyphMid(svcCount)) : null,
            trashMarginBottom: firstTrash ? getComputedStyle(firstTrash).marginBottom : null,
            trashDelta,
        };
    });
    if (!cf1 || cf1.secHead !== 'Configuration')
        console.log('PAGE ERROR: no Configuration section in the config popup (' + (cf1 && cf1.secHead) + ', round 48b)');
    if (!cf1 || cf1.cardCount !== 7)
        console.log('PAGE ERROR: expected one card per top-level key (7), got ' + (cf1 && cf1.cardCount) + ' (round 48b)');
    if (!cf1 || cf1.confHeaders !== 0 || cf1.confTopTitles !== 0)
        console.log('PAGE ERROR: the config cards still carry a redundant header (' + (cf1 && cf1.confHeaders) + ' headers / ' + (cf1 && cf1.confTopTitles) + ' titles, round 48b2)');
    if (!cf1 || !cf1.daemonFirstNode || cf1.daemonFirstNode.text !== 'daemon:' || cf1.daemonFirstNode.pad !== '17.92px')
        console.log('PAGE ERROR: the top-level key is not the first (4px) line of its card tree (' + (cf1 && JSON.stringify(cf1.daemonFirstNode)) + ', round 48b2)');
    if (!cf1 || !cf1.preseed || cf1.preseed.pre === null || cf1.preseed.pad !== '35.84px')
        console.log('PAGE ERROR: the nested multiline value is not the indented (8px) block leaf (daemon.preseed) (' + (cf1 && JSON.stringify(cf1.preseed)) + ', round 48b)');
    if (!cf1 || !cf1.tls || cf1.tls.val !== 'tlsv1.2' || cf1.tls.pad !== '35.84px')
        console.log('PAGE ERROR: the nested dotted key is not indented one level deeper (security_options.tls_version) (' + (cf1 && JSON.stringify(cf1.tls)) + ', round 48b)');
    if (!cf1 || !cf1.logdest || cf1.logdest.val !== 'stdout' || cf1.logdest.pad !== '17.92px')
        console.log('PAGE ERROR: the top-level scalar leaf is not at 4px (log_dest: stdout) (' + (cf1 && JSON.stringify(cf1.logdest)) + ', round 48b)');
    if (!cf1 || cf1.trashCount !== 8)
        console.log('PAGE ERROR: trash icon count does not match the value count (' + (cf1 && cf1.trashCount) + ', round 48b)');
    if (!cf1 || !cf1.editStdout || cf1.editStdout.cursor !== 'pointer' || cf1.editStdout.title !== 'Edit log_dest')
        console.log('PAGE ERROR: the single-line value is not the click-to-edit affordance (cursor/title) (' + JSON.stringify(cf1 && cf1.editStdout) + ', round 48g)');
    if (!cf1 || !cf1.editPreseed || cf1.editPreseed.cursor !== 'pointer' || cf1.editPreseed.title !== 'Edit daemon.preseed')
        console.log('PAGE ERROR: the multiline value is not marked editable (' + JSON.stringify(cf1 && cf1.editPreseed) + ', round 48g)');
    if (!cf1 || cf1.svcDelta === null || cf1.svcDelta > 1)
        console.log('PAGE ERROR: the Services header title/count glyph mids differ by ' + (cf1 && cf1.svcDelta) + 'px (want <=1, round 48b2)');
    if (!cf1 || cf1.trashMarginBottom !== '0px')
        console.log('PAGE ERROR: the config trash button still carries the .p-button margin (' + (cf1 && cf1.trashMarginBottom) + ', round 48b2)');
    // 48d: the trash tooltip must NOT be clipped/occluded — hover the
    // top-row (log_dest) trash and check the topmost element at the tooltip
    // centre is the tooltip itself (the bundle .p-card overflow:auto used to
    // clip a single-value card's above-anchored tooltip).
    const topLeafBtn = await page.evaluate(() => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const leaf = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((l) => {
            const k = l.querySelector('.ucm-conf__key'); return k && k.textContent.trim().replace(/:$/, '') === 'log_dest';
        });
        const btn = leaf.querySelector('.ucm-iconbtn');
        btn.dispatchEvent(new MouseEvent('mouseover', { bubbles: true }));
        btn.focus();
        return true;
    });
    void topLeafBtn;
    await wait(250);
    const tipOccl = await page.evaluate(() => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const leaf = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((l) => {
            const k = l.querySelector('.ucm-conf__key'); return k && k.textContent.trim().replace(/:$/, '') === 'log_dest';
        });
        const tip = leaf.querySelector('.ucm-iconbtn .p-tooltip__message');
        const r = tip.getBoundingClientRect();
        const cx = r.left + r.width / 2, cy = r.top + r.height / 2;
        const top = document.elementFromPoint(cx, cy);
        return { display: getComputedStyle(tip).display, atCenter: top ? (top === tip || tip.contains(top) ? 'TOOLTIP' : top.tagName + '.' + (typeof top.className === 'string' ? top.className.split(' ').slice(0, 2).join('.') : '')) : 'none' };
    });
    if (!tipOccl || tipOccl.display === 'none' || tipOccl.atCenter !== 'TOOLTIP')
        console.log('PAGE ERROR: the config trash tooltip is clipped/occluded on a card top row (' + JSON.stringify(tipOccl) + ', round 48d)');
    await page.evaluate(() => { document.querySelector('.ucm-modal .ucm-conf-sec .ucm-conf__leaf .ucm-iconbtn').blur(); });
    // 48g: the dotted edit affordance — a REAL hover (page.hover; synthetic
    // mouse events do not arm :hover) must show it on the log_dest value.
    await page.evaluate(() => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const leaf = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((l) => {
            const k = l.querySelector('.ucm-conf__key'); return k && k.textContent.trim().replace(/:$/, '') === 'log_dest';
        });
        leaf.querySelector('.ucm-conf__editable').setAttribute('data-edhover', '1');
    });
    await page.hover('.ucm-modal .ucm-conf__editable[data-edhover="1"]');
    await wait(150);
    const edHover = await page.evaluate(() => {
        const v = document.querySelector('.ucm-modal .ucm-conf__editable[data-edhover="1"]');
        const cs = getComputedStyle(v);
        v.removeAttribute('data-edhover');
        return { line: cs.textDecorationLine, style: cs.textDecorationStyle };
    });
    if (!edHover || edHover.line !== 'underline' || edHover.style !== 'dotted')
        console.log('PAGE ERROR: the config value does not show the dotted edit affordance on hover (' + JSON.stringify(edHover) + ', round 48g)');
    await page.mouse.move(0, 0);
    await wait(100);
    await page.screenshot({ path: path.join(SHOTS, '13r-config-yaml-cards.png') });

    // Remove the daemon.preseed value — round 48f: it is CONFIRM-GATED (a
    // config removal runs the snap's configure hook and is destructive) and it
    // WIPES THE TOP-LEVEL KEY when its branch is left empty (daemon only holds
    // preseed, so removing it unsets `daemon` — the card vanishes with no ghost
    // tree). Drive: trash -> confirm row (assert copy) -> Cancel (reversible)
    // -> trash -> Confirm (card gone + toast + no error chip).
    const clickConfTrash = (needle) => page.evaluate((needle) => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const card = Array.from(sec.querySelectorAll(':scope > .p-card')).find((c) => c.textContent.includes(needle));
        card.querySelector('.ucm-conf__leaf .ucm-iconbtn').click();
    }, needle);
    const clickConfBtn = (idx) => page.evaluate((idx) => {
        const c = document.querySelector('.ucm-modal .ucm-confirm');
        const btns = Array.from(c.querySelectorAll('button'));
        btns[idx].click();
    }, idx);
    await clickConfTrash('preseed');
    await wait(400);
    const dc1 = await page.evaluate(() => {
        const c = document.querySelector('.ucm-modal .ucm-confirm');
        if (!c) return null;
        return {
            negative: /ucm-confirm--negative/.test(c.className),
            msg: c.querySelector('.ucm-confirm__msg') ? c.querySelector('.ucm-confirm__msg').textContent.trim() : null,
            buttons: Array.from(c.querySelectorAll('button')).map((x) => x.textContent.trim()),
        };
    });
    if (!dc1)
        console.log('PAGE ERROR: removing a config value did not spawn a confirm row (round 48f — it must not be one-click)');
    else {
        if (!dc1.negative)
            console.log('PAGE ERROR: the config-removal confirm row is not the negative-confirmation idiom: ' + JSON.stringify(dc1));
        if (!dc1.msg || dc1.msg.indexOf('Remove "daemon.preseed" from mosquitto') === -1)
            console.log('PAGE ERROR: the config-removal confirm message is wrong (got "' + (dc1 && dc1.msg) + '")');
        if (JSON.stringify(dc1.buttons) !== JSON.stringify(['Remove?', 'Cancel']))
            console.log('PAGE ERROR: the config-removal confirm buttons are wrong: ' + JSON.stringify(dc1.buttons));
    }
    // Cancel: the daemon card must still be there (reversible before it applies)
    await clickConfBtn(1);
    await wait(300);
    const cfCancel = await page.evaluate(() => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const cards = sec ? Array.from(sec.querySelectorAll(':scope > .p-card')) : [];
        return {
            confirmGone: !document.querySelector('.ucm-modal .ucm-confirm'),
            daemonStill: cards.some((c) => c.textContent.includes('preseed') || c.textContent.includes('daemon:')),
            cardCount: cards.length,
        };
    });
    if (!cfCancel.confirmGone)
        console.log('PAGE ERROR: the config-removal confirm row survived a Cancel (round 48f)');
    else if (!cfCancel.daemonStill || cfCancel.cardCount !== 7)
        console.log('PAGE ERROR: a Cancelled config removal still removed the value (round 48f — it must be reversible before it applies): ' + JSON.stringify(cfCancel));
    // Confirm: the daemon card vanishes (its last value gone -> top-level wipe)
    await clickConfTrash('preseed');
    await wait(400);
    await clickConfBtn(0);
    await wait(900);
    const cf2 = await page.evaluate(() => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const cards = sec ? Array.from(sec.querySelectorAll(':scope > .p-card')) : [];
        return {
            cardCount: cards.length,
            confirmGone: !document.querySelector('.ucm-modal .ucm-confirm'),
            daemonGone: !cards.some((c) => c.textContent.includes('preseed') || c.textContent.includes('daemon:')),
            toast: document.body.textContent.includes('Value removed'),
            noError: !document.querySelector('.ucm-modal .p-status-label--negative'),
        };
    });
    if (!cf2 || cf2.cardCount !== 6 || !cf2.daemonGone)
        console.log('PAGE ERROR: removing the last value of a top-level key did not drop the card (' + JSON.stringify(cf2) + ', round 48f — the emptied branch must be wiped, not left as a ghost tree)');
    if (!cf2 || !cf2.confirmGone)
        console.log('PAGE ERROR: the config-removal confirm row is still up after the change settled (round 48f)');
    if (!cf2 || !cf2.toast)
        console.log('PAGE ERROR: the value removal did not toast (round 48b)');
    if (!cf2 || !cf2.noError)
        console.log('PAGE ERROR: a config removal left an error chip (round 48b)');
    await page.screenshot({ path: path.join(SHOTS, '13s-config-yaml-after-remove.png') });
    // 48f-rev: INTERMEDIATE-node wipe (the reported ghost). `listeners` holds
    // two sibling subtrees (default.port, tls.cert); removing the last leaf of
    // listeners.default must unset the emptied `listeners.default` node and
    // leave the sibling `tls` intact — NOT the whole `listeners` top key, and
    // NOT just the leaf (which snapd would leave as a hollow "default:" line).
    await clickConfTrash('port');
    await wait(400);
    const dcMid = await page.evaluate(() => {
        const c = document.querySelector('.ucm-modal .ucm-confirm');
        if (!c) return null;
        return {
            msg: c.querySelector('.ucm-confirm__msg') ? c.querySelector('.ucm-confirm__msg').textContent.trim() : null,
            buttons: Array.from(c.querySelectorAll('button')).map((x) => x.textContent.trim()),
        };
    });
    if (!dcMid || dcMid.msg.indexOf('Remove "listeners.default.port" from mosquitto') === -1)
        console.log('PAGE ERROR: the intermediate-node removal confirm message is wrong (got ' + JSON.stringify(dcMid && dcMid.msg) + ')');
    else if (JSON.stringify(dcMid.buttons) !== JSON.stringify(['Remove?', 'Cancel']))
        console.log('PAGE ERROR: the intermediate-node removal confirm buttons are wrong: ' + JSON.stringify(dcMid.buttons));
    await clickConfBtn(0);
    await wait(900);
    const cfMid = await page.evaluate(() => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const card = Array.from(sec.querySelectorAll(':scope > .p-card')).find((c) => c.textContent.includes('listeners'));
        const txt = card ? card.textContent : '';
        const cards = sec ? Array.from(sec.querySelectorAll(':scope > .p-card')) : [];
        return {
            cardCount: cards.length,
            listenersCard: !!card,
            defaultGone: txt.indexOf('default:') === -1,
            tlsKept: txt.indexOf('tls:') !== -1 && txt.indexOf('cert:') !== -1,
            confirmGone: !document.querySelector('.ucm-modal .ucm-confirm'),
        };
    });
    if (!cfMid.listenersCard)
        console.log('PAGE ERROR: removing listeners.default.port wiped the whole listeners key (the sibling tls must survive, round 48f-rev): ' + JSON.stringify(cfMid));
    else if (!cfMid.defaultGone)
        console.log('PAGE ERROR: the emptied intermediate node listeners.default was left as a hollow "default:" line (round 48f-rev): ' + JSON.stringify(cfMid));
    else if (!cfMid.tlsKept)
        console.log('PAGE ERROR: the sibling listeners.tls subtree was lost when listeners.default was removed (round 48f-rev): ' + JSON.stringify(cfMid));
    else if (!cfMid.confirmGone)
        console.log('PAGE ERROR: the intermediate-node confirm row is still up after the change settled (round 48f-rev)');
    await page.keyboard.down('Escape'); await page.keyboard.up('Escape');
    await wait(200);

    // ---- 48g. In-place EDITING of config values (renderer-only; the same
    // core.snaps.confSet the add form uses — chunk-E type inference, the
    // configure hook, the settle + re-fetch + re-render idiom all apply).
    // The value text is the affordance (47c): click -> a prefilled input
    // (single-line) or textarea (multiline) + a Save button (multiline only,
    // Enter is a newline there); ENTER saves, ESC cancels (the editor stops
    // the Esc so the modal stays open); an empty value is rejected with
    // "Enter a value" (48e wording); an UNCHANGED value sends NOTHING (no
    // pointless hook run). The mock's private __store carries the VERBATIM
    // socket payload (strings — inference is main.js, integration-locked);
    // confStore()/confPuts() let these drives assert it.
    await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const mc = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'mosquitto');
        mc.querySelectorAll('.ucm-actions button')[0].click(); // the gear
    });
    await wait(600);
    const clickConfLeaf = (keyName) => page.evaluate((keyName) => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const leaf = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((l) => {
            const k = l.querySelector('.ucm-conf__key');
            return k && k.textContent.trim().replace(/:$/, '') === keyName;
        });
        leaf.querySelector('.ucm-conf__editable').click();
    }, keyName);
    // Drive 1: ESC cancels. Re-add daemon.preseed (the 48f drive above
    // removed it), click its value -> a prefilled TEXTAREA editor (multiline)
    // with a Save button + keyboard hint, the trash hidden; Esc closes ONLY
    // the editor (the modal stays) and the value is untouched.
    // The add form's single-line <input> strips newlines from .value (HTML
    // IDL) — so a multiline seed must first expand the field to the textarea
    // (the 48c document icon), exactly as a user pasting a block would.
    await page.evaluate(() => {
        document.querySelector('.ucm-conf-formsec .ucm-conf-form__iconbtn').click();
    });
    await wait(100);
    await page.evaluate(() => {
        const k = document.querySelector('.ucm-conf-formsec #cfgk');
        k.value = 'daemon.preseed';
        const v = document.querySelector('.ucm-conf-formsec #cfgv');
        v.value = '{\n  "restore": true\n}';
        document.querySelector('.ucm-conf-formsec .ucm-conf-form__save').click();
    });
    await wait(1000);
    await clickConfLeaf('preseed');
    await wait(150);
    const ed1 = await page.evaluate(() => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const grp = sec.querySelector('#ucmConfEditGroup');
        const ta = grp ? grp.querySelector('textarea.ucm-conf__editinp') : null;
        const inp = grp ? grp.querySelector('input.ucm-conf__editinp') : null;
        const leaf = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((l) => {
            const k = l.querySelector('.ucm-conf__key');
            return k && k.textContent.trim().replace(/:$/, '') === 'preseed';
        });
        return {
            hasGrp: !!grp,
            isTextarea: !!(ta && !ta.hidden),
            inputHidden: !!(inp && inp.hidden),
            prefill: ta ? ta.value : null,
            saveBtn: grp ? !!grp.querySelector('.ucm-conf__editsave:not([hidden])') : false,
            hint: grp ? (grp.querySelector('.ucm-conf__edithint') || {}).textContent || null : null,
            trashHidden: leaf ? !!leaf.querySelector('.ucm-iconbtn[hidden]') : null,
            taW: ta ? Math.round(ta.getBoundingClientRect().width) : null,
            taH: ta ? Math.round(ta.getBoundingClientRect().height) : null,
            taLH: ta ? parseFloat(getComputedStyle(ta).lineHeight) : null,
        };
    });
    if (!ed1 || !ed1.hasGrp || !ed1.isTextarea || ed1.inputHidden !== true)
        console.log('PAGE ERROR: clicking the multiline value did not open the prefilled textarea editor (' + JSON.stringify(ed1) + ', round 48g)');
    if (!ed1 || ed1.prefill !== '{\n  "restore": true\n}')
        console.log('PAGE ERROR: the multiline editor is not prefilled with the current value (' + JSON.stringify(ed1 && ed1.prefill) + ', round 48g)');
    if (!ed1 || !ed1.saveBtn)
        console.log('PAGE ERROR: the multiline editor is missing its Save button (Enter is a newline there, round 48g)');
    if (!ed1 || !ed1.hint || ed1.hint.indexOf('Esc') === -1 || ed1.hint.indexOf('Enter saves') !== -1)
        console.log('PAGE ERROR: the multiline editor hint is wrong (Enter is a newline in a textarea — no Enter-save) (' + JSON.stringify(ed1 && ed1.hint) + ', round 48g2)');
    if (!ed1 || !ed1.taW || ed1.taW < 550)
        console.log('PAGE ERROR: the multiline editor is not filling its row (textarea ' + (ed1 && ed1.taW) + 'px, round 48g2 — the width:auto ~20ch sliver)');
    if (!ed1 || !ed1.taLH || !ed1.taH || ed1.taH < ed1.taLH * 6 || ed1.taH > ed1.taLH * 8)
        console.log('PAGE ERROR: the multiline editor is not twice the content height (height ' + (ed1 && ed1.taH) + ' for a 3-line value at ' + (ed1 && ed1.taLH) + 'px/line, round 48g3)');
    if (!ed1 || ed1.trashHidden !== true)
        console.log('PAGE ERROR: the trash is still visible while the value is being edited (round 48g)');
    await page.screenshot({ path: path.join(SHOTS, '13w-config-edit-multiline.png') });
    await page.keyboard.press('Escape');
    await wait(150);
    const ed2 = await page.evaluate(() => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        if (!sec) return { editorGone: true, modalStill: false, pre: null, trashBack: null, stillEditable: null };
        const leaf = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((l) => {
            const k = l.querySelector('.ucm-conf__key');
            return k && k.textContent.trim().replace(/:$/, '') === 'preseed';
        });
        const pre = leaf ? leaf.querySelector('.ucm-conf__multi') : null;
        return {
            editorGone: !sec.querySelector('#ucmConfEditGroup'),
            modalStill: !!document.querySelector('.ucm-modal'),
            pre: pre ? pre.textContent : null,
            trashBack: leaf ? !leaf.querySelector('.ucm-iconbtn[hidden]') : null,
            stillEditable: !!(leaf && leaf.querySelector('.ucm-conf__editable')),
        };
    });
    if (!ed2 || !ed2.editorGone)
        console.log('PAGE ERROR: Esc did not close the config editor (round 48g)');
    if (!ed2 || !ed2.modalStill)
        console.log('PAGE ERROR: Esc closed the whole config modal instead of the editor (round 48g — the editor must stopPropagation)');
    if (!ed2 || ed2.pre !== '{\n  "restore": true\n}')
        console.log('PAGE ERROR: a cancelled edit changed the value (round 48g): ' + JSON.stringify(ed2 && ed2.pre));
    if (!ed2 || ed2.trashBack !== true || ed2.stillEditable !== true)
        console.log('PAGE ERROR: after cancelling the edit the value row did not restore (' + JSON.stringify(ed2) + ', round 48g)');
    // 48g2: the SAVE BUTTON must save (regression: 48g's blur-abandon treated
    // the button click's blur as "focus left the editor" and discarded the
    // edit before the click's doSave() ran — "save does not actually save").
    await clickConfLeaf('preseed');
    await wait(150);
    await page.evaluate(() => {
        const ta = document.querySelector('.ucm-modal #ucmConfEditGroup textarea.ucm-conf__editinp');
        ta.value = '{\n  "restore": true,\n  "x": 1\n}';
        ta.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await page.click('.ucm-modal #ucmConfEditGroup .ucm-conf__editsave'); // REAL mouse click: mousedown focuses the button -> textarea blur (relatedTarget) -> the 48g2 guard must let it through
    await wait(1000);
    const ed2c = await page.evaluate(async () => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const leaf = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((l) => {
            const k = l.querySelector('.ucm-conf__key');
            return k && k.textContent.trim().replace(/:$/, '') === 'preseed';
        });
        const store = await window.__mockCore.snaps.confStore('mosquitto');
        return {
            pre: leaf ? (leaf.querySelector('.ucm-conf__multi') || {}).textContent || null : null,
            editorGone: !sec.querySelector('#ucmConfEditGroup'),
            toast: document.body.textContent.includes('Value updated'),
            storePreseed: (store && store.daemon && store.daemon.preseed) || null,
        };
    });
    if (!ed2c || ed2c.pre !== '{\n  "restore": true,\n  "x": 1\n}')
        console.log('PAGE ERROR: the multiline SAVE button did not save the change (round 48g2 — the blur on the button click must not abandon the edit): ' + JSON.stringify(ed2c && ed2c.pre));
    if (!ed2c || ed2c.storePreseed !== '{\n  "restore": true,\n  "x": 1\n}')
        console.log('PAGE ERROR: the save-button edit PUT did not reach the socket with the new value (round 48g2): ' + JSON.stringify(ed2c && ed2c.storePreseed));
    if (!ed2c || !ed2c.editorGone)
        console.log('PAGE ERROR: the editor survived a successful save-button save (round 48g2)');
    if (!ed2c || !ed2c.toast)
        console.log('PAGE ERROR: the save-button edit did not toast "Value updated" (round 48g2)');
    // Drive 2: ENTER saves a single-line value. The tree shows the new value,
    // the "Value updated" toast fires, and the mock's private store (the
    // VERBATIM socket payload) carries the STRING the user typed.
    await clickConfLeaf('persistence_file');
    await wait(150);
    const ed3 = await page.evaluate(() => {
        const grp = document.querySelector('.ucm-modal #ucmConfEditGroup');
        const inp = grp ? grp.querySelector('input.ucm-conf__editinp') : null;
        return {
            isInput: !!(inp && !inp.hidden),
            prefill: inp ? inp.value : null,
            saveHidden: grp ? !!grp.querySelector('.ucm-conf__editsave[hidden]') : false,
            focused: !!(inp && document.activeElement === inp),
        };
    });
    if (!ed3 || !ed3.isInput || ed3.prefill !== 'mosquitto.db')
        console.log('PAGE ERROR: clicking the single-line value did not open a prefilled input editor (' + JSON.stringify(ed3) + ', round 48g)');
    if (!ed3 || ed3.saveHidden !== true)
        console.log('PAGE ERROR: the single-line editor shows a Save button (Enter saves there, round 48g)');
    if (!ed3 || ed3.focused !== true)
        console.log('PAGE ERROR: the single-line editor did not take focus (' + JSON.stringify(ed3) + ', round 48g)');
    const ed3b = await page.evaluate(() => {
        const grp = document.querySelector('.ucm-modal #ucmConfEditGroup');
        return { hint: grp ? (grp.querySelector('.ucm-conf__edithint') || {}).textContent || null : null };
    });
    if (!ed3b || ed3b.hint !== 'Enter saves — Esc cancels')
        console.log('PAGE ERROR: the single-line editor hint is wrong (' + JSON.stringify(ed3b && ed3b.hint) + ', round 48g2)');
    await page.evaluate(() => {
        const inp = document.querySelector('.ucm-modal #ucmConfEditGroup input.ucm-conf__editinp');
        inp.value = 'mosquitto.db2';
        inp.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await page.keyboard.press('Enter');
    await wait(1000);
    const ed4 = await page.evaluate(() => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const leaf = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((l) => {
            const k = l.querySelector('.ucm-conf__key');
            return k && k.textContent.trim().replace(/:$/, '') === 'persistence_file';
        });
        return {
            val: leaf ? (leaf.querySelector('.ucm-conf__val') || {}).textContent || null : null,
            editorGone: !sec.querySelector('#ucmConfEditGroup'),
            toast: document.body.textContent.includes('Value updated'),
            noError: !document.querySelector('.ucm-modal .p-status-label--negative'),
        };
    });
    if (!ed4 || ed4.val !== 'mosquitto.db2')
        console.log('PAGE ERROR: the Enter save did not update the value in the tree (' + JSON.stringify(ed4) + ', round 48g)');
    if (!ed4 || !ed4.editorGone)
        console.log('PAGE ERROR: the editor survived a successful save (round 48g)');
    if (!ed4 || !ed4.toast)
        console.log('PAGE ERROR: the in-place edit did not toast "Value updated" (round 48g)');
    if (!ed4 || !ed4.noError)
        console.log('PAGE ERROR: the in-place edit left an error chip (round 48g)');
    const ed5 = await page.evaluate(async () => window.__mockCore.snaps.confStore('mosquitto'));
    if (!ed5 || ed5.persistence_file !== 'mosquitto.db2')
        console.log('PAGE ERROR: the edit PUT did not carry the string value over the socket (' + JSON.stringify(ed5 && ed5.persistence_file) + ', round 48g)');
    await page.screenshot({ path: path.join(SHOTS, '13x-config-after-edit.png') });
    // Drive 3: an EMPTY edit is rejected with exactly "Enter a value" (the
    // 48e wording) — the editor stays, the value is untouched.
    await clickConfLeaf('persistence_file');
    await wait(150);
    await page.evaluate(() => {
        const inp = document.querySelector('.ucm-modal #ucmConfEditGroup input.ucm-conf__editinp');
        inp.value = '';
        inp.dispatchEvent(new Event('input', { bubbles: true }));
    });
    const ed6a = await page.evaluate(() => window.__mockCore.snaps.confPuts());
    await page.keyboard.press('Enter');
    await wait(300);
    const ed6 = await page.evaluate(() => {
        const grp = document.querySelector('.ucm-modal #ucmConfEditGroup');
        return {
            stillEditor: !!grp,
            isErr: grp ? grp.classList.contains('is-error') : false,
            msg: grp ? (grp.querySelector('.p-form-validation__message') || {}).textContent || '' : '',
            puts: window.__mockCore.snaps.confPuts(),
        };
    });
    if (!ed6 || !ed6.stillEditor || !ed6.isErr || ed6.msg !== 'Enter a value')
        console.log('PAGE ERROR: an empty in-place edit was not rejected with "Enter a value" (' + JSON.stringify(ed6) + ', round 48g)');
    if (!ed6 || ed6.puts !== ed6a)
        console.log('PAGE ERROR: a rejected empty edit still sent a config PUT (round 48g)');
    await page.keyboard.press('Escape');
    await wait(150);
    const ed6b = await page.evaluate(async () => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const leaf = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((l) => {
            const k = l.querySelector('.ucm-conf__key');
            return k && k.textContent.trim().replace(/:$/, '') === 'persistence_file';
        });
        const store = await window.__mockCore.snaps.confStore('mosquitto');
        return {
            editorGone: !sec.querySelector('#ucmConfEditGroup'),
            val: leaf ? (leaf.querySelector('.ucm-conf__val') || {}).textContent || null : null,
            stored: store.persistence_file,
        };
    });
    if (!ed6b || ed6b.val !== 'mosquitto.db2' || ed6b.stored !== 'mosquitto.db2')
        console.log('PAGE ERROR: a rejected empty edit changed the stored value (round 48g): ' + JSON.stringify(ed6b));
    if (!ed6b || !ed6b.editorGone)
        console.log('PAGE ERROR: Esc did not close the editor after a rejected empty save (round 48g)');
    // 48g2: click Save on an UNCHANGED multiline value — the relatedTarget
    // guard lets the click through, the no-op guard sends nothing, the editor
    // closes cleanly and the value is untouched.
    await clickConfLeaf('preseed');
    await wait(150);
    const ed10 = await page.evaluate(() => window.__mockCore.snaps.confPuts());
    await page.click('.ucm-modal #ucmConfEditGroup .ucm-conf__editsave'); // REAL mouse click: mousedown focuses the button -> textarea blur (relatedTarget) -> the 48g2 guard must let it through
    await wait(400);
    const ed11 = await page.evaluate(async () => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const leaf = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((l) => {
            const k = l.querySelector('.ucm-conf__key');
            return k && k.textContent.trim().replace(/:$/, '') === 'preseed';
        });
        const store = await window.__mockCore.snaps.confStore('mosquitto');
        return {
            puts: await window.__mockCore.snaps.confPuts(),
            editorGone: !sec.querySelector('#ucmConfEditGroup'),
            pre: leaf ? (leaf.querySelector('.ucm-conf__multi') || {}).textContent || null : null,
            storePreseed: (store && store.daemon && store.daemon.preseed) || null,
        };
    });
    if (!ed11 || ed11.puts !== ed10)
        console.log('PAGE ERROR: clicking Save on an unchanged multiline value still sent a PUT (round 48g2)');
    if (!ed11 || !ed11.editorGone || ed11.pre !== '{\n  "restore": true,\n  "x": 1\n}' || ed11.storePreseed !== '{\n  "restore": true,\n  "x": 1\n}')
        console.log('PAGE ERROR: the unchanged save-button click did not close the editor cleanly (' + JSON.stringify(ed11) + ', round 48g2)');
    // Drive 4: an UNCHANGED value sends nothing — no PUT, no hook run.
    await clickConfLeaf('persistence_file');
    await wait(150);
    const ed8 = await page.evaluate(() => window.__mockCore.snaps.confPuts());
    await page.keyboard.press('Enter');
    await wait(400);
    const ed9 = await page.evaluate(async () => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-sec');
        const leaf = Array.from(sec.querySelectorAll('.ucm-conf__leaf')).find((l) => {
            const k = l.querySelector('.ucm-conf__key');
            return k && k.textContent.trim().replace(/:$/, '') === 'persistence_file';
        });
        return {
            puts: await window.__mockCore.snaps.confPuts(),
            editorGone: !sec.querySelector('#ucmConfEditGroup'),
            val: leaf ? (leaf.querySelector('.ucm-conf__val') || {}).textContent || null : null,
        };
    });
    if (!ed9 || ed9.puts !== ed8)
        console.log('PAGE ERROR: an unchanged value still sent a config PUT (round 48g — a no-op save must not run the configure hook)');
    if (!ed9 || !ed9.editorGone || ed9.val !== 'mosquitto.db2')
        console.log('PAGE ERROR: the no-op save did not close the editor cleanly (' + JSON.stringify(ed9) + ', round 48g)');
    // 48g3: the height cap — a 20-line value must open at the 16-row cap
    // (~300px), well above the old 8-row (~170px) box, and not viewport
    // absurd (the 900px kiosk + the modal body scroll keep it sane).
    // The form may already be in textarea mode (drive 1's icon click) — an
    // unconditional toggle would flip it BACK to the single-line input, whose
    // value setter strips newlines (the 48g gotcha). Make the mode idempotent.
    await page.evaluate(() => {
        const v = document.querySelector('.ucm-conf-formsec #cfgv');
        if (v.tagName === 'INPUT') document.querySelector('.ucm-conf-formsec .ucm-conf-form__iconbtn').click();
    });
    await wait(100);
    await page.evaluate(() => {
        const k = document.querySelector('.ucm-conf-formsec #cfgk');
        k.value = 'tall_block';
        const v = document.querySelector('.ucm-conf-formsec #cfgv');
        v.value = Array.from({ length: 20 }, (_, i) => 'line' + i).join('\n');
        document.querySelector('.ucm-conf-formsec .ucm-conf-form__save').click();
    });
    await wait(1000);
    await clickConfLeaf('tall_block');
    await wait(150);
    const edTall = await page.evaluate(() => {
        const grp = document.querySelector('.ucm-modal #ucmConfEditGroup');
        const ta = grp ? grp.querySelector('textarea.ucm-conf__editinp') : null;
        return {
            isTa: !!(ta && !ta.hidden),
            lines: ta ? ta.value.split('\n').length : null,
            h: ta ? Math.round(ta.getBoundingClientRect().height) : null,
            lh: ta ? parseFloat(getComputedStyle(ta).lineHeight) : null,
        };
    });
    if (!edTall || !edTall.isTa || edTall.lines !== 20)
        console.log('PAGE ERROR: the 20-line value did not open the prefilled textarea (' + JSON.stringify(edTall) + ', round 48g3)');
    if (!edTall || !edTall.lh || edTall.h < edTall.lh * 14 || edTall.h > edTall.lh * 18)
        console.log('PAGE ERROR: the tall multiline editor is not at the 16-row cap (height ' + (edTall && edTall.h) + ' at ' + (edTall && edTall.lh) + 'px/line, round 48g3)');
    await page.screenshot({ path: path.join(SHOTS, '13y-config-edit-tall.png') });
    await page.keyboard.press('Escape'); // close the editor (the modal stays for the final Esc)
    await wait(150);
    await page.keyboard.down('Escape'); await page.keyboard.up('Escape');
    await wait(200);

    // single-line VALUE; the suru document icon expands the value into a
    // multiline textarea (and back); Save appends the key to the tree.
    await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const mc = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'mosquitto');
        mc.querySelectorAll('.ucm-actions button')[0].click(); // the gear
    });
    await wait(600);
    const cf3 = await page.evaluate(() => {
        const box = document.querySelector('.ucm-modal');
        const sec = box.querySelector('.ucm-conf-formsec');
        const icon = sec ? sec.querySelector('.ucm-conf-form__iconbtn i') : null;
        const keyW = sec ? sec.querySelector('#cfgk').getBoundingClientRect().width : null;
        const valW = sec ? sec.querySelector('#cfgv').getBoundingClientRect().width : null;
        const baseCards = box.querySelectorAll('.ucm-conf-sec > .p-card').length;
        const keyInp = sec.querySelector('#cfgk');
        const valInp = sec.querySelector('#cfgv');
        const saveBtn = sec.querySelector('.ucm-conf-form__save');
        const sameLine = keyInp && valInp ? Math.abs(keyInp.getBoundingClientRect().top - valInp.getBoundingClientRect().top) < 4 : false;
        const saveBelow = keyInp && saveBtn ? (saveBtn.getBoundingClientRect().top - keyInp.getBoundingClientRect().bottom) > 0 : false;
        return {
            baseCards,
            sameLine,
            saveBelow,
            formCard: !!sec.querySelector('.p-card .ucm-conf-form'),
            keyHelp: !!sec.querySelector('#cfgkGroup .p-form-help-text'),
            valHelp: !!sec.querySelector('#cfgvGroup .p-form-help-text'),
            secHead: sec && sec.querySelector('.ucm-info__sec') ? sec.querySelector('.ucm-info__sec').textContent.trim() : null,
            keyId: sec ? !!sec.querySelector('#cfgk') : false,
            valIsInput: sec ? !!sec.querySelector('#cfgv') && sec.querySelector('#cfgv').tagName === 'INPUT' : false,
            iconBg: icon ? getComputedStyle(icon).backgroundImage : '',
            keyW, valW,
            saveText: sec ? (sec.querySelector('.ucm-conf-form__save') || {}).textContent : null,
        };
    });
    if (!cf3 || cf3.secHead !== 'Add configuration')
        console.log('PAGE ERROR: no Add configuration section (' + (cf3 && cf3.secHead) + ', round 48c)');
    if (!cf3 || !cf3.keyId || !cf3.valIsInput)
        console.log('PAGE ERROR: the add-config form does not start as key + single-line value (' + JSON.stringify(cf3) + ', round 48c)');
    if (!cf3 || !/suru-document\.svg/.test(cf3.iconBg || ''))
        console.log('PAGE ERROR: the value field is not beside the suru document icon (' + (cf3 && cf3.iconBg) + ', round 48c)');
    // 48g4: the VALUE is the wider field (it carries the big multiline
    // content) — 48d's "key is the dominant field" is reversed. The GROUPS
    // are 1.3:1, but the value group also holds the ~40px document icon, so
    // the visible input diff is ~27px (not the 107px the old key-side diff
    // was) — pin the direction with a 15px floor.
    if (!cf3 || !(cf3.keyW > 0 && cf3.valW > 0 && (cf3.valW - cf3.keyW) >= 15))
        console.log('PAGE ERROR: the value field is not the dominant (wider) field on the one-line row (key ' + cf3.keyW + ' value ' + cf3.valW + ' diff ' + (cf3.keyW - cf3.valW) + ', round 48g4)');
    if (!cf3 || cf3.sameLine !== true)
        console.log('PAGE ERROR: the key and value fields are not on the same line (round 48d)');
    if (!cf3 || cf3.saveBelow !== true)
        console.log('PAGE ERROR: the Add value button is not below the key/value line (round 48d)');
    if (!cf3 || cf3.saveText !== 'Add value')
        console.log('PAGE ERROR: the save button is not labeled "Add value" (' + (cf3 && cf3.saveText) + ', round 48c)');
    if (!cf3 || !cf3.formCard)
        console.log('PAGE ERROR: the add-config form is not wrapped in a card like the rest of the popup (round 48c2)');
    if (!cf3 || cf3.keyHelp !== false)
        console.log('PAGE ERROR: the Key field still carries its help text (round 48c2)');
    if (!cf3 || cf3.valHelp !== true)
        console.log('PAGE ERROR: the Value field lost its help text (round 48c2)');
    await page.evaluate(() => { const b = document.querySelector('.ucm-modal__body'); if (b) b.scrollTop = b.scrollHeight; });
    await wait(150);
    await page.screenshot({ path: path.join(SHOTS, '13t-config-add-form.png') });

    // Expand to multiline: hover (arm the p-tooltip), then click — the input
    // becomes a textarea, the icon swaps to the collapse glyph, AND the tooltip
    // must NOT linger (a click fires neither blur nor mouseleave, so the
    // p-tooltip message stays display:block otherwise — the 48c2 fix hides it).
    const tipEl = await page.$('.ucm-conf-form__iconbtn');
    await tipEl.hover();
    await wait(150);
    await tipEl.click();
    await wait(150);
    const cf4 = await page.evaluate(() => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-formsec');
        const icon = sec.querySelector('.ucm-conf-form__iconbtn i');
        const ta = sec.querySelector('#cfgv');
        const t = sec.querySelector('.ucm-conf-form__iconbtn .p-tooltip__message');
        return {
            isTextarea: ta ? ta.tagName === 'TEXTAREA' : false,
            iconClass: icon ? icon.className : null,
            label: sec.querySelector('.ucm-conf-form__vlabel') ? sec.querySelector('.ucm-conf-form__vlabel').textContent.trim() : null,
            tipHidden: t ? getComputedStyle(t).display === 'none' : false,
        };
    });
    if (!cf4 || !cf4.tipHidden)
        console.log('PAGE ERROR: the document-icon tooltip does not hide after the click (round 48c2)');
    if (!cf4 || !cf4.isTextarea)
        console.log('PAGE ERROR: clicking the document icon did not expand the value to multiline (' + JSON.stringify(cf4) + ', round 48c)');
    if (!cf4 || !/p-icon--collapse/.test(cf4.iconClass || ''))
        console.log('PAGE ERROR: the icon did not swap to the collapse glyph when expanded (' + (cf4 && cf4.iconClass) + ', round 48c)');
    await page.evaluate(() => {
        const ta = document.querySelector('.ucm-conf-formsec #cfgv');
        ta.value = '{\n  "test": true\n}';
        ta.dispatchEvent(new Event('input', { bubbles: true }));
    });
    await wait(100);
    const cf4b = await page.evaluate(() => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-formsec');
        return { label: sec.querySelector('.ucm-conf-form__vlabel') ? sec.querySelector('.ucm-conf-form__vlabel').textContent.trim() : null };
    });
    if (!cf4b || !/multiline/.test(cf4b.label) || !/3 lines/.test(cf4b.label))
        console.log('PAGE ERROR: the multiline label does not count the pasted lines (' + (cf4b && cf4b.label) + ', round 48c)');
    await page.evaluate(() => { const b = document.querySelector('.ucm-modal__body'); if (b) b.scrollTop = b.scrollHeight; });
    await wait(150);
    await page.screenshot({ path: path.join(SHOTS, '13u-config-add-multiline.png') });

    // Collapse back to the single line.
    await page.evaluate(() => { document.querySelector('.ucm-conf-form__iconbtn').click(); });
    await wait(150);
    const cf4c = await page.evaluate(() => {
        const sec = document.querySelector('.ucm-modal .ucm-conf-formsec');
        return { isInput: sec.querySelector('#cfgv').tagName === 'INPUT', icon: sec.querySelector('.ucm-conf-form__iconbtn i').className };
    });
    if (!cf4c || !cf4c.isInput || !/p-icon--document/.test(cf4c.icon))
        console.log('PAGE ERROR: clicking the collapse icon did not restore the single-line value (' + JSON.stringify(cf4c) + ', round 48c)');

    // Save a dotted key + value via ENTER -> it joins the tree as a new card
    // (48e: the form submits on Enter).
    await page.evaluate(() => {
        const k = document.querySelector('.ucm-conf-formsec #cfgk');
        k.value = 'max_inflight_messages';
        const v = document.querySelector('.ucm-conf-formsec #cfgv');
        v.value = '2048';
        v.focus();
    });
    await page.keyboard.press('Enter');
    await wait(1000);
    const cf5 = await page.evaluate(() => {
        const box = document.querySelector('.ucm-modal');
        const cards = box.querySelectorAll('.ucm-conf-sec > .p-card');
        return {
            cardCount: cards.length,
            hasNew: box.querySelector('.ucm-conf-sec').textContent.includes('max_inflight_messages'),
            toast: document.body.textContent.includes('Value added'),
            noError: !document.querySelector('.ucm-modal .p-status-label--negative'),
        };
    });
    if (!cf5 || cf5.cardCount !== cf3.baseCards + 1 || !cf5.hasNew)
        console.log('PAGE ERROR: saving the new key did not add exactly one card to the tree (base ' + (cf3 && cf3.baseCards) + ', now ' + (cf5 && cf5.cardCount) + ', round 48c)');
    if (!cf5 || !cf5.toast)
        console.log('PAGE ERROR: the add did not toast (round 48c)');
    if (!cf5 || !cf5.noError)
        console.log('PAGE ERROR: the add left an error chip (round 48c)');
    await page.evaluate(() => { const b = document.querySelector('.ucm-modal__body'); if (b) b.scrollTop = b.scrollHeight; });
    await wait(150);
    await page.screenshot({ path: path.join(SHOTS, '13v-config-after-add.png') });
    // 48e: an empty value shows exactly "Enter a value" (no parenthetical),
    // and the "Add value" button STILL saves (the button path is preserved).
    await page.evaluate(() => {
        const k = document.querySelector('.ucm-conf-formsec #cfgk');
        k.value = 'empty_test';
        const v = document.querySelector('.ucm-conf-formsec #cfgv');
        if (v) v.value = '';
        document.querySelector('.ucm-conf-formsec .ucm-conf-form__save').click();
    });
    await wait(300);
    const cf6 = await page.evaluate(() => {
        const msg = document.querySelector('.ucm-conf-formsec #cfgvGroup .p-form-validation__message');
        return { msg: msg ? msg.textContent.trim() : null, hasCard: !!Array.from(document.querySelectorAll('.ucm-conf-sec > .p-card')).find((c) => c.textContent.includes('empty_test')) };
    });
    if (!cf6 || cf6.msg !== 'Enter a value')
        console.log('PAGE ERROR: the empty-value message is not exactly "Enter a value" (' + (cf6 && cf6.msg) + ', round 48e)');
    if (!cf6 || cf6.hasCard)
        console.log('PAGE ERROR: an empty value was saved anyway (round 48e)');
    // 48d: a validation error is NOT a dead end — the user may have typed into
    // the field by accident and never meant to save. The error must clear (a)
    // when the field is edited into a valid state, and (b) when focus leaves
    // the field, WITHOUT any successful save.
    const d1 = await page.evaluate(async () => {
        const q = (s) => document.querySelector(s);
        const k = q('.ucm-conf-formsec #cfgk'), v = q('.ucm-conf-formsec #cfgv');
        const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
        const state = () => ({
            kErr: !!k.closest('.p-form__group').classList.contains('is-error'),
            kMsg: (k.closest('.p-form__group').querySelector('.p-form-validation__message') || {}).textContent || '',
            vErr: !!v.closest('.p-form__group').classList.contains('is-error'),
            vMsg: (v.closest('.p-form__group').querySelector('.p-form-validation__message') || {}).textContent || '',
        });
        const out = {};
        // Seed BOTH errors by attempting an INVALID save (bad key + empty
        // value) — nothing is saved; both fields now show their error.
        k.value = 'BAD KEY!'; v.value = '';
        q('.ucm-conf-formsec .ucm-conf-form__save').click();
        await sleep(150);
        out.seed = state();
        // (a) the VALUE error clears when the field is edited into a valid
        // state (no save).
        v.value = 'x'; v.dispatchEvent(new Event('input', { bubbles: true })); await sleep(50);
        out.a = state();
        // (b) the KEY error clears when focus leaves the field (blur) — the
        // field is left invalid, but the error is gone.
        k.dispatchEvent(new Event('blur')); await sleep(50);
        out.b = state();
        // leave the form clean for the next (button_added) drive
        k.value = ''; v.value = '';
        return out;
    });
    if (!d1)
        console.log('PAGE ERROR: the 48d form-error dismiss drive did not run');
    else {
        if (!d1.seed || !d1.seed.kErr || !d1.seed.vErr)
            console.log('PAGE ERROR: the invalid save did not seed both form errors (round 48d): ' + JSON.stringify(d1.seed));
        if (!d1.a || d1.a.vErr || d1.a.vMsg !== '')
            console.log('PAGE ERROR: the value error did not clear when the field was made valid (input) (round 48d): ' + JSON.stringify(d1.a));
        if (!d1.b || d1.b.kErr || d1.b.kMsg !== '')
            console.log('PAGE ERROR: the key error did not clear when focus left the field (blur) (round 48d): ' + JSON.stringify(d1.b));
    }
    await page.evaluate(() => {
        const k = document.querySelector('.ucm-conf-formsec #cfgk');
        k.value = 'button_added';
        const v = document.querySelector('.ucm-conf-formsec #cfgv');
        v.value = '42';
        document.querySelector('.ucm-conf-formsec .ucm-conf-form__save').click();
    });
    await wait(1000);
    const cf7 = await page.evaluate(() => {
        const cards = Array.from(document.querySelectorAll('.ucm-conf-sec > .p-card'));
        return { hasButton: cards.some((c) => c.textContent.includes('button_added')) };
    });
    if (!cf7 || !cf7.hasButton)
        console.log('PAGE ERROR: the "Add value" button no longer saves (round 48e)');
    await page.keyboard.down('Escape'); await page.keyboard.up('Escape');
    await wait(200);

    // ---- 4c. Round 47: two interface-card-style cards replace the
    // scrollable table. Card 1 "OS" = the model-assertion system snaps
    // (round-46b definition — the harness mock's model lists
    // core24/snapd/kernel-noble/gadget), Card 2 "Installed Snaps" =
    // everything else. Both alphabetical (live /v2/snaps order is not
    // stable). Columns: Snap | Version / Rev | Track/Channel | Actions —
    // the old Status/Type columns are gone, and no cell keeps a title
    // tooltip (the Track/Channel one was redundant).
    const snCards = await page.evaluate(() => {
        const cards = Array.from(document.querySelectorAll('#snapsCards > .p-card'));
        const titles = cards.map((c) => (c.querySelector('.p-card__header .p-heading--5') || {}).textContent || null);
        const rowsOf = (i) => (cards[i] || {}).querySelectorAll ? Array.from(cards[i].querySelectorAll('tbody tr')) : [];
        const namesOf = (trs) => trs.map((r) => (r.cells && r.cells[0] ? r.cells[0].textContent.trim() : null));
        const sys = rowsOf(0);
        const inst = rowsOf(1);
        const osHeads = cards[0] ? Array.from(cards[0].querySelectorAll('thead th')).map((th) => th.textContent.trim()) : null;
        const instHeads = cards[1] ? Array.from(cards[1].querySelectorAll('thead th')).map((th) => th.textContent.trim()) : null;
        const counts = cards.map((c) => (c.querySelector('.p-card__header .ucm-ifaces-card__counts') || {}).textContent || null);
        const osTitle = (cards[0] || {}).querySelector ? cards[0].querySelector('.ucm-snaps-card__title') : null;
        const osTitleCs = osTitle ? getComputedStyle(osTitle) : null;
        const firstTd = sys.length ? sys[0].cells[0] : null;
        const firstTdCs = firstTd ? getComputedStyle(firstTd) : null;
        // round 47c: the only title tooltips left in the table are the
        // name cells (the 'Show snap info' click affordance). Everything
        // else (esp. the old Track/Channel one) must be tooltip-free.
        let badTitle = 0, nameTitle = 0;
        cards.forEach((c) => c.querySelectorAll('tbody td').forEach((td) => {
            const t = td.getAttribute('title') || '';
            if (!t) return;
            if (t === 'Show snap info') nameTitle++;
            else badTitle++;
        }));
        return {
            count: cards.length, titles, counts,
            osNames: namesOf(sys), instNames: namesOf(inst),
            osRowLen: sys.map((r) => r.cells ? r.cells.length : -1),
            instRowLen: inst.map((r) => r.cells ? r.cells.length : -1),
            osHeads, instHeads,
            badTitle, nameTitle,
            titleSize: osTitleCs ? osTitleCs.fontSize : null,
            titlePadTop: osTitleCs ? osTitleCs.paddingTop : null,
            nameFam: firstTdCs ? firstTdCs.fontFamily : null,
            nameWt: firstTdCs ? firstTdCs.fontWeight : null,
            nameColor: firstTdCs ? firstTdCs.color : null,
            legacyWrap: !!document.querySelector('.ucm-table-wrap.ucm-snaps-table'),
            oldBody: !!document.querySelector('#snapsBody'),
            // round 47j: the store-search placeholder leads with snaps that
            // suit Ubuntu Core (no htop / firefox examples).
            searchPh: (document.querySelector('#snapSearchName') || {}).placeholder || null,
        };
    });
    if (snCards.count !== 2) console.log('PAGE ERROR: snaps page must have exactly two cards (' + snCards.count + ')');
    else {
        if (snCards.titles[0] !== 'OS' || snCards.titles[1] !== 'Installed Snaps')
            console.log('PAGE ERROR: card captions wrong (' + JSON.stringify(snCards.titles) + ', want ["OS","Installed Snaps"])');
        if (JSON.stringify(snCards.osNames) !== JSON.stringify(['core24', 'gadget', 'kernel-noble', 'snapd']))
            console.log('PAGE ERROR: OS card rows wrong (' + JSON.stringify(snCards.osNames) + ', want the four model system snaps, alphabetical)');
        if (JSON.stringify(snCards.instNames) !== JSON.stringify(['core22', 'firefox', 'htop', 'mosquitto', 'nextcloud', 'old-tool', 'snap-store']))
            console.log('PAGE ERROR: Installed Snaps rows not alphabetical (' + JSON.stringify(snCards.instNames) + ')');
        if (JSON.stringify(snCards.osHeads) !== JSON.stringify(['Snap', 'Version / Rev', 'Track/Channel', 'Actions']))
            console.log('PAGE ERROR: card table columns wrong (' + JSON.stringify(snCards.osHeads) + ')');
        if (JSON.stringify(snCards.instHeads) !== JSON.stringify(['Snap', 'Version / Rev', 'Track/Channel', 'Actions']))
            console.log('PAGE ERROR: Installed card columns wrong (' + JSON.stringify(snCards.instHeads) + ')');
        if (snCards.osRowLen.some((n) => n !== 4) || snCards.instRowLen.some((n) => n !== 4))
            console.log('PAGE ERROR: rows must have 4 cells (Status/Type dropped) os=' + JSON.stringify(snCards.osRowLen) + ' inst=' + JSON.stringify(snCards.instRowLen));
        if (snCards.badTitle !== 0) console.log('PAGE ERROR: a non-name cell still carries a title tooltip (' + snCards.badTitle + ' — the Track/Channel tooltip was dropped)');
        if (snCards.nameTitle !== 11) console.log('PAGE ERROR: snap-name info affordance missing (title on ' + snCards.nameTitle + ' of 11 name cells, want 11 — round 47c)');
        if (snCards.titleSize !== '16.8px') console.log('PAGE ERROR: card title is not the ifaces-card 1.05rem size (' + snCards.titleSize + ')');
        if (snCards.titlePadTop !== '0px') console.log('PAGE ERROR: card heading keeps the bundle padding-top (' + snCards.titlePadTop + ')');
        if (snCards.nameWt !== '600') console.log('PAGE ERROR: snap name is not semibold like the interface identity column (weight ' + snCards.nameWt + ', round 47b)');
        if (snCards.nameFam && /mono/i.test(snCards.nameFam)) console.log('PAGE ERROR: snap name still uses a monospace font (' + snCards.nameFam + ', round 47b)');
        if (snCards.nameColor !== 'rgb(59, 59, 59)') console.log('PAGE ERROR: snap name color is not the softened #3b3b3b (' + (snCards.nameColor || 'n/a') + ', round 47c)');
        if (snCards.counts[0] !== '4 snaps' || snCards.counts[1] !== '7 snaps')
            console.log('PAGE ERROR: card meta counts wrong (' + JSON.stringify(snCards.counts) + ', want ["4 snaps","7 snaps"])');
        if (snCards.legacyWrap) console.log('PAGE ERROR: the old scrollable table wrap (.ucm-table-wrap.ucm-snaps-table) is still in the DOM');
        const wantPh = 'e.g. mqtt broker, rocketchat, nextcloud — full-text, Enter runs the search';
        if (snCards.searchPh !== wantPh) console.log('PAGE ERROR: store-search placeholder is not the Ubuntu-Core examples (' + JSON.stringify(snCards.searchPh) + ', round 47j)');
        if (snCards.oldBody) console.log('PAGE ERROR: the old #snapsBody table is still in the DOM');
    }
    await page.screenshot({ path: path.join(SHOTS, '13a-snaps-cards.png'), fullPage: true });
    // ---- 4c. installed-snaps table + remove-confirm card (alignment) ----
    // htop is a non-system snap -> shows Config/Refresh/Remove row actions.
    await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const htop = rows.find((r) => r.textContent.includes('htop'));
        if (!htop) throw new Error('htop row missing');
        const btn = htop.querySelector('.ucm-iconbtn[aria-label^="Remove"]'); // icon-only: no text to match
        if (!btn) throw new Error('Remove button missing');
        btn.click();
    });
    await wait(800); // still inside the 1.2s settle window -> card is up
    // round 47: the confirm card anchors after the cards (below the fold in
    // the .ucm-main scroller) — scroll it into view for the shot.
    await page.evaluate(() => document.querySelector('.ucm-main').scrollTo({ top: 99999 }));
    await wait(200);
    await page.screenshot({ path: path.join(SHOTS, '13-remove-confirm.png'), fullPage: true });
    // 48h2 regression guard: the remove confirm is a MAIN-PAGE confirm, so it
    // is the SINGLE integrated flex row — the message and the confirm button
    // share a vertical centre (bundle's .p-button margin-bottom used to shift
    // the buttons above centre, making the text look bottom-aligned). This also
    // pins the 48h2 revert: if the page confirm regressed to the two-row layout
    // (message above the button row), msg/btn would no longer share a centre.
    const align = await page.evaluate(() => {
        const box = document.querySelector('.ucm-confirm');
        const msg = document.querySelector('.ucm-confirm__msg');
        const btn = document.querySelector('.ucm-confirm button');
        if (!box || !msg || !btn) return { error: 'confirm row not found' };
        const c = (n) => { const r = n.getBoundingClientRect(); return (r.top + r.bottom) / 2; };
        return { msg: c(msg), btn: c(btn), delta: Math.abs(c(msg) - c(btn)) };
    });
    if (align.error) console.log('PAGE ERROR: ' + align.error);
    else if (align.delta > 3) console.log('PAGE ERROR: the main-page (remove) confirm is not the single integrated row — message and button must share a vertical centre (delta=' + align.delta.toFixed(1) + 'px, round 48h2)');
    // 48i: the remove confirm button is "Remove?" (no snap name) — the message
    // already names the snap, and a static label can't line-wrap.
    const rmBtns = await page.evaluate(() => {
        const box = document.querySelector('.ucm-confirm');
        return box ? Array.from(box.querySelectorAll('button')).map((b) => b.textContent.trim()) : null;
    });
    if (JSON.stringify(rmBtns) !== JSON.stringify(['Remove?', 'Cancel']))
        console.log('PAGE ERROR: the remove confirm button is not "Remove?" (it must not carry the redundant snap name, round 48i): ' + JSON.stringify(rmBtns));
    // ---- 4c-busy. Round T-fix14: clicking Remove? must swap the button to
    // the BUSY state (Removing… + is-processing + the spinning
    // .p-icon--spinner) while the change runs — the mock's remove settles at
    // 1.2s, so ~900ms after the click we are mid-flight.
    await page.evaluate(() => {
        const box = document.querySelector('.ucm-confirm');
        if (!box) throw new Error('remove confirm row missing');
        Array.from(box.querySelectorAll('button')).find((x) => x.textContent.trim() === 'Remove?').click();
    });
    await wait(900);
    const busy2 = await page.evaluate(() => {
        const box = document.querySelector('.ucm-confirm');
        if (!box) return { error: 'confirm row gone (settle too fast?)' };
        const b = Array.from(box.querySelectorAll('button'))[0];
        const sp = b.querySelector('.p-icon--spinner');
        const cs = sp ? getComputedStyle(sp) : null;
        return {
            text: b.textContent.trim(),
            processing: b.classList.contains('is-processing'),
            spin: !!sp,
            animName: cs ? cs.animationName : null,
            spinImg: cs ? cs.backgroundImage : null,
            h: +b.getBoundingClientRect().height.toFixed(1),
            ws: getComputedStyle(b).whiteSpace,
            centerDiff: (function () { const tb = b.getBoundingClientRect(); const sb = sp ? sp.getBoundingClientRect() : null; return sb ? +(((sb.top + sb.bottom) / 2) - ((tb.top + tb.bottom) / 2)).toFixed(1) : null; })(),
        };
    });
    if (busy2.error) console.log('PAGE ERROR: ' + busy2.error + ' (round T-fix14)');
    else {
        if (busy2.text !== 'Removing…') console.log('PAGE ERROR: the busy Remove button does not read Removing (got ' + JSON.stringify(busy2.text) + ', round T-fix14)');
        if (!busy2.processing) console.log('PAGE ERROR: the busy Remove button lacks is-processing (round T-fix14)');
        if (!busy2.spin) console.log('PAGE ERROR: the busy Remove button has no .p-icon--spinner (round T-fix14)');
        else if (busy2.animName !== 'spin') console.log('PAGE ERROR: the remove spinner is not the bundle spin animation (got ' + busy2.animName + ', round T-fix14)');
        if ((busy2.spinImg || '').indexOf('data:image/svg+xml') === -1) console.log('PAGE ERROR: the remove spinner has no SVG glyph (round T-fix14)');
        else if ((busy2.spinImg || '').indexOf('hsl(0%2C0%%2C100%)') === -1) console.log('PAGE ERROR: the remove spinner glyph is not the WHITE variant (black on the red button would be invisible; background ' + busy2.spinImg.slice(0,60) + '…, round T-fix14)');
    }
    if (!busy2.error) {
        // round T-fix15: the busy Remove? confirm button must ALSO stay on one
        // line (label + spinner). It sits in a wide flex row (no fixed table
        // cell) so it was never starved, but the nowrap + geometry guards lock
        // that so it can never regress to a wrapped spinner.
        if (busy2.ws !== 'nowrap') console.log('PAGE ERROR: the busy Remove? button is not white-space:nowrap (got ' + JSON.stringify(busy2.ws) + ', round T-fix15)');
        if (busy2.spin) {
            if (!(busy2.h >= 32 && busy2.h <= 40)) console.log('PAGE ERROR: the busy Remove? button wrapped to two lines (height ' + busy2.h + 'px, want ~36 one line, round T-fix15)');
            if (busy2.centerDiff == null || Math.abs(busy2.centerDiff) > 8) console.log('PAGE ERROR: the Remove? spinner is not on the label line (centre delta ' + JSON.stringify(busy2.centerDiff) + 'px, round T-fix15)');
        }
    }
    await page.screenshot({ path: path.join(SHOTS, '12-remove-busy.png'), fullPage: true });
    // The drive ran a REAL remove — the mock's 1.2s settle filters htop OUT
    // of SNAPS. Wait past it, restore the seed entry, and RE-ENTER the view
    // (the house idiom) so the table re-reads: the later 4d/4f drives need
    // htop again, and this proves the pristine state at the same time (the
    // settle took the confirm row down and no spinner survives anywhere).
    await wait(900); // past the 1.2s mock remove settle
    await page.evaluate(() => { window.__mockCore.snaps.__restoresnap('htop'); });
    await page.click('.ucm-side a[data-view="dashboard"]');
    await wait(400);
    await page.click('.ucm-side a[data-view="snaps"]');
    await wait(700);
    const busyGone = await page.evaluate(() => ({
        confirmGone: !document.querySelector('.ucm-confirm'),
        spinGone: !Array.from(document.querySelectorAll('.p-icon--spinner')).some((s) => !s.closest('#keymapRestart') && s.offsetParent !== null), // round KM: the (hidden) overlay spinner is not a leftover
        htopBack: !!Array.from(document.querySelectorAll('#snapsCards .ucm-snaps-name')).find((n) => n.textContent.trim() === 'htop'),
    }));
    if (!busyGone.confirmGone) console.log('PAGE ERROR: the remove confirm row is still up after the change settled (round T-fix14)');
    if (!busyGone.spinGone) console.log('PAGE ERROR: a .p-icon--spinner survived the settled remove (round T-fix14)');
    if (!busyGone.htopBack) console.log('PAGE ERROR: the harness restore failed — htop is missing from the installed card (round T-fix14)');
    // dismiss the confirm card so it does not affect later shots
    await page.evaluate(() => {
        const box = document.querySelector('.ucm-confirm');
        if (box) box.remove();
    });

    // ---- 4d. Round 34: icon-only actions column (suru glyphs + Vanilla
    // tooltips), round 46b tiers (system = Refresh+Revert, non-model base
    // loses Config), round 47 cards. Every action is a textless icon button
    // (label lives in data-tooltip / aria-label; the CSS-only
    // .p-tooltip__message child is display:none until hover/focus).
    // Active snap htop -> 5 icons in order gear/refresh/revert/power-black/
    // trash; disabled snap old-tool (live status "installed") -> red power +
    // "Enable" (round 47 dropped the Status column — the red icon + label
    // carry the disabled state).

    const col = await page.evaluate(() => {
        const rowOf = (n) => Array.from(document.querySelectorAll('#snapsCards tbody tr'))
            .find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === n);
        const h = rowOf('htop'); const o = rowOf('old-tool');
        if (!h || !o) return { error: 'htop/old-tool row missing' };
        const k = rowOf('core24'); const g = rowOf('gadget'); const kn = rowOf('kernel-noble'); const c22 = rowOf('core22'); const nc = rowOf('nextcloud'); const ss = rowOf('snap-store');
        const iconList = (r) => r ? Array.from(r.querySelectorAll('.ucm-iconbtn')).map((b) => { const i = b.querySelector('i'); return i ? i.className : ''; }) : null;
        const hbtns = Array.from(h.querySelectorAll('.ucm-iconbtn'));
        const obtns = Array.from(o.querySelectorAll('.ucm-iconbtn'));
        const strip = (b) => { const c = b.cloneNode(true); const m = c.querySelector('.p-tooltip__message'); if (m) m.remove(); return c.textContent.trim(); };
        const bg = (b, cls) => { const i = b && b.querySelector('i.' + cls); return i ? getComputedStyle(i).backgroundImage : null; };
        const hPow = hbtns.find((b) => b.querySelector('i.p-icon--power'));
        const oPow = obtns.find((b) => b.querySelector('i.p-icon--power'));
        const oEn = obtns.find((b) => (b.getAttribute('aria-label') || '').startsWith('Enable'));
        return {
            hCount: hbtns.length, oCount: obtns.length,
            sysCore: iconList(k), sysGadget: iconList(g), sysKernel: iconList(kn), baseC22: iconList(c22), localNc: iconList(nc), requiredSs: iconList(ss),
            hTextless: hbtns.length > 0 && hbtns.every((b) => strip(b) === ''),
            hTooltips: hbtns.map((b) => (b.getAttribute('data-tooltip') || '').length > 0),
            hAria: hbtns.map((b) => (b.getAttribute('aria-label') || '').length > 0),
            hIcons: hbtns.map((b) => { const i = b.querySelector('i'); return i ? i.className : ''; }),
            hPowerImg: bg(hPow, 'p-icon--power'),
            hRefreshImg: bg(hbtns[1], 'p-icon--refresh'),
            hRevertImg: bg(hbtns[2], 'p-icon--revert'),
            hDeleteImg: bg(hbtns[4], 'p-icon--delete'),
            oPowerImg: bg(oPow, 'p-icon--power'),
            oEnableLabel: oEn ? oEn.getAttribute('aria-label') : null,
            msgDisplay: hbtns[0] ? getComputedStyle(hbtns[0].querySelector('.p-tooltip__message')).display : null,
            btnPadL: hbtns[0] ? getComputedStyle(hbtns[0]).paddingLeft : null,
            // round 47b: disabled state is the amber NAME now (Status column
            // gone) — old-tool is disabled in the mock, htop is not.
            oNameColor: getComputedStyle(o.cells[0]).color,
            hNameColor: getComputedStyle(h.cells[0]).color,
            // icon top offset inside its button + the button height, px: round-44c
            // regression - the four suru icons had no bundle vertical-align, so they
            // fell to the text baseline ~2px ABOVE the hover-square centre (the
            // bundle's own p-icons, incl. p-icon--delete, are centred by a
            // vertical-align nudge). All five must be uniform AND centred.
            // (Round 47: the old red disabled badge is gone with the Status
            // column — the red power icon + Enable label are the status now,
            // both still asserted below.)
            iTop: hbtns.map((b) => +((b.querySelector('i').getBoundingClientRect().top) - (b.getBoundingClientRect().top)).toFixed(2)),
            btnH: hbtns[0] ? +getComputedStyle(hbtns[0]).height : null,
        };
    });
    if (col.error) console.log('PAGE ERROR: ' + col.error);
    else {
        if (col.hCount !== 5 || col.oCount !== 5) console.log('PAGE ERROR: actions count (htop=' + col.hCount + ' old-tool=' + col.oCount + ', want 5/5)');
        if (!col.hTextless) console.log('PAGE ERROR: action button still carries text (icon-only violated)');
        if (!col.hTooltips.every(Boolean) || !col.hAria.every(Boolean)) console.log('PAGE ERROR: an action is missing its tooltip/aria label');
        const wantIcons = ['p-icon--settings', 'p-icon--refresh', 'p-icon--revert', 'p-icon--power', 'p-icon--delete'];
        if (JSON.stringify(col.hIcons) !== JSON.stringify(wantIcons)) console.log('PAGE ERROR: action icons wrong or out of order (' + col.hIcons + ')');
        if (!(col.hPowerImg || '').includes('suru-power.svg')) console.log('PAGE ERROR: enabled power icon is not the black suru-power.svg (' + col.hPowerImg + ')');
        if (!(col.hRefreshImg || '').includes('suru-sync.svg')) console.log('PAGE ERROR: refresh icon is not the suru sync glyph (' + col.hRefreshImg + ')');
        if (!(col.hRevertImg || '').includes('suru-undo.svg')) console.log('PAGE ERROR: revert icon is not the suru undo glyph (' + col.hRevertImg + ')');
        if (!(col.hDeleteImg || '').includes('suru-delete.svg')) console.log('PAGE ERROR: remove icon is not the suru trash glyph (' + col.hDeleteImg + ')');
        if (!(col.oPowerImg || '').includes('suru-power-red.svg')) console.log('PAGE ERROR: disabled power icon is not the red suru-power-red.svg (' + col.oPowerImg + ')');
        if (!(col.oEnableLabel || '').startsWith('Enable')) console.log('PAGE ERROR: disabled snap action is not Enable (' + col.oEnableLabel + ')');
        if (col.oNameColor !== 'rgb(179, 107, 0)') console.log('PAGE ERROR: disabled snap name is not the caution amber (' + col.oNameColor + ', want rgb(179, 107, 0) — the round-47b state cue)');
        if (col.hNameColor === 'rgb(179, 107, 0)') console.log('PAGE ERROR: enabled snap name is tinted (' + col.hNameColor + ' — amber must mark DISABLED only, round 47b)');
        if (col.msgDisplay !== 'none') console.log('PAGE ERROR: tooltip message visible before hover (display=' + col.msgDisplay + ')');
        if (col.btnPadL !== '0px') console.log('PAGE ERROR: icon button horizontal padding not zeroed (' + col.btnPadL + ')');
        // round 46: system snaps (base/core/kernel/gadget/snapd) get ONLY
        // Refresh + Revert — snapd refuses config (500 'type base'),
        // disable and remove (400) on them, so no gear/power/trash icons.
        // round 46b: SYSTEM snaps (model-assertion declared: top-level base +
        // gadget/kernel/snapd entries) -> exactly Refresh + Revert.
        if (!col.sysCore || JSON.stringify(col.sysCore) !== JSON.stringify(['p-icon--refresh', 'p-icon--revert']))
            console.log('PAGE ERROR: system snap core24 actions wrong (' + JSON.stringify(col.sysCore) + ', want exactly [refresh, revert], round 46b)');
        // round 47j: LOCAL (x-revision) builds are never refreshed from the
        // store (the daemon would 400 'no updates available') — the row must
        // omit the Refresh icon. gadget = the local SYSTEM case (Revert only);
        // nextcloud = the local tier-3 app case (settings/revert/power/delete).
        if (!col.sysGadget || JSON.stringify(col.sysGadget) !== JSON.stringify(['p-icon--revert']))
            console.log('PAGE ERROR: local system snap gadget still offers a store refresh (' + JSON.stringify(col.sysGadget) + ', want exactly [revert] — round 47j)');
        if (!col.localNc || JSON.stringify(col.localNc) !== JSON.stringify(['p-icon--settings', 'p-icon--revert', 'p-icon--power', 'p-icon--delete']))
            console.log('PAGE ERROR: local app nextcloud still offers a store refresh (' + JSON.stringify(col.localNc) + ', want [settings, revert, power, delete] — round 47j)');
        // round 47k: model-`presence: required` snaps are used by the model —
        // snapd refuses their removal, so the row must omit the trash icon
        // (snap-store is required in the mock model; htop is not and keeps
        // the full five, pinning the drop's scope).
        if (!col.requiredSs || JSON.stringify(col.requiredSs) !== JSON.stringify(['p-icon--settings', 'p-icon--refresh', 'p-icon--revert', 'p-icon--power']))
            console.log('PAGE ERROR: model-required snap-store still offers Remove (' + JSON.stringify(col.requiredSs) + ', want [settings, refresh, revert, power] — round 47k)');
        if (!col.sysKernel || JSON.stringify(col.sysKernel) !== JSON.stringify(['p-icon--refresh', 'p-icon--revert']))
            console.log('PAGE ERROR: system snap kernel actions wrong (' + JSON.stringify(col.sysKernel) + ', want exactly [refresh, revert], round 46b)');
        // tier 2: a base-type snap the model does NOT declare keeps
        // Refresh/Revert/Disable/Remove, only loses Config.
        if (!col.baseC22 || JSON.stringify(col.baseC22) !== JSON.stringify(['p-icon--refresh', 'p-icon--revert', 'p-icon--power', 'p-icon--delete']))
            console.log('PAGE ERROR: non-model base core22 actions wrong (' + JSON.stringify(col.baseC22) + ', want [refresh, revert, power, delete] — no config, round 46b)');
                if (!col.iTop || col.iTop.some((v) => v !== col.iTop[0])) console.log('PAGE ERROR: row icon boxes not vertically uniform in their buttons (offsets ' + JSON.stringify(col.iTop) + ' px, round 44c)');
        else if (col.btnH) { var c44 = (col.btnH - 16) / 2; if (col.iTop.some((v) => Math.abs(v - c44) > 1)) console.log('PAGE ERROR: row icons not centred in their buttons (offsets ' + JSON.stringify(col.iTop) + ' px, want ' + c44.toFixed(2) + ' +-1 - the suru icons lost the bundle vertical-align nudge, round 44c)'); }
    }
    await page.screenshot({ path: path.join(SHOTS, '13b-snaps-actions.png'), fullPage: true });

    // ---- 4f. Round 47c: clicking a snap NAME opens the snap-info modal.
    // The data is the single-snap GET /v2/snaps/{name} (the harness mock's
    // core.snaps.info already returns it). Assert the card's contents, then
    // close it (backdrop) so later steps see a clean table.
    await page.evaluate(() => {
        const name = Array.from(document.querySelectorAll('#snapsCards .ucm-snaps-name'))
            .find((n) => n.textContent.trim() === 'htop');
        if (!name) throw new Error('htop name cell missing');
        name.click();
    });
    await wait(600); // async info fetch + render
    const info = await page.evaluate(() => {
        const modal = document.querySelector('.ucm-modal');
        const body = modal ? modal.querySelector('.ucm-info') : null;
        const card = modal ? modal.querySelector('.ucm-modal__card') : null;
        const t = (sel) => body && (body.querySelector(sel) || {}).textContent || null;
        const descEl = body ? body.querySelector('.ucm-info__desc') : null;
        // section order (round 47d): the description must come BEFORE the
        // first fact table. Compare real DOM order (a flat .ucm-info__sec /
        // .ucm-kv sequence) — the Description sec precedes the first .ucm-kv.
        const seq = body ? Array.from(body.querySelectorAll('.ucm-info__sec, .ucm-kv')) : [];
        const descIdx = seq.findIndex((e) => e.classList.contains('ucm-info__sec') && e.textContent.trim() === 'Description');
        const firstKvIdx = seq.findIndex((e) => e.classList.contains('ucm-kv'));
        // the 80-char token must sit on ONE line (its Range width <= the
        // description container width — the 52rem card guarantee)
        let tok = null;
        if (descEl) {
            const tokStr = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
            const node = descEl.firstChild;
            const idx = node ? node.data.indexOf(tokStr) : -1;
            if (node && idx >= 0) {
                const rng = document.createRange();
                rng.setStart(node, idx);
                rng.setEnd(node, idx + tokStr.length);
                tok = { boxW: Math.round(rng.getBoundingClientRect().width), descW: Math.round(descEl.clientWidth), lineH: Math.round(getComputedStyle(descEl).lineHeight) };
            }
        }
        const closeIc = modal ? modal.querySelector('.ucm-info__close') : null;
        const pb = body ? body.querySelector('.ucm-pub-badge') : null;
        const dd = (label) => {
            if (!body) return null;
            for (const div of body.querySelectorAll('.ucm-kv > div')) {
                if ((div.querySelector('dt') || {}).textContent === label)
                    return (div.querySelector('dd') || {}).textContent;
            }
            return null;
        };
        const ddEl = (label) => {
            if (!body) return null;
            for (const div of body.querySelectorAll('.ucm-kv > div')) {
                if ((div.querySelector('dt') || {}).textContent === label)
                    return div.querySelector('dd');
            }
            return null;
        };
        return {
            shown: !!body,
            title: t('.ucm-info__name'), id: t('.ucm-info__id'),
            summary: t('.ucm-info__summary'),
            chip0: (body && body.querySelector('.ucm-info__chips .p-status-label') || {}).textContent || null,
            version: dd('Version'), channel: (ddEl('Track/Channel') && (ddEl('Track/Channel').querySelector('.ucm-mono') || {}).textContent || '').trim(), publisher: dd('Publisher'), lastChanged: dd('Last changed'),
            website: dd('Website'), source: dd('Source'),
            hasDesc: !!t('.ucm-info__desc'),
            descPlain: (t('.ucm-info__desc') || '').includes('**') ? 'STILL-MARKDOWN' : 'plain',
            // the kiosk is a fixed 900px-tall display — the card must fit
            // fully (head pinned, body scrolls) instead of clipping
            inViewport: card ? (card.getBoundingClientRect().top >= 0 && card.getBoundingClientRect().bottom <= window.innerHeight) : false,
            cardW: card ? Math.round(card.getBoundingClientRect().width) : null,
            closeFilter: closeIc ? getComputedStyle(closeIc).filter : null,
            descIdx, firstKvIdx, tok,
            pubBadgeChar: pb ? pb.textContent : null,
            pubBadgeColor: pb ? getComputedStyle(pb).color : null,
            pubBadgeSize: pb ? getComputedStyle(pb).fontSize : null,
            divPresent: body ? !!body.querySelector('.ucm-info__div') : false,
        };
    });
    if (!info.shown) console.log('PAGE ERROR: clicking a snap name did not open the snap-info modal');
    else {
        if (info.title !== 'Host resources monitor') console.log('PAGE ERROR: info modal title wrong (' + info.title + ')');
        if (info.id !== 'htop') console.log('PAGE ERROR: info modal real name wrong (' + info.id + ')');
        if (info.summary !== 'Interactive ps') console.log('PAGE ERROR: info modal summary wrong (' + info.summary + ')');
        if (info.chip0 !== 'active') console.log('PAGE ERROR: info modal status chip wrong (' + info.chip0 + ')');
        if (info.version !== '3.3.0 (5533)') console.log('PAGE ERROR: info modal version wrong (' + info.version + ')');
        if (info.lastChanged !== '20.10.2026') console.log('PAGE ERROR: the info modal Last changed is not the current channel\u2019s released-at, date only (got ' + JSON.stringify(info.lastChanged) + ', want 20.10.2026 — round LASTCH)');
        if (info.channel !== 'latest/stable') console.log('PAGE ERROR: info modal track/channel wrong (' + info.channel + ')');
        if (info.publisher !== 'htop-dev\u272A') console.log('PAGE ERROR: info modal publisher wrong (want the name + a star, got ' + JSON.stringify(info.publisher) + ')');
        if (info.pubBadgeChar !== '\u272A') console.log('PAGE ERROR: starred publisher is not the yellow star glyph (got ' + JSON.stringify(info.pubBadgeChar) + ', round 47e)');
        if (info.pubBadgeColor !== 'rgb(217, 164, 0)') console.log('PAGE ERROR: star badge is not the yellow (--ucm-yellow) (got ' + info.pubBadgeColor + ', round 47e)');
        if (info.pubBadgeSize !== '20.8px') console.log('PAGE ERROR: publisher badge is not the enlarged 1.3rem size (got ' + info.pubBadgeSize + ', round 47f)');
        if (info.divPresent !== true) console.log('PAGE ERROR: no divider between the description and the technical info (round 47e)');
        if (info.website !== 'https://htop.dev') console.log('PAGE ERROR: info modal website link wrong (' + info.website + ')');
        if (info.source !== 'https://github.com/vt100/htop') console.log('PAGE ERROR: info modal source link wrong (' + info.source + ')');
        if (!info.hasDesc) console.log('PAGE ERROR: info modal has no description section');
        else if (info.descPlain !== 'plain') console.log('PAGE ERROR: info modal description still carries markdown');
        if (info.inViewport !== true) console.log('PAGE ERROR: info modal card does not fit the 900px kiosk viewport (head pinned + body must scroll)');
        if (!(info.cardW >= 750)) console.log('PAGE ERROR: info modal card is not the wide 52rem size (width ' + info.cardW + 'px, want >=750 — 80 chars/line, round 47d)');
        if (!/brightness\(0\)\s+invert\(1\)/.test(info.closeFilter || '')) console.log('PAGE ERROR: info modal close icon is not whitened (filter ' + info.closeFilter + ', round 47d)');
        if (!(info.descIdx >= 0 && info.firstKvIdx > info.descIdx)) console.log('PAGE ERROR: description is not above the technical info (descIdx ' + info.descIdx + ' firstKvIdx ' + info.firstKvIdx + ', round 47d)');
        if (!info.tok) console.log('PAGE ERROR: the 80-char token line is not found in the description');
        else if (info.tok.boxW > info.tok.descW) console.log('PAGE ERROR: the 80-char line wraps (' + info.tok.boxW + 'px > ' + info.tok.descW + 'px container — card too narrow, round 47d)');
    }
    await page.screenshot({ path: path.join(SHOTS, '13c-snap-info.png') });
    // round 47e: Esc closes the modal (focus is on the close button, so the
    // keydown bubbles to the modal box)
    await page.keyboard.down('Escape');
    await page.keyboard.up('Escape');
    await wait(200);
    const escGone = await page.evaluate(() => !document.querySelector('.ucm-modal'));
    if (!escGone) console.log('PAGE ERROR: Esc did not close the snap-info modal (round 47e)');

    // 4f2. a VERIFIED publisher (core24) -> the green CHECK, and core24 has no
    //      display title so the mono id line is absent — then Esc again.
    await page.evaluate(() => {
        const name = Array.from(document.querySelectorAll('#snapsCards .ucm-snaps-name'))
            .find((n) => n.textContent.trim() === 'core24');
        if (!name) throw new Error('core24 name cell missing');
        name.click();
    });
    await wait(600);
    const c24 = await page.evaluate(() => {
        const body = document.querySelector('.ucm-modal .ucm-info');
        const t = (sel) => body && (body.querySelector(sel) || {}).textContent || null;
        const dd = (label) => {
            if (!body) return null;
            for (const div of body.querySelectorAll('.ucm-kv > div'))
                if ((div.querySelector('dt') || {}).textContent === label) return (div.querySelector('dd') || {}).textContent;
            return null;
        };
        const pb = body ? body.querySelector('.ucm-pub-badge') : null;
        return { shown: !!body, title: t('.ucm-info__name'), hasId: !!t('.ucm-info__id') && t('.ucm-info__id') !== '',
                 publisher: dd('Publisher'), lastChanged: dd('Last changed'), badgeChar: pb ? pb.textContent : null,
                 badgeColor: pb ? getComputedStyle(pb).color : null,
                 divPresent: body ? !!body.querySelector('.ucm-info__div') : false };
    });
    if (!c24.shown) console.log('PAGE ERROR: clicking core24 did not open the snap-info modal');
    else {
        if (c24.title !== 'core24') console.log('PAGE ERROR: no-title snap shows the wrong modal title (' + c24.title + ')');
        if (c24.hasId) console.log('PAGE ERROR: a snap without a display title still shows a mono id line (round 47e)');
        if (c24.publisher !== 'Canonical\u2713') console.log('PAGE ERROR: verified publisher is not the name + a check (want ' + JSON.stringify('Canonical\u2713') + ', got ' + JSON.stringify(c24.publisher) + ')');
        if (c24.badgeChar !== '\u2713') console.log('PAGE ERROR: verified publisher is not the check glyph (got ' + JSON.stringify(c24.badgeChar) + ', round 47e)');
        if (c24.badgeColor !== 'rgb(14, 132, 32)') console.log('PAGE ERROR: check badge is not the positive green (got ' + c24.badgeColor + ', round 47e)');
        if (c24.lastChanged !== '—') console.log('PAGE ERROR: a snap with no store channels must keep Last changed = — (got ' + JSON.stringify(c24.lastChanged) + ', round LASTCH)');
        if (c24.divPresent !== true) console.log('PAGE ERROR: no divider before the technical info on a no-description snap (round 47e)');
    }
    await page.keyboard.down('Escape');
    await page.keyboard.up('Escape');
    await wait(200);
    const c24Gone = await page.evaluate(() => !document.querySelector('.ucm-modal'));
    if (!c24Gone) console.log('PAGE ERROR: Esc did not close the second snap-info modal (round 47e)');

    // ---- 4g. Round 47g: the channel switcher. A snap with store channels
    // (htop in the mock) shows a 'Switch channel' ghost button on the
    // Track/Channel row; a local snap (core24 — no store channels) shows a
    // quiet 'local' marker instead. The picker is a filterable,
    // track-grouped list; confirming issues a REFRESH with the channel
    // (`switch` is metadata-only and is never used).
    await page.evaluate(() => {
        const n = Array.from(document.querySelectorAll('#snapsCards .ucm-snaps-name'))
            .find((n) => n.textContent.trim() === 'htop');
        if (!n) throw new Error('htop name cell missing (4g)');
        n.click();
    });
    await wait(700); // info + store channel search (async)
    const sw = await page.evaluate(() => {
        const body = document.querySelector('.ucm-modal .ucm-info');
        const dd = (label) => { for (const d of body.querySelectorAll('.ucm-kv > div')) if ((d.querySelector('dt')||{}).textContent === label) return d.querySelector('dd'); return null; };
        const chDd = dd('Track/Channel');
        const btn = chDd ? chDd.querySelector('.ucm-info__switcher') : null;
        const chRow = chDd ? chDd.closest('.ucm-kv > div') : null;
        const verRow = dd('Version') ? dd('Version').closest('.ucm-kv > div') : null;
        return { hasSwitcher: !!btn, btnText: btn ? btn.textContent.trim() : null,
                 cur: chDd ? (chDd.querySelector('.ucm-mono')||{}).textContent.trim() : null,
                 switcherMarginBottom: btn ? getComputedStyle(btn).marginBottom : null,
                 chRowH: chRow ? chRow.getBoundingClientRect().height : null,
                 verRowH: verRow ? verRow.getBoundingClientRect().height : null };
    });
    if (!sw.hasSwitcher) console.log('PAGE ERROR: htop (has store channels) shows no Switch channel button');
    else {
        if (sw.btnText !== 'Switch channel') console.log('PAGE ERROR: switcher label wrong (' + sw.btnText + ')');
        if (sw.cur !== 'latest/stable') console.log('PAGE ERROR: channel value wrong before switch (' + sw.cur + ')');
        // round 47l: the switcher must NOT grow the Track/Channel row. The bundle
        // .p-button carries an 18.88px margin-bottom that used to leak onto it, so
        // the row jumped when the button replaced the 'Loading channels…' text.
        if (sw.switcherMarginBottom !== '0px') console.log('PAGE ERROR: the switcher button still carries the bundle .p-button bottom margin (' + sw.switcherMarginBottom + ', want 0px — round 47l)');
        if (sw.chRowH && sw.verRowH && Math.abs(sw.chRowH - sw.verRowH) > 1) console.log('PAGE ERROR: the Track/Channel row grows when the switcher button is drawn (chRow ' + sw.chRowH.toFixed(2) + ' vs reference row ' + sw.verRowH.toFixed(2) + ' — round 47l)');
        await page.evaluate(() => document.querySelector('.ucm-info__switcher').click());
        await wait(250);
        const pk = await page.evaluate(() => {
            const wrap = document.querySelector('.ucm-info__picker');
            if (!wrap) return { err: true };
            const items = Array.from(wrap.querySelectorAll('.ucm-info__chan'));
            const tracks = Array.from(wrap.querySelectorAll('.ucm-info__track')).map((t) => t.textContent.trim());
            const cur = items.find((i) => i.classList.contains('is-current'));
            const go = wrap.querySelector('.p-button--brand');
            return { items: items.length, tracks,
                     curText: cur ? cur.querySelector('.ucm-mono').textContent.trim() : null,
                     curDisabled: cur ? cur.disabled : null,
                     hasFilter: !!wrap.querySelector('.ucm-info__picker-filter'),
                     goDisabled: go ? go.disabled : true, goText: go ? go.textContent.trim() : null };
        });
        if (pk.err) console.log('PAGE ERROR: the channel picker panel did not open');
        else {
            if (pk.items !== 7) console.log('PAGE ERROR: picker item count wrong (' + pk.items + ', want 7 for htop)');
            if (JSON.stringify(pk.tracks) !== JSON.stringify(['3.2', '3.3', 'latest'])) console.log('PAGE ERROR: picker track grouping wrong (' + JSON.stringify(pk.tracks) + ')');
            if (pk.curText !== 'latest/stable' || pk.curDisabled !== true) console.log('PAGE ERROR: current channel not marked current+disabled (' + JSON.stringify({ t: pk.curText, d: pk.curDisabled }) + ')');
            if (!pk.hasFilter) console.log('PAGE ERROR: picker has no filter input');
            if (pk.goDisabled !== true) console.log('PAGE ERROR: the Switch CTA is enabled before a channel is selected');
            // filter narrows to the candidate channels only
            await page.type('.ucm-info__picker-filter', 'candidate');
            await wait(150);
            const flt = await page.evaluate(() => Array.from(document.querySelectorAll('.ucm-info__chan')).map((b) => b.querySelector('.ucm-mono').textContent.trim()));
            if (JSON.stringify(flt) !== JSON.stringify(['3.3/candidate', 'latest/candidate'])) console.log('PAGE ERROR: channel filter wrong (got ' + JSON.stringify(flt) + ')');
            await page.evaluate(() => { const fi = document.querySelector('.ucm-info__picker-filter'); fi.value = ''; fi.dispatchEvent(new Event('input', { bubbles: true })); });
            await wait(150);
            // select 3.3/candidate -> the CTA arms with the target
            await page.evaluate(() => {
                const it = Array.from(document.querySelectorAll('.ucm-info__chan'))
                    .find((b) => b.querySelector('.ucm-mono').textContent.trim() === '3.3/candidate');
                if (!it) throw new Error('3.3/candidate not in picker');
                it.click();
            });
            await wait(150);
            const selS = await page.evaluate(() => { const go = document.querySelector('.ucm-info__picker .p-button--brand'); return { goText: go.textContent.trim(), goDisabled: go.disabled }; });
            if (selS.goDisabled !== false || selS.goText !== 'Switch to 3.3/candidate') console.log('PAGE ERROR: CTA did not arm on selection (' + JSON.stringify(selS) + ')');
            await page.screenshot({ path: path.join(SHOTS, '13d-snap-info-picker.png') });
            // confirm -> REFRESH with channel settles -> the channel row shows
            // the new current channel and the panel collapses
            await page.evaluate(() => document.querySelector('.ucm-info__picker .p-button--brand').click());
    // ---- 4g-busy. Round T-fix17: while the channel switch runs (mock
    // refresh settles at 400ms), the Switch CTA must show the same BUSY
    // state as the snap Install / Remove buttons (round T-fix14): the
    // Vanilla is-processing class (opacity 1, not the .is-disabled 0.33
    // dim) + a spinning .p-icon--spinner in the WHITE variant + the
    // label swap. Read at ~150ms, inside the settle window.
    await wait(150);
    const swBusy = await page.evaluate(() => {
        const go = document.querySelector('.ucm-info__picker .p-button--brand');
        if (!go) return { error: 'picker gone (settle too fast?)' };
        const sp = go.querySelector('.p-icon--spinner');
        const cs = sp ? getComputedStyle(sp) : null;
        return {
            text: go.textContent.trim(),
            processing: go.classList.contains('is-processing'),
            opacity: getComputedStyle(go).opacity,
            spin: !!sp,
            animName: cs ? cs.animationName : null,
            animDur: cs ? cs.animationDuration : null,
            animIter: cs ? cs.animationIterationCount : null,
            spinImg: cs ? cs.backgroundImage : null,
        };
    });
    if (swBusy.error) console.log('PAGE ERROR: ' + swBusy.error + ' (round T-fix17)');
    else {
        if (swBusy.text !== 'Switching\u2026') console.log('PAGE ERROR: the busy Switch CTA does not read Switching (got ' + JSON.stringify(swBusy.text) + ', round T-fix17)');
        if (!swBusy.processing) console.log('PAGE ERROR: the busy Switch CTA lacks the Vanilla is-processing class (round T-fix17)');
        else if (swBusy.opacity !== '1') console.log('PAGE ERROR: the busy Switch CTA is dimmed (opacity ' + swBusy.opacity + ' - .is-processing must override the .is-disabled 0.33, round T-fix17)');
        if (!swBusy.spin) console.log('PAGE ERROR: the busy Switch CTA has no .p-icon--spinner (round T-fix17)');
        else {
            if (swBusy.animName !== 'spin') console.log('PAGE ERROR: the switch spinner is not the bundle spin animation (got ' + swBusy.animName + ', round T-fix17)');
            if (swBusy.animDur !== '1s' || swBusy.animIter !== 'infinite') console.log('PAGE ERROR: the switch spinner does not spin 1s infinite (got ' + swBusy.animDur + ' ' + swBusy.animIter + ', round T-fix17)');
            if ((swBusy.spinImg || '').indexOf('data:image/svg+xml') === -1) console.log('PAGE ERROR: the switch spinner has no SVG glyph (background ' + (swBusy.spinImg || 'none') + ' - round T-fix17)');
            else if ((swBusy.spinImg || '').indexOf('hsl(0%2C0%%2C100%)') === -1) console.log('PAGE ERROR: the switch spinner glyph is not the WHITE variant (black on the orange button would be invisible; background ' + swBusy.spinImg.slice(0,60) + '..., round T-fix17)');
        }
    }
            await wait(1500); // remaining settle headroom after the 150ms busy read
            const after = await page.evaluate(() => {
                const body = document.querySelector('.ucm-modal .ucm-info');
                const dd = (label) => { for (const d of body.querySelectorAll('.ucm-kv > div')) if ((d.querySelector('dt')||{}).textContent === label) return d.querySelector('dd'); return null; };
                const chDd = dd('Track/Channel');
                return { cur: chDd ? (chDd.querySelector('.ucm-mono')||{}).textContent.trim() : null,
                         pickerGone: !document.querySelector('.ucm-info__picker'),
                         spinnerAbsent: !document.querySelector('.ucm-info__picker .p-icon--spinner') };
            });
            if (after.cur !== '3.3/candidate') console.log('PAGE ERROR: channel row did not update to the new channel after the switch (' + after.cur + ')');
            if (!after.pickerGone) console.log('PAGE ERROR: the picker panel is still open after the switch completed');
    if (!after.spinnerAbsent) console.log('PAGE ERROR: the switch spinner survived the settled switch (the CTA must restore its label + drop the spinner, round T-fix17)');
        }
    }
    await page.keyboard.down('Escape');
    await page.keyboard.up('Escape');
    await wait(200);
    const swGone = await page.evaluate(() => !document.querySelector('.ucm-modal'));
    if (!swGone) console.log('PAGE ERROR: Esc did not close the modal after the channel switch');
    // round 47h: a LOCAL build (x-prefixed revision) -> NO switcher, even
    // though the mock STORE has channels for the same-named store snap.
    // This is the foot-gun: a locally modified gadget must not be offerable
    // a store refresh that would replace it.
    await page.evaluate(() => {
        const n = Array.from(document.querySelectorAll('#snapsCards .ucm-snaps-name'))
            .find((n) => n.textContent.trim() === 'gadget');
        if (!n) throw new Error('gadget name cell missing (4g)');
        n.click();
    });
    await wait(700);
    const swLocal = await page.evaluate(() => {
        const body = document.querySelector('.ucm-modal .ucm-info');
        const dd = (label) => { for (const d of body.querySelectorAll('.ucm-kv > div')) if ((d.querySelector('dt')||{}).textContent === label) return d.querySelector('dd'); return null; };
        const chDd = dd('Track/Channel');
        const verDd = dd('Version');
        return { hasSwitcher: !!(chDd && chDd.querySelector('.ucm-info__switcher')),
                 local: (chDd ? chDd.textContent : '').includes('local'),
                 version: verDd ? verDd.textContent.trim() : null };
    });
    if (swLocal.hasSwitcher) console.log('PAGE ERROR: a locally-built snap (x revision) offers a Switch channel button (round 47h)');
    if (!swLocal.local) console.log('PAGE ERROR: a locally-built snap is not marked local in the channel row (round 47h)');
    if (swLocal.version !== '1.2 (x1)') console.log('PAGE ERROR: the local gadget revision is not x-prefixed in the mock (' + swLocal.version + ', want 1.2 (x1))');
    await page.keyboard.down('Escape');
    await page.keyboard.up('Escape');
    await wait(200);

    // ---- 4m. Round 47m: snap COMPONENTS in the info modal. htop offers two
    // (plugin = installed, extra = not). Each is an install/remove button; a
    // component op flips the component's revision and reloads the card. (No
    // remove is driven here — it would leave the mock state changed for the
    // later Disable/config steps; the remove path is covered by integration.)
    await page.evaluate(() => {
        const n = Array.from(document.querySelectorAll('#snapsCards .ucm-snaps-name'))
            .find((n) => n.textContent.trim() === 'htop');
        if (!n) throw new Error('htop name cell missing (4m)');
        n.click();
    });
    await wait(700);
    const comp = await page.evaluate(() => {
        const body = document.querySelector('.ucm-modal .ucm-info');
        const sec = Array.from(body.querySelectorAll('.ucm-info__sec')).find((h) => h.textContent.trim() === 'Components');
        const rows = Array.from(body.querySelectorAll('.ucm-info__comp'));
        const rowOf = (nm) => rows.find((r) => { const s = r.querySelector('.ucm-info__comp-name'); return s && s.textContent.indexOf(nm) === 0; });
        const read = (r) => r ? {
            name: r.querySelector('.ucm-info__comp-name').textContent.trim(),
            summary: r.querySelector('.ucm-info__comp-summary') ? r.querySelector('.ucm-info__comp-summary').textContent.trim() : null,
            meta: r.querySelector('.ucm-info__comp-meta').textContent.trim(),
            installed: r.classList.contains('is-installed'),
            btn: r.querySelector('.ucm-info__comp-btn').textContent.trim(),
            aria: r.querySelector('.ucm-info__comp-btn').getAttribute('aria-label'),
        } : null;
        const extra = rowOf('extra'); const plugin = rowOf('plugin');
        return { hasSec: !!sec, count: rows.length, extra: read(extra), plugin: read(plugin) };
    });
    if (!comp.hasSec) console.log('PAGE ERROR: htop shows no Components section (it offers two, round 47m)');
    else {
        if (comp.count !== 2) console.log('PAGE ERROR: htop should list 2 components (' + comp.count + ', round 47m)');
        if (!comp.plugin || !comp.plugin.installed || comp.plugin.btn !== 'Remove')
            console.log('PAGE ERROR: the installed component (plugin) is not marked installed with a Remove button: ' + JSON.stringify(comp.plugin));
        if (comp.plugin && comp.plugin.meta !== 'Installed · 1.0 MiB')
            console.log('PAGE ERROR: the installed component meta is not "Installed · <size>" (got ' + JSON.stringify(comp.plugin.meta) + ' — round 47n: the installed-size read)');
        if (!comp.extra || comp.extra.installed || comp.extra.btn !== 'Install')
            console.log('PAGE ERROR: the not-installed component (extra) should show an Install button: ' + JSON.stringify(comp.extra));
        if (comp.extra && comp.extra.meta.indexOf('Not installed') !== 0)
            console.log('PAGE ERROR: the not-installed component meta is not "Not installed" (got ' + JSON.stringify(comp.extra.meta) + ')');
        // drive a component INSTALL — the row must flip to installed (and the
        // card reload, leaving the other component untouched)
        await page.evaluate(() => {
            const rows = Array.from(document.querySelectorAll('.ucm-info__comp'));
            const r = rows.find((r) => r.querySelector('.ucm-info__comp-name').textContent.trim().indexOf('extra') === 0);
            r.querySelector('.ucm-info__comp-btn').click();
        });
        // round 47n: the "… is being installed…" toast must be visible while the
        // modal is open AND its z-index must sit above the modal's (the invariant
        // that keeps it in front, even if a tall card reaches near the top).
        await wait(150);
        // round 47n toast read + round T-fix18 busy-button read, in the SAME
        // +150ms moment (inside the 400ms mock component settle): the
        // component Install CTA must show the T-fix14 busy state - and,
        // because the button is a .p-button--base (unthemed), its spinner
        // must be the BUNDLE default glyph: BLACK in this light-state run
        // (the harness runs in the T-fix13 light handoff), NOT the white
        // override the colored buttons get (round T-fix18).
        const compToast = await page.evaluate(() => {
            const t = document.querySelector('.ucm-toasts .p-notification');
            const btn = document.querySelector('.ucm-info__comp-btn');
            const sp = btn ? btn.querySelector('.p-icon--spinner') : null;
            const csp = sp ? getComputedStyle(sp) : null;
            const r = t ? t.getBoundingClientRect() : null;
            const modal = document.querySelector('.ucm-modal');
            const toastc = document.querySelector('.ucm-toasts');
            return {
                text: t ? t.textContent : null,
                top: r ? r.top : null,
                inVp: r ? (r.top >= 0 && r.top < window.innerHeight && r.width > 0) : false,
                modalOpen: !!modal,
                toastZ: toastc ? getComputedStyle(toastc).zIndex : null,
                modalZ: modal ? getComputedStyle(modal).zIndex : null,
                // T-fix18 busy-button fields
                btnText: btn ? btn.textContent.trim() : null,
                btnProcessing: btn ? btn.classList.contains('is-processing') : null,
                btnOpacity: btn ? getComputedStyle(btn).opacity : null,
                spin: !!sp,
                animName: csp ? csp.animationName : null,
                animDur: csp ? csp.animationDuration : null,
                animIter: csp ? csp.animationIterationCount : null,
                spinImg: csp ? csp.backgroundImage : null,
            };
        });
        if (!compToast || !compToast.modalOpen || !compToast.inVp)
            console.log('PAGE ERROR: the component-install toast is not visible while the modal is open (got ' + JSON.stringify(compToast) + ' — round 47n)');
        if (compToast && !(Number(compToast.toastZ) > Number(compToast.modalZ)))
            console.log('PAGE ERROR: the toast z-index is not above the modal (toast ' + compToast.toastZ + ' vs modal ' + compToast.modalZ + '), so it hides behind it (round 47n)');
        // ---- T-fix18: the component Install button busy state (this drive
        // installed the 'extra' component, so the label is Installing...). The
        // component buttons are p-button--base (unthemed), so the spinner must
        // be the BUNDLE default glyph: in this light-state run it is BLACK
        // (fill %23000 in the serialized svg), NOT the white override that the
        // colored brand/negative buttons get (round T-fix18 narrowing).
        if (compToast.btnText !== 'Installing\u2026') console.log('PAGE ERROR: the busy component Install button does not read Installing (got ' + JSON.stringify(compToast.btnText) + ', round T-fix18)');
        if (!compToast.btnProcessing) console.log('PAGE ERROR: the busy component button lacks the Vanilla is-processing class (round T-fix18)');
        else if (compToast.btnOpacity !== '1') console.log('PAGE ERROR: the busy component button is dimmed (opacity ' + compToast.btnOpacity + ' - .is-processing must override the .is-disabled 0.33, round T-fix18)');
        if (!compToast.spin) console.log('PAGE ERROR: the busy component button has no .p-icon--spinner (round T-fix18)');
        else {
            if (compToast.animName !== 'spin') console.log('PAGE ERROR: the component spinner is not the bundle spin animation (got ' + compToast.animName + ', round T-fix18)');
            if (compToast.animDur !== '1s' || compToast.animIter !== 'infinite') console.log('PAGE ERROR: the component spinner does not spin 1s infinite (got ' + compToast.animDur + ' ' + compToast.animIter + ', round T-fix18)');
            if ((compToast.spinImg || '').indexOf('data:image/svg+xml') === -1) console.log('PAGE ERROR: the component spinner has no SVG glyph (background ' + (compToast.spinImg || 'none') + ' - round T-fix18)');
            else if ((compToast.spinImg || '').indexOf('hsl(0%2C0%%2C100%)') !== -1) console.log('PAGE ERROR: the component (p-button--base) spinner uses the WHITE override - it must keep the bundle default (black in light), not the colored-button white (background ' + compToast.spinImg.slice(0,60) + '..., round T-fix18)');
        }
        await wait(700); // 400ms mock settle + margin
        const comp2 = await page.evaluate(() => {
            const body = document.querySelector('.ucm-modal .ucm-info');
            const rows = Array.from(body.querySelectorAll('.ucm-info__comp'));
            const read = (nm) => { const r = rows.find((r) => r.querySelector('.ucm-info__comp-name').textContent.trim().indexOf(nm) === 0);
                return r ? { installed: r.classList.contains('is-installed'), btn: r.querySelector('.ucm-info__comp-btn').textContent.trim() } : null; };
            return { extra: read('extra'), plugin: read('plugin') };
        });
        if (!comp2.extra || !comp2.extra.installed || comp2.extra.btn !== 'Remove')
            console.log('PAGE ERROR: after a component install the component is not re-rendered as installed: ' + JSON.stringify(comp2.extra));
        if (!comp2.plugin || !comp2.plugin.installed || comp2.plugin.btn !== 'Remove')
            console.log('PAGE ERROR: the OTHER component changed by a component install: ' + JSON.stringify(comp2.plugin));
        await page.screenshot({ path: path.join(SHOTS, '13m-snap-components.png') });
        await page.keyboard.down('Escape');
        await page.keyboard.up('Escape');
        await wait(200);
    }
    const compGone = await page.evaluate(() => !document.querySelector('.ucm-modal'));
    if (!compGone) console.log('PAGE ERROR: Esc did not close the modal after the component step (round 47m)');
    // a snap with NO components must not show the section
    await page.evaluate(() => {
        const n = Array.from(document.querySelectorAll('#snapsCards .ucm-snaps-name')).find((n) => n.textContent.trim() === 'core24');
        if (!n) throw new Error('core24 name cell missing (4m)');
        n.click();
    });
    await wait(600);
    const compNone = await page.evaluate(() => !document.querySelector('.ucm-info__comps'));
    if (!compNone) console.log('PAGE ERROR: a snap without components still shows a Components section (round 47m)');
    await page.keyboard.down('Escape');
    await page.keyboard.up('Escape');
    await wait(200);

    // ---- 4e. Round 45: Disable is a FATAL-class action -> confirmation card ----
    // Disabling a snap (e.g. the app's own) stops it for good until re-enabled,
    // so the power icon must NOT toggle it in one click. Clicking Disable on an
    // ENABLED snap must spawn the inline confirm card (same idiom as Remove);
    // Cancel must leave the snap enabled; Confirm must disable it and flip the
    // row to the red power + Enable. Enable stays one-click (it is the safe,
    // corrective direction).
    await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const htop = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'htop');
        if (!htop) throw new Error('htop row missing');
        const btn = htop.querySelector('.ucm-iconbtn[aria-label="Disable htop"]'); // htop is active -> Disable
        if (!btn) throw new Error('Disable button missing');
        btn.click();
    });
    await wait(400);
    const dis1 = await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const htop = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'htop');
        const box = document.querySelector('.ucm-confirm');
        const msg = box && (box.querySelector('.ucm-confirm__msg') || {}).textContent || null;
        const btns = box ? Array.from(box.querySelectorAll('button')).map((b) => b.textContent.trim()) : [];
        return {
            boxShown: !!box,
            negative: !!(box && box.classList.contains('ucm-confirm--negative')),
            msg, btns,
            disableStillThere: !!htop.querySelector('.ucm-iconbtn[aria-label="Disable htop"]'),
        };
    });
    if (!dis1.boxShown) console.log('PAGE ERROR: clicking Disable did not spawn a confirmation card (it must not be a one-click action)');
    else {
        if (!dis1.negative) console.log('PAGE ERROR: disable confirm card is not the negative style');
        if (!dis1.msg || !/Disable snap “htop”\?/.test(dis1.msg)) console.log('PAGE ERROR: disable confirm message wrong (' + dis1.msg + ')');
        if (JSON.stringify(dis1.btns) !== JSON.stringify(['Disable?', 'Cancel'])) console.log('PAGE ERROR: disable confirm buttons wrong (' + JSON.stringify(dis1.btns) + ')');
        if (!dis1.disableStillThere) console.log('PAGE ERROR: row already flipped before confirmation');
    }
    // Cancel -> the snap must stay enabled and the card must vanish
    await page.evaluate(() => {
        const box = document.querySelector('.ucm-confirm');
        const cancel = box && Array.from(box.querySelectorAll('button')).find((b) => b.textContent.trim() === 'Cancel');
        if (!cancel) throw new Error('Cancel button missing');
        cancel.click();
    });
    await wait(300);
    const dis2 = await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const htop = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'htop');
        return {
            cardGone: !document.querySelector('.ucm-confirm'),
            stillDisable: !!htop.querySelector('.ucm-iconbtn[aria-label="Disable htop"]'),
        };
    });
    if (!dis2.cardGone) console.log('PAGE ERROR: confirm card still shown after Cancel');
    if (!dis2.stillDisable) console.log('PAGE ERROR: Cancel did not leave the snap enabled (' + JSON.stringify(dis2) + ')');
    // 48k: ESC cancels the PAGE confirm (behaves like Cancel). Re-spawn the
    // disable confirm (htop is still active), press Escape, assert it is gone
    // and htop is still enabled.
    await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const htop = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'htop');
        htop.querySelector('.ucm-iconbtn[aria-label="Disable htop"]').click();
    });
    await wait(400);
    const dis1b = await page.evaluate(() => ({ reSpawned: !!document.querySelector('.ucm-confirm') }));
    if (!dis1b.reSpawned)
        console.log('PAGE ERROR: the disable confirm did not re-spawn for the Esc test (round 48k)');
    await page.keyboard.press('Escape');
    await wait(300);
    const dis1c = await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const htop = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'htop');
        return {
            cardGone: !document.querySelector('.ucm-confirm'),
            stillDisable: !!htop.querySelector('.ucm-iconbtn[aria-label="Disable htop"]'),
        };
    });
    if (!dis1c.cardGone)
        console.log('PAGE ERROR: Escape did not cancel the page (disable) confirm (round 48k — it should behave like Cancel): ' + JSON.stringify(dis1c));
    if (!dis1c.stillDisable)
        console.log('PAGE ERROR: Escape "cancel" still disabled the snap (round 48k): ' + JSON.stringify(dis1c));
    // Confirm -> htop becomes disabled (red badge + red power + Enable), card removed
    await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const htop = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'htop');
        const btn = htop.querySelector('.ucm-iconbtn[aria-label="Disable htop"]');
        if (!btn) throw new Error('Disable button missing (again)');
        btn.click();
    });
    await wait(400);
    await page.evaluate(() => {
        const box = document.querySelector('.ucm-confirm');
        const ok = box && Array.from(box.querySelectorAll('button')).find((b) => b.textContent.trim() === 'Disable?');
        if (!ok) throw new Error('Disable confirm button missing');
        ok.click();
    });
    await wait(1900); // 1.2s mock settle + margin
    const dis3 = await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const htop = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'htop');
        const btns = Array.from(htop.querySelectorAll('.ucm-iconbtn'));
        const pow = btns.find((b) => b.querySelector('i.p-icon--power'));
        return {
            cardGone: !document.querySelector('.ucm-confirm'),
            hasEnable: !!htop.querySelector('.ucm-iconbtn[aria-label="Enable htop"]'),
            powRed: !!(pow && pow.querySelector('i.p-icon--power-red')),
        };
    });
    if (!dis3.cardGone) console.log('PAGE ERROR: confirm card still shown after the disable settled');
    if (!dis3.hasEnable || !dis3.powRed) console.log('PAGE ERROR: disabled row is not the red-power + Enable state (' + JSON.stringify(dis3) + ')');
    // restore htop (Enable is one-click) so later steps see a consistent state
    await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const htop = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'htop');
        const en = htop && htop.querySelector('.ucm-iconbtn[aria-label="Enable htop"]');
        if (en) en.click();
    });
    await wait(1900);

    // Round 43/47: the bundle's `td,th { overflow: hidden }` clips the
    // p-tooltip--top-right message of the row actions (it renders above the
    // icon) 100% unless the Actions cell AND header are un-clipped
    // (.ucm-actions-cell / .ucm-ifaces-action { overflow: visible }). Round 47
    // moved the table into a .p-card, so the card is the clip boundary now
    // (the old sticky-thead overflow override no longer applies). Hover the
    // first htop action and assert the message displays with a real box,
    // nothing between it and the card clips it, and the cell + header stay
    // overflow:visible (same idiom as the round-40 guard).
    const snTip = await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const htop = rows.find((r) => r.cells && r.cells[0] && r.cells[0].textContent.trim() === 'htop');
        const btn = htop && htop.querySelector('.ucm-iconbtn');
        if (!btn) return null;
        btn.dispatchEvent(new MouseEvent('mouseover', { bubbles: true }));
        btn.dispatchEvent(new MouseEvent('mouseenter', { bubbles: true }));
        btn.focus();
        const msg = btn.querySelector('.p-tooltip__message');
        const cs = getComputedStyle(msg);
        const m = msg.getBoundingClientRect();
        const wrap = btn.closest('.p-card'); // round 47: the table lives inside a card
        const wr = wrap.getBoundingClientRect();
        // ancestors between the tooltip and the wrapper: none may clip (the
        // wrapper itself is a legitimate scroll container, overflow:auto).
        let n = msg.parentElement, clipper = null;
        while (n && n !== wrap) {
            const o = getComputedStyle(n).overflow;
            if (o === 'hidden') { clipper = n.tagName.toLowerCase() + '.' + (n.className && String(n.className).slice(0, 40)); break; }
            n = n.parentElement;
        }
        const th = btn.closest('table') ? btn.closest('table').querySelector('thead th.ucm-ifaces-action') : null;
        return { display: cs.display, w: Math.round(m.width), h: Math.round(m.height),
            inWrap: m.top >= wr.top - 1 && m.bottom <= wr.bottom + 1,
            tdOverflow: getComputedStyle(btn.closest('td')).overflow, thOverflow: th ? getComputedStyle(th).overflow : null, clipper };
    });
    if (!snTip)
        console.log('PAGE ERROR: no htop row action to test the snaps tooltip');
    else if (snTip.display === 'none' || snTip.w <= 0 || snTip.h <= 0)
        console.log('PAGE ERROR: snaps row-action tooltip not displayed on hover: ' + JSON.stringify(snTip));
    else if (snTip.clipper)
        console.log('PAGE ERROR: an ancestor still clips the snaps tooltip (overflow:hidden on ' + snTip.clipper + '): ' + JSON.stringify(snTip));
    else if (snTip.tdOverflow !== 'visible')
        console.log('PAGE ERROR: the snaps Actions cell is not overflow:visible (' + snTip.tdOverflow + ')');
    else if (snTip.thOverflow !== 'visible')
        console.log('PAGE ERROR: the snaps Actions header is not overflow:visible (' + snTip.thOverflow + ')');
    else if (!snTip.inWrap)
        console.log('PAGE ERROR: snaps row-action tooltip escapes its card (would be clipped by the card border): ' + JSON.stringify(snTip));
    // defensive: no modal may still be covering the UI (a stuck modal would
    // mask later clicks and mask real layout in the shots)
    const stray = await page.evaluate(() => document.querySelectorAll('.ucm-modal').length);
    if (stray) console.log('PAGE ERROR: stray modal left open before interfaces view');

    // ---- 5. interfaces view (round 37: per-snap cards, snap-connections tables) ----
    // The page shows ALL interfaces (connected + unconnected). One card per
    // consuming snap (sorted by name), each a table (Interface | Plug | Slot |
    // Actions) mirroring `snap connections <snap>`: connected rows on top,
    // unconnected below. System slots (core/snapd/system) render ":name" and
    // their unconnected rows get a BARE Connect (target pre-filled); app slots
    // render "snap:name". Round 39: icon-only Connect/Disconnect (suru
    // add/close, the snaps-table rowBtn idiom). Round 41: the target-slot
    // pulldown is GONE — for content interfaces snapd accepts any same-interface
    // slot, so a picker could only offer broken connections. The only usable
    // target is the same-named slot: one -> shown as plain text + enabled +;
    // none/ambiguous (the lxd case) -> "—" + disabled +. System-slot plugs
    // keep a bare pre-filled connect.
    await page.click('.ucm-side a[data-view="interfaces"]');
    await wait(700);
    await page.screenshot({ path: path.join(SHOTS, '14-interfaces.png'), fullPage: true });

    const ifRead = () => page.evaluate(() => {
        const readCard = (card) => {
            const rows = Array.from(card.querySelectorAll('tr.ucm-iface')).map((tr) => {
                const tds = Array.from(tr.querySelectorAll('td'));
                const sel = tds[2].querySelector('.ucm-iface-select');
                const btn = tr.querySelector('.ucm-ifaces-action .ucm-iconbtn');
                const slotText = sel
                    ? (sel.selectedIndex >= 0 ? sel.options[sel.selectedIndex].text : '')
                    : tds[2].textContent.trim();
                const ic = btn ? btn.querySelector('i') : null;
                const tip = btn ? btn.querySelector('.p-tooltip__message') : null;
                return {
                    iface: tds[0].textContent.trim(),
                    plug: tds[1].textContent.trim(),
                    slot: slotText,
                    tone: tr.className,
                    hasSelect: !!sel,
                    selOpts: sel ? Array.from(sel.options).map((o) => o.value) : null,
                    hasBtn: !!btn,
                    btnAria: btn ? btn.getAttribute('aria-label') : null,
                    btnIconClass: ic ? ic.className : null,
                    btnIconBg: ic ? getComputedStyle(ic).backgroundImage : null,
                    btnDisabled: btn ? (btn.disabled || btn.getAttribute('aria-disabled') === 'true') : null,
                    tipMsg: tip ? tip.textContent.trim() : null,
                };
            });
            const secs = Array.from(card.querySelectorAll('thead th')).map((t) => t.textContent.trim());
            return { rows, head: secs, counts: card.querySelector('.ucm-ifaces-card__counts').textContent.trim() };
        };
        const findCard = (t) => Array.from(document.querySelectorAll('#ifacesCards .p-card'))
            .find((c) => c.querySelector('.ucm-ifaces-card__title').textContent.trim() === t);
        const glyphMid = (el) => {
            const r = document.createRange();
            r.selectNodeContents(el);
            const rects = Array.from(r.getClientRects()).filter((x) => x.width > 0);
            if (!rects.length) return null;
            const top = Math.min(...rects.map((x) => x.top));
            const bot = Math.max(...rects.map((x) => x.bottom));
            return (top + bot) / 2;
        };
        const ffCard = findCard('firefox');
        const headerGlyph = ffCard
            ? { title: glyphMid(ffCard.querySelector('.ucm-ifaces-card__title')),
                counts: glyphMid(ffCard.querySelector('.ucm-ifaces-card__counts')) } : null;
        return {
            refreshBtn: !!document.querySelector('#ifacesRefresh'),
            headerGlyph,
            titles: Array.from(document.querySelectorAll('#ifacesCards .p-card .ucm-ifaces-card__title')).map((t) => t.textContent.trim()),
            summary: document.querySelector('#ifacesSummary').textContent.trim(),
            anySelect: document.querySelectorAll('#ifacesCards .ucm-iface-select').length,
            ff: findCard('firefox') ? readCard(findCard('firefox')) : null,
            mo: findCard('mosquitto') ? readCard(findCard('mosquitto')) : null,
            ss: findCard('snap-store') ? readCard(findCard('snap-store')) : null,
            ht: findCard('htop') ? readCard(findCard('htop')) : null,
            rd: findCard('radio') ? readCard(findCard('radio')) : null,
            uc: findCard('ucm') ? readCard(findCard('ucm')) : null,
            lx: findCard('lxd') ? readCard(findCard('lxd')) : null,
            ffDiv: (function () {
                const card = findCard('firefox');
                if (!card) return null;
                const rows = Array.from(card.querySelectorAll('tr'));
                const pos = rows.filter((r) => /ucm-iface--positive/.test(r.className));
                const cau = rows.filter((r) => /ucm-iface--caution/.test(r.className));
                const div = rows.find((r) => r.className === 'ucm-ifaces-div');
                if (!pos.length || !cau.length || !div) return null;
                return { divH: Math.round(div.getBoundingClientRect().height) };
            })(),
        };
    });
    const ifCardBtn = (title, iface) => page.evaluate(([title, iface]) => {
        const card = Array.from(document.querySelectorAll('#ifacesCards .p-card'))
            .find((c) => c.querySelector('.ucm-ifaces-card__title').textContent.trim() === title);
        const row = Array.from(card.querySelectorAll('tr.ucm-iface')).find((tr) => tr.querySelector('td').textContent.trim() === iface);
        row.querySelector('.ucm-ifaces-action .ucm-iconbtn').click();
    }, [title, iface]);
    /* round 48f: the X now spawns a confirm card (sibling after #ifacesCards);
       ifDiscConfirm clicks its action button ('confirm' = the red one,
       'cancel' = the grey one) and reports whether the card was there. */
    const ifDiscConfirm = (action) => page.evaluate((action) => {
        const c = document.querySelector('#ifacesCards + .ucm-confirm');
        if (!c) return false;
        const btns = Array.from(c.querySelectorAll('button'));
        (action === 'cancel' ? btns[1] : btns[0]).click();
        return true;
    }, action);
    let v = await ifRead();

    // The page-top Refresh button is gone (round 39) — the dashboard's 20 s
    // poll pattern is the idiom; the interfaces view reloads on entry.
    if (v.refreshBtn !== false) console.log('PAGE ERROR: interfaces page still has its top Refresh button');
    if (JSON.stringify(v.titles) !== JSON.stringify(['firefox', 'htop', 'lxd', 'mosquitto', 'radio', 'snap-store', 'ucm']))
        console.log('PAGE ERROR: ifaces cards not sorted per consuming snap: ' + JSON.stringify(v.titles));
    if (v.summary !== '7 snaps · 3 connected · 5 unconnected')
        console.log('PAGE ERROR: ifaces summary wrong: ' + v.summary);
    // Round 41: the target-slot pulldown no longer exists anywhere on the page.
    if (v.anySelect > 0)
        console.log('PAGE ERROR: a target-slot pulldown still exists (round 41 removed them all): ' + v.anySelect);
    // Round 40: header title (snap name) and the connected/unconnected
    // counters must sit on the same visual centre — the bundle's stacked
    // .p-heading--5 padding-top used to push the title glyphs ~2px low.
    if (!v.headerGlyph || v.headerGlyph.title == null || v.headerGlyph.counts == null)
        console.log('PAGE ERROR: ifaces header glyph boxes not measurable: ' + JSON.stringify(v.headerGlyph));
    else if (Math.abs(v.headerGlyph.title - v.headerGlyph.counts) > 1)
        console.log('PAGE ERROR: ifaces header title/counters not vertically aligned (glyph midpoints ' + v.headerGlyph.title + ' vs ' + v.headerGlyph.counts + ', delta ' + Math.abs(v.headerGlyph.title - v.headerGlyph.counts).toFixed(1) + 'px, want <=1)');
    // Round-39b: the connected/unconnected sections must be clearly
    // separated — the divider row is padded open, not a collapsed ~6px
    // sliver (which read as two bunched separators). firefox has both
    // sections in the mock; assert its divider height is comfortably > 6px.
    if (!v.ffDiv)
        console.log('PAGE ERROR: firefox divider not measurable (card must have both sections)');
    else if (v.ffDiv.divH < 16)
        console.log('PAGE ERROR: ifaces connected/unconnected sections not visually separated (divider height ' + v.ffDiv.divH + 'px, want >=16; the old sliver was 6px)');
    // Round 40: the row-action tooltip must actually be VISIBLE on hover.
    // Regression: the bundle's `td,th { overflow:hidden }` clipped the
    // p-tooltip--top-right message (positioned above the icon) 100%, so
    // tooltips never showed. Hover a connect/disconnect icon and assert the
    // message is displayed and its box is NOT fully clipped by the cell.
    const tip = await page.evaluate(() => {
        const btn = document.querySelector('#ifacesCards .ucm-ifaces-action .ucm-iconbtn');
        if (!btn) return null;
        btn.dispatchEvent(new MouseEvent('mouseover', { bubbles: true }));
        btn.dispatchEvent(new MouseEvent('mouseenter', { bubbles: true }));
        btn.focus();
        const msg = btn.querySelector('.p-tooltip__message');
        const cs = getComputedStyle(msg);
        const m = msg.getBoundingClientRect();
        const td = btn.closest('td');
        const card = btn.closest('.p-card');
        const cr = card.getBoundingClientRect();
        // ancestors between the tooltip and the card: none may clip (the
        // card itself is a legitimate scroll container, overflow:auto).
        let n = msg.parentElement, clipper = null;
        while (n && n !== card) {
            const o = getComputedStyle(n).overflow;
            if (o === 'hidden') { clipper = n.tagName.toLowerCase() + '.' + (n.className && String(n.className).slice(0, 30)); break; }
            n = n.parentElement;
        }
        return { display: cs.display, w: Math.round(m.width), h: Math.round(m.height),
            inCard: m.top >= cr.top - 1 && m.bottom <= cr.bottom + 1,
            tdOverflow: getComputedStyle(td).overflow, clipper };
    });
    if (!tip)
        console.log('PAGE ERROR: no row-action icon button to test the tooltip');
    else if (tip.display === 'none' || tip.w <= 0 || tip.h <= 0)
        console.log('PAGE ERROR: row-action tooltip not displayed on hover: ' + JSON.stringify(tip));
    else if (tip.clipper)
        console.log('PAGE ERROR: an ancestor still clips the tooltip (overflow:hidden on ' + tip.clipper + '): ' + JSON.stringify(tip));
    else if (!tip.inCard)
        console.log('PAGE ERROR: row-action tooltip escapes the card (would be clipped by the card scroll container): ' + JSON.stringify(tip));
    // firefox: connected(network, system ":network", green, X icon) on top,
    // unconnected(browser, app pulldown in the Slot column, amber, + icon) below
    if (!v.ff || v.ff.rows.length !== 2) console.log('PAGE ERROR: firefox should have 2 rows: ' + JSON.stringify(v.ff && v.ff.rows));
    else {
        if (!v.ff.head || v.ff.head[0] !== 'Interface' || v.ff.head[1] !== 'Plug' || v.ff.head[2] !== 'Slot' || v.ff.head[3] !== 'Actions')
            console.log('PAGE ERROR: firefox table headers wrong: ' + JSON.stringify(v.ff.head));
        const a = v.ff.rows[0], b = v.ff.rows[1];
        if (a.iface !== 'network' || a.plug !== 'firefox:network' || a.slot !== ':network' || !/positive/.test(a.tone))
            console.log('PAGE ERROR: firefox network row wrong (system slot must be ":network", green): ' + JSON.stringify(a));
        else if (a.hasBtn !== true || a.btnIconClass !== 'p-icon--window-close' || a.hasSelect !== false)
            console.log('PAGE ERROR: firefox network connected row must be an icon-only Disconnect (X, no pulldown): ' + JSON.stringify(a));
        // firefox:browser — the lxd case: the browser interface has a slot
        // (snap-store:browser) but it is NOT the same name, so it is not a
        // usable target: no pulldown, Slot shows "—", Connect is DISABLED.
        if (b.iface !== 'browser' || b.plug !== 'firefox:browser' || b.slot !== '—' || !/caution/.test(b.tone))
            console.log('PAGE ERROR: firefox browser row wrong (no same-named target -> "—", amber, no pulldown): ' + JSON.stringify(b));
        else if (b.hasSelect !== false)
            console.log('PAGE ERROR: firefox browser row must NOT show a pulldown (no usable target): ' + JSON.stringify(b));
        else if (b.hasBtn !== true || b.btnIconClass !== 'p-icon--add' || b.btnDisabled !== true)
            console.log('PAGE ERROR: firefox browser row Connect must be present but DISABLED (no usable target): ' + JSON.stringify(b));
        else if (b.tipMsg !== b.btnAria)
            console.log('PAGE ERROR: firefox browser tooltip must mirror the aria-label: ' + JSON.stringify({ tip: b.tipMsg, aria: b.btnAria }));
        // suru-file pattern: the glyph must be the shipped SVG, not a data-URI
        if (b.btnIconBg.indexOf('suru-add.svg') === -1)
            console.log('PAGE ERROR: firefox Connect glyph is not the suru-add file (got ' + b.btnIconBg + ')');
        if ((a.btnIconBg || '').indexOf('suru-close.svg') === -1)
            console.log('PAGE ERROR: firefox Disconnect glyph is not the suru-close file (got ' + a.btnIconBg + ')');
    }
    // mosquitto: single connected system row ":network-bind" + X icon
    if (!v.mo || v.mo.rows.length !== 1 || v.mo.rows[0].iface !== 'network-bind' || v.mo.rows[0].slot !== ':network-bind' || !/positive/.test(v.mo.rows[0].tone))
        console.log('PAGE ERROR: mosquitto row wrong: ' + JSON.stringify(v.mo && v.mo.rows));
    else if (v.mo.rows[0].hasBtn !== true || v.mo.rows[0].btnIconClass !== 'p-icon--window-close')
        console.log('PAGE ERROR: mosquitto connected row must be an icon-only Disconnect (X): ' + JSON.stringify(v.mo.rows[0]));
    // htop: single unconnected SYSTEM-slot row: Slot stays "—" (pre-fill is
    // inside the bare Connect, like the CLI), enabled + icon
    if (!v.ht || v.ht.rows.length !== 1 || v.ht.rows[0].iface !== 'home' || v.ht.rows[0].slot !== '—' || !/caution/.test(v.ht.rows[0].tone))
        console.log('PAGE ERROR: htop row wrong (unconnected "—", amber): ' + JSON.stringify(v.ht && v.ht.rows));
    else if (v.ht.rows[0].hasSelect !== false || v.ht.rows[0].hasBtn !== true || v.ht.rows[0].btnIconClass !== 'p-icon--add' || v.ht.rows[0].btnDisabled !== false)
        console.log('PAGE ERROR: htop unconnected system row must be a BARE enabled + connect (no dropdown, slot stays "—"): ' + JSON.stringify(v.ht.rows[0]));
    // ucm: the user's real case — icon-themes plug, 3 same-interface content
    // slots but only ONE same-named -> Slot column shows that target as plain
    // text, NO pulldown, enabled + icon.
    if (!v.uc || v.uc.rows.length !== 1) console.log('PAGE ERROR: ucm card should have 1 row: ' + JSON.stringify(v.uc && v.uc.rows));
    else {
        const ur = v.uc.rows[0];
        if (ur.iface !== 'icon-themes' || ur.plug !== 'ucm:icon-themes' || !/caution/.test(ur.tone))
            console.log('PAGE ERROR: ucm icon-themes row wrong: ' + JSON.stringify(ur));
        else if (ur.slot !== 'gtk-common-themes:icon-themes')
            console.log('PAGE ERROR: ucm same-named target must be shown in the Slot column (got "' + ur.slot + '")');
        else if (ur.hasSelect !== false)
            console.log('PAGE ERROR: ucm same-named target must NOT show a pulldown: ' + JSON.stringify(ur));
        else if (ur.hasBtn !== true || ur.btnIconClass !== 'p-icon--add' || ur.btnDisabled !== false)
            console.log('PAGE ERROR: ucm same-named row must be an enabled icon-only Connect (+): ' + JSON.stringify(ur));
    }
    // lxd: connected content row; the tooltip/aria-label must generalize on the
    // PLUG name (ceph-conf), not the interface name (content) — the user's ask.
    if (!v.lx || v.lx.rows.length !== 1 || v.lx.rows[0].iface !== 'content' || v.lx.rows[0].plug !== 'lxd:ceph-conf'
        || v.lx.rows[0].slot !== 'data-provider:ceph-conf' || !/positive/.test(v.lx.rows[0].tone))
        console.log('PAGE ERROR: lxd ceph-conf row wrong: ' + JSON.stringify(v.lx && v.lx.rows));
    else if (v.lx.rows[0].hasBtn !== true || v.lx.rows[0].btnIconClass !== 'p-icon--window-close')
        console.log('PAGE ERROR: lxd connected row must be an icon-only Disconnect (X): ' + JSON.stringify(v.lx.rows[0]));
    else if (v.lx.rows[0].btnAria !== 'Disconnect ceph-conf on lxd')
        console.log('PAGE ERROR: lxd Disconnect tooltip must use the PLUG name (got "' + v.lx.rows[0].btnAria + '", want "Disconnect ceph-conf on lxd" — not the interface name "content")');
    // NO-TARGET case: radio:pps has no connectable slot -> Slot "—", NO empty
    // pulldown, and a visually + functionally disabled + icon.
    if (!v.rd || v.rd.rows.length !== 1) console.log('PAGE ERROR: radio card should have 1 row: ' + JSON.stringify(v.rd && v.rd.rows));
    else {
        const rr = v.rd.rows[0];
        if (rr.iface !== 'pps' || rr.slot !== '—' || !/caution/.test(rr.tone))
            console.log('PAGE ERROR: radio pps row wrong (unconnected "—", amber): ' + JSON.stringify(rr));
        if (rr.hasSelect !== false) console.log('PAGE ERROR: radio pps must NOT show an empty pulldown (no targets): ' + JSON.stringify(rr));
        if (rr.hasBtn !== true || rr.btnDisabled !== true || rr.btnIconClass !== 'p-icon--add')
            console.log('PAGE ERROR: radio pps Connect must be present but disabled (+ icon): ' + JSON.stringify(rr));
        else if (rr.btnAria !== 'Connect pps on radio — no target slots available')
            console.log('PAGE ERROR: radio disabled Connect tooltip wording wrong (got "' + rr.btnAria + '"): ' + JSON.stringify(rr));
    }
    // element shot of the firefox card (VLM layout check)
    const ffCardEl = await page.$('#ifacesCards .p-card');
    if (ffCardEl) await ffCardEl.screenshot({ path: '/root/shots/14b-iface-card-firefox.png', scale: 2 });

    // (a) BARE connect on a system slot (snap-store:home -> :home), no dropdown
    await ifCardBtn('snap-store', 'home');
    await wait(1200);
    v = await ifRead();
    if (!v.ss || v.ss.rows.length !== 1 || v.ss.rows[0].iface !== 'home' || v.ss.rows[0].slot !== ':home' || !/positive/.test(v.ss.rows[0].tone))
        console.log('PAGE ERROR: bare system connect did not move snap-store:home to connected (":home"): ' + JSON.stringify(v.ss && v.ss.rows));
    else if (v.ss.counts !== '1 connected · 0 unconnected') console.log('PAGE ERROR: snap-store counts after bare connect wrong: ' + v.ss.counts);
    // restore state for the next drive: disconnect it again — round 48f: the
    // X spawns the confirm card, so the restore confirms it
    await ifCardBtn('snap-store', 'home');
    await wait(400);
    if (!(await ifDiscConfirm('confirm')))
        console.log('PAGE ERROR: the disconnect confirm card is missing on the (a) restore (round 48f)');
    await wait(1200);
    v = await ifRead();
    if (!v.ss || v.ss.rows.length !== 1 || v.ss.rows[0].slot !== '—' || !/caution/.test(v.ss.rows[0].tone))
        console.log('PAGE ERROR: disconnect did not restore snap-store:home to unconnected ("—"): ' + JSON.stringify(v.ss && v.ss.rows));

    // (b) SINGLE-TARGET connect via the same-named slot (ucm:icon-themes ->
    // gtk-common-themes:icon-themes), no dropdown involved
    await ifCardBtn('ucm', 'icon-themes');
    await wait(1200);
    v = await ifRead();
    if (!v.uc || v.uc.rows.length !== 1 || v.uc.rows[0].slot !== 'gtk-common-themes:icon-themes' || !/positive/.test(v.uc.rows[0].tone))
        console.log('PAGE ERROR: same-named connect did not move ucm:icon-themes to connected: ' + JSON.stringify(v.uc && v.uc.rows));
    else if (v.uc.rows[0].hasBtn !== true || v.uc.rows[0].btnIconClass !== 'p-icon--window-close')
        console.log('PAGE ERROR: ucm connected row must now be an icon-only Disconnect (X): ' + JSON.stringify(v.uc.rows[0]));
    // restore: disconnect it again -> back to the same-named plain-text target
    // (round 48f: X -> confirm card -> confirm)
    await ifCardBtn('ucm', 'icon-themes');
    await wait(400);
    if (!(await ifDiscConfirm('confirm')))
        console.log('PAGE ERROR: the disconnect confirm card is missing on the (b) restore (round 48f)');
    await wait(1200);
    v = await ifRead();
    if (!v.uc || v.uc.rows.length !== 1 || v.uc.rows[0].slot !== 'gtk-common-themes:icon-themes' || !/caution/.test(v.uc.rows[0].tone) || v.uc.rows[0].hasSelect !== false)
        console.log('PAGE ERROR: disconnect did not restore ucm:icon-themes to its same-named plain-text target: ' + JSON.stringify(v.uc && v.uc.rows));

    // (c) DISCONNECT CONFIRM GUARD (round 48f): disconnecting an interface
    // can brick the system (e.g. the kiosk's own wayland connection), so the
    // X is confirm-gated — the same idiom as the snap Remove/Disable gates.
    // Full cycle on snap-store:home: connect, X -> confirm card (nothing is
    // severed pre-confirm), Cancel -> still connected, X -> Confirm -> done.
    await ifCardBtn('snap-store', 'home');
    await wait(1200);
    v = await ifRead();
    if (!v.ss || v.ss.rows[0].slot !== ':home' || !/positive/.test(v.ss.rows[0].tone))
        console.log('PAGE ERROR: (c) could not reconnect snap-store:home for the disconnect-confirm drive: ' + JSON.stringify(v.ss && v.ss.rows));
    await ifCardBtn('snap-store', 'home'); // the X on the now-connected row
    await wait(400);
    const dc = await page.evaluate(() => {
        const c = document.querySelector('#ifacesCards + .ucm-confirm');
        if (!c) return null;
        return {
            negative: /ucm-confirm--negative/.test(c.className),
            msg: c.querySelector('.ucm-confirm__msg') ? c.querySelector('.ucm-confirm__msg').textContent.trim() : null,
            buttons: Array.from(c.querySelectorAll('button')).map((x) => x.textContent.trim()),
        };
    });
    if (!dc)
        console.log('PAGE ERROR: clicking Disconnect did not spawn a confirm card (round 48f — it must not be one-click)');
    else {
        if (!dc.negative)
            console.log('PAGE ERROR: the disconnect confirm card is not the negative-confirmation idiom: ' + JSON.stringify(dc));
        if (!dc.msg || dc.msg.indexOf('Disconnect "home" on snap-store') === -1)
            console.log('PAGE ERROR: the disconnect confirm message is wrong (got "' + (dc && dc.msg) + '")');
        if (JSON.stringify(dc.buttons) !== JSON.stringify(['Disconnect?', 'Cancel']))
            console.log('PAGE ERROR: the disconnect confirm buttons are wrong: ' + JSON.stringify(dc.buttons));
        const vPre = await ifRead();
        if (!vPre.ss || vPre.ss.rows[0].slot !== ':home' || !/positive/.test(vPre.ss.rows[0].tone))
            console.log('PAGE ERROR: the connection was severed BEFORE the confirm (round 48f — it must be reversible before it applies): ' + JSON.stringify(vPre.ss && vPre.ss.rows));
        await page.screenshot({ path: path.join(SHOTS, '15a-ifaces-disconnect-confirm.png'), fullPage: true });
    }
    // Cancel: the card goes away and the connection is untouched
    if (!(await ifDiscConfirm('cancel')))
        console.log('PAGE ERROR: the disconnect confirm card vanished before the Cancel (round 48f)');
    await wait(300);
    v = await ifRead();
    if (await page.evaluate(() => !!document.querySelector('#ifacesCards + .ucm-confirm')))
        console.log('PAGE ERROR: the disconnect confirm card survived a Cancel (round 48f)');
    if (!v.ss || v.ss.rows[0].slot !== ':home' || !/positive/.test(v.ss.rows[0].tone))
        console.log('PAGE ERROR: a Cancelled disconnect still severed the connection (round 48f): ' + JSON.stringify(v.ss && v.ss.rows));
    // X again -> Confirm: the connection drops and the card removes itself
    await ifCardBtn('snap-store', 'home');
    await wait(400);
    if (!(await ifDiscConfirm('confirm')))
        console.log('PAGE ERROR: the disconnect confirm card is missing on the (c) confirm drive (round 48f)');
    await wait(1200);
    v = await ifRead();
    if (await page.evaluate(() => !!document.querySelector('#ifacesCards + .ucm-confirm')))
        console.log('PAGE ERROR: the disconnect confirm card is still up after the change settled (round 48f)');
    if (!v.ss || v.ss.rows.length !== 1 || v.ss.rows[0].slot !== '—' || !/caution/.test(v.ss.rows[0].tone))
        console.log('PAGE ERROR: the confirmed disconnect did not disconnect snap-store:home (round 48f): ' + JSON.stringify(v.ss && v.ss.rows));
    if (!(await page.evaluate(() => document.body.textContent.includes('Disconnected'))))
        console.log('PAGE ERROR: the confirmed disconnect did not toast "Disconnected" (round 48f)');

    // Round 41: there is no dropdown connect to drive anymore — a plug with no
    // unique same-named target is simply not connectable from the UI.
    await page.screenshot({ path: path.join(SHOTS, '15-interfaces-after-connect.png'), fullPage: true });


    // ---- 2m. round I: LOCAL PAGES — embed a snap's own localhost web UI as a
    //      page inside the console. The Settings "Local pages" card manages the
    //      list; each entry becomes a SIDEBAR entry (below a separator, only
    //      when the list is non-empty) whose view is a <webview> (the sidebar
    //      stays permanently visible). Only LOOPBACK URLs are allowed.
    //      PLACED LATE (after all the CDP-click-heavy light sections) because the
    //      webview + sidebar-card DOM churn degrades the timing of EARLIER CDP
    //      clicks (a section-3i regression this location avoids); it runs in the
    //      authenticated LIGHT state, right before the dark sections (6a).
    await page.click('.ucm-side a[data-view="settings"]');
    await wait(600);

    const lp0 = await page.evaluate(() => {
        const card = document.querySelector('.ucm-lp');
        const list = document.querySelector('#lpList');
        const nav = document.querySelector('.ucm-side .p-side-navigation__list');
        const sep = document.querySelector('.ucm-side .ucm-lp-sepitem');
        const entries = nav ? nav.querySelectorAll('.ucm-lp-entry').length : null;
        return {
            cardPresent: !!card,
            cardTitle: card ? card.querySelector('.p-card__header .p-heading--5').textContent.trim() : null,
            emptyText: list && list.querySelector('.ucm-lp__empty') ? list.querySelector('.ucm-lp__empty').textContent.trim() : null,
            sepPresent: !!sep,
            entryCount: entries,
            mock: window.__mockCore.settings.__localpages(),
        };
    });
    if (!lp0.cardPresent || lp0.cardTitle !== 'Local pages')
        console.log('PAGE ERROR: the Local pages card must be present on Settings with the title "Local pages" (got ' + JSON.stringify([lp0.cardPresent, lp0.cardTitle]) + ') (round I)');
    if (lp0.emptyText !== 'No local pages yet — add one below.')
        console.log('PAGE ERROR: an empty Local pages list must show the empty state (got ' + JSON.stringify(lp0.emptyText) + ') (round I)');
    if (lp0.sepPresent !== false)
        console.log('PAGE ERROR: with NO local pages the sidebar separator must NOT show (got present=' + lp0.sepPresent + ') (round I)');
    // round T (UI): the sidebar Lock button icon must be vertically centred on the
    // button (the custom suru .p-icon--lock has no bundle vertical-align nudge; a
    // baseline-aligned 16px glyph in the 36px button sits ~2px high). Measured
    // with the sidebar visible (the settings view is up here).
    const lockGeo = await page.evaluate(() => {
        const btn = document.querySelector('#lockBtn');
        const ic = btn ? btn.querySelector('i') : null;
        if (!btn || !ic) return null;
        const b = btn.getBoundingClientRect(), i2 = ic.getBoundingClientRect();
        return { btnH: b.height, iconH: i2.height, delta: (i2.top + i2.height/2) - (b.top + b.height/2), va: getComputedStyle(ic).verticalAlign };
    });
    if (!lockGeo || lockGeo.btnH < 20)
        console.log('PAGE ERROR: the lock button could not be measured for icon centreing (got ' + JSON.stringify(lockGeo) + ') (round T)');
    else if (Math.abs(lockGeo.delta) > 1)
        console.log('PAGE ERROR: the sidebar lock icon is not vertically centred on the button (centre delta ' + lockGeo.delta + 'px; want within 1px) (round T)');
    else
        console.log('  lock icon centre delta: ' + lockGeo.delta + 'px (within tolerance)');
    if (lp0.entryCount !== 0)
        console.log('PAGE ERROR: with NO local pages the sidebar must have 0 local entries (got ' + lp0.entryCount + ') (round I)');

    // (add 1) add a good localhost page through the REAL form.
    await page.type('#lpName', 'Home Assistant');
    await page.type('#lpUrl', 'http://localhost:8123');
    await page.click('#lpAddBtn');
    await wait(500);
    const lp1 = await page.evaluate(() => {
        const nav = document.querySelector('.ucm-side .p-side-navigation__list');
        const sep = document.querySelector('.ucm-side .ucm-lp-sepitem');
        const entries = nav ? [...nav.querySelectorAll('.ucm-lp-entry a')].map((a) => a.textContent.trim()) : null;
        const row = document.querySelector('#lpList .ucm-lp__row');
        const wv = document.querySelector('#view-lp-0 webview');
        const viewHidden = document.querySelector('#view-lp-0') ? document.querySelector('#view-lp-0').classList.contains('ucm-hidden') : null;
        return {
            sepPresent: !!sep,
            entries: entries,
            rowName: row ? row.querySelector('.ucm-lp__name').textContent.trim() : null,
            rowUrl: row ? row.querySelector('.ucm-lp__url').textContent.trim() : null,
            wvPresent: !!wv,
            wvSrc: wv ? wv.getAttribute('src') : null,
            viewHidden: viewHidden,
            formName: document.querySelector('#lpName').value,
            formUrl: document.querySelector('#lpUrl').value,
            addVisible: !document.querySelector('#lpAddBtn').classList.contains('ucm-hidden'),
            mock: window.__mockCore.settings.__localpages(),
        };
    });
    if (lp1.sepPresent !== true)
        console.log('PAGE ERROR: after adding a local page the sidebar separator must appear (got present=' + lp1.sepPresent + ') (round I)');
    if (JSON.stringify(lp1.entries) !== JSON.stringify(['Home Assistant']))
        console.log('PAGE ERROR: the sidebar must show exactly one local entry "Home Assistant" (got ' + JSON.stringify(lp1.entries) + ') (round I)');
    if (lp1.rowName !== 'Home Assistant' || lp1.rowUrl !== 'http://localhost:8123')
        console.log('PAGE ERROR: the Local pages card row must show the name + url (got ' + JSON.stringify([lp1.rowName, lp1.rowUrl]) + ') (round I)');
    if (lp1.wvPresent !== true || lp1.wvSrc !== 'http://localhost:8123')
        console.log('PAGE ERROR: a <webview> view must be created for the entry with the right src (got ' + JSON.stringify([lp1.wvPresent, lp1.wvSrc]) + ') (round I)');
    if (lp1.viewHidden !== true)
        console.log('PAGE ERROR: the new webview view must start HIDDEN (the dashboard is the active view) (got ' + lp1.viewHidden + ') (round I)');
    if (lp1.formName !== '' || lp1.formUrl !== '')
        console.log('PAGE ERROR: after a successful add the form must be cleared (got ' + JSON.stringify([lp1.formName, lp1.formUrl]) + ') (round I)');
    if (lp1.addVisible !== true)
        console.log('PAGE ERROR: after an add the form must be back in "add" mode (Add visible) (got ' + lp1.addVisible + ') (round I)');
    if (lp1.mock.calls !== 1 || JSON.stringify(lp1.mock.value) !== JSON.stringify([{ name: 'Home Assistant', url: 'http://localhost:8123' }]))
        console.log('PAGE ERROR: the add must send the whole list to the mock exactly once (got ' + JSON.stringify(lp1.mock) + ') (round I)');
    // round K: the separator + entry must not overflow the rail horizontally
    // (the bundle's content-box <hr> + inset margins ran 12px past the edge and
    // gave the sidebar a horizontal scrollbar as soon as an entry existed).
    const lp1o = await page.evaluate(() => {
        const side = document.querySelector('.ucm-side');
        return { cw: side.clientWidth, sw: side.scrollWidth };
    });
    if (lp1o.sw > lp1o.cw)
        console.log('PAGE ERROR: the sidebar must have NO horizontal overflow with a local page added (scrollWidth ' + lp1o.sw + ' > clientWidth ' + lp1o.cw + ' — a horizontal scrollbar would appear) (round K)');

    // (nav) click the sidebar entry -> the webview view becomes active.
    await page.click('.ucm-side a[data-view="lp-0"]');
    await wait(400);
    const lp2 = await page.evaluate(() => {
        const v = document.querySelector('#view-lp-0');
        const wv = v ? v.querySelector('webview') : null;
        const active = document.querySelector('.ucm-side a[data-view="lp-0"]');
        return {
            viewActive: v ? !v.classList.contains('ucm-hidden') : null,
            wvPresent: !!wv,
            wvSrc: wv ? wv.getAttribute('src') : null,
            topbar: document.querySelector('#topbarTitle').textContent,
            navActive: active ? active.classList.contains('is-active') : null,
            dashboardHidden: document.querySelector('#view-dashboard').classList.contains('ucm-hidden'),
        };
    });
    if (lp2.viewActive !== true)
        console.log('PAGE ERROR: clicking the local-page sidebar entry must activate its view (got ' + lp2.viewActive + ') (round I)');
    if (lp2.topbar !== 'Home Assistant')
        console.log('PAGE ERROR: the topbar title must be the local page name (got ' + JSON.stringify(lp2.topbar) + ') (round I)');
    if (lp2.navActive !== true)
        console.log('PAGE ERROR: the active local-page sidebar link must carry is-active (got ' + lp2.navActive + ') (round I)');
    if (lp2.dashboardHidden !== true)
        console.log('PAGE ERROR: switching to the local page must hide the dashboard view (got ' + lp2.dashboardHidden + ') (round I)');

    // (add 2) a second page -> the sidebar shows both entries (order = add order).
    await page.click('.ucm-side a[data-view="settings"]');
    await wait(400);
    await page.type('#lpName', 'Grafana');
    await page.type('#lpUrl', 'http://127.0.0.1:3000');
    await page.click('#lpAddBtn');
    await wait(500);
    const lp3 = await page.evaluate(() => {
        const nav = document.querySelector('.ucm-side .p-side-navigation__list');
        const entries = nav ? [...nav.querySelectorAll('.ucm-lp-entry a')].map((a) => a.textContent.trim()) : null;
        const sep = document.querySelector('.ucm-side .ucm-lp-sepitem');
        const views = [...document.querySelectorAll('.ucm-view--webview')].map((v) => v.id);
        return {
            entries: entries,
            sepCount: nav ? nav.querySelectorAll('.ucm-lp-sepitem').length : null,
            sepPresent: !!sep,
            webviewViews: views,
            mock: window.__mockCore.settings.__localpages(),
        };
    });
    if (JSON.stringify(lp3.entries) !== JSON.stringify(['Home Assistant', 'Grafana']))
        console.log('PAGE ERROR: two local pages must show two sidebar entries in add order (got ' + JSON.stringify(lp3.entries) + ') (round I)');
    if (lp3.sepCount !== 1)
        console.log('PAGE ERROR: there must be exactly ONE sidebar separator (got ' + lp3.sepCount + ') (round I)');
    if (JSON.stringify(lp3.webviewViews) !== JSON.stringify(['view-lp-0', 'view-lp-1']))
        console.log('PAGE ERROR: two <webview> views must exist (lp-0, lp-1) (got ' + JSON.stringify(lp3.webviewViews) + ') (round I)');
    if (lp3.mock.calls !== 2)
        console.log('PAGE ERROR: the second add must be the 2nd setLocalPages call (got ' + lp3.mock.calls + ') (round I)');

    // (edit) edit the first entry's url -> the list updates + the webview src re-points.
    await page.click('#lpList .ucm-lp__row .ucm-lp__acts button[aria-label^="Edit"]');
    await wait(200);
    await page.click('#lpUrl', { clickCount: 3 });
    await page.type('#lpUrl', 'http://127.0.0.1:8123');
    await page.click('#lpSaveBtn');
    await wait(500);
    const lp4 = await page.evaluate(() => {
        const wv = document.querySelector('#view-lp-0 webview');
        const save = document.querySelector('#lpSaveBtn');
        const add = document.querySelector('#lpAddBtn');
        return {
            wvSrc: wv ? wv.getAttribute('src') : null,
            saveHidden: save ? save.classList.contains('ucm-hidden') : null,
            addVisible: add ? !add.classList.contains('ucm-hidden') : null,
            mock: window.__mockCore.settings.__localpages(),
        };
    });
    if (lp4.wvSrc !== 'http://127.0.0.1:8123')
        console.log('PAGE ERROR: editing an entry must re-point its <webview> src (got ' + lp4.wvSrc + ') (round I)');
    if (lp4.saveHidden !== true || lp4.addVisible !== true)
        console.log('PAGE ERROR: after a save the form must be back in "add" mode (got ' + JSON.stringify([lp4.saveHidden, lp4.addVisible]) + ') (round I)');
    if (lp4.mock.calls !== 3 || lp4.mock.value[0].url !== 'http://127.0.0.1:8123')
        console.log('PAGE ERROR: the edit must send the updated list (got ' + JSON.stringify(lp4.mock) + ') (round I)');

    // (reject) a NON-loopback url is rejected by the renderer (no IPC, list unchanged).
    await page.type('#lpName', 'Bad');
    await page.type('#lpUrl', 'http://10.0.0.5:8080');
    await page.click('#lpAddBtn');
    await wait(300);
    const lp5 = await page.evaluate(() => {
        const grp = document.querySelector('#lpUrlGroup');
        const msg = grp ? grp.querySelector('.p-form-validation__message').textContent : null;
        const nameErr = document.querySelector('#lpNameGroup').classList.contains('is-error');
        return {
            urlErr: grp ? grp.classList.contains('is-error') : null,
            urlMsg: msg,
            nameErr: nameErr,
            mock: window.__mockCore.settings.__localpages(),
            nav: [...document.querySelectorAll('.ucm-lp-entry a')].map((a) => a.textContent.trim()),
            // round T (UI): overlap measurement - the error message must sit
            // BELOW the input (the bundle -0.5rem message margin is a
            // compensation for the input bottom margin; app.css zeroes the LP
            // input margin, so the message margin-top must be fixed or it
            // over-pulls ~8px onto the input).
            geo: (() => {
              const inp = document.querySelector('#lpUrl');
              const msg = document.querySelector('#lpUrlGroup .p-form-validation__message');
              if (!inp || !msg) return null;
              const a = inp.getBoundingClientRect(), b2 = msg.getBoundingClientRect();
              return { inputBottom: a.bottom, msgTop: b2.top, overlap: a.bottom - b2.top, msgMarginTop: getComputedStyle(msg).marginTop, inpTop: a.top, msgBot: b2.bottom, grpTop: document.querySelector('#lpUrlGroup').getBoundingClientRect().top, grpBot: document.querySelector('#lpUrlGroup').getBoundingClientRect().bottom };
            })(),
        };
    });
    // round T (UI): the LP form error message must sit BELOW the input (no overlap).
    if (lp5.geo && lp5.geo.overlap > 0)
        console.log('PAGE ERROR: the LP form error message overlaps the input (got overlap=' + lp5.geo.overlap + 'px; want <= 0) (round T)');
    if (lp5.geo && lp5.geo.msgMarginTop !== '6.4px')
        console.log('PAGE ERROR: the LP form message margin-top is not the fixed .4rem (got ' + lp5.geo.msgMarginTop + ') (round T)');
    if (lp5.urlErr !== true)
        console.log('PAGE ERROR: a non-loopback url must be rejected with an error on the URL field (got ' + lp5.urlErr + ') (round I)');
    if (!/localhost/.test(lp5.urlMsg || ''))
        console.log('PAGE ERROR: the url rejection message must say localhost is required (got ' + JSON.stringify(lp5.urlMsg) + ') (round I)');
    if (lp5.nameErr !== false)
        console.log('PAGE ERROR: a valid name must not be flagged (got ' + lp5.nameErr + ') (round I)');
    if (lp5.mock.calls !== 3)
        console.log('PAGE ERROR: a rejected add must NOT send a setLocalPages call (got ' + lp5.mock.calls + ') (round I)');
    if (JSON.stringify(lp5.nav) !== JSON.stringify(['Home Assistant', 'Grafana']))
        console.log('PAGE ERROR: a rejected add must not change the sidebar (got ' + JSON.stringify(lp5.nav) + ') (round I)');
    // (esc) round T: ESC dismisses the LP form error (keeps the typed values -
    // a dismiss is not a reset). The bad url from lp5 is still showing its
    // error; press Escape and it must clear, but the draft stays.
    await page.keyboard.press('Escape');
    await wait(150);
    const lpEsc = await page.evaluate(() => ({
        urlErr: document.querySelector('#lpUrlGroup').classList.contains('is-error'),
        urlMsg: (document.querySelector('#lpUrlGroup .p-form-validation__message') || {}).textContent || '',
        nameVal: document.querySelector('#lpName').value,
        urlVal: document.querySelector('#lpUrl').value,
    }));
    if (lpEsc.urlErr !== false)
        console.log('PAGE ERROR: an ESC must dismiss the LP form error (url group still is-error; got ' + lpEsc.urlErr + ') (round T)');
    if (lpEsc.urlMsg !== '')
        console.log('PAGE ERROR: an ESC must clear the LP form error message (got ' + JSON.stringify(lpEsc.urlMsg) + ') (round T)');
    if (lpEsc.urlVal !== 'http://10.0.0.5:8080' || lpEsc.nameVal !== 'Bad')
        console.log('PAGE ERROR: an ESC dismiss must KEEP the typed values (a dismiss is not a reset; got ' + JSON.stringify({ n: lpEsc.nameVal, u: lpEsc.urlVal }) + ') (round T)');

    // (reject 2) an empty name is rejected by the renderer.
    await page.click('#lpName', { clickCount: 3 });
    await page.evaluate(() => { const n = document.querySelector('#lpName'); n.value = ''; n.dispatchEvent(new Event('input', { bubbles: true })); });
    await page.click('#lpUrl', { clickCount: 3 });
    await page.evaluate(() => { const u = document.querySelector('#lpUrl'); u.value = ''; u.dispatchEvent(new Event('input', { bubbles: true })); });
    await page.click('#lpAddBtn');
    await wait(300);
    const lp6 = await page.evaluate(() => ({
        nameErr: document.querySelector('#lpNameGroup').classList.contains('is-error'),
        calls: window.__mockCore.settings.__localpages().calls,
    }));
    if (lp6.nameErr !== true)
        console.log('PAGE ERROR: an empty name must be rejected with an error on the Name field (got ' + lp6.nameErr + ') (round I)');
    if (lp6.calls !== 3)
        console.log('PAGE ERROR: an empty-name add must NOT send a setLocalPages call (got ' + lp6.calls + ') (round I)');

    // (remove) removing a page is now CONFIRM-GATED (round T; the house
    // .ucm-confirm idiom, like every other removal). Click the trash -> the
    // confirm row opens and the list is UNCHANGED; click Remove? -> it goes.
    await page.evaluate(() => {
        const b = document.querySelector('#lpList button[aria-label="Remove Grafana"]');
        if (b) b.click();
    });
    await wait(250);
    const lp7a = await page.evaluate(() => ({
        confirm: !!document.querySelector('#lpList .ucm-confirm'),
        confirmMsg: (() => { const m = document.querySelector('#lpList .ucm-confirm .ucm-confirm__msg'); return m ? m.textContent.trim() : null; })(),
        entries: [...document.querySelectorAll('.ucm-side .ucm-lp-entry a')].map((a) => a.textContent.trim()),
        mock: window.__mockCore.settings.__localpages(),
    }));
    if (lp7a.confirm !== true)
        console.log('PAGE ERROR: clicking a local-page remove must open the confirm gate (got confirm=' + lp7a.confirm + ') (round T)');
    if (!/Remove page/.test(lp7a.confirmMsg || '') || !/Grafana/.test(lp7a.confirmMsg || ''))
        console.log('PAGE ERROR: the remove confirm must name the page (got ' + JSON.stringify(lp7a.confirmMsg) + ') (round T)');
    if (JSON.stringify(lp7a.entries) !== JSON.stringify(['Home Assistant', 'Grafana']))
        console.log('PAGE ERROR: before confirming, the page must NOT be removed (got ' + JSON.stringify(lp7a.entries) + ') (round T)');
    if (lp7a.mock.calls !== 3 || lp7a.mock.value.length !== 2)
        console.log('PAGE ERROR: before confirming, no remove setLocalPages call may be sent (got ' + JSON.stringify(lp7a.mock) + ') (round T)');
    await page.screenshot({ path: path.join(SHOTS, '6c-lp-remove-confirm.png') });
    await page.evaluate(() => {
        const b = document.querySelector('#lpList .ucm-confirm .p-button--negative');
        if (b) b.click();
    });
    await wait(500);
    const lp7 = await page.evaluate(() => {
        const nav = document.querySelector('.ucm-side .p-side-navigation__list');
        const entries = nav ? [...nav.querySelectorAll('.ucm-lp-entry a')].map((a) => a.textContent.trim()) : null;
        const views = [...document.querySelectorAll('.ucm-view--webview')].map((v) => v.id);
        return {
            entries: entries,
            webviewViews: views,
            sepPresent: !!document.querySelector('.ucm-side .ucm-lp-sepitem'),
            confirmGone: !document.querySelector('#lpList .ucm-confirm'),
            mock: window.__mockCore.settings.__localpages(),
        };
    });
    if (JSON.stringify(lp7.entries) !== JSON.stringify(['Home Assistant']))
        console.log('PAGE ERROR: confirming the remove must leave exactly "Home Assistant" (got ' + JSON.stringify(lp7.entries) + ') (round T)');
    if (JSON.stringify(lp7.webviewViews) !== JSON.stringify(['view-lp-0']))
        console.log('PAGE ERROR: removing a page must remove its <webview> view (got ' + JSON.stringify(lp7.webviewViews) + ') (round I)');
    if (lp7.sepPresent !== true)
        console.log('PAGE ERROR: with one page left the separator must still show (got ' + lp7.sepPresent + ') (round I)');
    if (lp7.confirmGone !== true)
        console.log('PAGE ERROR: the confirm row must close after the remove (round T)');
    if (lp7.mock.calls !== 4 || lp7.mock.value.length !== 1)
        console.log('PAGE ERROR: the confirmed remove must send the shrunk list (got ' + JSON.stringify(lp7.mock) + ') (round T)');

    // (remove all) confirm-gated again: trash -> Remove? -> the separator
    // DISAPPEARS (the "only if there are local links added" requirement).
    await page.evaluate(() => {
        const b = document.querySelector('#lpList button[aria-label="Remove Home Assistant"]');
        if (b) b.click();
    });
    await wait(250);
    await page.evaluate(() => {
        const b = document.querySelector('#lpList .ucm-confirm .p-button--negative');
        if (b) b.click();
    });
    await wait(500);
    const lp8 = await page.evaluate(() => ({
        sepPresent: !!document.querySelector('.ucm-side .ucm-lp-sepitem'),
        entries: document.querySelectorAll('.ucm-lp-entry').length,
        views: document.querySelectorAll('.ucm-view--webview').length,
        emptyText: (() => { const l = document.querySelector('#lpList'); const e = l && l.querySelector('.ucm-lp__empty'); return e ? e.textContent.trim() : null; })(),
        mock: window.__mockCore.settings.__localpages(),
    }));
    if (lp8.sepPresent !== false)
        console.log('PAGE ERROR: removing the LAST page must hide the separator (got present=' + lp8.sepPresent + ') (round I)');
    if (lp8.entries !== 0 || lp8.views !== 0)
        console.log('PAGE ERROR: removing the last page must leave 0 entries + 0 webview views (got ' + JSON.stringify([lp8.entries, lp8.views]) + ') (round I)');
    if (lp8.emptyText !== 'No local pages yet — add one below.')
        console.log('PAGE ERROR: an emptied list must show the empty state again (got ' + JSON.stringify(lp8.emptyText) + ') (round I)');
    if (lp8.mock.calls !== 5 || lp8.mock.value.length !== 0)
        console.log('PAGE ERROR: the final remove must send an empty list (got ' + JSON.stringify(lp8.mock) + ') (round I)');
    const lp8o = await page.evaluate(() => {
        const side = document.querySelector('.ucm-side');
        return { cw: side.clientWidth, sw: side.scrollWidth };
    });
    if (lp8o.sw > lp8o.cw)
        console.log('PAGE ERROR: the empty-state sidebar must have NO horizontal overflow either (scrollWidth ' + lp8o.sw + ' > clientWidth ' + lp8o.cw + ') (round K)');

    // back to the dashboard for the rest of the run.
    await page.click('.ucm-side a[data-view="dashboard"]');
    await wait(300);
    // ---- 5s. round L: the SYSTEM page — journal + refresh schedule + power.
    // Runs in the authenticated LIGHT state (the light suite is the regression
    // proof for the .is-dark rules added with this page). Self-contained: it
    // navigates to #system itself and leaves the refresh schedule + power
    // state pristine (default + nothing scheduled).
    await page.click('.ucm-side a[data-view="system"]');
    await new Promise((r) => setTimeout(r, 600));

    const gS = await page.evaluate(() => {
        const view = document.querySelector('#view-system');
        const hidden = view ? view.classList.contains('ucm-hidden') : null;
        const navLinks = Array.from(document.querySelectorAll('.ucm-side .p-side-navigation__list > .p-side-navigation__item')).map((li) => {
            const a = li.querySelector('a[data-view]');
            return a ? a.dataset.view : (li.querySelector('.ucm-side__sep') ? 'sep' : 'other');
        });
        const active = (document.querySelector('.ucm-side .p-side-navigation__link.is-active') || {}).dataset || {};
        const cards = Array.from(document.querySelectorAll('#view-system .p-card .p-heading--5')).map((h) => h.textContent.trim());
        const journalBtn = (document.querySelector('#journalOpenBtn') || {}).textContent || null;
        const refreshNow = (document.querySelector('#refreshNow') || {}).textContent || null;
        const refreshVal = (document.querySelector('#refreshInput') || {}).value;
        const refreshPh = (document.querySelector('#refreshInput') || {}).placeholder;
        const rebootBtn = (document.querySelector('#rebootNowBtn') || {}).textContent || null;
        const shutdownBtn = (document.querySelector('#shutdownNowBtn') || {}).textContent || null;
        const schedRowHidden = (document.querySelector('#scheduledRow') || {}).classList ? document.querySelector('#scheduledRow').classList.contains('ucm-hidden') : null;
        const schedWhen = (document.querySelector('#schedWhen') || {}).value || null;
        // round T: the refresh card labels the IN-USE schedule (the dt)
        // 'Active schedule' (it was 'Schedule'; 'System' was dropped from the
        // card captions too - the page header already says we are in System).
        const schedDt = (() => { const dd = document.querySelector('#refreshNow'); if (!dd) return null; const row = dd.closest('.ucm-sys__kvrow'); const dt = row ? row.querySelector('dt') : null; return dt ? dt.textContent.trim() : null; })();
        // round R: the 3 card help texts (de-worded; the round-L versions named
        // journalctl / log-observe / install / systemd-logind - implementation
        // detail the user doesn't need). whitespace-normalized (the HTML wraps).
        const helps = Array.from(document.querySelectorAll('#view-system .ucm-lp__help')).map((p) => p.textContent.replace(/\s+/g, ' ').trim());
        // round S+3: the refresh card's row ORDER - the Pause toggle must sit ABOVE
        // the Refresh now button, with a hairline separator strictly between them.
        const rcard = document.querySelector('#refreshApplyBtn') ? document.querySelector('#refreshApplyBtn').closest('.p-card') : null;
        const rbody = rcard ? rcard.querySelector('.ucm-sys__body') : null;
        const rowSeq = rbody ? Array.from(rbody.children).map((c) => {
            if (c.classList && c.classList.contains('ucm-sys__holdrow')) return 'hold';
            if (c.classList && c.classList.contains('ucm-sys__sep')) return 'sep';
            if (c.querySelector && c.querySelector('#refreshNowBtn')) return 'refreshnow';
            return 'other';
        }) : null;
        return { hidden, navLinks, activeView: active.view || null, cards, journalBtn, refreshNow, refreshVal, rebootBtn, shutdownBtn, schedRowHidden, schedWhen, schedDt, refreshPh, helps, rowSeq };
    });
    if (gS.hidden) console.log('PAGE ERROR: the system view must be visible after switching to it (round L)');
    if (gS.activeView !== 'system') console.log('PAGE ERROR: the System nav link must be is-active on the system page (got ' + JSON.stringify(gS.activeView) + ') (round L)');
    // nav ORDER: the six fixed entries, with System immediately after Settings;
    // the local-pages sep/entries (if any) come AFTER System.
    const fixedOrder = ['dashboard', 'network', 'snaps', 'interfaces', 'settings', 'system'];
    const fixedSeen = gS.navLinks.filter((x) => fixedOrder.includes(x));
    if (JSON.stringify(fixedSeen) !== JSON.stringify(fixedOrder))
        console.log('PAGE ERROR: the fixed nav order is wrong / System is not directly below Settings (got ' + JSON.stringify(gS.navLinks) + ') (round L)');
    if (gS.navLinks.indexOf('system') !== 5)
        console.log('PAGE ERROR: System must be the 6th (last fixed) nav item (got ' + gS.navLinks.indexOf('system') + ') (round L)');
    if (JSON.stringify(gS.cards) !== JSON.stringify(['Journal', 'Snap refresh schedule', 'Memory', 'Time', 'Keyboard layout', 'Users', 'Power', 'Recovery']))
        console.log('PAGE ERROR: the system page must show exactly the 8 cards in order (got ' + JSON.stringify(gS.cards) + ') (round L; round T inserts Time; round T-KM4 inserts Keyboard; round MEM inserts Memory between the refresh schedule and Time; round USR inserts Users between Keyboard and Power; round RCV appends Recovery)');
    // round T: the refresh card examples are a TABLE now (the old wall of text
    // is gone): pin the structure + the exact 5 Option/Result rows (each row
    // verified against snapd ParseSchedule V2, timeutil/schedule.go).
    const rEx = await page.evaluate(() => {
        const tb = document.querySelector('#scheduleExamples');
        if (!tb) return null;
        const tds = Array.from(tb.querySelectorAll('tbody tr td'));
        return { isTable: !!tb.classList.contains('ucm-ifaces-table'), allMono: tds.length > 0 && tds.every((td) => td.classList.contains('ucm-mono')), rows: Array.from(tb.querySelectorAll('tbody tr')).map((tr) => Array.from(tr.children).map((td) => td.textContent.trim())) };
    });
    if (!rEx) console.log('PAGE ERROR: the refresh card must ship the examples table (#scheduleExamples) (round T)');
    else {
        if (!rEx.isTable) console.log('PAGE ERROR: the examples table must reuse the house table idiom (ucm-ifaces-table) so it blends with the other tables (round T)');
        if (!rEx.allMono) console.log('PAGE ERROR: every cell (the Option values AND the Result descriptions) must use the house mono font (ucm-mono, like the plugs/slots + channel/version cells) (round T)');
        if (rEx.rows.length !== 5) console.log('PAGE ERROR: the examples table must have 5 rows (got ' + rEx.rows.length + ') (round T)');
        if (JSON.stringify(rEx.rows[0]) !== JSON.stringify(['02:00-06:00', '(daily window)'])) console.log('PAGE ERROR: examples row 1 (got ' + JSON.stringify(rEx.rows[0]) + ') (round T)');
        if (JSON.stringify(rEx.rows[1]) !== JSON.stringify(['mon-fri,09:00-17:00', '(weekdays 9-17)'])) console.log('PAGE ERROR: examples row 2 (got ' + JSON.stringify(rEx.rows[1]) + ') (round T)');
        if (JSON.stringify(rEx.rows[2]) !== JSON.stringify(['sat,10:00~14:00/2', '(Saturdays, spread, split in 2)'])) console.log('PAGE ERROR: examples row 3 (got ' + JSON.stringify(rEx.rows[2]) + ') (round T)');
        if (JSON.stringify(rEx.rows[3]) !== JSON.stringify(['mon,10:00,,fri,15:00', '(Mondays at 10:00, Fridays at 15:00)'])) console.log('PAGE ERROR: examples row 4 (got ' + JSON.stringify(rEx.rows[3]) + ') (round T)');
        if (JSON.stringify(rEx.rows[4]) !== JSON.stringify(['fri-mon,06:00', '(wrap-around range, Fri-Mon at 06:00)'])) console.log('PAGE ERROR: examples row 5 (got ' + JSON.stringify(rEx.rows[4]) + ') (round T)');
    }
    if (gS.refreshPh !== 'e.g. 02:00-06:00 (empty = default)')
        console.log('PAGE ERROR: the refresh placeholder must keep a SINGLE example (the 2nd example was dropped for crowding) + the empty hint (got ' + JSON.stringify(gS.refreshPh) + ') (round T)');
    if (gS.schedDt !== 'Active schedule') console.log('PAGE ERROR: the refresh card must label the in-use schedule "Active schedule" (it was "Schedule") (got ' + JSON.stringify(gS.schedDt) + ') (round T)');
    if (gS.helps[1].indexOf('02:00-06:00') !== -1) console.log('PAGE ERROR: the refresh intro must not inline the examples any more (the table owns them; got ' + JSON.stringify(gS.helps[1]) + ') (round T)');

    // round R: the de-worded card help texts (exact, so the old verbose copy
    // can't regress). round T: the Time card adds a 4th help text. round T-KM4
    // adds the Keyboard 5th. round MEM adds the Memory 6th (the indices below
    // are the CURRENT order: journal, refresh, Memory, Time, Keyboard, power).
    if (gS.helps && gS.helps.length === 8) {
        if (gS.helps[0] !== 'The latest entries are shown; filter by unit or text and raise the minimum priority.')
            console.log('PAGE ERROR: the journal card help must drop the journalctl/log-observe sentence (got ' + JSON.stringify(gS.helps[0]) + ') (round R)');
        if (gS.helps[1] !== 'Schedule examples:')
            console.log('PAGE ERROR: the refresh card help must be exactly "Schedule examples:" (the wall of text is gone; the table owns the examples) (got ' + JSON.stringify(gS.helps[1]) + ') (round T)');
        if (gS.helps[2] !== 'Adjust the size of the temporary ram-disk used for /tmp and define swap memory')
            console.log('PAGE ERROR: the Memory card help must read the round MEM2 subtitle (got ' + JSON.stringify(gS.helps[2]) + ') (round MEM2)');
        if (gS.helps[3] !== 'Set the time manually (if time sync is off on the Network page) and pick the device\'s time zone')
            console.log('PAGE ERROR: the Time card help must read the round T-fix11 subtitle (got ' + JSON.stringify(gS.helps[3]) + ') (round T / T-fix11)');
        if (gS.helps[4] !== 'Change the keyboard layout for this console.')
            console.log('PAGE ERROR: the Keyboard card help must read the round T-KM4 subtitle (got ' + JSON.stringify(gS.helps[4]) + ') (round T-KM4)');
        if (gS.helps[5] !== 'SSH access for this device is granted through Ubuntu SSO accounts. Enter the email of an account that has an SSH key uploaded at login.ubuntu.com.')
            console.log('PAGE ERROR: the Users card help must read the round USR subtitle (got ' + JSON.stringify(gS.helps[5]) + ') (round USR)');
        if (gS.helps[6] !== 'Reboot or shut the system down now, or schedule it for later (logins are blocked from 5 minutes before).')
            console.log('PAGE ERROR: the power card help must drop the logind/survives-app-restart clause (got ' + JSON.stringify(gS.helps[6]) + ') (round R)');
        if (gS.helps[7] !== 'Reboot into recovery mode to repair or inspect the system, or factory reset to restore it to a pristine state')
            console.log('PAGE ERROR: the Recovery card help must read the round RCV subtitle (got ' + JSON.stringify(gS.helps[7]) + ') (round RCV)');
    } else {
        console.log('PAGE ERROR: the system page must show 8 card help texts (got ' + (gS.helps ? gS.helps.length : 'none') + ') (round R; round T adds Time; round T-KM4 adds Keyboard; round MEM adds Memory; round USR adds Users; round RCV adds Recovery)');
    }
    // round S+3: the refresh card rows must be ordered  Pause-toggle < separator <
    // Refresh-now  (the user asked to SWAP the toggle above the button and add a
    // separator between them). rowSeq is the card body's children tagged
    // hold/sep/refreshnow/other; sep must sit STRICTLY between hold and refreshnow.
    {
        const seq = gS.rowSeq || [];
        const iHold = seq.indexOf('hold');
        const iSep = seq.indexOf('sep');
        const iNow = seq.indexOf('refreshnow');
        if (!(iHold >= 0 && iSep > iHold && iNow > iSep))
            console.log('PAGE ERROR: the refresh card must order Pause-toggle < separator < Refresh-now (got ' + JSON.stringify(seq) + ') (round S+3)');
    }
    if (gS.journalBtn !== 'View system journal') console.log('PAGE ERROR: the journal card button is wrong (got ' + JSON.stringify(gS.journalBtn) + ') (round L)');
    if (gS.refreshNow !== 'Default (24/7, every 4 hours)') console.log('PAGE ERROR: the refresh schedule must read the default state (got ' + JSON.stringify(gS.refreshNow) + ') (round L)');
    if (gS.refreshVal !== '') console.log('PAGE ERROR: the schedule input must start empty (got ' + JSON.stringify(gS.refreshVal) + ') (round L)');
    if (gS.rebootBtn !== 'Reboot' || gS.shutdownBtn !== 'Shut down') console.log('PAGE ERROR: the power buttons are wrong (got ' + JSON.stringify([gS.rebootBtn, gS.shutdownBtn]) + ') (round L)');
    if (gS.schedRowHidden !== true) console.log('PAGE ERROR: the scheduled row must be hidden when nothing is scheduled (round L)');
    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(gS.schedWhen || '')) console.log('PAGE ERROR: the schedule time input must be pre-filled with a datetime-local value (got ' + JSON.stringify(gS.schedWhen) + ') (round L)');

    // ---- 5s-j: the journal modal (open + tail + filters + follow + close) ----
    // round O: a search or unit filter ALWAYS spans the FULL journal (the canned
    // pool is 257 lines - 250 "old" + the 7 newest tail; ONE old snapd entry sits
    // OUTSIDE the default 200-line tail), the count is configurable (default 200,
    // a number, or empty = ALL), and follow stays pinned to the bottom until the
    // user scrolls up (which STOPS the follow, terminal-style).
    await page.click('#journalOpenBtn');
    await new Promise((r) => setTimeout(r, 700));
    const j1 = await page.evaluate(() => {
        const modal = document.querySelector('.ucm-modal.ucm-modal--journal');
        const pre = modal && modal.querySelector('.ucm-journal__lines');
        const status = modal && (modal.querySelector('.ucm-journal__status') || {});
        const f = modal && modal.querySelector('.ucm-journal__filters');
        const btns = f ? Array.from(f.querySelectorAll('button')) : [];
        const centerOf = (e) => { const b = e.getBoundingClientRect(); return Math.round((b.top + b.bottom) / 2 * 10) / 10; };
        const unit = f && f.querySelector('input[aria-label="Filter by unit"]');
        const refresh = btns.find((b) => b.textContent === 'Refresh');
        const follow = btns.find((b) => b.textContent === 'Follow');
        const linesInp = f && f.querySelector('input[aria-label="Number of lines (empty = all)"]');
        return {
            present: !!modal,
            head: (modal && (modal.querySelector('.ucm-modal__head .p-heading--5') || {}).textContent) || null,
            text: pre ? pre.textContent : null,
            lineCount: pre ? pre.textContent.split('\n').filter((l) => l).length : 0,
            firstLine: pre ? (pre.textContent.split('\n').filter(Boolean)[0] || '') : null,
            lastLine: pre ? (pre.textContent.split('\n').filter(Boolean).pop() || '') : null,
            status: status.textContent || null,
            linesVal: linesInp ? linesInp.value : null,
            linesW: linesInp ? Math.round(linesInp.getBoundingClientRect().width) : null,
            matchPh: f && f.querySelector('input[aria-label="Match text"]') ? f.querySelector('input[aria-label="Match text"]').placeholder : null,
            // round O: the filter row is CENTER-aligned - the two buttons must sit
            // on the SAME line as the inputs (the bundle base `button` margin of
            // 18.88px bottom would otherwise lift their ink ~9px).
            align: unit && refresh ? Math.abs(centerOf(unit) - centerOf(refresh)) : null,
            btnMb: refresh ? getComputedStyle(refresh).marginBottom : null,
        };
    });
    if (!j1.present) console.log('PAGE ERROR: the journal modal must open (round L)');
    if (j1.head !== 'Journal') console.log('PAGE ERROR: the journal modal head is wrong (got ' + JSON.stringify(j1.head) + ') (round L)');
    // round O: the default view is a bounded TAIL - the 200 newest of the 207-line
    // canned pool (the 7 newest are the last 7 of the tail; the 7 oldest are cut).
    if (j1.lineCount !== 200) console.log('PAGE ERROR: the journal default view must be the 200-line tail (got ' + j1.lineCount + ' lines) (round O)');
    if (!/mid-journal entry 58/.test(j1.firstLine || '')) console.log('PAGE ERROR: the journal 200-tail must start at the 58th-middle entry (the 57 oldest are cut from the 257; terminal order; got ' + JSON.stringify(j1.firstLine) + ') (round M/O)');
    if (!/Clock change detected/.test(j1.lastLine || '')) console.log('PAGE ERROR: the journal tail must end with the newest entry (terminal order; got ' + JSON.stringify(j1.lastLine) + ') (round M)');
    if (!/200 entries/.test(j1.status || '')) console.log('PAGE ERROR: the journal status must report the entry count (got ' + JSON.stringify(j1.status) + ') (round L)');
    // round O: the count field defaults to 200 (a bounded tail; empty = all).
    if (j1.linesVal !== '200') console.log('PAGE ERROR: the journal lines control must default to 200 (got ' + JSON.stringify(j1.linesVal) + ') (round O)');
    // the count field is a COMPACT control (6rem), not the 13rem/100% bundle box
    if (!(j1.linesW >= 80 && j1.linesW <= 112)) console.log('PAGE ERROR: the journal lines control must be compact (~96px, got ' + JSON.stringify(j1.linesW) + ') (round O)');
    if (j1.matchPh !== 'match text (grep style)') console.log('PAGE ERROR: the match placeholder must be the short grep-style text (got ' + JSON.stringify(j1.matchPh) + ') (round P)');
    // round O: the filter row alignment (the two buttons on the inputs' line).
    if (j1.btnMb !== '0px') console.log('PAGE ERROR: the journal filter buttons must carry no bundle bottom margin (got ' + JSON.stringify(j1.btnMb) + ' - the 18.88px button margin) (round O)');
    if (j1.align == null || j1.align > 2) console.log('PAGE ERROR: the journal filter buttons must be vertically centered on the inputs (delta ' + JSON.stringify(j1.align) + 'px, want <=2) (round O)');

    // round O: a UNIT filter searches the FULL journal - it reaches an old snapd
    // entry that sits OUTSIDE the default 200-line tail (the load-bearing probe:
    // tail-only semantics would return just 2 entries here).
    await page.evaluate(() => {
        const inp = document.querySelector('.ucm-journal__filters input[aria-label="Filter by unit"]');
        inp.value = 'snapd';
    });
    await page.focus('.ucm-journal__filters input[aria-label="Filter by unit"]');
    await page.keyboard.press('Enter');
    await new Promise((r) => setTimeout(r, 500));
    const j2 = await page.evaluate(() => {
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        const status = document.querySelector('.ucm-modal--journal .ucm-journal__status');
        const t = pre ? pre.textContent : '';
        return { text: t, status: status ? status.textContent : null, reachesOld: /early snapd entry \(before the default 200-line tail\)/.test(t) };
    });
    if (!/refresh schedule window reached/.test(j2.text || '')) console.log('PAGE ERROR: the unit filter must keep the snapd lines (round L)');
    if (!j2.reachesOld) console.log('PAGE ERROR: a unit filter must reach entries OLDER than the tail window (the full journal - the "first start after boot" case; got ' + JSON.stringify((j2.status || '')) + ') (round O)');
    if (/CRON|systemd\[1\]/.test(j2.text || '')) console.log('PAGE ERROR: the unit filter must drop non-snapd lines (got: ' + JSON.stringify(j2.text) + ') (round L)');
    if (!/3 entries/.test(j2.status || '')) console.log('PAGE ERROR: the snapd unit filter must hit 3 entries in the full journal (2 newest + 1 old; got ' + JSON.stringify(j2.status) + ') (round O)');

    // round O: a SEARCH (grep) also spans the full journal (the unit filter is cleared first).
    await page.evaluate(() => {
        const unit = document.querySelector('.ucm-journal__filters input[aria-label="Filter by unit"]');
        unit.value = '';
        const m = document.querySelector('.ucm-journal__filters input[aria-label="Match text"]');
        m.value = 'CRON';
    });
    await page.focus('.ucm-journal__filters input[aria-label="Match text"]');
    await page.keyboard.press('Enter');
    await new Promise((r) => setTimeout(r, 500));
    const jMatch1 = await page.evaluate(() => {
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        const status = document.querySelector('.ucm-modal--journal .ucm-journal__status');
        return { text: pre ? pre.textContent : '', status: status ? status.textContent : null };
    });
    if (!/CRON/.test(jMatch1.text || '')) console.log('PAGE ERROR: a grep pattern must filter the entries (got ' + JSON.stringify(jMatch1.text) + ') (round N)');
    if (!/1 entries/.test(jMatch1.status || '')) console.log('PAGE ERROR: the CRON pattern must hit exactly 1 canned line (got ' + JSON.stringify(jMatch1.status) + ') (round N)');
    // the regex OR alternation: 'CRON|denied' = 2 lines (round N)
    await page.evaluate(() => {
        const unit = document.querySelector('.ucm-journal__filters input[aria-label="Filter by unit"]');
        unit.value = '';
        const m = document.querySelector('.ucm-journal__filters input[aria-label="Match text"]');
        m.value = 'CRON|denied';
    });
    await page.focus('.ucm-journal__filters input[aria-label="Match text"]');
    await page.keyboard.press('Enter');
    await new Promise((r) => setTimeout(r, 500));
    const jMatch2 = await page.evaluate(() => {
        const status = document.querySelector('.ucm-modal--journal .ucm-journal__status');
        return { status: status ? status.textContent : null };
    });
    if (!/2 entries/.test(jMatch2.status || '')) console.log('PAGE ERROR: the OR pattern (CRON|denied) must hit 2 lines (got ' + JSON.stringify(jMatch2.status) + ') (round N)');
    // an INVALID pattern (a lone '('): journalctl rejects it -> the error is
    // surfaced AND the controls stay ALIVE (the round-M stuck-busy regression).
    await page.evaluate(() => {
        const m = document.querySelector('.ucm-journal__filters input[aria-label="Match text"]');
        m.value = '(';
    });
    await page.focus('.ucm-journal__filters input[aria-label="Match text"]');
    await page.keyboard.press('Enter');
    await new Promise((r) => setTimeout(r, 400));
    const jBad = await page.evaluate(() => {
        const status = document.querySelector('.ucm-modal--journal .ucm-journal__status');
        return { status: status ? status.textContent : null };
    });
    if (!/Could not read the journal/.test(jBad.status || '')) console.log('PAGE ERROR: an invalid grep pattern must surface the journalctl error (got ' + JSON.stringify(jBad.status) + ') (round N)');
    // clear + Reload - the controls must be ALIVE again without a re-open
    await page.evaluate(() => {
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        pre.scrollTop = pre.scrollHeight; // re-stick to the bottom before the reload
        pre.dispatchEvent(new Event('scroll'));
        const unit = document.querySelector('.ucm-journal__filters input[aria-label="Filter by unit"]');
        unit.value = '';
        const m = document.querySelector('.ucm-journal__filters input[aria-label="Match text"]');
        m.value = '';
    });
    await page.click('.ucm-journal__filters button'); // Refresh (the first button)
    await new Promise((r) => setTimeout(r, 500));
    // round O: scroll back to the bottom first (the un-stick test came first) so the reload re-sticks cleanly
    const jBack = await page.evaluate(() => {
        const status = document.querySelector('.ucm-modal--journal .ucm-journal__status');
        return { status: status ? status.textContent : null };
    });
    if (!/200 entries/.test(jBack.status || '')) console.log('PAGE ERROR: after a rejected pattern the controls must still work (no re-open needed; got ' + JSON.stringify(jBack.status) + ') (round N)');

    // round O: the line count is configurable - a number re-reads the tail.
    await page.evaluate(() => {
        const li = document.querySelector('.ucm-journal__filters input[aria-label="Number of lines (empty = all)"]');
        li.value = '10';
        li.dispatchEvent(new Event('change'));
    });
    await new Promise((r) => setTimeout(r, 400));
    const jCount1 = await page.evaluate(() => {
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        const status = document.querySelector('.ucm-modal--journal .ucm-journal__status');
        return { n: pre ? pre.textContent.split('\n').filter(Boolean).length : null, status: status ? status.textContent : null };
    });
    if (jCount1.n !== 10 || !/10 entries/.test(jCount1.status || '')) console.log('PAGE ERROR: setting the count to 10 must show exactly the 10 newest (got ' + JSON.stringify(jCount1) + ') (round O)');
    // and the UNLIMITED option: an empty field reads the FULL journal.
    await page.evaluate(() => {
        const li = document.querySelector('.ucm-journal__filters input[aria-label="Number of lines (empty = all)"]');
        li.value = '';
        li.dispatchEvent(new Event('change'));
    });
    await new Promise((r) => setTimeout(r, 500));
    const jCount2 = await page.evaluate(() => {
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        const status = document.querySelector('.ucm-modal--journal .ucm-journal__status');
        const j = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__jlines ? window.__mockCore.machine.__jlines : null;
        return { n: pre ? pre.textContent.split('\n').filter(Boolean).length : null, status: status ? status.textContent : null, full: j ? j.full() : null };
    });
    if (jCount2.full !== 257) console.log('PAGE ERROR: the canned full journal must be 257 lines (250 old + 7 newest; got ' + JSON.stringify(jCount2.full) + ') (round O)');
    if (jCount2.n !== 257 || !/257 entries/.test(jCount2.status || '')) console.log('PAGE ERROR: an empty count must read the FULL journal (got ' + JSON.stringify(jCount2) + ') (round O)');
    // a SEARCH is NEVER limited by the count field (the user's ask: 'a search of any
    // kind and a filter by unit should always go across the full log, not just the
    // limited 200 lines'). unit=systemd + count=5 -> ALL 253 matching entries.
    await page.evaluate(() => {
        const unit = document.querySelector('.ucm-journal__filters input[aria-label="Filter by unit"]');
        unit.value = 'systemd';
        const li = document.querySelector('.ucm-journal__filters input[aria-label="Number of lines (empty = all)"]');
        li.value = '5';
        li.dispatchEvent(new Event('change'));
    });
    await new Promise((r) => setTimeout(r, 400));
    const jCount3 = await page.evaluate(() => {
        const status = document.querySelector('.ucm-modal--journal .ucm-journal__status');
        return { status: status ? status.textContent : null };
    });
    if (!/253 entries/.test(jCount3.status || '')) console.log('PAGE ERROR: a unit search must span the FULL journal and ignore the count field (253 = 249 old + 4 newest; got ' + JSON.stringify(jCount3.status) + ') (round O)');
    // restore the default view for the follow drives below
    await page.evaluate(() => {
        const unit = document.querySelector('.ucm-journal__filters input[aria-label="Filter by unit"]');
        unit.value = '';
        const li = document.querySelector('.ucm-journal__filters input[aria-label="Number of lines (empty = all)"]');
        li.value = '200';
        li.dispatchEvent(new Event('change'));
    });
    await new Promise((r) => setTimeout(r, 400));

    // FOLLOW: the pane stays pinned to the bottom as lines arrive (terminal)
    await page.evaluate(() => {
        const b = Array.from(document.querySelectorAll('.ucm-journal__filters button')).find((x) => x.textContent === 'Follow');
        if (b) b.click();
    });
    await new Promise((r) => setTimeout(r, 600));
    const j3 = await page.evaluate(() => {
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        const status = document.querySelector('.ucm-modal--journal .ucm-journal__status');
        const btns = Array.from(document.querySelectorAll('.ucm-journal__filters button')).map((b) => b.textContent);
        return {
            hasFollowLine: /Journal follow line one/.test(pre ? pre.textContent : ''),
            status: status ? status.textContent : null,
            followLabel: btns.includes('Stop'),
            atBottom: pre ? (pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 5) : null,
        };
    });
    if (!j3.hasFollowLine) console.log('PAGE ERROR: follow mode must stream the new journal lines (round L)');
    if (!/Following/.test(j3.status || '')) console.log('PAGE ERROR: the follow status must be live (got ' + JSON.stringify(j3.status) + ') (round L)');
    if (/(newest on top)/.test(j3.status || '')) console.log('PAGE ERROR: the follow status must not restate the (removed) newest-on-top order (got ' + JSON.stringify(j3.status) + ') (round M)');
    if (j3.followLabel !== true) console.log('PAGE ERROR: the Follow button must toggle to Stop while following (round L)');
    if (j3.atBottom !== true) console.log('PAGE ERROR: follow must keep the pane pinned to the bottom as lines ARRIVE (terminal-style auto-scroll; got ' + JSON.stringify(j3.atBottom) + ') (round O)');
    // round O: SCROLLING UP un-sticks the pane AND STOPS the follow (the user's
    // ask) - the streamed lines stop and the status says why.
    await page.evaluate(() => {
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        pre.scrollTop = 0;
        pre.dispatchEvent(new Event('scroll'));
    });
    await new Promise((r) => setTimeout(r, 300));
    const jScroll = await page.evaluate(() => {
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        const status = document.querySelector('.ucm-modal--journal .ucm-journal__status');
        const btns = Array.from(document.querySelectorAll('.ucm-journal__filters button')).map((b) => b.textContent);
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        return {
            unStuck: pre ? (pre.scrollHeight - pre.scrollTop - pre.clientHeight > 24) : null,
            status: status ? status.textContent : null,
            stopped: btns.includes('Follow') && !btns.includes('Stop'),
            atBottom: pre ? (pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 5) : null,
            stopCalls: m ? m.stopCalls : null,
        };
    });
    if (jScroll.unStuck !== true) console.log('PAGE ERROR: scrolling up must UN-stick the pane from the bottom (leave it where the user put it; got ' + JSON.stringify(jScroll.unStuck) + ') (round O)');
    if (jScroll.stopped !== true) console.log('PAGE ERROR: scrolling up during follow must STOP the follow (the button must read Follow; got ' + JSON.stringify(jScroll.stopped) + ') (round O)');
    if (jScroll.status !== 'Stopped following') console.log('PAGE ERROR: the scroll-stop must use the SAME short message as the button-stop (got ' + JSON.stringify(jScroll.status) + ') (round P)');
    if (jScroll.stopCalls < 1) console.log('PAGE ERROR: the scroll-stop must call journalStop (got ' + JSON.stringify(jScroll.stopCalls) + ') (round O)');
    // the pane must NOT be yanked back to the bottom after the un-stick
    await new Promise((r) => setTimeout(r, 200));
    const jScroll2 = await page.evaluate(() => {
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        return { stillStuckUp: pre ? (pre.scrollTop < pre.scrollHeight - pre.clientHeight) : null };
    });
    if (jScroll2.stillStuckUp !== true) console.log('PAGE ERROR: after scrolling up the pane must stay where the user put it (round O)');
    // a FILTERED follow: the stream honors the active unit filter (the real -f
    // runs with the same -u/-g/-p argv). unit=systemd -> only the matching
    // 'Journal follow line one' arrives; the snapd 'follow line two' must NOT.
    await page.evaluate(() => {
        const unit = document.querySelector('.ucm-journal__filters input[aria-label="Filter by unit"]');
        unit.value = 'systemd';
        const b = Array.from(document.querySelectorAll('.ucm-journal__filters button')).find((x) => x.textContent === 'Follow');
        if (b) b.click();
    });
    await new Promise((r) => setTimeout(r, 600));
    const jFilterFollow = await page.evaluate(() => {
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        const status = document.querySelector('.ucm-modal--journal .ucm-journal__status');
        const t = pre ? pre.textContent : '';
        return {
            hasSystemd: /Journal follow line one/.test(t),
            droppedSnapd: !/follow line two/.test(t),
            status: status ? status.textContent : null,
        };
    });
    if (!jFilterFollow.hasSystemd) console.log('PAGE ERROR: a filtered follow must stream the matching (systemd) line (round O)');
    if (!jFilterFollow.droppedSnapd) console.log('PAGE ERROR: a systemd-filtered follow must DROP the non-matching (snapd) line (the stream honors the -u filter; round O)');
    if (!/Following/.test(jFilterFollow.status || '')) console.log('PAGE ERROR: the filtered follow must be live (got ' + JSON.stringify(jFilterFollow.status) + ') (round O)');
    // a BUTTON stop (while stuck): the pane stays at the bottom (the auto-scroll
    // put it there; the stop must not yank it away) + the stop call is recorded.
    await page.evaluate(() => {
        const b = Array.from(document.querySelectorAll('.ucm-journal__filters button')).find((x) => x.textContent === 'Stop');
        if (b) b.click();
    });
    await new Promise((r) => setTimeout(r, 300));
    const j3b = await page.evaluate(() => {
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        return {
            stopCalls: m ? m.stopCalls : null,
            followCalls: m ? m.followCalls : null,
            atBottom: pre ? (pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 5) : null,
        };
    });
    if (j3b.followCalls < 2) console.log('PAGE ERROR: the filtered follow must have started (got ' + JSON.stringify(j3b.followCalls) + ' follow starts) (round O)');
    if (j3b.atBottom !== true) console.log('PAGE ERROR: a button stop must leave the pane at the bottom (got ' + JSON.stringify(j3b.atBottom) + ') (round O)');
    // a SCROLL-UP stop: the pane must stay WHERE THE USER SCROLLED (a stop must
    // never yank the reader back to the tail - that would undo the gesture).
    await page.evaluate(() => {
        const b = Array.from(document.querySelectorAll('.ucm-journal__filters button')).find((x) => x.textContent === 'Follow');
        if (b) b.click();
    });
    await new Promise((r) => setTimeout(r, 600));
    await page.evaluate(() => {
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        pre.scrollTop = 0;
        pre.dispatchEvent(new Event('scroll')); // un-stick -> the follow stops
    });
    await new Promise((r) => setTimeout(r, 300));
    const jScrollStop2 = await page.evaluate(() => {
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        return {
            stayed: pre ? (pre.scrollTop < 5) : null,
            stopCalls: m ? m.stopCalls : null,
        };
    });
    if (jScrollStop2.stayed !== true) console.log('PAGE ERROR: a scroll-up stop must NOT re-pin the pane (the user stayed put; got ' + JSON.stringify(jScrollStop2.stayed) + ') (round O)');
    if (jScrollStop2.stopCalls < 2) console.log('PAGE ERROR: the scroll-up stop must call journalStop (got ' + JSON.stringify(jScrollStop2.stopCalls) + ') (round O)');
    // ---- round Q: follow STOP/START cycles must NOT duplicate the lines ----
    // The old code registered a NEW onJournalLine on every follow start (released only at
    // modal close); main broadcasts each line to EVERY registered listener, so after N
    // restarts each line rendered N+1 times (the user's duplicated/triplicated report).
    const jSubs0 = await page.evaluate(() => {
        const j = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__jsubs ? window.__mockCore.machine.__jsubs : null;
        return j ? j() : null;
    });
    if (jSubs0 !== 1) console.log('PAGE ERROR: the journal modal must hold EXACTLY one live journal-line subscription (got ' + JSON.stringify(jSubs0) + ' after 3 stop/start cycles - each would duplicate a line) (round Q)');
    for (let cyc = 0; cyc < 2; cyc++) {
        await page.evaluate(() => {
            const b = Array.from(document.querySelectorAll('.ucm-journal__filters button')).find((x) => x.textContent === 'Follow');
            if (b) b.click();
        });
        await new Promise((r) => setTimeout(r, 600));
        await page.evaluate(() => {
            const b = Array.from(document.querySelectorAll('.ucm-journal__filters button')).find((x) => x.textContent === 'Stop');
            if (b) b.click();
        });
        await new Promise((r) => setTimeout(r, 300));
    }
    const jDup = await page.evaluate(() => {
        const j = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__jsubs ? window.__mockCore.machine.__jsubs : null;
        const pre = document.querySelector('.ucm-modal--journal .ucm-journal__lines');
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        const t = pre ? pre.textContent : '';
        return { subs: j ? j() : null, count: t.split('Journal follow line one').length - 1, followCalls: m ? m.followCalls : null };
    });
    if (jDup.subs !== 1) console.log('PAGE ERROR: extra stop/start cycles must NOT stack journal-line subscriptions (got ' + JSON.stringify(jDup.subs) + ' after 5 follow starts) (round Q)');
    if (jDup.count !== 1) console.log('PAGE ERROR: a restarted follow must stream each line EXACTLY once (got ' + jDup.count + 'x "Journal follow line one") (round Q)');
    if (!(jDup.followCalls >= 5)) console.log('PAGE ERROR: all 5 follow starts must have reached main (got ' + JSON.stringify(jDup.followCalls) + ') (round Q)');
    // close the modal (the X button; the Esc path is the 6b lock test's domain)
    await page.click('.ucm-modal--journal .ucm-modal__head button[aria-label="Close"]');
    await new Promise((r) => setTimeout(r, 250));
    const j4 = await page.evaluate(() => ({ modalGone: !document.querySelector('.ucm-modal--journal') }));
    if (!j4.modalGone) console.log('PAGE ERROR: the journal modal must close (round L)');

    // ---- 5s-r: the refresh SCHEDULE (round S+4: the STRUCTURED refresh.timer) ----
    // round S+4: the card now edits the ACTUAL snapd scheduling mechanism
    // (core.refresh.timer, timeutil.ParseSchedule), NOT the legacy windows-only
    // refresh.schedule. So the drives use structured values (weekdays + time).
    // (a) INVALID structured input is rejected BEFORE the IPC (no change, error
    //     shown): '25:00-06:00' is not a valid clock hour.
    await page.evaluate(() => { const inp = document.querySelector('#refreshInput'); inp.value = '25:00-06:00'; });
    await page.click('#refreshApplyBtn');
    await new Promise((r) => setTimeout(r, 300));
    const r1 = await page.evaluate(() => {
        const inp = document.querySelector('#refreshInput');
        const msg = document.querySelector('#refreshMsg');
        return { invalidShown: inp ? inp.classList.contains('is-error') : null, msg: msg ? msg.textContent : null, now: (document.querySelector('#refreshNow') || {}).textContent };
    });
    if (r1.invalidShown !== true) console.log('PAGE ERROR: an invalid clock hour (25:00) must be flagged in the UI (round S+4)');
    if (!/Not a valid timer/.test(r1.msg || '')) console.log('PAGE ERROR: the invalid message must say "Not a valid timer" (got ' + JSON.stringify(r1.msg) + ') (round S+4)');
    if (r1.now !== 'Default (24/7, every 4 hours)') console.log('PAGE ERROR: a rejected timer must not change the current value (got ' + JSON.stringify(r1.now) + ') (round S+4)');

    // (b) a VALID STRUCTURED timer: apply -> persisted to refresh.timer + current
    //     value updates + toast. (weekdays + time window - the new capability.)
    await page.evaluate(() => { const inp = document.querySelector('#refreshInput'); inp.value = 'mon-fri,09:00-17:00'; });
    await page.click('#refreshApplyBtn');
    await new Promise((r) => setTimeout(r, 700)); // the async change settles (250ms)
    const r2 = await page.evaluate(async () => {
        const now = (document.querySelector('#refreshNow') || {}).textContent;
        const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).map((t) => ((t.querySelector('.p-notification__title') || {}).textContent || ''));
        const rs = await (window.__mockCore || window.ucmCore).machine.refreshRead();
        const doc = (window.__mockCore.snaps.confStore('core') || {});
        return { now, toasts, value: rs ? rs.value : null, valid: rs ? rs.valid : null, storedTimer: doc.refresh ? doc.refresh.timer : null };
    });
    if (r2.now !== 'mon-fri,09:00-17:00') console.log('PAGE ERROR: the applied structured timer must become the current value (got ' + JSON.stringify(r2.now) + ') (round S+4)');
    if (!r2.toasts.includes('Refresh schedule updated')) console.log('PAGE ERROR: the timer apply must toast (got ' + JSON.stringify(r2.toasts) + ') (round S+4)');
    if (r2.value !== 'mon-fri,09:00-17:00' || r2.valid !== true) console.log('PAGE ERROR: the structured timer must be persisted + valid (got ' + JSON.stringify(r2) + ') (round S+4)');
    if (r2.storedTimer !== 'mon-fri,09:00-17:00') console.log('PAGE ERROR: the structured timer must land in core refresh.timer (got ' + JSON.stringify(r2.storedTimer) + ') (round S+4)');

    // (c) a LEGACY windows-only value is now REJECTED (the legacy refresh.schedule
    //     grammar is gone - a lone window with no day is valid ONLY when it has a
    //     ':' clock part; '02:00-06:00' IS a valid lone clock span, but a bare
    //     multi-window '02:00-06:00/21:00-22:00' is legacy-only and must fail now).
    await page.evaluate(() => { const inp = document.querySelector('#refreshInput'); inp.value = '02:00-06:00/21:00-22:00'; });
    await page.click('#refreshApplyBtn');
    await new Promise((r) => setTimeout(r, 300));
    const r2b = await page.evaluate(() => {
        const inp = document.querySelector('#refreshInput');
        const now = (document.querySelector('#refreshNow') || {}).textContent;
        return { invalidShown: inp ? inp.classList.contains('is-error') : null, now };
    });
    if (r2b.invalidShown !== true) console.log('PAGE ERROR: a legacy multi-window value (02:00-06:00/21:00-22:00) must now be rejected (round S+4)');
    if (r2b.now !== 'mon-fri,09:00-17:00') console.log('PAGE ERROR: the rejected legacy value must not change the current value (got ' + JSON.stringify(r2b.now) + ') (round S+4)');

    // (c2) TIME-then-weekday is the WRONG ORDER (snapd requires weekdays BEFORE
    // the time window): '9:00,mon' must be rejected (the day fragment follows the
    // time fragment within one set). This pins the ordering rule.
    await page.evaluate(() => { const inp = document.querySelector('#refreshInput'); inp.value = '9:00,mon'; });
    await page.click('#refreshApplyBtn');
    await new Promise((r) => setTimeout(r, 300));
    const r2c = await page.evaluate(() => {
        const inp = document.querySelector('#refreshInput');
        const now = (document.querySelector('#refreshNow') || {}).textContent;
        return { invalidShown: inp ? inp.classList.contains('is-error') : null, now };
    });
    if (r2c.invalidShown !== true) console.log('PAGE ERROR: time-then-weekday (9:00,mon) must be rejected - days come before the window (round S+4)');
    if (r2c.now !== 'mon-fri,09:00-17:00') console.log('PAGE ERROR: the rejected out-of-order value must not change the current value (got ' + JSON.stringify(r2c.now) + ') (round S+4)');

    // (d) "Use default" -> clears refresh.timer -> the default text returns.
    await page.click('#refreshDefaultBtn');
    await new Promise((r) => setTimeout(r, 700));
    const r3 = await page.evaluate(async () => {
        const rs = await (window.__mockCore || window.ucmCore).machine.refreshRead();
        const doc = (window.__mockCore.snaps.confStore('core') || {});
        return { now: (document.querySelector('#refreshNow') || {}).textContent, val: rs ? rs.value : null, input: (document.querySelector('#refreshInput') || {}).value, storedTimer: doc.refresh ? (doc.refresh.timer !== undefined ? doc.refresh.timer : 'absent') : 'no-refresh-node' };
    });
    if (r3.now !== 'Default (24/7, every 4 hours)') console.log('PAGE ERROR: "Use default" must restore the default text (got ' + JSON.stringify(r3.now) + ') (round S+4)');
    if (r3.val !== null && r3.val !== '') console.log('PAGE ERROR: "Use default" must clear the stored refresh.timer (got ' + JSON.stringify(r3.val) + ') (round S+4)');
    if (r3.input !== '') console.log('PAGE ERROR: "Use default" must clear the input (got ' + JSON.stringify(r3.input) + ') (round S+4)');
    // '' = cleared (the mock stores the empty scalar; real snapd drops it so the key is absent).

    // ---- 5s-rh: round S — the 'Pause auto-refresh' HOLD toggle ----
    // Runs in the authenticated LIGHT state (same proof as the rest of 5s).
    // Default hold OFF; the LIVE state (the mock's __store core refresh.hold)
    // is what the switch must reflect — set/cleared via the mock's __hold()
    // escape (models a CLI hold set OUTSIDE the app) and the real write path.
    // Leaves the schedule + power + hold state pristine.
    // 1) default: switch UNCHECKED, state line reads 'Not held' (loadSystem synced it)
    const rh0 = await page.evaluate(async () => {
        const sw = document.querySelector('#refreshHoldSwitch');
        const st = document.querySelector('#refreshHoldState');
        const core = window.__mockCore || window.ucmCore;
        const r = core.machine ? await core.machine.refreshHoldRead() : null;
        const doc = window.__mockCore ? (window.__mockCore.snaps.confStore('core') || {}) : {};
        return {
            checked: sw ? sw.checked : null,
            stateText: st ? st.textContent : null,
            active: r ? r.active : null,
            hold: r ? r.hold : null,
            storedHold: doc.refresh ? (doc.refresh.hold !== undefined ? doc.refresh.hold : 'absent') : 'no-refresh-node',
        };
    });
    if (rh0.checked !== false) console.log('PAGE ERROR: the hold toggle must default OFF (not checked) (got ' + JSON.stringify(rh0.checked) + ') (round S)');
    if (rh0.stateText !== 'Not held') console.log('PAGE ERROR: the default hold state line must read "Not held" (got ' + JSON.stringify(rh0.stateText) + ') (round S)');
    if (rh0.active !== false) console.log('PAGE ERROR: the default live read must be inactive (got ' + JSON.stringify(rh0.active) + ') (round S)');
    if (rh0.storedHold !== 'absent') console.log('PAGE ERROR: the default core refresh.hold must be ABSENT (got ' + JSON.stringify(rh0.storedHold) + ') (round S)');

    // 2) TOGGLE ON -> the real write path (mock confSet async change + settle) ->
    //    __store core refresh.hold = 'forever' + switch checked + state line + toast
    await page.click('#refreshHoldSwitch');
    await new Promise((r) => setTimeout(r, 700)); // the async change settles (250ms) + re-read
    const rh1 = await page.evaluate(async () => {
        const sw = document.querySelector('#refreshHoldSwitch');
        const st = document.querySelector('#refreshHoldState');
        const core = window.__mockCore || window.ucmCore;
        const r = core.machine ? await core.machine.refreshHoldRead() : null;
        const doc = window.__mockCore ? (window.__mockCore.snaps.confStore('core') || {}) : {};
        const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).map((t) => ((t.querySelector('.p-notification__title') || {}).textContent || ''));
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        return {
            checked: sw ? sw.checked : null,
            stateText: st ? st.textContent : null,
            active: r ? r.active : null,
            hold: r ? r.hold : null,
            storedHold: doc.refresh ? doc.refresh.hold : null,
            holdCalls: m ? m.holdCalls : null,
            toasts,
        };
    });
    if (rh1.checked !== true) console.log('PAGE ERROR: toggling ON must CHECK the switch (got ' + JSON.stringify(rh1.checked) + ') (round S)');
    if (rh1.active !== true) console.log('PAGE ERROR: toggling ON must set the LIVE hold active (got ' + JSON.stringify(rh1.active) + ') (round S)');
    if (rh1.storedHold !== 'forever') console.log('PAGE ERROR: toggling ON must persist core refresh.hold = "forever" (got ' + JSON.stringify(rh1.storedHold) + ') (round S)');
    if (rh1.hold !== 'forever') console.log('PAGE ERROR: the re-read must return the persisted hold string (got ' + JSON.stringify(rh1.hold) + ') (round S)');
    if (!/Held/.test(rh1.stateText || '')) console.log('PAGE ERROR: the ON state line must report held (got ' + JSON.stringify(rh1.stateText) + ') (round S)');
    if (rh1.holdCalls !== 1) console.log('PAGE ERROR: exactly one hold write must reach the backend (got ' + JSON.stringify(rh1.holdCalls) + ') (round S)');
    if (!rh1.toasts.includes('Auto-refresh paused')) console.log('PAGE ERROR: toggling ON must toast "Auto-refresh paused" (got ' + JSON.stringify(rh1.toasts) + ') (round S)');

    // 3) TOGGLE OFF -> unhold -> __store core refresh.hold cleared + switch
    //    unchecked + state 'Not held' + a distinct toast
    await page.click('#refreshHoldSwitch');
    await new Promise((r) => setTimeout(r, 700));
    const rh2 = await page.evaluate(async () => {
        const sw = document.querySelector('#refreshHoldSwitch');
        const st = document.querySelector('#refreshHoldState');
        const core = window.__mockCore || window.ucmCore;
        const r = core.machine ? await core.machine.refreshHoldRead() : null;
        const doc = window.__mockCore ? (window.__mockCore.snaps.confStore('core') || {}) : {};
        const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).map((t) => ((t.querySelector('.p-notification__title') || {}).textContent || ''));
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        return {
            checked: sw ? sw.checked : null,
            stateText: st ? st.textContent : null,
            active: r ? r.active : null,
            storedHold: doc.refresh ? (doc.refresh.hold !== undefined ? doc.refresh.hold : 'absent') : 'no-refresh-node',
            holdCalls: m ? m.holdCalls : null,
            toasts,
        };
    });
    if (rh2.checked !== false) console.log('PAGE ERROR: toggling OFF must UNCHECK the switch (got ' + JSON.stringify(rh2.checked) + ') (round S)');
    if (rh2.active !== false) console.log('PAGE ERROR: toggling OFF must clear the LIVE hold (got ' + JSON.stringify(rh2.active) + ') (round S)');
    if (rh2.storedHold !== 'absent') console.log('PAGE ERROR: toggling OFF must remove core refresh.hold (got ' + JSON.stringify(rh2.storedHold) + ') (round S)');
    if (rh2.stateText !== 'Not held') console.log('PAGE ERROR: the OFF state line must read "Not held" (got ' + JSON.stringify(rh2.stateText) + ') (round S)');
    if (rh2.holdCalls !== 2) console.log('PAGE ERROR: a second write must reach the backend (got ' + JSON.stringify(rh2.holdCalls) + ') (round S)');
    if (!rh2.toasts.includes('Auto-refresh resumed')) console.log('PAGE ERROR: toggling OFF must toast "Auto-refresh resumed" (got ' + JSON.stringify(rh2.toasts) + ') (round S)');

    // 4) THE PROOF: a hold set OUTSIDE the app (the CLI, via the __hold escape) is
    //    reflected on a view RE-ENTRY — the switch must sync from the LIVE read,
    //    not from a stale local var. Leave the system view, come back (which runs
    //    loadSystem -> refreshHoldRead), and the switch must be ON.
    await page.evaluate(() => { window.__mockCore.machine.__hold('2099-01-01T00:00:00Z'); });
    // verify the escape landed OUTSIDE the app's write path (no extra hold write)
    const rhPreNav = await page.evaluate(() => {
        const m = window.__mockCore.machine.__machine();
        const core = window.__mockCore || window.ucmCore;
        return { holdCalls: m.holdCalls };
    });
    if (rhPreNav.holdCalls !== 2) console.log('PAGE ERROR: the CLI-hold escape must NOT count as an app write (got holdCalls ' + JSON.stringify(rhPreNav.holdCalls) + ') (round S)');
    // leave the system view, then re-enter (fires loadSystem)
    await page.click('.ucm-side a[data-view="dashboard"]');
    await new Promise((r) => setTimeout(r, 300));
    await page.click('.ucm-side a[data-view="system"]');
    await new Promise((r) => setTimeout(r, 600));
    const rh3 = await page.evaluate(async () => {
        const sw = document.querySelector('#refreshHoldSwitch');
        const st = document.querySelector('#refreshHoldState');
        const core = window.__mockCore || window.ucmCore;
        const r = core.machine ? await core.machine.refreshHoldRead() : null;
        return {
            checked: sw ? sw.checked : null,
            stateText: st ? st.textContent : null,
            active: r ? r.active : null,
            hold: r ? r.hold : null,
        };
    });
    if (rh3.checked !== true) console.log('PAGE ERROR: a hold set OUTSIDE the app must sync the switch ON on re-entry (got ' + JSON.stringify(rh3.checked) + ') (round S)');
    if (rh3.active !== true) console.log('PAGE ERROR: the live read after an outside hold must be active (got ' + JSON.stringify(rh3.active) + ') (round S)');
    if (rh3.hold !== '2099-01-01T00:00:00Z') console.log('PAGE ERROR: the outside hold timestamp must be preserved (got ' + JSON.stringify(rh3.hold) + ') (round S)');
    if (rh3.stateText !== 'Held') console.log('PAGE ERROR: the outside-hold state line must read exactly "Held" (no held-until date; got ' + JSON.stringify(rh3.stateText) + ') (round S+2)');

    // 5) PRISTINE: clear the outside hold (escape 'clear') so later sections start clean.
    //    Re-enter so the switch syncs back to OFF before leaving the page.
    await page.evaluate(() => { window.__mockCore.machine.__hold('clear'); });
    await page.click('.ucm-side a[data-view="dashboard"]');
    await new Promise((r) => setTimeout(r, 300));
    await page.click('.ucm-side a[data-view="system"]');
    await new Promise((r) => setTimeout(r, 600));
    const rh4 = await page.evaluate(async () => {
        const sw = document.querySelector('#refreshHoldSwitch');
        const st = document.querySelector('#refreshHoldState');
        const doc = window.__mockCore ? (window.__mockCore.snaps.confStore('core') || {}) : {};
        return {
            checked: sw ? sw.checked : null,
            stateText: st ? st.textContent : null,
            storedHold: doc.refresh ? (doc.refresh.hold !== undefined ? doc.refresh.hold : 'absent') : 'no-refresh-node',
        };
    });
    if (rh4.checked !== false) console.log('PAGE ERROR: after clearing the outside hold the switch must sync back OFF (got ' + JSON.stringify(rh4.checked) + ') (round S)');
    if (rh4.storedHold !== 'absent') console.log('PAGE ERROR: the hold must be cleared to leave state pristine (got ' + JSON.stringify(rh4.storedHold) + ') (round S)');

    // ---- 5s-rn: round S+2 — the 'Refresh now' button ----
    // An immediate store refresh of ALL installed snaps (== `snap refresh` with no
    // names). It triggers a REAL async change (settled by waitChangeSettled) and
    // must NOT touch the conf store (a refresh is an operation, not a config write -
    // the hold/schedule above are the only things that live in conf).
    // 1) default: the button is present, ENABLED, and no refresh has run yet.
    const rn0 = await page.evaluate(() => {
        const btn = document.querySelector('#refreshNowBtn');
        const hint = document.querySelector('#refreshNowHint');
        const m = window.__mockCore.machine.__refreshNow ? window.__mockCore.machine.__refreshNow() : null;
        return { present: !!btn, label: btn ? btn.textContent : null, disabled: btn ? btn.disabled : null, hint: hint ? hint.textContent : null, calls: m };
    });
    if (rn0.present !== true) console.log('PAGE ERROR: the Refresh now button must be present on the refresh card (round S+2)');
    if (rn0.label !== 'Refresh now') console.log('PAGE ERROR: the Refresh now button label is wrong (got ' + JSON.stringify(rn0.label) + ') (round S+2)');
    if (rn0.disabled !== false) console.log('PAGE ERROR: the Refresh now button must be ENABLED by default (got ' + JSON.stringify(rn0.disabled) + ') (round S+2)');
    if (rn0.hint !== '') console.log('PAGE ERROR: no progress hint must show before a refresh (got ' + JSON.stringify(rn0.hint) + ') (round S+2)');
    if (rn0.calls !== 0) console.log('PAGE ERROR: no refresh must have run before the button is pressed (got ' + JSON.stringify(rn0.calls) + ') (round S+2)');

    // capture the LIVE core conf BEFORE the refresh (the before/after invariant:
    // a refresh must NOT write to the conf store - hold/schedule are the only conf
    // keys here and a refresh changes neither).
    const rnPre = await page.evaluate(() => {
        const doc = window.__mockCore.snaps.confStore('core') || {};
        return JSON.stringify(doc);
    });
    // 2) CLICK -> the mock refresh path runs (1 call) + the change settles + a
    //    positive toast + the button re-enables + the hint clears.
    await page.click('#refreshNowBtn');
    await new Promise((r) => setTimeout(r, 700)); // the async change settles (250ms) + the hint clears
    const rn1 = await page.evaluate(async () => {
        const btn = document.querySelector('#refreshNowBtn');
        const hint = document.querySelector('#refreshNowHint');
        const m = window.__mockCore.machine;
        const doc = window.__mockCore.snaps.confStore('core') || {};
        const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).map((t) => ((t.querySelector('.p-notification__title') || {}).textContent || ''));
        return {
            disabled: btn ? btn.disabled : null,
            hint: hint ? hint.textContent : null,
            calls: m.__refreshNow ? m.__refreshNow() : null,
            doc: JSON.stringify(doc),
            toasts,
        };
    });
    if (rn1.calls !== 1) console.log('PAGE ERROR: clicking Refresh now must reach the backend EXACTLY once (got ' + JSON.stringify(rn1.calls) + ') (round S+2)');
    if (rn1.disabled !== false) console.log('PAGE ERROR: the button must RE-ENABLE after the refresh settles (got ' + JSON.stringify(rn1.disabled) + ') (round S+2)');
    if (rn1.hint !== '') console.log('PAGE ERROR: the progress hint must clear once the change settles (got ' + JSON.stringify(rn1.hint) + ') (round S+2)');
    if (!rn1.toasts.includes('Refresh started')) console.log('PAGE ERROR: Refresh now must toast "Refresh started" (got ' + JSON.stringify(rn1.toasts) + ') (round S+2)');
    // the BEFORE/AFTER invariant: the refresh must NOT have changed the core conf doc
    // at all (a refresh is an operation, not a config write - the 5s-rh hold/schedule
    // keys are the only conf state here, and a refresh changes neither).
    if (rn1.doc !== rnPre) console.log('PAGE ERROR: a Refresh now must NOT mutate the core conf store (before ' + rnPre + ' after ' + rn1.doc + ') (round S+2)');

    // ---- 5s-mem: round MEM — the MEMORY card (core tmp.size + swap.size) ----
    // Runs on the system view in the authenticated LIGHT state (after 5s-rn;
    // the card is static DOM so its position among the 5s sections is free).
    // round MEM2: the two "current value" display rows are GONE (the pickers
    // permanently show the chosen value) — so the section asserts the pickers,
    // the labels + subtitle, and the GONE ids, and leaves the core conf store
    // pristine (default = both options UNSET: tmp 50% of RAM, swap no file).
    const mm0 = await page.evaluate(() => {
        const doc = window.__mockCore ? (window.__mockCore.snaps.confStore('core') || {}) : {};
        const help = Array.from(document.querySelectorAll('#view-system .ucm-lp__help'))
            .map((x) => x.textContent.replace(/\s+/g, ' ').trim());
        const ltmp = document.querySelector('label[for="memTmpSelect"]');
        const lswap = document.querySelector('label[for="memSwapSelect"]');
        return {
            tmpSel: (document.querySelector('#memTmpSelect') || {}).value,
            swapSel: (document.querySelector('#memSwapSelect') || {}).value,
            btn: !!document.querySelector('#memApplyBtn'),
            rowsGone: !document.querySelector('#memTmpNow') && !document.querySelector('#memSwapNow'),
            tmpLabel: ltmp ? ltmp.textContent.trim() : null,
            swapLabel: lswap ? lswap.textContent.trim() : null,
            subtitle: help[2] !== undefined ? help[2] : null,
            tmpStored: doc.tmp ? (doc.tmp.size !== undefined ? doc.tmp.size : 'absent') : 'no-tmp-node',
            swapStored: doc.swap ? (doc.swap.size !== undefined ? doc.swap.size : 'absent') : 'no-swap-node',
        };
    });
    if (mm0.tmpSel !== '' || mm0.swapSel !== '') console.log('PAGE ERROR: both pickers must sit on the default option when the options are unset (got ' + JSON.stringify([mm0.tmpSel, mm0.swapSel]) + ') (round MEM)');
    if (!mm0.btn) console.log('PAGE ERROR: the Memory Apply button must be present (round MEM)');
    if (mm0.rowsGone !== true) console.log('PAGE ERROR: the two display rows must be GONE from the card (round MEM2)');
    if (mm0.tmpLabel !== 'Temporary storage (/tmp)') console.log('PAGE ERROR: the tmp picker label must read "Temporary storage (/tmp)" (got ' + JSON.stringify(mm0.tmpLabel) + ') (round MEM2)');
    if (mm0.swapLabel !== 'Swap memory') console.log('PAGE ERROR: the swap picker label must read "Swap memory" (got ' + JSON.stringify(mm0.swapLabel) + ') (round MEM2)');
    if (mm0.subtitle !== 'Adjust the size of the temporary ram-disk used for /tmp and define swap memory') console.log('PAGE ERROR: the Memory subtitle must read the round MEM2 wording (got ' + JSON.stringify(mm0.subtitle) + ') (round MEM2)');
    if (mm0.tmpStored !== 'no-tmp-node' || mm0.swapStored !== 'no-swap-node') console.log('PAGE ERROR: a fresh core conf must carry NO tmp/swap options (got ' + JSON.stringify([mm0.tmpStored, mm0.swapStored]) + ') (round MEM)');

    // (a) a NO-OP apply (selections == the stored values) must not write.
    await page.click('#memApplyBtn');
    await new Promise((r) => setTimeout(r, 300));
    const mmA = await page.evaluate(() => {
        const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).map((t) => ((t.querySelector('.p-notification__title') || {}).textContent || ''));
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        return { toasts, writes: m && m.memWrites ? m.memWrites.length : null };
    });
    if ((mmA.writes || 0) !== 0) console.log('PAGE ERROR: a no-op Apply must NOT write (got ' + JSON.stringify(mmA.writes) + ') (round MEM)');
    if (!mmA.toasts.includes('No memory changes to apply')) console.log('PAGE ERROR: a no-op Apply must toast (got ' + JSON.stringify(mmA.toasts) + ') (round MEM)');

    // (b) an INVALID custom tmp (a decimal — the grammar is integers only) is
    //     rejected BEFORE the IPC (the house rule: flag the input, no change).
    await page.evaluate(() => { const s2 = document.querySelector('#memTmpSelect'); s2.value = 'custom'; s2.dispatchEvent(new Event('change')); document.querySelector('#memTmpCustom').value = '1.5G'; });
    await page.click('#memApplyBtn');
    await new Promise((r) => setTimeout(r, 300));
    const mmB = await page.evaluate(() => ({
        err: document.querySelector('#memTmpCustom') ? document.querySelector('#memTmpCustom').classList.contains('is-error') : null,
        msg: (document.querySelector('#memTmpMsg') || {}).textContent,
    }));
    if (mmB.err !== true || !/Invalid size/.test(mmB.msg || '')) console.log('PAGE ERROR: a decimal custom size (1.5G) must be flagged invalid (got ' + JSON.stringify(mmB) + ') (round MEM)');

    // (c) a valid-shape custom tmp BELOW the 16 MiB floor (8M) is rejected by
    //     snapd's tmp rule (validTmpfsSize).
    await page.evaluate(() => { document.querySelector('#memTmpCustom').value = '8M'; });
    await page.click('#memApplyBtn');
    await new Promise((r) => setTimeout(r, 300));
    const mmC = await page.evaluate(() => ({
        msg: (document.querySelector('#memTmpMsg') || {}).textContent,
        err: document.querySelector('#memTmpCustom') ? document.querySelector('#memTmpCustom').classList.contains('is-error') : null,
    }));
    if (mmC.err !== true || !/at least 16 MB/.test(mmC.msg || '')) console.log('PAGE ERROR: 8M must be rejected by the tmp >= 16 MiB rule (got ' + JSON.stringify(mmC) + ') (round MEM)');

    // (d) a valid-shape custom swap that is NOT a whole number of MB
    //     (1000000 bytes = ~0.95 MiB) is rejected by the swap rule
    //     (parseAndValidateSwapSize: sz % 1MiB == 0).
    await page.evaluate(() => {
        const tc = document.querySelector('#memTmpCustom'); tc.value = ''; tc.classList.remove('is-error');
        const ts = document.querySelector('#memTmpSelect'); ts.value = ''; ts.dispatchEvent(new Event('change'));
        const sw = document.querySelector('#memSwapSelect'); sw.value = 'custom'; sw.dispatchEvent(new Event('change'));
        document.querySelector('#memSwapCustom').value = '1000000';
    });
    await page.click('#memApplyBtn');
    await new Promise((r) => setTimeout(r, 300));
    const mmD = await page.evaluate(() => ({
        msg: (document.querySelector('#memSwapMsg') || {}).textContent,
        err: document.querySelector('#memSwapCustom') ? document.querySelector('#memSwapCustom').classList.contains('is-error') : null,
    }));
    if (mmD.err !== true || !/whole number of MB/.test(mmD.msg || '')) console.log('PAGE ERROR: a bare-bytes swap (1000000) must be rejected by the integer-MB rule (got ' + JSON.stringify(mmD) + ') (round MEM)');

    // (e) the real write: tmp 1G + swap 2G -> one conf PUT per changed field,
    //     the async changes settle, the pickers + the re-read + the conf doc
    //     all agree, both toasts fire.
    await page.evaluate(() => {
        const t = document.querySelector('#memTmpSelect'); t.value = '1G'; t.dispatchEvent(new Event('change'));
        const sw = document.querySelector('#memSwapSelect'); sw.value = '2G'; sw.dispatchEvent(new Event('change'));
        const sc = document.querySelector('#memSwapCustom'); sc.value = ''; sc.classList.remove('is-error');
    });
    await page.click('#memApplyBtn');
    await new Promise((r) => setTimeout(r, 900)); // both async changes settle (250ms each)
    const mmE = await page.evaluate(async () => {
        const core = window.__mockCore || window.ucmCore;
        const rd = core.machine ? await core.machine.memoryRead() : null;
        const doc = window.__mockCore ? (window.__mockCore.snaps.confStore('core') || {}) : {};
        const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).map((t) => ((t.querySelector('.p-notification__title') || {}).textContent || ''));
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        return {
            read: rd || null,
            tmpStored: doc.tmp ? (doc.tmp.size !== undefined ? doc.tmp.size : 'absent') : 'no-tmp-node',
            swapStored: doc.swap ? (doc.swap.size !== undefined ? doc.swap.size : 'absent') : 'no-swap-node',
            toasts,
            writes: m ? m.memWrites || null : null,
            tmpSelAfter: (document.querySelector('#memTmpSelect') || {}).value,
            swapSelAfter: (document.querySelector('#memSwapSelect') || {}).value,
        };
    });
    if (!mmE.read || mmE.read.tmp !== '1G' || mmE.read.swap !== '2G') console.log('PAGE ERROR: the re-read must return the stored sizes (got ' + JSON.stringify(mmE.read) + ') (round MEM)');
    if (mmE.tmpStored !== '1G' || mmE.swapStored !== '2G') console.log('PAGE ERROR: the sizes must land in the core conf doc (got ' + JSON.stringify([mmE.tmpStored, mmE.swapStored]) + ') (round MEM)');
    if (mmE.tmpSelAfter !== '1G' || mmE.swapSelAfter !== '2G') console.log('PAGE ERROR: the pickers must reflect the applied values (got ' + JSON.stringify([mmE.tmpSelAfter, mmE.swapSelAfter]) + ') (round MEM)');
    if (!mmE.toasts.includes('tmp size updated') || !mmE.toasts.includes('swap size updated')) console.log('PAGE ERROR: both applies must toast (got ' + JSON.stringify(mmE.toasts) + ') (round MEM)');
    if (!Array.isArray(mmE.writes) || JSON.stringify(mmE.writes) !== JSON.stringify([['tmp', '1G'], ['swap', '2G']])) console.log('PAGE ERROR: exactly the two changed fields must be written, in order (got ' + JSON.stringify(mmE.writes) + ') (round MEM)');

    // (f) CLEAR both back to the defaults (the '' = unset write) - pristine end.
    await page.evaluate(() => {
        const t = document.querySelector('#memTmpSelect'); t.value = ''; t.dispatchEvent(new Event('change'));
        const sw = document.querySelector('#memSwapSelect'); sw.value = ''; sw.dispatchEvent(new Event('change'));
    });
    await page.click('#memApplyBtn');
    await new Promise((r) => setTimeout(r, 900));
    const mmF = await page.evaluate(async () => {
        const core = window.__mockCore || window.ucmCore;
        const rd = core.machine ? await core.machine.memoryRead() : null;
        const doc = window.__mockCore ? (window.__mockCore.snaps.confStore('core') || {}) : {};
        return {
            tmpStored: doc.tmp ? (doc.tmp.size !== undefined ? doc.tmp.size : 'absent') : 'no-tmp-node',
            swapStored: doc.swap ? (doc.swap.size !== undefined ? doc.swap.size : 'absent') : 'no-swap-node',
            read: rd || null,
            tmpSelAfter: (document.querySelector('#memTmpSelect') || {}).value,
            swapSelAfter: (document.querySelector('#memSwapSelect') || {}).value,
        };
    });
    if (mmF.tmpSelAfter !== '' || mmF.swapSelAfter !== '') console.log('PAGE ERROR: clearing both must restore the default picker options (got ' + JSON.stringify([mmF.tmpSelAfter, mmF.swapSelAfter]) + ') (round MEM)');
    if (!(mmF.tmpStored === '' || mmF.tmpStored === 'absent' || mmF.tmpStored === 'no-tmp-node')) console.log('PAGE ERROR: the cleared tmp option must be empty/absent (got ' + JSON.stringify(mmF.tmpStored) + ') (round MEM)');
    if (!(mmF.swapStored === '' || mmF.swapStored === 'absent' || mmF.swapStored === 'no-swap-node')) console.log('PAGE ERROR: the cleared swap option must be empty/absent (got ' + JSON.stringify(mmF.swapStored) + ') (round MEM)');
    if (!mmF.read || (mmF.read.tmp !== '' && mmF.read.tmp !== null) || (mmF.read.swap !== '' && mmF.read.swap !== null)) console.log('PAGE ERROR: the cleared read must return unset (got ' + JSON.stringify(mmF.read) + ') (round MEM)');

    // back on the system view; the 5s-p power section runs next (leaves it pristine too)    // ---- 5s-jrn: round JRN — the JOURNAL card's persistence toggle ----
    // Runs on the system view in the authenticated LIGHT state (after 5s-mem).
    // The toggle writes core journal.persistent (the mock stores the raw
    // STRING the renderer sends; the app accepts boolean|string|number).
    // Leaves the core conf pristine: the default state = the option ABSENT
    // (volatile = the fresh-Core journal).
    const jp0 = await page.evaluate(async () => {
        const core = window.__mockCore || window.ucmCore;
        const rd = core.machine ? await core.machine.journalPersistentRead() : null;
        const doc = window.__mockCore ? (window.__mockCore.snaps.confStore('core') || {}) : {};
        return {
            checked: (document.querySelector('#journalPersistentSwitch') || {}).checked,
            stateText: (document.querySelector('#journalPersistentState') || {}).textContent,
            label: (() => { const l = document.querySelector('label[for="journalPersistentSwitch"]') || document.querySelector('#journalPersistentSwitch').closest('.ucm-sys__holdrow').querySelector('.ucm-sys__holdlabel'); return l ? l.textContent.trim() : null; })(),
            read: rd || null,
            stored: doc.journal ? (doc.journal.persistent !== undefined ? doc.journal.persistent : 'absent') : 'no-journal-node',
        };
    });
    if (jp0.checked !== false) console.log('PAGE ERROR: the journal toggle must default OFF (volatile; got ' + JSON.stringify(jp0.checked) + ') (round JRN)');
    if (jp0.stateText !== 'Volatile') console.log('PAGE ERROR: the default state line must read "Volatile" (got ' + JSON.stringify(jp0.stateText) + ') (round JRN)');
    if (jp0.label !== 'Persistent journal') console.log('PAGE ERROR: the toggle label must read "Persistent journal" (got ' + JSON.stringify(jp0.label) + ') (round JRN)');
    if (jp0.read && jp0.read.persistent !== null) console.log('PAGE ERROR: a fresh core must have the journal option ABSENT (got ' + JSON.stringify(jp0.read) + ') (round JRN)');
    if (jp0.stored !== 'no-journal-node') console.log('PAGE ERROR: a fresh core conf must carry NO journal option (got ' + JSON.stringify(jp0.stored) + ') (round JRN)');

    // (a) FLIP ON -> the real write path ('true') -> the async change settles
    //     + the switch checks + the state line + the re-read + the conf doc
    //     all agree + the positive toast.
    await page.click('#journalPersistentSwitch');
    await new Promise((r) => setTimeout(r, 700)); // the async change settles (250ms) + the re-read
    const jp1 = await page.evaluate(async () => {
        const core = window.__mockCore || window.ucmCore;
        const rd = core.machine ? await core.machine.journalPersistentRead() : null;
        const doc = window.__mockCore ? (window.__mockCore.snaps.confStore('core') || {}) : {};
        const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).map((t) => ((t.querySelector('.p-notification__title') || {}).textContent || ''));
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        return {
            checked: (document.querySelector('#journalPersistentSwitch') || {}).checked,
            stateText: (document.querySelector('#journalPersistentState') || {}).textContent,
            read: rd || null,
            stored: doc.journal ? (doc.journal.persistent !== undefined ? doc.journal.persistent : 'absent') : 'no-journal-node',
            toasts,
            writes: m && m.journalWrites ? m.journalWrites.slice() : null,
        };
    });
    if (jp1.checked !== true) console.log('PAGE ERROR: flipping ON must CHECK the switch (got ' + JSON.stringify(jp1.checked) + ') (round JRN)');
    if (jp1.stateText !== 'Persistent on disk') console.log('PAGE ERROR: the ON state line must read "Persistent on disk" (got ' + JSON.stringify(jp1.stateText) + ') (round JRN)');
    if (!jp1.read || !(jp1.read.persistent === true || jp1.read.persistent === 'true')) console.log('PAGE ERROR: the re-read must report persistent (got ' + JSON.stringify(jp1.read) + ') (round JRN)');
    if (!(jp1.stored === true || jp1.stored === 'true')) console.log('PAGE ERROR: the ON write must land in the core conf doc (got ' + JSON.stringify(jp1.stored) + ') (round JRN)');
    if (!jp1.toasts.includes('Journal is now persistent')) console.log('PAGE ERROR: flipping ON must toast (got ' + JSON.stringify(jp1.toasts) + ') (round JRN)');
    if (!Array.isArray(jp1.writes) || JSON.stringify(jp1.writes) !== JSON.stringify(['true'])) console.log('PAGE ERROR: exactly one ON write (the string "true", like the CLI) must reach the backend (got ' + JSON.stringify(jp1.writes) + ') (round JRN)');

    // (b) FLIP OFF -> the 'false' write (NEVER '' - the '' would be a snapd
    //     no-op; the explicit false is what tears the dir down) -> unchecked
    //     + "Volatile" + the re-read + the conf doc agree + the toast.
    await page.click('#journalPersistentSwitch');
    await new Promise((r) => setTimeout(r, 700));
    const jp2 = await page.evaluate(async () => {
        const core = window.__mockCore || window.ucmCore;
        const rd = core.machine ? await core.machine.journalPersistentRead() : null;
        const doc = window.__mockCore ? (window.__mockCore.snaps.confStore('core') || {}) : {};
        const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).map((t) => ((t.querySelector('.p-notification__title') || {}).textContent || ''));
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        return {
            checked: (document.querySelector('#journalPersistentSwitch') || {}).checked,
            stateText: (document.querySelector('#journalPersistentState') || {}).textContent,
            read: rd || null,
            stored: doc.journal ? (doc.journal.persistent !== undefined ? doc.journal.persistent : 'absent') : 'no-journal-node',
            toasts,
            writes: m && m.journalWrites ? m.journalWrites.slice() : null,
        };
    });
    if (jp2.checked !== false) console.log('PAGE ERROR: flipping OFF must UNCHECK the switch (got ' + JSON.stringify(jp2.checked) + ') (round JRN)');
    if (jp2.stateText !== 'Volatile') console.log('PAGE ERROR: the OFF state line must read "Volatile" (got ' + JSON.stringify(jp2.stateText) + ') (round JRN)');
    if (!jp2.read || !(jp2.read.persistent === false || jp2.read.persistent === 'false')) console.log('PAGE ERROR: the re-read must report non-persistent (got ' + JSON.stringify(jp2.read) + ') (round JRN)');
    if (!jp2.toasts.includes('Journal is now volatile')) console.log('PAGE ERROR: flipping OFF must toast (got ' + JSON.stringify(jp2.toasts) + ') (round JRN)');
    if (!Array.isArray(jp2.writes) || JSON.stringify(jp2.writes) !== JSON.stringify(['true', 'false'])) console.log('PAGE ERROR: the OFF write must be the explicit "false" (never the no-op ""; got ' + JSON.stringify(jp2.writes) + ') (round JRN)');

    // (c) PRISTINE end: clear the option (the mock's confSet null-delete, the
    //     test escape - the app itself never writes null) so the rest of the
    //     run sees a fresh-core journal state.
    await page.evaluate(async () => {
        const core = window.__mockCore || window.ucmCore;
        const chg = await core.snaps.confSet('core', { 'journal.persistent': null });
        if (chg && chg.id != null) await new Promise((r) => setTimeout(r, 400)); // the stub change settles
        const rd = core.machine ? await core.machine.journalPersistentRead() : null;
        return rd;
    });
    // (the read after the delete: the hollow {journal:{}} ghost is tolerated by
    // the shape-robust read -> null = the pristine state.)

    // back on the system view; the 5s-p power section runs next (leaves it pristine too)
    // ---- 5s-t: round T — the TIME card (set-time gate + wall clock + timezone + topbar clock) ----
    // Runs on the system view in the authenticated LIGHT state. The NTP gate is
    // SHARED with the Network "Sync time from internet" toggle (the mock's
    // timesync.ntp flag): section 3i left it ON, so (t0) proves the greyed
    // state; (t1) turns it off via the SAME toggle path the real app uses;
    // (t6) restores it ON so 5s-p and the run end pristine.
    await wait(150);
    let t0 = await page.evaluate(() => {
      return {
        card: !!document.querySelector('#view-system .p-card .p-heading--5') && Array.prototype.some.call(
          document.querySelectorAll('#view-system .p-card .p-heading--5'), (h) => h.textContent.trim() === 'Time'),
        // round T-fix11: the "Current time" kvrow was removed — it showed a
        // stale snapshot of the wall clock (taken when the page was opened)
        // and a redundant "(time sync is on …)" note. The topbar clock carries
        // the live time; the NTP state greys the set-time row. Guard: the
        // spans must be GONE from the card.
        timeNowGone: !document.querySelector('#timeNow') && !document.querySelector('#timeNtpState'),
        sep: (() => {
          const card = Array.prototype.slice.call(document.querySelectorAll('#view-system .p-card'))
            .find((c) => { const h = c.querySelector('.p-heading--5'); return h && h.textContent.trim() === 'Time'; });
          if (!card) return null;
          const setInp = card.querySelector('#timeSetInput');
          const zoneInp = card.querySelector('#timeZoneSelect');
          const sep = card.querySelector('.ucm-sys__sep');
          if (!sep || !setInp || !zoneInp) return null;
          const s = sep.getBoundingClientRect(), a = setInp.getBoundingClientRect(), b = zoneInp.getBoundingClientRect();
          return { present: true, between: s.top > a.bottom && s.top < b.top };
        })(),
        timeInp: (document.querySelector('#timeSetInput') || {}).disabled,
        timeBtn: (document.querySelector('#timeSetBtn') || {}).disabled,
        zoneN: document.querySelector('#timeZoneSelect') ? document.querySelector('#timeZoneSelect').options.length : null,
        zoneVal: (document.querySelector('#timeZoneSelect') || {}).value,
        zoneDisabled: (document.querySelector('#timeZoneSelect') || {}).disabled,
        zoneBtn: (document.querySelector('#timeZoneApplyBtn') || {}).disabled,
        clockVisible: !!document.querySelector('#topbarClock') && !document.querySelector('#topbarClock').classList.contains('ucm-hidden'),
        clockText: (document.querySelector('#topbarClock') || {}).textContent || null,
        // round T-fix9: the topbar clock geometry + style (the ink-nudge, the
        // middot separator, the uniform 1rem gaps). gap = title border-box
        // right -> clock border-box left (the flex gap; pre-fix this was 16px
        // + the round-T margin-left 14.4px = ~30.4px).
        clockStyle: (() => {
          const c = document.querySelector('#topbarClock');
          if (!c) return null;
          const cs = getComputedStyle(c);
          const be = getComputedStyle(c, '::before');
          const t = document.querySelector('#topbarTitle');
          return {
            top: cs.top,
            position: cs.position,
            mid: be.content,
            midMr: be.marginRight,
            midFam: (be.fontFamily || '').slice(0, 24),
            gap: (t && c) ? c.getBoundingClientRect().left - t.getBoundingClientRect().left - t.getBoundingClientRect().width : null,
          };
        })(),
        m: (window.__mockCore.machine.__t ? window.__mockCore.machine.__t() : null),
      };
    });
    if (!t0.card) console.log('PAGE ERROR: the Time card must sit between the refresh schedule and power (round T)');
    if (t0.timeNowGone !== true) console.log('PAGE ERROR: the Time card must NOT carry the removed "Current time" line / sync note (round T-fix11)');
    if (!t0.sep || !t0.sep.present || !t0.sep.between) console.log('PAGE ERROR: the Time card hairline must sit BETWEEN the set-time and time-zone groups (got ' + JSON.stringify(t0.sep) + ') (round T-fix11)');
    if (t0.timeInp !== true || t0.timeBtn !== true) console.log('PAGE ERROR: with NTP on the manual time set must be disabled (got ' + JSON.stringify([t0.timeInp, t0.timeBtn]) + ') (round T)');
    if (t0.zoneN < 30) console.log('PAGE ERROR: the timezone picker must carry the bundled zone list (got ' + JSON.stringify(t0.zoneN) + ') (round T)');
    // BUG-2 LOCK: the timezone picker must be SELECTABLE (enabled) with options —
    // the round-T markup carried a permanent `disabled` and loadSystem never cleared
    // it, so the pulldown was hard-locked to the preselected zone (Etc/UTC).
    if (t0.zoneDisabled !== false || t0.zoneN < 30 || !t0.zoneVal)
        console.log('PAGE ERROR: the timezone picker must be ENABLED with the bundled list (not hard-locked to a single zone) (got disabled=' + JSON.stringify(t0.zoneDisabled) + ', n=' + JSON.stringify(t0.zoneN) + ', val=' + JSON.stringify(t0.zoneVal) + ') (round-T-fix bug 2)');
    if (t0.zoneVal !== 'Etc/UTC') console.log('PAGE ERROR: the timezone picker must preselect the LIVE zone (got ' + JSON.stringify(t0.zoneVal) + ') (round T)');
    if (t0.zoneBtn !== false) console.log('PAGE ERROR: the timezone apply must be enabled (the zone is not gated by NTP) (round T)');
    if (t0.clockVisible !== true) console.log('PAGE ERROR: the topbar clock must be PERMANENTLY visible (no toggle, round-T-fix8)');
    // round T-fix9: the topbar clock is HH:MM (NO seconds — the full wall
    // clock with seconds lives on the Time card's "Current time" line).
    if (!/^\d\d:\d\d$/.test((t0.clockText || '').trim())) console.log('PAGE ERROR: the topbar clock must render HH:MM (no seconds, round-T-fix9) (got ' + JSON.stringify(t0.clockText) + ')');
    // round T-fix10: the clock is centered on the page-title CAPTION, not on
    // the bar. The 24px title's cap-height ink sits ~2px BELOW the topbar's
    // geometric (flex) center, so the committed 2px (round T-fix9) read as
    // bar-centered on the VM — the user asked for caption-centered, hence
    // +2px -> 4px. A box-centre guard can't see this (the flex boxes ARE
    // centred) and the container's exact variable-font ink offset differs from
    // the VM's, so pin the SHIPPED nudge value (the VM is the visual
    // authority); a revert to 2px/0px fires this.
    if (t0.clockStyle && (t0.clockStyle.position !== 'relative' || t0.clockStyle.top !== '4px'))
        console.log('PAGE ERROR: the topbar clock must carry the 4px caption-ink nudge (got ' + JSON.stringify(t0.clockStyle && { position: t0.clockStyle.position, top: t0.clockStyle.top }) + ') (round-T-fix10)');
    // round T-fix9: a MIDDOT hairline separates the clock from the page title
    // (it reads as chrome, not a title continuation) — mono, matching the
    // clock's ink, with 16px trailing space.
    if (t0.clockStyle && (t0.clockStyle.mid || '').indexOf('·') < 0)
        console.log('PAGE ERROR: the topbar clock must carry a middot separator before it (got ' + JSON.stringify(t0.clockStyle && t0.clockStyle.mid) + ') (round-T-fix9)');
    if (t0.clockStyle && (t0.clockStyle.midMr !== '16px' || !/mono/i.test(t0.clockStyle.midFam)))
        console.log('PAGE ERROR: the topbar middot must be mono with 16px trailing space (got ' + JSON.stringify(t0.clockStyle && { midMr: t0.clockStyle.midMr, midFam: t0.clockStyle.midFam }) + ') (round-T-fix9)');
    // round T-fix9: UNIFORM spacing — the topbar flex gap (1rem = 16px) is the
    // ONLY spacing between the title and the clock (the round-T margin-left:
    // .9rem double-gap is gone; pre-fix measured ~30.4px).
    if (t0.clockStyle && !(t0.clockStyle.gap >= 15.5 && t0.clockStyle.gap <= 16.5))
        console.log('PAGE ERROR: the title-to-clock spacing must be the uniform 1rem flex gap (got ' + JSON.stringify(t0.clockStyle.gap) + 'px — the round-T margin-left double-gap?) (round-T-fix9)');

    // (t1) turn NTP OFF via the shared toggle path (the Network sync switch's
    // mock method — the SAME flag the gate reads) -> the manual rows enable.
    await page.evaluate(() => window.__mockCore.timesync.setEnabled(false));
    await page.click('.ucm-side a[data-view="dashboard"]');
    await page.click('.ucm-side a[data-view="system"]');
    await wait(600);
    let t1 = await page.evaluate(() => {
      return {
        timeInp: (document.querySelector('#timeSetInput') || {}).disabled,
        timeBtn: (document.querySelector('#timeSetBtn') || {}).disabled,
        inpVal: (document.querySelector('#timeSetInput') || {}).value,
      };
    });
    if (t1.timeInp !== false || t1.timeBtn !== false) console.log('PAGE ERROR: with NTP off the manual time set must be enabled (got ' + JSON.stringify([t1.timeInp, t1.timeBtn]) + ') (round T)');
    if (!/\d{4}-\d\d-\d\dT\d\d:\d\d/.test(t1.inpVal || '')) console.log('PAGE ERROR: the set-time field must prefill with the local current time (got ' + JSON.stringify(t1.inpVal) + ') (round T)');

    // (t2) a direct set with NTP back ON must be REFUSED (the main-side gate)
    // and must NOT move the wall clock.
    await page.evaluate(() => window.__mockCore.timesync.setEnabled(true));
    let t2 = await page.evaluate(async () => {
      const m = window.__mockCore.machine; const before = m.__t().timenow;
      let err = null;
      try { await m.timeSet(Date.now()); } catch (e) { err = String(e && e.message || e); }
      return { err, moved: m.__t().timenow !== before, calls: m.__t().timeSetCalls };
    });
    if (!t2.err || t2.err.indexOf('time sync is ON') < 0) console.log('PAGE ERROR: a manual set with NTP on must be refused with the sync message (got ' + JSON.stringify(t2.err) + ') (round T)');
    if (t2.moved || t2.calls !== 0) console.log('PAGE ERROR: the refused set must not touch the wall clock or count (got ' + JSON.stringify([t2.moved, t2.calls]) + ') (round T)');

    // (t3) the UI path with NTP off: set a specific time -> toast + the
    // current-time line updates to exactly the set minute.
    await page.evaluate(() => window.__mockCore.timesync.setEnabled(false));
    await page.click('.ucm-side a[data-view="dashboard"]');
    await page.click('.ucm-side a[data-view="system"]');
    await wait(600);
    const t3val = '2026-11-16T09:30';
    await page.evaluate((v) => { const i = document.querySelector('#timeSetInput'); i.value = v; i.dispatchEvent(new Event('change', { bubbles: true })); }, t3val);
    await page.click('#timeSetBtn');
    await wait(400);
    let t3 = await page.evaluate(() => {
      const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification'));
      const set = toasts.find((t) => (t.querySelector('.p-notification__title') || {}).textContent === 'Time set');
      const t = window.__mockCore.machine.__t();
      const d = new Date(t.timenow / 1000); // stored UTC usec -> LOCAL (timezone-safe round-trip)
      const p = (x) => String(x).padStart(2, '0');
      return {
        wall: p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds()),
        calls: t.timeSetCalls,
        toast: set ? ((set.querySelector('.p-notification__message') || {}).textContent || null) : null,
        toastCount: toasts.filter((t2) => (t2.querySelector('.p-notification__title') || {}).textContent === 'Time set').length,
      };
    });
    // round T-fix11: the "Current time" line was removed, so the exact-set-
    // minute proof renders the stored UTC usec back to LOCAL (exactly what the
    // display used to show) instead of reading a DOM node.
    if (t3.wall !== '09:30:00') console.log('PAGE ERROR: after a set the wall clock must be exactly the set minute (got ' + JSON.stringify(t3.wall) + ') (round T / T-fix11)');
    if (t3.calls !== 1) console.log('PAGE ERROR: the set-time button must call core.machine.timeSet exactly once (got ' + JSON.stringify(t3.calls) + ') (round T)');
    if (t3.toastCount !== 1 || !t3.toast) console.log('PAGE ERROR: the set-time success toast is missing (got ' + JSON.stringify([t3.toastCount, t3.toast]) + ') (round T)');

    // (t4) round T: the wall clock was read LIVE on re-entry. round T-fix11
    // removed the "Current time" display, so an outside (CLI) wall-clock
    // change has NO observable UI effect on this card anymore — the live read
    // still runs (loadSystem re-fetches usec + zone + ntp + zones) and its
    // remaining observable effects are the NTP gate (t1) and the zone
    // preselect (t5), so this drive is dropped rather than asserted against
    // the mock (the house "the UI can't observe it" rule). The pristine reset
    // in t7 still clears the mock wall clock.


    // (t5) the timezone: apply Europe/London -> the core conf holds it (the
    // real confSet path: 250ms settle) + toast; then an OUTSIDE zone change
    // must preselect on re-entry WITHOUT an app write.
    await page.select('#timeZoneSelect', 'Europe/London');
    await page.click('#timeZoneApplyBtn');
    await wait(500);
    let t5 = await page.evaluate(async () => {
      const m = window.__mockCore.machine; const t = m.__t();
      await new Promise((r) => setTimeout(r, 350));
      const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification'));
      const set = toasts.find((x) => (x.querySelector('.p-notification__title') || {}).textContent === 'Time zone updated');
      return {
        zoneCalls: t.zoneCalls,
        stored: (() => { const doc = window.__mockCore.snaps.confStore('core'); return doc && doc.system ? doc.system.timezone : null; })(),
        toast: set ? ((set.querySelector('.p-notification__message') || {}).textContent || null) : null,
        zoneVal: (document.querySelector('#timeZoneSelect') || {}).value,
      };
    });
    if (t5.zoneCalls !== 1) console.log('PAGE ERROR: the timezone apply must call core.machine.timeZoneWrite once (got ' + JSON.stringify(t5.zoneCalls) + ') (round T)');
    if (t5.stored !== 'Europe/London') console.log('PAGE ERROR: the timezone write must land in the core conf (system.timezone) (got ' + JSON.stringify(t5.stored) + ') (round T)');
    if (t5.toast !== 'The device is now in Europe/London.') console.log('PAGE ERROR: the timezone success toast is wrong (got ' + JSON.stringify(t5.toast) + ') (round T)');
    await page.evaluate(() => window.__mockCore.machine.__setzone('Australia/Sydney'));
    await page.click('.ucm-side a[data-view="dashboard"]');
    await page.click('.ucm-side a[data-view="system"]');
    await wait(600);
    let t5b = await page.evaluate(() => {
      return { zoneVal: (document.querySelector('#timeZoneSelect') || {}).value, zoneCalls: window.__mockCore.machine.__t().zoneCalls };
    });
    if (t5b.zoneVal !== 'Australia/Sydney') console.log('PAGE ERROR: a timezone set OUTSIDE the app must preselect on re-entry (got ' + JSON.stringify(t5b.zoneVal) + ') (round T)');
    if (t5b.zoneCalls !== 1) console.log('PAGE ERROR: re-entry must not write the timezone (got ' + JSON.stringify(t5b.zoneCalls) + ') (round T)');

    // (t6) round-T-fix8: the topbar clock is PERMANENT (the toggle + pref +
    // IPC are removed). round T-fix9: it is HH:MM (no seconds), so the old
    // "poll for a per-second text change" tick guard no longer applies — the
    // minute only changes every 60s. LIVENESS is instead proven BOUNDARY-PROOF:
    // the 1s interval means the displayed HH:MM lags "now" by < one tick
    // (~1.1s), so it must equal the current minute OR the minute we're within
    // 1.1s of rolling over to. A frozen/never-started clock still shows its
    // boot minute, which by the time t6 runs (many seconds after load, after
    // the t0..t5 drives) is no longer current -> FAILS.
    let t6 = await page.evaluate(() => {
      const c = document.querySelector('#topbarClock');
      const now = new Date();
      const p = (x) => String(x).padStart(2, '0');
      const cand = (d) => p(d.getHours()) + ':' + p(d.getMinutes());
      return {
        visible: c ? !c.classList.contains('ucm-hidden') : null,
        text: c ? c.textContent : null,
        cur: cand(now),
        justPrev: cand(new Date(now.getTime() - 1100)),
      };
    });
    if (t6.visible !== true) console.log('PAGE ERROR: the topbar clock must be visible (permanent, no toggle) (round-T-fix8)');
    if (!/^\d\d:\d\d$/.test((t6.text || '').trim())) console.log('PAGE ERROR: the topbar clock must render HH:MM (no seconds, round-T-fix9) (got ' + JSON.stringify(t6.text) + ')');
    if (!(t6.text === t6.cur || t6.text === t6.justPrev))
        console.log('PAGE ERROR: the topbar clock must be LIVE (a fresh HH:MM within one tick of now — the 1s interval ran; got text=' + JSON.stringify(t6.text) + ' cur=' + JSON.stringify(t6.cur) + ' justPrev=' + JSON.stringify(t6.justPrev) + ') (round-T-fix9)');

    // (t7) PRISTINE: NTP back on (section 3i's state), the wall clock back to
    // "now", the timezone back to the live default.
    await page.evaluate(() => {
      window.__mockCore.timesync.setEnabled(true);
      window.__mockCore.machine.__settime(null);
      window.__mockCore.machine.__setzone('Etc/UTC');
    });
    await wait(300);

    // ---- 5s-k: round T-KM4 - the KEYBOARD layout card (post-setup) ----
    // Runs on the system view in the authenticated LIGHT state, between the
    // Time card (5s-t) and the power section (5s-p) - matching the card's
    // DOM position. Reuses the mock keymaps ns: __km().applied is the live
    // frame value (seeded de). The km/**kmfresh**/__kmreopen escapes are the
    // FIRST-BOOT ones (__kmreopen is reused for the re-open below). The card
    // is the 5th System card, fed by the real list, and a real change shows
    // the TOP-LEVEL #keymapRestart overlay (the app would reopen; the mock
    // just settles it).
    // self-contained baseline: establish the frame at de with a CLEAN put
    // counter (the 1c first-boot flow already applied de, so reset the
    // counter - 5s-k must not depend on 1c leftover state).
    await page.evaluate(() => { window.__mockCore.keymaps.__kmresetto('de'); });
    const kBeforeReads = (await page.evaluate(() => window.__mockCore.keymaps.__km().curReads));
    // re-enter the system view so the card loads fresh (proves loadSystem
    // populates the picker; the read here is the card's, not the setup one).
    await page.click('.ucm-side a[data-view="dashboard"]');
    await wait(150);
    await page.click('.ucm-side a[data-view="system"]');
    await wait(300);
    const k0 = await page.evaluate(() => {
      const cards = Array.from(document.querySelectorAll('#view-system .p-card .p-heading--5')).map((h) => h.textContent.trim());
      const sel = document.querySelector('#keymapSelect');
      const btn = document.querySelector('#keymapApplyBtn');
      const warn = document.querySelector('#keymapWarn');
      return {
        cards,
        opts: sel ? sel.options.length : null,
        value: sel ? sel.value : null,
        btnPresent: !!btn,
        btnDisabled: btn ? btn.disabled : null,
        warnHidden: warn ? warn.classList.contains('ucm-hidden') : null,
        mock: window.__mockCore.keymaps.__km(),
      };
    });
    if (JSON.stringify(k0.cards) !== JSON.stringify(['Journal', 'Snap refresh schedule', 'Memory', 'Time', 'Keyboard layout', 'Users', 'Power', 'Recovery']))
        console.log('PAGE ERROR: T-KM4 - the System card ORDER must be journal, refresh, Memory, Time, Keyboard, Users, power, Recovery (got ' + JSON.stringify(k0.cards) + ') (round MEM reorders; round USR inserts Users; round RCV appends Recovery)');
    if (k0.opts !== 5) console.log('PAGE ERROR: T-KM4 - the picker must be fed with the mock list (5 entries; got ' + k0.opts + ')');
    if (k0.value !== 'de') console.log('PAGE ERROR: T-KM4 - the picker must default to the applied layout (de; got ' + k0.value + ')');
    if (!k0.btnPresent || k0.btnDisabled !== false) console.log('PAGE ERROR: T-KM4 - the Apply button must be present + enabled once the picker settles (got ' + JSON.stringify(k0) + ')');
    if (k0.warnHidden !== true) console.log('PAGE ERROR: T-KM4 - the restart warning must be HIDDEN when the pick equals the current layout (no-op; got hidden=' + k0.warnHidden + ')');
    if (k0.mock.applied !== 'de') console.log('PAGE ERROR: T-KM4 - the mock frame must hold de as the applied layout (got ' + k0.mock.applied + ')');
    if (k0.mock.curReads <= kBeforeReads) console.log('PAGE ERROR: T-KM4 - entering the System view must READ the applied layout via the card (loadSystemKeymap; reads before ' + kBeforeReads + ' after ' + k0.mock.curReads + ')');
    await page.screenshot({ path: path.join(SHOTS, 'sys-k0-keyboard-card.png') });
    // (k1) the NO-OP pick: the current layout (de) - the warning stays hidden
    //      (a no-op pick should not warn) and Apply must NOT write (no overlay,
    //      no conf change, just a confirmation toast).
    await page.click('#keymapApplyBtn');
    await wait(400);
    const k1r = await page.evaluate(() => ({
      puts: window.__mockCore.keymaps.__km().puts,
      overlayHidden: document.querySelector('#keymapRestart').classList.contains('ucm-hidden'),
      applied: window.__mockCore.keymaps.__km().applied,
      busy: document.querySelector('#keymapApplyBtn').classList.contains('is-processing'),
      toasts: Array.from(document.querySelectorAll('.ucm-toasts .p-notification .p-notification__title')).map((t) => t.textContent),
    }));
    if (k1r.puts !== 0) console.log('PAGE ERROR: T-KM4 - a no-op Apply must NOT write to the frame (got puts=' + k1r.puts + ')');
    if (k1r.overlayHidden !== true) console.log('PAGE ERROR: T-KM4 - a no-op Apply must NOT show the restart overlay (got hidden=' + k1r.overlayHidden + ')');
    if (k1r.applied !== 'de') console.log('PAGE ERROR: T-KM4 - a no-op Apply must leave the applied layout unchanged (got ' + k1r.applied + ')');
    if (k1r.busy !== false) console.log('PAGE ERROR: T-KM4 - the Apply button must not be stuck busy after a no-op (is-processing still set)');
    if (k1r.toasts.indexOf('Keyboard layout') === -1) console.log('PAGE ERROR: T-KM4 - a no-op Apply must toast the confirmation (got ' + JSON.stringify(k1r.toasts) + ')');
    // (k2) the REAL-CHANGE pick: French - the warning must SHOW, Apply must
    //      write the conf ONCE (fr) + show the TOP-LEVEL #keymapRestart
    //      overlay (the app reopens; the mock settles it). Do NOT await.
    await page.select('#keymapSelect', 'fr');
    await wait(250);
    const k2 = await page.evaluate(() => {
      const w = document.querySelector('#keymapWarn');
      const cs = getComputedStyle(w);
      return {
        warnHidden: w.classList.contains('ucm-hidden'),
        warnText: w.textContent.trim(),
        glyph: !!w.querySelector('.p-icon--warning'),
        display: cs.display,
        bg: cs.backgroundColor,
      };
    });
    if (k2.warnHidden !== false) console.log('PAGE ERROR: T-KM4 - a real pick (fr, != current de) must SHOW the restart warning (got hidden=' + k2.warnHidden + ')');
    if (k2.warnText !== 'Changing the layout restarts the console. Characters in your password might change position.')
        console.log('PAGE ERROR: T-KM4 - the warning copy must be exact (got ' + JSON.stringify(k2.warnText) + ')');
    if (!k2.glyph) console.log('PAGE ERROR: T-KM4 - the keyboard restart warning must carry the p-icon--warning glyph (the reset-card box look)');
    if (k2.display !== 'flex') console.log('PAGE ERROR: T-KM4 - the keyboard restart warning must be the flex warning box, not plain muted text (the reset-card look; got display=' + k2.display + ')');
    if ((k2.bg || '') === 'rgba(0, 0, 0, 0)') console.log('PAGE ERROR: T-KM4 - the keyboard restart warning must have the amber caution background, not be invisible plain text (the reset-card look; got bg=' + k2.bg + ')');
    await page.screenshot({ path: path.join(SHOTS, 'sys-k2-keyboard-warn.png') });
    // (k2b) the busy state while the change is in flight: the mock applies
    //      synchronously, so __kmsetbusy(true) holds the change open and the
    //      read lands inside the real busy window (same idiom as the install
    //      /remove busy reads).
    await page.evaluate(() => { window.__mockCore.keymaps.__kmsetbusy(true); });
    await page.click('#keymapApplyBtn');
    await wait(60);
    const k2busy = await page.evaluate(() => {
      const b = document.querySelector('#keymapApplyBtn');
      const sp = b.querySelector('.p-icon--spinner');
      const cs = sp ? getComputedStyle(sp) : null;
      return {
        processing: b.classList.contains('is-processing'),
        spin: !!sp,
        animName: cs ? cs.animationName : null,
        spinImg: cs ? cs.backgroundImage : null,
        h: +b.getBoundingClientRect().height.toFixed(1),
      };
    });
    await page.evaluate(() => { window.__mockCore.keymaps.__kmsetbusy(false); });
    if (!k2busy.processing) console.log('PAGE ERROR: T-KM4 - the busy Apply button must carry is-processing while the restart is in flight (got ' + JSON.stringify(k2busy) + ')');
    if (!k2busy.spin) console.log('PAGE ERROR: T-KM4 - the busy Apply button must append a .p-icon--spinner (got ' + JSON.stringify(k2busy) + ')');
    if (k2busy.animName !== 'spin') console.log('PAGE ERROR: T-KM4 - the busy spinner must run the bundle spin animation (got ' + JSON.stringify(k2busy.animName) + ')');
    if ((k2busy.spinImg || '').indexOf('data:image/svg+xml') === -1) console.log('PAGE ERROR: T-KM4 - the busy spinner must carry the SVG glyph (background ' + JSON.stringify(k2busy.spinImg) + ')');
    if (!(k2busy.h >= 30 && k2busy.h <= 44)) console.log('PAGE ERROR: T-KM4 - the busy Apply button must stay one line (height ' + k2busy.h + 'px; the spinner would wrap)');
    await page.screenshot({ path: path.join(SHOTS, 'sys-k2b-keyboard-busy.png') });
    await wait(450); // release + finally restore + the mock settles (200ms)
    const k2r = await page.evaluate(() => ({
      overlayHidden: document.querySelector('#keymapRestart').classList.contains('ucm-hidden'),
      overlayTitle: document.querySelector('#keymapRestart .p-heading--5') ? document.querySelector('#keymapRestart .p-heading--5').textContent.trim() : null,
      puts: window.__mockCore.keymaps.__km().puts,
      putLog: window.__mockCore.keymaps.__km().putLog,
      applied: window.__mockCore.keymaps.__km().applied,
      btnBusy: document.querySelector('#keymapApplyBtn').classList.contains('is-processing'),
      spinnerGone: !document.querySelector('#keymapApplyBtn .p-icon--spinner'),
    }));
    if (k2r.overlayHidden !== false) console.log('PAGE ERROR: T-KM4 - a real Apply must show the (top-level) #keymapRestart overlay (got hidden=' + k2r.overlayHidden + ')');
    if (k2r.overlayTitle !== 'Applying keyboard layout\u2026') console.log('PAGE ERROR: T-KM4 - the overlay title copy (got ' + JSON.stringify(k2r.overlayTitle) + ')');
    if (k2r.puts !== 1) console.log('PAGE ERROR: T-KM4 - a real Apply must write the frame conf EXACTLY once (got puts=' + k2r.puts + ')');
    if (k2r.putLog.indexOf('fr') === -1) console.log('PAGE ERROR: T-KM4 - the Apply must have written fr (got ' + JSON.stringify(k2r.putLog) + ')');
    if (k2r.btnBusy !== false || k2r.spinnerGone !== true) console.log('PAGE ERROR: T-KM4 - the Apply button must restore (busy cleared, spinner removed) after the change (got ' + JSON.stringify({ busy: k2r.btnBusy, spinnerGone: k2r.spinnerGone }) + ')');
    await page.screenshot({ path: path.join(SHOTS, 'sys-k3-keyboard-restart.png') });
    await wait(300);
    // (k3) the reopen: __kmreopen runs the app's REAL loadSetupKeymap (the
    //      first-boot path; it clears the overlay + re-reads the applied
    //      layout) - on the real device this IS the app re-opening. We then
    //      re-run the card loader so the card shows the NEW applied layout
    //      (fr) - the post-setup re-entry.
    await page.evaluate(async () => { await window.__mockCore.keymaps.__kmreopen(); });
    await page.evaluate(async () => { if (typeof loadSystem === 'function') await loadSystem(); });
    await wait(150);
    const k3 = await page.evaluate(() => ({
      applied: window.__mockCore.keymaps.__km().applied,
      value: document.querySelector('#keymapSelect').value,
      warnHidden: document.querySelector('#keymapWarn').classList.contains('ucm-hidden'),
      overlayHidden: document.querySelector('#keymapRestart').classList.contains('ucm-hidden'),
    }));
    if (k3.applied !== 'fr') console.log('PAGE ERROR: T-KM4 - the mock frame must settle on fr (got ' + k3.applied + ')');
    if (k3.value !== 'fr') console.log('PAGE ERROR: T-KM4 - the card must repopulate with the NEW applied layout fr (got ' + k3.value + ')');
    if (k3.warnHidden !== true) console.log('PAGE ERROR: T-KM4 - after the change the pick==current (fr) so the warning must be HIDDEN (got hidden=' + k3.warnHidden + ')');
    if (k3.overlayHidden !== true) console.log('PAGE ERROR: T-KM4 - the reopen must clear the overlay (got hidden=' + k3.overlayHidden + ')');
    await page.screenshot({ path: path.join(SHOTS, 'sys-k4-keyboard-settled.png') });
    // (k4) a REJECTED id (unknown to the frame hook) is refused by the bridge
    //      (the frame-hook contract) - the picker only offers known ids, so
    //      drive the rejection via the bridge directly and confirm it throws.
    const k5 = await page.evaluate(async () => {
      try {
        await (window.__mockCore || window.ucmCore).keymaps.apply('zz-unknown');
        return { threw: false };
      } catch (e) {
        return { threw: true, msg: e.message };
      }
    });
    if (k5.threw !== true || !/unknown keymap/.test(k5.msg || ''))
        console.log('PAGE ERROR: T-KM4 - an unknown id must be REJECTED by the bridge (the frame-hook contract; got ' + JSON.stringify(k5) + ')');
    // PRISTINE: restore the mock frame to de (the seed) + the picker, so the
    // 5s-p power section and the run end see the seed state.
    await page.evaluate(() => { window.__mockCore.keymaps.__kmresetto('de'); });
    await page.evaluate(async () => { if (typeof loadSystem === 'function') await loadSystem(); });
    await wait(150);
    const kP = await page.evaluate(() => ({
      applied: window.__mockCore.keymaps.__km().applied,
      value: document.querySelector('#keymapSelect').value,
      puts: window.__mockCore.keymaps.__km().puts,
      warnHidden: document.querySelector('#keymapWarn').classList.contains('ucm-hidden'),
    }));
    if (kP.applied !== 'de' || kP.value !== 'de' || kP.puts !== 0)
        console.log('PAGE ERROR: T-KM4 - the 5s-k section must end PRISTINE (frame de, picker de, puts reset; got ' + JSON.stringify(kP) + ')');
    if (kP.warnHidden !== true) console.log('PAGE ERROR: T-KM4 - pristine: the pick==current (de) so the warning must be HIDDEN (got ' + kP.warnHidden + ')');
    await page.screenshot({ path: path.join(SHOTS, 'sys-k5-keyboard-pristine.png') });

    // ---- 5s-us: round USR — the USERS card (SSH access via Ubuntu SSO) ----
    // Runs on the system view in the authenticated LIGHT state, between the
    // Keyboard card (5s-k) and the power section (5s-p) — matching the card's
    // DOM position. Self-contained: seeds the mock user list, drives the add
    // + remove flows through the REAL UI, and leaves the list pristine.
    await page.evaluate(() => { window.__mockCore.users.__setusers([]); });
    await page.click('.ucm-side a[data-view="dashboard"]');
    await wait(150);
    await page.click('.ucm-side a[data-view="system"]');
    await wait(300);

    // (a) the empty state + the card's position between Keyboard and Power.
    const us0 = await page.evaluate(() => {
        const list = document.querySelector('#userList');
        const cards = Array.from(document.querySelectorAll('#view-system .p-card .p-heading--5')).map((h) => h.textContent.trim());
        const idx = cards.indexOf('Users');
        const email = document.querySelector('#userEmail');
        const add = document.querySelector('#userAddBtn');
        const sw = document.querySelector('#userSudoSwitch');
        return {
            cards, idx,
            empty: list ? !!list.querySelector('.ucm-users__empty') : null,
            rows: list ? list.querySelectorAll('.ucm-users__row').length : null,
            emailPresent: !!email, addPresent: !!add, swPresent: !!sw,
            addText: add ? add.textContent.trim() : null,
            sudoRowText: (function () {
                const row = document.querySelector('#userSudoSwitch');
                const hr = row ? row.closest('.ucm-sys__holdrow') : null;
                return hr ? hr.textContent.replace(/\s+/g, ' ').trim() : null;
            })(),
        };
    });
    if (us0.idx < 0) console.log('PAGE ERROR: USR - the Users card must exist on the system page');
    if (us0.idx !== us0.cards.indexOf('Keyboard layout') + 1) console.log('PAGE ERROR: USR - the Users card must sit directly after the Keyboard layout card (got idx ' + us0.idx + ', Keyboard at ' + us0.cards.indexOf('Keyboard layout') + ')');
    if (us0.idx !== us0.cards.indexOf('Power') - 1) console.log('PAGE ERROR: USR - the Users card must sit directly before the Power card');
    if (us0.empty !== true) console.log('PAGE ERROR: USR - a fresh device must show the empty state (got empty=' + us0.empty + ')');
    if (us0.rows !== 0) console.log('PAGE ERROR: USR - the empty state must have no rows (got ' + us0.rows + ')');
    if (!us0.emailPresent || !us0.addPresent || !us0.swPresent) console.log('PAGE ERROR: USR - the add form (email + sudo switch + button) must be present');
    if (us0.sudoRowText !== 'Administrator (sudo)') console.log('PAGE ERROR: USR - the sudo row must carry ONLY the informative label (the redundant hint was removed; got ' + JSON.stringify(us0.sudoRowText) + ')');
    if (us0.addText !== 'Add user') console.log('PAGE ERROR: USR - the add button must read "Add user" (got ' + JSON.stringify(us0.addText) + ')');

    // (b) invalid email -> inline error, NO mock call.
    await page.type('#userEmail', 'not-an-email');
    await page.click('#userAddBtn');
    await wait(150);
    const us1 = await page.evaluate(() => {
        const msg = document.querySelector('#userEmailMsg');
        const inp = document.querySelector('#userEmail');
        const ops = window.__mockCore.users.__users().ops;
        return { msg: msg ? msg.textContent : null, isErr: inp ? inp.classList.contains('is-error') : null, ops: ops.length };
    });
    if (!us1.msg || !/valid email/.test(us1.msg)) console.log('PAGE ERROR: USR - an invalid email must show the inline validation message (got ' + JSON.stringify(us1.msg) + ')');
    if (us1.isErr !== true) console.log('PAGE ERROR: USR - the invalid email input must carry is-error');
    if (us1.ops !== 0) console.log('PAGE ERROR: USR - an invalid email must NOT reach the mock (ops=' + us1.ops + ')');

    // (c) the happy path: a valid email + sudo ON -> create -> toast + row.
    await page.evaluate(() => { const i = document.querySelector('#userEmail'); i.value = ''; i.classList.remove('is-error'); document.querySelector('#userEmailMsg').textContent = ''; });
    await page.type('#userEmail', 'ogra@canonical.com');
    await page.evaluate(() => { document.querySelector('#userSudoSwitch').checked = true; });
    await page.click('#userAddBtn');
    await wait(300);
    const us2 = await page.evaluate(() => {
        const list = document.querySelector('#userList');
        const rows = Array.from(list.querySelectorAll('.ucm-users__row')).map((r) => ({
            username: (r.querySelector('.ucm-users__name') || {}).textContent || '',
            email: (r.querySelector('.ucm-users__email') || {}).textContent || '',
            sudo: !!r.querySelector('.ucm-users__sudo'),
        }));
        const ops = window.__mockCore.users.__users().ops;
        const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification__message')).map((t) => t.textContent);
        const emailVal = (document.querySelector('#userEmail') || {}).value;
        const swChecked = (document.querySelector('#userSudoSwitch') || {}).checked;
        return { rows, ops, toasts, emailVal, swChecked };
    });
    if (us2.rows.length !== 1 || us2.rows[0].username.indexOf('ogra') < 0) console.log('PAGE ERROR: USR - the created user must render as a row (got ' + JSON.stringify(us2.rows) + ')');
    if (us2.rows[0] && us2.rows[0].email !== 'ogra@canonical.com') console.log('PAGE ERROR: USR - the row must show the email (got ' + JSON.stringify(us2.rows[0] && us2.rows[0].email) + ')');
    if (us2.rows[0] && us2.rows[0].sudo !== true) console.log('PAGE ERROR: USR - a sudo create must show the sudo badge');
    if (us2.ops.length !== 1 || us2.ops[0].action !== 'create' || us2.ops[0].email !== 'ogra@canonical.com' || us2.ops[0].sudoer !== true) console.log('PAGE ERROR: USR - the mock must record the create (email + sudoer) (got ' + JSON.stringify(us2.ops) + ')');
    if (!us2.toasts.some((t) => /ogra/.test(t) && /SSH/.test(t))) console.log('PAGE ERROR: USR - a positive toast must confirm the SSH access (got ' + JSON.stringify(us2.toasts) + ')');
    if (us2.emailVal !== '') console.log('PAGE ERROR: USR - the email input must clear after a successful add (got ' + JSON.stringify(us2.emailVal) + ')');
    if (us2.swChecked !== false) console.log('PAGE ERROR: USR - the sudo switch must reset after a successful add');

    // (d) a second user WITHOUT sudo (the badge must not appear).
    await page.type('#userEmail', 'admin@example.com');
    await page.click('#userAddBtn');
    await wait(300);
    const us3 = await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#userList .ucm-users__row')).map((r) => ({
            username: (r.querySelector('.ucm-users__name') || {}).textContent || '',
            sudo: !!r.querySelector('.ucm-users__sudo'),
        }));
        return rows;
    });
    if (us3.length !== 2) console.log('PAGE ERROR: USR - both users must be listed (got ' + us3.length + ')');
    const adminRow = us3.find((r) => r.username.indexOf('admin') >= 0);
    if (!adminRow) console.log('PAGE ERROR: USR - the admin user row must exist');
    if (adminRow && adminRow.sudo !== false) console.log('PAGE ERROR: USR - a non-sudo create must NOT show the sudo badge');

    // (e) remove: trash -> confirm row -> Remove? -> gone.
    await page.evaluate(() => {
        const row = Array.from(document.querySelectorAll('#userList .ucm-users__row')).find((r) => (r.querySelector('.ucm-users__name') || {}).textContent.indexOf('admin') >= 0);
        row.querySelector('.ucm-users__acts button').click();
    });
    await wait(150);
    const us4 = await page.evaluate(() => {
        const box = document.querySelector('#userList .ucm-confirm');
        const msg = box ? (box.querySelector('.ucm-confirm__msg') || {}).textContent : null;
        const btns = box ? Array.from(box.querySelectorAll('button')).map((b) => b.textContent) : null;
        return { present: !!box, msg, btns };
    });
    if (!us4.present) console.log('PAGE ERROR: USR - removing a user must open the inline confirm');
    if (!us4.msg || !/admin/.test(us4.msg)) console.log('PAGE ERROR: USR - the confirm message must name the user (got ' + JSON.stringify(us4.msg) + ')');
    if (JSON.stringify(us4.btns) !== JSON.stringify(['Remove?', 'Cancel'])) console.log('PAGE ERROR: USR - the confirm buttons must be the static verbs (got ' + JSON.stringify(us4.btns) + ')');
    await page.evaluate(() => {
        const box = document.querySelector('#userList .ucm-confirm');
        box.querySelector('.p-button--negative').click();
    });
    await wait(300);
    const us5 = await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#userList .ucm-users__row')).map((r) => (r.querySelector('.ucm-users__name') || {}).textContent || '');
        const ops = window.__mockCore.users.__users().ops;
        const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification__message')).map((t) => t.textContent);
        return { rows, ops, toasts };
    });
    if (us5.rows.length !== 1 || us5.rows[0].indexOf('ogra') < 0) console.log('PAGE ERROR: USR - the removed user must be gone (got ' + JSON.stringify(us5.rows) + ')');
    if (!us5.ops.some((o) => o.action === 'remove' && o.username === 'admin')) console.log('PAGE ERROR: USR - the mock must record the remove (got ' + JSON.stringify(us5.ops) + ')');
    if (!us5.toasts.some((t) => /admin/.test(t) && /SSH/.test(t))) console.log('PAGE ERROR: USR - a positive toast must confirm the removal (got ' + JSON.stringify(us5.toasts) + ')');

    // visual-QA shot: the card with two users (one sudo, one not) + the
    // add form. Dismiss leftover toasts first (the standing gotcha: a
    // leftover toast can obscure a card in a visual-QA clip).
    await page.evaluate(() => {
        document.querySelectorAll('.ucm-toasts .p-notification').forEach((n) => n.remove());
        window.__mockCore.users.__setusers([
            { id: 1, username: 'ogra', email: 'ogra@canonical.com', sudoer: true },
            { id: 2, username: 'admin', email: 'admin@example.com', sudoer: false },
        ]);
        return loadUsers();
    });
    await wait(300);
    await page.screenshot({ path: path.join(SHOTS, 'sys-us-users-card.png') });
    // dark variant of the same shot (the .is-dark .ucm-users__* rules are new).
    await page.evaluate(async () => {
        await window.__mockCore.settings.setAppearance('dark');
        window.__mockCore.auth.__pushstatus();
        await new Promise((r) => setTimeout(r, 120));
    });
    await wait(300);
    await page.screenshot({ path: path.join(SHOTS, 'sys-us-users-card-dark.png') });
    await page.evaluate(async () => { await window.__mockCore.settings.setAppearance('light'); window.__mockCore.auth.__pushstatus(); });
    await wait(200);

    // (f) pristine end: clear the mock list. Stay on the SYSTEM view (the
    // 5s-p power section clicks #rebootNowBtn, which lives there).
    await page.evaluate(() => { window.__mockCore.users.__setusers([]); });

    // ---- 5s-p: power (confirm + immediate + scheduled + cancel) ----
    await page.click('#rebootNowBtn');
    await new Promise((r) => setTimeout(r, 250));
    const p1 = await page.evaluate(() => {
        const box = document.querySelector('#view-system .col-12 .ucm-confirm');
        const btns = box ? Array.from(box.querySelectorAll('button')).map((b) => b.textContent) : null;
        const msg = box ? (box.querySelector('.ucm-confirm__msg') || {}).textContent : null;
        return { present: !!box, btns, msg };
    });
    if (!p1.present) console.log('PAGE ERROR: the reboot action must open a confirm (round L)');
    if (JSON.stringify(p1.btns) !== JSON.stringify(['Reboot?', 'Cancel'])) console.log('PAGE ERROR: the reboot confirm buttons must be the static verbs (got ' + JSON.stringify(p1.btns) + ') (round L)');
    if (p1.msg !== 'Reboot the system now?') console.log('PAGE ERROR: the reboot confirm message is wrong (got ' + JSON.stringify(p1.msg) + ') (round L)');
    await page.evaluate(() => {
        const box = document.querySelector('#view-system .col-12 .ucm-confirm');
        box.querySelector('.p-button--negative').click();
    });
    // the SHUTDOWN confirm (the negative button on the power card) — pin its
    // static verb too (the round-48i rule: button = verb, message names it).
    await page.click('#shutdownNowBtn');
    await new Promise((r) => setTimeout(r, 250));
    const p1b = await page.evaluate(() => {
        const box = document.querySelector('#view-system .col-12 .ucm-confirm');
        const btns = box ? Array.from(box.querySelectorAll('button')).map((b) => b.textContent) : null;
        const msg = box ? (box.querySelector('.ucm-confirm__msg') || {}).textContent : null;
        return { present: !!box, btns, msg };
    });
    if (JSON.stringify(p1b.btns) !== JSON.stringify(['Shut down?', 'Cancel'])) console.log('PAGE ERROR: the shutdown confirm buttons must be the static verbs (got ' + JSON.stringify(p1b.btns) + ') (round L)');
    if (p1b.msg !== 'Shut down the system now?') console.log('PAGE ERROR: the shutdown confirm message is wrong (got ' + JSON.stringify(p1b.msg) + ') (round L)');
    await page.evaluate(() => {
        const box = document.querySelector('#view-system .col-12 .ucm-confirm');
        box.querySelector('.p-button--base').click();
    });
    await new Promise((r) => setTimeout(r, 200));
    await new Promise((r) => setTimeout(r, 400));
    const p2 = await page.evaluate(() => {
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).map((t) => ((t.querySelector('.p-notification__title') || {}).textContent || ''));
        return { calls: m ? m.powerCalls : null, toasts, confirmGone: !document.querySelector('#view-system .col-12 .ucm-confirm') };
    });
    if (JSON.stringify(p2.calls) !== JSON.stringify(['reboot'])) console.log('PAGE ERROR: confirming must send exactly the reboot action (got ' + JSON.stringify(p2.calls) + ') (round L)');
    if (!p2.toasts.includes('Reboot started')) console.log('PAGE ERROR: the reboot confirm must toast (got ' + JSON.stringify(p2.toasts) + ') (round L)');
    if (!p2.confirmGone) console.log('PAGE ERROR: the confirm must close after the action (round L)');

    // SCHEDULE a shutdown (set the time input to now+1h, pick poweroff)
    await page.evaluate(() => {
        const when = document.querySelector('#schedWhen');
        const t = new Date(Date.now() + 3600 * 1000);
        const pad = (x) => String(x).padStart(2, '0');
        when.value = t.getFullYear() + '-' + pad(t.getMonth() + 1) + '-' + pad(t.getDate()) + 'T' + pad(t.getHours()) + ':' + pad(t.getMinutes());
        document.querySelector('#schedAction').value = 'poweroff';
    });
    await page.click('#schedBtn');
    await new Promise((r) => setTimeout(r, 400));
    const p3 = await page.evaluate(() => {
        const row = document.querySelector('#scheduledRow');
        return {
            visible: row ? !row.classList.contains('ucm-hidden') : null,
            msg: (document.querySelector('#scheduledMsg') || {}).textContent,
            toasts: Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).map((t) => ((t.querySelector('.p-notification__title') || {}).textContent || '')),
        };
    });
    if (p3.visible !== true) console.log('PAGE ERROR: scheduling must reveal the scheduled row (round L)');
    if (!/Shut down is scheduled for/.test(p3.msg || '')) console.log('PAGE ERROR: the scheduled row must name the action + time (got ' + JSON.stringify(p3.msg) + ') (round L)');
    if (!p3.toasts.includes('Shut down scheduled')) console.log('PAGE ERROR: scheduling must toast (got ' + JSON.stringify(p3.toasts) + ') (round L)');
    // an already-scheduled state: scheduling again overwrites (logind semantics)
    // CANCEL it
    await page.click('#scheduledCancelBtn');
    await new Promise((r) => setTimeout(r, 400));
    const p4 = await page.evaluate(() => {
        const row = document.querySelector('#scheduledRow');
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        return { visible: row ? !row.classList.contains('ucm-hidden') : null, calls: m ? m.powerCalls : null };
    });
    if (p4.visible !== false) console.log('PAGE ERROR: cancelling must hide the scheduled row (round L)');
    const schedCall = p4.calls ? p4.calls.filter((c) => String(c).startsWith('schedule:')) : [];
    if (schedCall.length !== 1 || schedCall[0] !== 'schedule:poweroff') console.log('PAGE ERROR: the schedule must send the chosen action (got ' + JSON.stringify(p4.calls) + ') (round L)');

    // ---- 5s-rcv: round RCV — the RECOVERY card (the `snap reboot` frontend) ----
    // Runs on the system view in the authenticated LIGHT state (after 5s-p).
    // Leaves state pristine: the two actions are confirm-gated, and the test
    // fires each ONCE through the real write path (the mock records the mode;
    // no real reboot is ever simulated). The full-screen overlay must show
    // after each fired action and be cleared before leaving the view.
    const rc0 = await page.evaluate(() => {
        const cards = Array.from(document.querySelectorAll('#view-system .p-card .p-heading--5')).map((h) => h.textContent.trim());
        const help = Array.from(document.querySelectorAll('#view-system .ucm-lp__help')).map((x) => x.textContent.replace(/\s+/g, ' ').trim());
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        return {
            cards,
            recoveryLast: cards[cards.length - 1] === 'Recovery',
            help: help[help.length - 1],
            bootBtn: (document.querySelector('#recoveryBootBtn') || {}).textContent || null,
            factoryBtn: (document.querySelector('#factoryResetBtn') || {}).textContent || null,
            calls: m && m.recoveryCalls ? m.recoveryCalls.slice() : [],
        };
    });
    if (rc0.cards.length !== 8 || rc0.recoveryLast !== true) console.log('PAGE ERROR: the Recovery card must be the 8th (last) System card (got ' + JSON.stringify(rc0.cards) + ') (round RCV; round USR inserts Users)');
    if (rc0.help !== 'Reboot into recovery mode to repair or inspect the system, or factory reset to restore it to a pristine state') console.log('PAGE ERROR: the Recovery subtitle is wrong (got ' + JSON.stringify(rc0.help) + ') (round RCV)');
    if (rc0.bootBtn !== 'Boot into recovery' || rc0.factoryBtn !== 'Factory reset…') console.log('PAGE ERROR: the Recovery card buttons are wrong (got ' + JSON.stringify([rc0.bootBtn, rc0.factoryBtn]) + ') (round RCV)');
    if (rc0.calls.length !== 0) console.log('PAGE ERROR: no recovery action must have fired yet (got ' + JSON.stringify(rc0.calls) + ') (round RCV)');

    // (a) 'Boot into recovery' -> the house PAGE confirm (NOT a modal) with the
    //     recovery verb + Cancel. Confirming fires the recover mode.
    await page.click('#recoveryBootBtn');
    await new Promise((r) => setTimeout(r, 200));
    const rcA = await page.evaluate(() => {
        const box = document.querySelector('#view-system .col-12 .ucm-confirm');
        const btns = box ? Array.from(box.querySelectorAll('button')).map((b) => b.textContent) : null;
        const msg = box ? (box.querySelector('.ucm-confirm__msg') || {}).textContent : null;
        return { present: !!box, btns, msg };
    });
    if (!rcA.present) console.log('PAGE ERROR: Boot into recovery must open a page confirm (round RCV)');
    if (JSON.stringify(rcA.btns) !== JSON.stringify(['Reboot to recovery?', 'Cancel'])) console.log('PAGE ERROR: the recovery confirm buttons must be the static verbs (got ' + JSON.stringify(rcA.btns) + ') (round RCV)');
    if (rcA.msg !== 'Reboot the system into recovery mode now?') console.log('PAGE ERROR: the recovery confirm message is wrong (got ' + JSON.stringify(rcA.msg) + ') (round RCV)');
    // CONFIRM it.
    await page.evaluate(() => {
        const box = document.querySelector('#view-system .col-12 .ucm-confirm');
        box.querySelector('.p-button--negative').click();
    });
    await new Promise((r) => setTimeout(r, 300));
    const rcA2 = await page.evaluate(() => {
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        const overlay = document.querySelector('#recoveryRestart');
        const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).map((t) => ((t.querySelector('.p-notification__title') || {}).textContent || ''));
        return {
            calls: m && m.recoveryCalls ? m.recoveryCalls.slice() : [],
            overlayShown: overlay ? !overlay.classList.contains('ucm-hidden') : null,
            overlayTitle: (document.querySelector('#recoveryRestartTitle') || {}).textContent || null,
            confirmGone: !document.querySelector('#view-system .col-12 .ucm-confirm'),
            toasts,
        };
    });
    if (JSON.stringify(rcA2.calls) !== JSON.stringify(['recover'])) console.log('PAGE ERROR: confirming must fire the recover mode exactly once (got ' + JSON.stringify(rcA2.calls) + ') (round RCV)');
    if (rcA2.overlayShown !== true) console.log('PAGE ERROR: the recovery overlay must show after a started reboot (round RCV)');
    if (rcA2.overlayTitle !== 'Rebooting into recovery mode…') console.log('PAGE ERROR: the recovery overlay title is wrong (got ' + JSON.stringify(rcA2.overlayTitle) + ') (round RCV)');
    if (!rcA2.toasts.includes('Reboot to recovery started')) console.log('PAGE ERROR: the recovery confirm must toast (got ' + JSON.stringify(rcA2.toasts) + ') (round RCV)');
    if (!rcA2.confirmGone) console.log('PAGE ERROR: the recovery confirm must close after the action (round RCV)');
    // hide the overlay again (the test continues; a real device would reboot).
    await page.evaluate(() => { document.querySelector('#recoveryRestart').classList.add('ucm-hidden'); });

    // (b) 'Factory reset…' -> the YES/NO-RADIO MODAL. "No" is the default +
    //     the Confirm button is DISABLED until "Yes" is explicitly selected
    //     (the user's explicit-confirmation requirement).
    await page.click('#factoryResetBtn');
    await new Promise((r) => setTimeout(r, 200));
    const rcB = await page.evaluate(() => {
        const modal = document.querySelector('.ucm-modal--factoryreset');
        const no = document.querySelector('#factoryResetNo');
        const yes = document.querySelector('#factoryResetYes');
        const confirm = modal ? modal.querySelector('.p-button--negative') : null;
        return {
            modal: !!modal,
            title: modal ? ((modal.querySelector('.ucm-modal__head .p-heading--5') || {}).textContent || '').trim() : null,
            noChecked: no ? no.checked : null,
            yesChecked: yes ? yes.checked : null,
            confirmDisabled: confirm ? confirm.disabled : null,
            confirmText: confirm ? confirm.textContent : null,
            cardW: modal && modal.querySelector('.ucm-modal__card') ? Math.round(modal.querySelector('.ucm-modal__card').getBoundingClientRect().width) : null,
            // round RCV-UI2: measure the VISIBLE circles, not the hidden inputs.
            // The ring is the label's ::before box, a fixed offset above the label's
            // first-line baseline (top: calc(.932em - 1rem + .15rem), height 1rem).
            // (The old check read the hidden <input> tops, which coincided even when
            // the circles were 8px apart — the user-visible misalignment slipped past.)
            radioTop: (() => { const ring = (id) => { const sp = document.querySelector(id).nextElementSibling; const b = getComputedStyle(sp, '::before'); const r = sp.getBoundingClientRect(); return r.top + parseFloat(b.top) + parseFloat(b.height) / 2; }; const n = ring('#factoryResetNo'); const y = ring('#factoryResetYes'); return Math.abs(n - y) < 2; })(),
            noWrap: (() => { const sp = document.querySelector('#factoryResetYes').nextElementSibling; const lh = parseFloat(getComputedStyle(sp).lineHeight) || 22; return Math.round(sp.getBoundingClientRect().height / lh) === 1; })(),
            radioCols: (() => { const n = document.querySelector('#factoryResetNo'); const y = document.querySelector('#factoryResetYes'); return n && y ? y.getBoundingClientRect().left > n.getBoundingClientRect().right : null; })(),
            actionsRow: (() => { const a = modal ? Array.from(modal.querySelectorAll('.ucm-factoryreset__actions .p-button')) : []; return a.length === 2 ? Math.abs(a[0].getBoundingClientRect().top - a[1].getBoundingClientRect().top) < 3 : null; })(),
        };
    });
    if (!rcB.modal) console.log('PAGE ERROR: Factory reset must open a modal (round RCV)');
    if (rcB.title !== 'Factory reset') console.log('PAGE ERROR: the factory-reset modal title is wrong (got ' + JSON.stringify(rcB.title) + ') (round RCV)');
    if (rcB.noChecked !== true || rcB.yesChecked !== false) console.log('PAGE ERROR: "No" must be the default radio selection (got no=' + JSON.stringify(rcB.noChecked) + ' yes=' + JSON.stringify(rcB.yesChecked) + ') (round RCV)');
    if (rcB.confirmDisabled !== true) console.log('PAGE ERROR: the Confirm button must be DISABLED until "Yes" is selected (got ' + JSON.stringify(rcB.confirmDisabled) + ') (round RCV)');
    if (rcB.confirmText !== 'Factory reset') console.log('PAGE ERROR: the confirm button text is wrong (got ' + JSON.stringify(rcB.confirmText) + ') (round RCV)');
    // round RCV-UI: the modal is BALANCED — a 37rem card (592px, NOT the
    // 52rem default), the YES/NO radios share ONE row (No left, Yes
    // right), each radio LABEL fits ONE line (the card is wide enough),
    // and the two action buttons share a row.
    if (!(rcB.cardW != null && rcB.cardW <= 592 && rcB.cardW > 0)) console.log('PAGE ERROR: the factory-reset card must be the narrow 37rem width (got ' + JSON.stringify(rcB.cardW) + 'px) (round RCV-UI)');
    if (rcB.noWrap !== true) console.log('PAGE ERROR: the factory-reset radio labels must each fit ONE line (no word wrap) (round RCV-UI)');
    if (rcB.radioTop !== true) console.log('PAGE ERROR: the factory-reset radios must sit in a ROW (No and Yes on the same line) (round RCV-UI)');
    if (rcB.radioCols !== true) console.log('PAGE ERROR: Yes must be the right column (No left, Yes right) (round RCV-UI)');
    if (rcB.actionsRow !== true) console.log('PAGE ERROR: the factory-reset action buttons must share a row (round RCV-UI)');
    await page.screenshot({ path: path.join(SHOTS, '3r-factoryreset-modal.png'), fullPage: true });
    // a stray CONFIRM click with "No" selected must do NOTHING (no write, no
    // overlay) — the radios are the gate.
    await page.evaluate(() => {
        const modal = document.querySelector('.ucm-modal--factoryreset');
        modal.querySelector('.p-button--negative').click();
    });
    await new Promise((r) => setTimeout(r, 200));
    const rcB1 = await page.evaluate(() => {
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        const overlay = document.querySelector('#recoveryRestart');
        return { calls: m && m.recoveryCalls ? m.recoveryCalls.slice() : [], overlayShown: overlay ? !overlay.classList.contains('ucm-hidden') : null, modalStill: !!document.querySelector('.ucm-modal--factoryreset') };
    });
    if (JSON.stringify(rcB1.calls) !== JSON.stringify(['recover'])) console.log('PAGE ERROR: a Confirm with "No" selected must NOT fire (got ' + JSON.stringify(rcB1.calls) + ') (round RCV)');
    if (rcB1.overlayShown !== false) console.log('PAGE ERROR: a "No" confirm must NOT show the overlay (round RCV)');
    if (rcB1.modalStill !== true) console.log('PAGE ERROR: a "No" confirm must leave the modal open (got ' + JSON.stringify(rcB1.modalStill) + ') (round RCV)');
    // SELECT "Yes" -> the Confirm ENABLES.
    await page.evaluate(() => {
        const yes = document.querySelector('#factoryResetYes');
        yes.checked = true;
        yes.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await new Promise((r) => setTimeout(r, 100));
    const rcB2 = await page.evaluate(() => {
        const modal = document.querySelector('.ucm-modal--factoryreset');
        const confirm = modal ? modal.querySelector('.p-button--negative') : null;
        return { confirmDisabled: confirm ? confirm.disabled : null };
    });
    if (rcB2.confirmDisabled !== false) console.log('PAGE ERROR: selecting "Yes" must ENABLE the Confirm button (got ' + JSON.stringify(rcB2.confirmDisabled) + ') (round RCV)');
    // CONFIRM with "Yes" -> the factory-reset mode fires + the factory overlay.
    await page.evaluate(() => {
        const modal = document.querySelector('.ucm-modal--factoryreset');
        modal.querySelector('.p-button--negative').click();
    });
    await new Promise((r) => setTimeout(r, 300));
    const rcB3 = await page.evaluate(() => {
        const m = window.__mockCore && window.__mockCore.machine && window.__mockCore.machine.__machine ? window.__mockCore.machine.__machine() : null;
        const overlay = document.querySelector('#recoveryRestart');
        const toasts = Array.from(document.querySelectorAll('.ucm-toasts .p-notification')).map((t) => ((t.querySelector('.p-notification__title') || {}).textContent || ''));
        return {
            calls: m && m.recoveryCalls ? m.recoveryCalls.slice() : [],
            overlayShown: overlay ? !overlay.classList.contains('ucm-hidden') : null,
            overlayTitle: (document.querySelector('#recoveryRestartTitle') || {}).textContent || null,
            modalGone: !document.querySelector('.ucm-modal--factoryreset'),
            toasts,
        };
    });
    if (JSON.stringify(rcB3.calls) !== JSON.stringify(['recover', 'factory-reset'])) console.log('PAGE ERROR: confirming "Yes" must fire the factory-reset mode (got ' + JSON.stringify(rcB3.calls) + ') (round RCV)');
    if (rcB3.overlayShown !== true) console.log('PAGE ERROR: the factory-reset overlay must show after a started reset (round RCV)');
    if (rcB3.overlayTitle !== 'Factory reset in progress…') console.log('PAGE ERROR: the factory overlay title is wrong (got ' + JSON.stringify(rcB3.overlayTitle) + ') (round RCV)');
    if (!rcB3.toasts.includes('Factory reset started')) console.log('PAGE ERROR: the factory reset must toast (got ' + JSON.stringify(rcB3.toasts) + ') (round RCV)');
    if (!rcB3.modalGone) console.log('PAGE ERROR: the factory modal must close after the action (round RCV)');
    // hide the overlay (pristine for the dark sections).
    await page.evaluate(() => { document.querySelector('#recoveryRestart').classList.add('ucm-hidden'); });

    // back to the dashboard (leaves the run state pristine for the dark sections)
    await page.click('.ucm-side a[data-view="dashboard"]');
    await new Promise((r) => setTimeout(r, 400));

    // ---- 6a. round D (dark polish): pin all 5 reported dark-mode issues through
    // the REAL theme path. The run is in the default LIGHT state here (round C's
    // 2d reverted it), so the first read is the light-regression proof (every
    // dark fix ABSENT — light is byte-for-byte untouched). Then the real #theme
    // switch flips <html>.is-dark AND syncs the value label (change -> the mock
    // push -> applyAuthPayload -> syncThemeLabel), so one dark read pins I1-I5.
    // All app chrome is in the DOM (views hide, they don't remove), so the
    // dashboard System card + donut, the netcards, the snaps red power icon, and
    // the settings Theme + reset card are all readable at once.
    await page.click('.ucm-side a[data-view="settings"]');
    await wait(400);
    const readTheme = () => page.evaluate(() => {
        const col = (el, ps) => (el ? getComputedStyle(el, ps).color : null);
        const filt = (sel) => { const e = document.querySelector(sel); return e ? getComputedStyle(e).filter : null; };
        const dtCol = (sel) => { const e = document.querySelector(sel); const kv = e && e.closest('.ucm-kv'); const dt = kv && kv.querySelector('dt'); return dt ? getComputedStyle(dt).color : null; };
        const out = { isDark: document.documentElement.classList.contains('is-dark') };
        out.themeLabel = (document.querySelector('#themeLabel') || { textContent: null }).textContent;
        // I1: the three .ucm-kv dt label families (System card, Theme, Inactivity lock)
        out.sysDt = col(document.querySelector('#dashSystem dt'));
        out.themeDt = dtCol('#theme');
        out.inactDt = dtCol('#lockTimeout');
        // I3: the donut inner hole
        const don = document.querySelector('#dataDiskDonut');
        out.donutBefore = don ? getComputedStyle(don, '::before').backgroundColor : null;
        // I5: the reset warning palette
        const w = document.querySelector('.ucm-reset__warn');
        if (w) { const cs = getComputedStyle(w); out.warnColor = cs.color; out.warnBg = cs.backgroundColor; out.warnBorder = cs.borderTopColor; }
        // I2: the app suru icon filters
        out.iconLock = filt('#lockBtn .p-icon--lock');
        out.iconClock = filt('#sessionChip .p-icon--clock');
        out.iconPower = filt('#snapsCards .p-icon--power:not(.p-icon--power-red)');
        out.iconPowerRed = filt('#snapsCards .p-icon--power-red');
        out.iconAdd = filt('#netAddDevice .p-icon--add');
        out.iconEdit = filt('.ucm-netcard__head .p-icon--edit');
        out.iconDelete = filt('#snapsCards .p-icon--delete');
        out.powerRedPresent = !!document.querySelector('#snapsCards .p-icon--power-red');
        return out;
    });

    const dLight = await readTheme();
    // light-regression proof: every round-D dark rule must be ABSENT in light.
    if (dLight.isDark !== false)
        console.log('PAGE ERROR: 6a must start in the default light state (got isDark=' + dLight.isDark + ') (round D)');
    if (dLight.themeLabel !== 'Light')
        console.log('PAGE ERROR: I4 — the Theme value label must read "Light" in the light appearance (got ' + JSON.stringify(dLight.themeLabel) + ') (round D)');
    if (dLight.sysDt !== 'rgb(85, 85, 85)' || dLight.themeDt !== 'rgb(85, 85, 85)' || dLight.inactDt !== 'rgb(85, 85, 85)')
        console.log('PAGE ERROR: I1 — light .ucm-kv dt labels must stay #555 (got ' + JSON.stringify([dLight.sysDt, dLight.themeDt, dLight.inactDt]) + ') (round D)');
    if (dLight.donutBefore !== 'rgb(255, 255, 255)')
        console.log('PAGE ERROR: I3 — the light donut hole must stay #fff (got ' + dLight.donutBefore + ') (round D)');
    if (dLight.warnColor !== 'rgb(138, 90, 0)' || dLight.warnBg !== 'rgba(249, 155, 17, 0.1)' || dLight.warnBorder !== 'rgba(249, 155, 17, 0.45)')
        console.log('PAGE ERROR: I5 — the light reset warning must stay its amber palette (got ' + JSON.stringify([dLight.warnColor, dLight.warnBg, dLight.warnBorder]) + ') (round D)');
    // (iconLock is NOT guarded here: the rail lock button is already whitened
    // in BOTH themes by the pre-existing .ucm-rail-user i filter — it is not a
    // round-D change, so its light value is not expected to be 'none'.)
    if (dLight.iconClock !== 'none' || dLight.iconPower !== 'none' || dLight.iconAdd !== 'none' || dLight.iconEdit !== 'none' || dLight.iconDelete !== 'none' || dLight.iconPowerRed !== 'none')
        console.log('PAGE ERROR: I2 — light suru icons must carry NO filter (got ' + JSON.stringify([dLight.iconClock, dLight.iconPower, dLight.iconAdd, dLight.iconEdit, dLight.iconDelete, dLight.iconPowerRed]) + ') (round D)');

    // flip to dark through the REAL #theme switch (persists the pref + pushes the
    // status, which flips <html>.is-dark and syncs the label).
    await page.click('#theme');
    await wait(400);
    const dDark = await readTheme();
    if (dDark.isDark !== true)
        console.log('PAGE ERROR: the Theme toggle must flip <html>.is-dark (got ' + dDark.isDark + ') (round D)');
    // I1 — the generic .ucm-kv dt labels lift to the muted light grey.
    if (dDark.sysDt !== 'rgb(168, 168, 168)' || dDark.themeDt !== 'rgb(168, 168, 168)' || dDark.inactDt !== 'rgb(168, 168, 168)')
        console.log('PAGE ERROR: I1 — the dark .ucm-kv dt labels (System/Theme/Inactivity lock) must be #a8a8a8 (got ' + JSON.stringify([dDark.sysDt, dDark.themeDt, dDark.inactDt]) + ') (round D)');
    // I2 — the monochrome suru glyphs go solid white; the red power is EXCLUDED.
    const dBright = 'brightness(0) invert(1)';
    if (dDark.iconLock !== dBright || dDark.iconClock !== dBright || dDark.iconPower !== dBright || dDark.iconAdd !== dBright || dDark.iconEdit !== dBright || dDark.iconDelete !== dBright)
        console.log('PAGE ERROR: I2 — the dark monochrome suru icons must be filter brightness(0) invert(1) (got ' + JSON.stringify([dDark.iconLock, dDark.iconClock, dDark.iconPower, dDark.iconAdd, dDark.iconEdit, dDark.iconDelete]) + ') (round D)');
    if (!dDark.powerRedPresent)
        console.log('PAGE ERROR: I2 — the disabled-snap red power icon (p-icon--power-red) is missing, so the exclusion guard is vacuous (round D)');
    if (dDark.iconPowerRed !== 'none')
        console.log('PAGE ERROR: I2 — the semantic red power icon must NOT be inverted (got filter ' + dDark.iconPowerRed + ' — invert would corrupt the red) (round D)');
    // I3 — the donut hole matches the card.
    if (dDark.donutBefore !== 'rgb(38, 38, 38)')
        console.log('PAGE ERROR: I3 — the dark donut hole must be #262626 (got ' + dDark.donutBefore + ') (round D)');
    // I4 — the value label follows the applied appearance.
    if (dDark.themeLabel !== 'Dark')
        console.log('PAGE ERROR: I4 — the Theme value label must read "Dark" in the dark appearance (got ' + JSON.stringify(dDark.themeLabel) + ') (round D)');
    // I5 — the reset warning is a bright caution palette.
    if (dDark.warnColor !== 'rgb(240, 198, 116)' || dDark.warnBg !== 'rgba(255, 115, 0, 0.2)' || dDark.warnBorder !== 'rgb(196, 136, 49)')
        console.log('PAGE ERROR: I5 — the dark reset warning must be the bright caution palette (got ' + JSON.stringify([dDark.warnColor, dDark.warnBg, dDark.warnBorder]) + ') (round D)');
    await page.screenshot({ path: path.join(SHOTS, '18a-dark-settings.png'), fullPage: true });
    await page.click('.ucm-side a[data-view="dashboard"]');
    await wait(400);
    await page.screenshot({ path: path.join(SHOTS, '18b-dark-dashboard.png'), fullPage: true });
    await page.click('.ucm-side a[data-view="settings"]');
    await wait(200);

    // revert to light so the run (and the 6b lock test) continues from the default.
    await page.click('#theme');
    await wait(400);
    const dLightBack = await readTheme();
    if (dLightBack.isDark !== false || dLightBack.themeLabel !== 'Light')
        console.log('PAGE ERROR: 6a — reverting the theme to light must restore <html> and the "Light" label (got ' + JSON.stringify([dLightBack.isDark, dLightBack.themeLabel]) + ') (round D)');

    // ---- 6a2. round E: the SNAP INFO + CONFIG modal popups are dark. The run
    // is in the default LIGHT state here (6a reverted it). Open the htop info
    // + the mosquitto config modals (the config tree carries the app .ucm-conf__*
    // carriers; the info modal carries .ucm-info__*), read them in LIGHT (the
    // light-regression proof: the app card is still #fff), then force dark via
    // the MOCK (persists through the status push) and pin every modal surface.
    await page.click('.ucm-side a[data-view="snaps"]');
    await wait(500);
    const openRow = (name) => page.evaluate((nm) => {
        const rows = [...document.querySelectorAll('#snapsCards tbody tr')];
        const r = rows.find((x) => x.cells && x.cells[0].textContent.trim() === nm);
        r.cells[0].click();
    }, name);
    const openCfg = (name) => page.evaluate((nm) => {
        const rows = [...document.querySelectorAll('#snapsCards tbody tr')];
        const r = rows.find((x) => x.cells && x.cells[0].textContent.trim() === nm);
        r.querySelectorAll('.ucm-actions button')[0].click();
    }, name);
    await openRow('htop');
    await wait(500);
    await openCfg('mosquitto');
    await wait(700);
    const readModal = () => page.evaluate(() => {
        const col = (sel) => { const e = document.querySelector(sel); return e ? getComputedStyle(e).color : null; };
        const bg = (sel) => { const e = document.querySelector(sel); return e ? getComputedStyle(e).backgroundColor : null; };
        const bw = (sel) => { const e = document.querySelector(sel); return e ? getComputedStyle(e).borderBottomWidth : null; };
        return {
            isDark: document.documentElement.classList.contains('is-dark'),
            modals: document.querySelectorAll('.ucm-modal').length,
            cardBg: bg('.ucm-modal__card'),
            headBorder: bw('.ucm-modal__head'),
            infoDesc: col('.ucm-info__desc'),
            infoSummary: col('.ucm-info__summary'),
            confKey: col('.ucm-conf__key'),
            confVal: col('.ucm-conf__val'),
            confMultiBg: bg('.ucm-conf__multi'),
        };
    });
    const mLight = await readModal();
    if (mLight.isDark !== false)
        console.log('PAGE ERROR: 6a2 must start in the default light state (round E)');
    if (mLight.modals !== 2)
        console.log('PAGE ERROR: 6a2 — could not open both the info + config modals (got ' + mLight.modals + ') (round E)');
    if (mLight.cardBg !== 'rgb(255, 255, 255)')
        console.log('PAGE ERROR: E2 — the LIGHT modal card must be white (got ' + mLight.cardBg + ') (round E)');
    await page.evaluate(() => document.documentElement.classList.add('is-dark'));
    await wait(400);
    const mDark = await readModal();
    if (mDark.isDark !== true)
        console.log('PAGE ERROR: 6a2 — forcing dark via the mock must flip <html>.is-dark (round E)');
    if (mDark.cardBg !== 'rgb(38, 38, 38)')
        console.log('PAGE ERROR: E2 — the dark modal card must be #262626 (got ' + mDark.cardBg + ') (round E)');
    if (mDark.headBorder !== '1px')
        console.log('PAGE ERROR: E2 — the dark modal head needs its hairline divider (got ' + mDark.headBorder + ') (round E)');
    if (mDark.infoDesc !== 'rgb(232, 232, 232)')
        console.log('PAGE ERROR: E2 — the dark info description must be light (#e8e8e8, got ' + mDark.infoDesc + ') (round E)');
    if (mDark.infoSummary !== 'rgb(184, 184, 184)')
        console.log('PAGE ERROR: E2 — the dark info summary must be light (#b8b8b8, got ' + mDark.infoSummary + ') (round E)');
    if (mDark.confKey !== 'rgb(232, 232, 232)')
        console.log('PAGE ERROR: E2 — the dark config key must be light (#e8e8e8, got ' + mDark.confKey + ') (round E)');
    if (mDark.confVal !== 'rgb(207, 207, 207)')
        console.log('PAGE ERROR: E2 — the dark config value must be light (#cfcfcf, got ' + mDark.confVal + ') (round E)');
    if (mDark.confMultiBg !== 'rgba(255, 255, 255, 0.12)')
        console.log('PAGE ERROR: E2 — the dark multiline config block must be the dark code surface (got ' + mDark.confMultiBg + ') (round E)');
    await page.screenshot({ path: path.join(SHOTS, '19a-dark-modals.png'), fullPage: true });
    // revert to light + close the modals so the 6b lock test starts clean
    await page.evaluate(() => document.documentElement.classList.remove('is-dark'));
    await wait(300);
    await page.keyboard.press('Escape');
    await wait(200);
    await page.keyboard.press('Escape');
    await wait(200);


    // ---- 6a3. round F: three dark-polish fixes — (F1) the config page's
    //      Services card (service NAME + BOOT STATUS) that read faint, (F2) the
    //      sidebar (the logo mark + the active-item stripe must NOT change
    //      with the theme), (F3) the lock pill's yellow countdown now matches
    //      the reset warning's dark caution. The light read is the regression
    //      proof (F1 light greys + F2 light sidebar + F3 light amber unchanged).
    await page.click('.ucm-side a[data-view="snaps"]');
    await wait(400);
    const fOpenCfg = (name) => page.evaluate((nm) => {
        const rows = [...document.querySelectorAll('#snapsCards tbody tr')];
        const r = rows.find((x) => x.cells && x.cells[0].textContent.trim() === nm);
        r.querySelectorAll('.ucm-actions button')[0].click();
    }, name);
    await fOpenCfg('mosquitto'); // the config modal's Services card renders .ucm-svc
    await wait(700);
    const readF = () => page.evaluate(() => {
        const col = (sel) => { const e = document.querySelector(sel); return e ? getComputedStyle(e).color : null; };
        const bg = (sel) => { const e = document.querySelector(sel); return e ? getComputedStyle(e).backgroundColor : null; };
        const mk = document.querySelector('.ucm-brand__mark');
        const active = document.querySelector('.ucm-side .p-side-navigation__link.is-active');
        const svc = document.querySelector('.ucm-svc');
        const chip = document.querySelector('#sessionChip');
        chip.classList.add('is-warning'); // read the countdown phase's palette
        const ccs = getComputedStyle(chip);
        const chipWarn = { color: ccs.color, bg: ccs.backgroundColor, border: ccs.borderColor };
        chip.classList.remove('is-warning');
        return {
            isDark: document.documentElement.classList.contains('is-dark'),
            svcPresent: !!svc,
            // round G (1): the dashboard memory gauge fills (read while the config modal is
            // open — the dashboard view is in the DOM, hidden-view computed styles resolve).
            barFill: (() => { const f = document.querySelector('#barMem .ucm-bar__fill'); return f ? getComputedStyle(f).backgroundColor : null; })(),
            barTrack: (() => { const b = document.querySelector('#barMem'); return b ? getComputedStyle(b).backgroundColor : null; })(),
            svcName: col('.ucm-svc__name'),
            svcBoot: col('.ucm-svc__boot'),
            logoBg: bg('.ucm-brand__logo'),
            logoMarkBg: mk ? getComputedStyle(mk).backgroundImage : null,
            logoMarkFilter: mk ? getComputedStyle(mk).filter : null,
            stripeBeforeBg: active ? getComputedStyle(active, '::before').backgroundColor : null,
            stripeBorderLeft: active ? getComputedStyle(active).borderLeftColor : null,
            chipWarn: chipWarn,
        };
    });
    const fLight = await readF();
    if (fLight.isDark !== false)
        console.log('PAGE ERROR: 6a3 must start in the default light state (round F)');
    if (!fLight.svcPresent)
        console.log('PAGE ERROR: 6a3 — the mosquitto config Services card has no service row to pin (round F)');
    // F1 light regression: the service name/boot stay their light greys.
    if (fLight.svcName !== 'rgb(59, 59, 59)' || fLight.svcBoot !== 'rgb(117, 117, 117)')
        console.log('PAGE ERROR: F1 — the LIGHT service name/boot must be #3b3b3b/#757575 (got ' + JSON.stringify([fLight.svcName, fLight.svcBoot]) + ') (round F)');
    // F2 light: the sidebar is logo #fff / no glyph filter / black stripe / orange border.
    if (fLight.logoBg !== 'rgba(0, 0, 0, 0)' || !/ucm-icon\.svg/.test(fLight.logoMarkBg || '') || fLight.logoMarkFilter !== 'none' || fLight.stripeBeforeBg !== 'rgb(0, 0, 0)' || fLight.stripeBorderLeft !== 'rgb(233, 84, 32)')
        console.log('PAGE ERROR: F2 — the LIGHT sidebar must be logo = ucm-icon mark on a transparent slot / no filter / black stripe / orange border (got ' + JSON.stringify([fLight.logoBg, fLight.logoMarkBg, fLight.logoMarkFilter, fLight.stripeBeforeBg, fLight.stripeBorderLeft]) + ') (icon swap)');
    // F3 light: the chip warning keeps its light amber (round F only changes dark).
    if (fLight.chipWarn.color !== 'rgb(138, 90, 0)' || fLight.chipWarn.bg !== 'rgba(249, 155, 17, 0.1)' || fLight.chipWarn.border !== 'rgba(249, 155, 17, 0.5)')
        console.log('PAGE ERROR: F3 — the LIGHT chip warning must keep its light amber (got ' + JSON.stringify(fLight.chipWarn) + ') (round F)');
    // G1 light regression: the memory bar keeps its aubergine fill on the light track.
    if (fLight.barFill !== 'rgb(38, 38, 38)' || fLight.barTrack !== 'rgb(238, 238, 238)')
        console.log('PAGE ERROR: G1 — the LIGHT memory bar must be the aubergine fill #262626 on the #eee track (got ' + JSON.stringify([fLight.barFill, fLight.barTrack]) + ') (round G)');

    // force dark (manual class toggle — the round-E lesson: do NOT call
    // setAppearance here, it would pollute the cumulative __appearanceCalls
    // counter the round-A 2c section asserts).
    await page.evaluate(() => document.documentElement.classList.add('is-dark'));
    await wait(300);
    const fDark = await readF();
    if (fDark.isDark !== true)
        console.log('PAGE ERROR: 6a3 — forcing dark must flip <html>.is-dark (round F)');
    // F1: the service name + boot lift to the light tiers on the dark card.
    if (fDark.svcName !== 'rgb(232, 232, 232)')
        console.log('PAGE ERROR: F1 — the dark service name must be #e8e8e8 (got ' + fDark.svcName + ') (round F)');
    if (fDark.svcBoot !== 'rgb(168, 168, 168)')
        console.log('PAGE ERROR: F1 — the dark service boot status must be #a8a8a8 (got ' + fDark.svcBoot + ') (round F)');
    // F2: the sidebar is THEME-INDEPENDENT — dark must equal the light values.
    if (fDark.logoBg !== 'rgba(0, 0, 0, 0)')
        console.log('PAGE ERROR: F2 — the dark logo slot must stay transparent (not change with the theme; got ' + fDark.logoBg + ') (icon swap)');
    if (!/ucm-icon\.svg/.test(fDark.logoMarkBg || ''))
        console.log('PAGE ERROR: F2 — the dark logo mark must keep the ucm-icon.svg asset (got ' + fDark.logoMarkBg + ') (icon swap)');
    if (fDark.logoMarkFilter !== 'none')
        console.log('PAGE ERROR: F2 — the dark logo mark must NOT be filtered (a brightness(0) filter would flatten the orange hub to black; got ' + fDark.logoMarkFilter + ') (icon swap)');
    if (fDark.stripeBeforeBg !== 'rgb(0, 0, 0)')
        console.log('PAGE ERROR: F2 — the dark active stripe must stay black (not flip to white; got ' + fDark.stripeBeforeBg + ') (round F)');
    if (fDark.stripeBorderLeft !== 'rgb(233, 84, 32)')
        console.log('PAGE ERROR: F2 — the orange border-left must stay orange (got ' + fDark.stripeBorderLeft + ') (round F)');
    // F3: the chip warning now matches the reset warning's dark caution palette.
    if (fDark.chipWarn.color !== 'rgb(240, 198, 116)' || fDark.chipWarn.bg !== 'rgba(255, 115, 0, 0.2)' || fDark.chipWarn.border !== 'rgb(196, 136, 49)')
        console.log('PAGE ERROR: F3 — the dark chip warning must match the reset warning caution #f0c674 / hsla(27,100%,50%,.2) / #c48831 (got ' + JSON.stringify(fDark.chipWarn) + ') (round F)');
    // G1: the dark memory gauge must NOT vanish — the default (aubergine) fill lifted to the
    // brand orange; the track stays #333.
    if (fDark.barFill !== 'rgb(233, 84, 32)')
        console.log('PAGE ERROR: G1 — the dark memory bar fill must be the brand orange (the aubergine #262626 matched the card and vanished; got ' + fDark.barFill + ') (round G)');
    if (fDark.barTrack !== 'rgb(51, 51, 51)')
        console.log('PAGE ERROR: G1 — the dark memory bar track must stay #333 (got ' + fDark.barTrack + ') (round G)');
    await page.screenshot({ path: path.join(SHOTS, '20-dark-config-services.png'), fullPage: true });

    // revert to light + close the config modal so the 6b lock test starts clean.
    await page.evaluate(() => document.documentElement.classList.remove('is-dark'));
    await wait(300);
    await page.keyboard.press('Escape');
    await wait(200);

    // ---- 6b. Round 48f: locking with popups OPEN must close them. The
    // modals are body-appended (z60) and would otherwise sit in front of the
    // login card, still interactive while the console is locked. Re-open the
    // snap-info AND config popups from the console, flip the auth payload the
    // way a lock does, and assert both are gone and the login view is up.
    await page.click('.ucm-side a[data-view="snaps"]');
    await wait(700);
    await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const r = rows.find((x) => x.cells && x.cells[0] && x.cells[0].textContent.trim() === 'htop');
        r.cells[0].click(); // the snap name opens the snap-info modal
    });
    await wait(600);
    await page.evaluate(() => {
        const rows = Array.from(document.querySelectorAll('#snapsCards tbody tr'));
        const r = rows.find((x) => x.cells && x.cells[0] && x.cells[0].textContent.trim() === 'htop');
        r.querySelectorAll('.ucm-actions button')[0].click(); // the gear opens the config modal
    });
    await wait(600);
    const preLock = await page.evaluate(() => document.querySelectorAll('.ucm-modal').length);
    if (preLock !== 2)
        console.log('PAGE ERROR: could not re-open both popups before the 48f lock test (modals: ' + preLock + ')');
    const lockRes = await page.evaluate(async () => {
        const p = await window.__mockCore.auth.__lock();
        await new Promise((r) => setTimeout(r, 400));
        return {
            authenticated: p.authenticated,
            modals: document.querySelectorAll('.ucm-modal').length,
            loginVisible: !document.querySelector('#loginView').classList.contains('ucm-hidden'),
        };
    });
    if (!lockRes || lockRes.authenticated !== false)
        console.log('PAGE ERROR: the 48f mock lock did not flip the auth payload: ' + JSON.stringify(lockRes));
    else if (lockRes.modals !== 0)
        console.log('PAGE ERROR: locking with popups open left ' + lockRes.modals + ' modal(s) in front of the login card (round 48f — they must close)');
    else if (!lockRes.loginVisible)
        console.log('PAGE ERROR: the login view is not visible after the 48f lock');
    // unlock again so the regular step-6 lock flow starts from the console
    // (the click lands under any still-alive toast stack only if the toasts
    // were interactive — they are not: pointer-events:none, the 48f fix)
    await page.type('#loginPassword', 'Correct1#horse');
    await page.click('#loginBtn');
    await wait(900);

    // ---- 6. lock -> local sign-in view ----
    await page.click('#lockBtn');
    await wait(700);
    await page.screenshot({ path: path.join(SHOTS, '16-login-local.png') });

    // wrong password -> validation error
    await page.type('#loginPassword', 'wrong');
    await page.click('#loginBtn');
    await wait(400);
    await page.screenshot({ path: path.join(SHOTS, '17-login-error.png') });

    // ---- 6b1. round E: the LOCK / LOGIN password prompt is a dark card. The
    // console is locked right now (the 6b test locked it); the run is in the
    // default LIGHT state. Force dark via the MOCK, read the login card + note,
    // then revert to light so the rest of the run (and the exit state) is the
    // light regression proof.
    const logInLight = await page.evaluate(() => {
        const card = document.querySelector('#loginView .ucm-login__card');
        const note = document.querySelector('#loginView .ucm-lockscreen-note');
        return {
            isDark: document.documentElement.classList.contains('is-dark'),
            loginVisible: !document.querySelector('#loginView').classList.contains('ucm-hidden'),
            cardBg: card ? getComputedStyle(card).backgroundColor : null,
            // round H: the gate copy — pin the EXACT (de-worded) strings.
            noteText: note ? note.textContent.trim() : null,
            footText: (() => { const f = document.querySelector('#loginView .ucm-login__foot'); return f ? f.textContent.trim() : null; })(),
        };
    });
    if (logInLight.isDark !== false || logInLight.loginVisible !== true)
        console.log('PAGE ERROR: 6b1 must start in the light, locked state (got ' + JSON.stringify([logInLight.isDark, logInLight.loginVisible]) + ') (round E)');
    if (logInLight.cardBg !== 'rgb(255, 255, 255)')
        console.log('PAGE ERROR: E3 — the LIGHT login card must be white (got ' + logInLight.cardBg + ') (round E)');
    if (logInLight.noteText !== 'Enter the local administrator password.')
        console.log('PAGE ERROR: the login note must read exactly "Enter the local administrator password." (got ' + JSON.stringify(logInLight.noteText) + ') (round H)');
    if (logInLight.footText !== 'Sessions lock after 15 minutes of inactivity.')
        console.log('PAGE ERROR: the login foot must keep ONLY the timeout info — "Sessions lock after XX minutes of inactivity." (got ' + JSON.stringify(logInLight.footText) + ') (round H)');
    await page.evaluate(() => document.documentElement.classList.add('is-dark'));
    await wait(300);
    const logInDark = await page.evaluate(() => {
        const card = document.querySelector('#loginView .ucm-login__card');
        const note = document.querySelector('#loginView .ucm-lockscreen-note');
        const body = document.querySelector('#loginView .ucm-login__body');
        return {
            isDark: document.documentElement.classList.contains('is-dark'),
            cardBg: card ? getComputedStyle(card).backgroundColor : null,
            noteColor: note ? getComputedStyle(note).color : null,
            bodyColor: body ? getComputedStyle(body).color : null,
        };
    });
    if (logInDark.isDark !== true)
        console.log('PAGE ERROR: 6b1 — forcing dark via the mock must flip <html>.is-dark (round E)');
    if (logInDark.cardBg !== 'rgb(38, 38, 38)')
        console.log('PAGE ERROR: E3 — the dark login card must be #262626 (got ' + logInDark.cardBg + ') (round E)');
    if (logInDark.noteColor !== 'rgb(208, 208, 208)')
        console.log('PAGE ERROR: E3 — the dark login note must be light (#d0d0d0, got ' + logInDark.noteColor + ') (round E)');
    if (logInDark.bodyColor !== 'rgb(242, 242, 242)')
        console.log('PAGE ERROR: E3 — the dark login body text must be near-white (var flip, got ' + logInDark.bodyColor + ') (round E)');
    await page.screenshot({ path: path.join(SHOTS, '19b-dark-login.png') });
    // revert to light (the 6b unlock flow continues from the default)
    await page.evaluate(() => document.documentElement.classList.remove('is-dark'));
    await wait(200);


    console.log('screenshots written to ' + SHOTS);
    if (errors.length) {
        console.log('PAGE ERRORS:');
        errors.slice(0, 20).forEach((e) => console.log('  ' + e));
    } else {
        console.log('no page errors');
    }
    await browser.close();
    process.exit(errors.length ? 1 : 0);
})().catch((e) => { console.error('FATAL', e); process.exit(2); });
