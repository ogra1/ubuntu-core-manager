'use strict';

/**
 * test/stub-snapd.js — a minimal snapd emulator over a Unix Domain Socket.
 * Used to integration-test main.js's snapd client without a real Ubuntu Core
 * device. It enforces the same auth contract as the real daemon:
 *   - POST /v2/login issues a root macaroon + a discharge (fake but shaped
 *     like the real thing); the Authorization header must carry
 *     `Macaroon root="..." discharge="..."` for authenticated routes.
 *   - Writes require valid auth; reads are open (like snapd openAccess).
 */

const http = require('http');
const fs = require('fs');
const path = require('path');

const SNAPS = [
    {
        // round 47m: a snap that OFFERS components (LIVE-VERIFIED shape from
        // GET /v2/snaps/llama-cpp on snapd 2.77.1). A component's revision is
        // "unset" when offered-but-not-installed and numeric (+installed-size/
        // install-date) once installed. Never removed by the other tests.
        name: 'comp-demo', version: '1.0', revision: 500, channel: 'latest/stable',
        status: 'active', type: 'app', confinement: 'strict',
        'tracking-channel': 'latest/stable', private: false, installDate: '2026-03-01T00:00:00Z',
        components: [
            { name: 'extra', type: 'standard', version: '1.0', summary: 'Extra theme pack',
              description: 'A sample component.', revision: 'unset' },
            { name: 'plugin', type: 'standard', version: '1.0', summary: 'Extra plugin',
              description: 'A sample component.', revision: 88, installedSize: 1048576,
              installDate: '2026-03-01T00:00:00Z' },
        ],
    },
    {
        name: 'core24', version: '24.04', revision: 4110, channel: '24.04',
        status: 'active', type: 'base', confinement: 'strict', 'tracking-channel': '24.04/stable',
        private: false, installDate: '2026-01-01T00:00:00Z',
    },
    {
        name: 'snapd', version: '2.68', revision: 23448, channel: 'stable', 'tracking-channel': 'latest/stable',
        status: 'active', type: 'snapd', confinement: 'strict',
        private: false, installDate: '2026-01-01T00:00:00Z',
    },
    {
        name: 'htop', version: '3.3.0', revision: 5533, channel: 'latest/stable',
        status: 'active', type: 'app', confinement: 'strict',
        private: false, installDate: '2026-02-01T00:00:00Z',
    },
    {
        // round KM: the desktop frame (the kiosk runs ON it). Its external
        // config carries the keyboard layout (config: 'keymap=<id>'); the
        // app reads/writes it via the standard conf routes.
        name: 'ubuntu-frame', version: '2.4', revision: 720, channel: 'latest/stable',
        status: 'active', type: 'app', confinement: 'strict',
        private: false, installDate: '2026-01-01T00:00:00Z',
    },
];

// LIVE-VERIFIED /v2/interfaces topology (snapd 2.77): the result carries
// `plugs` + `slots` ONLY — no established/undesired, no manual/gadget.
// Unconnected endpoints have `connections: null` (Go omitempty). This state
// (not the module const) is what the handler serves, so connect/disconnect
// writes mutate it and the next list reflects the change.
const IFC_TOPO = {
    plugs: [
        { snap: 'firefox', plug: 'network', interface: 'network', apps: ['firefox'], connections: [{ snap: 'core24', slot: 'network' }] },
        { snap: 'firefox', plug: 'browser', interface: 'browser', apps: ['firefox'], connections: null },
        { snap: 'mosquitto', plug: 'network-bind', interface: 'network-bind', apps: ['mosquitto'], connections: [{ snap: 'core24', slot: 'network-bind' }] },
        { snap: 'snap-store', plug: 'home', interface: 'home', apps: ['snap-store'], connections: null },
    ],
    slots: [
        { snap: 'core24', slot: 'network', interface: 'network', connections: [{ snap: 'firefox', plug: 'network' }] },
        { snap: 'core24', slot: 'network-bind', interface: 'network-bind', connections: [{ snap: 'mosquitto', plug: 'network-bind' }] },
        { snap: 'core24', slot: 'home', interface: 'home', connections: null },
        { snap: 'snap-store', slot: 'browser', interface: 'browser', connections: null },
    ],
};
const ifcClone = (o) => JSON.parse(JSON.stringify(o));

/* round 54: the netplan option is a JSON OBJECT (snapd stores
   map[string]any — see configcore/netplan.go), NOT a YAML string — the
   stub mirrors the live shape. */
const NETPLAN_DOC = { network: { version: 2, ethernets: { eth0: { dhcp4: true } } } };

/* round USR: the stand-in for the store's SSH-keys endpoint
   (login.ubuntu.com/api/v2/keys/<email>, store/userinfo.go keysReply).
   createUser looks the email up here: unknown email -> 'cannot find user';
   an account with an EMPTY keys list -> 'no ssh keys found' (the real
   getUserDetailsFromStore failure). The key strings are shaped like real
   authorized_keys lines (the daemon appends its origin comment on top). */
const SSO_KEYS = {
    'ogra@canonical.com': {
        username: 'ogra',
        keys: ['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISTUBKEYogra ogra@laptop'],
    },
    'admin@example.com': {
        username: 'admin',
        keys: ['ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDstubkeyadmin admin@desktop'],
    },
    'keyless@example.com': {
        username: 'keyless',
        keys: [],
    },
};

function json(res, status, body) {
    const payload = status >= 400
        ? { type: 'error', statuscode: status, result: body }
        : { type: 'sync', statuscode: status, result: body };
    const raw = JSON.stringify(payload);
    res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(raw) });
    res.end(raw);
}

function authFrom(req, rootOk) {
    const h = req.headers['authorization'] || '';
    const root = h.match(/root="([^"]+)"/);
    const dis = [...h.matchAll(/discharge="([^"]+)"/g)].map((m) => m[1]);
    // round KM: the LIVE /run/snapd.socket is owned by root and the kiosk
    // is a ROOT daemon — snapd authorizes its writes via root/polkit
    // WITHOUT a store macaroon (the main.js A() comment). state.rootOk
    // models that (the first-boot keymap apply has no store login to
    // borrow from).
    return {
        ok: (rootOk === true)
            || (h.startsWith('Macaroon') && !!root && root[1] === 'stub-root-macaroon'
                && dis.includes('stub-discharge-1')),
        root, dis,
    };
}

function makeServer(socketPath, state) {
    // Snap services (chunk 48a) — live shape of GET /v2/apps?select=service:
    // `active` (running) and `enabled` (boot) are omitempty, present only
    // when true; control is POST /v2/apps {action, names[], enable?, disable?}.
    state.services = state.services || {
        'llama-cpp': [
            { snap: 'llama-cpp', name: 'server', daemon: 'simple', 'daemon-scope': 'system', active: true, enabled: true },
        ],
    };
    state.serviceOps = state.serviceOps || [];
    // round S: the global auto-refresh HOLD (the multi-action POST /v2/snaps
    // path + the sysinfo result.refresh.hold read-back). refreshHold models the
    // LIVE EffectiveRefreshHold(): null = no hold, a distant RFC3339 = held.
    state.multiOps = state.multiOps || [];
    if (state.refreshHold === undefined) state.refreshHold = null;

    // Per-snap configuration documents (snapd /v2/snaps/{name}/conf).
    // htop ships defaults so the conf UI has something to edit; core keeps
    // the netplan external-config key. `null` values model removed keys.
    state.conf = state.conf || {
        // round 48f: NESTED — the LIVE shape. snapd stores config as nested
        // JSON (a dotted key is a path, not a flat key), so GET /v2/snaps/{n}/conf
        // returns {port:'8080', logging:{level:'info'}} for htop.
        htop: { port: '8080', logging: { level: 'info' } },
        // round 49b: the CORE system config (the Network General card). The
        // netplan key is DYNAMIC (state.netplanYaml) and is NOT seeded here —
        // it is merged into the core doc on GET.
        core: {
            system: { hostname: 'core-kvm-01' },
            service: { ssh: { 'listen-address': '22' } },
            proxy: {},
        },
        // round KM: the frame's config doc is EMPTY on a fresh device (no
        // keymap set -> the app defaults the picker to English (US), which
        // then applies nothing). A keymap PUT lands here like any other
        // conf write (config: 'keymap=<id>').
        'ubuntu-frame': {},
    };

    fs.existsSync(socketPath) && fs.unlinkSync(socketPath);
    const server = http.createServer((req, res) => {
        const url = new URL(req.url, 'http://stub');
        const p = url.pathname;
        const auth = authFrom(req, state.rootOk);
        const body = () => new Promise((resolve) => {
            const chunks = [];
            req.on('data', (c) => chunks.push(c));
            req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        });

        (async () => {
            state.requests.push({ method: req.method, path: p, authed: auth.ok, rawAuth: req.headers['authorization'] || '' });

            // ---- login ---------------------------------------------------
            if (p === '/v2/login' && req.method === 'POST') {
                const data = JSON.parse(await body());
                if (data.username === 'admin@example.com' && data.password === 'correct-horse') {
                    return json(res, 200, {
                        username: data.username,
                        macaroon: 'stub-root-macaroon',
                        discharges: ['stub-discharge-1'],
                    });
                }
                return json(res, 400, { kind: 'snapd-login-invalid', message: 'cannot authenticate the user: invalid credentials' });
            }

            // ---- logout ----------------------------------------------------
            if (p === '/v2/logout' && req.method === 'POST') {
                if (!auth.ok) return json(res, 401, { kind: 'unauthenticated', message: 'unauthenticated access' });
                state.logoutCount += 1;
                return json(res, 200, {});
            }

            // ---- users (round USR: snapd /v2/users — SSH access via SSO) ----
            // LIVE shape (daemon/api_users.go @8d4d073): GET -> [{id, username,
            // email}] (rootAccess). POST {action:'create'|'remove', ...} is also
            // rootAccess. CREATE is email-only: the daemon looks the account up
            // in the store (store.UserInfo -> login.ubuntu.com/api/v2/keys/
            // <email>) and installs the uploaded SSH keys; an account with no
            // keys fails 'no ssh keys found', an unknown account 'cannot find
            // user'. The 'device already managed' guard trips once ANY snapd
            // user exists unless the body carries force-managed:true (the app
            // always sends it — see main.js createUser). The SSO_KEYS table
            // below stands in for the store's keys endpoint.
            if (p === '/v2/users') {
                if (!auth.ok) return json(res, 401, { kind: 'unauthorized', message: 'unauthorized access' });
                if (req.method === 'GET') {
                    return json(res, 200, state.users.map((u) => ({ id: u.id, username: u.username, email: u.email })));
                }
                if (req.method === 'POST') {
                    const data = JSON.parse(await body());
                    if (data.action === 'create') {
                        const email = typeof data.email === 'string' ? data.email.trim() : '';
                        if (!email) return json(res, 400, { kind: 'bad-request', message: "cannot create user: 'email' field is empty" });
                        if (!data['force-managed'] && state.users.length > 0) {
                            return json(res, 400, { kind: 'bad-request', message: 'cannot create user: device already managed' });
                        }
                        const acct = SSO_KEYS[email];
                        if (!acct) return json(res, 400, { kind: 'bad-request', message: `cannot create user "${email}": cannot find user "${email}"` });
                        if (!acct.keys || acct.keys.length === 0) {
                            return json(res, 400, { kind: 'bad-request', message: `cannot create user "${email}": cannot create user "${acct.username}": no ssh keys found` });
                        }
                        const u = { id: state.userSeq++, username: acct.username, email: email, sudoer: data.sudoer === true };
                        state.users.push(u);
                        state.userOps.push({ action: 'create', email: email, sudoer: data.sudoer === true, 'force-managed': data['force-managed'] === true });
                        // the daemon's single-user compat shape: ONE object.
                        return json(res, 200, { username: u.username, 'ssh-keys': acct.keys.slice() });
                    }
                    if (data.action === 'remove') {
                        const username = typeof data.username === 'string' ? data.username : '';
                        if (!username) return json(res, 400, { kind: 'bad-request', message: 'need a username to remove' });
                        const i = state.users.findIndex((u) => u.username === username);
                        if (i < 0) return json(res, 400, { kind: 'bad-request', message: `user "${username}" is not known` });
                        const [u] = state.users.splice(i, 1);
                        state.userOps.push({ action: 'remove', username: username });
                        return json(res, 200, { removed: [{ id: u.id, username: u.username, email: u.email }] });
                    }
                    if (!data.action) return json(res, 400, { kind: 'bad-request', message: 'missing user action' });
                    return json(res, 400, { kind: 'bad-request', message: `unsupported user action "${data.action}"` });
                }
            }

            // ---- system info / storage ------------------------------------
            if (p === '/v2/system-info' && req.method === 'GET') {
                // real snapd /v2/system-info field names (hyphenated
                // kernel-version, architecture, os-release{id, version-id}) —
                // verified live against snapd 2.77.
                return json(res, 200, {
                    version: '2.68', series: '16', architecture: 'amd64',
                    'kernel-version': '6.8.0-40-generic',
                    'os-release': { id: 'ubuntu', 'version-id': '24.04' },
                    // live snapd shape (verified 2.77): UTC ISO timestamps
                    refresh: (() => { const r = { timer: '00:00~24:00/4', last: '2026-10-30T18:45:00Z', next: '2026-10-31T03:55:00Z' }; if (state.refreshHold) r.hold = state.refreshHold; return r; })(),
                });
            }
            // ---- model assertion (RAW assertion text, NOT JSON — the live
            //      daemon returns content-type application/x.ubuntu.assertion
            //      with no envelope; snapdRequest's parse-fallback gives us
            //      { raw: text }) ----------------------------------------
            if (p === '/v2/assertions/model' && req.method === 'GET') {
                res.setHeader('Content-Type', 'application/x.ubuntu.assertion; bundle=y');
                return res.end(
                    'type: model\n' +
                    'authority-id: canonical\n' +
                    'series: 16\n' +
                    'brand-id: canonical\n' +
                    'model: core-24-kvm\n' +
                    'base: core24\n' +
                    'grade: signed\n' +
                    'architecture: amd64\n' +
                    'snaps:\n' +
                    '  -\n' +
                    '    default-channel: latest/stable\n' +
                    '    name: snapd\n' +
                    '    type: snapd\n' +
                    '  -\n' +
                    '    default-channel: latest/stable\n' +
                    '    name: core24\n' +
                    '    type: base\n' +
                    '  -\n' +
                    '    default-channel: local\n' +
                    '    name: gadget\n' +
                    '    type: gadget\n' +
                    '  -\n' +
                    '    default-channel: latest/stable\n' +
                    '    name: snap-store\n' +
                    '    presence: required\n' +
                    '    type: app\n' +
                    'timestamp: 2026-01-01T00:00:00Z\n' +
                    'sign-key-sha3-384: stub-key-id\n' +
                    '\n' +
                    'STUBSIGNATUREBLOCK-NOT-PART-OF-HEADERS\n'
                );
            }
            // ---- serial assertion (round SER): RAW assertion text over the
            //      socket, exactly as a registered core VM serves it - the
            //      multi-line device-key is INDENTED and a signature block
            //      follows the blank line (neither may parse as headers; same
            //      contract as the model stub).
            if (p === '/v2/assertions/serial' && req.method === 'GET') {
                res.setHeader('Content-Type', 'application/x.ubuntu.assertion; bundle=y');
                return res.end(
                    'type: serial\n' +
                    'authority-id: generic\n' +
                    'brand-id: QfOqF7d2M1Pk2O0SbEKqTdB9Ry2aI0BP\n' +
                    'model: frame-uc24\n' +
                    'serial: f6d4b37a-3659-48f4-9617-6a93c831c0b0\n' +
                    'device-key:\n' +
                    '    AcbBTQRWhcGAARAA3/qB4LDr45rZf5hSQWCEVrRYCBaChAOnfstTfNDYjf/bobFDilhlsd+KmBnQ\n' +
                    '    c3te8V7PCS+XxrCPJpNkIWtd1FQkechX+1Pr7nacliK7GQYsaw3HXyvf0lzaMTTvXQomt4WUe4p+\n' +
                    'device-key-sha3-384: nGHMcwRduTnrdVN5cqd0YqoG7g6OhvYMfyBnINYVfwBrpL8_i7ukSMS5PM6CY5e7\n' +
                    'timestamp: 2026-11-13T10:59:36.526205Z\n' +
                    'sign-key-sha3-384: wrfougkz3Huq2T_KklfnufCC0HzG7bJ9wP99GV0FF-D3QH3eJtuSRlQc2JhrAoh1\n' +
                    '\n' +
                    'AcLBUgQAAQoABgUCavbtmAAAG88QAFH5GL6/5QF5JAqD96s1X3iuBNONt1ONfqfyp/agDJ3HYHbC\n' +
                    '2dooOg1bJS0DL0QbQGixHp+VIhLO9xQO2KnhUd20rYin0UWxAAGa1T7rcNXlJoOhzcCaj1L+WXZ+\n'
                );
            }
            // ---- warnings / changes ----------------------------------------
            if (p === '/v2/warnings' && req.method === 'GET') {
                // LIVE-VERIFIED shape: { message, first-seen, last-seen }
                // (the old 'warn' key was invented — round-19 class bug).
                return json(res, 200, [{
                    message: 'Option value has invalid field name \'apiVersion\'. For core26+ snaps, fields must be dash separated lowercase alphanumerics.',
                    'first-seen': '2026-10-05T16:00:44.806931498+02:00',
                    'last-seen': '2026-10-05T16:05:12.124531234+02:00',
                }]);
            }
            if (p === '/v2/changes' && req.method === 'GET') {
                const sel = url.searchParams.get('select') || 'all';
                const list = sel === 'in-progress' ? state.changes.filter((c) => c.status === 'Doing')
                    : sel === 'ready' ? state.changes.filter((c) => c.status !== 'Doing')
                    : state.changes;
                return json(res, 200, list);
            }
            // single change (status polling after a write returns { id })
            const chRe = p.match(/^\/v2\/changes\/(\d+)$/);
            if (chRe && req.method === 'GET') {
                const c = state.changes.find((x) => x.id === chRe[1]);
                if (!c) return json(res, 404, { kind: 'not-found', message: `cannot find change ${chRe[1]}` });
                // real snapd: result = the FULL Change object - { id, kind,
                // summary: "<string>", status, ready, err, spawn-time,
                // ready-time, tasks[] (each with id/kind/summary/status/log/
                // progress/spawn-time/ready-time) } (client/change.go). The
                // round T-fix19 change-detail modal renders tasks + logs, so
                // the stub must carry them (the old reduced shape lied).
                return json(res, 200, { id: c.id, kind: c.kind, summary: (c.summary && c.summary.message) || c.summary,
                    status: c.status, ready: c.status !== 'Doing', err: c.err || null,
                    'spawn-time': c['spawn-time'], 'ready-time': c['ready-time'] || null,
                    tasks: (c.tasks || []).map((t) => ({ id: t.id, kind: t.kind, summary: t.summary,
                        status: t.status, log: t.log || [], progress: t.progress || { done: 0, total: 0 },
                        'spawn-time': t['spawn-time'] || c['spawn-time'], 'ready-time': t['ready-time'] || null })) });
            }

            // ---- snaps --------------------------------------------------------
            if (p === '/v2/snaps' && req.method === 'GET') {
                return json(res, 200, SNAPS);
            }
            // round S: the MULTI-snap action path - POST /v2/snaps with an EMPTY
            // snaps:[] means a GLOBAL action: hold/unhold the AUTO-REFRESH of ALL
            // snaps, or (round S+2) 'refresh' = refresh ALL installed snaps (the
            // `snap refresh --hold` / `--unhold` / `snap refresh` REST equivalent;
            // `snap refresh --hold` / `--unhold` REST equivalent; daemon/api_snaps.go
            // snapHoldMany). A 'general' level with no named snaps is REJECTED
            // (live snapd: "holding general refreshes for all snaps is not
            // supported") - the global hold MUST be hold-level auto-refresh.
            if (p === '/v2/snaps' && req.method === 'POST') {
                if (!auth.ok) return json(res, 401, { kind: 'unauthenticated', message: 'unauthenticated access' });
                const data = JSON.parse(await body());
                state.multiOps.push({ data });
                if (data.action === 'hold' && data['hold-level'] === 'general') {
                    return json(res, 400, { kind: 'not-allowed', message: 'holding general refreshes for all snaps is not supported' });
                }
                if (!['hold', 'unhold', 'refresh'].includes(data.action)) {
                    return json(res, 400, { kind: 'not-found', message: `unsupported multi-action "${data.action}"` });
                }
                const id = String(state.changeSeq += 1);
                const change = {
                    id, kind: data.action === 'refresh' ? 'refresh-snap' : 'configure-snap',
                    summary: data.action === 'hold' ? 'Hold snap refreshes'
                        : (data.action === 'refresh' ? 'Refresh all snaps' : 'Unhold snap refreshes'),
                    status: 'Doing', 'spawn-time': new Date().toISOString(),
                };
                state.changes.push(change);
                setTimeout(() => {
                    if (data.action === 'hold') state.refreshHold = new Date(Date.now() + 100 * 365 * 24 * 3600 * 1000).toISOString(); // 'forever' -> ~100y out
                    else if (data.action === 'unhold') state.refreshHold = null;
                    // 'refresh' = a clean no-op change here (nothing is pending in the
                    // stub store) - it must NOT mutate snap revisions or the conf.
                    change.status = 'Done';
                }, 150);
                const payload = JSON.stringify({ type: 'async', 'status-code': 202, status: 'Accepted', result: null, change: id });
                return new Promise((resolve) => {
                    res.writeHead(202, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) });
                    res.end(payload); resolve();
                });
            }
            const snapRe = p.match(/^\/v2\/snaps\/([^/]+)$/);
            if (snapRe) {
                const name = decodeURIComponent(snapRe[1]);
                if (req.method === 'GET') {
                    const s = SNAPS.find((x) => x.name === name) || { name, version: '1.0', revision: 1, status: 'active', channel: 'stable', type: 'app' };
                    s.publisher = { username: 'canonical' };
                    s.description = 'stub description';
                    s.channels = { 'latest/stable': { version: s.version, revision: s.revision, size: 1024, released_at: '2026-10-01T00:00:00Z' } };
                    return json(res, 200, s);
                }
                if (req.method === 'POST') {
                    if (!auth.ok) return json(res, 401, { kind: 'unauthenticated', message: 'unauthenticated access' });
                    const data = JSON.parse(await body());
                    state.snapActions.push({ name, data });
                    const allowed = ['install', 'refresh', 'remove', 'enable', 'disable', 'hold', 'unhold', 'revert', 'switch'];
                    if (!allowed.includes(data.action)) {
                        return json(res, 400, { kind: 'not-found', message: `cannot run action "${data.action}" on snap "${name}"` });
                    }
                    // an 'install' WITH components targets only the components of
                    // an already-installed snap — allow it (round 47m, live snapd).
                    if (data.action === 'install' && !Array.isArray(data.components) && SNAPS.find((s) => s.name === name)) {
                        return json(res, 400, { kind: 'snap-already-installed', message: `snap "${name}" is already installed` });
                    }
                    // Real snapd semantics: the write returns a change id; the snap
                    // list only reflects the result once the change settles. The
                    // UI must poll /v2/changes/{id} and reload AFTER that.
                    // LIVE snapd 2.77: revert with NO previous revision is a
                    // SYNCHRONOUS 400 {type:"error", statuscode:400,
                    // result:{message:"cannot revert \\"X\\": no revision to revert to"}}
                    // - not an async change. prevRev is tracked per snap; a snap
                    // only becomes revertable after a refresh that moves its
                    // revision (the old one becomes the revert target).
                    if (data.action === 'revert') {
                        const cur = SNAPS.find((x) => x.name === name);
                        if (!cur || state.prevRev[name] === undefined || state.prevRev[name] === cur.revision) {
                            return json(res, 400, { message: `cannot revert "${name}": no revision to revert to` });
                        }
                    }
                    // round 47m: component ops — {"action":install|remove,
                    // "components":[c]} — mutate the component's installed state
                    // (revision "unset" <-> numeric) WITHOUT touching the parent
                    // snap. Same async 202 + settle pattern as snap writes.
                    if (Array.isArray(data.components) && data.components.length) {
                        const s = SNAPS.find((x) => x.name === name);
                        const comps = (s && Array.isArray(s.components)) ? s.components : [];
                        comps.forEach((c) => { if (data.components.indexOf(c.name) >= 0) {
                            if (data.action === 'install') { c.revision = String(Math.floor(Math.random() * 900 + 100)); c.installedSize = 2097152; c.installDate = new Date().toISOString(); }
                            else { delete c.installedSize; delete c.installDate; c.revision = 'unset'; }
                        } });
                    }
                    const id = String(state.changeSeq += 1);

                    // LIVE-VERIFIED shape (snapd 2.77): 'summary' is a plain
                    // STRING and the key is HYPHENATED 'spawn-time'.
                    const change = {
                        id,
                        kind: data.action + '-snap',
                        summary: `${data.action[0].toUpperCase() + data.action.slice(1)} snap "${name}"`,
                        status: 'Doing',
                        'spawn-time': new Date().toISOString(),
                    };
                    state.changes.push(change);
                    // The list mutation and the terminal state land TOGETHER (snapd
                    // applies a snap's list change atomically when the change
                    // completes) — otherwise a poll that sees "Done" could still
                    // read the pre-mutation list.
                    // a component-only remove ("components":[c]) must NOT splice the
                    // parent snap out — it only flips the component (round 47m).
                    const isCompRemove = data.action === 'remove' && Array.isArray(data.components) && data.components.length;
                    if (data.action === 'remove') {
                        // LIVE-VERIFIED (snapd 2.77): the in-flight status oscillates
                        // "Doing" <-> transient "Do" before the terminal state. The
                        // client must keep polling through "Do".
                        setTimeout(() => { if (change.status === 'Doing') change.status = 'Do'; }, 60);
                        setTimeout(() => {
                            if (!isCompRemove) {
                                const i = SNAPS.findIndex((x) => x.name === name);
                                if (i >= 0) SNAPS.splice(i, 1);
                            }
                            change.status = 'Done';
                        }, 320);
                    } else if (data.action === 'disable') {
                        // LIVE snapd 2.77 (daemon/snap.go mapLocal): a disabled snap
                        // reports status "installed" (NOT "disabled") and the REST
                        // response carries no `active` field. Keep the stub honest.
                        setTimeout(() => {
                            const s = SNAPS.find((x) => x.name === name);
                            if (s) s.status = 'installed';
                            change.status = 'Done';
                        }, 200);
                    } else if (data.action === 'enable') {
                        setTimeout(() => {
                            const s = SNAPS.find((x) => x.name === name);
                            if (s) s.status = 'active';
                            change.status = 'Done';
                        }, 200);
                    } else if (data.action === 'revert') {
                        // restore the previous revision (it stays as prevRev so a
                        // second refresh+revert cycle is possible).
                        setTimeout(() => {
                            const s = SNAPS.find((x) => x.name === name);
                            if (s) { s.status = 'active'; s.revision = state.prevRev[name]; }
                            change.status = 'Done';
                        }, 200);
                    } else {
                        // install / refresh / switch: a fresh revision lands (the old
                        // one becomes the revert target).
                        setTimeout(() => {
                            // a component-only install already flipped the component's
                            // state above and must NOT bump the parent snap's revision
                            // (live snapd: a component install keeps the parent intact).
                            if (Array.isArray(data.components) && data.components.length) {
                                change.status = 'Done';
                                return;
                            }
                            if (SNAPS.some((x) => x.name === name)) {
                                const s = SNAPS.find((x) => x.name === name);
                                state.prevRev[name] = s.revision;
                                s.revision = String(Number(s.revision || 0) + 1);
                                s.status = 'active';
                            } else {
                                SNAPS.push({ name, version: '9.9.9', revision: 1, channel: 'stable',
                                    'tracking-channel': (data.channel && data.channel.includes('/')) ? data.channel : 'latest/stable',
                                    status: 'active', type: 'app', confinement: 'strict',
                                    prevRev: 0 }); // 0 = first install: no revision to revert to
                            }
                            change.status = 'Done';
                        }, 300);
                    }
                    // REAL snapd 2.77 async envelope (verified on a live daemon):
                    //   { "type":"async", "status-code":202, "result": null, "change": "<id>" }
                    // The change id is at the ENVELOPE top level — the UI client must
                    // read `change`, not `result.id`. (A stub that returns {id} in
                    // result masked this exact bug for three rounds.)
                    const payload = JSON.stringify({ type: 'async', 'status-code': 202, status: 'Accepted', result: null, change: id });
                    return new Promise((resolve) => {
                        res.writeHead(202, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) });
                        res.end(payload);
                        resolve();
                    });
                }
            }

            // ---- snap conf (system config incl. netplan) ----------------------
            // round RCV: the `snap reboot` frontend (POST /v2/systems).
            // LIVE contract (round RCV probe of the real daemon): action
            // 'reboot' is a SYNC 200 (SyncResponse, no change id) — the device
            // reboots almost immediately after. The stub records the
            // {action, mode} body so the integration suite can assert the
            // EXACT wire format, then answers 200 {} (no settle: the daemon
            // has already scheduled the restart when it answers).
            // PATH HONESTY (device-verified): the daemon's router (gorilla/mux,
            // no StrictSlash) serves the base route '/v2/systems' and 404s the
            // trailing-slash form '/v2/systems/' (the live app bug: the CLI is
            // unaffected because its raw() path.Join cleans the slash). A request
            // for the slashed form therefore gets the daemon's generic 404
            // 'not found' envelope BEFORE any action parsing.
            if (p === '/v2/systems/') {
                return json(res, 404, { kind: 'not-found', message: 'not found' });
            }
            if (p === '/v2/systems') {
                if (req.method !== 'POST') {
                    return json(res, 405, { kind: 'method-undefined', message: `unsupported method ${req.method}` });
                }
                const data = JSON.parse(await body());
                state.systemsPosts = state.systemsPosts || [];
                state.systemsPosts.push({ action: data.action, mode: data.mode || '' });
                return json(res, 200, {});
            }

            // Per-snap config documents: GET /v2/snaps/{name}/conf[?keys=k]
            // -> { k: value } | { k: null }; PUT /v2/snaps/{name}/conf with a
            // {key: scalar|null} map. `core` additionally carries the netplan
            // external-config key. null values remove the key (snapd semantics).
            const confRe = p.match(/^\/v2\/snaps\/([^/]+)\/conf$/);
            if (confRe) {
                const name = decodeURIComponent(confRe[1]);
                // round 48f: nested-doc helpers (LIVE shape — snapd stores config
                // as nested JSON; a dotted key walks the tree).
                const confWalk = (doc, parts) => {
                    let node = doc;
                    for (const s of parts) {
                        if (node === undefined || typeof node !== 'object' || node === null) return undefined;
                        node = node[s];
                    }
                    return node;
                };
                const confSetPath = (doc, parts, val) => {
                    let node = doc;
                    for (let i = 0; i < parts.length - 1; i++) {
                        if (typeof node[parts[i]] !== 'object' || node[parts[i]] === null) node[parts[i]] = {};
                        node = node[parts[i]];
                    }
                    const leaf = parts[parts.length - 1];
                    if (val === null) delete node[leaf];
                    else node[leaf] = val;
                };
                if (req.method === 'GET') {
                    const keys = url.searchParams.get('keys');
                    if (name === 'core') {
                        if (keys === null) {
                            // full core doc = the seeded system config + the
                            // LIVE netplan (state.netplanYaml) merged in.
                            const cdoc = JSON.parse(JSON.stringify(state.conf['core'] || {}));
                            cdoc.system = cdoc.system || {};
                            cdoc.system.network = cdoc.system.network || {};
                            cdoc.system.network.netplan = state.netplan;
                            return json(res, 200, cdoc);
                        }
                        if (keys.startsWith('system.network.netplan')) {
                            return json(res, 200, { [keys]: state.netplan });
                        }
                    }
                    const doc = state.conf[name] || {};
                    if (keys === null) return json(res, 200, doc);
                    const k = decodeURIComponent(keys);
                    let val = confWalk(doc, k.split('.'));
                    // round T: EXTERNAL config semantics (snapd
                    // configcore/timezone.go): core.system.timezone is
                    // RegisterExternalConfig'd, so a GET RESOLVES THE LIVE
                    // SYSTEM VALUE (never the stored conf doc) — absent means
                    // "the system default" (UTC via the /etc/localtime
                    // readlink), NOT "option not found". A stored value only
                    // exists as the last thing snapd APPLIED (the stub models
                    // that as state.timezone, which the conf PUT below
                    // updates — exactly what the real configure handler does).
                    if (name === 'core' && k === 'system.timezone') {
                        return json(res, 200, { [k]: val == null ? state.timezone : val });
                    }
                    // LIVE (round 48f probe): a single-key GET for a MISSING key
                    // is a 400 option-not-found error, NOT {key: null}. (The old
                    // flat stub returned {key:null}; the app never does a
                    // single-key GET so this only matters for stub honesty.)
                    if (val === undefined)
                        return json(res, 400, { kind: 'option-not-found', message: `snap "${name}" has no "${k.split('.')[0]}" configuration option`, value: { SnapName: name, Key: k.split('.')[0] } });
                    return json(res, 200, { [k]: val });
                }
                if (req.method === 'PUT') {
                    if (!auth.ok) return json(res, 401, { kind: 'unauthenticated', message: 'unauthenticated access' });
                    const data = JSON.parse(await body());
                    state.confSets.push({ name, data });
                    // LIVE contract (round 48b probe): a conf PUT is an ASYNC
                    // 202 (change id at the envelope top) — the daemon runs
                    // the snap's configure hook. The doc flips atomically when
                    // the change settles (netplan: pushed to the backend).
                    const confId = String((state.confChg = (state.confChg || 400) + 1));
                    state.changes.push({ id: confId, kind: 'configure-snap', summary: 'Configure snap "' + name + '"', status: 'Doing' });
                    setTimeout(() => {
                        const st = state.changes.find((c) => c.id === confId);
                        if (st) st.status = 'Done';
                        if (name === 'core' && data['system.network.netplan']) {
                            state.netplan = JSON.parse(JSON.stringify(data['system.network.netplan']));
                        } else if (name === 'core' && data['system.timezone'] != null) {
                            // round T: the REAL configure handler stores the
                            // option AND runs "timedatectl set-timezone <zone>"
                            // on the live system — model both: the doc gains
                            // the key (like every other conf write) and the
                            // LIVE zone moves (what the GET resolves).
                            if (!state.conf[name]) state.conf[name] = {};
                            for (const [k, v] of Object.entries(data))
                                confSetPath(state.conf[name], k.split('.'), v);
                            state.timezone = String(data['system.timezone']);
                        } else {
                            // round 48f: nested write (null deletes the leaf —
                            // snapd's purgeNulls does NOT prune emptied parents,
                            // so a hollow {a:{}} ghost survives a leaf-only unset;
                            // the app's confWipeTop sends the TOP key to avoid it).
                            if (!state.conf[name]) state.conf[name] = {};
                            for (const [k, v] of Object.entries(data))
                                confSetPath(state.conf[name], k.split('.'), v);
                        }
                    }, 250);
                    const payload = JSON.stringify({ type: 'async', 'status-code': 202, status: 'Accepted', result: null, change: confId });
                    return new Promise((resolve) => {
                        res.writeHead(202, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) });
                        res.end(payload);
                        resolve();
                    });
                }
            }

            // ---- snap services (chunk 48a) --------------------------------------
            if (p === '/v2/apps' && req.method === 'GET') {
                const names = (url.searchParams.get('names') || '').split(',').filter(Boolean);
                if (names.length) {
                    // LIVE contract (snapd 2.77): a service-less name is a
                    // 404 app-not-found envelope — NOT a 200 with [].
                    const missing = names.map((n) => decodeURIComponent(n)).find((n) => !(state.services[n] || []).length);
                    if (missing) {
                        return json(res, 404, { kind: 'app-not-found', message: `snap "${missing}" has no services` });
                    }
                    const list = names.reduce((acc, n) => acc.concat(state.services[decodeURIComponent(n)] || []), []);
                    return json(res, 200, list.map((s) => {
                        const o = { snap: s.snap, name: s.name };
                        if (s.daemon) o.daemon = s.daemon;
                        if (s['daemon-scope']) o['daemon-scope'] = s['daemon-scope'];
                        if (s.active) o.active = true;
                        if (s.enabled) o.enabled = true;
                        return o;
                    }));
                }
                return json(res, 200, []);
            }
            if (p === '/v2/apps' && req.method === 'POST') {
                if (!auth.ok) return json(res, 401, { kind: 'unauthenticated', message: 'unauthenticated access' });
                const data = JSON.parse(await body());
                if (!['start', 'stop', 'restart'].includes(data.action)) {
                    return json(res, 400, { kind: 'not-found', message: `unknown action ${JSON.stringify(data.action)}` });
                }
                if (!Array.isArray(data.names) || !data.names.length) {
                    return json(res, 400, { kind: 'not-found', message: 'cannot perform operation on services without a list of services to operate on' });
                }
                const svc = data.names.map((n) => String(n).split('.')).find((parts) => parts.length === 2) || null;
                state.serviceOps.push({ action: data.action, enable: !!data.enable, disable: !!data.disable, names: data.names, svc });
                const id = String(state.serviceChg = (state.serviceChg || 90) + 1);
                state.changes.push({ id, kind: 'service-control', summary: 'Running service command', status: 'Doing' });
                setTimeout(() => {
                    const st = state.changes.find((c) => c.id === id);
                    if (st) st.status = 'Done';
                    const apply = (s) => {
                        if (data.action === 'start') { s.active = true; if (data.enable) s.enabled = true; }
                        else if (data.action === 'stop') { s.active = false; if (data.disable) s.enabled = false; }
                        else if (data.action === 'restart') { if (s.active) s.active = true; }
                    };
                    for (const n of data.names) {
                        const [sn, an] = n.split('.');
                        const list = state.services[sn] || [];
                        const targets = an ? list.filter((s) => s.name === an) : list;
                        if (!targets.length) return; // no such service (live: no services found)
                        targets.forEach(apply);
                    }
                }, 250);
                const payload = JSON.stringify({ type: 'async', 'status-code': 202, status: 'Accepted', result: null, change: id });
                return new Promise((resolve) => {
                    res.writeHead(202, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) });
                    res.end(payload);
                    resolve();
                });
            }

            // ---- find (store search) -------------------------------------------
            if (p === '/v2/find' && req.method === 'GET') {
                // Mirror the daemon (api_find.go) AND the store client (store.go)
                // HONESTLY (round LASTCH-FIX — the old version gave q rows a
                // channel map, which real snapd does NOT):
                //   name= (findOne) -> full per-snap object WITH the channel
                //       map: infoFromStoreInfo builds info.Channels from the
                //       channel-map, released-at per entry (details_v2.go).
                //   q= (store.Find) -> summary rows WITHOUT any channel map:
                //       the storeSnap struct carries only a single `channel`
                //       ("// TODO: not yet defined: channel map"; FindFields
                //       requests just 'channel'). main.js searchSnaps merges
                //       the per-row findOne map for the full-text mode.
                // The mosquitto-tools row only matches the FULL-TEXT 'broker'
                // query (its name doesn't), proving the two modes differ.
                const q = (url.searchParams.get('q') || '').toLowerCase();
                const name = (url.searchParams.get('name') || '').toLowerCase();
                const chanMaps = {
                    mosquitto: { 'latest/stable': { 'released-at': '2026-09-14T12:00:00Z' }, 'latest/edge': { 'released-at': '2026-10-21T12:00:00Z' }, '2.0/stable': { 'released-at': '2026-09-14T12:00:00Z' } },
                    'mosquitto-tools': { 'latest/stable': { 'released-at': '2026-08-02T12:00:00Z' } },
                    firefox: { 'latest/stable': { 'released-at': '2026-10-30T12:00:00Z' }, 'latest/candidate': { 'released-at': '2026-11-01T12:00:00Z' } },
                };
                const cat = [
                    { name: 'mosquitto', summary: 'MQTT broker', publisher: { username: 'mosquitto-dev' }, channel: 'stable' },
                    { name: 'mosquitto-tools', summary: 'MQTT broker admin CLI', publisher: { username: 'mosquitto-dev' }, channel: 'stable' },
                    { name: 'firefox', summary: 'Web browser', publisher: { username: 'mozilla-canonical' }, channel: 'stable' },
                ];
                if (name) return json(res, 200, cat.filter((s) => s.name === name).map((s) => Object.assign({}, s, { channels: chanMaps[s.name] || {} })));
                if (q) return json(res, 200, cat.filter((s) => (s.name + ' ' + s.summary).includes(q)));
                return json(res, 200, cat);
            }

            // ---- interfaces ------------------------------------------------------
            // LIVE-VERIFIED (snapd 2.77):
            //   GET /v2/interfaces -> { plugs, slots } — the FULL topology,
            //     unconnected endpoints included with `connections: null`
            //     (no established/undesired keys at all).
            //   POST /v2/interfaces {action, plugs:[{snap,plug}],
            //     slots:[{snap,slot}]} -> 202 ASYNC with the change id at the
            //     envelope top level (result null). The singular {plug, slot}
            //     body is a 400 on the live daemon — keep the stub honest.
            if (p === '/v2/interfaces' && req.method === 'GET') {
                const t = state.ifaces || (state.ifaces = ifcClone(IFC_TOPO));
                return json(res, 200, ifcClone(t));
            }
            if (p === '/v2/interfaces' && req.method === 'POST') {
                if (!auth.ok) return json(res, 401, { kind: 'unauthenticated', message: 'unauthenticated access' });
                const data = JSON.parse(await body());
                state.ifaceOps.push(data);
                if (data.action !== 'connect' && data.action !== 'disconnect') {
                    return json(res, 400, { kind: 'not-found', message: `unsupported action "${data.action}"` });
                }
                if (!Array.isArray(data.plugs) || !data.plugs.length || !Array.isArray(data.slots) || !data.slots.length) {
                    return json(res, 400, { kind: 'not-found', message: 'at least one plug and slot is required' });
                }
                if (data.plugs.length > 1 || data.slots.length > 1) {
                    return json(res, 501, { kind: 'not-implemented', message: 'many-to-many operations are not implemented' });
                }
                const plugRef = data.plugs[0];
                const slotRef = data.slots[0];
                const id = String(state.changeSeq += 1);
                // LIVE-VERIFIED async shape: the change id sits at the envelope
                // TOP (result null), exactly like the snap writes.
                const payload = JSON.stringify({ type: 'async', 'status-code': 202, status: 'Accepted', result: null, change: id });
                // the topology mutation and the terminal state land TOGETHER
                // (snapd applies the change atomically on completion)
                setTimeout(() => {
                    const t = state.ifaces || (state.ifaces = ifcClone(IFC_TOPO));
                    // apply the requested op to its actual endpoints (live snapd
                    // mutates whatever pair you connect/disconnect). Guard so a
                    // ref absent from the topology can never throw inside the
                    // settle timeout and strand the change in Doing.
                    const pg = t.plugs.find((x) => x.snap === plugRef.snap && x.plug === plugRef.plug);
                    const sl = t.slots.find((x) => x.snap === slotRef.snap && x.slot === slotRef.slot);
                    if (pg && sl) {
                        if (data.action === 'connect') {
                            pg.connections = [{ snap: sl.snap, slot: sl.slot }];
                            sl.connections = [{ snap: pg.snap, plug: pg.plug }];
                        } else {
                            pg.connections = null;
                            sl.connections = null;
                        }
                    }
                    const c = state.changes.find((x) => x.id === id);
                    if (c) c.status = 'Done';
                }, 250);
                state.changes.push({
                    id,
                    kind: data.action + '-snap',
                    summary: `${data.action[0].toUpperCase() + data.action.slice(1)} ${plugRef.snap}:${plugRef.plug}`,
                    status: 'Doing',
                    'spawn-time': new Date().toISOString(),
                });
                return new Promise((resolve) => {
                    res.writeHead(202, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) });
                    res.end(payload);
                    resolve();
                });
            }

            return json(res, 404, { kind: 'not-found', message: `cannot find ${req.method} ${p}` });
        })().catch((e) => json(res, 500, { kind: 'internal', message: String(e) }));
    });

    return new Promise((resolve) => {
        server.listen(socketPath, () => resolve(server));
    });
}

module.exports = { makeServer };

if (require.main === module) {
    const sock = process.argv[2] || '/tmp/stub-snapd.socket';
    const state = { requests: [], snapActions: [], confSets: [], ifaceOps: [], changeSeq: 100, logoutCount: 0, prevRev: {},
        // round USR: the Users card (snapd /v2/users). Seeded EMPTY (a fresh
        // core has no users); userOps records every create/remove for the
        // integration asserts; userSeq hands out ids.
        users: [], userOps: [], userSeq: 1,
        // round T: the stub's LIVE timezone (models the real system, which
        // snapd's external-config GET reads via getTimezoneFromSystem). The
        // app never mutates it here (the SetTime/zone writes are
        // integration-injected / VM-only) — tests set it directly.
        timezone: 'Etc/UTC',         netplan: NETPLAN_DOC, changes: [
        // seed changes: live shape (string summary, hyphenated spawn-time)
        // + FULL detail (tasks with per-task log/progress/ready-time) - the
        // round T-fix19 change-detail modal reads /v2/changes/{id} and the
        // live object carries tasks. Deliberately NOT in newest-first order
        // (the UI must sort); seed '2' is not ready yet (no ready-time).
        { id: '1', kind: 'install-snap', summary: 'Install snap "htop"', status: 'Done',
          'spawn-time': '2026-10-28T09:00:00Z', 'ready-time': '2026-10-28T09:00:42Z',
          tasks: [ { id: '11', kind: 'download-snap', summary: 'Download snap "htop"', status: 'Done',
                     'spawn-time': '2026-10-28T09:00:01Z', 'ready-time': '2026-10-28T09:00:10Z',
                     log: ['Downloading htop 3.3.0 (amd64)', 'Verifying hash'] },
                    { id: '12', kind: 'setup-snap', summary: 'Unpack and setup snap "htop"', status: 'Done',
                     'spawn-time': '2026-10-28T09:00:11Z', 'ready-time': '2026-10-28T09:00:41Z' } ] },
        { id: '2', kind: 'configure-snap', summary: 'Configure snap "core24"', status: 'Doing',
          'spawn-time': '2026-10-28T10:00:00Z',
          tasks: [ { id: '21', kind: 'configure-snap', summary: 'Configure snap "core24"', status: 'Doing',
                     progress: { done: 2, total: 8 }, 'spawn-time': '2026-10-28T10:00:05Z' } ] },
    ] };
    makeServer(sock, state).then(() => {
        console.log('stub snapd listening on ' + sock);
        setInterval(() => {
            fs.writeFileSync('/tmp/stub-snapd-state.json', JSON.stringify(state, null, 1));
        }, 500);
    });
}
