/*
 * Copyright 2026 Ubuntu Core Manager contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
'use strict';

/**
 * ============================================================================
 *  ubuntu-core-manager — main.js
 *  Main-process module for the Ubuntu Core Manager kiosk.
 *
 *  Security model:
 *   - All privileged I/O happens HERE, in the main process (Node).
 *   - snapd is reached exclusively over its Unix Domain Socket
 *     (/run/snapd.socket, exposed to this strict-confinement snap by the
 *     connected `snapd-control` interface). Network state is read with
 *     the standard tools the `network-control` interface is built around
 *     (ip, iw, resolvectl — read-only); network config is written through
 *     snapd's netplan external config. No direct /etc writes, no
 *     renderer-side network.
 *   - TWO independent auth layers (see section 4):
 *       (a) LOCAL admin gate  — the UI lock screen. A local password set on
 *           first boot (offline) and stored hashed in $SNAP_COMMON. This is
 *           what lets a physical operator get in and configure the network
 *           BEFORE any store connectivity exists.
 *       (b) STORE auth        — optional, volatile. snapd /v2/login macaroons,
 *           held in memory only, attached to socket requests when present.
 *           NOT required to enter the UI.
 *   - Every renderer payload is re-validated by rigid regex allow-lists
 *     before it can reach the socket — command/format injection from a
 *     compromised renderer is rejected at the IPC boundary.
 *
 *  Deliberately Electron-free in its core so the socket + auth logic is
 *  unit-testable headlessly (test/run-integration.js against a stub snapd).
 *  The kiosk window lifecycle initialises only when Electron is present.
 * ============================================================================
 */

const http = require('http');
const https = require('https');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');

/* ------------------------------------------------------------------ *
 * 1. Constants & input-validation allow-lists (injection prevention)
 * ------------------------------------------------------------------ */

const SNAPD_SOCKET = process.env.SNAPD_SOCKET || '/run/snapd.socket';
const SOCKET_TIMEOUT_MS = 15000;

// Local admin session: 15 minutes of inactivity locks the console.
const SESSION_TIMEOUT_MS = 15 * 60 * 1000;
const SESSION_WARN_MS = 60 * 1000;

// Snap names: lowercase alphanumerics + hyphens, optional `snap_instance`
// revision suffix (matches snapd's naming.InstanceName rules).
const RE_SNAP_NAME = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/
const RE_KEYMAP_ID = /^[a-z][a-z0-9-]*$/; // round KM: xkb layout ids (base.lst) are lowercase alnum + hyphen;
const RE_INSTANCE_SUFFIX = /^\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

// Channel = a store-issued channel: track[/risk[/branch]], e.g. "stable",
// "latest/stable", "21/stable" (versioned track), or "26/edge/fix-1234" (a short-
// lived BRANCH for testing a fix). THE STORE IS AUTHORITATIVE: channels come from
// the /v2/find `channels` map (or the UI pulldown fed by it), so we do NOT
// re-impose any vocabulary — snapd itself is the ultimate arbiter of what a real
// channel is (it 400s anything the store never had). We validate STRUCTURE ONLY
// (a shape allow-list, not a content block-list): 1-3 URL-safe store-token
// segments, <= 4095 chars (snapd's own channel length limit). That still defeats
// shell/URL injection (no ;, space, newline, empty segment, >3 segments).
// Verified against the live store: 20/20 real node channels + branch names.
const RE_CHANNEL = /^[A-Za-z0-9._+-]+(\/[A-Za-z0-9._+-]+){0,2}$/;

// IPv4 CIDR, e.g. 192.168.1.50/24
const RE_IPV4_CIDR = /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\/(3[0-2]|2\d|1\d|[1-9])$/;
// IPv6 CIDR, e.g. fd00::1/64
const RE_IPV4 = /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;


// Config keys: dotted lowercase identifiers.
const RE_CONF_KEY = /^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*$/;

// snapd store login identity (Ubuntu One email).
const RE_EMAIL = /^[^\s@<>"']{1,64}@[\w-]+(?:\.[\w-]+)+$/;

function validSnapName(name) {
    if (typeof name !== 'string' || name.length > 70) return false;
    const idx = name.lastIndexOf('.');
    const base = idx === -1 ? name : name.slice(0, idx);
    const suffix = idx === -1 ? '' : name.slice(idx);
    return RE_SNAP_NAME.test(base) && (suffix === '' || RE_INSTANCE_SUFFIX.test(suffix));
}

// Bare 'stable' stays valid: real snapd normalises it to latest/stable, and it is
// the pre-search default for manual installs.
// Pure predicate (no input mutation): a channel is a store-issued token. Anything
// outside the store-token alphabet — whitespace, newlines, semicolons, path
// separators, >3 segments — is rejected rather than normalised.
function validChannel(channel) {
    return typeof channel === 'string' && channel.length > 0 && channel.length <= 4095
        && RE_CHANNEL.test(channel);
}

/* ------------------------------------------------------------------ *
 * 2. Minimal YAML (de)serialiser — netplan document round-trip.
 * ------------------------------------------------------------------ */

function yamlNeedsQuote(s) {
    if (s === '') return true;
    if (/^[-#&*!|>%@`"'?,{}\[\] ]/.test(s)) return true;
    if (/(^|\s)(true|false|yes|no|on|off|null|~)$/i.test(s)) return true;
    if (/^[-+]?[.0-9]/.test(s) && !RE_IPV4.test(s)) return true;
    if (s !== s.trim()) return true;
    if (/[:#]|\s/.test(s)) return true;
    return false;
}

function yamlScalar(v) {
    if (v === null || v === undefined) return 'null';
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    if (typeof v === 'number') return String(v);
    const s = String(v);
    if (!yamlNeedsQuote(s)) return s;
    return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
}

function yamlIsMap(v) {
    return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** Serialise a JS value into a netplan-compatible YAML document. */
function toYaml(value, indent = 0) {
    const pad = '  '.repeat(indent);
    if (value === null || value === undefined) return pad + 'null\n';
    if (!yamlIsMap(value) && !Array.isArray(value)) return pad + yamlScalar(value) + '\n';

    if (Array.isArray(value)) {
        if (value.length === 0) return pad + '[]\n';
        let out = '';
        for (const item of value) {
            if (yamlIsMap(item)) {
                const body = toYaml(item, indent + 1).replace(/^  /, '');
                out += pad + '- ' + body;
            } else if (Array.isArray(item)) {
                out += pad + '-\n' + toYaml(item, indent + 1);
            } else {
                out += pad + '- ' + yamlScalar(item) + '\n';
            }
        }
        return out;
    }

    const keys = Object.keys(value);
    if (keys.length === 0) return pad + '{}\n';
    let out = '';
    for (const k of keys) {
        const v = value[k];
        const key = yamlNeedsQuote(k) ? yamlScalar(k) : k;
        if (v === null || v === undefined) out += `${pad}${key}: null\n`;
        else if (yamlIsMap(v)) out += `${pad}${key}:\n${toYaml(v, indent + 1)}`;
        else if (Array.isArray(v)) out += `${pad}${key}:\n${toYaml(v, indent + 1)}`;
        else out += `${pad}${key}: ${yamlScalar(v)}\n`;
    }
    return out;
}

function parseYamlScalar(tok) {
    const t = tok.trim();
    if (t === '' || t === 'null' || t === '~') return null;
    if (t === 'true') return true;
    if (t === 'false') return false;
    if (t.startsWith('"') && t.endsWith('"') && t.length > 1) {
        try { return JSON.parse(t); } catch { return t.slice(1, -1); }
    }
    if (t.startsWith("'") && t.endsWith("'") && t.length > 1) return t.slice(1, -1);
    if (/^-?\d+$/.test(t)) return parseInt(t, 10);
    if (/^-?\d+\.\d+$/.test(t)) return parseFloat(t);
    return t;
}

function parseFlowList(s) {
    const inner = s.trim().replace(/^\[/, '').replace(/\]$/, '').trim();
    if (inner === '') return [];
    return inner.split(',').map((x) => parseYamlScalar(x));
}

/** Parse the strict YAML subset that netplan documents use (fail closed). */
function fromYaml(doc) {
    const lines = String(doc)
        .split(/\r?\n/)
        .filter((l) => l.trim() !== '' && !/^\s*#/.test(l));

    let pos = 0;
    const ind = (l) => l.length - l.trimStart().length;

    function parseBlock(level) {
        if (pos >= lines.length) return null;
        const first = lines[pos];
        if (ind(first) < level) return null;
        const t = first.trim();
        if (t === '-' || t.startsWith('- ')) return parseSeq(ind(first));
        if (t.includes(':')) return parseMap(ind(first));
        return parseYamlScalar(t);
    }

    function parseSeq(level) {
        const arr = [];
        while (pos < lines.length) {
            const l = lines[pos];
            if (ind(l) !== level || !l.trim().startsWith('-')) break;
            const rest = l.trim().slice(1).trim();
            pos += 1;
            if (rest === '') {
                arr.push(parseBlock(level + 1));
            } else if (rest.includes(':')) {
                const obj = {};
                const ci = rest.indexOf(':');
                const k = rest.slice(0, ci).trim();
                const v = rest.slice(ci + 1).trim();
                obj[k] = v === '' ? null : (v.startsWith('[') ? parseFlowList(v) : parseYamlScalar(v));
                while (pos < lines.length && ind(lines[pos]) === level + 2
                    && !lines[pos].trim().startsWith('-')) {
                    Object.assign(obj, parseMap(level + 2));
                }
                arr.push(obj);
            } else {
                arr.push(parseYamlScalar(rest));
            }
        }
        return arr;
    }

    function parseMap(level) {
        const obj = {};
        while (pos < lines.length) {
            const l = lines[pos];
            if (ind(l) !== level || l.trim().startsWith('-')) break;
            const m = l.trim().match(/^([^:]+):\s*(.*)$/);
            if (!m) throw new Error('unparsable YAML line: ' + l);
            const key = m[1].trim().replace(/^["']|["']$/g, '');
            const val = m[2].trim();
            pos += 1;
            if (val === '') {
                if (pos < lines.length && ind(lines[pos]) > level) obj[key] = parseBlock(ind(lines[pos]));
                else obj[key] = null;
            } else if (val.startsWith('[')) {
                obj[key] = parseFlowList(val);
            } else {
                obj[key] = parseYamlScalar(val);
            }
        }
        return obj;
    }

    const result = parseBlock(0);
    if (pos < lines.length) throw new Error('trailing unparsed YAML content');
    return result === undefined ? null : result;
}

/* ------------------------------------------------------------------ *
 * 3. Snapd REST client over the Unix Domain Socket
 * ------------------------------------------------------------------ */

function snapdError(status, kind, message, value) {
    const e = new Error(message || `snapd error ${status}`);
    e.name = 'SnapdError';
    e.status = status;
    e.kind = kind || 'unknown';
    e.value = value;
    return e;
}

/**
 * Issue a request to snapd over the UDS; resolves with the decoded
 * `result` field. `auth` = { macaroon, discharges } | null (store-only).
 */
function snapdRequest(method, apiPath, { body = null, auth = null, timeout = SOCKET_TIMEOUT_MS } = {}) {
    return new Promise((resolve, reject) => {
        if (!['GET', 'POST', 'PUT', 'DELETE'].includes(method)) {
            return reject(new Error('method not allowed by snapd client: ' + method));
        }

        const headers = {
            Accept: 'application/json',
            'User-Agent': 'ubuntu-core-manager/1.0 (electron-kiosk)',
        };
        if (body !== null) {
            const raw = typeof body === 'string' ? body : JSON.stringify(body);
            headers['Content-Type'] = typeof body === 'string' ? 'text/plain' : 'application/json';
            headers['Content-Length'] = Buffer.byteLength(raw);
        }
        if (auth && auth.macaroon) {
            // Exact format snapd's server parser accepts (daemon/api.go
            // userFromRequest, strutil.CommaSeparatedList):
            //   Authorization: Macaroon root="<mac>", discharge="<d1>", ...
            let mac = `Macaroon root="${auth.macaroon}"`;
            for (const d of auth.discharges || []) mac += `, discharge="${d}"`;
            headers.Authorization = mac;
        }

        const req = http.request({
            socketPath: SNAPD_SOCKET,
            method,
            path: apiPath,
            headers,
            agent: false,
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let data = null;
                if (text) {
                    try { data = JSON.parse(text); } catch { data = { raw: text }; }
                }
                const st = res.statusCode || 0;
                if (st >= 200 && st < 300) {
                    // snapd's ASYNC ops (install/remove/etc.) respond
                    //   { type:"async", result: null, change: "<id>" }
                    // — the change id lives at the ENVELOPE top level, not in
                    // result. Surface it as { id } so waitChangeSettled() can
                    // poll /v2/changes/{id}. (Verified against live snapd 2.77.)
                    if (data && data.type === 'async') {
                        resolve(data.change ? { id: String(data.change) } : {});
                    } else if (data && data.result !== undefined) {
                        resolve(data.result);
                    } else {
                        resolve(data === null ? {} : data);
                    }
                } else {
                    const r = data && data.result ? data.result : {};
                    reject(snapdError(st, r.kind, r.message || `HTTP ${st}`, r.value));
                }
            });
        });

        req.setTimeout(timeout, () => req.destroy(new Error('snapd socket timeout after ' + timeout + 'ms')));
        req.on('error', (err) => {
            if (err.code === 'ENOENT' || err.code === 'ECONNREFUSED') {
                const e = new Error(`snapd socket ${SNAPD_SOCKET} unreachable — is the snapd-control interface connected?`);
                e.code = err.code;
                return reject(e);
            }
            reject(err);
        });
        if (body !== null) req.write(typeof body === 'string' ? body : JSON.stringify(body));
        req.end();
    });
}

/* ------------------------------------------------------------------ *
 * 4. Session state — TWO independent auth layers (see file header).
 * ------------------------------------------------------------------ */

const session = {
    // (a) LOCAL admin gate (the UI lock screen)
    localAuthenticated: false,
    localInitialized: false,   // a local password has been set at least once
    localExpiresAt: 0,
    localWarned: false,
    // (b) STORE auth (optional, volatile — never persisted)
    storeAuthenticated: false,
    storeUsername: null,
    storeMacaroon: null,       // volatile, main-process only
    storeDischarges: [],       // volatile, main-process only
};

/* ---- local admin credential (offline; the UI gate) -------------------- *
 * Stored hashed (scrypt) with a per-install random salt in
 * $SNAP_COMMON/admin.cred (mode 0600). Verification never touches the
 * network. Only status booleans cross IPC — never the password or hash. */

function stateDir() {
    return process.env.SNAP_COMMON || process.env.UCM_STATE_DIR
        || path.join(os.tmpdir(), 'ubuntu-core-manager');
}
function adminFile() {
    return path.join(stateDir(), 'admin.cred');
}

/* ------------------------------------------------------------------ *
 * TLS material for the remote frontend (UCM_REMOTE=1) — a LOCAL CA +
 * a device LEAF cert, generated with the bundled openssl on first boot
 * and persisted in $SNAP_COMMON/ucm-tls/ so they survive restarts and
 * snap upgrades.
 *
 * WHY: the remote frontend serves the admin console (and the password
 * gate) over the LAN. Plain HTTP leaks the password + the whole session
 * to any LAN sniffer. A self-signed LEAF cert alone is useless in a
 * browser (the interstitial has no easy "proceed" any more — the Pi-hole
 * lesson), so the model is a TRUSTED CHAIN: a local CA the user installs
 * into their trust store ONCE, and a device leaf signed by it. After the
 * one-time CA import, the browser shows a real padlock — no interstitial.
 *
 * The CA is device-local and self-signed: trusting it is a per-device,
 * per-browser action (see the /trust page for the per-browser steps).
 * This is a deliberate home-lab trade-off, documented at /trust.
 *
 * openssl is bundled (snapcraft stage-packages) deliberately: cert
 * generation is the crypto plumbing where the battle-tested tool beats
 * hand-rolled X.509 DER building, and leaf re-issuance/rotation is a
 * real future need (leaf certs expire; the CA stays).
 *
 * Files (all under $SNAP_COMMON/ucm-tls/, mode 0600 for the keys):
 *   ca.key / ca.pem        — the local CA (long-lived, 100y)
 *   leaf.key / leaf.pem    — the device leaf (SAN = hostname + LAN IPs,
 *                            10y; re-issue without touching the CA)
 * The leaf's SAN is computed at generation time from os.hostname() + the
 * machine's LAN IPs; if the device's IP changes later, re-run generation
 * (the /trust page explains). For the prototype this is fine.
 * ------------------------------------------------------------------ */

const TLS_DIR_NAME = 'ucm-tls';
const TLS_CA_DAYS = 36500;   // ~100 years — the CA outlives everything
const TLS_LEAF_DAYS = 3650;  // 10 years — re-issue well before this

function tlsDir() {
    return path.join(stateDir(), TLS_DIR_NAME);
}
function tlsPaths() {
    const d = tlsDir();
    return {
        dir: d,
        caKey: path.join(d, 'ca.key'),
        caPem: path.join(d, 'ca.pem'),
        leafKey: path.join(d, 'leaf.key'),
        leafPem: path.join(d, 'leaf.pem'),
    };
}

// True when a usable CA + leaf pair already exists on disk.
function tlsMaterialExists() {
    const p = tlsPaths();
    try {
        return fs.statSync(p.caKey).isFile() && fs.statSync(p.caPem).isFile()
            && fs.statSync(p.leafKey).isFile() && fs.statSync(p.leafPem).isFile();
    } catch { return false; }
}

// True when the leaf cert's SAN has drifted from what the current hostname +
// interface IPs would produce. Used by ensureTlsMaterial() to self-heal when
// the device hostname changes or the LAN IP changes (DHCP lease renewal, etc).
// Reads the existing leaf, extracts its SAN, compares to tlsSanEntries().
// Returns true if regeneration is needed, false if the SAN is still correct.
function tlsLeafNeedsRegeneration() {
    const p = tlsPaths();
    try {
        // Read the current leaf cert and extract its SAN
        const leafPem = fs.readFileSync(p.leafPem, 'utf8');
        const cert = new (require('crypto').X509Certificate)(leafPem);
        const sanStr = cert.subjectAltName || '';
        
        // Parse the SAN string into {dns, hosts} sets.
        // X509Certificate.subjectAltName formats IPs as 'IP Address:x.x.x.x' (with
        // spaces + 'Address' prefix), but we generate with 'IP:x.x.x.x'. Handle both.
        const currentDns = new Set();
        const currentHosts = new Set();
        for (const part of sanStr.split(',')) {
            const trimmed = part.trim();
            if (trimmed.startsWith('DNS:')) {
                currentDns.add(trimmed.slice(4).toLowerCase());
            } else if (trimmed.startsWith('IP Address:')) {
                currentHosts.add(trimmed.slice(11));
            } else if (trimmed.startsWith('IP:')) {
                currentHosts.add(trimmed.slice(3));
            }
        }
        
        // Compute what the SAN SHOULD be right now
        const ips = [];
        const ifaces = os.networkInterfaces();
        for (const name of Object.keys(ifaces)) {
            for (const a of (ifaces[name] || [])) {
                if (a && !a.internal) ips.push(a.address);
            }
        }
        const expected = tlsSanEntries(os.hostname(), ips);
        const expectedDns = new Set(expected.dns.map((d) => d.toLowerCase()));
        const expectedHosts = new Set(expected.hosts);
        
        // Normalize IPv6 addresses for comparison (lowercase + expand to full form).
        // X509Certificate formats IPs as 'IP Address:x.x.x.x' with uppercase hex +
        // full form (0:0:0:0:0:0:0:1), but os.networkInterfaces() returns lowercase
        // + compressed form (::1). Normalize both to a canonical form before comparing.
        const normalizeIp = (addr) => {
            if (!addr.includes(':')) return addr; // IPv4: as-is
            addr = addr.toLowerCase();
            if (addr.includes('::')) {
                // Expand '::' compression
                const [left, right] = addr.split('::');
                const leftGroups = left ? left.split(':') : [];
                const rightGroups = right ? right.split(':') : [];
                const missing = 8 - leftGroups.length - rightGroups.length;
                const middle = Array(missing).fill('0');
                const groups = [...leftGroups, ...middle, ...rightGroups];
                return groups.map((g) => g.padStart(4, '0')).join(':');
            }
            // Already full form: just ensure 4 chars per group
            return addr.split(':').map((g) => g.padStart(4, '0')).join(':');
        };
        const normalizedCurrentHosts = new Set([...currentHosts].map(normalizeIp));
        const normalizedExpectedHosts = new Set([...expectedHosts].map(normalizeIp));
        
        // Compare: if either set differs, regeneration is needed
        if (currentDns.size !== expectedDns.size) return true;
        if (normalizedCurrentHosts.size !== normalizedExpectedHosts.size) return true;
        for (const d of expectedDns) {
            if (!currentDns.has(d)) return true;
        }
        for (const h of normalizedExpectedHosts) {
            if (!normalizedCurrentHosts.has(h)) return true;
        }
        return false;
    } catch (e) {
        // Parse error or missing file: assume regeneration is needed
        console.error('UCM TLS: could not read leaf SAN for drift check:', e.message);
        return true;
    }
}

// The SAN list for the leaf: the device hostname (+ .local for mDNS) and
// every non-internal IPv4/IPv6 address the machine currently has. Pure
// enough to unit-test (the IP enumeration is injected).
function tlsSanEntries(hostname, ips) {
    const dns = new Set();
    const hosts = new Set();
    const clean = String(hostname || '').trim().toLowerCase();
    if (clean) { dns.add(clean); dns.add(clean + '.local'); }
    for (const ip of (ips || [])) {
        const s = String(ip || '').trim();
        if (!s) continue;
        // skip the loopback + link-local + IPv6 fe80:: (not useful in a SAN
        // for LAN access; 127.0.0.1 IS included explicitly below for local
        // testing). IPv6 literals go in as IP addresses (type 7), DNS names
        // (type 2) never carry a colon.
        if (/^fe80/i.test(s)) continue;
        hosts.add(s);
    }
    hosts.add('127.0.0.1');
    hosts.add('::1');
    return { dns: [...dns], hosts: [...hosts] };
}

// Build the openssl SAN config VALUE for a {dns, hosts} pair, in the
// 'DNS:name, DNS:name, IP:addr, IP:addr' comma form that
// `openssl x509 -extfile` accepts (the indexed 'DNS.N = ...' multi-line
// form is rejected with 'invalid empty name'). Pure.
function tlsSanConfig(san) {
    const parts = [];
    for (const d of san.dns) parts.push('DNS:' + d);
    for (const h of san.hosts) parts.push('IP:' + h);
    return parts.join(', ');
}

// Generate (or regenerate) the CA + leaf with the bundled openssl. Runs
// `openssl` via child_process (the snap stages it). Returns the paths, or
// throws with the openssl stderr on failure. Idempotent: only called when
// the material is missing/incomplete.
function generateTlsMaterial(hostname, ips) {
    const { execFileSync } = require('child_process');
    const p = tlsPaths();
    fs.mkdirSync(p.dir, { recursive: true });
    try { fs.chmodSync(p.dir, 0o700); } catch { /* best effort */ }

    const san = tlsSanEntries(hostname, ips);
    const sanCfg = tlsSanConfig(san);

    // 1. CA key + self-signed CA cert (basicConstraints CA:TRUE, keyCertSign)
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:4096', '-nodes',
        '-keyout', p.caKey, '-out', p.caPem,
        '-days', String(TLS_CA_DAYS),
        '-subj', '/CN=Ubuntu Core Manager Local CA/O=Ubuntu Core Manager',
        '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign'],
        { stdio: ['ignore', 'ignore', 'pipe'] });

    // 2. Leaf key + CSR, signed by the CA, with the SAN + serverAuth EKU.
    //    A leaf cert config file drives the extensions (openssl req -addext
    //    cannot express subjectAltName with multiple types cleanly).
    const csrPem = path.join(p.dir, 'leaf.csr');
    const extCfg = path.join(p.dir, 'leaf-ext.cnf');
    fs.writeFileSync(extCfg,
        '[v3_req]\n' +
        'subjectAltName = ' + sanCfg + '\n' +
        'basicConstraints = CA:FALSE\n' +
        'keyUsage = critical, digitalSignature, keyEncipherment\n' +
        'extendedKeyUsage = serverAuth\n', { mode: 0o600 });
    execFileSync('openssl', ['req', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', p.leafKey, '-out', csrPem,
        '-subj', '/CN=' + (san.dns[0] || 'ucm') + '/O=Ubuntu Core Manager'],
        { stdio: ['ignore', 'ignore', 'pipe'] });
    execFileSync('openssl', ['x509', '-req', '-in', csrPem,
        '-CA', p.caPem, '-CAkey', p.caKey, '-CAcreateserial',
        '-out', p.leafPem, '-days', String(TLS_LEAF_DAYS),
        '-extfile', extCfg, '-extensions', 'v3_req'],
        { stdio: ['ignore', 'ignore', 'pipe'] });

    // tidy the CSR + ext config (the CA serial stays — openssl bookkeeping)
    try { fs.unlinkSync(csrPem); } catch { /* noop */ }
    try { fs.unlinkSync(extCfg); } catch { /* noop */ }

    // 0600 the private keys
    for (const f of [p.caKey, p.leafKey]) {
        try { fs.chmodSync(f, 0o600); } catch { /* best effort */ }
    }
    return p;
}

// The /trust page: per-browser instructions for installing the local CA so
// the device leaf shows a real padlock (no interstitial). Self-contained
// (inline CSS, Vanilla-ish palette), no external assets. Served over the
// same origin as the frontend.
// The /trust page: per-browser instructions for installing the local CA so
// the device leaf shows a real padlock (no interstitial). Served TWO ways:
//   - over plain HTTP on the onboarding port (PORT+1) — the DEFAULT landing,
//     so the user never hits the browser's cert interstitial before trusting;
//   - over the https console itself (/trust) — for re-reading the instructions.
// It themes itself to match the device appearance pref (dark by default, the
// app's default) so it does not jar against the console. Self-contained
// (inline CSS), no external assets.
function trustPageHtml(dark, consoleUrl) {
    // consoleUrl: where the "Open the secure console" button points. The
    // onboarding (plain-HTTP) server passes the ABSOLUTE https URL of the
    // console (a relative /ui/index.html there would hit the onboarding
    // server, which serves no console). The https /trust route passes the
    // relative '/ui/index.html' (same origin).
    const goHref = (typeof consoleUrl === 'string' && consoleUrl !== '') ? consoleUrl : '/ui/index.html';
    const t = dark ? {
        bg: '#202020', card: '#262626', border: '#333', text: '#f2f2f2',
        muted: '#a8a8a8', code: '#2f2f2f', link: '#69c',
    } : {
        bg: '#f7f7f7', card: '#fff', border: '#e3e3e3', text: '#111',
        muted: '#666', code: '#f2f2f2', link: '#06c',
    };
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ubuntu Core Manager — trust this device</title>
<style>
  :root { color-scheme: ${dark ? 'dark' : 'light'}; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: Ubuntu, 'Segoe UI', sans-serif; color: ${t.text};
         background:${t.bg}; line-height:1.5; }
  .wrap { max-width: 46rem; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
  .brand { display:flex; align-items:center; gap:.75rem; margin-bottom:1.5rem; }
  .brand .dot { width:2.25rem; height:2.25rem; border-radius:50%; background:#e95420;
    display:flex; align-items:center; justify-content:center; }
  .brand .dot svg { width:1.4rem; height:1.4rem; }
  h1 { font-size:1.4rem; font-weight:400; margin:0; }
  .lead { color:${t.muted}; margin:.25rem 0 1.5rem; }
  .card { background:${t.card}; border:1px solid ${t.border}; border-radius:.5rem;
          padding:1.25rem 1.5rem; margin-bottom:1rem; }
  .card h2 { font-size:1.05rem; font-weight:500; margin:0 0 .5rem; }
  .card p { margin:.35rem 0; }
  code { font-family: 'Ubuntu Mono', monospace; background:${t.code};
          padding:.1rem .35rem; border-radius:.25rem; font-size:.9em; }
  a { color: ${t.link}; }
  a.dl { display:inline-block; margin:.5rem 0; text-decoration:none;
          background:#e95420; color:#fff; padding:.5rem 1rem; border-radius:.25rem; }
  a.dl:hover { background:#c7431a; }
  a.go { display:inline-block; margin:.75rem 0 0; text-decoration:none;
          background:#e95420; color:#fff; padding:.6rem 1.2rem; border-radius:.25rem; }
  a.go:hover { background:#c7431a; }
  ol { margin:.5rem 0; padding-left:1.25rem; }
  ol li { margin:.4rem 0; }
  .note { font-size:.85rem; color:${t.muted}; border-left:3px solid #e95420;
          padding-left:.75rem; margin-top:1rem; }
  .step { font-weight:500; }
  .hint { font-size:.85rem; color:${t.muted}; margin:.25rem 0 1rem; }
  .alt { font-size:.85rem; color:${t.muted}; }
  button.copy {
    font-family: 'Ubuntu Mono', monospace; font-size:.85em;
    background:${t.code}; color:${t.text}; border:1px solid ${t.border};
    border-radius:.25rem; padding:.15rem .5rem; cursor:pointer;
  }
  button.copy:hover { border-color:#e95420; }
  .copied { font-size:.8em; color:#62a36c; margin-left:.4rem; }
</style>
</head>
<body>
<div class="wrap">
  <div class="brand"><div class="dot"><svg viewBox="0 0 256 256" xmlns="http://www.w3.org/2000/svg"><g transform="translate(128,128)"><line x1="0" y1="-36" x2="0" y2="-72" stroke="#fff" stroke-width="14" stroke-linecap="round"/><line x1="0" y1="36" x2="0" y2="72" stroke="#fff" stroke-width="14" stroke-linecap="round"/><line x1="-36" y1="0" x2="-72" y2="0" stroke="#fff" stroke-width="14" stroke-linecap="round"/><line x1="36" y1="0" x2="72" y2="0" stroke="#fff" stroke-width="14" stroke-linecap="round"/><circle cx="0" cy="-72" r="18" fill="#fff"/><circle cx="0" cy="72" r="18" fill="#fff"/><circle cx="-72" cy="0" r="18" fill="#fff"/><circle cx="72" cy="0" r="18" fill="#fff"/><circle r="36" fill="#fff"/></g></svg></div><h1>Ubuntu Core Manager</h1></div>
  <p class="lead">This device serves its management console over an encrypted
  connection signed by a <strong>local certificate authority</strong>. To remove
  the browser warning, trust that local CA <strong>once</strong> on this
  computer. After that, this device always shows a padlock.</p>

  <div class="card">
    <h2><span class="step">1.</span> Download the local CA certificate</h2>
    <p>It is a <em>public</em> certificate — safe to download and install. The
    private key never leaves the device.</p>
    <a class="dl" href="/ca.crt">Download ucm-ca.crt</a>
  </div>

  <div class="card">
    <h2><span class="step">2.</span> Trust it in your browser</h2>

    <p class="hint">Browsers block web pages from opening their own
    settings pages (<code>about:</code> / <code>chrome://</code>) for security
    — so these addresses are <strong>click-to-copy</strong>: click the chip,
    then paste it into a new browser tab's address bar and press Enter.</p>

    <p><strong>Firefox</strong> (keeps its own certificate store):</p>
    <ol>
      <li>Copy and open:
          <button type="button" class="copy" data-copy="about:preferences#connectionSecurity">about:preferences#connectionSecurity</button>
          <span class="copied" hidden>Copied!</span>
          <br><span class="alt">or: menu → Settings → <em>Privacy &amp; Security</em>,
          scroll to the very bottom → <em>Certificates &amp; Data Selection</em> →
          <strong>Certificates…</strong> → <strong>View Certificates…</strong></span></li>
      <li>Tab <strong>Authorities</strong> → <strong>Import…</strong></li>
      <li>Pick <code>ucm-ca.crt</code>, tick
          <em>"Trust this CA to identify websites"</em>, OK.</li>
    </ol>
    <p><strong>Chromium / Chrome</strong> (the snap and desktop builds keep
    their OWN store too — the system-wide install below is NOT picked up by
    the snap):</p>
    <ol>
      <li>Copy and open:
          <button type="button" class="copy" data-copy="chrome://certificate-manager/localcerts/usercerts">chrome://certificate-manager/localcerts/usercerts</button>
          <span class="copied" hidden>Copied!</span>
          <br><span class="alt">or: Settings → Privacy and security → Security →
          Manage certificates → <strong>Authorities</strong> tab →
          <strong>Import</strong>.</span></li>
      <li>Pick <code>ucm-ca.crt</code>, tick
          <em>"Trust this CA to identify websites"</em>, OK.</li>
      <li>Switch back to this tab — the secure console loads with the padlock
          (a browser restart is only needed if the change does not take
          effect immediately).</li>
    </ol>
    <p><strong>System-wide (covers Chromium/Edge on Linux when they use the OS
    store):</strong> install the cert into the system store
    (e.g. <code>/usr/local/share/ca-certificates/ucm-ca.crt</code> +
    <code>sudo update-ca-certificates</code>), then restart the browser.
    Firefox on Linux can also be pointed at the OS store: set
    <code>security.enterprise_roots.enabled</code> to <code>true</code> in
    <code>about:config</code>.</p>
  </div>

  <div class="card">
    <h2><span class="step">3.</span> Open the secure console</h2>
    <p>Once the CA is trusted, open the encrypted console — the address bar
    should show a padlock and the connection is encrypted end to end.</p>
    <a class="go" href="${goHref}">Open the secure console →</a>
  </div>

  <p class="note">This CA is local to <em>this device</em> and self-signed.
  Trusting it means your browser will accept any certificate this device's CA
  signs — a deliberate home-lab trade-off so the admin password and session are
  encrypted on your LAN without a public domain. If you do not trust this
  device, do not install the CA; the console still works, but unencrypted.</p>
</div>
<script>
// Click-to-copy for the browser-settings addresses. Browsers BLOCK web
// pages from navigating to about:/chrome: privileged URLs (privilege-
// escalation protection), so a real link can never open them — the user
// copies the address and pastes it into a new tab's address bar instead.
// navigator.clipboard needs a secure context; the onboarding page is plain
// HTTP, so fall back to the legacy execCommand('copy') path.
(function () {
    function copyText(text, btn) {
        var done = function () {
            var msg = btn.parentNode.querySelector('.copied');
            if (msg) { msg.hidden = false; setTimeout(function () { msg.hidden = true; }, 1500); }
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(done, function () { legacy(text, done); });
        } else { legacy(text, done); }
    }
    function legacy(text, done) {
        try {
            var ta = document.createElement('textarea');
            ta.value = text;
            ta.setAttribute('readonly', '');
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            document.body.removeChild(ta);
            done();
        } catch (e) { /* clipboard unavailable — the user can select manually */ }
    }
    document.addEventListener('click', function (e) {
        var btn = e.target.closest ? e.target.closest('button.copy') : null;
        if (btn) copyText(btn.getAttribute('data-copy'), btn);
    });
})();
</script>
</body>
</html>`;
}

// Ensure the TLS material exists; generate it if missing. Returns the paths
// (or null when generation is not possible — e.g. openssl missing in a dev
// container — in which case the caller falls back to plain HTTP). Never
// throws: a TLS failure must not take the whole remote frontend down.
function ensureTlsMaterial() {
    if (tlsMaterialExists()) {
        // Self-heal: if the leaf's SAN has drifted (hostname changed, IP changed),
        // regenerate the leaf only (CA untouched — no re-trust needed).
        if (tlsLeafNeedsRegeneration()) {
            console.log('UCM TLS: leaf SAN drifted from current hostname/IPs — regenerating leaf');
            const ips = [];
            const ifaces = os.networkInterfaces();
            for (const name of Object.keys(ifaces)) {
                for (const a of (ifaces[name] || [])) {
                    if (a && !a.internal) ips.push(a.address);
                }
            }
            // Regenerate leaf only (CA stays — read the existing CA key/cert)
            const { execFileSync } = require('child_process');
            const p = tlsPaths();
            const san = tlsSanEntries(os.hostname(), ips);
            const sanCfg = tlsSanConfig(san);
            
            // Leaf key + CSR, signed by the EXISTING CA
            const csrPem = path.join(p.dir, 'leaf.csr');
            const extCfg = path.join(p.dir, 'leaf-ext.cnf');
            fs.writeFileSync(extCfg,
                '[v3_req]\n' +
                'subjectAltName = ' + sanCfg + '\n' +
                'basicConstraints = CA:FALSE\n' +
                'keyUsage = critical, digitalSignature, keyEncipherment\n' +
                'extendedKeyUsage = serverAuth\n', { mode: 0o600 });
            execFileSync('openssl', ['req', '-newkey', 'rsa:2048', '-nodes',
                '-keyout', p.leafKey, '-out', csrPem,
                '-subj', '/CN=' + (san.dns[0] || 'ucm') + '/O=Ubuntu Core Manager'],
                { stdio: ['ignore', 'ignore', 'pipe'] });
            execFileSync('openssl', ['x509', '-req', '-in', csrPem,
                '-CA', p.caPem, '-CAkey', p.caKey, '-CAcreateserial',
                '-out', p.leafPem, '-days', String(TLS_LEAF_DAYS),
                '-extfile', extCfg, '-extensions', 'v3_req'],
                { stdio: ['ignore', 'ignore', 'pipe'] });
            
            // tidy the CSR + ext config
            try { fs.unlinkSync(csrPem); } catch { /* noop */ }
            try { fs.unlinkSync(extCfg); } catch { /* noop */ }
            
            // 0600 the private key
            try { fs.chmodSync(p.leafKey, 0o600); } catch { /* best effort */ }
            
            console.log('UCM TLS: leaf regenerated (CA untouched — no re-trust needed)');
        }
        return tlsPaths();
    }
    const ips = [];
    const ifaces = os.networkInterfaces();
    for (const name of Object.keys(ifaces)) {
        for (const a of (ifaces[name] || [])) {
            if (a && !a.internal) ips.push(a.address);
        }
    }
    // TLS is MANDATORY for the remote frontend — no plain-HTTP fallback.
    // If generation fails, the remote frontend refuses to start (the error
    // propagates up through initRemote and crashes the process with a clear
    // message). The kiosk mode is unaffected (it doesn't use TLS material).
    return generateTlsMaterial(os.hostname(), ips);
}
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };
function hashPassword(password, salt) {
    return crypto.scryptSync(String(password), salt, SCRYPT.keylen, SCRYPT).toString('base64');
}

function readCred() {
    try {
        const cred = JSON.parse(fs.readFileSync(adminFile(), 'utf8'));
        return (cred && cred.algo === 'scrypt' && cred.salt && cred.hash) ? cred : null;
    } catch { return null; }
}

/** Detect whether a local password has been set (idempotent). */
function detectInitialized() {
    session.localInitialized = readCred() !== null;
    return session.localInitialized;
}

function statusPayload() {
    return {
        // local gate
        initialized: session.localInitialized,
        authenticated: session.localAuthenticated,
        expiresAt: session.localAuthenticated ? session.localExpiresAt : null,
        // round 66: the CONFIGURABLE lock timeout (null = "off" — no auto-lock,
        // the UI chip then shows "active" instead of a countdown).
        timeoutMs: lockTimeoutMs(lockTimeoutPref),
        // round A: the appearance pref ('light' | 'dark') — the renderer maps
        // 'dark' to the vanilla <html>.is-dark class (live theme switch).
        appearance: appearancePref,
        // round I: the local pages list (embedded localhost web UIs) — the
        // renderer renders the sidebar entries + the <webview> views.
        localPages: localPages.map((e) => ({ name: e.name, url: e.url })),
        // store (optional)
        storeAuthenticated: session.storeAuthenticated,
        storeUsername: session.storeAuthenticated ? session.storeUsername : null,
    };
}

// ---- LXD client certificate (for mTLS through the per-app proxy) --------
// LXD's API requires mTLS: the client must present a certificate that's in
// the server's trust store. The per-app proxy connects to LXD over TCP but
// cannot present a client cert by default. This function generates a dedicated
// client certificate (RSA 4096, clientAuth EKU) that the proxy presents on
// every upstream request to LXD. The user trusts it ONCE via:
//   sudo lxc config trust add-certificate /var/snap/ubuntu-core-manager/common/ucm-tls/lxd-client.crt
// After that, the proxy authenticates seamlessly.
// Returns the { key, cert } paths, or null if generation failed.
function beginLocalSession() {
    session.localAuthenticated = true;
    session.localInitialized = readCred() !== null;
    // round 66: 'off' -> no auto-lock (no expiry); else the pref's minutes.
    const ms = lockTimeoutMs(lockTimeoutPref);
    session.localExpiresAt = ms ? Date.now() + ms : 0;
    session.localWarned = false;
    return statusPayload();
}

/* Password policy for the LOCAL administrator credential. Pure + exported:
   the renderer mirrors it for inline form UX, but THIS is the gate — the IPC
   must not be trusted, and a console restart re-enters setup. Enforced in
   createLocalPassword, so BOTH the first creation AND the post-reset new
   password (the reset flow re-enters setup) pass the same standard.
   Rules: 8–128 chars, at least one number, one uppercase letter, one
   lowercase letter, and one special character (anything not a letter, digit
   or space). Returns an error message, or null when the password complies. */
function passwordPolicyError(password) {
    if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
        return 'password must be 8–128 characters';
    }
    if (!/[0-9]/.test(password)) return 'password must include a number';
    if (!/[A-Z]/.test(password)) return 'password must include an uppercase letter';
    if (!/[a-z]/.test(password)) return 'password must include a lowercase letter';
    if (!/[^A-Za-z0-9 ]/.test(password)) return 'password must include a special character';
    return null;
}

/**
 * First boot only: create the local administrator password.
 * Rejects if a password already exists (use login, or wipe $SNAP_COMMON
 * admin.cred to reset — there is no offline "forgot password" by design).
 */
function createLocalPassword(password) {
    const polErr = passwordPolicyError(password);
    if (polErr) throw new Error(polErr);
    if (detectInitialized()) {
        throw new Error('a local administrator password already exists — sign in instead');
    }
    const salt = crypto.randomBytes(16).toString('base64');
    const cred = {
        algo: 'scrypt', N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p,
        salt, hash: hashPassword(password, Buffer.from(salt, 'base64')),
        created: new Date().toISOString(),
    };
    fs.mkdirSync(stateDir(), { recursive: true });
    const tmp = adminFile() + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(cred, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, adminFile());
    fs.chmodSync(adminFile(), 0o600);
    return beginLocalSession();
}

/** Local sign-in: verify the password against the stored scrypt hash. */
function loginLocal(password) {
    if (typeof password !== 'string' || password.length === 0 || password.length > 128) {
        throw new Error('invalid password');
    }
    const cred = readCred();
    if (!cred) throw new Error('no local administrator password is set — create one first');
    const expect = Buffer.from(cred.hash, 'base64');
    const got = Buffer.from(hashPassword(password, Buffer.from(cred.salt, 'base64')), 'base64');
    let ok = false;
    try { ok = expect.length === got.length && crypto.timingSafeEqual(expect, got); }
    catch { ok = false; }
    if (!ok) throw new Error('incorrect password');
    return beginLocalSession();
}

/**
 * Physically-privileged local admin reset: the current administrator signs
 * in, re-confirms the password, and wipes $SNAP_COMMON/admin.cred. The next
 * launch re-enters first-boot setup, where a NEW password is created.
 * There is no "keep the old password" path and no remote/offline trigger —
 * the only way to call this is with an active local session (IPC handler
 * enforces requireAuth), which is what makes it console-privileged.
 */
function resetLocalPassword(password) {
    if (typeof password !== 'string' || password.length === 0 || password.length > 128) {
        throw new Error('invalid password');
    }
    if (!session.localAuthenticated) {
        throw new Error('authentication required — sign in as the current administrator first');
    }
    loginLocal(password); // throws 'incorrect password' on mismatch (timing-safe compare)
    fs.rmSync(adminFile(), { force: true });
    session.localInitialized = false;
    session.localAuthenticated = false;
    session.localExpiresAt = 0;
    session.localWarned = false;
    clearStoreSession('local-reset');
    return statusPayload();
}

/** Lock the console (local logout). Also clears volatile store auth. */
function logoutLocal() {
    session.localAuthenticated = false;
    session.localExpiresAt = 0;
    session.localWarned = false;
    clearStoreSession('local-logout');
    return statusPayload();
}

function authStatus() {
    detectInitialized();
    return statusPayload();
}

/* ---- store auth (optional, volatile) ---------------------------------- *
 * snapd /v2/login contacts the store backend; needs network + a store
 * account. Macaroons live in memory only and are attached to socket
 * requests when present. Independent of the local UI gate. */

function clearStoreSession(reason) {
    session.storeAuthenticated = false;
    session.storeUsername = null;
    session.storeMacaroon = null;
    session.storeDischarges = [];
    return { ok: true, reason: reason || 'cleared' };
}

async function storeLogin(email, password) {
    if (typeof email !== 'string' || !RE_EMAIL.test(email.trim())) throw new Error('invalid email format');
    if (typeof password !== 'string' || password.length < 1 || password.length > 512) throw new Error('invalid password');
    const res = await snapdRequest('POST', '/v2/login', { body: { username: email.trim(), password }, auth: null });
    if (!res || typeof res.macaroon !== 'string') throw new Error('snapd did not return a store macaroon');
    session.storeAuthenticated = true;
    session.storeUsername = res.username || email.trim();
    session.storeMacaroon = res.macaroon;
    session.storeDischarges = Array.isArray(res.discharges) ? res.discharges : [];
    return statusPayload();
}

async function storeLogout() {
    const wasAuth = session.storeAuthenticated;
    const username = session.storeUsername;
    const mac = session.storeMacaroon;
    const dis = session.storeDischarges;
    if (wasAuth) {
        // Invalidate remotely first (bounded), then drop the volatile cache
        // locally — the UI is never blocked longer than the timeout.
        await snapdRequest('POST', '/v2/logout', {
            body: { username },
            auth: { macaroon: mac, discharges: dis },
            timeout: 5000,
        }).catch(() => { /* best-effort remote invalidation */ });
    }
    clearStoreSession('store-logout');
    return statusPayload();
}

/* ------------------------------------------------------------------ *
 * 5. Read APIs (system monitoring & management)
 * ------------------------------------------------------------------ */

// Attach store macaroons to socket requests only when a store login is
// active; otherwise null (reads are openAccess; root/polkit covers writes
// for a root-launched kiosk). Never requires the local gate.
const A = () => (session.storeAuthenticated && session.storeMacaroon
    ? { macaroon: session.storeMacaroon, discharges: session.storeDischarges }
    : null);

async function getSystemInfo() {
    return snapdRequest('GET', '/v2/system-info', { auth: A() });
}

async function listChanges(select = 'all') {
    const s = ['in-progress', 'ready', 'all'].includes(select) ? select : 'all';
    return snapdRequest('GET', '/v2/changes?select=' + s, { auth: A() });
}

/** GET /v2/assertions/model — the device's model ASSERTION.
    Unlike the JSON REST endpoints this returns the RAW assertion text
    (content-type application/x.ubuntu.assertion, verified against live
    snapd 2.77: no JSON envelope at all), so snapdRequest lands in its
    JSON-parse-fallback branch and hands us { raw: text }. Parse the header
    section (lines up to the first blank line; everything after is the
    signature block) into { key: value } with classic/true->bool, PLUS the
    `snaps:` list — a minimal YAML-subset parse (an entry starts at a
    "  -" line; its fields indent deeper: name/type/presence/
    default-channel/id). Validated against a real core24 model assertion
    (round 46b). */
function parseModelAssertion(raw) {
    const out = {};
    if (typeof raw !== 'string' || !raw) return out;
    let entry = null;
    for (const line of raw.split('\n')) {
        if (line.trim() === '') break;              // signature block follows
        if (/^ {2,}-/.test(line)) {                 // a snaps: list entry ("  -")
            entry = {};
            (out.snaps = out.snaps || []).push(entry);
            continue;
        }
        if (/^\s/.test(line)) {                    // indented field of an entry
            if (!entry) continue;
            const i = line.indexOf(':');
            if (i <= 0) continue;
            entry[line.slice(0, i).trim()] = line.slice(i + 1).trim();
            continue;
        }
        const i = line.indexOf(':');                // top-level header (col 0)
        if (i <= 0) continue;
        const k = line.slice(0, i).trim();
        const v = line.slice(i + 1).trim();
        if (!k) continue;
        out[k] = (v === 'true') ? true : (v === 'false') ? false : v;
    }
    return out;
}

/** The device's SYSTEM snap names — authoritative source is the model
    ASSERTION, not the /v2/snaps type field (round 46b, user-corrected):
    the top-level `base:` (the OS snap) + every `snaps:` entry of type
    gadget / kernel / snapd / os. Model-declared APP snaps (e.g. required
    mesa/ubuntu-frame) are NOT system snaps — they keep their full action
    set. A base-type snap that the model does not declare (a second base
    apps depend on) is likewise not a "system snap" (it loses Config
    separately, by type). */
function modelSystemSnaps(model) {
    const set = new Set();
    if (!model || typeof model !== 'object') return set;
    if (model.base) set.add(model.base);
    for (const e of (model.snaps || [])) {
        if (e && e.name && ['gadget', 'kernel', 'snapd', 'os'].includes(e.type)) {
            set.add(e.name);
        }
    }
    return set;
}

async function getModelAssertion() {
    const data = await snapdRequest('GET', '/v2/assertions/model', { auth: A() });
    return parseModelAssertion(data && (typeof data === 'string' ? data : data.raw));
}

/** GET /v2/assertions/serial — the DEVICE SERIAL assertion (the REST
    equivalent of `snap known serial`): minted by the store when the device
    REGISTERS (automatic on a core device; absent on classic boxes and on
    test devices before registration). snapd serves the raw assertion text
    (same content-type as the model read — snapdRequest's parse-fallback
    yields { raw: text }, exactly the shape getModelAssertion handles).
    ABSENT serial = HTTP 200 with an EMPTY body (the daemon swallows
    asserts.NotFoundError, verified in the snapd source) -> {} after parsing,
    so a no-serial device resolves to an empty object, never an error; the
    model modal then simply omits the Serial section.
    parseModelAssertion is the (deliberately) generic header parser: it reads
    col-0 headers until the BLANK line that separates them from the signature
    block, so the serial's identity headers parse and the signature block is
    never read. The only indented field (the multi-line `device-key:`)
    collects as an empty value that the modal's empty-skip guard drops — the
    UI shows neither the key nor the signature (user: not needed in a UI). */
async function getSerialAssertion() {
    const data = await snapdRequest('GET', '/v2/assertions/serial', { auth: A() });
    return parseModelAssertion(data && (typeof data === 'string' ? data : data.raw));
}

/** GET /v2/changes/{id} — one change. The id is a numeric change ID from a
    snapd 2xx write response (validated here; snapd itself 400s anything else). */
async function getChange(id) {
    if (!/^[0-9]{1,10}$/.test(String(id))) throw new Error('invalid change id');
    return snapdRequest('GET', '/v2/changes/' + String(id), { auth: A() });
}

async function getWarnings() {
    return snapdRequest('GET', '/v2/warnings', { auth: A() });
}

/** GET /v2/snaps — installed snaps (name, revision, channel, status). */
async function listSnaps() {
    const res = await snapdRequest('GET', '/v2/snaps', { auth: A() });
    return Array.isArray(res) ? res : (res && Array.isArray(res.snaps) ? res.snaps : []);
}

async function getSnapInfo(name) {
    if (!validSnapName(name)) throw new Error('invalid snap name');
    return snapdRequest('GET', '/v2/snaps/' + encodeURIComponent(name), { auth: A() });
}

/** GET /v2/find — query the store. Unauthenticated by design: global-store search
    works without a /v2/login macaroon (store login is reserved for a later
    private-brand store). Results carry each snap's full `channels` map; the UI
    populates the deploy pulldown from it.
    The snapd daemon (verified in the local snapd source, daemon/api_find.go)
    serves TWO different find modes, and the app uses both:
      - mode 'q'    -> /v2/find?q=...  the FULL-TEXT store search — exactly what
    `snap find <query>` sends on the wire (cmd_find.go -> client.FindOptions.Query)
    and what the Store SEARCH BOX wants (match names AND summaries/descriptions);
      - default     -> /v2/find?name=...  EXACT-NAME resolution (snapd calls this
    findOne) — what the snap-INFO channel pickers need (they hold one specific
    snap's name and want THAT snap's channels; a full-text query for that name
    would return many snaps and the picker's store[0] heuristic would pick the
    wrong one). `snap name <snap>` / `snap info` are the CLI equivalents. */
async function searchSnaps(query, limit = 10, mode) {
    if (typeof query !== 'string' || query.length > 120) throw new Error('invalid search query');
    const clean = query.replace(/[^\p{L}\p{N}._\-+ ]/gu, '').trim();
    const n = Math.min(Math.max(parseInt(limit, 10) || 10, 1), 50);
    const isFullText = (mode === 'q');
    const res = await snapdRequest('GET', '/v2/find?' + (isFullText ? 'q' : 'name') + '=' + encodeURIComponent(clean) + '&n=' + n, { auth: A() });
    const rows = Array.isArray(res) ? res : (res && res.snaps) || [];
    if (!isFullText) return rows;
    // round LASTCH-FIX: a real FULL-TEXT search (/v2/find?q=, the daemon's
    // store.Find) carries NO channel map — the storeSnap struct is
    // "// TODO: not yet defined: channel map" (FindFields request only a
    // single `channel`), while EXACT-NAME resolution (findOne) DOES return
    // the full channel map with per-channel released-at (infoFromStoreInfo).
    // The search UI needs both: the per-row channel picker AND the
    // 'Last changed' date — so merge each q row's channel map from the
    // findOne call (the same name= request the channel pickers already
    // make). A failure keeps the row as-is (picker -> stable-only list).
    return Promise.all(rows.map(async (r) => {
        try {
            const one = await snapdRequest('GET', '/v2/find?name=' + encodeURIComponent(r.name) + '&n=1', { auth: A() });
            const src = Array.isArray(one) ? one[0] : one;
            if (src && src.channels && Object.keys(src.channels).length)
                return Object.assign({}, r, { channels: src.channels });
        } catch (e) { /* keep the row as-is */ }
        return r;
    }));
}

/* ------------------------------------------------------------------ *
 * 6. Write APIs — snaps (install / remove / action)
 * ------------------------------------------------------------------ */

/**
 * POST /v2/snaps/{name} with {"action":"install","channel":"stable"}.
 * The channel is regex-whitelisted (official risk levels only) before it
 * can touch the socket — the primary write-side injection vector, closed
 * at the IPC boundary.
 */
async function installSnap(name, channel = 'stable') {
    if (!validSnapName(name)) throw new Error('invalid snap name: ' + JSON.stringify(name));
    if (!validChannel(channel)) {
        throw new Error('invalid channel (expected a store channel like latest/stable, 21/stable or a branch): ' + JSON.stringify(channel));
    }
    // No `--classic` is ever sent: this app runs ONLY on Ubuntu Core, where
    // snapd itself rejects classic-confined snaps (there is no classic base).
    return snapdRequest('POST', '/v2/snaps/' + encodeURIComponent(name), {
        body: { action: 'install', channel },
        auth: A(),
    });
}

/** POST /v2/snaps/{name} with {"action": <whitelisted action>}. */
async function snapAction(name, action, extra = {}) {
    const ALLOWED = new Set(['refresh', 'remove', 'enable', 'disable', 'hold', 'unhold', 'revert', 'switch']);
    if (!validSnapName(name)) throw new Error('invalid snap name');
    if (!ALLOWED.has(action)) throw new Error('snap action not permitted: ' + JSON.stringify(action));
    const body = { action };
    if ((action === 'switch' || action === 'refresh') && extra.channel) {
        if (!validChannel(extra.channel)) throw new Error('invalid channel');
        body.channel = extra.channel;
    }
    if (action === 'refresh' && extra.revision !== undefined) {
        if (!/^\d{1,10}$/.test(String(extra.revision))) throw new Error('invalid revision');
        body.revision = Number(extra.revision);
    }
    return snapdRequest('POST', '/v2/snaps/' + encodeURIComponent(name), { body, auth: A() });
}

/** POST /v2/snaps/{name} with {"action":"install"|"remove","components":[c]}
    — installs or removes ONE snap COMPONENT (round 47m). Live-verified
    against snapd 2.77.1: the parent snap is untouched by a component op.
    (client/snap_op.go: Install/Remove(name, components) -> doSnapAction.) */
async function snapComponent(name, action, component) {
    const ALLOWED = new Set(['install', 'remove']);
    if (!validSnapName(name)) throw new Error('invalid snap name');
    if (!ALLOWED.has(action)) throw new Error('component action not permitted: ' + JSON.stringify(action));
    if (typeof component !== 'string' || !/^[\w.-]+$/.test(component) || component.length > 70)
        throw new Error('invalid component name: ' + JSON.stringify(component));
    return snapdRequest('POST', '/v2/snaps/' + encodeURIComponent(name),
        { body: { action, components: [component] }, auth: A() });
}

/* ------------------------------------------------------------------ *
 * 7. Write APIs — configuration (snap conf + netplan network setup)
 *
 * Modern snapd exposes system configuration as per-snap documents:
 * PUT /v2/snaps/{name}/conf (there is no generic /v2/config route in
 * current snapd). On Ubuntu Core the netplan document is the external
 * config key `core.system.network.netplan` — snapd pushes it to the
 * netplan D-Bus service and applies it atomically.
 * ------------------------------------------------------------------ */

/* ---- snap services (chunk 48a) ------------------------------------------
 * LIVE-VERIFIED (snapd 2.77, source @8d4d073 daemon/api_apps.go +
 * overlord/servicestate): the per-snap services and their state come from
 *   GET /v2/apps?select=service&names=<snap> -> [{name, daemon, daemon-scope,
 *     active?, enabled?}] — `active` (running NOW) and `enabled` (start on
 *     boot) are omitempty booleans, present only when true, and only
 *     decorated while the SNAP itself is active (a disabled snap's services
 *     read as neither active nor enabled). A snap without services answers
 *     HTTP 404 {kind:'app-not-found', message:'snap "X" has no services'}
 *     (verified live: the 404 envelope, NOT a 200 + []), which the client
 *     maps to an empty list — not an error.
 * Control is one ASYNC route:
 *   POST /v2/apps {action: start|stop|restart, names:[snap | snap.app],
 *                  enable?: bool, disable?: bool}
 * The daemon accepts ONLY those three actions (route Actions list) — there is
 * NO boot-only enable/disable. Source (servicestate.Control) + live probes:
 *   start  -> starts, keeps boot state
 *   start+enable -> starts AND starts on boot
 *   stop   -> stops, keeps boot state
 *   stop+disable -> stops AND no longer starts on boot
 *   restart (optionally reload) -> restarts, keeps both
 * So "disable for boot" also stops the service and "enable for boot" also
 * starts it — the UI makes that coupling explicit in its confirmations. */
/** GET /v2/apps?select=service&names=<snap> — the snap's services + state. */
async function getSnapServices(name) {
    if (!validSnapName(name)) throw new Error('invalid snap name');
    const p = '/v2/apps?select=service&names=' + encodeURIComponent(name);
    let res;
    try {
        res = await snapdRequest('GET', p, { auth: A() });
    } catch (e) {
        // LIVE: a snap WITHOUT services is a 404 {kind:'app-not-found',
        // message:'snap "X" has no services'} — not an error, just "none".
        // (An unknown snap 404s as kind:'snap-not-found' — still "none".)
        if (e.name === 'SnapdError' && e.status === 404 && (e.kind === 'app-not-found' || e.kind === 'snap-not-found')) return [];
        throw e;
    }
    if (!res || Array.isArray(res)) return res || [];
    if (res.kind === 'app-not-found') return []; // defensive: a 200 + app-not-found shape
    throw new Error('unexpected services response for ' + name);
}

/** POST /v2/apps — service control. action: start|stop|restart; the
    optional enable/disable flags ride on start/stop per the live contract
    (start+enable sets boot, stop+disable clears it). Returns {id}. */
async function controlSnapService(name, app, action, opts = {}) {
    if (!validSnapName(name)) throw new Error('invalid snap name');
    const re = /^[a-z][a-z0-9-]*$/;
    if (app !== null && (typeof app !== 'string' || !re.test(app) || app.length > 70)) {
        throw new Error('invalid service name');
    }
    if (!['start', 'stop', 'restart'].includes(action)) throw new Error('invalid service action: ' + action);
    for (const f of ['enable', 'disable']) {
        if (opts[f] !== undefined && typeof opts[f] !== 'boolean') throw new Error('invalid service flags');
    }
    const body = { action, names: [app === null ? name : name + '.' + app] };
    if (opts.enable) body.enable = true;
    if (opts.disable) body.disable = true;
    return snapdRequest('POST', '/v2/apps', { body, auth: A() });
}

/** GET /v2/snaps/{name}/conf[?keys=...] */
async function getSnapConfig(name, key = null) {
    if (!validSnapName(name)) throw new Error('invalid snap name');
    let p = '/v2/snaps/' + encodeURIComponent(name) + '/conf';
    if (key !== null) {
        if (!RE_CONF_KEY.test(key)) throw new Error('invalid config key');
        p += '?keys=' + encodeURIComponent(key);
    }
    return snapdRequest('GET', p, { auth: A() });
}

/** Round 48f: a config value the UI types in is a plain string, but snapd
 *   (and the snap's configure hook) expect REAL types — `snap set foo=1234`
 *   stores the NUMBER 1234, `snap set on=true` stores the BOOLEAN true. That
 *   inference lives in the `snap` CLI (clientutil.ParseConfigValues: try to
 *   parse the value as JSON, store it as a string if that fails), NOT in the
 *   snapd daemon (which stores whatever JSON the PUT carries). confInferType
 *   mirrors the CLI's DEFAULT mode: JSON numbers and booleans become native;
 *   everything else — plain text, the literal null, and composites like
 *   {…}/[…] (one key=value must stay ONE scalar, so no -t-style JSON objects)
 *   — stays the plain string. */
function confInferType(v) {
    if (typeof v !== 'string') return v;
    let parsed;
    try { parsed = JSON.parse(v); } catch { return v; }
    if (typeof parsed === 'number' || typeof parsed === 'boolean') return parsed;
    return v;
}

/** PUT /v2/snaps/{name}/conf — body must be a flat {key: scalar} map. */
async function setSnapConfig(name, conf) {
    if (!validSnapName(name)) throw new Error('invalid snap name');
    if (!conf || typeof conf !== 'object' || Array.isArray(conf)) throw new Error('config must be an object');
    const body = {};
    for (const [k, v] of Object.entries(conf)) {
        if (!RE_CONF_KEY.test(k)) throw new Error('invalid config key: ' + JSON.stringify(k));
        if (v !== null && typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') {
            throw new Error('config value for ' + k + ' must be scalar');
        }
        // Infer the type the way `snap set` does (number/bool when the value is
        // valid JSON of that kind; else the plain string). Deletions (v === null)
        // pass through — the CLI sends null for `key!` too.
        body[k] = confInferType(v);
    }
    if (Object.keys(body).length === 0) throw new Error('empty config payload');
    return snapdRequest('PUT', '/v2/snaps/' + encodeURIComponent(name) + '/conf', { body, auth: A() });
}

/** Round KM: KEYMAPS (ubuntu-frame).
 * The keyboard layout the console uses is applied to the ubuntu-frame snap's
 * external config: `snap set ubuntu-frame config="keymap=<id>"` over the
 * socket is exactly PUT /v2/snaps/ubuntu-frame/conf {config:"keymap=<id>"}
 * (setSnapConfig). The frame's configure hook validates the id against its
 * bundled xkb-data and RESTARTS the frame on a change — under a running
 * session that restarts the console with it (the app is a standalone daemon
 * on the wayland socket: it reopens automatically when the socket reappears,
 * so nothing here must wait for the change to settle). The list of valid
 * layouts is therefore shipped INSIDE the app (build/data/keymaps.json, the
 * ! layout section of /usr/share/X11/xkb/rules/base.lst, xkb-data 2.46-2 —
 * the core24 generation; verified byte-for-byte against the user's paste)
 * instead of stage-packing xkb-data: a stale bundled id can only be rejected
 * by the frame's hook (the error surfaces), while a stage-package would drift
 * with a revision of ANOTHER snap.

 * Auth: the writes ride A() exactly like setSnapConfig — a root-launched
 * kiosk's /run/snapd.socket is covered by root/polkit on the LIVE daemon
 * (the A() comment), so the keymap applies at FIRST BOOT, before any store
 * login and before the local password exists (the layout must be correct
 * BEFORE the user types the password, else the stored characters no longer
 * match the keys). The local gate is never consulted on this socket path.

 * Read: the CURRENT layout comes from the conf DOCUMENT. Live snapd answers
 * a single-key GET for an UNSET option with 400 option-not-found (verified
 * in snapd daemon/api_snap_conf.go getSnapConf) — so readKeymap fetches the
 * whole document (200, {} when empty) and scans the `config` value for the
 * `keymap=<id>` token. null = "nothing applied" (fresh Core ships no
 * keymap; the UI defaults the picker to English (US) and a 'us' pick then
 * applies nothing, so a US kiosk never triggers a restart).
 */
function keymapsPath() {
    return process.env.UCM_KEYMAPS || path.join(__dirname, 'build', 'data', 'keymaps.json');
}
let KEYMAPS_CACHE = null;
function listKeymaps() {
    if (KEYMAPS_CACHE) return KEYMAPS_CACHE;
    let raw;
    try { raw = JSON.parse(fs.readFileSync(keymapsPath(), 'utf8')); }
    catch (e) {
        // Missing/corrupt bundle list: degrade to EMPTY (the picker shows a
        // plain default; a missing data file must NOT throw — same contract
        // as listTimezones, round T).
        console.error('listKeymaps: no usable bundled keymap list (' + keymapsPath() + '): ' + String((e && e.message) || e));
        KEYMAPS_CACHE = [];
        return KEYMAPS_CACHE;
    }
    const arr = Array.isArray(raw) ? raw : [];
    KEYMAPS_CACHE = arr
        .filter((e) => e && typeof e.id === 'string' && typeof e.label === 'string' && e.id.length > 0 && e.label.length > 0)
        .map((e) => ({ id: e.id, label: e.label }));
    return KEYMAPS_CACHE;
}
function keymapIds() {
    return listKeymaps().map((e) => e.id);
}
/** The currently-applied keymap id, or null (fresh Core: nothing set). */
async function readKeymap() {
    const doc = await getSnapConfig('ubuntu-frame', null);
    const cfg = doc && typeof doc === 'object' && typeof doc.config === 'string' ? doc.config : '';
    const m = cfg.match(/(?:^|[;\s,])keymap=([A-Za-z0-9-]+)/);
    return m ? m[1] : null;
}
/** Apply a bundled keymap id. Returns { change } (async, like every conf PUT)
 * or {} when the id is already applied (no write, no frame restart). */
async function applyKeymap(id) {
    if (typeof id !== 'string' || !RE_KEYMAP_ID.test(id)) throw new Error('invalid keymap id: ' + JSON.stringify(id));
    if (!keymapIds().includes(id)) throw new Error('unknown keymap: ' + JSON.stringify(id));
    const cur = await readKeymap();
    if (cur === id) return {};
    // A fresh Core ships NO keymap and behaves as US — the picker's default
    // (English (US)) on such a device must therefore be a NO-OP (no write,
    // no console restart); only a deliberate change applies.
    if (cur === null && id === 'us') return {};
    return setSnapConfig('ubuntu-frame', { config: 'keymap=' + id });
}
/** Round KM part 3: the "asked once" flag. The first-boot keyboard step is
 * a one-time thing: once the user has gotten through it (a no-op pick — US
 * on a fresh device — OR a real layout apply), the flag is persisted so that
 * EVERY LATER first-boot entry (the re-open after the layout restart, a
 * power loss before the password was set, or a password reset) skips
 * straight to the password step. The layout is still changeable later via
 * the System page (part 4 of this round-line). It lives in the same state
 * dir as admin.cred (writable, survives restarts; a reset of the PASSWORD
 * never touches it — the frame keeps its applied layout, so the user must
 * not be asked again). A failure to write the flag is non-fatal: worst case
 * the user is asked one more time (the step is safe to repeat).
 */
function kmFlagPath() {
    return path.join(stateDir(), 'keymap.conf');
}
function readKmFlag() {
    try { return fs.readFileSync(kmFlagPath(), 'utf8').trim() === 'true'; }
    catch { return false; }
}
function writeKmFlag(v) {
    try { fs.writeFileSync(kmFlagPath(), v ? 'true' : 'false', { mode: 0o600 }); }
    catch (e) { console.error('writeKmFlag: ' + String((e && e.message) || e)); }
    return v;
}

/** Read the active netplan document as a parsed JS object.
 * snapd's conf GET with ?keys=X returns { "X": <value> } — unwrap it. */
async function getNetplan() {
    const res = await getSnapConfig('core', 'system.network.netplan');
    const cur = (res && typeof res === 'object' && 'system.network.netplan' in res)
        ? res['system.network.netplan'] : res;
    if (typeof cur === 'string') return fromYaml(cur);
    return cur;
}

/* ------------------------------------------------------------------ *
 * 7a+. NETPLAN WRITE via the netplan D-Bus API (io.netplan.Netplan)
 *
 * WHY NOT the snapd conf API (system.network.netplan): snapd's conf SET runs
 * validateMapKeys over the WHOLE document (snapd overlord/configstate/config/
 * transaction.go + helpers.go), which requires every map key to match
 * ^(?:[a-z0-9]+-?)*[a-z](?:-?[a-z0-9])*$ — lowercase alphanumerics + dashes.
 * A netplan access-points key IS the SSID, and real SSIDs carry dots/uppercase/
 * spaces (e.g. "grawert.net-s"), so the conf PUT is rejected with
 * 'invalid JSON field name ...'. For core snaps that is a HARD error (no
 * warning, no bypass). netplan itself accepts any SSID (a hand-written
 * netplan.yaml works), so the fix is to bypass snapd's conf validation and
 * drive netplan DIRECTLY over its D-Bus API — the same interface the
 * network-setup-control plug grants and snapd itself uses internally.
 *
 * THE LIFECYCLE (source-verified snapd configcore/netplan.go, which does
 * exactly Set -> Try -> Apply):
 *   Config()                 -> a snapshot object path (copies live /etc/netplan)
 *   Set(path,"network=null",origin)      clean slate (snapd's "always starts
 *                                          with a clean config")
 *   Set(path,"network=<json>",origin)    stage the full document (the D-Bus Set
 *                                          takes a netplan-set DELTA "key=value"
 *                                          where value is JSON — snapd builds it
 *                                          the same way; see canonical/netplan
 *                                          PR #210, single-line string only)
 *   Try(path, TIMEOUT_SEC)    apply it with an auto-revert window
 *   Apply(path)               commit (keep) — we auto-confirm (option a): the
 *                              window only reverts if the APPLY itself fails
 *   Cancel(path)              on ANY failure: revert / discard the snapshot
 * The origin hint names the file netplan-dbus writes: "50-ucm" ->
 * /etc/netplan/50-ucm.yaml (one file, one source of truth, managed by
 * netplan-dbus). The READ path (getNetplan) is unchanged: snapd's conf GET
 * reads the live merged /etc/netplan state, so it sees 50-ucm.yaml too.
 *
 * The transport is injectable (the __setNetplanTransport seam, the timesync
 * idiom) so the integration test drives the whole lifecycle against a fake
 * bus — no real D-Bus, no real network, no root.
 * ------------------------------------------------------------------ */
const NETPLAN_DBUS_DEST = 'io.netplan.Netplan';
const NETPLAN_DBUS_PATH = '/io/netplan/Netplan';
const NETPLAN_DBUS_IFACE = 'io.netplan.Netplan';
const NETPLAN_DBUS_CONFIG_IFACE = 'io.netplan.Netplan.Config';
const NETPLAN_ORIGIN_HINT = '50-ucm';          // -> /etc/netplan/50-ucm.yaml
const NETPLAN_TRY_TIMEOUT_SEC = 25;            // auto-revert window (user: 20-30s)

let __netplanTransport = null;
function __setNetplanTransport(fn) { __netplanTransport = fn; }
/* One D-Bus method call. spec = { destination, path, interface, member,
   signature, body }. Returns the reply body array (dbus-next). The seam lets
   the integration test substitute a recorder. */
function netplanTransport(spec) {
    if (__netplanTransport) return __netplanTransport(spec);
    const { systemBus, Message, MessageType } = require('dbus-next');
    const bus = systemBus();
    const msg = new Message(Object.assign({}, spec, { type: MessageType.METHOD_CALL }));
    return bus.call(msg).then((r) => (r && r.body) || []);
}
/* Unwrap a D-Bus boolean reply (dbus-next may wrap it in a Variant). */
function dbusBool(body) {
    const v = (body && body.length) ? body[0] : body;
    const u = (v && typeof v === 'object' && 'value' in v && 'signature' in v) ? v.value : v;
    return u === true || u === 1;
}

/* Drive the full netplan D-Bus lifecycle for ONE already-built full document
   ({ network: {...} }). Returns on success; on ANY failure it Cancels the
   snapshot (revert) and throws. Pure orchestration over netplanTransport, so
   it is unit-testable with an injected recorder. */
async function netplanApplyDoc(doc) {
    // 1. snapshot the live config -> a config object path
    const snap = await netplanTransport({ destination: NETPLAN_DBUS_DEST, path: NETPLAN_DBUS_PATH,
        interface: NETPLAN_DBUS_IFACE, member: 'Config', signature: '', body: [] });
    const cfgPath = (snap && snap[0] && typeof snap[0] === 'object' && 'value' in snap[0])
        ? snap[0].value : snap[0];
    if (typeof cfgPath !== 'string' || !cfgPath) throw new Error('netplan: could not take a config snapshot');
    const call = (member, signature, body) => netplanTransport({ destination: NETPLAN_DBUS_DEST,
        path: cfgPath, interface: NETPLAN_DBUS_CONFIG_IFACE, member, signature, body });
    try {
        // 2. clean slate, then stage the full document (snapd's two-Set idiom)
        if (!dbusBool(await call('Set', 'ss', ['network=null', NETPLAN_ORIGIN_HINT])))
            throw new Error('netplan: could not clear the staged configuration');
        if (!dbusBool(await call('Set', 'ss', ['network=' + JSON.stringify(doc.network || doc), NETPLAN_ORIGIN_HINT])))
            throw new Error('netplan: could not stage the new configuration');
        // 3. apply with an auto-revert window, then commit (auto-confirm)
        if (!dbusBool(await call('Try', 'u', [NETPLAN_TRY_TIMEOUT_SEC])))
            throw new Error('netplan: the configuration could not be tried');
        if (!dbusBool(await call('Apply', '', [])))
            throw new Error('netplan: the configuration could not be applied');
    } catch (e) {
        // revert / discard the snapshot so a partial failure never leaves the
        // box half-configured (Cancel both rejects a running Try and discards).
        try { await call('Cancel', '', []); } catch { /* best effort */ }
        throw e;
    }
}

/* ------------------------------------------------------------------ *
 * 7a. Network SEED boilerplate (the network-setup-control snap interface)
 *
 * Ubuntu Core ships a netplan seed so an unconfigured box has connectivity at
 * first boot: /etc/netplan/00-snapd-config.yaml (snapd writes it with the
 * "00" origin hint), a set of catch-all (match:) rules, e.g.:
 *   ethernets:
 *     all-en:  { dhcp4: true, match: { name: "en*" } }
 *     all-eth: { dhcp4: true, match: { name: "eth*" } }
 *
 * The app writes network config through snapd's netplan external config, which
 * lands in a SEPARATE origin file (90-snapd-config.yaml on a seeded system —
 * snapd configcore/netplan.go: originHint = "90-snapd-config" if seeded else
 * "00-snapd-config"). But snapd's netplan D-Bus Config() snapshot copies ALL
 * of /etc/netplan at apply time, so the 00 seed is re-merged on top of the
 * app's 90 config on every Apply — the catch-alls survive and keep DHCPing
 * every NIC they cover, including ones the user never touched.
 *
 * The fix: after a device edit APPLIES successfully, DELETE the 00 seed file
 * (it is only there for first-boot connectivity; any other interface the user
 * wants DHCP on can then be set up explicitly). network-setup-control grants
 * /etc/netplan rw. The delete is guarded to catch-all (match:) content so a
 * hand-authored 00 file with real named config is never destroyed, and it
 * happens only on a successful apply (a failed/rolled-back Config.Try must
 * leave the box in its original state). The path is injectable so the
 * integration test runs against a temp file (the dev container must not touch
 * the real /etc/netplan).
 * ------------------------------------------------------------------ */
let __netSeedPath = null;
function __setNetSeedPath(p) { __netSeedPath = p; }
function netSeedBoilerplatePath() {
    return __netSeedPath || process.env.UCM_NETPLAN_SEED || '/etc/netplan/00-snapd-config.yaml';
}
/* Remove the seed boilerplate file if (and only if) it is present AND carries
   catch-all (match:) definitions. Synchronous + total (never throws): a
   missing file is a no-op (already cleared, or a box with no netplan dir).
   Returns 'removed' | 'kept' | 'absent'. */
function clearNetSeedBoilerplate() {
    const p = netSeedBoilerplatePath();
    let txt = '';
    try { txt = fs.readFileSync(p, 'utf8'); }
    catch (e) { return 'absent'; }
    // the catch-all signature — a user's own named entry never carries match:
    if (!/match:/.test(txt)) return 'kept';
    try { fs.unlinkSync(p); } catch (e) { return 'kept'; }
    return 'removed';
}
/* ------------------------------------------------------------------ *
 * 7b. Network DEVICES (the network-control snap interface)
 *
 * The Network page's Interfaces section shows every network device with
 * its LIVE state (the kernel truth — what SSH would actually connect
 * with) and edits its netplan definition (the configured truth, applied
 * through snapd's netplan external config, which does Config.Try + a
 * 30s rollback + a store-reachability check before it commits — see
 * snapd configcore/netplan.go).
 *
 * Live state comes from the standard network tools the network-control
 * interface is BUILT around (ip, iw, resolvectl — all in its AppArmor
 * grant, like the ip/sysctl tools):
 *   ip -j link show        -> per device: kind (bridge/bond/...), link_type
 *                             (ether/wireless/...), operstate/flags
 *   ip -j addr show        -> per device: addresses (family+local+prefixlen)
 *   ip -j route show default -> per device: the default-route gateway
 *   iw dev                 -> which devices are Wi-Fi (absent = none)
 *   resolvectl status      -> per device: the DNS servers actually in use
 * (resolvectl has no -o json on older systemd, so a text parser is the
 * canonical path; ip -j is stable JSON.)
 *
 * DNS SOURCE CAVEAT (round 57, the network-control interface bug): the
 * plug grants the resolved D-Bus API only to peers labelled unconfined,
 * and systemd-resolved runs confined on Core — so `resolvectl status`
 * CANNOT reach per-link data under the interface (the snapd team is
 * fixing it; flagged). The nameservice abstraction, however, grants
 * /run/systemd/resolve/resolv.conf rk — the GLOBAL nameserver list.
 * Per device the app therefore reads: (1) the per-link list from
 * resolvectl when it works, else (2) the global resolv.conf list
 * (readResolvConfNameservers) — and a netplan `nameservers` entry
 * for the device ALWAYS wins (netplan binds DNS to the device; the
 * resolv.conf list is system-wide) — mergeNetplanDevices pass 3.
 *
 * Device model (merged per name):
 *   { name, type: 'ethernet'|'wired'|'wifi'|'bridge'|'bond'|'vlan'|'tunnel'|
 *             'vrf'|'dummy'|'veth'|'other',
 *     connected,             // the LOWER_UP flag (carrier / link operational)
 *     addresses: [{ family, cidr }],  // live (all families, scope!=link)
 *     members,               // live bridge members (the master field; [] otherwise)
 *     gateway,               // live default-route via (string|null)
 *     dns,                   // live DNS servers (string[] — resolvectl
 *                            // per-link, else the global resolv.conf;
 *                            // merge pass 3: netplan dns wins)
 *     dnsGlobal,             // the global resolv.conf nameservers (string[])
 *     configured,            // has a netplan definition (bool)
 *     netplan, }             // the netplan definition object (or null)
 *
 * The CARD LIST IS THE KERNEL TRUTH + the user's pending adds — never the
 * netplan document. Netplan entries that name no live device (catch-all
 * directives like "all:", stale or failed entries) must not face the user;
 * netplan stays a backend document. An enslaved link (ip link's `master`
 * field, e.g. a NIC bridged into br0) is a MEMBER — it shows on the bridge
 * card's Members row, not as its own card.
 *
 * Applying: netApplyDevice(cfg) builds the device's netplan entry
 * (ethernets|wifis|bridges, v2 canonical fields: dhcp4/addresses/
 * gateway4/nameservers; wifis + access-points; bridges + interfaces)
 * and PUTs the FULL document through the existing core conf bridge.
 * ------------------------------------------------------------------ */
const RE_NET_NAME = /^[A-Za-z][A-Za-z0-9._:-]{0,15}$/;

/* Injectable live readers — the integration test uses canned outputs (the
   tools' absence / the confined path are dev-container realities). */
let __netLive = null;
function __setNetLive(fns) { __netLive = fns; }
async function netRunLive(fn) {
    if (__netLive && __netLive[fn]) return __netLive[fn]();
    const { execFile } = require('child_process');
    return new Promise((resolve) => {
        const args = LIVE_TOOLS[fn];
        execFile(args[0], args.slice(1), { encoding: 'utf8', timeout: 8000 }, (err, stdout) => {
            resolve({ ok: !err, stdout: stdout || '' });
        });
    });
}
const LIVE_TOOLS = {
    link: ['ip', '-j', 'link', 'show'],
    addr: ['ip', '-j', 'addr', 'show'],
    route: ['ip', '-j', 'route', 'show', 'default'],
    iw: ['iw', 'dev'],
    dns: ['resolvectl', 'status'],
};

/* Round 57: the GLOBAL nameserver list from the resolved-managed
   resolv.conf — the workaround for the network-control interface bug
   (resolvectl status cannot reach systemd-resolved under the plug: the
   resolved D-Bus grants target peers labelled unconfined, resolved runs
   confined on Core; the interface bug is flagged with the snapd team).
   The nameservice abstraction grants /run/systemd/resolve/resolv.conf
   rk, and the file lists every uplink nameserver. It is SYSTEM-WIDE
   (no per-link data), so it is a fallback: the per-link resolvectl list
   wins when it works, and a netplan nameservers entry for the
   device wins over both (netplan binds DNS to the device).
   Pure + total: missing/unreadable file -> [] (never throws). */
let __resolvConfPath = null;
function __setResolvConfPath(p) { __resolvConfPath = p; }
function readResolvConfNameservers() {
    const p = __resolvConfPath || process.env.UCM_RESOLV_CONF || '/run/systemd/resolve/resolv.conf';
    let txt;
    try { txt = fs.readFileSync(p, 'utf8'); } catch { return []; }
    const out = [];
    for (const line of txt.split('\n')) {
        const m = line.match(/^nameserver\s+(\S+)/);
        if (!m) continue;
        const a = m[1].trim();
        if (!a) continue;
        if (!out.includes(a)) out.push(a);
    }
    return out;
}

function netLinkType(kind, linkType) {
    if (kind === 'bridge') return 'bridge';
    if (kind === 'bond') return 'bond';
    if (kind === 'veth') return 'veth';
    if (kind === 'dummy') return 'dummy';
    if (kind === 'vrf') return 'vrf';
    if (kind === 'tun' || kind === 'tap' || kind === 'gre' || kind === 'ip6tnl' || kind === 'sit' || kind === 'erspan' || kind === 'vti' || kind === 'vti6' || kind === 'ipip') return 'tunnel';
    if (linkType === 'vlan' || kind === 'vlan') return 'vlan';
    if (linkType === 'wireless') return 'wifi';
    if (linkType === 'ether') return 'ethernet';
    return kind ? 'other' : 'ethernet'; // a bare physical NIC
}

/* Parse the five live sources into the merged per-device model. Pure over
   its inputs (the readers are injectable), so unit-testable with canned
   tool output. */
async function listNetDevices() {
    const [linkR, addrR, routeR, iwR, dnsR] = await Promise.all([
        netRunLive('link'), netRunLive('addr'), netRunLive('route'), netRunLive('iw'), netRunLive('dns')]);
    const links = (linkR.ok && linkR.stdout) ? (JSON.parse(linkR.stdout) || []) : [];
    const addrs = (addrR.ok && addrR.stdout) ? (JSON.parse(addrR.stdout) || []) : [];
    const routes = (routeR.ok && routeR.stdout) ? (JSON.parse(routeR.stdout) || []) : [];
    const wifi = new Set();
    if (iwR.ok && iwR.stdout) {
        // Which interfaces are Wi-Fi. `iw dev` has TWO output shapes across
        // versions, and the interface name line differs between them:
        //   old iw:   "Device wlan0"            (top-level, no indent)
        //   new iw:   "phy#0\n\tInterface wlp3s0"  (indented under the phy)
        // The old regex only matched the "Device" spelling, so on a current iw
        // (which prints "Interface") the set stayed empty and every wireless
        // card fell through to the bare-NIC 'ethernet' default — showing as
        // "Ethernet" in the UI (real-hardware bug, ucm-mini wlp3s0). Match BOTH
        // spellings at any indent. The name is the first non-flag token; the
        // indented detail lines (ifindex/wdev/addr/type/txpower) never start
        // with Device/Interface, so they cannot false-positive.
        for (const m of iwR.stdout.matchAll(/^\s*(?:Device|Interface)\s+(\S+)/gm)) wifi.add(m[1]);
    }
    // resolvectl status (text):  "Link 28 (eth0)" ... "       DNS Servers: a b c"
    const dnsBy = {};
    if (dnsR.ok && dnsR.stdout) {
        let cur = null;
        for (const line of dnsR.stdout.split('\n')) {
            const h = line.match(/^Link\s+\d+\s+\(([^)]+)\)/);
            if (h) { cur = h[1]; dnsBy[cur] = []; continue; }
            const d = line.match(/^\s+DNS Servers:\s+(.*)$/);
            if (d && cur) {
                // resolved prints "n/a" for a link with no DNS — that is
                // the ABSENCE of servers, not a server.
                const servers = d[1].trim().split(/\s+/).filter((x) => x && x !== 'n/a');
                if (servers.length) dnsBy[cur] = servers;
            }
        }
    }
    // live bridge membership: ip -j link show carries a `master` field on
    // every enslaved link (verified: a dummy set into a bridge reports
    // "master":"br0"). Enslaved links are members of that device, not cards.
    const membersByMaster = {};
    for (const l of links) {
        if (l.ifname && l.ifname !== 'lo' && l.master) (membersByMaster[l.master] = membersByMaster[l.master] || []).push(l.ifname);
    }
    // round 57: the global nameserver list (fallback source for the
    // per-device dns when resolvectl has no per-link data — see
    // readResolvConfNameservers).
    const dnsGlobal = readResolvConfNameservers();
    const devices = [];
    for (const l of links) {
        if (!l.ifname || l.ifname === 'lo') continue; // loopback is not a card
        if (l.master) continue; // enslaved (bridge/bond/vrf member) — a member, not a card
        const kind = l.kind || null;
        const type = wifi.has(l.ifname) ? 'wifi' : netLinkType(kind, l.linkType);
        // "connected" = the LINK is operational, i.e. the kernel's LOWER_UP
        // flag (carrier present). NOT the UP flag: UP is only the
        // ADMINISTRATIVE state (`ip link set up`) — an interface that is
        // admin-up but has no carrier (cable unplugged -> NO-CARRIER, or a
        // Wi-Fi radio not yet associated) still carries UP, so `UP || LOWER_UP`
        // reported such a device as "Connected". LOWER_UP is the
        // link-layer-operational bit and is correct for BOTH cases: an
        // ethernet cable that is plugged + negotiated, and a Wi-Fi interface
        // associated/authenticated to an AP (verified against `ip link` flag
        // semantics + the ucm-mini: enp2s0 unplugged = <NO-CARRIER,...,UP>
        // operstate DOWN -> not connected; wlp3s0 associated = <...,UP,LOWER_UP>
        // operstate UP -> connected). The IP / addresses are shown separately
        // in the card rows, so the pill is purely the link state.
        const connected = (l.flags || []).includes('LOWER_UP');
        const addresses = [];
        const a = (addrs.find((x) => x.ifname === l.ifname) || {});
        for (const ai of (a.addr_info || [])) {
            if (ai.family === 'inet' || ai.family === 'inet6') {
                if (ai.scope === 'link' && ai.family === 'inet6') continue; // not displayable
                addresses.push({ family: ai.family, cidr: ai.local + '/' + ai.prefixlen });
            }
        }
        const gw = routes.find((r) => r.dev === l.ifname);
        const liveDns = dnsBy[l.ifname];
        devices.push({
            name: l.ifname, type, connected, addresses,
            members: type === 'bridge' ? (membersByMaster[l.ifname] || []) : [],
            mac: (typeof l.address === 'string' && l.address) ? l.address.toLowerCase() : null,
            gateway: (gw && gw.gateway) || null,
            // round 57: per-link DNS wins when the parse produced a
            // list for this link (the parser pre-seeds every link header
            // with [], so an empty list means "no data"). Under the
            // network-control interface bug, resolvectl CANNOT read per-link
            // data on Core (resolved runs confined; the plug D-Bus
            // grants target unconfined peers), so fall back to the
            // GLOBAL nameserver list from the resolved-managed
            // resolv.conf (the nameservice grant). A netplan
            // dns.nameservers entry for the device wins over both
            // (mergeNetplanDevices pass 3).
            dns: (liveDns && liveDns.length) ? liveDns : dnsGlobal,
            dnsGlobal,
            configured: false, netplan: null,
        });
    }
    return devices;
}

/* netplan `match:` (catch-all directive) semantics — source-verified in
   libnetplan (netplan_netdef_match_interface): a definition with NO match:
   matches ONLY its own id; one WITH a match: matches when every specified
   property fits (name = fnmatch GLOB, macaddress, driver). These helpers
   replicate that for the physical properties this app can see live
   (name + mac — the driver needs /sys, which no snap plug grants). */
function netGlobMatch(pattern, name) {
    if (typeof pattern !== 'string' || !pattern) return false;
    if (!/[*?[]/.test(pattern)) return pattern === name; // no glob chars: exact
    let re = '';
    for (let i = 0; i < pattern.length; i++) {
        const c = pattern[i];
        if (c === '*') re += '.*';
        else if (c === '?') re += '.';
        else if (c === '[') {
            const end = pattern.indexOf(']', i + 1);
            if (end > i) {
                let inner = pattern.slice(i + 1, end);
                if (inner[0] === '!') inner = '^' + inner.slice(1);
                re += '[' + inner + ']';
                i = end;
            } else re += '\\[';
        }
        else if (c === '\\' || '.+^()|{}$'.includes(c)) re += '\\' + c;
        else re += c;
    }
    return new RegExp('^' + re + '$').test(name);
}
function netDefMatches(def, name, mac) {
    const m = (def && typeof def.match === 'object' && def.match) ? def.match : null;
    if (!m) return false; // a named definition matches only its own id (name-keyed)
    if (m.name != null) {
        const pats = Array.isArray(m.name) ? m.name : [m.name];
        if (!pats.some((p) => netGlobMatch(String(p), name))) return false;
    }
    if (m.macaddress != null) {
        if (!mac) return false;
        const pats = Array.isArray(m.macaddress) ? m.macaddress : [m.macaddress];
        if (!pats.some((p) => String(p).toLowerCase() === mac)) return false;
    }
    // driver: not live-visible (needs /sys) — a match carrying a driver
    // constraint can never be evaluated here, so it does not match.
    if (m.driver != null) return false;
    return true;
}

/* Merge the netplan document's definitions over the live device list:
   pass 1 — configured=true + the netplan entry for names the doc defines.
   A netplan entry with NO live device creates NO card (catch-all
   directives like "all:", stale entries — netplan is a backend document,
   the card list is the kernel truth + the user's pending adds). A bridge
   the user created via "Add bridge" becomes a card when the kernel has it
   (after snapd applies the netplan), not before.
   pass 2 — catch-all (match:) overlay: a live device with NO named entry
   that a match: definition covers is still netplan-CONFIGURED (the default
   Core seed configures en* NICs via "all-en": {match: {name: en*}}) — the
   card shows the catch-all's values and the device's first edit starts
   from them. A named entry always wins (pass 1). */
function mergeNetplanDevices(devices, doc) {
    const net = (doc && doc.network) || {};
    const sections = ['ethernets', 'wifis', 'bridges', 'bonds', 'vlans'];
    const by = new Map(devices.map((d) => [d.name, d]));
    for (const sec of sections) {
        const m = net[sec];
        if (!m || typeof m !== 'object') continue;
        for (const [name, def] of Object.entries(m)) {
            if (!RE_NET_NAME.test(name)) continue;
            const d = by.get(name);
            if (d) { d.configured = true; d.netplan = def; }
            // no live device -> no card (see the docstring)
        }
    }
    // pass 2 — the catch-all (match:) overlay.
    for (const d of devices) {
        if (Object.prototype.hasOwnProperty.call(d, 'netplan') && d.netplan) continue;
        for (const sec of sections) {
            const m = net[sec];
            if (!m || typeof m !== 'object') continue;
            for (const [name, def] of Object.entries(m)) {
                if (name === d.name) continue; // same-id defs are pass 1's job (named win)
                if (!netDefMatches(def, d.name, d.mac)) continue;
                d.configured = true;
                d.netplan = def;
                if (sec === 'wifis') d.type = 'wifi';
                else if (sec === 'bridges' && d.type !== 'wifi') d.type = 'bridge';
                else if (sec === 'bonds' && d.type !== 'wifi') d.type = 'bond';
                else if (sec === 'vlans') d.type = 'vlan';
                break;
            }
            if (d.configured) break;
        }
    }
    // pass 3 (round 57) — the netplan DNS overlay: netplan binds DNS to
    // the DEVICE (there are no system-wide DNS settings), so a named or
    // catch-all definition carrying dns.nameservers IS this device's
    // configured resolver and wins over the live fallback (the
    // resolv.conf global list; when resolvectl works, the per-link list
    // already mirrors it — resolved applies per-link from netplan).
    for (const d of devices) {
        if (!d.netplan) continue;
        // canonical netplan key is `nameservers` (not `dns.nameservers`) —
        // see buildNetDeviceDef. Tolerate the legacy nested `dns.nameservers`
        // shape too, so a doc written by an older build still reads back.
        const nsm = d.netplan.nameservers || (d.netplan.dns && d.netplan.dns.nameservers);
        const ns = nsm && nsm.addresses;
        if (Array.isArray(ns) && ns.length) d.dns = ns.map((x) => String(x)).filter(Boolean);
    }
    // type refinement: a netplan wifis entry wins over the kernel guess, and
    // a bridges/bonds/vlans entry sets the type even for a live link.
    for (const sec of sections) {
        const m = net[sec];
        if (!m || typeof m !== 'object') continue;
        for (const name of Object.keys(m)) {
            const d = by.get(name);
            if (!d) continue;
            if (sec === 'wifis') d.type = 'wifi';
            else if (sec === 'bridges' && d.type !== 'wifi') d.type = 'bridge';
            else if (sec === 'bonds' && d.type !== 'wifi') d.type = 'bond';
            else if (sec === 'vlans') d.type = 'vlan';
        }
    }
    return devices;
}

/* ---- the netplan doc builder (pure) ------------------------------------
   cfg = { name, type: 'ethernet'|'wifi'|'bridge',
           mode: 'dhcp'|'static', address?, gateway?, dns?,
           ssid?, password?, hidden?,
           interfaces? }
   Returns { section, def } (section = the doc's device-type key). v1 scope:
   IPv4 addressing only (DHCP or a static address+gateway+DNS); Wi-Fi is
   WPA-PSK (access-points); bridges carry a member list. The def uses the
   CANONICAL netplan v2 fields (netplan-yaml.md) — addresses/gateway4/dns.
   nameservers — NOT the old round-1 ipv4.gateway4 shape. */
function buildNetDeviceDef(cfg) {
    if (!cfg || typeof cfg !== 'object') throw new Error('network config payload required');
    if (typeof cfg.name !== 'string' || !RE_NET_NAME.test(cfg.name)) {
        throw new Error('invalid device name: ' + JSON.stringify(cfg.name));
    }
    const def = {};
    const staticPart = () => {
        if (typeof cfg.address !== 'string' || !RE_IPV4_CIDR.test(cfg.address)) {
            throw new Error('IPv4 address must carry a /prefix (e.g. 192.168.1.50/24)');
        }
        def.addresses = [cfg.address];
        if (cfg.gateway) {
            if (!RE_IPV4.test(cfg.gateway)) throw new Error('gateway must be a bare IPv4 address');
            def.gateway4 = cfg.gateway;
        }
    };
    const dnsPart = () => {
        if (cfg.dns) {
            const d = (Array.isArray(cfg.dns) ? cfg.dns : [cfg.dns]).map((x) => String(x).trim()).filter(Boolean);
            if (!d.length) throw new Error('DNS servers list is empty');
            for (const x of d) if (!(RE_IPV4.test(x) || /^[0-9a-f:.]+$/i.test(x))) throw new Error('invalid DNS address: ' + x);
            // CANONICAL netplan v2 DNS key: `nameservers` DIRECTLY under the
            // interface (netplan-yaml.md: nameservers: { addresses, search }).
            // NOT `dns.nameservers` — netplan rejects an unknown key 'dns'
            // (verified against netplan 1.1.2 + the official schema), so the
            // old nested form never applied on a real device.
            if (d.length) def.nameservers = { addresses: d };
        }
    };
    if (cfg.type === 'bridge') {
        const members = Array.isArray(cfg.interfaces) ? cfg.interfaces.map((x) => String(x).trim()).filter(Boolean) : [];
        for (const x of members) if (!RE_NET_NAME.test(x)) throw new Error('invalid bridge member: ' + x);
        def.interfaces = members;
        if (cfg.mode === 'static') staticPart(); else def.dhcp4 = true;
        dnsPart();
        return { section: 'bridges', def };
    }
    if (cfg.type === 'wifi') {
        if (typeof cfg.ssid !== 'string' || !cfg.ssid.trim() || cfg.ssid.length > 32) {
            throw new Error('a Wi-Fi network name (SSID) is required');
        }
        const ap = {};
        const pw = (cfg.password == null) ? '' : String(cfg.password);
        if (pw) {
            if (pw.length < 8 || pw.length > 64) throw new Error('the Wi-Fi password must be 8-64 characters');
            ap.password = pw;
        }
        if (cfg.hidden === true) ap.hidden = true;
        def['access-points'] = { [cfg.ssid.trim()]: ap };
        if (cfg.mode === 'static') staticPart(); else def.dhcp4 = true;
        dnsPart();
        return { section: 'wifis', def };
    }
    if (cfg.type !== 'ethernet') throw new Error('unknown device type: ' + cfg.type);
    if (cfg.mode === 'static') staticPart(); else def.dhcp4 = true;
    dnsPart();
    return { section: 'ethernets', def };
}

/* Apply ONE device's netplan definition: read the current full doc, REPLACE
   just this device's entry in its section (delete it from the others), then
   write the whole document through the netplan D-Bus API (7a+) — Config/Set/
   Try/Apply with a 25s auto-revert window. NOT the snapd conf bridge: snapd's
   conf SET validateMapKeys rejects SSID map keys carrying dots/uppercase/
   spaces, which netplan itself accepts. Resolves null on success, throws
   (after a Cancel/revert) on failure. */
async function netApplyDevice(cfg) {
    const { section, def } = buildNetDeviceDef(cfg);
    // The netplan option is a JSON OBJECT, not a string (source-verified
    // snapd configcore/netplan.go: the SET path tr.Get()s the option into a
    // map[string]any and json.Marshals it to netplan — a YAML string would
    // fail the option decode; the GET path returns the option as the parsed
    // object, e.g. {"network":{...}} — exactly `snap get -d core
    // system.network.netplan.network`). getNetplan() unwraps the conf
    // response and keeps legacy YAML strings parsed.
    const cur = await getNetplan();
    const SECS = ['ethernets', 'wifis', 'bridges', 'bonds', 'vlans'];
    const curNet = (cur && yamlIsMap(cur.network)) ? cur.network : {};
    // BOILERPLATE RULE (user directive, round 55): a catch-all (match:)
    // definition is snapd/console-conf SEED boilerplate ("any en*/eth* NIC ->
    // DHCP"), NOT user configuration — and it silently configures EVERY NIC
    // it covers. So no catch-all ever survives an edit: strip all match:
    // definitions, keep only the NAMED (user's own) entries, then apply this
    // device. Consequences: a pure seed doc is thereby replaced COMPLETELY
    // by the first edit (snapd's own writer "always starts with a clean
    // config" — the new doc is {version: 2} + this device), and a doc that
    // already names devices keeps those entries while the seed catch-alls
    // go. The rule does not depend on how the doc was read (object vs legacy
    // string) — it is shape-agnostic.
    const doc = { network: JSON.parse(JSON.stringify(curNet)) };
    for (const sec of SECS) {
        const m = doc.network[sec];
        if (!yamlIsMap(m)) continue;
        for (const [id, d] of Object.entries(m)) {
            if (d && typeof d === 'object' && typeof d.match === 'object') delete m[id];
        }
        if (Object.keys(m).length === 0) delete doc.network[sec];
    }
    if (!doc.network.version) doc.network.version = 2;
    // this device leaves its other sections (it may have moved type)
    for (const sec of SECS) if (yamlIsMap(doc.network[sec])) delete doc.network[sec][cfg.name];
    if (!yamlIsMap(doc.network[section])) doc.network[section] = {};
    doc.network[section][cfg.name] = def;
    // drop sections that ended up empty (keeps the doc tidy, netplan-valid)
    for (const sec of SECS) {
        if (yamlIsMap(doc.network[sec]) && Object.keys(doc.network[sec]).length === 0) delete doc.network[sec];
    }
    // WRITE via the netplan D-Bus API, NOT the snapd conf PUT: snapd's conf SET
    // runs validateMapKeys over the whole document and rejects any map key that
    // is not lowercase-alphanumeric-dash — and a netplan access-points key IS
    // the SSID, which real networks carry dots/uppercase/spaces in ("grawert.net-
    // s"). netplan itself accepts any SSID, so we drive netplan directly over
    // io.netplan.Netplan (Config/Set/Try/Apply, see 7a+) — the interface the
    // network-setup-control plug grants and snapd uses internally. This resolves
    // on success (the apply is synchronous over D-Bus; there is no snapd change
    // to poll) and throws after a Cancel/revert on failure.
    await netplanApplyDoc(doc);
    return null;
}

/* Read the live device list merged with the netplan definitions. */
async function getNetDevices() {
    const devices = await listNetDevices();
    let doc = null;
    try { doc = await getNetplan(); } catch { doc = null; }
    return mergeNetplanDevices(devices, doc);
}

/* ------------------------------------------------------------------ *
 * 8. Timesync / NTP (the timeserver-control snap interface)
 *
 * The Network "Sync time from internet" row wires to snapd's timeserver-control
 * interface (core slot). That interface grants, via AppArmor:
 *   - org.freedesktop.timedate1.SetNTP(bool)        -> enable/disable NTP (LIVE)
 *   - org.freedesktop.DBus.Properties.Get/GetAll     -> read NTP state
 *   - rw /etc/systemd/timesyncd.conf                 -> set the NTP server
 *     (note: timesyncd only picks up a server change after it restarts/reboots)
 *
 * D-Bus is the canonical mechanism (timedatectl set-ntp is just a wrapper over
 * SetNTP, per the interface's own profile). The D-Bus call uses dbus-next; it is
 * a LAZY require (only on the real path) so the plain-node integration test and
 * the puppeteer harness never touch it — they inject a transport / use the mock.
 * ------------------------------------------------------------------ */
const TIMESYNC_CONF_DEFAULT = '/etc/systemd/timesyncd.conf';
function timesyncConfPath() { return process.env.UCM_TIMESYNC_CONF || TIMESYNC_CONF_DEFAULT; }

/* The transport is injectable so the integration test can run without a live
   system bus: __setTimesyncTransport(fn) where fn(spec) -> Promise<body array>. */
let __timesyncTransport = null;
function __setTimesyncTransport(fn) { __timesyncTransport = fn; }
function timesyncTransport(spec) {
    if (__timesyncTransport) return __timesyncTransport(spec);
    const { systemBus, Message, MessageType } = require('dbus-next');
    const bus = systemBus();
    const msg = new Message(Object.assign({}, spec, { type: MessageType.METHOD_CALL }));
    return bus.call(msg).then((r) => (r && r.body) || []);
}
/* dbus-next returns structured values as Variant {signature, value}; unwrap. */
function unwrapVariant(v) {
    return (v && typeof v === 'object' && 'value' in v && 'signature' in v) ? v.value : v;
}
const TIME_DATE_DEST = 'org.freedesktop.timedate1';
const TIME_DATE_PATH = '/org/freedesktop/timedate1';
const TIME_DATE_IFACE = 'org.freedesktop.timedate1';

/* Read the live NTP on/off. The property name varies by systemd version:
   NTPEnabled (systemd >= ~240) with NTP as an alias (older). Read whichever
   is present so it is correct on both the dev box and the Core 24 VM. */
async function timesyncNtpEnabled() {
    const body = await timesyncTransport({ destination: TIME_DATE_DEST, path: TIME_DATE_PATH,
        interface: 'org.freedesktop.DBus.Properties', member: 'GetAll', signature: 's', body: [TIME_DATE_IFACE] });
    const props = (body && body[0]) || {};
    if ('NTPEnabled' in props) return unwrapVariant(props.NTPEnabled);
    if ('NTP' in props) return unwrapVariant(props.NTP);
    return null;
}
/* Enable/disable NTP synchronously (SetNTP has no return / no async change).
   Signature is (use_ntp: b, interactive: b) — "bb" (verified by live bus
   introspection of org.freedesktop.timedate1). The 2nd arg is the polkit
   "interactive" flag; a privileged snap calls it non-interactively (false),
   and the timeserver-control interface grants SetNTP directly (no polkit). */
async function timesyncSetNtp(enabled) {
    await timesyncTransport({ destination: TIME_DATE_DEST, path: TIME_DATE_PATH,
        interface: TIME_DATE_IFACE, member: 'SetNTP', signature: 'bb', body: [ !!enabled, false ] });
}

/* ---- the timesyncd.conf NTP= line (pure helpers, unit-testable) -----------
   timesyncd reads [Time] NTP=<server>. We rewrite that ONE line (keeping the
   rest of the file, including comments, verbatim). */
function parseTimesyncNtp(text) {
    if (!text) return null;
    const m = String(text).split(/\r?\n/).find((l) => /^NTP=/.test(l));
    if (!m) return null;
    const v = m.replace(/^NTP=/, '').trim();
    return v || null;
}
function formatTimesyncNtp(text, server) {
    // Replace the NTP= line, keeping exactly one. The shipped timesyncd.conf
    // carries a commented "#NTP=" as its designated slot, so: rewrite an
    // uncommented NTP= if present, else the commented #NTP=, else append.
    // A single trailing newline (as in a real file) is preserved.
    let raw = String(text == null ? '' : text);
    const hadTrailingNL = raw.endsWith('\n');
    let lines = raw.split(/\r?\n/);
    if (lines.length && lines[lines.length - 1] === '') lines.pop(); // drop the trailing empty
    let activeIdx = -1, commentIdx = -1;
    lines.forEach((l, i) => {
        if (activeIdx === -1 && /^NTP=/.test(l)) activeIdx = i;
        else if (commentIdx === -1 && /^#\s*NTP=/.test(l)) commentIdx = i;
    });
    const at = activeIdx !== -1 ? activeIdx : commentIdx;
    const line = server ? ('NTP=' + String(server)) : '#NTP='; // clear -> commented (distro default)
    if (at !== -1) lines[at] = line; else lines.push(line);
    let out = lines.join('\n');
    if (hadTrailingNL) out += '\n';
    return out;
}

/* High-level API used by the IPC handlers (and exported for the unit test). */
async function timesyncStatus() {
    let server = null;
    try { server = parseTimesyncNtp(fs.readFileSync(timesyncConfPath(), 'utf8')); } catch { server = null; }
    let ntp = null;
    try { ntp = await timesyncNtpEnabled(); } catch { ntp = null; }
    return { ntp: ntp === null ? null : !!ntp, server: server || null };
}
async function timesyncSetEnabled(enabled) {
    if (typeof enabled !== 'boolean') throw new Error('timesync enabled must be a boolean');
    await timesyncSetNtp(enabled);
}
async function timesyncSetServer(server) {
    server = (server == null ? '' : String(server)).trim();
    if (server.length > 255) throw new Error('timeserver address too long');
    if (/\n/.test(server)) throw new Error('timeserver address is invalid');
    const cur = fs.readFileSync(timesyncConfPath(), 'utf8');
    fs.writeFileSync(timesyncConfPath(), formatTimesyncNtp(cur, server), { mode: 0o644 });
}

/* ------------------------------------------------------------------ *
 * 8b. IP forwarding (the network-control snap interface)
 *
 * The Network "IP forwarding" row flips the kernel's IPv4 + IPv6 forwarding
 * switches. There is NO core.* snapd option for it (checked the full list,
 * round 49b) and no D-Bus surface — the sanctioned mechanism is the sysctl
 * nodes, which the network-control interface grants to a strict snap:
 *   @{PROC}/sys/net/ipv{4,6}/** rw   (source @8d4d073 interfaces/builtin/
 *                                      network_control.go)
 * The nodes are root-writable files, so a plain fs.write flips them — no
 * shell-out, no /etc (the app's standing rule). The /proc state does NOT
 * survive a reboot (kernel default, usually 0), so the user's choice is
 * persisted in $SNAP_COMMON/ipforward.pref and RE-APPLIED on app startup
 * (whenReady -> ipfwdApplyPref): the console is the kiosk's primary UI and
 * is up from boot.
 * ------------------------------------------------------------------ */
const IPFWD_NODES = {
    v4: '/proc/sys/net/ipv4/ip_forward',
    v6: '/proc/sys/net/ipv6/conf/all/forwarding',
    v6default: '/proc/sys/net/ipv6/conf/default/forwarding', // new interfaces inherit
};
function ipfwdPrefPath() {
    return process.env.UCM_IPFWD_PREF || (stateDir() ? path.join(stateDir(), 'ipforward.pref') : null);
}
/* Injectable node paths — the integration test uses temp files (the dev
   container cannot exercise the real /proc nodes under confinement). */
let __ipfwdNodes = null;
function __setIpfwdNodes(n) { __ipfwdNodes = n; }
function ipfwdNodePaths() { return __ipfwdNodes || IPFWD_NODES; }
function ipfwdReadNode(p) {
    try { return fs.readFileSync(p, 'utf8').trim() === '1'; } catch { return null; }
}
function ipfwdPrefRead() {
    const p = ipfwdPrefPath();
    if (!p) return false;
    try { return fs.readFileSync(p, 'utf8').trim() === 'on'; } catch { return false; }
}
function ipfwdPrefWrite(on) {
    const p = ipfwdPrefPath();
    if (!p) return; // dev mode (no $SNAP_COMMON / state dir) — nothing durable
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, on ? 'on' : 'off', { mode: 0o600 });
}
async function ipfwdStatus() {
    const n = ipfwdNodePaths();
    const v4 = ipfwdReadNode(n.v4);
    const v6 = ipfwdReadNode(n.v6);
    return { v4, v6, on: (v4 === null || v6 === null) ? null : (v4 && v6), pref: ipfwdPrefRead() };
}
async function ipfwdSet(on) {
    if (typeof on !== 'boolean') throw new Error('ip forwarding must be a boolean');
    const n = ipfwdNodePaths();
    for (const p of Object.values(n)) {
        try { fs.writeFileSync(p, on ? '1' : '0'); }
        catch (e) { throw new Error('cannot write ' + p + ' (is the network-control interface connected?) — ' + e.message); }
    }
    ipfwdPrefWrite(on);
}
/* Re-apply the stored preference at boot. Only ever turns forwarding ON —
   turning it OFF is an explicit user action, so a stale pref can never
   surprise the user with a disabled path. Failures are non-fatal (the plug
   may not be connected, or the nodes unreadable in dev). */
async function ipfwdApplyPref() {
    try {
        if (ipfwdPrefRead()) await ipfwdSet(true);
    } catch (e) { console.error('ip forwarding boot-apply failed:', e.message); }
}

/* ------------------------------------------------------------------ *
 * 8c. Session inactivity lock timeout (configurable, round 66)
 * ------------------------------------------------------------------
 * The console locks after N minutes of inactivity. N is a user PREFERENCE
 * persisted in the state dir (the round-51 ipfwd pref idiom): one of
 * 5/10/15/30/60 minutes or 'off' (no auto-lock). 15 is the shipped default
 * (the round-1 constant) — a box with no pref file behaves EXACTLY as
 * before. getLockTimeout/setLockTimeout run in the plain-node path (the
 * integration unit-tests them); setLockTimeout ALSO re-arms the active
 * session's REAL watchdog (armLockWatchdog is bound to initElectron's
 * armInactivity), so a change is live, not just at next login.
 */
const LOCK_TIMEOUTS = ['5', '10', '15', '30', '60', 'off'];
const DEFAULT_LOCK_TIMEOUT = '15';
let armLockWatchdog = null; // bound in initElectron (armInactivity)

function lockTimeoutPrefPath() {
    return process.env.UCM_LOCK_TIMEOUT_PREF || (stateDir() ? path.join(stateDir(), 'lock-timeout.pref') : null);
}
function lockTimeoutPrefRead() {
    const p = lockTimeoutPrefPath();
    if (!p) return DEFAULT_LOCK_TIMEOUT;
    try {
        const v = fs.readFileSync(p, 'utf8').trim();
        return LOCK_TIMEOUTS.includes(v) ? v : DEFAULT_LOCK_TIMEOUT;
    } catch { return DEFAULT_LOCK_TIMEOUT; }
}
function lockTimeoutPrefWrite(v) {
    const p = lockTimeoutPrefPath();
    if (!p) return; // dev mode (no state dir) — nothing durable
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, v, { mode: 0o600 });
}
// ms for a timeout value ('off' -> null = no auto-lock).
function lockTimeoutMs(v) {
    return v === 'off' ? null : Number(v) * 60 * 1000;
}
// the CURRENT pref — read once at module load (before any session).
let lockTimeoutPref = lockTimeoutPrefRead();
function getLockTimeout() {
    return { value: lockTimeoutPref, ms: lockTimeoutMs(lockTimeoutPref), allowed: LOCK_TIMEOUTS.slice(), default: DEFAULT_LOCK_TIMEOUT };
}
/**
 * Set the inactivity lock timeout ('off' | '5' | '10' | '15' | '30' | '60').
 * Throws on an unknown value (nothing is written). Persists the pref and —
 * when a session is active — re-arms the REAL watchdog immediately, so the
 * new timeout (or "off") applies to the current session, not just the next.
 */
function setLockTimeout(v) {
    if (typeof v !== 'string' || !LOCK_TIMEOUTS.includes(v)) {
        throw new Error('invalid lock timeout: ' + JSON.stringify(v) + ' (allowed: ' + LOCK_TIMEOUTS.join(', ') + ')');
    }
    lockTimeoutPref = v;
    lockTimeoutPrefWrite(v);
    if (session.localAuthenticated && armLockWatchdog) armLockWatchdog();
    return getLockTimeout();
}

/* ------------------------------------------------------------------ *
 * 8d. Appearance (light/dark theme, round A)
 * ------------------------------------------------------------------ *
 * The app's offline preference for a dark theme. Like the lock timeout
 * (8c) it lives in $SNAP_COMMON (console-privileged, no new snap plug)
 * and is LIVE: setAppearance persists and the new value flows to the
 * renderer through statusPayload (pushed on set). The renderer maps
 * 'dark' -> <html>.is-dark (the vanilla-framework 4.x theme class; the
 * vendored bundle already carries the compiled dark token set). No UI in
 * this round — round B adds the Appearance card + toggle.
 */
const APPEARANCES = ['light', 'dark'];
const DEFAULT_APPEARANCE = 'dark'; // round T-fix13: dark is the shipped default (the kiosk is a dark-themed admin console); a stored pref still wins

function appearancePrefPath() {
    return process.env.UCM_APPEARANCE_PREF || (stateDir() ? path.join(stateDir(), 'appearance.pref') : null);
}
function appearancePrefRead() {
    const p = appearancePrefPath();
    if (!p) return DEFAULT_APPEARANCE;
    try {
        const v = fs.readFileSync(p, 'utf8').trim();
        return APPEARANCES.includes(v) ? v : DEFAULT_APPEARANCE;
    } catch { return DEFAULT_APPEARANCE; }
}
function appearancePrefWrite(v) {
    const p = appearancePrefPath();
    if (!p) return; // dev mode (no state dir) — nothing durable
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, v, { mode: 0o600 });
}
// the CURRENT pref — read once at module load (before any session).
let appearancePref = appearancePrefRead();
function getAppearance() {
    return { value: appearancePref, allowed: APPEARANCES.slice(), default: DEFAULT_APPEARANCE };
}
/**
 * Set the appearance ('light' | 'dark'). Throws on an unknown value
 * (nothing is written). Persists the pref; the new value becomes visible
 * to the renderer via the status payload (the caller pushes it).
 */
function setAppearance(v) {
    if (typeof v !== 'string' || !APPEARANCES.includes(v)) {
        throw new Error('invalid appearance: ' + JSON.stringify(v) + ' (allowed: ' + APPEARANCES.join(', ') + ')');
    }
    appearancePref = v;
    appearancePrefWrite(v);
    return getAppearance();
}

/* ------------------------------------------------------------------ *
 * 8e. Local pages (embedded localhost web UIs; round I)
 * ------------------------------------------------------------------ *
 * The user can bookmark a snap's own web UI (a localhost service) as an
 * embedded page: a Settings card manages the list (name + URL), each entry
 * becomes a SIDEBAR entry (below a separator, only when the list is
 * non-empty) whose view is a <webview> inside the app shell (the sidebar
 * stays permanently visible — the guest never replaces the chrome).
 *
 * Security boundary: only LOOPBACK URLs are allowed (http/https on
 * localhost / 127.0.0.1 / ::1, any port/path). This is a privileged,
 * always-on-top admin kiosk; embedding must not reach LAN/external hosts.
 * The guest runs sandboxed (webview guest: no preload, no node; its own
 * partition for cookies).
 *
 * Like appearance (8d) / lock timeout (8c): console-privileged, persisted
 * in $SNAP_COMMON (no new snap plug), LIVE — setLocalPages persists and the
 * new list flows to the renderer through statusPayload (pushed on set).
 * The renderer is the authority for LIST EDITS (it computes add/edit/remove
 * and sends the whole list); main.js VALIDATES every entry + uniqueness and
 * owns persistence.
 */
const LOCAL_PAGES_MAX = 10;                 // keep the sidebar sane
const LOCAL_PAGE_HOSTS = ['localhost', '127.0.0.1', '::1'];

function localPagesPrefPath() {
    return process.env.UCM_LOCAL_PAGES_PREF
        || (stateDir() ? path.join(stateDir(), 'local-pages.pref') : null);
}
function validLocalPageUrl(url) {
    let u;
    try { u = new URL(String(url)); } catch { return false; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    // the URL parser keeps the BRACKETS on an IPv6 hostname ("[::1]") — strip
    // them so "::1" matches the host list.
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    return LOCAL_PAGE_HOSTS.includes(host);
}
function validLocalPageName(name) {
    const n = String(name).trim();
    return n.length >= 1 && n.length <= 40;
}
// validate ONE entry; returns null when valid, else the human error string.
function localPageEntryError(e) {
    if (!e || typeof e !== 'object') return 'invalid entry';
    if (!validLocalPageName(e.name)) return 'invalid name';
    if (typeof e.url !== 'string' || !validLocalPageUrl(e.url)) return 'invalid url';
    return null;
}
// validate a WHOLE list; returns null when valid, else the human error string.
function localPagesError(list) {
    if (!Array.isArray(list)) return 'not a list';
    if (list.length > LOCAL_PAGES_MAX) return 'too many local pages (max ' + LOCAL_PAGES_MAX + ')';
    const names = new Set();
    for (const e of list) {
        const err = localPageEntryError(e);
        if (err) return err;
        const key = String(e.name).trim().toLowerCase();
        if (names.has(key)) return 'duplicate name: ' + key;
        names.add(key);
    }
    return null;
}
function localPagesPrefRead() {
    const p = localPagesPrefPath();
    if (!p) return [];
    try {
        const v = JSON.parse(fs.readFileSync(p, 'utf8'));
        return (Array.isArray(v) && !localPagesError(v)) ? v.map((e) => ({ name: String(e.name).trim(), url: e.url })) : [];
    } catch { return []; }
}
function localPagesPrefWrite(list) {
    const p = localPagesPrefPath();
    if (!p) return; // dev mode (no state dir) — nothing durable
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, JSON.stringify(list), { mode: 0o600 });
}
// the CURRENT list — read once at module load (before any session).
let localPages = localPagesPrefRead();
function getLocalPages() {
    return { list: localPages.map((e) => ({ name: e.name, url: e.url })), max: LOCAL_PAGES_MAX };
}
/**
 * Set the WHOLE local-pages list. Throws on any invalid entry (nothing is
 * written). Persists; the new list becomes visible to the renderer via the
 * status payload (the caller pushes it).
 */
// A hook the remote frontend (initRemote) registers to re-sync its per-app
// port proxies when the local-pages list changes. Null in the kiosk path.
let onLocalPagesChanged = null;
function setLocalPages(list) {
    const err = localPagesError(list);
    if (err) throw new Error('invalid local pages: ' + err);
    localPages = list.map((e) => ({ name: String(e.name).trim(), url: e.url }));
    localPagesPrefWrite(localPages);
    if (onLocalPagesChanged) { try { onLocalPagesChanged(localPages); } catch { /* never break the set */ } }
    return getLocalPages();
}
/**
 * Certificate-error policy for the local-page <webview> guests. Some snap web
 * UIs serve SELF-SIGNED TLS on loopback (LXD: https://127.0.0.1:8443). A
 * self-signed cert on a localhost address is a local trust decision — there is
 * no man-in-the-middle channel between the console and the loopback interface,
 * so verification adds nothing there — but the rest of the kiosk stays fully
 * verified. The SCOPE has two halves: (a) the handler is attached ONLY to the
 * guest partition session (session.fromPartition('ucm-local-pages') — the
 * <webview> guest runs in its OWN session, NOT the default one, so the kiosk's
 * own contents never see this handler); (b) within that session, only these
 * errors on a LOOPBACK request host are allowed. `details` = the session
 * 'certificate-error' payload ({url, error, certificate, mainFrame, ...});
 * returns true to proceed.
 */
const LOCAL_PAGE_CERT_ERRORS = [
    'CERT_SELF_SIGNED',
    'CERT_AUTHORITY_INVALID',   // Chromium's usual error for self-signed certs
    'CERT_COMMON_NAME_INVALID', // CN/SAN not covering the loopback address
];
function localPagesAllowSelfSignedCert(details) {
    if (!details || typeof details !== 'object') return false;
    // Chromium reports the code as 'net::ERR_CERT_...' — strip the prefix so the
    // policy matches the stable CERT_... code (VERIFIED live: a refused
    // self-signed loopback guest delivers error='net::ERR_CERT_AUTHORITY_INVALID').
    const code = String(details.error || '').replace(/^net::ERR_/, '');
    if (!LOCAL_PAGE_CERT_ERRORS.includes(code)) return false;
    try {
        const host = new URL(details.url).hostname.toLowerCase().replace(/^\[|\]$/g, '');
        return LOCAL_PAGE_HOSTS.includes(host);
    } catch { return false; }
}

/* ------------------------------------------------------------------ *
 * 8f. System page (round L): journal + refresh schedule + power
 *
 * Three backends, all console-privileged (the page sits behind the
 * local-admin gate like every other page):
 *   1. SYSTEM JOURNAL  - reads /var/log via the log-observe interface,
 *     which grants journalctl execution + /run/log/journal/** (source-
 *     verified: snapd interfaces/builtin/log_observe.go, 8d4d073). Same
 *     house idiom as ip/resolvctl (sanctioned tool, no new grant).
 *   2. REFRESH SCHEDULE - the core 'refresh.timer' option (round S+4: the
 *     ACTUAL snapd structured scheduling, timeutil.ParseSchedule). Lets the
 *     user pick weekdays (mon-fri, even nth-weekday mon5) AND a time window
 *     (range / spread ~ / split /N); event sets join with ',,'. snapd reads
 *     refresh.timer FIRST (legacy refresh.schedule is a fallback only, and is
 *     dropped here - the app is unreleased). Empty = unset = the built-in
 *     default. Written via the existing core config bridge (async change).
 *   3. POWER / SCHEDULED SHUTDOWN - org.freedesktop.login1.Manager over
 *     the system bus via dbus-next (the shutdown interface is D-BUS
 *     ONLY - source-verified, no systemctl/poweroff allowed). Signatures
 *     verified by live introspection on systemd 255 (== Ubuntu Core 24):
 *       Reboot(b) / PowerOff(b)            b = polkit "interactive" flag
 *       ScheduleShutdown(s, t)             s = mode "reboot"|"poweroff"|
 *                                           "halt"; t = ABSOLUTE
 *                                           CLOCK_REALTIME in USEC
 *       CancelScheduledShutdown() -> b
 *       property ScheduledShutdown (st)    "" + UINT64_MAX when none
 *     Logind persists the schedule to /run/systemd/shutdown/scheduled
 *     (survives app restarts) and creates /run/nologin 5 minutes before
 *     the action.
 * ------------------------------------------------------------------ */

/* ---- 1. system journal (journalctl) -------------------------------- */

const JOURNAL_PRIORITIES = ['debug', 'info', 'notice', 'warning', 'err'];

function journalPriorIndex(p) {
    if (p == null) return 0;
    const i = JOURNAL_PRIORITIES.indexOf(String(p));
    return i < 0 ? 0 : i;
}

/** Build the journalctl argv for the requested view. Pure (unit-tested).
 *   opts: { unit?, match?, pri?, lines?, follow? }
 *   lines: a POSITIVE integer = the N newest entries (-n N); null/absent
 *   = the FULL journal (no -n). unit/grep/priority ALWAYS apply to the
 *   whole journal, not just the tail - a search or a unit filter must
 *   reach entries from long ago (the "why did the unit fail on first
 *   start after boot" case), so -n only ever LIMITS the unfiltered view. */
function journalArgs(opts) {
    const o = opts || {};
    const args = ['--no-pager', '--output=short-iso'];
    // -n N = the N newest entries; OMITTED (lines null/absent) = the FULL journal.
    // A unit / grep / priority filter ALWAYS searches the full journal (round O) -
    // -n only ever limits the UNFILTERED tail, so a search never misses an older
    // entry. v255 prints -n N (with or without -g) oldest-first = the terminal
    // order; the renderer keeps it as-is. (No --no-legend: not available on every
    // systemd - journalTail drops the legend line itself.)
    if (o.lines != null) {
        // 0 / junk -> the shipped 200 default (a fresh read must return data);
        // 100000 cap: the bounded view is a TAIL - an absurd -n is a typo.
        // null is NOT clamped: null = unlimited (the full journal, round O).
        const n = Math.max(1, Math.min(100000, parseInt(o.lines, 10) || 200));
        args.push('-n', String(n));
    }
    if (o.follow) args.push('-f');
    const pri = journalPriorIndex(o.pri);
    if (pri > 0) args.push('-p', JOURNAL_PRIORITIES[pri]);
    if (o.unit) args.push('-u', String(o.unit));
    if (o.match) {
        // The match text is a journalctl GREP PATTERN (-g/--grep, v255): it is
        // matched against the MESSAGE field (PCRE2, case-insensitive by
        // default) — the manpage's "grep features" option. It is NOT a
        // positional MATCH: bare words are invalid there (a positional match
        // needs the FIELD=value form — 'journalctl systemd' -> "Failed to add
        // match: Invalid argument"), which is exactly the error a free-typed
        // pattern produced. With -g, -n N: v255 seeks internally reversed but
        // PRINTS oldest-first (verified live) — the terminal order is kept.
        args.push('-g', String(o.match));
    }
    return args;
}

/* Injectable binary path (the integration test swaps in a stub script). */
let __journalBinary = null;
function __setJournalBinary(p) { __journalBinary = p || null; }

/* Injectable read timeouts (the integration test shrinks them to force the
   kill paths). Fast = a bounded tail; slow = an unbounded full-journal read
   (round O: the whole journal can stream for a while on a big box). */
let __journalTimeoutFast = 8000;
let __journalTimeoutSlow = 60000;
function __setJournalTimeouts(fast, slow) {
    if (fast) __journalTimeoutFast = fast;
    if (slow) __journalTimeoutSlow = slow;
}
function journalBinary() { return __journalBinary || 'journalctl'; }

/* A running follow (journalctl -f) child. One at a time; killed on a new
   follow, on stop, and when the main window closes. */
let __journalFollow = null;
function journalFollowKill() {
    if (__journalFollow) {
        try { __journalFollow.kill('SIGTERM'); } catch { /* already gone */ }
        __journalFollow = null;
    }
}

async function journalTail(opts) {
    const { execFile } = require('child_process');
    return new Promise((resolve) => {
        let settled = false;
        const done = (r) => { if (!settled) { settled = true; resolve(r); } };
        // Timeout: a BOUNDED tail (-n N) is fast (the journal is indexed); an
        // UNBOUNDED full-journal read streams the WHOLE journal and can take
        // tens of seconds on a big box, so it gets a longer budget (round O).
        const bounded = opts && opts.lines != null;
        const tmo = bounded ? __journalTimeoutFast : __journalTimeoutSlow;
        try {
            execFile(journalBinary(), journalArgs(opts), { encoding: 'utf8', timeout: tmo },
                (err, stdout, stderr) => {
                    // err = a non-zero exit (unknown unit, unreadable journal)
                    // or the 8s timeout kill; err=null with empty stdout = an
                    // empty match (fine).
                    const error = err ? String(err.message || err) : (stderr ? String(stderr) : '');
                    // Drop the journal LEGEND line ('-- Journal begins at ... --') -
                    // it models the --no-legend flag, which is not portable across
                    // systemd versions. A real entry never starts with '--'.
                    const lines = String(stdout || '').split('\n').filter((l) => l.length && !l.startsWith('--'));
                    done({ ok: !err, lines: lines, error: error });
                });
        } catch (e) {
            done({ ok: false, lines: [], error: String((e && e.message) || e) });
        }
    });
}

function journalFollow(opts, onLine, onDone) {
    journalFollowKill();
    const { spawn } = require('child_process');
    let child;
    try {
        child = spawn(journalBinary(), journalArgs(Object.assign({}, opts, { follow: true })), { encoding: 'utf8' });
    } catch (e) {
        if (onDone) onDone(String((e && e.message) || e));
        return;
    }
    let buf = '';
    child.stdout.on('data', (d) => {
        buf += d;
        let i;
        while ((i = buf.indexOf('\n')) >= 0) {
            const line = buf.slice(0, i);
            buf = buf.slice(i + 1);
            if (line.length && onLine) onLine(line);
        }
    });
    child.on('error', (e) => { if (onDone) onDone(String((e && e.message) || e)); });
    child.on('close', (code) => { buf = ''; if (onDone) onDone(null, code); });
    __journalFollow = child;
    return child;
}

/* ---- 2. snapd refresh SCHEDULE — the STRUCTURED refresh.timer option -------
   (round S+4: the user asked to switch from the LEGACY refresh.schedule
   (time-windows-per-day only) to the ACTUAL snapd scheduling mechanism.
   Source-verified against snapd timeutil/schedule.go ParseSchedule +
   overlord/configstate/configcore/refresh.go + overlord/snapstate/autorefresh.go
   getRefreshScheduleConf.)

   snapd reads core.refresh.timer FIRST; only if it is EMPTY does it fall back to
   the legacy core.refresh.schedule (windows-only). This app is UNRELEASED, so per
   the user the legacy path is DROPPED: refresh.timer is the single source of
   truth. Writing a timer value makes snapd ignore any legacy refresh.schedule.

   GRAMMAR (ParseSchedule) — a comma-separated list of EVENT SETS, where the
   separator between event sets is TWO commas (",,"). Each event set is
   [weekdays][,][time window]:
     weekdays : day | day[-day]  where day = mon|tue|wed|thu|fri|sat|sun,
                optionally with a week-position digit 1-5 (mon5 = the 5th
                Monday; mon2-tue = 2nd Monday through the following Tuesday).
                Ranges may wrap (fri-mon). A weekday with ONLY a position
                (mon1) means that single day.
     time     : HH:MM | HH:MM-HH:MM (range) | HH:MM~HH:MM (spread randomly
                inside) | whole-day "-" or "~" | any of these with /N (split the
                window into N sub-windows). Hours 0-23 (24:00 is a valid END
                only), minutes 0-59, an optional leading zero on the hour.
     weekday and time fragments may BOTH appear in one set, in that order
     (mon-fri,09:00-17:00). Multiple sets join with ",,".
   Special values: "" = unset (the built-in default) and "managed" = an external
   snap drives the refreshes (both are ACCEPTED states; user INPUT is always the
   grammar, never "managed"). */

const RE_CLOCK = /^([0-9]|0[0-9]|1[0-9]|2[0-3]):([0-5][0-9])$|^24:00$/;
const WEEKDAYS = { sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6 };

function parseClock(s) {
    if (!RE_CLOCK.test(s)) return null; // null = not a valid clock
    return true; // we only need VALIDITY (the port never computes a time)
}
function parseTimerWeekday(s) {
    const l = s.length;
    if (l !== 3 && l !== 4) return null;
    const day = s.slice(0, 3);
    let pos = 0;
    if (l === 4) {
        const v = parseInt(s.slice(3), 10);
        if (isNaN(v) || v < 1 || v > 5) return null;
        pos = v;
    }
    if (!(day in WEEKDAYS)) return null;
    return { day, pos };
}
function parseTimerWeekSpan(s) {
    const split = s.split('-');
    if (split.length > 2) return null;
    const start = parseTimerWeekday(split[0]);
    if (!start) return null;
    let end = start;
    if (split.length === 2) {
        end = parseTimerWeekday(split[1]);
        if (!end) return null;
    }
    // snapd: both positions set -> the end position must be >= the start position,
    // and a NON-single span with two positions degrades the end to EveryWeek.
    if (start.pos !== 0 && end.pos !== 0) {
        if (end.pos < start.pos) return null;
    }
    return { start, end };
}
function parseTimerClockSpan(s) {
    // timespan = time ("-" / "~") time [ "/" N ]; or the whole-day tokens "-" / "~"
    // (each optionally followed by "/N").
    let rest = s;
    let splitCount = 0;
    const ci = rest.indexOf('/');
    if (ci >= 0) {
        if (rest.indexOf('/', ci + 1) >= 0) return null; // at most one '/'
        const countStr = rest.slice(ci + 1);
        const c = parseInt(countStr, 10);
        if (isNaN(c) || String(c) !== countStr || c === 0) return null; // positive integer
        splitCount = c;
        rest = rest.slice(0, ci);
    }
    const norm = rest.includes('~') ? rest.replace('~', '-') : rest;
    if (norm === '-') return true; // whole day (optionally split)
    if (norm.includes('-')) {
        const parts = norm.split('-');
        if (parts.length !== 2) return null;
        if (!parseClock(parts[0]) || !parseClock(parts[1])) return null;
        return true;
    }
    return parseClock(norm);
}
function parseTimerEventSet(s) {
    const fragments = s.split(',');
    if (fragments.length === 1) {
        // a lone fragment is EITHER a week span or a clock span
        if (s.includes(':')) {
            if (!parseTimerClockSpan(s)) return false;
            return true;
        }
        if (!parseTimerWeekSpan(s)) return false;
        return true;
    }
    let expectTime = false;
    for (const frag of fragments) {
        if (frag.length === 0) return false;
        if (frag.includes(':')) {
            if (!parseTimerClockSpan(frag)) return false;
            expectTime = true;
        } else if (!expectTime) {
            if (!parseTimerWeekSpan(frag)) return false;
        } else {
            return false; // a weekday fragment after a time fragment
        }
    }
    return true;
}
// PURE (unit-tested): mirrors snapd timeutil.ParseSchedule EXACTLY. "managed" is
// NOT a grammar value (it is the external-management reserved token) so it is
// rejected here; the ACCEPTED-state check ("" or "managed") lives in
// isRefreshTimerAccepted.
function validRefreshTimer(s) {
    if (typeof s !== 'string') return false;
    s = s.trim();
    if (s === '' || s === 'managed') return false;
    const sets = s.split(',,');
    for (const set of sets) {
        if (!parseTimerEventSet(set)) return false;
    }
    return true;
}
// The ACCEPTED states for the option: empty (the built-in default) OR a valid
// structured timer OR "managed". (This is what the read-back / UI-valid flag uses.)
function isRefreshTimerAccepted(s) {
    if (s == null) return true; // null = option absent = the default
    const t = String(s).trim();
    if (t === '') return true;
    if (t === 'managed') return true;
    return validRefreshTimer(t);
}
/* Read the CURRENT refresh.timer (shape-robust: the full-doc and the
   { 'refresh.timer': v } single-key shapes both work; the netplan-merged doc
   nests under network). */
function refreshTimerFromDoc(doc) {
    if (!doc || typeof doc !== 'object') return null;
    if (typeof doc['refresh.timer'] === 'string') return doc['refresh.timer'];
    if (doc.refresh && typeof doc.refresh === 'object' && typeof doc.refresh.timer === 'string') return doc.refresh.timer;
    if (doc.network && typeof doc.network === 'object' && typeof doc.network['refresh.timer'] === 'string') return doc.network['refresh.timer'];
    return null;
}
async function refreshTimerRead() {
    const doc = await getSnapConfig('core');
    return refreshTimerFromDoc(doc);
}
async function refreshTimerWrite(value) {
    // '' = clear the option (snapd's Set drops empty-string scalars -> the
    // built-in default applies again). Writing a non-empty timer is enough:
    // snapd reads refresh.timer first and IGNORES the legacy refresh.schedule,
    // so we do not need to (and must not) touch the legacy option.
    return setSnapConfig('core', { 'refresh.timer': value });
}

/* ---- 2c. MEMORY card (round MEM: the System page's /tmp + swap sizes) ----
   The core config options `tmp.size` + `swap.size` (snapd configcore/tmp.go +
   swap.go @8d4d073, source-verified):
     tmp.size  = "" (unset) or a quantity.ParseSize string -> writes the
                 tmp.mount systemd override + remounts /tmp. UNSET = the
                 tmpfs(5) default: 50% of RAM. The validator accepts a
                 PARSEABLE size >= 16 MiB (0 = unlimited parses but is never
                 offered by the UI - unbounded /tmp is not a kiosk setting).
                 Grammar (gadget/quantity/size.go SplitUnit): INTEGER + unit
                 B|M|G (bytes | MiB | GiB). NO decimals (the splitter takes a
                 digit-only prefix), NO %, NO K/T.
     swap.size = "" (unset) or a size string -> writes
                 /etc/default/swapfile (FILE=/var/tmp/swapfile.swp
                 SIZE=<MiB>) + restarts swapfile.service. UNSET or 0 = no swap
                 file (fresh Core ships none). The validator: >= 0 and an
                 INTEGER number of MEGABYTES (sz % 1MiB == 0) - a bare-bytes
                 value only passes when it is an exact MiB multiple, so the UI
                 offers M/G options + a custom field checked against the rule.
   The write rides the existing conf bridge: confInferType mirrors `snap set`
   (clientutil.ParseConfigValues default mode, JSON-parses the scalar), so
   "0" lands as the NUMBER 0 and "512M" as the STRING "512M" - byte-identical
   to `snap set core swap.size=0` / `snap set core tmp.size=512M`. Both render
   back to the same string in coreCfg (var any + %v), so the read never
   surprises. UNSET is written as '' (the refresh.timer idiom: snapd DROPS
   empty-string scalars -> the key is removed -> the built-in default applies:
   50% of RAM / no swap file).
   The size GRAMMAR + per-option rules live here (pure, unit-tested in the
   integration suite); the renderer mirrors them client-side so a bad value is
   rejected BEFORE the IPC (same idiom as validRefreshTimer/validRefreshScheduleUi).
   The READ is shape-robust like refreshTimerFromDoc: the LIVE core doc stores
   dotted keys NESTED ({tmp:{size}, swap:{size}}); a flat dotted-key shape is
   tolerated too. Values arrive string|number|null; absent/null = unset. */
/* The accepted size GRAMMAR (gadget/quantity/size.go SplitUnit @8d4d073):
   an INTEGER (digits only - no sign, no decimals, no spaces) + optional unit
   B|M|G (bytes | MiB | GiB). '%' is NOT accepted (the tmp validator has a
   TODO for it), nor K/T. memSizeToMiB -> MiB as a number (fractional for a
   bare-bytes value), or -1 when the string is not parseable at all. */
const MEM_SIZE_RE = /^([0-9]+)([BMG])?$/;
function memSizeToMiB(v) {
    const m = String(v).match(MEM_SIZE_RE);
    if (!m) return -1;
    const n = Number(m[1]);
    if (!Number.isSafeInteger(n)) return -1;
    const u = m[2] || 'B';
    if (u === 'M') return n;
    if (u === 'G') return n * 1024;
    return n / 1048576;
}
/* The per-option rules (snapd configcore @8d4d073):
   tmp.size  (tmp.go validTmpfsSize):  '' (unset = 50% RAM) OK; a parseable
              size OK when it is 0 (unlimited) or >= 16 MiB.
   swap.size (swap.go parseAndValidateSwapSize): '' (unset = no swap file) OK;
              a parseable size OK when it is an INTEGER number of MiB (>= 0;
              0 = no swap). */
function memTmpValid(v) {
    if (v === '') return true;
    const mb = memSizeToMiB(v);
    return mb >= 0 && (mb === 0 || mb >= 16);
}
function memSwapValid(v) {
    if (v === '') return true;
    const mb = memSizeToMiB(v);
    return mb >= 0 && Number.isInteger(mb);
}
function memFieldFromDoc(doc, field) {
    // Shape-robust like refreshTimerFromDoc: the LIVE core doc stores dotted
    // keys NESTED ({tmp:{size}}); a flat scalar ({tmp:'1G'}) or a literal
    // dotted key ({'tmp.size':'1G'}) shape is tolerated too.
    if (!doc || typeof doc !== 'object') return null;
    const dotted = field + '.size';
    if (typeof doc[dotted] === 'string' || typeof doc[dotted] === 'number') return doc[dotted];
    if (typeof doc[field] === 'string' || typeof doc[field] === 'number') return doc[field];
    if (doc[field] && typeof doc[field] === 'object') {
        const inner = doc[field].size;
        if (typeof inner === 'string' || typeof inner === 'number') return inner;
    }
    return null;
}
async function memoryRead() {
    const doc = await getSnapConfig('core');
    return { tmp: memFieldFromDoc(doc, 'tmp'), swap: memFieldFromDoc(doc, 'swap') };
}
async function memoryWrite(field, value) {
    if (field !== 'tmp' && field !== 'swap') throw new Error('invalid memory field: ' + JSON.stringify(field));
    if (typeof value !== 'string') throw new Error('memory size must be a string');
    const okv = field === 'tmp' ? memTmpValid(value) : memSwapValid(value);
    if (!okv) throw new Error(field + '.size value not accepted by snapd: ' + JSON.stringify(value));
    return setSnapConfig('core', { [field + '.size']: value });
}

/* ---- 2d. JOURNAL card (round JRN: the core journal.persistent option) ----
   The System page's Journal card gets a "Persistent journal" p-switch. snapd
   (configcore/journal.go @8d4d073, source-verified):
     "true"  -> creates /var/log/journal (with a .snapd-created marker) and
                signals journald (USR1) -> the journal is written to DISK and
                survives reboots.
     "false" -> removes /var/log/journal, but ONLY if snapd created it (the
                marker is present); a foreign dir is left in place and the
                change FAILS (the negative toast surfaces that).
     "" (unset) -> the handler is a NO-OP (return nil) - it neither creates
                nor removes the dir.
   So the switch maps ON -> 'true', OFF -> 'false' (NEVER '': an ON->OFF that
   sent '' would leave the dir in place and the switch would lie). The READ
   normalizes the stored value ('true'|'false'|number 0/1|absent) to a boolean
   (absent = false = the fresh-Core volatile default). confInferType mirrors
   `snap set`, so 'true' lands as the BOOLEAN true (byte-identical to
   `snap set core journal.persistent=true`); coreCfg renders it back as "true". */
function journalFieldFromDoc(doc) {
    // Shape-robust + type-robust: the LIVE core doc stores the dotted key
    // NESTED ({journal:{persistent}}); a flat scalar ({journal:'true'}) or a
    // literal dotted key ({'journal.persistent':true}) is tolerated. The value
    // may be a BOOLEAN (what `snap set` / confInferType stores), the strings
    // 'true'/'false', or a number - all resolve; absent = null.
    if (!doc || typeof doc !== 'object') return null;
    const isVal = (x) => x === true || x === false || typeof x === 'string' || typeof x === 'number';
    if (isVal(doc['journal.persistent'])) return doc['journal.persistent'];
    if (isVal(doc.journal)) return doc.journal;
    if (doc.journal && typeof doc.journal === 'object' && isVal(doc.journal.persistent)) return doc.journal.persistent;
    return null;
}
async function journalRead() {
    const doc = await getSnapConfig('core');
    return { persistent: journalFieldFromDoc(doc) };
}
async function journalWrite(value) {
    if (value !== 'true' && value !== 'false') throw new Error('journal.persistent must be "true" or "false"');
    return setSnapConfig('core', { 'journal.persistent': value });
}

/* ---- 2e. RECOVERY card (round RCV: the `snap reboot` frontend) ----
   snapd (cmd/snapd/cli/cmd_reboot.go + client/systems.go @8d4d073,
   source-verified): `snap reboot [--recover|--factory-reset]` calls
   RebootToSystem(systemLabel='', mode) -> POST /v2/systems (no trailing
   body { action:'reboot', mode } (Content-Type application/json). The daemon
   (daemon/api_systems.go postSystemActionReboot) routes action 'reboot' to
   DeviceManager.Reboot(label, mode): an empty label selects the DEFAULT
   recovery system for the 'recover' / 'factory-reset' modes, then requests
   restart.RestartSystemNow — the device reboots almost immediately.
   Semantics:
     mode 'recover'        = boot the default recovery system's recovery mode
                             (the standard recovery UI: maintenance, logs,
                             reinstall, reset entry point).
     mode 'factory-reset'  = boot the factory-reset mode (wipes the data
                             partition / resets the device — the destructive
                             path, confirm-gated in the renderer).
   Auth: rootAccess{} (root/polkit; the app's kiosk socket peer is root, the
   same path every other privileged write rides — A() carries the store
   macaroon when present, null otherwise).
   IMPORTANT timing: the daemon answers 200 (SyncResponse) and the device goes
   down a moment later, so the socket request can fail at the transport level
   (ECONNRESET/EPIPE) AFTER the reboot was accepted. recoveryBoot() treats a
   transport-level failure as "reboot started" (returns true) and only throws
   on a REAL snapd error response (4xx/5xx: unsupported mode, degraded,
   invalid body) — the renderer distinguishes the two (toast + overlay vs
   negative toast). */
const RECOVERY_MODES = ['recover', 'factory-reset'];
async function recoveryBoot(mode) {
    if (!RECOVERY_MODES.includes(mode)) throw new Error('invalid recovery mode: ' + JSON.stringify(mode));
    try {
        // WIRE PATH: '/v2/systems' with NO trailing slash. The CLI builds
        // '/v2/systems/'+label (label=='' -> '/v2/systems/') but its raw() path.Join
        // CLEANS the trailing slash, so the CLI's actual on-the-wire path is
        // '/v2/systems' -- and the daemon's router (gorilla/mux, no StrictSlash)
        // 404s the trailing-slash form. Sending it verbatim was the live 'not
        // found' bug (measured: mux repro + device 404; both CLI actions work).
        await snapdRequest('POST', '/v2/systems', { body: { action: 'reboot', mode }, auth: A(), timeout: SOCKET_TIMEOUT_MS });
        return true;
    } catch (e) {
        // A snapd ERROR RESPONSE (SnapdError: bad mode, degraded, ...) or a
        // dead socket (ENOENT/ECONNREFUSED = snapd not listening -> the
        // request was never accepted) -> surface the error.
        if (e && (e.name === 'SnapdError' || e.code === 'ENOENT' || e.code === 'ECONNREFUSED')) throw e;
        // Otherwise the request was SENT and the socket went away or the
        // response was cut: the daemon accepted the reboot and the device is
        // going down (ECONNRESET/EPIPE/EPROTO on the UDS, or the 15s wait
        // expires while it restarts) -> report "started".
        return true;
    }
}

/* ---- 2b. global refresh HOLD (round S: the 'Pause auto-refresh' toggle) ----
   This is the REST equivalent of `snap refresh --hold` / `--unhold` (no snap
   names = hold ALL snaps' auto-refresh). Source-verified against snapd
   (cmd/snapd/cli/cmd_snap_op.go holdRefreshes() + client/snap_op.go
   doMultiSnapActionFull + daemon/api_snaps.go):
     hold   = POST /v2/snaps  { action:'hold',   snaps:[], time:'forever',
                                 hold-level:'auto-refresh' }
     unhold = POST /v2/snaps  { action:'unhold', snaps:[] }
   ('forever' is the CLI's own indefinite token; a DURATION would be an RFC3339
   timestamp, but the toggle is ON/OFF, so 'forever' is exactly right. The
   per-snap 'general' level is the NAMED-snaps form - NOT what a global
   --hold does.) Both return an async snapd CHANGE id (the renderer settles it
   like every other change, with the negative-toast-on-failed idiom).
   The LIVE state is read back from sysinfo: GET /v2/system-info carries
   result.refresh.hold = '' (no hold) or an RFC3339 hold-until timestamp
   (client/client.go RefreshInfo; 'forever' arrives as a distant ~100-year
   timestamp, so ANY non-empty value = held). The card's toggle must reflect
   a hold set OUTSIDE the app (the CLI, a snap) too - hence the sysinfo read,
   not our own state. */

// Test seam (integration): inject a fake sysinfo read so refreshHoldRead's
// path can be unit-tested without the socket (models the getSystemInfo shape,
// including the UNWRAPPED result at info.refresh, not info.result.refresh).
let __systemInfoFn = null;
function __setSystemInfoFn(fn) { __systemInfoFn = fn; }

// PURE (unit-tested): is a sysinfo refresh.hold value an ACTIVE hold?
function refreshHoldActive(hold) {
    return hold != null && String(hold).trim() !== '';
}

async function refreshHoldRead() {
    // snapdRequest returns the UNWRAPPED result (like getSnapConfig does) -
    // the refresh info is at result.refresh, i.e. info.refresh here.
    const info = await (__systemInfoFn || getSystemInfo)();
    const hold = info && info.refresh ? info.refresh.hold : undefined;
    return { active: refreshHoldActive(hold), hold: hold == null ? '' : String(hold) };
}

async function setGlobalRefreshHold(hold) {
    // The GLOBAL (all-snaps) auto-refresh hold - the multi-snap REST path
    // POST /v2/snaps (NOT the single-snap /v2/snaps/<name> that snapAction
    // uses). hold=true -> 'forever' auto-refresh hold (== `snap refresh
    // --hold`); hold=false -> remove it (== `snap refresh --unhold`).
    if (hold) {
        return snapdRequest('POST', '/v2/snaps',
            { body: { action: 'hold', snaps: [], time: 'forever', 'hold-level': 'auto-refresh' }, auth: A() });
    }
    return snapdRequest('POST', '/v2/snaps',
            { body: { action: 'unhold', snaps: [] }, auth: A() });
}

// Round S+2: the 'Refresh now' button. The REST equivalent of `snap refresh`
// with NO snap names = refresh ALL installed snaps' auto-refresh. Source-
// verified against snapd (cmd/snapd/cli/cmd_snap_op.go refreshMany([]) ->
// client.RefreshMany -> doMultiSnapAction('refresh', [], {}, {}); every
// multiActionData field is omitempty, so the on-the-wire body is EXACTLY
// { action:'refresh' } - the empty snaps list is dropped). The daemon routes
// action 'refresh' with no names to snapUpdateMany, which refreshes every
// installed snap (and is a clean no-op change when nothing is pending). It
// returns an ASYNC change id - the renderer settles it like every other
// write. Same multi-action POST /v2/snaps path as the hold (no new plug).
async function setGlobalRefreshNow() {
    return snapdRequest('POST', '/v2/snaps',
        { body: { action: 'refresh' }, auth: A() });
}

/* ------------------------------------------------------------------ *
 * 8g. Time card (round T): manual time + timezone (the topbar clock is
 * PERMANENT — the round-T toggle was removed in T-fix8)
 *
 * The user asked for a "Time" card on the System page (between the
 * refresh schedule and power) with: a manual SET-TIME control, a
 * timezone picker, and a toggle for the topbar clock. The toggle was
 * removed in T-fix8 (bug 3) — the topbar clock is now permanent.
 *
 * MECHANISMS (all source-verified against local snapd @8d4d073 in
 * container snapd-sign-patch /root/snapd — the standing rule):
 *
 * (a) SET-TIME = timedated D-Bus SetTime. There is NO snapd option for
 *     the wall clock (the refresh/schedule/timer/hold options cover
 *     auto-refresh only), so this is the one mechanism that needs a
 *     NEW plug: time-control (interfaces/builtin/time_control.go —
 *     grants Set{Time,LocalRTC} + capability sys_time + RTC access;
 *     deny-auto-connection: true, like the other plugs). Signature
 *     verified against the live bus (busctl introspect + a
 *     dbus-next marshal probe of THIS app's dependency):
 *       SetTime(xbb) = (usec: uint64-UTC, monotonic-serial: uint64,
 *                        interactive: bool)  -> body [usec, 0, false]
 *     The uint64 is sent as a JS NUMBER (the read side arrives as a
 *     BigInt — see timeNowUsec — but the WRITE marshals fine as a
 *     number; the value is a 1.79e15-era usec, far inside the
 *     2^53-safe range).
 *
 * (b) GATE = the live NTP state (timedate1 Properties.Get NTPEnabled,
 *     the same read the Network "Sync time from internet" toggle
 *     uses). If NTP is ON, manual time-setting is refused — with
 *     time sync active, a manual set is meaningless (it gets
 *     overwritten on the next sync). Checked in the renderer (the
 *     rows grey out) AND re-checked here at write time (robust
 *     against a CLI flip between page load and click).
 *
 * (c) TIMEZONE WRITE = the snapd option core.system.timezone (an
 *     EXTERNAL config, configcore/timezone.go: the daemon itself runs
 *     "timedatectl set-timezone <zone>" as the configure handler —
 *     so the app does a PLAIN core conf PUT over the existing snapd
 *     UDS and does NOT need the timezone-control plug for writing,
 *     and does not shell out itself). Validation mirrors snapd's
 *     validTimezone regexp.
 *
 * (d) TIMEZONE LIST = the bundled IANA list (build/data/timezones.json,
 *     captured from "timedatectl list-timezones" on Core 24 = the
 *     VM's tzdata; every entry matches snapd's validTimezone regexp —
 *     snapd would reject a zone name at configure time anyway).
 *     Bundling needs NO plug and NO D-Bus dependency (the
 *     timezone-control ListTimezones grant exists but would be a
 *     second plug for zero benefit).
 *
 * (e) TIMEZONE READ (the CURRENT zone) = timedate1 Properties.Get
 *     Timezone — already granted by the EXISTING timeserver-control
 *     plug (Get{,All} on timedate1), so no new plug.
 *
 * (f) TOPBAR CLOCK = PERMANENT (round-T-fix8): the "Show clock in top
 *     bar" toggle + pref + IPC were removed after bug-3; the clock is
 *     always shown in the page title and the renderer updates it every
 *     second from new Date() (the local time of the OS). No main-side
 *     state, no status-payload field, no IPC.
 * ------------------------------------------------------------------ */
/* The IANA zone list (bundled — see 8g(d)). */
function timeZonesPath() {
    return process.env.UCM_TIMEZONES || path.join(__dirname, 'build', 'data', 'timezones.json');
}
let TIMEZONES_CACHE = null;
function listTimezones() {
    if (TIMEZONES_CACHE) return TIMEZONES_CACHE;
    let raw;
    try { raw = JSON.parse(fs.readFileSync(timeZonesPath(), 'utf8')); }
    catch (e) {
        // the bundled list is missing/corrupt — degrade to an EMPTY list (the
        // picker stays usable). A missing data file must NOT throw: that would
        // blank the whole time read. (round-T-fix bug 2)
        console.error('listTimezones: no usable bundled zone list (' + timeZonesPath() + '): ' + String((e && e.message) || e));
        TIMEZONES_CACHE = [];
        return TIMEZONES_CACHE;
    }
    if (!Array.isArray(raw) || raw.some((z) => typeof z !== 'string' || z.trim() === '')) raw = [];
    TIMEZONES_CACHE = raw.slice().sort();
    return TIMEZONES_CACHE;
}
/* test seam: point the zone list at a different file (integration tests). */
function __setTimeZonesFile(p) { process.env.UCM_TIMEZONES = p || null; TIMEZONES_CACHE = null; }
/* snapd's validTimezone (configcore/timezone.go) — the daemon re-validates
   at configure time, but the app rejects junk BEFORE the IPC round-trip. */
const RE_TIMEZONE = /^[a-zA-Z0-9+_-]+(\/[a-zA-Z0-9+_-]+)?(\/[a-zA-Z0-9+_-]+)?$/;
function timezoneValid(zone) {
    return typeof zone === 'string' && RE_TIMEZONE.test(zone) && zone.split('/').length <= 3;
}

/* (e) the CURRENT timezone — timedate1 Properties.Get (granted by the
   existing timeserver-control plug: Get{,All} on timedate1). */
/* The live timedate1 properties in ONE call — Properties.Get**All** (signature
   "s", body [iface]) returning { Prop: Variant, ... }. Properties.Get (signature
   "ss", body [iface, prop]) is REJECTED by systemd on this bus ("Unknown
   interface org.freedesktop.timedate1 or property …") — the round-T bug.
   GetAll is the idiom the already-working Network "Sync time from internet"
   toggle (timesyncNtpEnabled) uses, and it is granted by BOTH timeserver-
   control AND time-control, so it is safe under either plug. (round-T-fix bug 1) */
async function timedateAllProps() {
    const body = await timesyncTransport({ destination: TIME_DATE_DEST, path: TIME_DATE_PATH,
        interface: 'org.freedesktop.DBus.Properties', member: 'GetAll', signature: 's',
        body: [TIME_DATE_IFACE] });
    return (body && body[0]) || {};
}
async function timeNowZone() {
    const p = await timedateAllProps();
    return (p.Timezone != null) ? String(unwrapVariant(p.Timezone)) : null;
}
async function timeNowUsec() {
    const p = await timedateAllProps();
    if (p.TimeUSec == null) return null;
    // the read-side uint64 arrives as a BigInt (JSON.stringify throws) —
    // String() first, then Number (safe: ~1.79e15 usec is inside 2^53).
    return Number(String(unwrapVariant(p.TimeUSec)));
}
async function timeNtpEnabled() {
    const p = await timedateAllProps();
    if (p.NTPEnabled != null) return !!unwrapVariant(p.NTPEnabled);
    if (p.NTP != null) return !!unwrapVariant(p.NTP); // older-systemd alias
    return null;
}
/* (a)+(b) manual set: re-check the gate HERE (a CLI could have enabled
   NTP after the page loaded) + the exact xbb SetTime body. */
async function timeSet(value) {
    if (!Number.isFinite(value)) throw new Error('invalid time: ' + JSON.stringify(value));
    if (await timeNtpEnabled()) {
        throw new Error('time sync is ON — turn it off on the Network page to set the time manually');
    }
    await timesyncTransport({ destination: TIME_DATE_DEST, path: TIME_DATE_PATH,
        interface: TIME_DATE_IFACE, member: 'SetTime', signature: 'xbb',
        body: [Math.round(value), 0, false] });
    return { ok: true };
}
/* (c) timezone: plain core conf — snapd runs timedatectl itself. */
async function timezoneRead() {
    const res = await getSnapConfig('core', 'system.timezone');
    return (res && typeof res === 'object' && 'system.timezone' in res) ? res['system.timezone'] : null;
}
async function timezoneWrite(zone) {
    zone = (zone == null ? '' : String(zone)).trim();
    if (!timezoneValid(zone)) throw new Error('invalid timezone: ' + JSON.stringify(zone));
    await setSnapConfig('core', { 'system.timezone': zone });
    return zone;
}

/* ---- 3. power / scheduled shutdown (login1 over D-Bus) --------------- */

let __login1Transport = null;
function __setLogin1Transport(fn) { __login1Transport = fn; }
function login1Transport(spec) {
    if (__login1Transport) return __login1Transport(spec);
    const { systemBus, Message, MessageType } = require('dbus-next');
    const bus = systemBus();
    const msg = new Message(Object.assign({}, spec, { type: MessageType.METHOD_CALL }));
    return bus.call(msg).then((r) => (r && r.body) || []);
}

const LOGIN1_DEST = 'org.freedesktop.login1';
const LOGIN1_PATH = '/org/freedesktop/login1';
const LOGIN1_IFACE = 'org.freedesktop.login1.Manager';
const POWER_ACTIONS = ['reboot', 'poweroff'];

// Reboot/PowerOff take ONE boolean: the polkit "interactive" flag. A
// privileged snap calls it NON-interactively (false) - no auth prompt.
async function powerAction(action) {
    const a = String(action || '').toLowerCase();
    if (!POWER_ACTIONS.includes(a)) throw new Error('invalid power action: ' + action);
    const member = a === 'reboot' ? 'Reboot' : 'PowerOff';
    await login1Transport({ destination: LOGIN1_DEST, path: LOGIN1_PATH,
        interface: LOGIN1_IFACE, member: member, signature: 'b', body: [false] });
}

/** The ScheduleShutdown 'when' value: an ABSOLUTE CLOCK_REALTIME timestamp
 *   in MICROSECONDS (systemd 255, verified: the timer is armed on
 *   CLOCK_REALTIME). from = Date.now() (ms) -> usec. */
function shutdownWhenUsec(fromMs) {
    const ms = Math.round(Number(fromMs));
    if (!Number.isFinite(ms)) throw new Error('invalid shutdown time');
    return Math.round(ms * 1000);
}

async function powerSchedule(action, whenMs) {
    const a = String(action || '').toLowerCase();
    if (!POWER_ACTIONS.includes(a)) throw new Error('invalid power action: ' + action);
    const usec = shutdownWhenUsec(whenMs);
    await login1Transport({ destination: LOGIN1_DEST, path: LOGIN1_PATH,
        interface: LOGIN1_IFACE, member: 'ScheduleShutdown', signature: 'st', body: [a, usec] });
    return powerScheduledRead();
}

async function powerCancelScheduled() {
    const body = await login1Transport({ destination: LOGIN1_DEST, path: LOGIN1_PATH,
        interface: LOGIN1_IFACE, member: 'CancelScheduledShutdown', signature: '', body: [] });
    return { cancelled: !!unwrapVariant(body && body[0]) };
}

// The ScheduledShutdown property is a STRUCT (st) [mode, usec]; dbus-next
// surfaces it as a 2-element array. logind's "none" sentinel is UINT64_MAX
// (1.844e19, busctl shows 18446744073709551615) — it arrives PRECISION-LOST
// through dbus-next's uint64->number decode, so "near the top of the number
// range" means none. A real schedule timestamp is ~1e15 usec (year ~58k AD
// is 1.8e18, so 1.5e19 leaves 100x headroom above any real time).
function powerScheduledParse(val) {
    let arr = val;
    if (arr && typeof arr === 'object' && !Array.isArray(arr) && 'value' in arr && 'signature' in arr) arr = arr.value;
    if (arr && arr.mode != null) arr = [arr.mode, arr.usec != null ? arr.usec : arr.timeout];
    if (!Array.isArray(arr) || arr.length < 2) return { active: false, action: null, usec: null };
    const mode = String(arr[0] || '');
    const usecRaw = Number(arr[1]);
    const active = mode.length > 0 && Number.isFinite(usecRaw) && usecRaw > 0 && usecRaw < 1.5e19;
    return { active: active, action: active ? mode : null, usec: active ? usecRaw : null };
}

async function powerScheduledRead() {
    const body = await login1Transport({ destination: LOGIN1_DEST, path: LOGIN1_PATH,
        interface: 'org.freedesktop.DBus.Properties', member: 'Get', signature: 'ss',
        body: [LOGIN1_IFACE, 'ScheduledShutdown'] });
    return powerScheduledParse(body && body[0]);
}


/* ------------------------------------------------------------------ *
 * 8h. Users (round USR: SSH access via Ubuntu SSO accounts)
 * ------------------------------------------------------------------ *
   The System page's Users card manages the device's SSH logins. The
   contract is snapd's user API (daemon/api_users.go, source-verified at
   @8d4d073):
     GET  /v2/users  -> [{id, username, email}]            (rootAccess)
     POST /v2/users  {action:"create", email, sudoer, ...} (rootAccess)
     POST /v2/users  {action:"remove", username}           (rootAccess)
   CREATE is EMAIL-ONLY by design: the daemon looks the account up in the
   store (devicestate.CreateUser -> store.UserInfo -> GET
   login.ubuntu.com/api/v2/keys/<email>) and installs the SSH keys the
   account has uploaded there. No password ever exists or crosses this
   app — the only input is the email. An account with no uploaded keys
   fails with "no ssh keys found"; an unknown account with "cannot find
   user". sudoer=true writes a sudoers.d drop-in (osutil.AddUserOptions).
   All three routes are rootAccess{} — the kiosk's socket peer is root,
   the same path every other privileged write rides (A() carries the
   store macaroon when present, null otherwise).

   force-managed: the daemon refuses a create once ANY snapd user exists
   ("cannot create user: device already managed") unless the body carries
   "force-managed": true — and a user DOES exist in two normal cases: the
   app's own optional store login (POST /v2/login persists an auth user)
   and the FIRST user this card creates (addUser -> setupLocalUser ->
   auth.NewUser). The flag bypasses only that guard and the classic-system
   check; the store-keys lookup still runs, so the SSO + SSH-key
   enforcement is fully intact. This is exactly the multi-user case the
   flag exists for. */

const RE_LINUX_USER = /^[a-z_][a-z0-9_-]{0,31}\$?$/;

/** GET /v2/users — the device's users (id, username, email). */
async function listUsers() {
    const res = await snapdRequest('GET', '/v2/users', { auth: A() });
    const rows = Array.isArray(res) ? res : [];
    return rows.map((u) => ({
        id: u && u.id != null ? u.id : null,
        username: u && typeof u.username === 'string' ? u.username : '',
        email: u && typeof u.email === 'string' ? u.email : '',
    }));
}

/**
 * POST /v2/users {action:"create", email, sudoer, "force-managed":true}.
 * Returns the created {username, ssh-keys} (the daemon's single-user
 * compat shape — an email create answers with ONE object, not a list).
 * Validation is strict and happens BEFORE the socket: the email must
 * match the house RE_EMAIL allow-list, sudoer must be a real boolean.
 */
async function createUser(email, sudoer) {
    if (typeof email !== 'string' || !RE_EMAIL.test(email.trim())) {
        throw new Error('invalid email format');
    }
    if (typeof sudoer !== 'boolean') throw new Error('sudoer must be a boolean');
    return snapdRequest('POST', '/v2/users', {
        body: {
            action: 'create',
            email: email.trim(),
            sudoer: sudoer,
            'force-managed': true,
        },
        auth: A(),
    });
}

/** POST /v2/users {action:"remove", username}. */
async function removeUser(username) {
    if (typeof username !== 'string' || !RE_LINUX_USER.test(username)) {
        throw new Error('invalid username');
    }
    return snapdRequest('POST', '/v2/users', {
        body: { action: 'remove', username: username },
        auth: A(),
    });
}

/* ------------------------------------------------------------------ *
 * 9. Interfaces (plug/slot control)
 * ------------------------------------------------------------------ */

const RE_PLUG_SLOT = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)?$/;

// snapd plug/slot references serialize as {snap, plug} / {snap, slot}.
function validPlugRef(ref) {
    return ref && typeof ref === 'object'
        && typeof ref.snap === 'string' && validSnapName(ref.snap)
        && typeof ref.plug === 'string' && RE_PLUG_SLOT.test(ref.plug);
}

function validSlotRef(ref) {
    return ref && typeof ref === 'object'
        && typeof ref.snap === 'string' && validSnapName(ref.snap)
        && typeof ref.slot === 'string' && RE_PLUG_SLOT.test(ref.slot);
}

/**
 * GET /v2/interfaces — the FULL plug/slot topology.
 * LIVE-VERIFIED against snapd 2.77 (this container's daemon):
 *   result = { plugs:[p], slots:[s] }
 *   p = { snap, plug, interface, apps:[...], connections: [{snap,slot},...] | null }
 *   s = { snap, slot, interface, connections: [{snap,plug},...] | null }
 * Connections are NULL (not [] — the Go struct is omitempty) when an endpoint
 * has none, and the endpoint carries NO established/undesired/manual/gadget
 * keys at all (that is the legacy /v2/connections shape, which — worse — only
 * lists plugs/slots that HAVE connections, so it cannot answer "what is
 * unconnected"). The UI derives connected/unconnected purely from `connections`
 * and never branches on the legacy fields.
 */
async function listInterfaces() {
    return snapdRequest('GET', '/v2/interfaces', { auth: A() });
}

/**
 * POST /v2/interfaces — LIVE-VERIFIED (snapd 2.77): the daemon decodes
 * {action, plugs:[{snap,plug}], slots:[{snap,slot}]} (client/
 * interfaces.go InterfaceAction). The SINGULAR {plug, slot} form is
 * REJECTED with 400 "at least one plug and slot is required" — the old
 * code sent that, so every Connect/Disconnect button was a silent no-op
 * that surfaced a raw 400. The write is ASYNC: 202 with the change id at
 * the envelope top level (result null); the topology only settles when
 * the change completes, so the renderer must waitChangeSettled().
 */
async function connectInterface(plug, slot) {
    if (!validPlugRef(plug)) throw new Error('invalid plug reference');
    if (!validSlotRef(slot)) throw new Error('invalid slot reference');
    return snapdRequest('POST', '/v2/interfaces', {
        body: { action: 'connect', plugs: [plug], slots: [slot] },
        auth: A(),
    });
}

/** POST /v2/interfaces {action:"disconnect", plugs:[...], slots:[...]}. */
async function disconnectInterface(plug, slot) {
    if (!validPlugRef(plug)) throw new Error('invalid plug reference');
    if (!validSlotRef(slot)) throw new Error('invalid slot reference');
    return snapdRequest('POST', '/v2/interfaces', {
        body: { action: 'disconnect', plugs: [plug], slots: [slot] },
        auth: A(),
    });
}

/* ------------------------------------------------------------------ *
 * 9. Host diagnostics (read-only /proc + Node os module, no shell-outs)
 * ------------------------------------------------------------------ */

function readHostStats() {
    const out = { hostname: os.hostname(), platform: os.platform(), arch: os.arch() };
    try {
        const load = os.loadavg();
        const total = os.totalmem();
        const free = os.freemem();
        out.mem = {
            total,
            available: free,
            used: total - free,
            usedPercent: total ? Math.round(((total - free) / total) * 1000) / 10 : 0,
        };
        out.load = [load[0], load[1], load[2]];
        out.uptimeSec = Math.floor(os.uptime());
        out.cpus = os.cpus().length;
        try {
            out.swap = (() => {
                const m = String(fs.readFileSync('/proc/meminfo', 'utf8'))
                    .match(/SwapTotal:\s+(\d+) kB[\s\S]*?SwapFree:\s+(\d+) kB/);
                return m ? { total: Number(m[1]) * 1024, free: Number(m[2]) * 1024 } : null;
            })();
        } catch { out.swap = null; }
    } catch { out.mem = null; }
    return out;
}

/* /proc/stat cumulative jiffies for the aggregate cpu line + previous
 * sample. Module-level state: the main process is the only sampler, and
 * the deltas are computed here (renderer never sees raw counters). */
const CPU_SAMPLES = 100;      // history window the sparkline draws (2 s cadence => 3 min)
let cpuPrev = null;           // { idle, total } jiffies at last sample

function cpuTimes() {
    const line = String(fs.readFileSync('/proc/stat', 'utf8')).split('\n')[0]; // 'cpu  u n s i idle iowait irq softirq steal ...'
    const f = line.trim().split(/\s+/).slice(1).map(Number);
    const idle = (f[3] || 0) + (f[4] || 0);           // idle + iowait
    const total = f.reduce((a, b) => a + (b || 0), 0);
    return { idle, total };
}

function readCpuUtilization() {
    const cur = cpuTimes();
    let now = null; // null = boot baseline, no delta computable yet
    if (cpuPrev) {
        const di = cur.idle - cpuPrev.idle;
        const dt = cur.total - cpuPrev.total;
        // 0..100, two decimals; dt===0 only in a fully frozen system.
        now = dt > 0 ? Math.min(100, Math.max(0, (1 - di / dt) * 100)) : 0;
        now = Math.round(now * 100) / 100;
    }
    cpuPrev = cur;
    // ring buffer (module state): oldest -> newest, capped at CPU_SAMPLES.
    // A copy is returned so the IPC layer serializes plain data only.
    readCpuUtilization.buf = (readCpuUtilization.buf || []).concat(now).slice(-CPU_SAMPLES);
    return readCpuUtilization.buf.slice();
}

/**
 * Data partition: on Ubuntu Core the user-writable storage is the
 * /run/mnt/data overlay mount — the space that actually matters to the
 * operator (the read-only / rootfs is not usable capacity).
 *
 * Source of truth: statfs(2) on the mount point (via Node's
 * fs.promises.statfs — the same syscall df(1) uses), with the mount's
 * device + fs type read from /proc/mounts. /proc/diskstats is NOT a
 * source here (I/O counters only, no capacity), and mount-observe
 * grants /proc/mounts reads (verified against snapd's builtin
 * mount-observe interface: @{PROC}/mounts r + statmount/listmount;
 * it does not list /proc/diskstats).
 *
 * Returns:
 *   { mount: '/run/mnt/data', device, fsType, totalBytes, freeBytes
 *     (user-usable = bavail), usedBytes, reservedBytes (root-only
 *     headroom = bfree - bavail), usedPercent (1 dp),
 *     source: 'data'|'root' }
 * Falls back to '/' when /run/mnt/data is not mounted (classic dev
 * container); null when statfs itself fails.
 */
const DATA_MOUNT = '/run/mnt/data';

function mountsTable() {
    try {
        return String(fs.readFileSync('/proc/mounts', 'utf8'))
            .split('\n').map((l) => l.trim().split(/\s+/))
            .filter((f) => f.length >= 3);
    } catch { return []; }
}

async function getDataPartition() {
    const row = (want) =>
        mountsTable().find((f) => f[1] === want) ||
        mountsTable().find((f) => f[1] === want + '/');
    const want = row(DATA_MOUNT) ? DATA_MOUNT : '/';
    let st;
    try { st = await fs.promises.statfs(want); } catch { return null; }
    const r = row(want) || [];
    const total = st.bsize * st.blocks;
    const free = st.bsize * st.bavail;         // usable by the user (df "Avail")
    const used = total - free;                 // used BY df's arithmetic (incl. root reserve)
    const reserved = Math.max(0, st.bsize * st.bfree - free);
    return {
        mount: want,
        device: r[0] || null,
        fsType: r[2] || null,
        totalBytes: total,
        freeBytes: free,
        usedBytes: used,
        reservedBytes: reserved,
        usedPercent: total ? Math.round((used / total) * 1000) / 10 : 0,
        source: want === DATA_MOUNT ? 'data' : 'root',
    };
}

function readProcNetDev() {
    try {
        const text = fs.readFileSync('/proc/net/dev', 'utf8');
        return text.split('\n').slice(2).map((l) => {
            const [label, rest] = l.split(':', 2);
            if (!rest) return null;
            const f = rest.trim().split(/\s+/);
            return { name: label.trim(), rxBytes: Number(f[0]), txBytes: Number(f[8]) };
        }).filter(Boolean);
    } catch { return null; }
}

/** The interface that carries the default route (Destination
 * 00000000 in /proc/net/route). The network graphs show THIS device's
 * traffic only — on a multi-NIC machine aggregating every card would be
 * misleading. null when no default route exists (e.g. booted with no
 * connectivity yet). */
function defaultRouteIface() {
    try {
        const rows = String(fs.readFileSync('/proc/net/route', 'utf8'))
            .split('\n').slice(1).map((l) => l.trim().split(/\s+/))
            .filter((f) => f.length >= 9);
        for (const f of rows) if (f[1] === '00000000') return f[0];
    } catch { /* route table unreadable */ }
    return null;
}

/* /proc/net/dev cumulative byte counters -> per-interval RATES (KiB/s)
 * for the dashboard sparklines. Same sampler pattern as
 * readCpuUtilization(): the main process is the only sampler, deltas are
 * computed here (the renderer never sees raw counters or timestamps),
 * and the ring buffer holds NET_SAMPLES pairs oldest->newest.
 * Counted device: the DEFAULT-ROUTE interface only (loopback is never
 * counted). When no default route exists yet, all non-lo interfaces are
 * summed as a fallback so the graphs still show something.
 * Returns { iface, series }: iface names the device the series is for (the
 * renderer displays it — so the label always matches the data, even on a
 * multi-NIC host where /proc/net/dev order != default route).
 * First sample after boot/baseline has no interval yet -> r/x null.
 */
const NET_SAMPLES = 100;    // 2 s cadence => 3 min window (matches the CPU graph)
let netPrev = null;         // { rx, tx, t }

function readNetTraffic() {
    const ifaces = readProcNetDev() || [];
    const def = defaultRouteIface();
    const counted = def
        ? ifaces.filter((d) => d.name === def)
        : ifaces.filter((d) => d.name !== 'lo');
    let rx = 0, tx = 0;
    for (const d of counted) { rx += d.rxBytes; tx += d.txBytes; }
    const t = Date.now();
    let r = null, x = null;
    if (netPrev) {
        const dt = (t - netPrev.t) / 1000;
        if (dt > 0) {
            // negative deltas can only mean a counter reset (new iface) — clamp
            r = Math.max(0, (rx - netPrev.rx) / dt / 1024);
            x = Math.max(0, (tx - netPrev.tx) / dt / 1024);
            r = Math.round(r * 10) / 10;
            x = Math.round(x * 10) / 10;
        }
    }
    netPrev = { rx, tx, t };
    readNetTraffic.buf = (readNetTraffic.buf || []).concat({ r, x }).slice(-NET_SAMPLES);
    return { iface: counted.length ? counted[0].name : null, series: readNetTraffic.buf.slice() };
}


/* ------------------------------------------------------------------ *
 * 10a. Process control (top/htop-style, the `process-control` plug)
 * ------------------------------------------------------------------ *
 * The dashboard's System-load card opens a modal that lists every process
 * and can STOP one (signal). The snap declares the `process-control`
 * interface (user-edits snapcraft.yaml): it grants `signal (send)` +
 * the `kill`/`pkill` binaries (snapd interfaces/builtin/process_control.go).
 * All process I/O stays /proc + Node process.kill (no shell-out), matching
 * the host-diagnostics section above.
 *
 * readProcs() is called ONCE PER RENDER POLL and returns an INSTANTANEOUS
 * per-process CPU% (not an average over the process lifetime): it keeps
 * the previous aggregate + per-pid jiffle snapshot in module state and
 * takes the delta between polls, exactly like readCpuUtilization does for
 * the aggregate sparkline. RAM is the RSS from /proc/<pid>/statm (resident
 * pages; page size from the os module). NAME is comm (truncated to 15 chars
 * by the kernel - the same value top/ps display). State is the /proc/<pid>/stat
 * state letter (R/S/D/Z/T...), ppid for context. A vanished pid is skipped.
 */
let PROC_PREV = null;   // { t: ms, pids: { pid: ownCpuJiffies } }
function readProcs() {
    // RSS is resident PAGES (/proc/<pid>/statm field 2); convert to bytes with the
    // page size. The kernel exposes it via sysconf(_SC_PAGESIZE); this Node build
    // has no os.sysconf, so use the value every Ubuntu Core supported arch ships
    // (4096) - the same constant top/htop/ps resolve to for RSS-in-bytes.
    const page = 4096;
    let pidDirs = [];
    try { pidDirs = fs.readdirSync('/proc').filter((n) => n !== '' && n.split('').every((c) => c >= '0' && c <= '9')); } catch { return []; }
    const now = Date.now();
    const seen = {};
    const procs = [];
    const prevPids = PROC_PREV ? PROC_PREV.pids : null;
    const dt = PROC_PREV ? (now - PROC_PREV.t) / 1000 : 0;   // seconds since last poll
    for (const pidStr of pidDirs) {
        const pid = Number(pidStr);
        let stat, statm, comm;
        try {
            stat = String(fs.readFileSync('/proc/' + pidStr + '/stat', 'utf8'));
            statm = String(fs.readFileSync('/proc/' + pidStr + '/statm', 'utf8'));
            comm = String(fs.readFileSync('/proc/' + pidStr + '/comm', 'utf8')).trim();
        } catch { continue; }  // the process vanished between readdir and read
        // /proc/<pid>/stat: fields 1..3 are pid, comm (PARENTHESIZED - it may
        // contain spaces or ')'), state. Everything after the LAST ')' is
        // field 4 onward, space-separated (field 14 utime, 15 stime, 4 ppid).
        // /proc/<pid>/stat: after the LAST ')' the space-separated fields are
        //   [0] state (R/S/D/Z/...)  [1] ppid  ...  [11] utime  [12] stime
        // (utime/stime are the process's OWN cpu time in USER_HZ ticks; USER_HZ
        //  is 100 on every Linux kernel, so ticks-per-second == % of one core).
        const rpar = stat.lastIndexOf(')');
        const rest = stat.slice(rpar + 2).split(' ');
        const state = rest[0] || '?';
        const ppid = Number(rest[1]) || 0;
        const utime = Number(rest[11]) || 0;
        const stime = Number(rest[12]) || 0;
        const rssPages = Number(statm.split(' ')[1]) || 0;
        const total = utime + stime;
        seen[pid] = total;
        // CPU% = the process's OWN jiffies-per-second between polls (top/htop
        // style: 100% = one full core, so a multi-threaded process can exceed
        // 100). Null on the first sample / for a pid not seen last poll.
        // (The pre-fix version divided by an aggregate it recomputed from the
        // SAME snapshot, so the delta was always 0 and every row read "-".)
        let cpu = null;
        if (dt > 0 && prevPids && prevPids[pid] != null) {
            const d = total - prevPids[pid];
            if (d >= 0) cpu = Math.round(Math.max(0, d / dt) * 10) / 10;
        }
        procs.push({ pid, name: comm || ('pid ' + pid), state, ppid, rss: rssPages * page, cpu });
    }
    PROC_PREV = { t: now, pids: seen };
    return procs;
}

/* sendProcSignal(pid, sig): deliver `sig` (a positive integer = the signal
 * NUMBER, e.g. 9/15/18) to `pid` as this (root) process. process-control
 * grants signal(send)+capability kill; a plain process.kill needs no
 * binary at all. Guards: pid must be a POSITIVE integer (never 0 = the
 * process group, never a negative pid). The renderer only ever requests
 * SIGKILL/TERM/CONT from the Stop control - this function stays generic so
 * a future control can widen it. `kill` is a module-scope let (NOT a
 * function) so the integration test can __setKill a spy; the default is
 * the REAL process.kill. Returns { pid, sig } on success.
 */
let procKill = (pid, sig) => process.kill(pid, sig);
function sendProcSignal(pid, sig) {
    const p = Number(pid), s = Number(sig);
    if (!Number.isInteger(p) || p <= 0) throw new Error('invalid pid: ' + pid);
    if (!Number.isInteger(s) || s <= 0) throw new Error('invalid signal: ' + sig);
    procKill(p, s);
    return { pid: p, sig: s };
}
function __setProcKill(fn) { procKill = (typeof fn === 'function') ? fn : (pid, sig) => process.kill(pid, sig); }
function __resetProcState() { PROC_PREV = null; }


/* ------------------------------------------------------------------ *
 * 10. Public API (Electron entry AND headless test harness use this)
 * ------------------------------------------------------------------ */

const api = {
    SNAPD_SOCKET,
    SESSION_TIMEOUT_MS,
    validSnapName, validChannel,
    toYaml, fromYaml,
    readHostStats, readProcNetDev, readCpuUtilization, readNetTraffic,

    // local admin gate (the UI lock screen; offline)
    createLocalPassword, passwordPolicyError, loginLocal, logoutLocal, resetLocalPassword, authStatus, detectInitialized,
    // round 66: the configurable inactivity lock timeout
    getLockTimeout, setLockTimeout, LOCK_TIMEOUTS, DEFAULT_LOCK_TIMEOUT,
    // round A: appearance (light/dark)
    getAppearance, setAppearance, APPEARANCES, DEFAULT_APPEARANCE,
    // round I: local pages (embedded localhost web UIs)
    getLocalPages, setLocalPages, validLocalPageUrl, validLocalPageName, localPagesError, LOCAL_PAGES_MAX,
    localPagesAllowSelfSignedCert,
    // remote-mode local-page DIRECT load: loopback URL -> device LAN host (test [21])
    lpDirectUrl,
    // remote-mode local-page framing-header strip (section 11b; test [22])
    lpStripFramingHeaders,
    // remote-mode local-page framing-block detector (section 11b; test [22])
    lpBlocksFraming,
    // remote-mode local-page content-encoding decode (section 11b; test [23])
    lpCanDecode, lpDecodeBody,
    // remote-mode per-app port proxy (section 11c; test [25])
    lpProxyPortBase, lpProxyPortFor, lpShouldProxy, lpRepointLocation, lpFixBaseTag,
    // remote-mode TLS material (local CA + device leaf; test [27])
    tlsDir, tlsPaths, tlsMaterialExists, tlsLeafNeedsRegeneration, tlsSanEntries, tlsSanConfig, generateTlsMaterial, ensureTlsMaterial, trustPageHtml,
    // store auth (optional, volatile)
    storeLogin, storeLogout,

    getSystemInfo, getModelAssertion, getSerialAssertion, parseModelAssertion, modelSystemSnaps,
    getDataPartition, mountsTable, defaultRouteIface,
    listChanges, getWarnings,
    listSnaps, getSnapInfo, searchSnaps, getChange,
    getSnapServices, controlSnapService,
    getSnapConfig, getNetplan, listInterfaces, confInferType,
    // Round KM: the keyboard layout (ubuntu-frame)
    listKeymaps, readKeymap, applyKeymap, keymapsPath, __setKeymapsFile: (p) => { process.env.UCM_KEYMAPS = p; KEYMAPS_CACHE = null; },
    readKmFlag, writeKmFlag, kmFlagPath,
    timesyncStatus, timesyncSetEnabled, timesyncSetServer,
    // round T: the System-page Time card (set-time + timezone + topbar clock)
    listTimezones, timezoneValid, timeNowUsec, timeNowZone, timeNtpEnabled,
    timeSet, timezoneRead, timezoneWrite,
    __setTimeZonesFile, statusPayload,
    parseTimesyncNtp, formatTimesyncNtp, __setTimesyncTransport,
    // round L: System page (journal / refresh schedule / power)
    journalTail, journalArgs, journalFollow, journalFollowKill, JOURNAL_PRIORITIES,
    __setJournalBinary, __setJournalTimeouts,
    refreshTimerRead, refreshTimerWrite, validRefreshTimer, isRefreshTimerAccepted, refreshTimerFromDoc,
    memFieldFromDoc, memoryRead, memoryWrite, memSizeToMiB, memTmpValid, memSwapValid,
    journalFieldFromDoc, journalRead, journalWrite,
    RECOVERY_MODES, recoveryBoot,
    // round USR: the Users card (SSH access via Ubuntu SSO accounts)
    listUsers, createUser, removeUser, RE_LINUX_USER,
    // round RCVfix: exported so the integration e2e can drive the RAW wire
    // path (a trailing-slash POST /v2/systems/ must 404 like the daemon).
    snapdRequest, A,
    refreshHoldRead, setGlobalRefreshHold, refreshHoldActive, setGlobalRefreshNow, __setSystemInfoFn,
    powerAction, powerSchedule, powerCancelScheduled, powerScheduledRead,
    powerScheduledParse, shutdownWhenUsec, POWER_ACTIONS, __setLogin1Transport,
    // round P: process control (the process-control plug)
    readProcs, sendProcSignal, __setProcKill, __resetProcState,
    ipfwdStatus, ipfwdSet, ipfwdApplyPref, __setIpfwdNodes,
    getNetDevices, netApplyDevice, buildNetDeviceDef, mergeNetplanDevices,
    listNetDevices, netLinkType, netGlobMatch, netDefMatches, __setNetLive,
    readResolvConfNameservers, __setResolvConfPath,
    clearNetSeedBoilerplate, __setNetSeedPath, netSeedBoilerplatePath,
    // netplan D-Bus write path (7a+): the lifecycle + its transport seam
    netplanApplyDoc, __setNetplanTransport, NETPLAN_ORIGIN_HINT, NETPLAN_TRY_TIMEOUT_SEC,

    installSnap, snapAction, snapComponent,
    setSnapConfig,
    connectInterface, disconnectInterface,
};

module.exports = api;

/* ------------------------------------------------------------------ *
 * 11. Electron integration (only active when running inside Electron):
 *     kiosk window hardening, IPC wiring, 15-min inactivity watchdog.
 * ------------------------------------------------------------------ */

/* registerIpcHandlers — the SINGLE source of truth for the UI's IPC surface
 * (70 request channels + the activity beacon). Extracted verbatim from
 * initElectron so the kiosk (ipcMain + the kiosk window's webContents) and
 * the remote browser frontend (a websocket transport) register the SAME
 * handlers, closing over the SAME session/watchdog/guard — no duplicated
 * business logic, no second implementation to drift out of sync.
 *
 * deps:
 *   guard          — the { ok, result|error } envelope wrapper (initElectron-local)
 *   requireAuth    — throws unless the local admin session is authenticated
 *   pushAuthStatus — pushes 'auth-status-changed' to the active frontend
 *   armInactivity  — re-arms the 15-min inactivity watchdog
 *   session        — the in-process auth/session object (module-level)
 *   transport      — { register(channel, fn), push(channel, payload), onActivity(fn) }
 *                    kiosk: register=ipcMain.handle, push=mainWin.webContents.send,
 *                    onActivity=ipcMain.on('session:activity').
 *                    remote: register=ws request router, push=ws broadcast,
 *                    onActivity=ws ping/message.
 * opts:
 *   omitKeymaps    — when true (remote mode), the keymaps:* channels are NOT
 *                    registered. The browser client has its own keyboard, so the
 *                    device's ubuntu-frame keymap is irrelevant; suppressing the
 *                    channels also makes the first-boot keymap-gated setup step
 *                    unreachable (the UI's loadSetupKeymap() catch path skips the
 *                    layout step on error — the existing graceful fallback). */
function registerIpcHandlers(deps, opts) {
    opts = opts || {};
    const { guard, requireAuth, pushAuthStatus, armInactivity, session, transport } = deps;
    const skip = (ch) => opts.omitKeymaps && ch.indexOf('keymaps:') === 0;
    const register = (ch, fn) => { if (!skip(ch)) transport.register(ch, fn); };

// ---- local admin gate (the UI lock screen; offline) --------------
register('auth:status', guard(() => authStatus()));
// createLocalPassword/loginLocal/logoutLocal are SYNCHRONOUS (plain statusPayload
// objects) — never .then() on them (TypeError: .then is not a function in the
// real runtime; plain-node tests skip this wiring, so guard it in [10] below).
register('auth:create', guard((password) => { const p = createLocalPassword(password); armInactivity(); pushAuthStatus(); return p; }));
register('auth:login', guard((password) => { const p = loginLocal(password); armInactivity(); pushAuthStatus(); return p; }));
register('auth:logout', guard(() => { const p = logoutLocal(); pushAuthStatus(); return p; }));
// Console-privileged reset: re-confirms the CURRENT password (so a
// compromised renderer cannot wipe the gate without it), then deletes
// admin.cred -> next launch is first-boot setup again.
register('auth:reset', guard((password) => { const p = resetLocalPassword(password); pushAuthStatus(); return p; }));
// round 66: the inactivity lock timeout. Console-privileged (requireAuth)
// like the reset — it is a security setting. The change is live:
// setLockTimeout re-arms the active session's watchdog, and the new
// payload (timeoutMs) flows through pushAuthStatus to the UI chip.
register('auth:set-lock-timeout', guard((value) => { requireAuth(); const p = setLockTimeout(value); pushAuthStatus(); return p; }));
// round A: the appearance (light/dark). A console-privileged setting like
// timesync — it does not touch the gate. Live: setAppearance persists and
// the new payload (appearance) flows through pushAuthStatus to the
// renderer, which flips <html>.is-dark.
register('settings:set-appearance', guard((value) => { requireAuth(); const p = setAppearance(value); pushAuthStatus(); return p; }));
// round I: local pages (embedded localhost web UIs). Console-privileged
// like appearance — set persists and the new list rides the auth status push.
register('settings:set-local-pages', guard((list) => { requireAuth(); const p = setLocalPages(list); pushAuthStatus(); return p; }));

// ---- per-app quirk handlers (see ui/app-quirks.js for the registry) ------
// Each quirk declares IPC channels it needs; the main process registers the
// handlers that perform the actual server-side work (API calls to the local
// app that the renderer cannot reach directly). The renderer's app-quirks.js
// defines WHAT quirks exist and WHAT UI to show; this section defines the
// MAIN-PROCESS logic for each quirk's actions.
//
// LXD trust token: the LXD web UI requires a browser client certificate
// trusted by the server. The trust token is generated via the LXD REST API
// (POST /1.0/certificates with token:true) — an open bootstrap endpoint that
// does not require prior authentication (verified on-device: returns 400 for
// a missing name, NOT 401). UCM calls it on behalf of the authenticated user
// and returns the token for pasting into the LXD UI's trust prompt.
register('lxd:set-token', guard(async (token) => {
    requireAuth();
    if (typeof token !== 'string' || token.trim() === '') {
        throw new Error('Token must not be empty');
    }
    // Store the bearer token in $SNAP_COMMON/ucm-tls/lxd-bearer-token
    const tokenPath = path.join(tlsDir(), 'lxd-bearer-token');
    fs.writeFileSync(tokenPath, token.trim(), { mode: 0o600 });
    console.log('UCM lxd: bearer token stored');
    return { ok: true };
}));

register('lxd:token-status', guard(async () => {
    requireAuth();
    const tokenPath = path.join(tlsDir(), 'lxd-bearer-token');
    try {
        fs.accessSync(tokenPath);
        return { hasToken: true };
    } catch {
        return { hasToken: false };
    }
}));

register('lxd:trust-instructions', guard(async () => {
    requireAuth();
    return {
        instructions: 'To generate a bearer token for UCM\'s LXD proxy, ' +
            'run these commands on the device (via SSH). The transport ' +
            'between your browser and UCM remains encrypted by UCM\'s TLS ' +
            'certificate; the bearer token authenticates UCM to LXD.\n\n' +
            '  sudo lxc auth group create admin\n' +
            '  sudo lxc auth group permission add admin server admin\n' +
            '  sudo lxc auth identity create bearer/ucm-proxy --group admin\n' +
            '  sudo lxc auth identity token issue bearer/ucm-proxy --expiry 10y\n\n' +
            'Copy the printed token and paste it into the field above.\n' +
            '(Skip the group/identity commands if you already ran them.)',
    };
}));

// LXD client certificate display: returns the PEM content of the proxy's
// client certificate so the user can copy it manually if the file-copy
// approach doesn't work (snap confinement may block cross-snap file reads).


// Activity beacon (mouse/keyboard/wheel from the UI): re-arm resets the real
// lock clock to a full 15 minutes. Crucially we ALSO push the fresh expiresAt
// to the renderer — the header pill is a local countdown from the last received
// expiresAt, so without this push the pill would keep ticking to 0:00 (display
// only) while main's real timer was correctly still ~15 min out (the "0:00 but
// no lock" symptom). Ignored on the login screen so the gate itself never locks.
transport.onActivity(() => {
    if (session.localAuthenticated) { armInactivity(); pushAuthStatus(); }
});

// ---- optional store login (macaroons; needs network) ------------
register('store:login', guard(async (email, password) => { const p = await storeLogin(email, password); pushAuthStatus(); return p; }));
register('store:logout', guard(async () => { const p = await storeLogout(); pushAuthStatus(); return p; }));

// ---- reads / writes (writes require the local gate) -------------
register('sys:info', guard(async () => ({
    snapd: await getSystemInfo().catch(() => null),
    host: readHostStats(),
    model: await getModelAssertion().catch(() => null),
    netdev: readProcNetDev(),
    warnings: await getWarnings().catch(() => []),
})));
// CPU utilization history (sparkline). Read-only /proc sampling, so it
// is open to the local gate like the other diagnostics — no write path.
register('sys:cpu', guard(() => readCpuUtilization()));
// Net traffic rates (sparklines). Same read-only /proc class as sys:cpu.
register('sys:net', guard(() => readNetTraffic()));
register('sys:model', guard(() => getModelAssertion()));
register('sys:serial', guard(() => getSerialAssertion()));
// Data partition usage (/run/mnt/data on core, / elsewhere). Read-only.
register('sys:data-disk', guard(getDataPartition));
register('sys:changes', guard((select) => listChanges(select)));
register('sys:change', guard((id) => getChange(id)));
register('sys:netplan', guard(() => getNetplan()));

register('snaps:list', guard(() => listSnaps()));
register('snaps:info', guard((name) => getSnapInfo(name)));
register('snaps:search', guard((q, n, mode) => searchSnaps(q, n, mode)));
register('snaps:install', guard((name, channel) => { requireAuth(); return installSnap(name, channel); }));
register('snaps:action', guard((name, action, extra) => { requireAuth(); return snapAction(name, action, extra || {}); }));
register('snaps:component', guard((name, action, component) => { requireAuth(); return snapComponent(name, action, component); }));
register('snaps:services', guard((name) => getSnapServices(name)));
register('snaps:service', guard((name, app, action, opts) => { requireAuth(); return controlSnapService(name, app || null, action, opts || {}); }));
register('snaps:conf-get', guard((name, key) => getSnapConfig(name, key || null)));
register('snaps:conf-set', guard((name, conf) => { requireAuth(); return setSnapConfig(name, conf); }));
// Round KM: the keyboard layout (ubuntu-frame external config). The READ
// is open (the setup screen runs it at FIRST BOOT — no local gate, no
// store login). The WRITE is the console-privileged keymap apply, with
// the ONE extra door: it must ALSO work while !session.localInitialized
// (first boot), because the layout has to be in place BEFORE the
// administrator password is typed. (requireAuth() alone would lock the
// very screen that needs it. The password create still gates the rest of
// the console, so nothing sensitive is unlocked.)
register('keymaps:list', guard(() => listKeymaps()));
register('keymaps:current', guard(readKeymap));
register('keymaps:apply', guard((id) => {
    if (!session.localInitialized && !session.localAuthenticated) return applyKeymap(id);
    requireAuth();
    return applyKeymap(id);
}));
// The "asked once" flag (part 3): the read is open (the setup screen
// runs it at first boot, pre-gate); the write carries the SAME first-
// boot door as the apply (it is set as the layout step completes).
register('keymaps:flag', guard(() => readKmFlag()));
register('keymaps:set-flag', guard(() => {
    if (!session.localInitialized && !session.localAuthenticated) return writeKmFlag(true);
    requireAuth();
    return writeKmFlag(true);
}));

// timesync / NTP (timeserver-control interface; reads are open, writes
// are console-privileged like the other system changes)
register('timesync:status', guard(() => timesyncStatus()));
register('timesync:set-enabled', guard((b) => { requireAuth(); return timesyncSetEnabled(b); }));
register('timesync:set-server', guard((s) => { requireAuth(); return timesyncSetServer(s); }));
// round T: the Time card (the System page). Reads are auth-gated like
// the other system reads; writes are console-privileged.
register('system:time-read', guard(async () => {
    requireAuth();
    const out = { usec: null, zone: null, ntp: null, zones: null };
    try { out.usec = await timeNowUsec(); } catch { /* timedate1 unreachable */ }
    try { out.zone = await timeNowZone(); } catch { /* ditto */ }
    try { out.ntp = await timeNtpEnabled(); } catch { /* ditto */ }
    try { out.zones = listTimezones(); } catch (e) { out.zones = null; out.zonesError = String((e && e.message) || e); }
    return out;
}));
register('system:time-set', guard(async (value) => { requireAuth(); return timeSet(value); }));
register('system:timezone-write', guard(async (zone) => { requireAuth(); return timezoneWrite(zone); }));
// ip forwarding (network-control interface; reads open, writes are
// console-privileged like the other system changes)
// network devices (round 53): the live list (open) + the per-device
// netplan apply (console-privileged, like the other network changes)
register('net:devices', guard(() => getNetDevices()));
register('net:apply-device', guard((cfg) => { requireAuth(); return netApplyDevice(cfg); }));
register('net:clear-seed', guard(() => { requireAuth(); return clearNetSeedBoilerplate(); }));
register('net:forwarding-status', guard(() => ipfwdStatus()));
register('net:forwarding-set', guard((b) => { requireAuth(); return ipfwdSet(b); }));

// ---- round L: System page (console-privileged like every other page) ----
// Journal (log-observe): the tail is read on demand; a follow streams
// journalctl -f lines to the renderer over 'system:journal-line'.
register('system:journal-tail', guard(async (opts) => {
    requireAuth();
    const r = await journalTail(opts);
    return r;
}));
register('system:journal-follow', guard(async (opts) => {
    requireAuth();
    if (transport.push) {
        journalFollow(opts,
            (line) => { if (transport.push) transport.push('system:journal-line', line); },
            (err) => { journalFollowKill(); });
    }
    return { started: true };
}));
register('system:journal-stop', guard(async () => {
    requireAuth();
    journalFollowKill();
    return { stopped: true };
}));
// Refresh schedule (core config; async snapd change).
register('system:refresh-read', guard(async () => {
    requireAuth();
    const value = await refreshTimerRead();
    // 'valid' = the ACCEPTED-state flag ("" default / a valid structured
    // timer / "managed" are all accepted); the user-INPUT grammar check is
    // validRefreshTimer (the renderer uses that, main uses this).
    return { value: value, valid: isRefreshTimerAccepted(value == null ? '' : value) };
}));
register('system:refresh-write', guard(async (value) => {
    requireAuth();
    return refreshTimerWrite(value);
}));
// Global refresh hold (round S): the sysinfo LIVE read (open-ish, authed
// like every other machine read) + the hold/unhold change (console-
// privileged, like the schedule write).
register('system:refresh-hold-read', guard(async () => {
    requireAuth();
    return refreshHoldRead();
}));
register('system:refresh-hold', guard(async (hold) => {
    requireAuth();
    return setGlobalRefreshHold(hold === true);
}));
// Round S+2: the 'Refresh now' button (console-privileged, like the hold
// write - it triggers a store refresh of all installed snaps).
register('system:refresh-now', guard(async () => {
    requireAuth();
    return setGlobalRefreshNow();
}));
// Round MEM: the Memory card (core tmp.size + swap.size; console-
// privileged like every other system-page write - the changes remount
// /tmp and restart swapfile.service on the device).
register('system:memory-read', guard(async () => {
    requireAuth();
    return memoryRead();
}));
register('system:memory-write', guard(async (field, value) => {
    requireAuth();
    return memoryWrite(field, value);
}));
// Round JRN: the Journal card's persistence toggle (core
// journal.persistent; console-privileged like every system-page write -
// the change creates/removes /var/log/journal + signals journald).
register('system:journal-persistent-read', guard(async () => {
    requireAuth();
    return journalRead();
}));
register('system:journal-persistent-write', guard(async (value) => {
    requireAuth();
    return journalWrite(value);
}));
// Round RCV: the Recovery card (the `snap reboot --recover` /
// --factory-reset frontend; console-privileged like the power actions —
// the change reboots the device).
register('system:recovery', guard(async (mode) => {
    requireAuth();
    const started = await recoveryBoot(mode);
    return { started };
}));
// round USR: the Users card (SSH access via Ubuntu SSO accounts).
// The list is an OPEN read (like every other socket read — the emails
// are the device's own user list, not a secret); create/remove are
// console-privileged writes (requireAuth) — they mutate the device's
// SSH access.
register('users:list', guard(() => listUsers()));
register('users:create', guard((email, sudoer) => { requireAuth(); return createUser(email, sudoer); }));
register('users:remove', guard((username) => { requireAuth(); return removeUser(username); }));
// Power / scheduled shutdown (login1 over D-Bus; the shutdown interface
// is D-BUS ONLY - no shell-out to poweroff/systemctl).
register('system:power', guard(async (action) => {
    requireAuth();
    await powerAction(action);
    return { started: true };
}));
register('system:power-schedule', guard(async (action, whenMs) => {
    requireAuth();
    return powerSchedule(action, whenMs);
}));
register('system:power-cancel-scheduled', guard(async () => {
    requireAuth();
    return powerCancelScheduled();
}));
register('system:power-scheduled', guard(async () => {
    requireAuth();
    return powerScheduledRead();
}));
// round P: the process modal (the `process-control` plug). The read is
// open (anyone past the local gate can see the process table - the same
// exposure as the journal / system stats); STOP is console-privileged
// (requireAuth) and confirm-gated in the renderer, exactly like the power
// actions. sig is a POSITIVE integer signal number; the renderer only
// ever sends 9 (SIGKILL) / 15 (SIGTERM) / 18 (SIGCONT).
register('system:procs', guard(() => readProcs()));
register('system:proc-kill', guard((pid, sig) => { requireAuth(); return sendProcSignal(pid, sig); }));
register('ifaces:list', guard(() => listInterfaces()));
register('ifaces:connect', guard((plug, slot) => { requireAuth(); return connectInterface(plug, slot); }));
register('ifaces:disconnect', guard((plug, slot) => { requireAuth(); return disconnectInterface(plug, slot); }));
}

/* createSessionRuntime — the shared auth/session runtime used by BOTH the
 * kiosk (Electron window) and the remote browser frontend (websocket).
 * Extracted verbatim from initElectron so the inactivity watchdog, the
 * auth-status push, and the auth gate are ONE implementation, not two.
 *
 * push(channel, payload) — where status/journal pushes go:
 *   kiosk:  (ch, payload) => mainWin.webContents.send(ch, payload)
 *   remote: (ch, payload) => ws broadcast to the connected client
 * Returns { guard, requireAuth, pushAuthStatus, armInactivity }. */
function createSessionRuntime(push) {
    // The { ok, result|error } envelope wrapper: every handler's payload is
    // re-validated inside guard(), and transport-level details never reach the
    // renderer (it sees resolve(result) / reject(Error(message)) only).
    const guard = (fn) => async (event, ...args) => {
        try {
            const result = await fn(...args);
            return { ok: true, result };
        } catch (err) {
            return { ok: false, error: String((err && err.message) || err) };
        }
    };
    // The UI gate is the LOCAL admin session, not store auth.
    const requireAuth = () => {
        if (!session.localAuthenticated) throw new Error('authentication required');
    };

    let inactivityTimer = null;
    let warnTimer = null;

    const pushAuthStatus = () => {
        push('auth-status-changed', statusPayload());
    };

    // ---- inactivity watchdog: 15 min, armed by any UI activity ------
    // Locks the LOCAL console (and clears volatile store auth) on expiry.
    function armInactivity() {
        if (inactivityTimer) clearTimeout(inactivityTimer);
        if (warnTimer) clearTimeout(warnTimer);
        if (!session.localAuthenticated) return;
        const ms = lockTimeoutMs(lockTimeoutPref);
        if (!ms) {
            // round 66: "off" — no auto-lock. No watchdog, no expiry; the
            // status payload's timeoutMs is null so the UI chip shows
            // "active" (not a countdown) and the console never locks itself.
            session.localExpiresAt = 0;
            session.localWarned = false;
            return;
        }
        session.localExpiresAt = Date.now() + ms;
        session.localWarned = false;
        inactivityTimer = setTimeout(() => {
            session.localAuthenticated = false;
            session.localExpiresAt = 0;
            clearStoreSession('inactivity-lock');
            pushAuthStatus();
        }, ms);
        warnTimer = setTimeout(() => {
            if (session.localAuthenticated) {
                session.localWarned = true;
                pushAuthStatus(); // payload.expiresAt drives the UI countdown chip
            }
        }, ms - SESSION_WARN_MS);
    }
    // round 66: setLockTimeout re-arms the live session through this.
    armLockWatchdog = armInactivity;

    return { guard, requireAuth, pushAuthStatus, armInactivity };
}

function initElectron() {
    let electron;
    try {
        // eslint-disable-next-line global-require
        electron = process.env.UCM_FAKE_ELECTRON ? global.UCM_FAKE_ELECTRON : require('electron');
    } catch {
        return null; // headless/test mode — module API above is the surface
    }
    // Under plain Node, the npm `electron` package resolves to the binary
    // PATH STRING (or nothing useful); only the real Electron runtime
    // provides `app`. Guard keeps this module headless-testable.
    if (typeof electron === 'string' || !electron || !electron.app) return null;
    const { app, BrowserWindow, ipcMain, session: eSession } = electron;

    // Test harness (UCM_FAKE_ELECTRON): wrap the wiring so a wiring-time
    // TypeError (e.g. .then() on a sync handler) is observable from node tests.
    try {

    // ---- single instance guard --------------------------------------
    if (!app.requestSingleInstanceLock()) {
        app.quit();
        return;
    }
    app.on('second-instance', () => {
        if (mainWin && !mainWin.isDestroyed()) {
            mainWin.show();
            mainWin.focus();
        }
    });

    let mainWin = null;
    // The session runtime (guard/requireAuth/pushAuthStatus/armInactivity) is
    // shared with the remote browser frontend (see createSessionRuntime above).
    // The kiosk push targets the kiosk window's webContents; the remote push
    // (UCM_REMOTE=1) targets the websocket broadcast.
    const { guard, requireAuth, pushAuthStatus, armInactivity } = createSessionRuntime(
        (ch, payload) => { if (mainWin && !mainWin.isDestroyed()) mainWin.webContents.send(ch, payload); });

    // ---- kiosk window -------------------------------------------------
    function createKioskWindow() {
        const win = new BrowserWindow({
            width: 1280,
            height: 800,
            useContentSize: true,
            kiosk: true,
            fullscreen: true,
            frame: false,
            alwaysOnTop: true,
            resizable: false,
            movable: false,
            minimizable: false,
            maximizable: false,
            autoHideMenuBar: true,
            backgroundColor: '#262626', // round T-fix12: aubergine (matches the dark theme) — the pre-map flash reads as "loading" instead of a white blast
            show: false,
            webPreferences: {
                preload: path.join(__dirname, 'preload.js'),
                contextIsolation: true,
                nodeIntegration: false,
                sandbox: true,
                webviewTag: true,       // round I: <webview> for embedded localhost pages
                webSecurity: true,
                allowRunningInsecureContent: false,
                experimentalFeatures: false,
                spellcheck: false,
                devTools: false,
                backgroundThrottling: false,
            },
        });

        // Strict CSP injection — fully self-contained, works offline
        // (Vanilla CSS + Ubuntu fonts are bundled in build/).
        const csp = [
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self' 'unsafe-inline'",
            "font-src 'self' data:",
            "img-src 'self' data:",
            "connect-src 'self'",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
        ].join('; ');
        eSession.defaultSession.webRequest.onHeadersReceived((details, callback) => {
            callback({
                responseHeaders: {
                    ...details.responseHeaders,
                    'Content-Security-Policy': [csp],
                },
            });
        });
        // round J: self-signed TLS for the LOCAL-PAGE <webview> guests (LXD's
        // https://127.0.0.1:8443 UI). Verified against electron.d.ts: the
        // 'certificate-error' event fires on `app` (and per WebContents) — NOT
        // on Session — so the handler is app-level and scoped to the GUEST:
        // a <webview> with partition="ucm-local-pages" loads in
        // session.fromPartition('ucm-local-pages') (its OWN session, not the
        // default one), so we allow only when the offending webContents BELONGS
        // to that session AND the loopback/error policy passes. The kiosk's own
        // contents (default session) never match -> full verification untouched.
        const lpGuestSession = (typeof eSession.fromPartition === 'function')
            ? eSession.fromPartition('ucm-local-pages')
            : null;
        app.on('certificate-error', (event, webContents, url, error, certificate, callback) => {
            const isGuest = !!(lpGuestSession && webContents && webContents.session && webContents.session === lpGuestSession);
            const allow = isGuest && localPagesAllowSelfSignedCert({ url, error });
            event.preventDefault();
            callback(allow);
        });

        // No popups, no webviews, no navigation away from the app.
        win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
        win.webContents.on('will-navigate', (e) => e.preventDefault());
        win.webContents.on('devtools-opened', () => {
            if (!win.isDestroyed()) win.webContents.closeDevTools();
        });
        app.on('web-contents-created', (_e, contents) => {
            contents.on('will-attach-webview', (e) => e.preventDefault());
        });

        // ---- kiosk input trap: desktop-escape combos ------------------
        const KILL_COMBOS = [
            { key: 'F4', alt: true },        // Alt+F4
            { key: 'F5' },                   // F5
            { key: 'r', ctrl: true },        // Ctrl+R / Ctrl+Shift+R
            { key: 'F11' },                  // fullscreen toggle
            { key: 'w', ctrl: true },        // Ctrl+W close
            { key: 'Tab', alt: true },       // window switcher
        ];
        win.webContents.on('before-input-event', (event, input) => {
            if (input.type !== 'keyDown' || !input.key) return;
            const hit = KILL_COMBOS.some((c) =>
                input.key === c.key
                && (!!c.alt === !!input.alt)
                && (!!c.ctrl === !!input.control)
                && (c.shift === undefined || !!c.shift === !!input.shift));
            if (hit) event.preventDefault();
        });

        // ---- anti workspace-switch: force focus back ------------------
        win.on('blur', () => {
            if (!win.isDestroyed() && win.isVisible()) {
                setImmediate(() => {
                    if (!win.isDestroyed()) {
                        win.setAlwaysOnTop(true, 'screen-saver');
                        win.focus();
                    }
                });
            }
        });
        win.on('maximize', () => { if (!win.isDestroyed()) win.unmaximize(); });
        win.on('minimize', () => { if (!win.isDestroyed()) win.restore(); });

        // ---- kiosk content-size re-assert (round-T-fix bug 3) --------------
        // The window is useContentSize + fullscreen. On some Wayland/compositor
        // setups an external re-layout can leave the WEB-CONTENTS view stuck at
        // its initial 1280x800 while the window is taller — the bottom then shows
        // the window background (the user's "empty white space taking the bottom
        // half; the app can't be moved/resized because it is a fixed kiosk). The
        // app never resizes the window itself, so this only CLAMPS drift: if the
        // content size has stopped matching the full primary display, re-assert it.
        // Healthy state (content == work area) -> the 4px tolerance makes this a
        // NO-OP (no thrash). Uses the real display size (NOT a hardcoded 1280x800)
        // so it is correct at any VM resolution.
        let kioskReasserting = false;
        function kioskReassert() {
            if (!win || win.isDestroyed() || kioskReasserting) return;
            try {
                const disp = (electron.screen && electron.screen.getPrimaryDisplay)
                    ? electron.screen.getPrimaryDisplay() : null;
                if (!disp || !disp.workArea) return;
                const cs = win.getContentSize();
                const w = disp.workArea.width, h = disp.workArea.height;
                if (Math.abs(cs[0] - w) > 4 || Math.abs(cs[1] - h) > 4) {
                    kioskReasserting = true;
                    console.error('kiosk content-size drift ' + JSON.stringify(cs) + ' -> display ' + JSON.stringify([w, h]) + '; re-asserting');
                    try { win.setContentSize(w, h, false); } catch (e) {}
                    try { win.setFullScreen(true); } catch (e) {}
                    setTimeout(() => { kioskReasserting = false; }, 500);
                }
            } catch (e) { /* headless / no display — nothing to clamp */ }
        }
        win.on('resize', kioskReassert);
        win.on('blur', kioskReassert);
        win.on('focus', kioskReassert);
        // the most direct trigger: the web-contents VIEW resized (stuck at
        // 800px while the window is taller).
        win.webContents.on('resize', kioskReassert);

        win.once('ready-to-show', () => {
            win.show();
            // the initial kiosk/fullscreen layout can already be desynced
            // (contents pinned at 800px) — correct it once after show.
            setTimeout(kioskReassert, 300);
        });
        win.loadFile(path.join(__dirname, 'ui', 'index.html'));
        win.on('closed', () => { mainWin = null; });
        // round L: a running journal follow (-f child) dies with the window.
        win.on('closed', journalFollowKill);
        mainWin = win;

        // ---- test-only hook (UCM_E2E=1): report renderer bootstrap state, then quit.
        if (process.env.UCM_E2E === '1') {
            win.webContents.on('did-finish-load', () => {
                setTimeout(async () => {
                    let probe;
                    try {
                        // round KM: + the first-boot keymap step read through
                        // the REAL bridge (list + current over the real stub
                        // socket, no store login — rootOk). Poll up to 3 s for
                        // the picker to settle (loaded, or errored).
                        probe = await win.webContents.executeJavaScript(`
                            (async () => {
                                const t0 = Date.now();
                                let km = null;
                                while (Date.now() - t0 < 3000) {
                                    const s = document.querySelector('#setupKeymap');
                                    if (s) {
                                        const g = s.closest('.p-form__group');
                                        if (s.options.length > 0 || (g && g.classList.contains('is-error'))) {
                                            km = {
                                                value: s.value,
                                                err: g ? g.classList.contains('is-error') : null,
                                                overlayEl: !!document.querySelector('#keymapRestart'),
                                                // round KM part 2: the TWO-STEP structure — first boot
                                                // shows step 1 (the keyboard form), hides step 2 (the
                                                // password form); the password step's note is present.
                                                step1Hidden: !!(document.querySelector('#setupKeymapForm') && document.querySelector('#setupKeymapForm').classList.contains('ucm-hidden')),
                                                step2Hidden: !!(document.querySelector('#setupPasswordForm') && document.querySelector('#setupPasswordForm').classList.contains('ucm-hidden')),
                                                step1Btn: !!document.querySelector('#setupKeymapBtn'),
                                            };
                                            break;
                                        }
                                    }
                                    await new Promise((r) => setTimeout(r, 100));
                                }
                                // round KM: exercise the REAL preload 'apply'
                                // channel with a no-op (a fresh device picking
                                // English (US) writes nothing, no restart) — a
                                // typo in the channel name would surface here.
                                let applyNoop = null;
                                try { applyNoop = JSON.stringify(await window.ucmCore.keymaps.apply('us')); }
                                catch (e) { applyNoop = 'ERR:' + e.message; }
                                // round KM part 3: the REAL preload flag
                                // channel — a fresh state dir starts false
                                // (the keyboard step is still owed).
                                let flagVal = null;
                                try { flagVal = await window.ucmCore.keymaps.flag(); }
                                catch (e) { flagVal = 'ERR:' + e.message; }
                                return {
                                    bridge: typeof window.ucmCore,
                                    boot: !!(document.querySelector('#setupView') || document.querySelector('#loginView')),
                                    dark: document.documentElement.classList.contains('is-dark'),
                                    km: Object.assign({ applyNoop: applyNoop, flag: flagVal }, km || {}),
                                };
                            })()`,
                            false); // round T-fix13: dark = the real app booted dark (the shipped default, no pref)
                    } catch (err) {
                        probe = { error: String((err && err.message) || err) };
                    }
                    // ---- round I: the <webview> E2E (only when UCM_E2E_LOCALPAGE_URL is
                    //      set — the real sandbox/webviewTag check). Create a local
                    //      password + one GOOD (served) and one DEAD (unreachable) local
                    //      page through the REAL bridge, then navigate to each and report
                    //      what actually happened (good -> webview loaded the guest;
                    //      dead -> the app's load-failed fallback card).
                    if (process.env.UCM_E2E_LOCALPAGE_URL) {
                        const lpUrl = process.env.UCM_E2E_LOCALPAGE_URL;
                        const lpPort = parseInt(lpUrl.split(':')[2] || '9000', 10);
                        const deadUrl = 'http://127.0.0.1:' + (lpPort + 1);
                        // round J: a self-signed TLS localhost UI (the LXD case) —
                        // the app's scoped certificate allowance must let the
                        // <webview> proceed to the guest (page index 2).
                        const sslUrl = process.env.UCM_E2E_LOCALPAGE_SSL || null;
                        const LP_PROBE = `
                            (async () => {
                                const wait = (ms) => new Promise((r) => setTimeout(r, ms));
                                try {
                                    await window.ucmCore.auth.create('E2e-probe-1pass');
                                    await wait(1200);
                                    const pages = [
                                        { name: 'Up', url: ${JSON.stringify(lpUrl)} },
                                        { name: 'Down', url: ${JSON.stringify(deadUrl)} },
                                    ];
                                    ${sslUrl ? 'pages.push({ name: "TLS", url: ' + JSON.stringify(sslUrl) + ' });' : ''}
                                    await window.ucmCore.settings.setLocalPages(pages);
                                    await wait(700);
                                    const navUp = document.querySelector('.ucm-side a[data-view="lp-0"]');
                                    if (navUp) navUp.click();
                                    await wait(2500);
                                    const wv0 = document.querySelector('#view-lp-0 webview');
                                    const r0 = {
                                        active: !document.querySelector('#view-lp-0').classList.contains('ucm-hidden'),
                                        wv: !!wv0,
                                        url: wv0 ? wv0.getURL() : null,
                                        title: wv0 ? wv0.getTitle() : null,
                                    };
                                    const navDown = document.querySelector('.ucm-side a[data-view="lp-1"]');
                                    if (navDown) navDown.click();
                                    await wait(2500);
                                    const fb = document.querySelector('#view-lp-1 .ucm-webview__fallback');
                                    const r1 = {
                                        active: !document.querySelector('#view-lp-1').classList.contains('ucm-hidden'),
                                        fallback: fb ? !fb.classList.contains('ucm-hidden') : null,
                                        fbText: fb ? fb.textContent.trim().slice(0, 80) : null,
                                    };
                                    ${sslUrl ? `
                                    const navTls = document.querySelector('.ucm-side a[data-view="lp-2"]');
                                    if (navTls) navTls.click();
                                    await wait(2500);
                                    const wv2 = document.querySelector('#view-lp-2 webview');
                                    const r2 = {
                                        active: !document.querySelector('#view-lp-2').classList.contains('ucm-hidden'),
                                        wv: !!wv2,
                                        url: wv2 ? wv2.getURL() : null,
                                        title: wv2 ? wv2.getTitle() : null,
                                    };
                                    return { ok: true, r0, r1, r2 };` : 'return { ok: true, r0, r1 };'}
                                } catch (e) {
                                    return { ok: false, error: String((e && e.message) || e) };
                                }
                            })()`;
                        try {
                            probe.lp = await win.webContents.executeJavaScript(LP_PROBE, false);
                        } catch (err) {
                            probe.lp = { ok: false, error: String((err && err.message) || err) };
                        }

                        // ---- round L: the SYSTEM page E2E. READ-ONLY by
                        //      design: the probe reads the REAL journal (the
                        //      log-observe grant) + the REAL login1
                        //      ScheduledShutdown property (the shutdown
                        //      grant's D-Bus surface) — it NEVER calls
                        //      power()/powerSchedule() (a real PowerOff would
                        //      kill the suite).
                        const SYS_PROBE = `
                            (async () => {
                                const wait = (ms) => new Promise((r) => setTimeout(r, ms));
                                try {
                                    const core = window.ucmCore;
                                    const sy = {};
                                    try {
                                        const jt = await core.machine.journalTail({ lines: 20 });
                                        sy.journal = jt ? { ok: jt.ok, n: (jt.lines || []).length, first: (jt.lines && jt.lines.length) ? jt.lines[0].slice(0, 60) : null, error: jt.error || null } : null;
                                    } catch (e) { sy.journal = { ok: false, error: String(e.message || e) }; }
                                    try {
                                        const ps = await core.machine.powerScheduled();
                                        sy.scheduled = ps ? { active: ps.active, action: ps.action, usec: ps.usec } : null;
                                    } catch (e) { sy.scheduled = { error: String(e.message || e) }; }
                                    // round MEM: the REAL memory READ (core tmp.size + swap.size via
                                    // the conf doc) - READ-ONLY, the probe never writes (a write would
                                    // remount /tmp on the kiosk). Shape: each field is string|number|null
                                    // (absent = the default state).
                                    try {
                                        const mem = await core.machine.memoryRead();
                                        sy.memory = mem ? { tmp: mem.tmp, swap: mem.swap } : null;
                                    } catch (e) { sy.memory = { error: String(e.message || e) }; }
                                    // round JRN: the REAL journal persistence READ (core
                                    // journal.persistent via the conf doc) - READ-ONLY, the
                                    // probe never flips the toggle (a write would create or
                                    // remove /var/log/journal on the kiosk). absent = false
                                    // (the fresh-Core volatile default).
                                    try {
                                        const jr = await core.machine.journalPersistentRead();
                                        sy.journalPersistent = jr ? { persistent: jr.persistent === true || jr.persistent === 'true' || jr.persistent === 1 } : null;
                                    } catch (e) { sy.journalPersistent = { error: String(e.message || e) }; }
                                    document.querySelector('.ucm-side a[data-view="system"]').click();
                                    await wait(1500);
                                    sy.viewActive = !document.querySelector('#view-system').classList.contains('ucm-hidden');
                                    sy.cards = Array.from(document.querySelectorAll('#view-system .p-card .p-heading--5')).map((h) => h.textContent.trim());
                                    // round T-KM4: the KEYBOARD card (the 5th System card, between Time and
                                    // System power) - READ-ONLY: report the picker (fed by the real 98-entry
                                    // list) + the Apply button (enabled once the picker settles). The probe
                                    // never calls keymaps.apply (that would restart the frame).
                                    const ksel = document.querySelector('#keymapSelect');
                                    const kbtn = document.querySelector('#keymapApplyBtn');
                                    sy.kmCard = ksel ? { present: true, opts: ksel.options.length, value: ksel.value, btnPresent: !!kbtn, btnDisabled: kbtn ? kbtn.disabled : null } : { present: false };
                                    // round MEM: the MEMORY card (3rd of the System cards, between
                                    // Snap refresh schedule and Time) - READ-ONLY: report the two
                                    // pickers (Default / No swap preselected when the option is unset)
                                    // + the Apply buttons. (this block is inside a template literal - keep it plain)
                                    const mtmp = document.querySelector('#memTmpSelect');
                                    const mswp = document.querySelector('#memSwapSelect');
                                    sy.memCard = (mtmp && mswp) ? {
                                        present: true,
                                        tmp: { value: mtmp.value, opts: mtmp.options.length },
                                        swap: { value: mswp.value, opts: mswp.options.length },
                                        btns: !!document.querySelector('#memApplyBtn'),
                                    } : { present: false };
                                    // round JRN: the JOURNAL card's persistence p-switch -
                                    // READ-ONLY: report present + checked + the state line
                                    // (a fresh core is volatile: unchecked, "Volatile").
                                    const jsw = document.querySelector('#journalPersistentSwitch');
                                    sy.jrnCard = jsw ? {
                                        present: true,
                                        checked: jsw.checked,
                                        state: (document.querySelector('#journalPersistentState') || {}).textContent || null,
                                    } : { present: false };
                                    // round USR: the USERS card - READ-ONLY: report
                                    // the real user list (GET /v2/users through the
                                    // bridge; a fresh stub core has none -> []) + the
                                    // card DOM (present, the add form + the list
                                    // container). The probe never creates/removes.
                                    try {
                                        const us = await core.users.list();
                                        sy.users = { ok: Array.isArray(us), n: Array.isArray(us) ? us.length : 0 };
                                    } catch (e) { sy.users = { ok: false, error: String((e && e.message) || e) }; }
                                    const ulist = document.querySelector('#userList');
                                    const uemail = document.querySelector('#userEmail');
                                    const uadd = document.querySelector('#userAddBtn');
                                    sy.usersCard = (ulist && uemail && uadd) ? {
                                        present: true,
                                        rows: ulist.querySelectorAll('.ucm-users__row').length,
                                        empty: !!ulist.querySelector('.ucm-users__empty'),
                                    } : { present: false };
                                    // round P: the REAL process read (main.js readProcs over
                                    // /proc, exposed through the preload bridge the SAME way the
                                    // app consumes it). READ-ONLY: the probe never kills anything
                                    // (the Stop path is SIGKILL - not safe to fire in E2E); it
                                    // only proves the read path + shape: n>0 and every row
                                    // well-formed. (The renderer is sandboxed - no process.pid -
                                    // so the "own pid present" proof lives in the integration
                                    // suite, which runs readProcs in plain node.)
                                    try {
                                        const pr = await core.machine.procs();
                                        const shape = Array.isArray(pr) && pr.length > 0 && pr.every((r) =>
                                            Number.isInteger(r.pid) && r.pid > 0 && typeof r.name === 'string' && r.name.length > 0
                                            && typeof r.state === 'string' && Number.isInteger(r.ppid) && r.ppid >= 0
                                            && Number.isInteger(r.rss) && r.rss >= 0 && (r.cpu == null || (typeof r.cpu === 'number' && r.cpu >= 0 && r.cpu <= 100)));
                                        sy.procs = { ok: shape, n: Array.isArray(pr) ? pr.length : 0 };
                                    } catch (e) { sy.procs = { ok: false, error: String((e && e.message) || e) }; }
                                    // round M: the REAL model-assertion READ (core.system.model ->
                                    // main.js getModelAssertion -> GET /v2/assertions/model, the REST
                                    // equivalent of 'snap known model') through the SAME preload bridge
                                    // the app consumes. READ-ONLY. Shape, not content: this env may or
                                    // may not carry a model (a stub socket / device without one resolves
                                    // to {}), so we prove the PATH returns an object (never an error) and,
                                    // when a model IS present, that it has the identity field.
                                    try {
                                        const mm = await core.system.model();
                                        const isObj = mm && typeof mm === 'object' && !Array.isArray(mm);
                                        sy.model = { ok: !!isObj, keys: isObj ? Object.keys(mm).length : 0, hasModel: !!(isObj && mm.model) };
                                    } catch (e) { sy.model = { ok: false, error: String((e && e.message) || e) }; }
                                    // round SER: the REAL serial-assertion READ (core.system.serial ->
                                    // main.js getSerialAssertion -> GET /v2/assertions/serial, the REST
                                    // equivalent of 'snap known serial'). READ-ONLY. Shape, not content:
                                    // this box is unregistered -> the daemon answers 200 with an EMPTY
                                    // body -> {} after parsing (NOT an error). Proves the PATH resolves
                                    // to an object and, when a serial IS present, it carries a header.
                                    try {
                                        const ss = await core.system.serial();
                                        const so = ss && typeof ss === 'object' && !Array.isArray(ss);
                                        sy.serial = { ok: !!so, keys: so ? Object.keys(ss).length : 0, hasSerial: !!(so && ss.serial) };
                                    } catch (e) { sy.serial = { ok: false, error: String((e && e.message) || e) }; }
                                    // round T: the REAL time READ (timedate1
                                    // Properties.Get — granted by the EXISTING
                                    // timeserver-control plug; READ-ONLY, the
                                    // probe never sets time/zone).
                                    try {
                                        const tr = await core.machine.timeRead();
                                        sy.time = tr ? { usecOk: tr.usec != null, zone: tr.zone, ntp: tr.ntp, zones: (tr.zones || []).length } : null;
                                    } catch (e) { sy.time = { error: String(e.message || e) }; }
                                    return { ok: true, sy };
                                } catch (e) {
                                    return { ok: false, error: String((e && e.message) || e) };
                                }
                            })()`;
                        try {
                            probe.sys = await win.webContents.executeJavaScript(SYS_PROBE, false);
                        } catch (err) {
                            probe.sys = { ok: false, error: String((err && err.message) || err) };
                        }
                    }
                    console.log('UCM_E2E_RESULT ' + JSON.stringify(probe));
                    app.quit();
                }, 800);
            });
        }
    }

    // The handler table is shared with the remote browser frontend (see
    // registerIpcHandlers above). The kiosk transport wires ipcMain + the
    // kiosk window's webContents; the remote transport (UCM_REMOTE=1) wires a
    // websocket server. Same handlers, same session/watchdog — no duplication.
    const ipcTransport = {
        register: (ch, fn) => ipcMain.handle(ch, fn),
        push: (ch, payload) => {
            if (mainWin && !mainWin.isDestroyed()) mainWin.webContents.send(ch, payload);
        },
        onActivity: (fn) => ipcMain.on('session:activity', fn),
    };
    registerIpcHandlers({ guard, requireAuth, pushAuthStatus, armInactivity, session, transport: ipcTransport });

    // ---- app lifecycle ------------------------------------------------
    app.whenReady().then(() => {
        createKioskWindow();
        ipfwdApplyPref(); // round 51: re-apply the stored ip-forwarding pref at startup
        app.on('activate', () => {
            if (BrowserWindow.getAllWindows().length === 0) createKioskWindow();
        });
    });
    app.on('window-all-closed', () => app.quit());
    app.on('will-quit', () => {
        session.localAuthenticated = false;
        clearStoreSession('quit');
    });

    return { app, BrowserWindow };
    } catch (wireErr) { app.__wireErr = wireErr; throw wireErr; }
}


// Rewrite a LOOPBACK local-page URL so a LAN browser can load the app
// DIRECTLY at its real origin (option B — direct load). The stored entry
// URL is loopback (http://localhost:8000, http://127.0.0.1:8000,
// http://[::1]:8000); on the device that resolves to the device itself,
// but a LAN browser would resolve 'localhost' to ITS OWN machine. So we
// swap the loopback HOST for the device's LAN host (the same host the
// browser used to reach the UCM remote frontend — window.location.hostname
// in the renderer), keeping the protocol, port, path, query and hash.
//
// This gives the app its REAL origin inside the iframe, so window.location
// is correct: runtime-built API base URLs, absolute asset paths and
// href="/" navigation all behave exactly as they do in the kiosk's
// <webview>. Only loopback hosts are rewritten; a non-loopback URL (which
// validLocalPageUrl already rejects on the server) is returned unchanged.
//
// Pure function, unit-tested in test/run-integration.js [21].
function lpDirectUrl(url, deviceHost) {
    if (typeof url !== 'string' || url === '') return url;
    let u;
    try { u = new URL(url); } catch { return url; }
    if (!LOCAL_PAGE_HOSTS.includes(u.hostname.toLowerCase().replace(/^\[|\]$/g, ''))) return url;
    if (typeof deviceHost !== 'string' || deviceHost === '') return url;
    // Rebuild with the device host. URL.toString() re-adds the brackets
    // around an IPv6 literal automatically, and preserves port/path/query/
    // hash. We only change the host.
    u.hostname = deviceHost;
    return u.toString();
}

// Strip the framing-blocking response headers so a local page that sets
// X-Frame-Options / CSP frame-ancestors can still be framed by the remote
// frontend's proxy (the kiosk's <webview> is exempt from these; the browser
// iframe is not). Two mechanisms, both handled:
//   - X-Frame-Options: DENY / SAMEORIGIN  -> removed entirely.
//   - Content-Security-Policy: ... frame-ancestors <list> ...  -> the
//     frame-ancestors directive is removed; the REST of the CSP is preserved
//     verbatim (an app's other CSP directives — script-src, style-src, … —
//     are its own security policy and must not be weakened). If frame-ancestors
//     was the ONLY directive, the whole header is dropped.
//
// This is a deliberate, local-trust decision: the framed pages are the
// device's OWN loopback services, surfaced through the user's authenticated
// remote console — the same trust boundary the kiosk's <webview> already
// draws. It does NOT touch the app's other security headers.
//
// Mutates and returns the SAME headers object (Node's ur.headers is a plain
// lower-cased-key object). Pure enough to unit-test in test/run-integration.js
// [22]; the per-app port proxy calls it on every proxied response.
function lpStripFramingHeaders(headers) {
    if (!headers || typeof headers !== 'object') return headers;
    // X-Frame-Options: gone. (Node lower-cases incoming header keys.)
    delete headers['x-frame-options'];
    // CSP: drop ONLY the frame-ancestors directive, keep the rest.
    const csp = headers['content-security-policy'];
    if (typeof csp === 'string' && csp !== '') {
        const kept = csp.split(';')
            .map((d) => d.trim())
            .filter((d) => d !== '' && !/^frame-ancestors/i.test(d));
        if (kept.length) headers['content-security-policy'] = kept.join('; ');
        else delete headers['content-security-policy'];
    }
    return headers;
}

// True when a response's headers would BLOCK the browser from framing it:
// X-Frame-Options (any value) or a CSP frame-ancestors directive. The browser
// iframe enforces those; the kiosk's <webview> does not. The remote probe uses
// this to decide whether a local page must be routed through the /lp/<n>/
// proxy (which strips the headers) instead of being loaded directly.
// Pure + exported for tests (test [22]).
function lpBlocksFraming(headers) {
    if (!headers || typeof headers !== 'object') return false;
    if (headers['x-frame-options']) return true;
    const csp = headers['content-security-policy'];
    if (typeof csp === 'string' && /(^|;)\s*frame-ancestors/i.test(csp)) return true;
    return false;
}

/* ------------------------------------------------------------------ *
 * 11b. Per-app port proxy (remote mode only) — the replacement for the
 *      /lp/<n>/ sub-path proxy.
 *
 *      WHY: the sub-path proxy frames every local page under ONE shared
 *      origin (the UCM frontend's :8765), so all framed apps collide on
 *      localStorage / cookies, and every absolute asset path / <base> /
 *      redirect has to be rewritten to carry the /lp/<n>/ prefix. The
 *      per-app port proxy gives each local page its OWN UCM-bound port
 *      instead: the LAN browser's iframe loads http://<device>:<proxyPort>/,
 *      the app sits at the ROOT of its own origin, so root-relative paths
 *      just work, each app gets isolated storage, and the body can be
 *      STREAMED (no buffering, no gzip decode). The app's REAL port is
 *      untouched — the proxy port is an ADDITIONAL origin only the remote
 *      iframe uses.
 *
 *      What still needs handling under a per-app port (browser-verified):
 *        - framing headers: still stripped (the app sends X-Frame-Options /
 *          frame-ancestors; the proxy removes them — lpStripFramingHeaders).
 *        - <base href="~/"/> (Blazor/ASP.NET): the "~" is a SERVER-side root
 *          marker; the browser resolves it LITERALLY against the document
 *          URL, so under a root origin it becomes /~/ (wrong — assets 404).
 *          Fixed by lpFixBaseTag (rewrite the base tag to "/"), buffering
 *          text/html only.
 *        - https apps with a SELF-SIGNED cert (Pi-hole, LXD): a browser
 *          iframe CANNOT be told to accept one (the interstitial has no
 *          "proceed" any more), so https local pages ALWAYS route through
 *          the proxy (lpShouldProxy) — the proxy terminates TLS itself
 *          (rejectUnauthorized: false, the same local-trust decision the
 *          kiosk's scoped certificate-error allowance makes) and serves the
 *          iframe plain http on the proxy port.
 *        - same-app absolute redirects (Home Assistant's onboarding 302 ->
 *          http://127.0.0.1:8123/): the app's Location headers pass through
 *          UNTOUCHED — the proxy's own origin IS the app's origin (same
 *          host:port), so a redirect back at the app is already a redirect
 *          back at the proxy; re-writing it would only risk mangling a
 *          legitimately different origin.
 *      Everything else streams untouched.
 *
 *      Pure functions, unit-tested in test/run-integration.js [25].
 * ------------------------------------------------------------------ */

// The default base port for the per-app proxies. 18550 is deliberately away
// from the ports snaps commonly use (3000/5000/8000/8080) and from UCM's own
// remote console port (8765) — a 5-digit range far less likely to clash
// with webapp ports than the old 8xxx range. Configurable via
// UCM_PROXY_PORT_BASE. LOCAL_PAGES_MAX (10) ports are allocated: base .. base+9.
const LP_PROXY_PORT_DEFAULT = 18550;

// The configured base port (env override, else the default). Pure.
function lpProxyPortBase() {
    const v = parseInt(process.env.UCM_PROXY_PORT_BASE || '', 10);
    return Number.isInteger(v) && v > 0 && v < 65536 ? v : LP_PROXY_PORT_DEFAULT;
}

// The proxy port for local page index `idx` (base + idx). Pure.
function lpProxyPortFor(idx, base) {
    const b = Number.isInteger(base) ? base : lpProxyPortBase();
    return b + idx;
}

// Decide whether a local page MUST be routed through its per-app proxy
// instead of being direct-loaded in the iframe. Two cases, both about the
// browser refusing to embed a page the proxy could otherwise serve:
//
//  (a) https with a SELF-SIGNED cert (Pi-hole, LXD, ...). A browser iframe
//      cannot be told to accept one: the cert interstitial has no "proceed"
//      any more, and the kiosk's scoped certificate-error allowance (round J)
//      exists precisely because there is no man-in-the-middle channel on
//      loopback. The proxy terminates TLS itself (rejectUnauthorized: false —
//      the same local-trust decision) and serves the iframe plain http on the
//      proxy port, so the cert never reaches the browser at all.
//  (b) framing-blocking headers (X-Frame-Options / CSP frame-ancestors) —
//      the daemon's probe reports those separately ('framed'); the renderer
//      routes on the union of the two.
//
// Pure + exported for tests (test [25]).
function lpShouldProxy(url) {
    if (typeof url !== 'string' || url === '') return false;
    try { return new URL(url).protocol === 'https:'; } catch { return false; }
}

// Re-point a redirect Location header at the PER-APP PROXY's own origin.
// Under a per-app port the proxy's host:port IS the app's origin, so a
// same-app absolute redirect (Home Assistant's onboarding 302 ->
// http://127.0.0.1:8123/) is already pointing back at the app — but at the
// app's REAL origin, where the framing headers would block the iframe again.
// So a Location whose host is a LOOPBACK host (any spelling) AND whose port
// equals the app's own port is re-pointed at the proxy's host:port (the
// browser's view of this app), keeping path/query/hash. A redirect to a
// GENUINELY different origin (a CDN, another host, another port) is left
// alone. `selfOrigin` is the app's own origin as "host:port". Pure.
function lpRepointLocation(loc, reqHost, selfOrigin, targetProtocol) {
    if (typeof loc !== 'string' || loc === '' || typeof reqHost !== 'string' || reqHost === '') return loc;
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(loc)) return loc;  // not scheme-qualified: leave it
    try {
        const lu = new URL(loc);
        const h = lu.hostname.toLowerCase().replace(/^\[|\]$/g, '');
        const port = lu.port || (lu.protocol === 'https:' ? '443' : '80');
        // Is this redirect pointing back at the app's OWN loopback origin?
        const selfPort = (typeof selfOrigin === 'string' && selfOrigin) ? selfOrigin.split(':')[1] : null;
        if (LOCAL_PAGE_HOSTS.includes(h) && selfPort && port === selfPort) {
            // yes: re-point it at the proxy's own host:port (the browser's
            // view of this app), preserving path/query/hash.
            lu.host = reqHost;
            // MIXED-CONTENT FIX: upgrade http -> https when the proxy serves
            // TLS. The app's redirect is http:// (its real origin), but the
            // browser's iframe is on an https console — an http:// redirect
            // target is MIXED CONTENT and the browser BLOCKS it (blank page).
            // The proxy serves TLS with the same leaf cert (SAN is host-based,
            // covers every port), so https://<reqHost> is valid and trusted.
            if (targetProtocol === 'https:' && lu.protocol === 'http:') {
                lu.protocol = 'https:';
                // https default port is 443; if the URL had no explicit port
                // (or had :80), drop it so the browser uses the default.
                if (lu.port === '80' || lu.port === '') lu.host = reqHost;
            }
            return lu.toString();
        }
    } catch { /* unparseable: leave it alone */ }
    return loc;  // genuinely another origin
}

// Fix a <base href="..."> tag for a ROOT origin. Blazor/ASP.NET emits
// <base href="~/"/> — the "~" is a server-side root marker the browser
// resolves LITERALLY, so under the per-app proxy's root origin it becomes
// /~/ (wrong). Map "~/" -> "/", "~" -> "/", "~/x" -> "/x"; an absolute or
// relative base is left as-is (it already resolves correctly at the root).
// Returns the rewritten HTML (only the base tag changes). Pure.
function lpFixBaseTag(html) {
    if (typeof html !== 'string' || html === '') return html;
    return html.replace(/<base\b([^>]*)>/gi, (whole, attrs) => {
        return '<base' + attrs.replace(/\bhref\s*=\s*("([^"]*)"|'([^']*)')/i, (w, q, dq, sq) => {
            const inner = dq !== undefined ? dq : sq;
            if (inner === undefined) return w;
            let rw;
            if (inner === '~/' || inner === '~') rw = '/';
            else if (inner.startsWith('~/')) rw = '/' + inner.slice(2);
            else rw = inner;  // absolute/relative: already correct at the root
            return 'href="' + rw + '"';
        }) + '>';
    });
}

// ------------------------------------------------------------------ *
// Local-page proxy: content-encoding handling.
//
// The proxy REWRITES rewritable bodies (it must — absolute asset paths
// have to gain the /lp/<n>/ prefix), so it cannot simply pipe a compressed
// response through: rewriting compressed bytes is impossible, and leaving a
// stale Content-Encoding: gzip on a body it mangled via toString('utf8')
// gives the browser garbage to gunzip -> Firefox ERR_CONTENT_DECODING_FAILED
// (the ErsatzTV case: ASP.NET gzips its HTML).
//
// The fix has two halves:
//   (a) accept-encoding: identity upstream, so a well-behaved server sends
//       an UNCOMPRESSED body.
//   (b) lpDecodeBody(): a server that ignores (a) and compresses anyway is
//       decoded here, rewritten as text, and re-sent UNCOMPRESSED with the
//       Content-Encoding header dropped — the browser then sees plain text
//       with a correct Content-Length. (We do not re-compress: these are
//       loopback documents on the device's own network, and a correct
//       uncompressed response is always valid.)
//
// Both are pure and unit-tested in test/run-integration.js [23].
// ------------------------------------------------------------------ */

// The Content-Encoding values we can decode. 'br' (brotli) and 'zstd' are
// deliberately absent: Node's zlib has no built-in br/zstd DECODER that is
// guaranteed present, and a server that compresses with those after being
// told identity-only is pathological. gzip + deflate cover the real world
// (ASP.NET/ErsatzTV uses gzip; most stacks do too).
const LP_DECODABLE = { 'gzip': true, 'x-gzip': true, 'deflate': true };

// True when the response's Content-Encoding names a scheme we can decode.
function lpCanDecode(headers) {
    if (!headers || typeof headers !== 'object') return false;
    const ce = headers['content-encoding'];
    if (typeof ce !== 'string' || ce === '') return false;
    // Content-Encoding can be a comma-separated list; we only handle a single
    // encoding (what real servers send for a document). Anything we cannot
    // decode -> false (the response is passed through untouched).
    return LP_DECODABLE[ce.trim().toLowerCase()] === true;
}

// Decode a body whose Content-Encoding is gzip/x-gzip/deflate. Returns a
// Buffer of the decoded bytes, or null when the encoding is not decodable
// (caller then passes the response through untouched). 'deflate' is tried as
// raw-inflate first (zlib wrapper) then as fallback (some servers send raw
// deflate without the zlib header); Node's inflateRaw is the permissive one.
function lpDecodeBody(buf, headers) {
    if (!Buffer.isBuffer(buf)) return null;
    if (!lpCanDecode(headers)) return null;
    const ce = String(headers['content-encoding']).trim().toLowerCase();
    try {
        if (ce === 'gzip' || ce === 'x-gzip') {
            return zlib.gunzipSync(buf);
        }
        if (ce === 'deflate') {
            try { return zlib.inflateSync(buf); }
            catch (_) { return zlib.inflateRawSync(buf); }
        }
    } catch (_) {
        return null; // undecodable -> caller passes through
    }
    return null;
}

/* ------------------------------------------------------------------ *
 * 12. Remote browser frontend (UCM_REMOTE=1): serve the SAME ui/ over
 *     HTTP + a websocket transport, so a LAN desktop browser gets the
 *     real app (not a pixel stream). NO Electron window is created; the
 *     SAME registerIpcHandlers + createSessionRuntime + module-level
 *     snapd/auth logic back it. Additive — the kiosk path (initElectron)
 *     is untouched; this runs INSTEAD of it when UCM_REMOTE=1.
 *
 *     Pieces:
 *       - a static file server for the repo root (so ui/index.html +
 *         ../build/... + ../fonts/... all resolve), routing / -> /ui/index.html
 *       - a websocket endpoint (/ws) carrying the ucmCore invoke/push traffic
 *       - a loopback reverse proxy (/lp/<n>/...) for the local-pages feature
 *         (the browser has no <webview>; the UI frames /lp/<n>/ instead, and
 *         the proxy fetches from the device's localhost so "localhost in the
 *         app" is preserved without exposing the device's loopback)
 *       - the ws transport wired to registerIpcHandlers (omitKeymaps: the
 *         browser has its own keyboard, so the device keymap is irrelevant
 *         and the first-boot keymap-gated setup step is suppressed) and to
 *         createSessionRuntime (push -> ws broadcast)
 *
 *     LAN-only first cut: binds to the LAN IP (or 0.0.0.0) over plain
 *     HTTP/WS; the app's local-password gate (auth:login) fronts it. TLS +
 *     a token are a later increment if the threat model changes.
 * ------------------------------------------------------------------ */
function initRemote() {
    let WebSocketServer;
    try {
        // eslint-disable-next-line global-require
        WebSocketServer = require('ws').WebSocketServer || require('ws').Server;
    } catch {
        console.error('UCM_REMOTE=1 but the "ws" package is not available — ' +
            'is it installed in the production node_modules?');
        process.exit(1);
    }

    const ROOT = __dirname;                      // the repo root (ui/, build/ live here)
    const UI_DIR = path.join(ROOT, 'ui');
    const PORT = parseInt(process.env.UCM_REMOTE_PORT || '8765', 10);
    const HOST = process.env.UCM_REMOTE_HOST || '0.0.0.0';

    const MIME = {
        '.html': 'text/html; charset=utf-8',
        '.css': 'text/css; charset=utf-8',
        '.js': 'application/javascript; charset=utf-8',
        '.json': 'application/json; charset=utf-8',
        '.svg': 'image/svg+xml',
        '.png': 'image/png',
        '.jpg': 'image/jpeg',
        '.jpeg': 'image/jpeg',
        '.gif': 'image/gif',
        '.woff2': 'font/woff2',
        '.woff': 'font/woff',
        '.ttf': 'font/ttf',
        '.ico': 'image/x-icon',
    };

    // ---- the session runtime: push -> all connected ws clients ----------
    // Multi-session model: multiple browsers can be connected simultaneously
    // (the user may test in two browsers, or a second admin may connect).
    // Each client gets the same pushes (shared auth state). A toast notifies
    // existing sessions when a new one connects (awareness / forensics).
    const remoteClients = new Set();
    const push = (channel, payload) => {
        const msg = JSON.stringify({ __push: channel, payload });
        for (const client of remoteClients) {
            if (client.readyState === 1 /* OPEN */) {
                try { client.send(msg); }
                catch { remoteClients.delete(client); }
            }
        }
    };
    const { guard, requireAuth, pushAuthStatus, armInactivity } = createSessionRuntime(push);

    // Seed the local-gate state BEFORE the server accepts any connection. The
    // ws 'connection' handler pushes statusPayload() immediately on connect; if
    // session.localInitialized were still its initial false here, that first
    // push would carry initialized:false and the browser's boot would render the
    // first-boot setup screen even when a local password already exists (the
    // stale push can land after — or overwrite — the boot's auth:status request,
    // which calls detectInitialized() and would report the truth). Detecting at
    // startup makes the very first push correct, so the gate shows login (not
    // setup) for an already-initialized device. (The kiosk gets away without
    // this because it has no connect-time push — its pushAuthStatus only fires
    // on real auth changes — but the remote frontend pushes on every connect.)
    detectInitialized();

    // ---- local-page reachability probing (remote mode only) ------------
    // A direct-load local page that is DOWN (its port is closed) renders the
    // browser's own connection-refused page inside the iframe and fires 'load'
    // (NOT 'error') — and the frame is cross-origin, so the renderer cannot
    // inspect it to tell "down" from "up". So we probe from the SERVER side
    // (the daemon CAN reach the loopback target) and surface the result to the
    // renderer through a same-origin endpoint (GET /lp-reach), which the
    // renderer polls when it renders the local pages. Cached + refreshed on a
    // slow interval so the probe is cheap; the kiosk path is untouched (this
    // whole block lives in initRemote).
    //
    // url -> { ok: boolean, framed: boolean, ts: number }.
    //   'ok'     — true when the loopback target answered at all (any HTTP
    //              response = reachable; a connection error / timeout =
    //              unreachable). We do NOT care about the status code or body —
    //              a 404/500 still means the app is UP (and may be showing its
    //              own error, which is the app's business, not ours).
    //   'framed' — true when the app BLOCKS being framed by sending a framing-
    //              blocking response header: X-Frame-Options (DENY/SAMEORIGIN/
    //              ALLOW-FROM …) or a CSP frame-ancestors directive. The browser
    //              iframe enforces those (the kiosk's <webview> does not), so a
    //              'framed' page must be routed through the /lp/<n>/ proxy —
    //              which strips those headers (lpStripFramingHeaders) — instead
    //              of being loaded directly. 'framed' is only meaningful when
    //              'ok' is true; it is false for an unreachable page.
    //
    // The probe reads the RESPONSE HEADERS of the app's root (and discards the
    // body) — one cheap request per page per TTL. This is the hybrid's
    // zero-config detector: no per-app toggles, the daemon decides from the
    // app's own headers whether direct load would be blocked.
    const lpReach = new Map();
    const LP_PROBE_TTL_MS = 15000;     // re-probe at most every 15s per page
    // BUG B support: 3s (was 2s) — a slow-but-alive app (fabrica's Go backend
    // on a cold start, Plex's web UI) should not be marked unreachable on a
    // transient delay. A genuinely dead port still refuses in <100ms, so the
    // extra second only helps the slow-start case.
    const LP_PROBE_TIMEOUT_MS = 3000;


    function probeLocalPage(entry) {
        return new Promise((resolve) => {
            let u;
            try { u = new URL(entry.url); } catch { resolve({ ok: false, framed: false, secure: false }); return; }
            const isHttps = u.protocol === 'https:';
            const mod = isHttps ? require('https') : require('http');
            const port = u.port || (isHttps ? 443 : 80);
            const req = mod.request({
                hostname: u.hostname,
                port,
                path: '/',
                method: 'GET',
                // self-signed loopback certs (Pi-hole, LXD https://127.0.0.1:8443):
                // the same local-trust decision the kiosk's webview + the proxy
                // make — the probe must see the app's headers, not a TLS error.
                rejectUnauthorized: false,
                timeout: LP_PROBE_TIMEOUT_MS,
                headers: { host: u.host },
            }, (ur) => {
                // ANY response = reachable. Read whether its headers would block
                // framing, THEN destroy the socket — we never read the body (a
                // reachability + framing check, not a fetch).
                const framed = lpBlocksFraming(ur.headers);
                ur.destroy();
                req.destroy();
                // 'secure': the app is https — a browser iframe can never accept
                // its self-signed cert (no interstitial proceed any more), so the
                // renderer MUST route it through the proxy (which terminates TLS
                // and serves plain http). Computed from the URL synchronously;
                // reported here so the renderer has ONE source of truth.
                resolve({ ok: true, framed, secure: isHttps });
            });
            req.on('error', () => { try { req.destroy(); } catch (_) {} resolve({ ok: false, framed: false, secure: isHttps }); });
            req.on('timeout', () => { try { req.destroy(); } catch (_) {} resolve({ ok: false, framed: false, secure: isHttps }); });
            req.end();
        });
    }
    // Probe one entry, honouring the TTL cache. Returns the cached/refreshed
    // { ok, framed, secure }. Failures are cached too (so a down app isn't
    // re-probed every call).
    async function lpReachable(entry) {
        const now = Date.now();
        const cached = lpReach.get(entry.url);
        if (cached && (now - cached.ts) < LP_PROBE_TTL_MS) return cached;
        const r = await probeLocalPage(entry);
        lpReach.set(entry.url, { ok: r.ok, framed: r.framed, ts: now });
        return lpReach.get(entry.url);
    }
    // Refresh the whole list in the background (fire-and-forget). Called at
    // startup and on a slow interval; the endpoint reads the cache.
    function probeAllLocalPages() {
        for (const e of localPages) {
            // bypass the TTL on the explicit refresh so the cache stays warm
            lpReach.delete(e.url);
            lpReachable(e).catch(() => {});
        }
    }
    probeAllLocalPages();
    const lpProbeTimer = setInterval(probeAllLocalPages, LP_PROBE_TTL_MS);
    if (lpProbeTimer.unref) lpProbeTimer.unref(); // never hold the process open

    // ---- the per-app port proxies (remote mode only) -------------------
    // One http.Server per local page, bound to 0.0.0.0:<base+idx> (base from
    // UCM_PROXY_PORT_BASE, default 18550). Each reverse-proxies ALL requests to
    // that page's loopback target, strips the framing headers, re-points
    // same-app absolute redirects at the proxy's own host:port, fixes a Blazor
    // <base href="~/"> in text/html responses, and STREAMS everything else
    // (no buffering, no gzip decode). WebSocket upgrades are tunnelled to the
    // app's loopback ws server. This is the replacement for the /lp/<n>/
    // sub-path proxy: the app sits at the ROOT of its OWN origin, so root-
    // relative paths just work and each app gets isolated storage. The app's
    // REAL port is untouched — these are ADDITIONAL origins only the remote
    // iframe uses. (The /lp/<n>/ proxy still exists during the transition; the
    // renderer switches to these per-app ports in a later chunk.)
    const lpProxyServers = new Map();   // idx -> { server, port, entry }

    // The per-app proxy's "app unreachable" page: honest, branded, and
    // actionable (a Retry hint). Shown when the loopback target refuses the
    // connection or drops mid-response — the app is down or still starting.
    // Pure (no DOM), so it is trivially testable.
    function lpDownPage(name, detail) {
        const safe = String(detail || '').replace(/[<>&]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;' }[c]));
        const safeName = String(name || '').replace(/[<>&]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;' }[c]));
        return '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
            '<meta name="viewport" content="width=device-width, initial-scale=1">' +
            '<title>UCM \u00b7 ' + safeName + ' unreachable</title></head>' +
            '<body style="margin:0;font-family:Ubuntu,sans-serif;background:#f7f7f7;color:#111;' +
            'display:flex;align-items:center;justify-content:center;min-height:100vh;">' +
            '<div style="max-width:34rem;padding:2rem;text-align:center;">' +
            '<div style="width:3rem;height:3rem;border-radius:50%;background:#E95420;margin:0 auto 1.25rem;"></div>' +
            '<h1 style="font-size:1.25rem;font-weight:400;margin:0 0 .5rem;">Can\u2019t reach ' + safeName + '</h1>' +
            '<p style="color:#666;margin:0 0 1rem;line-height:1.5;">The embedded page did not answer. ' +
            'The app may still be starting, or it is not running.</p>' +
            '<p style="color:#888;font-size:.8rem;margin:0 0 1.25rem;word-break:break-word;">' + safe + '</p>' +
            '<p style="color:#666;font-size:.85rem;margin:0;">Use the <strong>Reload</strong> button in the top bar ' +
            'to try again once the app is up.</p>' +
            '</div></body></html>';
    }

    // TLS: when the local CA + device leaf exist (ensureTlsMaterial generated
    // them on first boot, persisted in $SNAP_COMMON/ucm-tls/), serve HTTPS +
    // WSS so the password + session are encrypted on the wire. The browser
    // trusts the chain once the user has imported the CA ONCE (see /trust).
    // When the material is unavailable (openssl missing in a dev container,
    // generation failed), fall back to plain HTTP — the frontend still works,
    // it is just not encrypted (the honest degradation; logged loudly).
    // Resolved ONCE here (before buildLpProxyServer + the main server) so the
    // per-app proxies can ALSO serve TLS with the SAME leaf cert (an X.509
    // SAN is host-based, not port-based — one cert covers :8765 and the
    // :18550+ proxy ports), which is what keeps an https console from framing
    // http:// proxies as mixed content.
    const tls = ensureTlsMaterial();
    // LXD bearer token: read from $SNAP_COMMON/ucm-tls/lxd-bearer-token if
    // it exists. The user sets it via the quirk panel (paste the token from
    // 'lxc auth identity token issue'). No cert generation needed.
    // TLS is mandatory: serverOptions is always set (ensureTlsMaterial throws
    // on failure, so we never reach here with tls === null).
    const serverOptions = { key: fs.readFileSync(tls.leafKey), cert: fs.readFileSync(tls.leafPem) };
    const createServerFn = https.createServer;

    // Build ONE per-app proxy server for local page `idx` (entry = the page).
    // Returns the http.Server (not yet listening) or null on a bad URL.
    // When TLS material exists, the BROWSER-facing side is https (same leaf
    // cert — SAN is host-based, covers every port); the UPSTREAM request to
    // the loopback app stays http (unchanged). This avoids mixed content when
    // the console is served over https.
    function buildLpProxyServer(idx, entry) {
        let u;
        try { u = new URL(entry.url); } catch { return null; }
        const isHttps = u.protocol === 'https:';
        const mod = isHttps ? require('https') : require('http');
        const targetPort = u.port || (isHttps ? 443 : 80);
        // the app's own origin as "host:port" (for same-app redirect detection)
        const selfOrigin = u.hostname.toLowerCase().replace(/^\[|\]$/g, '') + ':' + targetPort;

        const srv = createServerFn(serverOptions || {}, (req, res) => {
            const opts = {
                hostname: u.hostname,
                port: targetPort,
                path: req.url,
                method: req.method,
                // host stays the LOOPBACK host so Host-checking apps keep
                // working; accept-encoding identity so a well-behaved server
                // sends an uncompressed body (we only buffer text/html anyway).
                headers: Object.assign({}, req.headers, { host: u.host, 'accept-encoding': 'identity' }),
                rejectUnauthorized: false,
            };
            // Bearer token auth for LXD: if a token is stored, add the
            // Authorization header to every upstream request. This replaces
            // the mTLS client-cert approach (which doesn't work through a
            // proxy because the LXD UI expects browser-side certs).
            const lxdTokenPath = path.join(tlsDir(), 'lxd-bearer-token');
            try {
                const token = fs.readFileSync(lxdTokenPath, 'utf8').trim();
                if (token) {
                    opts.headers = Object.assign({}, opts.headers, {
                        'Authorization': 'Bearer ' + token,
                    });
                }
            } catch { /* no token stored: proceed without auth */ }
            const up = mod.request(opts, (ur) => {
                // strip the framing headers (the app sends XFO / frame-ancestors)
                lpStripFramingHeaders(ur.headers);
                // hop-by-hop hygiene (RFC 7230 §6.1): a proxy must not forward
                // connection/transfer-encoding/keep-alive/upgrade/proxy-*/te/trailer.
                delete ur.headers.connection;
                delete ur.headers['transfer-encoding'];
                delete ur.headers['keep-alive'];
                delete ur.headers.upgrade;
                delete ur.headers['proxy-authenticate'];
                delete ur.headers['proxy-authorization'];
                delete ur.headers.te;
                delete ur.headers['trailer'];
                // same-app absolute redirect -> re-point at the proxy's own
                // host:port (the browser's view of this app), so the browser
                // stays on the proxy origin instead of escaping to the app's
                // real origin (where XFO / frame-ancestors would block the
                // iframe again — the Home Assistant onboarding case).
                if (ur.headers.location) {
                    // Pass the proxy's own protocol so a re-pointed redirect
                    // is upgraded http->https (mixed-content fix: the browser
                    // blocks http:// targets under an https console).
                    const proxyProto = 'https:'; // TLS is mandatory
                    ur.headers.location = lpRepointLocation(ur.headers.location, req.headers.host, selfOrigin, proxyProto);
                }
                const ct = ur.headers['content-type'];
                const isHtml = typeof ct === 'string' && ct.toLowerCase().includes('text/html');
                if (!isHtml) {
                    // STREAM everything that is not HTML (no buffering, no decode)
                    res.writeHead(ur.statusCode || 502, ur.headers);
                    ur.pipe(res);
                    return;
                }
                // text/html: buffer ONLY to fix a Blazor <base href="~/"> tag
                // (the "~" is a server-side root marker the browser resolves
                // literally -> /~/ under a root origin). Everything else in the
                // document is left untouched (root-relative paths already work).
                const chunks = [];
                ur.on('data', (d) => chunks.push(d));
                ur.on('end', () => {
                    let raw = Buffer.concat(chunks);
                    const headers = Object.assign({}, ur.headers);
                    // decode a compressed HTML body if the server compressed
                    // anyway (we asked for identity); rewrite the base tag on
                    // the TEXT, re-send uncompressed with the encoding dropped.
                    if (lpCanDecode(headers)) {
                        const decoded = lpDecodeBody(raw, headers);
                        if (decoded !== null) {
                            raw = decoded;
                            delete headers['content-encoding'];
                            delete headers['content-length'];
                        }
                    }
                    const body = lpFixBaseTag(raw.toString('utf8'));
                    delete headers['content-length'];
                    delete headers['transfer-encoding'];
                    headers['content-length'] = Buffer.byteLength(body);
                    res.writeHead(ur.statusCode || 502, headers);
                    res.end(body);
                });
                ur.on('error', (e) => {
                    if (!res.headersSent) {
                        res.writeHead(502, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
                    }
                    res.end(lpDownPage(entry.name, e.message));
                });
            });
            up.on('error', (e) => {
                // An honest, branded error page — NOT a bare Node error string
                // (the user's "random error pages" complaint). The renderer's
                // /lp-reach fallback card is the primary signal for a down app;
                // this is the backstop for the window between probe states.
                if (!res.headersSent) {
                    res.writeHead(502, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
                }
                res.end(lpDownPage(entry.name, e.message));
            });
            req.pipe(up);
        });

        // WebSocket upgrades: tunnel to the app's loopback ws server (the app's
        // ws endpoint is at the root of its origin, so the path passes through
        // unchanged). Same relay + socket-driven cleanup as the /lp/ tunnel.
        srv.on('upgrade', (req, socket, head) => {
            const opts = {
                hostname: u.hostname,
                port: targetPort,
                path: req.url,
                headers: Object.assign({}, req.headers, { host: u.host }),
                rejectUnauthorized: false,
            };
            const up = mod.request(opts);
            up.on('upgrade', (ur, upSocket, upHead) => {
                const headers = ['HTTP/1.1 ' + ur.statusCode + ' ' + (ur.statusMessage || '')];
                for (let i = 0; i < ur.rawHeaders.length; i += 2) {
                    headers.push(ur.rawHeaders[i] + ': ' + ur.rawHeaders[i + 1]);
                }
                socket.write(headers.join('\r\n') + '\r\n\r\n');
                if (upHead && upHead.length) socket.write(upHead);
                upSocket.pipe(socket);
                socket.pipe(upSocket);
            });
            up.on('response', (ur2) => {
                const hs = ['HTTP/1.1 ' + ur2.statusCode + ' ' + (ur2.statusMessage || '')];
                for (let i = 0; i < ur2.rawHeaders.length; i += 2) {
                    hs.push(ur2.rawHeaders[i] + ': ' + ur2.rawHeaders[i + 1]);
                }
                socket.write(hs.join('\r\n') + '\r\n\r\n');
                ur2.pipe(socket);
            });
            up.on('error', () => { socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'); });
            up.end(head && head.length ? head : undefined);
            socket.on('error', () => { try { up.destroy(); } catch { /* noop */ } });
            upSocketCleanup(socket, up);
        });

        return srv;
    }

    // (Re)sync the per-app proxy servers to the current localPages list: one
    // server per page at base+idx, binding 0.0.0.0:<port>. Servers for pages
    // that disappeared are closed. Called at startup and on every
    // setLocalPages (via the onLocalPagesChanged hook).
    function resyncLpProxyServers() {
        const base = lpProxyPortBase();
        const want = new Set();
        for (let idx = 0; idx < localPages.length; idx++) {
            const entry = localPages[idx];
            const port = lpProxyPortFor(idx, base);
            want.add(idx);
            const existing = lpProxyServers.get(idx);
            if (existing && existing.entry && existing.entry.url === entry.url && existing.port === port) {
                continue; // unchanged: keep the running server
            }
            // stop a stale server for this idx (url or port changed)
            if (existing) {
                try { existing.server.close(); } catch { /* noop */ }
                lpProxyServers.delete(idx);
            }
            const srv = buildLpProxyServer(idx, entry);
            if (!srv) {
                // bad url: no server. The probe will report it down; /lp-reach
                // still reports the intended proxyPort (base+idx) + proxyReady
                // false so the renderer has an honest target.
                console.log('UCM per-app proxy: page "' + entry.name + '" (idx ' + idx + ') has an unparseable url — no proxy server');
                continue;
            }
            const rec = { server: srv, port, entry };
            lpProxyServers.set(idx, rec);
            srv.on('error', (e) => {
                // a bind failure (port taken) must not kill the frontend; log
                // and drop the record so a later resync can retry. /lp-reach
                // then reports proxyReady:false for this page.
                console.error('UCM per-app proxy port ' + port + ' (page "' + entry.name + '") error:', e.message);
                lpProxyServers.delete(idx);
            });
            srv.on('listening', () => {
                console.log('UCM per-app proxy: page "' + entry.name + '" -> http://' + HOST + ':' + port + '/ (app ' + entry.url + ')');
            });
            try {
                srv.listen(port, HOST);
            } catch (e) {
                console.error('UCM per-app proxy port ' + port + ' (page "' + entry.name + '") listen failed:', e.message);
                lpProxyServers.delete(idx);
            }
        }
        // close servers for pages that were removed
        for (const [idx, rec] of lpProxyServers) {
            if (!want.has(idx)) {
                try { rec.server.close(); } catch { /* noop */ }
                lpProxyServers.delete(idx);
            }
        }
    }
    resyncLpProxyServers();
    // re-sync whenever the local-pages list changes (setLocalPages hook)
    onLocalPagesChanged = resyncLpProxyServers;

    // ---- the ws transport: register -> a request router ----------------
    // The browser's preload.js sends { __call: id, channel, args } and gets
    // back { __call: id, ok, result|error } — the SAME { ok, result|error }
    // envelope guard() produces, so the renderer's invoke() unwraps it
    // identically to the ipcRenderer path.
    const handlers = {};
    const transport = {
        register: (channel, fn) => { handlers[channel] = fn; },
        push,
        onActivity: (fn) => { activityHandler = fn; },
    };
    let activityHandler = null;

    // omitKeymaps: the browser has its own keyboard; the device's ubuntu-frame
    // keymap is irrelevant, and suppressing the channels also makes the
    // first-boot keymap-gated setup step unreachable (the UI's loadSetupKeymap()
    // catch path skips the layout step on error — the existing fallback).
    registerIpcHandlers(
        { guard, requireAuth, pushAuthStatus, armInactivity, session, transport },
        { omitKeymaps: true },
    );

    // ---- the static file server ----------------------------------------
    const server = createServerFn(serverOptions || {}, (req, res) => {
        const u = new URL(req.url, 'http://localhost');
        let pathname = decodeURIComponent(u.pathname);

        // ---- favicon (remote mode) ------------------------------------
        // Serve the UCM icon as the favicon (SVG — modern browsers support
        // <link rel="icon" type="image/svg+xml">). The browser's automatic
        // /favicon.ico request is answered here instead of 404-ing.
        if (pathname === '/favicon.ico') {
            // Inline SVG (the branding/ dir is not in the snap's prime —
            // inlining avoids a file-read that would 404 on the device).
            const svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">' +
                '<rect width="256" height="256" rx="48" fill="#262626"/>' +
                '<g transform="translate(128,128)">' +
                '<line x1="0" y1="-36" x2="0" y2="-72" stroke="#e95420" stroke-width="6" stroke-linecap="round"/>' +
                '<line x1="0" y1="36" x2="0" y2="72" stroke="#e95420" stroke-width="6" stroke-linecap="round"/>' +
                '<line x1="-36" y1="0" x2="-72" y2="0" stroke="#e95420" stroke-width="6" stroke-linecap="round"/>' +
                '<line x1="36" y1="0" x2="72" y2="0" stroke="#e95420" stroke-width="6" stroke-linecap="round"/>' +
                '<circle cx="0" cy="-72" r="10" fill="#e95420"/>' +
                '<circle cx="0" cy="72" r="10" fill="#e95420"/>' +
                '<circle cx="-72" cy="0" r="10" fill="#e95420"/>' +
                '<circle cx="72" cy="0" r="10" fill="#e95420"/>' +
                '<circle r="36" fill="#e95420"/></g></svg>';
            res.writeHead(200, { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=86400' });
            res.end(svg);
            return;
        }

        // ---- TLS trust endpoints (remote mode) -------------------------
        // /ca.crt — the local CA's public certificate (PEM). The user
        // downloads this ONCE and installs it into their browser/OS trust
        // store; after that the device leaf (signed by this CA) shows a real
        // padlock with NO interstitial. Public by design (it is a PUBLIC
        // certificate — the private ca.key never leaves $SNAP_COMMON).
        if (pathname === '/ca.crt' || pathname === '/ca.pem') {
            const p = tlsPaths();
            let pem = null;
            try { pem = fs.readFileSync(p.caPem, 'utf8'); } catch { /* no material */ }
            if (!pem) { res.writeHead(404, { 'Content-Type': 'text/plain' }); res.end('no TLS material on this device'); return; }
            res.writeHead(200, {
                'Content-Type': 'application/x-x509-ca-cert',
                'Content-Disposition': 'attachment; filename="ucm-ca.crt"',
                'Cache-Control': 'no-store',
            });
            res.end(pem);
            return;
        }
        // /trust — a small page explaining how to trust the CA per browser.
        // Served over the SAME origin (so it works once TLS is up, and still
        // works over plain HTTP before the CA is trusted — the user needs it
        // exactly when the browser is showing the interstitial).
        if (pathname === '/trust') {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
            res.end(trustPageHtml(appearancePref === 'dark'));
            return;
        }

        // local-page reachability (remote mode): the renderer polls this
        // (same-origin) to tell a DOWN local page from an up one — the iframe
        // alone can't (a dead port fires 'load' with the browser's error page,
        // cross-origin and unreadable). Returns the cached probe result per
        // page, indexed like the localPages list.
        if (pathname === '/lp-reach') {
            const out = [];
            const base = lpProxyPortBase();
            for (let i = 0; i < localPages.length; i++) {
                const e = localPages[i];
                const c = lpReach.get(e.url);
                // 'framed' tells the renderer whether this page must be routed
                // through a proxy (which strips the framing headers) instead of
                // being loaded directly. null until probed.
                // 'proxyPort' is the per-app port proxy's port for this page:
                // base + idx, ALWAYS reported (a pure function of the index), so
                // the renderer can point a framed page's iframe at
                // http://<device>:<proxyPort>/ even before/independently of the
                // bind state. 'proxyReady' says whether a server ACTUALLY bound
                // that port (false on a bind failure / bad url) — the renderer
                // uses proxyPort regardless; if it isn't ready the iframe shows
                // an honest connection error (or the reachable=false fallback
                // card), never a confusing 'not found'.
                const rec = lpProxyServers.get(i);
                out.push({
                    name: e.name, url: e.url,
                    reachable: c ? c.ok : null,
                    framed: c ? !!c.framed : null,
                    // 'secure': the app is https — a browser iframe can never
                    // accept its self-signed cert, so the renderer routes it
                    // through the proxy REGARDLESS of the framing verdict.
                    // Computed from the URL (never null — the renderer can act
                    // on it before the first probe lands).
                    secure: lpShouldProxy(e.url),
                    proxyPort: lpProxyPortFor(i, base),
                    proxyReady: !!rec,
                });
            }
            res.writeHead(200, { 'Content-Type': MIME['.json'], 'Cache-Control': 'no-store' });
            res.end(JSON.stringify({ pages: out }));
            return;
        }

        // route / -> /ui/index.html via a REDIRECT (not an internal rewrite):
        // the browser's URL becomes /ui/index.html, so the page's RELATIVE
        // refs (app.css, app.js, ../build/..., and the injected bridge scripts)
        // all resolve against /ui/ correctly. An internal rewrite would keep the
        // URL at / and break every relative path.
        if (pathname === '/') {
            res.writeHead(302, { Location: '/ui/index.html' });
            res.end();
            return;
        }

        // serve from the repo root (so ../build/... and ../fonts/... resolve)
        const filePath = path.normalize(path.join(ROOT, pathname));
        if (!filePath.startsWith(ROOT)) { res.writeHead(403); res.end('forbidden'); return; }
        fs.stat(filePath, (err, st) => {
            if (err || !st.isFile()) { res.writeHead(404); res.end('not found'); return; }
            const ext = path.extname(filePath).toLowerCase();
            // The remote frontend needs the browser bridge injected: the kiosk
            // loads preload.js via Electron's webPreferences (no script tag),
            // but a browser has no preload — so we inject the shared factory +
            // the ws bridge before app.js. The kiosk's index.html is untouched.
            if (filePath === path.join(UI_DIR, 'index.html')) {
                fs.readFile(filePath, 'utf8', (e, html) => {
                    if (e) { res.writeHead(500); res.end('read error'); return; }
                    const inject = '<script src="ucm-core-api.js"></script>\n' +
                        '<script src="remote-bridge.js"></script>\n' +
                        '<script src="app-quirks.js"></script>\n';
                    html = html.replace('<script src="app.js"></script>', inject + '<script src="app.js"></script>');
                    // DIRECT-LOAD local pages: the remote frontend frames each
                    // local page at its REAL origin (http://<device-host>:<port>,
                    // rewritten from loopback by the renderer). That origin is
                    // CROSS-ORIGIN to the remote frontend, so the page's CSP
                    // (default-src 'self', no frame-src) would REFUSE to frame it
                    // -> a blank iframe. Relax the CSP for the remote frontend
                    // ONLY (the kiosk's index.html is untouched): add a frame-src
                    // allowing the device's own host on any port (the local pages
                    // live there). We derive the host from the request so it works
                    // on any LAN address / port the browser used. http AND https
                    // are allowed (a local page may be https, e.g. LXD's
                    // self-signed 8443). The port wildcard is valid CSP.
                    const reqHost = (req.headers.host || '').split(':')[0] || 'localhost';
                    html = html.replace(
                        /content="default-src 'self';/,
                        'content="default-src \'self\'; frame-src \'self\' http://' + reqHost + ':* https://' + reqHost + ':*;',
                    );
                    res.writeHead(200, { 'Content-Type': MIME['.html'] });
                    res.end(html);
                });
                return;
            }
            res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
            fs.createReadStream(filePath).pipe(res);
        });
    });

    // ---- the websocket endpoint ----------------------------------------
    // noServer: true — the upgrade routing is done EXPLICITLY below (one
    // ordered 'upgrade' listener), NOT by handing the server to the ws
    // library. Reason (the ErsatzTV bug): a WebSocketServer created with
    // { server } registers its OWN 'upgrade' listener at construction time,
    // BEFORE the local-page tunnel listener below is registered. On EVERY
    // upgrade it calls handleUpgrade(), whose shouldHandle() path check
    // fails for a non-/ws path and aborts the handshake with a bare 400 —
    // destroying the socket before the tunnel listener ever runs. That made
    // the /lp/<n>/ ws tunnel dead code: every local-page WebSocket (ErsatzTV
    // is a Blazor Server app — its whole UI runs over a SignalR WebSocket at
    // /_blazor) got a 400 and its circuit never connected (the app's own
    // "may no longer respond" error + the stuck loading bar, and a reconnect
    // storm through the frontend). With noServer we own the routing:
    // /ws -> the UCM session, /lp/<n>/... -> the app's ws tunnel.
    const wss = new WebSocketServer({ noServer: true });
    wss.on('connection', (ws, req) => {
        // Multi-session: every connection is accepted (no kick). Log the
        // connection for forensics (timestamp, remote IP, user-agent).
        const remoteAddr = (req.socket && req.socket.remoteAddress) || 'unknown';
        const userAgent = (req.headers && req.headers['user-agent']) || 'unknown';
        const ts = new Date().toISOString();
        console.log('UCM remote: session connected [' + ts + '] from ' + remoteAddr + ' (' + userAgent + ') — ' + remoteClients.size + ' active session(s)');

        remoteClients.add(ws);

        // Notify ALL existing sessions that a new one connected (awareness
        // toast — so the user knows if someone else grabbed the password).
        // Small delay: if both browsers connect simultaneously (within ms),
        // the first browser's wire() may not have subscribed yet. 200ms is
        // imperceptible to the user but gives the receiver time to boot.
        if (remoteClients.size > 1) {
            const notice = JSON.stringify({
                __push: 'session-notice',
                payload: { type: 'connected', count: remoteClients.size, remoteAddr, ts },
            });
            setTimeout(() => {
                for (const c of remoteClients) {
                    if (c !== ws && c.readyState === 1) {
                        try { c.send(notice); } catch { remoteClients.delete(c); }
                    }
                }
            }, 200);
        }

        // Heartbeat: ping every 30s to keep the connection alive through
        // idle periods (intermediate proxies/firewalls may close idle ws
        // connections). The browser's ws library auto-responds with pong.
        // If a pong is not received within the next cycle, terminate.
        let alive = true;
        ws.on('pong', () => { alive = true; });
        const pingTimer = setInterval(() => {
            if (!alive) { clearInterval(pingTimer); try { ws.terminate(); } catch { /* noop */ } return; }
            alive = false;
            try { ws.ping(); } catch { /* noop */ }
        }, 30000);

        // greet with the current auth status + the remote flag (the UI reads
        // it to suppress the keymap-gated setup step and to frame local pages
        // through the proxy).
        const sendStatus = () => {
            if (ws.readyState === 1) {
                ws.send(JSON.stringify({ __push: 'auth-status-changed', payload: statusPayload() }));
                ws.send(JSON.stringify({ __remote: true }));
            }
        };
        sendStatus();
        ws.on('message', (data) => {
            let msg;
            try { msg = JSON.parse(data.toString()); } catch { return; }
            if (msg.__call) {
                const fn = handlers[msg.channel];
                Promise.resolve()
                    .then(() => {
                        if (!fn) throw new Error('unknown channel: ' + msg.channel);
                        return fn(null, ...(msg.args || []));
                    })
                    .then((env) => {
                        if (ws.readyState === 1) ws.send(JSON.stringify({ __call: msg.__call, ...env }));
                    })
                    .catch((e) => {
                        if (ws.readyState === 1) ws.send(JSON.stringify({ __call: msg.__call, ok: false, error: String((e && e.message) || e) }));
                    });
            } else if (msg.__activity) {
                // the activity beacon: re-arm the inactivity watchdog
                if (activityHandler) activityHandler();
            }
        });
        ws.on('close', () => {
            clearInterval(pingTimer);
            remoteClients.delete(ws);
            const tsClose = new Date().toISOString();
            console.log('UCM remote: session disconnected [' + tsClose + '] from ' + remoteAddr + ' — ' + remoteClients.size + ' active session(s)');
            // Notify remaining sessions
            if (remoteClients.size >= 1) {
                const notice = JSON.stringify({
                    __push: 'session-notice',
                    payload: { type: 'disconnected', count: remoteClients.size, remoteAddr, ts: tsClose },
                });
                for (const c of remoteClients) {
                    if (c.readyState === 1) {
                        try { c.send(notice); } catch { remoteClients.delete(c); }
                    }
                }
            }
        });
        ws.on('error', (e) => {
            console.log('UCM remote: ws error from ' + remoteAddr + ': ' + ((e && e.message) || e));
        });
    });

    // ---- the ONE upgrade router (ordered: /ws first, then /lp/<n>/) -----
    // Both websocket endpoints are routed here explicitly (the wss is
    // noServer — see above). Order matters and is the whole point: the
    // /ws session claim comes FIRST, the local-page tunnel second, and
    // neither can abort a handshake belonging to the other. (The old
    // arrangement — a ws-library listener attached to the server plus a
    // separate tunnel listener — let the library's path check 400 every
    // /lp/ upgrade before the tunnel ran; that is the ErsatzTV bug.)
    server.on('upgrade', (req, socket, head) => {
        const u = new URL(req.url, 'http://localhost');
        // (a) the UCM session endpoint
        if (u.pathname === '/ws') {
            wss.handleUpgrade(req, socket, head, (ws) => {
                wss.emit('connection', ws, req);
            });
            return;
        }
        // (b) anything else: the main server serves ONLY the /ws session
        // endpoint. A local page's own websocket is tunnelled by its PER-APP
        // PORT PROXY server (buildLpProxyServer), not here — so an upgrade
        // that is not /ws is rejected. (The old /lp/<n>/ tunnel lived here;
        // it is dead code now that framed apps load through their per-app
        // port.)
        socket.end('HTTP/1.1 404 Not Found\r\n\r\n');
    });

    // Tear the tunnel down when EITHER socket ends: the client socket's
    // 'close' destroys the upstream request (and its socket), the upstream
    // socket's 'close' ends the client socket. (The ws library closes its
    // side cleanly on a normal close frame, so both directions get their
    // signal.)
    function upSocketCleanup(clientSocket, upRequest) {
        clientSocket.on('close', () => { try { upRequest.destroy(); } catch { /* noop */ } });
        // the upstream raw socket: found via the request's socket once connected
        upRequest.on('socket', (s) => {
            s.on('close', () => { try { clientSocket.end(); } catch { /* noop */ } });
        });
    }

    server.listen(PORT, HOST, () => {
        console.log('UCM remote frontend listening on https://' + HOST + ':' + PORT + '/  (ws: /ws)  [TLS: local CA + device leaf]');
        // arm the watchdog for the remote session like the kiosk does
        ipfwdApplyPref();
    });
    server.on('error', (e) => {
        console.error('UCM remote server error:', e.message);
        process.exit(1);
    });

    // ---- the plain-HTTP onboarding server (TLS only) --------------------
    // When the console is HTTPS, the user's FIRST visit would hit the browser
    // cert interstitial (the local CA is not trusted yet) — exactly the
    // dead-end this whole feature is meant to avoid. So a SECOND, plain-HTTP
    // listener on PORT+1 serves ONLY the onboarding surface (/ -> /trust,
    // /trust, /ca.crt): the user lands on a normal (unencrypted, no warning)
    // page, downloads + trusts the CA, then clicks through to the secure
    // console. It serves NO console surface (no /ws, no IPC, no local pages)
    // — only the static trust material — so the attack surface is minimal.
    // The onboarding server is ALWAYS started (TLS is mandatory, so there is
    // always material to onboard to). It is the ONLY plain-HTTP surface.
    let onboardingServer = null;
    {
        const ONBOARD_PORT = parseInt(process.env.UCM_REMOTE_ONBOARD_PORT || String(PORT + 1), 10);
        onboardingServer = http.createServer((req, res) => {
            const u = new URL(req.url, 'http://localhost');
            const pathname = decodeURIComponent(u.pathname);
            if (pathname === '/' || pathname === '') {
                res.writeHead(302, { Location: '/trust' });
                res.end();
                return;
            }
            if (pathname === '/trust') {
                // the go-button must point at the HTTPS console (absolute
                // URL) — a relative /ui/index.html here would hit the
                // onboarding server, which serves no console. Derive the host
                // from the request (works on any LAN address); the port is the
                // https console's (PORT), scheme https.
                const reqHost = (req.headers.host || '').split(':')[0] || 'localhost';
                res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
                res.end(trustPageHtml(appearancePref === 'dark', 'https://' + reqHost + ':' + PORT + '/ui/index.html'));
                return;
            }
            if (pathname === '/ca.crt' || pathname === '/ca.pem') {
                let pem = null;
                try { pem = fs.readFileSync(tlsPaths().caPem, 'utf8'); } catch { /* no material */ }
                if (!pem) { res.writeHead(404, { 'Content-Type': 'text/plain' }); res.end('no TLS material on this device'); return; }
                res.writeHead(200, {
                    'Content-Type': 'application/x-x509-ca-cert',
                    'Content-Disposition': 'attachment; filename="ucm-ca.crt"',
                    'Cache-Control': 'no-store',
                });
                res.end(pem);
                return;
            }
            // everything else: point at the trust page (the console is on the
            // https port; this listener is onboarding-only)
            res.writeHead(302, { Location: '/trust' });
            res.end();
        });
        onboardingServer.on('error', (e) => {
            // a bind failure here must NOT kill the frontend (the console is
            // the important part); log + drop.
            console.error('UCM onboarding server error (port ' + ONBOARD_PORT + '):', e.message);
            onboardingServer = null;
        });
        onboardingServer.listen(ONBOARD_PORT, HOST, () => {
            console.log('UCM onboarding (trust) page on http://' + HOST + ':' + ONBOARD_PORT + '/trust  [plain HTTP, no interstitial]');
        });
    }

    return { server, wss, onboardingServer };
}

// Entry point: UCM_REMOTE=1 boots the remote browser frontend (no Electron
// window); otherwise the kiosk window. Mutually exclusive — the remote mode
// is a LAN-only alternative frontend, not an addition to the kiosk.
if (process.env.UCM_REMOTE === '1') {
    try { initRemote(); } catch (e) { process.__ucmRemoteErr = e; throw e; }
} else {
    try { initElectron(); } catch (e) { process.__ucmWireErr = e; }
}

