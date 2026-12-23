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
 *  ubuntu-core-manager — ucm-core-api.js
 *  The SHARED ucmCore API factory. The 70-channel surface (namespaces,
 *  channels, event subscriptions) is defined ONCE here and consumed by BOTH:
 *
 *   - preload.js (Electron kiosk): buildUcmCoreApi({ invoke: ipcRenderer-
 *     backed, on: ipcRenderer.on-backed, sendActivity: ipcRenderer.send-backed })
 *     then contextBridge.exposeInMainWorld('ucmCore', api).
 *   - ui/remote-bridge.js (LAN browser frontend, UCM_REMOTE=1): buildUcmCoreApi
 *     ({ invoke: websocket-backed, on: ws-message-backed, sendActivity:
 *     ws-message-backed }) then window.ucmCore = api.
 *
 *  This is a PURE EXTRACTION of the api object that used to live inline in
 *  preload.js — the kiosk's exposed surface is byte-identical (same channels,
 *  same namespaces, same event subs). The factory itself never touches
 *  require('electron'), contextBridge, or ipcRenderer; those stay in the
 *  callers. It also never attaches anything to the global scope — the caller
 *  decides how to expose the returned api.
 *
 *  Transport contract (what the caller must provide):
 *    invoke(channel)      -> (...args) => Promise<result>
 *                            Resolves with the handler's RESULT (the transport
 *                            already unwrapped the { ok, result|error }
 *                            envelope) or REJECTS with an Error(message).
 *    on(event, cb)        -> () => unsubscribe
 *                            Subscribes to a main-pushed event; cb(payload).
 *    sendActivity()       -> void
 *                            One-way activity beacon (re-arms the inactivity
 *                            watchdog). No response expected.
 * ============================================================================
 */

/**
 * Build the frozen ucmCore api object for a given transport.
 * @param {{ invoke: Function, on: Function, sendActivity: Function }} transport
 * @returns {Object} the frozen api (exposed as window.ucmCore by the caller)
 */
function buildUcmCoreApi(transport) {
    const { invoke, on, sendActivity } = transport;

    // Debounce the activity beacon: coalescing input storms keeps traffic
    // minimal while still resetting the inactivity timer accurately.
    let beaconScheduled = false;
    const scheduleBeacon = () => {
        if (beaconScheduled) return;
        beaconScheduled = true;
        setTimeout(() => {
            beaconScheduled = false;
            sendActivity();
        }, 1000);
    };

    // Attach activity listeners to the global (page) object. Available in both
    // the Electron preload (sandboxed renderer, window-level input events are
    // trusted) and the browser frontend.
    window.addEventListener('mousemove', scheduleBeacon, { passive: true });
    window.addEventListener('mousedown', scheduleBeacon, { passive: true });
    window.addEventListener('keydown', scheduleBeacon, { passive: true });
    window.addEventListener('wheel', scheduleBeacon, { passive: true });
    window.addEventListener('touchstart', scheduleBeacon, { passive: true });
    window.addEventListener('focus', scheduleBeacon, { passive: true });

    const api = Object.freeze({
        // ---- local admin gate (the UI lock screen; fully offline) -------
        // status payload: { initialized, authenticated, expiresAt, timeoutMs,
        //                   appearance, storeAuthenticated, storeUsername }
        auth: Object.freeze({
            status: invoke('auth:status'),           // () => status
            create: invoke('auth:create'),           // (password) => status  (first boot only)
            login: invoke('auth:login'),             // (password) => status
            logout: invoke('auth:logout'),           // () => status
            // Console-privileged admin reset: re-confirms the current
            // password, then wipes the stored credential. Next launch is
            // first-boot setup again. (UI is currently hidden behind the
            // Settings view; the handler stays available for that path.)
            reset: invoke('auth:reset'),             // (password) => status
            // round 66: set the inactivity lock timeout ('5' | '10' | '15' |
            // '30' | '60' minutes, or 'off' = no auto-lock). Console-privileged.
            // Returns the lock-timeout payload { value, ms, allowed, default }.
            setLockTimeout: invoke('auth:set-lock-timeout'),  // (value) => {value,ms,allowed,default}
            // Subscribe to 'auth-status-changed' pushed by main on create,
            // login, logout, or 15-min inactivity lock. Callback receives the
            // status payload above only — never any credential material.
            onStatusChanged: (cb) => on('auth-status-changed', cb),
        }),

        // ---- appearance (light/dark theme; round A) --------------------
        settings: Object.freeze({
            setAppearance: invoke('settings:set-appearance'),  // (value) => {value,allowed,default}
            // round I: local pages (embedded localhost web UIs). SET takes the whole
            // list (renderer computes add/edit/remove); the CURRENT list rides the
            // auth status payload (core.auth.status().localPages) — read-only here.
            setLocalPages: invoke('settings:set-local-pages'),  // (list) => {list,max}
        }),

        // ---- optional STORE login (snapd /v2/login; needs network) ------
        store: Object.freeze({
            login: invoke('store:login'),            // (email, password) => status
            logout: invoke('store:logout'),          // () => status
        }),

        // ---- per-app quirk actions (see ui/app-quirks.js) ------------------
        quirks: Object.freeze({
            setToken: invoke('lxd:set-token'),       // (token) => { ok }
            trustInstructions: invoke('lxd:trust-instructions'), // () => { instructions }
            tokenStatus: invoke('lxd:token-status'),     // () => { hasToken }
            invoke: (channel, ...args) => {
                const ALLOWED = ['lxd:set-token', 'lxd:trust-instructions', 'lxd:token-status'];
                if (ALLOWED.indexOf(channel) === -1) {
                    return Promise.reject(new Error('Unknown quirk channel: ' + channel));
                }
                return invoke(channel)(...args);
            },
        }),

        // ---- system monitoring & management --------------------------------
        system: Object.freeze({
            info: invoke('sys:info'),               // { snapd, host, model, netdev, warnings }
            model: invoke('sys:model'),             // model assertion headers
            serial: invoke('sys:serial'),           // serial assertion headers or {}
            dataDisk: invoke('sys:data-disk'),      // /run/mnt/data usage
            cpu: invoke('sys:cpu'),                 // => number|null[]
            net: invoke('sys:net'),                 // => { iface, series:{r,x}|null[] }
            changes: invoke('sys:changes'),         // (select?) => change list
            change: invoke('sys:change'),           // (id) => one change
            netplan: invoke('sys:netplan'),         // active netplan doc (parsed)
        }),

        // ---- snaps ----------------------------------------------------------
        snaps: Object.freeze({
            list: invoke('snaps:list'),             // installed snaps
            info: invoke('snaps:info'),             // (name)
            search: invoke('snaps:search'),         // (query, limit?, mode?)
            install: invoke('snaps:install'),       // (name, channel='stable')
            action: invoke('snaps:action'),         // (name, action, extra?)
            component: invoke('snaps:component'),   // (name, 'install'|'remove', component)
            services: invoke('snaps:services'),     // (name)
            service: invoke('snaps:service'),       // (name, app|null, start|stop|restart, {enable?,disable?})
            confGet: invoke('snaps:conf-get'),      // (name, key?)
            confSet: invoke('snaps:conf-set'),      // (name, {key: scalar})
        }),

        // ---- network configuration (via snapd netplan external config) -----
        network: Object.freeze({
            devices: invoke('net:devices'),               // => [ { name, type, connected, ... } ]
            applyDevice: invoke('net:apply-device'),      // (cfg)
            clearSeed: invoke('net:clear-seed'),          // () -> 'removed'|'kept'|'absent'
            forwarding: Object.freeze({
                status: invoke('net:forwarding-status'), // => { v4, v6, on, pref }
                set: invoke('net:forwarding-set'),       // (boolean)
            }),
        }),

        // ---- plug/slot interface control ------------------------------------
        interfaces: Object.freeze({
            list: invoke('ifaces:list'),            // /v2/connections
            connect: invoke('ifaces:connect'),      // (plugRef, slotRef)
            disconnect: invoke('ifaces:disconnect'),// (plugRef, slotRef)
        }),

        // ---- timesync / NTP (timeserver-control interface, D-Bus timedate1) ---
        timesync: Object.freeze({
            status: invoke('timesync:status'),          // { ntp, server }
            setEnabled: invoke('timesync:set-enabled'), // (boolean)
            setServer: invoke('timesync:set-server'),   // (string)
        }),

        // ---- keyboard layout (round KM: ubuntu-frame external config) --------
        // NOTE: in the REMOTE frontend (UCM_REMOTE=1) these channels are NOT
        // registered server-side (omitKeymaps) — the browser has its own
        // keyboard, so the device keymap is irrelevant and the first-boot
        // keymap-gated setup step is suppressed. Calling them rejects with
        // 'unknown channel', which the UI's loadSetupKeymap() catch path
        // already handles by skipping the layout step.
        keymaps: Object.freeze({
            list: invoke('keymaps:list'),          // => [{id, label}]
            current: invoke('keymaps:current'),    // => id|null
            apply: invoke('keymaps:apply'),        // (id) => {change}|{}
            flag: invoke('keymaps:flag'),          // => boolean
            setFlag: invoke('keymaps:set-flag'),   // () => true
        }),

        // ---- users (round USR: SSH access via Ubuntu SSO accounts) -----------
        users: Object.freeze({
            list: invoke('users:list'),                 // => [ { id, username, email } ]
            create: invoke('users:create'),             // (email, sudoer:boolean)
            remove: invoke('users:remove'),             // (username)
        }),

        // ---- machine operations (round L: the System page) -------------------
        machine: Object.freeze({
            journalTail: invoke('system:journal-tail'),      // ({unit?, match?, pri?, lines?})
            journalFollow: invoke('system:journal-follow'),  // (opts) -> { started }
            journalStop: invoke('system:journal-stop'),      // -> { stopped }
            onJournalLine: (cb) => on('system:journal-line', cb),
            onSessionNotice: (cb) => on('session-notice', cb),
            refreshRead: invoke('system:refresh-read'),      // -> { value, valid }
            refreshWrite: invoke('system:refresh-write'),    // (value)
            refreshHoldRead: invoke('system:refresh-hold-read'), // -> { active, hold }
            refreshHold: invoke('system:refresh-hold'),          // (boolean)
            refreshNow: invoke('system:refresh-now'),             // ()
            memoryRead: invoke('system:memory-read'),             // -> { tmp, swap }
            memoryWrite: invoke('system:memory-write'),           // (field, value)
            journalPersistentRead: invoke('system:journal-persistent-read'), // -> { persistent }
            journalPersistentWrite: invoke('system:journal-persistent-write'), // (value)
            recovery: invoke('system:recovery'),
            timeRead: invoke('system:time-read'),          // () -> { usec, zone, ntp, zones[] }
            timeSet: invoke('system:time-set'),            // (usec-utc) -> { ok }
            timeZoneWrite: invoke('system:timezone-write'),// (zone)
            power: invoke('system:power'),                   // ('reboot'|'poweroff')
            powerSchedule: invoke('system:power-schedule'),  // (action, whenMs)
            powerCancelScheduled: invoke('system:power-cancel-scheduled'), // -> { cancelled }
            powerScheduled: invoke('system:power-scheduled'), // -> { active, action, usec }
            procs: invoke('system:procs'),                 // -> [ { pid, name, state, ppid, rss, cpu } ]
            kill: invoke('system:proc-kill'),              // (pid, sig)
        }),

        // ---- misc ------------------------------------------------------------
        ping: () => Promise.resolve('pong'),
    });

    return api;
}

// Export for both environments: Electron preload (CommonJS require) and the
// browser frontend (a global, since the remote server serves this as a plain
// <script>). The browser path sets window.buildUcmCoreApi.
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { buildUcmCoreApi };
}
if (typeof window !== 'undefined') {
    window.buildUcmCoreApi = buildUcmCoreApi;
}
