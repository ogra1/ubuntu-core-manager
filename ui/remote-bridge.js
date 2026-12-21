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
 *  ubuntu-core-manager — remote-bridge.js  (UCM_REMOTE=1 browser frontend)
 *
 *  The BROWSER-side counterpart of preload.js. The kiosk's preload.js exposes
 *  window.ucmCore over Electron's ipcRenderer; this file exposes the SAME
 *  window.ucmCore surface over a WEBSOCKET to the UCM_REMOTE=1 frontend
 *  (main.js initRemote), so a LAN desktop browser gets the real app.
 *
 *  It reuses the SHARED factory (ui/ucm-core-api.js) so the 70-channel surface
 *  is defined once for the browser path; the kiosk's preload.js keeps its own
 *  inline copy (the Electron sandbox forbids requiring local files from a
 *  preload — see test/run-integration.js [9] + the contract test that pins the
 *  two surfaces together).
 *
 *  Wire protocol (matches main.js initRemote):
 *    -> { __call: id, channel, args }        a request
 *    <- { __call: id, ok, result|error }     the { ok, result|error } envelope
 *    <- { __push: channel, payload }         a main-pushed event
 *    <- { __remote: true }                   the remote-mode greeting flag
 *    -> { __activity: true }                 the activity beacon
 * ============================================================================
 */
(function () {
    // The factory is loaded by a <script> tag before this file (the remote
    // static server injects both). Guard against a missing factory.
    if (typeof window.buildUcmCoreApi !== 'function') {
        console.error('remote-bridge: buildUcmCoreApi is not available — is ucm-core-api.js loaded first?');
        return;
    }

    // Single in-flight-request table: id -> { resolve, reject }.
    const pending = new Map();
    let seq = 0;
    // Event subscriptions: channel -> Set<cb>.
    const subs = new Map();
    let ws = null;
    let remoteFlag = false;
    // Ready-gate: resolves when the ws is OPEN (and is re-armed on every
    // reconnect). invoke() AWAITS this instead of rejecting hard when the
    // socket isn't open yet — under HTTPS the wss handshake (TLS) is slower
    // than the boot's first core.auth.status() call, which would otherwise
    // race ahead and throw 'remote connection not open' (the boot catch then
    // leaves the gate on the keymap step). The kiosk's ipcRenderer.invoke is
    // always available; this makes the remote bridge behave the same.
    let openResolve = null;
    let openPromise = new Promise((r) => { openResolve = r; });
    const armOpen = () => { openPromise = new Promise((r) => { openResolve = r; }); };
    const whenOpen = () => openPromise;

    const connect = () => {
        const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
        ws = new WebSocket(proto + '//' + location.host + '/ws');

        ws.onopen = () => { if (openResolve) { const r = openResolve; openResolve = null; r(); } };
        ws.onmessage = (ev) => {
            let msg;
            try { msg = JSON.parse(ev.data); } catch { return; }
            if (msg.__call && pending.has(msg.__call)) {
                const { resolve, reject } = pending.get(msg.__call);
                pending.delete(msg.__call);
                if (msg.ok === true) resolve(msg.result);
                else reject(new Error(msg.error || 'remote call failed'));
            } else if (msg.__push) {
                const set = subs.get(msg.__push);
                if (set) set.forEach((cb) => { try { cb(msg.payload); } catch { /* never break a push */ } });
            } else if (msg.__remote === true) {
                remoteFlag = true;
                // Confirmation that the ws is up + this is a remote session.
                // window.ucmRemote is ALREADY true (set synchronously above);
                // this event is for any late-binding listeners.
                window.dispatchEvent(new CustomEvent('ucm-remote', { detail: true }));
            }
        };
        ws.onclose = () => {
            // Reject all in-flight requests (the session dropped).
            pending.forEach(({ reject }) => reject(new Error('remote connection closed')));
            pending.clear();
            // Re-arm the ready-gate + reconnect after a short delay (the
            // frontend may be restarting).
            armOpen();
            setTimeout(connect, 1500);
        };
        ws.onerror = () => { /* onclose handles the retry */ };
    };

    // ---- the transport the factory consumes -------------------------------
    const invoke = (channel) => (...args) =>
        whenOpen().then(() => new Promise((resolve, reject) => {
            if (!ws || ws.readyState !== WebSocket.OPEN) {
                reject(new Error('remote connection not open'));
                return;
            }
            const id = 'r' + (++seq);
            pending.set(id, { resolve, reject });
            ws.send(JSON.stringify({ __call: id, channel, args }));
        }));

    const on = (event, cb) => {
        if (!subs.has(event)) subs.set(event, new Set());
        subs.get(event).add(cb);
        return () => { const s = subs.get(event); if (s) s.delete(cb); };
    };

    const sendActivity = () => {
        if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ __activity: true }));
        }
    };

    // ---- build + expose the api -------------------------------------------
    const api = window.buildUcmCoreApi({ invoke, on, sendActivity });
    // NOT 'core': a global property named 'core' collides with the top-level
    // `const core` in app.js (see preload.js + the [9] contract test).
    window.ucmCore = api;

    // The remote flag is set SYNCHRONOUSLY: the very presence of this script
    // (injected by the UCM_REMOTE=1 frontend) means this is a remote session,
    // regardless of whether the ws has connected yet. app.js reads it at boot
    // to suppress the keymap-gated setup step (the browser has its own
    // keyboard). The ws { __remote: true } greeting is confirmation, not the
    // source of truth — hence the synchronous set here + the event dispatch on
    // greeting below (for any late-binding listeners).
    window.ucmRemote = true;

    connect();
})();
