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
 *  ubuntu-core-manager — ui/app-quirks.js
 *  Per-app quirk registry for embedded local pages.
 *
 *  Some local pages need helper actions beyond being framed in an iframe:
 *  LXD's web UI requires a trust token to authenticate the browser's client
 *  certificate, and generating that token needs a server-side API call that
 *  the renderer cannot make directly (it has no network access to the app's
 *  loopback API). This module defines a registry of "quirks" — small objects
 *  that declare:
 *
 *    - match(url): whether this quirk applies to a given local-page URL
 *    - title / description: what the helper panel shows
 *    - actions: the IPC channels + UI controls the quirk exposes
 *
 *  Adding a new per-app quirk = adding one object to QUIRKS below. The
 *  renderer (app.js) checks ucmQuirks.forUrl(e.url) when rendering each
 *  local-page view; if a quirk matches, it renders the helper panel and
 *  wires the IPC calls. The main process registers the IPC handlers that
 *  the quirks declare (see registerQuirkHandlers in main.js).
 *
 *  This file is loaded as a <script> BEFORE app.js (both in the kiosk's
 *  index.html and in the remote frontend's injected script block). It
 *  exposes window.ucmQuirks — a frozen registry object.
 * ============================================================================
 */

(function () {
'use strict';

// ---------------------------------------------------------------------------
// The quirk registry. Each entry is a plain object:
//
//   {
//     id: string            — unique identifier (used for IPC channel prefix)
//     match: (url) => bool  — does this quirk apply to the given local-page URL?
//     title: string         — the helper panel's heading
//     description: string   — what the panel explains (may contain HTML)
//     actions: [{
//       id: string          — unique action identifier
//       label: string       — the button/label text
//       channel: string     — the IPC channel to invoke (e.g. 'lxd:trust-token')
//       description: string — tooltip / help text
//       resultFormat: string— how to display the result ('token' | 'text' | 'url')
//     }]
//   }
// ---------------------------------------------------------------------------
const QUIRKS = Object.freeze([
    {
        id: 'lxd',
        // Match the LXD/Incus web UI by its default port (8663 on UCM-managed
        // instances) or by the URL containing 'lxd' or 'incus'. The match is
        // intentionally loose — the user configures the local-page URL, and
        // the port/hostname may vary.
        match: (url) => {
            if (typeof url !== 'string') return false;
            try {
                const u = new URL(url);
                // Default LXD API port on Ubuntu Core (the lxd snap's default)
                if (u.port === '8663') return true;
                // Also match by hostname hints
                const host = u.hostname.toLowerCase();
                if (host.includes('lxd') || host.includes('incus')) return true;
                return false;
            } catch { return false; }
        },
        title: 'LXD Authentication',
        description: 'The LXD API requires authentication. UCM\'s proxy forwards ' +
            'a bearer token on your behalf (the transport stays encrypted by ' +
            'UCM\'s TLS certificate). Generate a token on the device, paste ' +
            'it here, and the LXD UI works through UCM without any browser ' +
            'certificate setup.',
        actions: Object.freeze([
            {
                id: 'set-token',
                label: 'Set bearer token',
                channel: 'lxd:set-token',
                description: 'Paste the bearer token generated on the device.',
                resultFormat: 'text',
                input: true,
            },
            {
                id: 'trust-instructions',
                label: 'Setup instructions',
                channel: 'lxd:trust-instructions',
                description: 'Shows the commands to generate a bearer token ' +
                    'on the device (one-time setup via SSH).',
                resultFormat: 'text',
            },
        ]),
    },
    // Future quirks go here:
    // { id: 'webthings', match: ..., title: ..., actions: [...] },
    // { id: 'pihole',    match: ..., title: ..., actions: [...] },
]);

// ---------------------------------------------------------------------------
// Public API (frozen — the renderer cannot mutate the registry)
// ---------------------------------------------------------------------------
const ucmQuirks = Object.freeze({
    /**
     * Find the quirk that applies to a given local-page URL.
     * Returns the quirk object or null.
     */
    forUrl(url) {
        for (const q of QUIRKS) {
            try { if (q.match(url)) return q; } catch { /* skip broken quirks */ }
        }
        return null;
    },

    /**
     * Get all quirks that apply to a URL (for future multi-quirk support).
     * Returns an array (possibly empty).
     */
    forUrlAll(url) {
        const out = [];
        for (const q of QUIRKS) {
            try { if (q.match(url)) out.push(q); } catch { /* skip */ }
        }
        return out;
    },

    /**
     * Get all registered quirks (for diagnostics / testing).
     */
    all() {
        return QUIRKS.slice();
    },

    /**
     * Get the IPC channel names declared by all quirks (for main.js
     * registration — though main.js has its own copy, this is useful
     * for the test suite to verify consistency).
     */
    channels() {
        const out = [];
        for (const q of QUIRKS) {
            for (const a of (q.actions || [])) {
                out.push(a.channel);
            }
        }
        return out;
    },
});

// Expose globally (the renderer's script scope; NOT on window.core — this
// is a renderer-side helper, not a privileged API).
if (typeof window !== 'undefined') {
    window.ucmQuirks = ucmQuirks;
}
// Also expose for Node.js testing (the integration suite requires this file
// directly to verify the registry).
if (typeof module !== 'undefined' && module.exports) {
    module.exports = ucmQuirks;
}

})();
