'use strict';
/*
 * test/etv-ws-e2e.js — the ErsatzTV (Blazor Server) end-to-end harness.
 *
 * Boots the REAL initRemote (UCM_REMOTE=1) + a stub "ErsatzTV-shape" app
 * (X-Frame-Options: SAMEORIGIN, gzipped HTML with <base href="~/">, a
 * SignalR-style WebSocket at /_blazor, a JSON health endpoint) and drives it
 * with a real browser (puppeteer):
 *
 *   1. the UCM frontend loads, logs in, and renders the local page
 *   2. /lp-reach reports the app as framed -> the iframe is swapped to
 *      /lp/0/ (the proxy)
 *   3. inside the iframe: the prerendered HTML renders, the Blazor error UI
 *      stays hidden, and the app's WebSocket connects THROUGH the proxy
 *      tunnel and carries messages both ways (the circuit stays alive)
 *   4. the UCM session does NOT lock while the app ws is active
 *
 * This is the regression gate for the two ErsatzTV bugs:
 *   (a) the ws-library upgrade hijack (every /lp/ upgrade got a bare 400)
 *   (b) the tunnel's up.on('close') -> socket.end (killed the ws right
 *       after the 101 relay)
 * plus the <base href="~/"> rewrite.
 *
 * Run: node test/etv-ws-e2e.js   (from the project root)
 */
const http = require('http');
const https = require('https');
const zlib = require('zlib');
const path = require('path');
const fs = require('fs');
const os = require('os');

const ROOT = path.join(__dirname, '..');
const WebSocket = require(path.join(ROOT, 'node_modules', 'ws'));
const puppeteer = require('puppeteer');

const APP_PORT = 18701;
const REMOTE_PORT = 18702;
const TLS_APP_PORT = 18703;   // the self-signed https stub (the Pi-hole case)
const PASSWORD = 'Passw0rd123!';

let pass = 0, fail = 0;
function ok(name, cond, extra) {
    if (cond) { pass += 1; console.log('  PASS  ' + name); }
    else { fail += 1; console.log('  FAIL  ' + name + (extra !== undefined ? '  -> ' + JSON.stringify(extra) : '')); }
}
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

// ---------------------------------------------------------------- stub app
function makeApp() {
    const wss = new WebSocket.Server({ noServer: true });
    const srv = http.createServer((req, res) => {
        res.setHeader('X-Frame-Options', 'SAMEORIGIN');
        if (req.url.startsWith('/api/health')) {
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ status: 'Healthy' }));
            return;
        }
        const pathOnly = req.url.split('?')[0];
        if (pathOnly === '/' || pathOnly === '') {
            // Blazor-shaped: <base href="~/">, root-relative assets, gzipped
            // even when offered identity, and a ws that must survive.
            const html = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8"/>
    <title>ErsatzTV Stub</title>
    <base href="~/"/>
    <script src="/lib/stub.js"></script>
</head>
<body>
    <div id="app">ErsatzTV stub prerendered</div>
    <div id="blazor-error-ui" style="display:none">
        An error has occurred. This application may no longer respond until reloaded.
        <a href="" class="reload">Reload</a>
    </div>
</body>
</html>`;
            const gz = zlib.gzipSync(Buffer.from(html));
            res.setHeader('Content-Type', 'text/html; charset=utf-8');
            res.setHeader('Content-Encoding', 'gzip');
            res.end(gz);
            return;
        }
        if (req.url.startsWith('/lib/stub.js')) {
            // The "Blazor circuit": connect a ws, report state into the DOM,
            // and answer a ping so the harness can prove the circuit lives.
            res.setHeader('Content-Type', 'application/javascript');
            const stubJs = [
'(function () {',
'    var proto = location.protocol === "https:" ? "wss:" : "ws:";',
'    // root-relative: resolves against <base href="/lp/0/"> -> /lp/0/_blazor',
'    var base = document.querySelector("base");',
'    var baseHref = base ? base.getAttribute("href") : "/";',
'    var wsPath = baseHref.replace(/\\/$/, "");',
'    var ws = new WebSocket(proto + "//" + location.host + wsPath + "/_blazor");',
'    window.__etvUrl = ws.url;',
'    window.__etv = { wsState: "connecting", pongs: 0 };',
'    var mark = function (s) { window.__etv.wsState = s; document.title = "ETV " + s; };',
'    ws.onopen = function () { mark("open"); ws.send("hello"); };',
'    ws.onmessage = function (ev) {',
'        if (ev.data === "hello") { ws.send("ping"); return; }',
'        if (ev.data === "ping") { ws.send("pong"); return; }',
'        if (ev.data === "pong") { window.__etv.pongs += 1; mark("alive"); }',
'    };',
'    ws.onclose = function (ev) { mark("closed"); window.__etvErr = "close code=" + ev.code + " reason=" + ev.reason; };',
'    ws.onerror = function () { mark("error"); window.__etvErr = (window.__etvErr || "") + " error event"; };',
'})();',
].join('\n');
            res.setHeader('Content-Type', 'application/javascript');
            res.end(stubJs);
            return;
        }
        res.statusCode = 404;
        res.end('not found');
    });
    srv.on('upgrade', (req, socket, head) => {
        const u = new URL(req.url, 'http://localhost');
        if (u.pathname === '/_blazor') {
            wss.handleUpgrade(req, socket, head, (ws) => {
                ws.on('message', (d) => ws.send(d.toString())); // echo
            });
            return;
        }
        socket.destroy();
    });
    return srv;
}

// ---------------------------------------------------------------- TLS stub
// A throwaway self-signed cert for the TLS stub app (generated at harness
// start — the same "untrusted cert" shape Pi-hole serves on the device).
const { execFileSync } = require('child_process');
const TLS_KEY_PATH = path.join(os.tmpdir(), 'ucm-etv-tls-key-' + process.pid + '.pem');
const TLS_CERT_PATH = path.join(os.tmpdir(), 'ucm-etv-tls-cert-' + process.pid + '.pem');
execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', TLS_KEY_PATH, '-out', TLS_CERT_PATH, '-days', '1', '-subj', '/CN=localhost'],
    { stdio: 'ignore' });
const TLS_KEY = fs.readFileSync(TLS_KEY_PATH);
const TLS_CERT = fs.readFileSync(TLS_CERT_PATH);

// A self-signed https app — the Pi-hole case: a browser iframe can NEVER
// accept its cert (the interstitial has no "proceed" any more), so the UCM
// per-app proxy must terminate TLS itself (rejectUnauthorized: false) and
// serve the iframe plain http on the proxy port.
function makeTlsApp() {
    const srv = https.createServer({
        key: TLS_KEY, cert: TLS_CERT,
    }, (req, res) => {
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        // Pi-hole's shape: the ROOT is a 404, the dashboard lives at /admin/.
        // A proxy that drops the URL path lands on the root -> the 404 (the
        // user's "immediately comes up with the 404" report).
        const pathOnly = req.url.split('?')[0];
        if (pathOnly === '/admin/' || pathOnly === '/admin') {
            res.end('<!doctype html><html><head><title>Pi-hole Stub</title></head>' +
                '<body><div id="pihole">Pi-hole stub dashboard over TLS</div></body></html>');
            return;
        }
        res.statusCode = 404;
        res.end('<!doctype html><html><body>404 not found</body></html>');
    });
    return srv;
}

(async () => {
    // --- state + local page pref ---
    const STATE = fs.mkdtempSync(path.join(os.tmpdir(), 'ucm-etv-e2e-'));
    process.env.SNAP_COMMON = STATE;
    process.env.UCM_STATE_DIR = STATE;
    process.env.SNAPD_SOCKET = path.join(STATE, 'snapd.sock');
    process.env.UCM_LOCK_TIMEOUT_PREF = path.join(STATE, 'lock-timeout.pref');
    process.env.UCM_LOCAL_PAGES_PREF = path.join(STATE, 'local-pages.pref');
    // a deterministic per-app proxy port base (the renderer points a framed
    // app's iframe at http://127.0.0.1:<PROXY_BASE>/ — the per-app port proxy)
    const PROXY_BASE = 18750;
    process.env.UCM_PROXY_PORT_BASE = String(PROXY_BASE);
    fs.writeFileSync(process.env.UCM_LOCAL_PAGES_PREF,
        JSON.stringify([
            { name: 'ErsatzTV', url: 'http://127.0.0.1:' + APP_PORT },
            { name: 'Pi-hole', url: 'https://127.0.0.1:' + TLS_APP_PORT + '/admin/' },
        ]), 'utf8');

    // --- stub apps ---
    const app = makeApp();
    await new Promise((r) => app.listen(APP_PORT, '127.0.0.1', r));
    const tlsApp = makeTlsApp();
    await new Promise((r) => tlsApp.listen(TLS_APP_PORT, '127.0.0.1', r));

    // --- the REAL remote frontend ---
    process.env.UCM_REMOTE = '1';
    process.env.UCM_REMOTE_PORT = String(REMOTE_PORT);
    // the onboarding server defaults to PORT+1, which collides with the
    // TLS stub app port (TLS_APP_PORT) in this harness — pin it elsewhere.
    const ONBOARD_PORT = 18790;
    process.env.UCM_REMOTE_ONBOARD_PORT = String(ONBOARD_PORT);
    process.env.UCM_REMOTE_HOST = '127.0.0.1';
    require(path.join(ROOT, 'main.js'));
    await sleep(400);

    // --- browser ---
    const browser = await puppeteer.launch({
        headless: 'shell',
        // ignoreHTTPSErrors: the remote frontend now serves HTTPS with a
        // LOCAL self-signed CA (ensureTlsMaterial), and the Pi-hole stub is
        // self-signed too. The harness trusts both (this is a test harness,
        // not a browser a user would trust a CA in).
        ignoreHTTPSErrors: true,
        args: ['--no-sandbox', '--disable-dev-shm-usage'],
    });
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
    page.on('requestfailed', (r) => { const err = r.failure() && r.failure().errorText; if (err !== 'net::ERR_ABORTED') errors.push('requestfailed: ' + r.url() + ' ' + err); });
    page.on('response', (r) => { if (r.status() >= 400) errors.push('http ' + r.status() + ': ' + r.url()); });

    // the remote frontend serves HTTPS when TLS material exists (it does —
    // openssl is present, ensureTlsMaterial generated a local CA + leaf in the
    // fresh STATE dir). goto https; ignoreHTTPSErrors trusts the local CA.
    await page.goto('https://127.0.0.1:' + REMOTE_PORT + '/', { waitUntil: 'networkidle2' });


    // first boot: CREATE the local password through the real setup gate
    // (the state dir is fresh, so the device-shape flow is setup, not login)
    await page.type('#setupPassword', PASSWORD);
    await page.type('#setupConfirm', PASSWORD);
    await page.click('#setupBtn');
    await sleep(800);



    ok('the UCM frontend completes first-boot setup (gate opens)', await page.evaluate(() =>
        !document.querySelector('#view-dashboard')?.classList.contains('ucm-hidden')
        || !!document.querySelector('.ucm-side')), await page.title());

    // open the local page view
    await page.evaluate(() => {
        const link = document.querySelector('.ucm-lp-entry a');
        if (link) link.click();
    });
    await sleep(500);
    // loading="lazy" + a hidden view can defer the load in headless; force it
    await page.evaluate(() => {
        const f = document.querySelector('#view-lp-0 iframe');
        if (f) { f.loading = 'eager'; f.setAttribute('loading', 'eager'); }
    });
    await sleep(300);

    // wait for the /lp-reach-driven swap to the proxy
    let iframeSrc = '';
    for (let i = 0; i < 40; i++) {
        iframeSrc = await page.evaluate(() => {
            const f = document.querySelector('#view-lp-0 iframe');
            return f ? f.getAttribute('src') : '';
        });
        if (iframeSrc.split('?')[0] === 'https://127.0.0.1:' + PROXY_BASE + '/') break;
        await sleep(250);
    }
    ok('the iframe is swapped to the per-app proxy port (framed=true)',
        iframeSrc.split('?')[0] === 'https://127.0.0.1:' + PROXY_BASE + '/', iframeSrc);

    // debug dump if the frame never appears
    if (!page.frames().some((f) => f.url().includes(':' + PROXY_BASE + '/'))) {
        console.log('DEBUG frames:', page.frames().map((f) => f.url()));
        console.log('DEBUG iframe html:', await page.evaluate(() => {
            const f = document.querySelector('#view-lp-0 iframe');
            return f ? f.outerHTML.slice(0, 200) : 'NO IFRAME';
        }));
        console.log('DEBUG view html:', await page.evaluate(() => {
            const v = document.querySelector('#view-lp-0');
            return v ? v.outerHTML.slice(0, 300) : 'NO VIEW';
        }));
    }

    // the iframe content: prerendered HTML + the circuit alive
    let frameState = null;
    for (let i = 0; i < 40; i++) {
        const frames = page.frames().filter((f) => f.url().includes(':' + PROXY_BASE + '/'));
        if (frames.length) {
            const f = frames[0];
            frameState = await f.evaluate(() => ({
                title: document.title,
                prerendered: !!document.getElementById('app'),
                errorUiVisible: (() => {
                    const el = document.getElementById('blazor-error-ui');
                    return !!el && el.style.display !== 'none' && !el.classList.contains('hidden');
                })(),
                etv: window.__etv || null,
            })).catch(() => null);
            if (frameState && frameState.etv && (frameState.etv.wsState === 'alive' || frameState.etv.wsState === 'closed' || frameState.etv.wsState === 'error')) break;
        }
        await sleep(250);
    }
    ok('the iframe renders the proxied app (prerendered DOM present)',
        frameState && frameState.prerendered === true, frameState);
    ok('the Blazor error UI stays HIDDEN (no "may no longer respond")',
        frameState && frameState.errorUiVisible === false, frameState);
    // capture ws failures inside the frame for diagnosis
    const wsErr = await page.frames().filter((f) => f.url().includes(':' + PROXY_BASE + '/'))[0]
        .evaluate(() => window.__etvErr || null).catch(() => null);
    ok('the app websocket CONNECTS through the proxy tunnel',
        frameState && frameState.etv && (frameState.etv.wsState === 'open' || frameState.etv.wsState === 'alive'),
        { frameState, wsErr });
    ok('the app websocket CARRIES messages both ways (circuit alive)',
        frameState && frameState.etv && frameState.etv.pongs >= 1, frameState && frameState.etv);

    // the UCM session must still be authenticated (no lock): the app shell
    // is visible and the login view is hidden (showGate toggles ucm-hidden).

    const gateState = await page.evaluate(() => {
        const shell = document.querySelector('#appShell');
        const login = document.querySelector('#loginView');
        const setup = document.querySelector('#setupView');
        return {
            shellHidden: shell ? shell.classList.contains('ucm-hidden') : 'no shell',
            loginHidden: login ? login.classList.contains('ucm-hidden') : 'no login',
            setupHidden: setup ? setup.classList.contains('ucm-hidden') : 'no setup',
        };
    });
    ok('the UCM session is still unlocked after the app ws session',
        gateState.shellHidden === false && gateState.loginHidden === true, gateState);

    // --- the per-page Reload control (remote mode): TOP BAR, not floating ---
    // (the old floating over-guest button overlaid page content — the user's
    // "in the way on most pages" report; it now lives right of the clock)
    const reloadBtn = await page.$('#topbarLpReload:not(.ucm-hidden)');
    ok('the topbar shows the Reload control on an embedded page', !!reloadBtn);
    if (reloadBtn) {
        const srcBefore = await page.evaluate(() =>
            document.querySelector('#view-lp-0 iframe').getAttribute('src'));
        await reloadBtn.click();
        await sleep(600);
        const srcAfter = await page.evaluate(() =>
            document.querySelector('#view-lp-0 iframe').getAttribute('src'));
        ok('clicking Reload re-assigns the iframe src (cache-buster)',
            srcAfter !== srcBefore && /r=\d+/.test(srcAfter), { srcBefore, srcAfter });
        // the app comes back up after the reload
        let backAlive = false;
        for (let i = 0; i < 30; i++) {
            const f2 = page.frames().filter((fr) => fr.url().includes(':' + PROXY_BASE + '/'))[0];
            if (f2) {
                const st = await f2.evaluate(() => (window.__etv && window.__etv.pongs >= 1) ? 'alive' : 'waiting').catch(() => 'waiting');
                if (st === 'alive') { backAlive = true; break; }
            }
            await sleep(250);
        }
        ok('the app reconnects after the Reload (circuit alive again)', backAlive);
    }

    // --- the self-signed https app (Pi-hole): proxied from the FIRST paint,
    //     TLS terminated by the proxy, the browser never sees the cert ---
    await page.evaluate(() => {
        const link = document.querySelector('.ucm-lp-entry a[data-view="lp-1"]');
        if (link) link.click();
    });
    await sleep(500);
    await page.evaluate(() => {
        const f = document.querySelector('#view-lp-1 iframe');
        if (f) { f.loading = 'eager'; f.setAttribute('loading', 'eager'); }
    });
    await sleep(300);
    // the iframe must be on the per-app proxy port (lp-1 -> base+1) WITHOUT
    // any probe round-trip (secure is computed from the URL at render time)
    let tlsSrc = '';
    for (let i = 0; i < 40; i++) {
        tlsSrc = await page.evaluate(() => {
            const f = document.querySelector('#view-lp-1 iframe');
            return f ? f.getAttribute('src') : '';
        });
        if (tlsSrc === 'https://127.0.0.1:' + (PROXY_BASE + 1) + '/?r=' || tlsSrc.startsWith('https://127.0.0.1:' + (PROXY_BASE + 1) + '/')) break;
        await sleep(250);
    }
    ok('the https app is proxied from the first paint (no cert interstitial)',
        tlsSrc.startsWith('https://127.0.0.1:' + (PROXY_BASE + 1) + '/'), tlsSrc);
    // THE PATH SURVIVES: the deep link /admin/ must land on the proxy's
    // /admin/ (the old hardcoded '/' showed Pi-hole's root 404)
    ok('the proxy src keeps the URL path (the /admin/ deep link survives)',
        tlsSrc.split('?')[0] === 'https://127.0.0.1:' + (PROXY_BASE + 1) + '/admin/', tlsSrc);
    // the proxy terminated TLS: the frame renders the app's DASHBOARD (not
    // the root 404) over plain http
    let tlsFrameOk = false;
    for (let i = 0; i < 40; i++) {
        const frames = page.frames().filter((f) => f.url().includes(':' + (PROXY_BASE + 1) + '/'));
        if (frames.length) {
            const st = await frames[0].evaluate(() => !!document.getElementById('pihole')).catch(() => false);
            if (st) { tlsFrameOk = true; break; }
        }
        await sleep(250);
    }
    ok('the TLS-terminated proxy renders the https app dashboard (no cert error, no 404)', tlsFrameOk);
    // /lp-reach reports secure + the proxy is ready for it
    const reach = await page.evaluate(() => fetch('/lp-reach', { cache: 'no-store' }).then((r) => r.json()));
    const pi = (reach.pages || []).find((p) => p.name === 'Pi-hole');
    ok('/lp-reach: the https page reports secure=true + proxyReady',
        pi && pi.secure === true && pi.proxyReady === true && pi.proxyPort === PROXY_BASE + 1, pi);

    // --- the rail's snapd/hostname line is painted from the first paint ---
    const brand = await page.evaluate(() => document.querySelector('#brandHost')?.textContent || '');
    ok('the rail brand line is painted (snapd/hostname, not a stale em-dash)',
        brand !== '' && brand !== '—', brand);

    // --- the TLS trust endpoints (served over the same https origin) ---
    const caResp = await page.evaluate(() => fetch('/ca.crt', { cache: 'no-store' }).then((r) => r.text().then((t) => ({ status: r.status, ct: r.headers.get('content-type'), isPem: t.includes('BEGIN CERTIFICATE') }))));
    ok('/ca.crt serves the local CA PEM over https', caResp.status === 200 && caResp.isPem === true && /x-x509-ca-cert/.test(caResp.ct || ''), caResp);
    const trustResp = await page.evaluate(() => fetch('/trust', { cache: 'no-store' }).then((r) => r.text().then((t) => ({ status: r.status, hasInstructions: /Firefox|Chrome|trust/i.test(t) }))));
    ok('/trust serves the per-browser trust instructions', trustResp.status === 200 && trustResp.hasInstructions === true, trustResp);

    // --- the plain-HTTP onboarding server (PORT+1): the non-interstitial landing ---
    const onbTrust = await new Promise((res) => {
        http.get({ host: '127.0.0.1', port: ONBOARD_PORT, path: '/trust', timeout: 3000 }, (r) => {
            let b = ''; r.on('data', (d) => b += d); r.on('end', () => res({ status: r.statusCode, dark: b.includes('#202020'), hasGo: b.includes('Open the secure console') }));
        }).on('error', (e) => res({ error: e.message })).on('timeout', function () { this.destroy(); res({ error: 'timeout' }); });
    });
    ok('the plain-HTTP onboarding server serves a dark /trust (no interstitial)',
        onbTrust.status === 200 && onbTrust.dark === true && onbTrust.hasGo === true, onbTrust);
    const onbCa = await new Promise((res) => {
        http.get({ host: '127.0.0.1', port: ONBOARD_PORT, path: '/ca.crt', timeout: 3000 }, (r) => {
            let b = ''; r.on('data', (d) => b += d); r.on('end', () => res({ status: r.statusCode, isPem: b.includes('BEGIN CERTIFICATE') }));
        }).on('error', (e) => res({ error: e.message })).on('timeout', function () { this.destroy(); res({ error: 'timeout' }); });
    });
    ok('the onboarding server serves /ca.crt over plain HTTP', onbCa.status === 200 && onbCa.isPem === true, onbCa);

    ok('no page errors during the whole flow', errors.length === 0, errors);

    await browser.close();
    console.log('\n' + pass + ' passed, ' + fail + ' failed');
    app.close();
    tlsApp.close();
    try { fs.unlinkSync(TLS_KEY_PATH); fs.unlinkSync(TLS_CERT_PATH); } catch { /* noop */ }
    process.exit(fail ? 1 : 0);
})().catch((e) => { console.error('E2E ERROR', e); process.exit(2); });