#!/usr/bin/env node
// A real Chrome that passes the Cloudflare challenge (including Under Attack Mode / Turnstile) and returns the cookie,
// for okazuri-search-api (`[cloudflare] api`).
//
//   GET /?url=https://example.com   ->  {"cookie":"cf_clearance=...; ...","user_agent":"Mozilla/5.0 ...","proxy":null}
//   GET /health                     ->  {"ok":true}
//
// The browser is driven with Playwright, but nothing that leaves a mark is used: no `page.evaluate`, no `addInitScript`,
// no User-Agent / viewport override (the agent is read back from the browser), and Turnstile is clicked at operating-system
// level (xdotool) at the place found through `DOM.getBoxModel` and the OS window offset. Playwright's own
// `--enable-automation` is taken out (it is what makes `navigator.webdriver` true) and the raw CDP sessions it gives are
// used for the rest: the request cut, the tab title, the cookies and the window bounds.

import http from "node:http";
import { spawnSync } from "node:child_process";
import { rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const HOST = process.env.HOST ?? "127.0.0.1";
const PORT = Number(process.env.PORT ?? 8140);
const TOKEN = process.env.SOLVER_TOKEN ?? "";
const CHROME = process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const PROFILE = resolve(process.env.PROFILE ?? fileURLToPath(new URL("./profile", import.meta.url)));
const HEADLESS = (process.env.HEADLESS ?? "1") !== "0";
const CHROME_ARGS = (process.env.CHROME_ARGS ?? "").split(/\s+/).filter(Boolean);
const PROXY = process.env.PROXY || null;
// the proxy this browser was started with; a request may name another one (?proxy=), which restarts it
let currentProxy = PROXY;
const KEEP_MS = Number(process.env.KEEP_SECONDS ?? 1500) * 1000;
// Requests the challenge does not need are aborted the moment the browser starts them, so the challenge's own requests do not
// queue behind them and the tab settles sooner. Only kinds that nothing the challenge runs can want: an image, a video, a
// font, a ping. Every kind that a Turnstile widget touches stays (aborting those makes the challenge fail: with stylesheets,
// websockets and `Other` cut after 15 s, hentaiomg never got its clearance). Empty turns the abort off.
const BLOCK_TYPES = (process.env.BLOCK_RESOURCE_TYPES ?? "Image,Media,Font,Ping,CSPViolationReport")
  .split(",")
  .map((t) => t.trim())
  .filter(Boolean);
const MAX_WAIT_MS = Number(process.env.MAX_WAIT_SECONDS ?? 60) * 1000;
// A site that just failed is answered at once for a while: the browser is one, and a challenge that never ends would hold
// every other site behind it.
const COOLDOWN_MS = Number(process.env.COOLDOWN_SECONDS ?? 60) * 1000;
// A profile that has failed a site `RESET_AFTER` times in a row is thrown away as a safety net (see README: the reason a
// used profile stopped passing was the click, not the profile, but a profile can also be broken in ways not yet seen).
const RESET_AFTER = Number(process.env.RESET_AFTER ?? 2);
// How many tabs may pass a challenge at once. One browser holds them all, so the waits overlap but the clicking does not (the
// Turnstile click happens in the one window, which is brought to the tab first).
const CONCURRENCY = Math.max(1, Number(process.env.CONCURRENCY ?? 1));
const CHALLENGE_TITLE_RE = /^(Just a moment|Attention Required|Un instant|少々お待ちください|about:blank)/i;

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

// The launch options. `viewport: null` keeps the window's own size (a viewport would show up as an emulation override), and
// no `userAgent`, `locale` or `timezoneId` is passed: the browser answers with what it is.
const LAUNCH = {
  executablePath: CHROME,
  headless: HEADLESS,
  ignoreDefaultArgs: ["--enable-automation"],
  viewport: null,
  args: [
    ...(HEADLESS ? [] : ["--window-position=0,0"]),
    "--window-size=1280,900",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-blink-features=AutomationControlled",
    "--lang=ja",
    // nothing of Chrome's own goes out while the challenge loads: background networking, component updates, sync,
    // the phishing list, pings, breakpad and the translate/media-router machinery all ask the network too
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-default-apps",
    "--disable-extensions",
    "--disable-domain-reliability",
    "--disable-client-side-phishing-detection",
    "--disable-breakpad",
    "--metrics-recording-only",
    "--no-pings",
    "--no-service-autorun",
    "--disable-features=Translate,OptimizationHints,MediaRouter,InterestFeedContentSuggestions,CalculateNativeWinOcclusion",
    "--disable-dev-shm-usage",
    ...CHROME_ARGS,
  ],
};

/** A browser over `PROFILE`, with the User-Agent it reports. One per process; the profile outlives it. */
async function startBrowser() {
  spawnSync("pkill", ["-9", "-f", "--", `--user-data-dir=${PROFILE}`]);
  for (const name of ["SingletonLock", "SingletonCookie", "SingletonSocket"]) rmSync(`${PROFILE}/${name}`, { force: true });
  const args = currentProxy ? [...LAUNCH.args, `--proxy-server=${currentProxy}`] : LAUNCH.args;
  const context = await chromium.launchPersistentContext(PROFILE, { ...LAUNCH, args });
  const browser = context.browser();
  // the agent is what the browser says it is: never set, only read back
  const { userAgent } = await browser.newBrowserCDPSession().then((cdp) => cdp.send("Browser.getVersion"));
  return { context, browser, agent: userAgent.replace("HeadlessChrome", "Chrome") };
}

let browserPromise = null;
function browser() {
  if (browserPromise) return browserPromise;
  const promise = (async () => {
    const started = await startBrowser();
    const gone = () => {
      if (browserPromise === promise) browserPromise = null;
    };
    started.context.on("close", gone);
    return started;
  })();
  browserPromise = promise;
  promise.catch(() => {
    if (browserPromise === promise) browserPromise = null;
  });
  return promise;
}

const host = (url) => new URL(url).hostname;
const domainMatches = (cookieDomain, hostname) => {
  const d = cookieDomain.replace(/^\./, "");
  return hostname === d || hostname.endsWith(`.${d}`);
};

function findTurnstileNode(node) {
  if (!node) return null;
  if (node.nodeName === "IFRAME" && Array.isArray(node.attributes)) {
    for (let i = 0; i < node.attributes.length; i += 2) {
      if (node.attributes[i] === "src" && /challenges\.cloudflare\.com/.test(node.attributes[i + 1])) {
        return node.nodeId;
      }
    }
  }
  for (const list of [node.children, node.shadowRoots]) {
    if (!Array.isArray(list)) continue;
    for (const child of list) {
      const found = findTurnstileNode(child);
      if (found) return found;
    }
  }
  if (node.contentDocument) return findTurnstileNode(node.contentDocument);
  return null;
}

async function locateTurnstile(call) {
  try {
    const { root } = await call("DOM.getDocument", { depth: -1, pierce: true });
    const nodeId = findTurnstileNode(root);
    if (!nodeId) return null;
    const { model } = await call("DOM.getBoxModel", { nodeId });
    if (model?.content?.length >= 6) {
      const left = model.content[0];
      const top = model.content[1];
      const h = model.content[5] - model.content[1];
      if (h > 20) return { x: Math.round(left + 28), y: Math.round(top + h / 2) };
    }
  } catch {
    // ignore transient DOM errors while navigating
  }
  return null;
}

async function osClick(x, y) {
  for (const [dx, dy] of [[-140, -70], [-60, -25], [-15, -6], [0, 0]]) {
    spawnSync("xdotool", ["mousemove", "--sync", String(x + dx), String(y + dy)]);
    await sleep(55 + Math.random() * 55);
  }
  spawnSync("xdotool", ["click", "1"]);
}

async function cdpClick(call, x, y) {
  for (const [dx, dy] of [[-140, -70], [-60, -25], [-15, -6], [0, 0]]) {
    await call("Input.dispatchMouseEvent", { type: "mouseMoved", x: x + dx, y: y + dy }).catch(() => {});
    await sleep(55 + Math.random() * 55);
  }
  await call("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 }).catch(() => {});
  await sleep(65 + Math.random() * 50);
  await call("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 }).catch(() => {});
}

const hasXdotool = !HEADLESS && spawnSync("which", ["xdotool"]).status === 0;

/**
 * Aborts the requests the challenge does not need, as soon as the browser starts them. Aborted early, the challenge's own
 * requests are not queued behind them and the tab settles sooner. Nothing else is cut: the challenge keeps everything it may
 * still want.
 */
async function cutRequests(call, cdp) {
  if (!BLOCK_TYPES.length) return;
  // the page's own images are the bulk of the bytes, but the Turnstile widget draws its checkbox out of images inside its own
  // (cross-origin) frame: those stay, or the challenge never completes (hentaiomg answered nothing with every image cut)
  const { frameTree } = await call("Page.getFrameTree").catch(() => ({ frameTree: null }));
  const mainFrame = frameTree?.frame?.id ?? null;
  cdp.on("Fetch.requestPaused", (params) => {
    const inMainFrame = !mainFrame || !params.frameId || params.frameId === mainFrame;
    const cut = BLOCK_TYPES.includes(params.resourceType) && (params.resourceType !== "Image" || inMainFrame);
    const [method, args] = cut
      ? ["Fetch.failRequest", { requestId: params.requestId, errorReason: "BlockedByClient" }]
      : ["Fetch.continueRequest", { requestId: params.requestId }];
    call(method, args).catch(() => {});
  });
  await call("Fetch.enable", { patterns: BLOCK_TYPES.map((resourceType) => ({ urlPattern: "*", resourceType })) });
}

/** Opens the site in a tab, waits until the challenge is over, and returns the cookies and the User-Agent. */
async function pass(url, wantHtml = false) {
  const { context, agent } = await browser();
  const tab = await context.newPage();
  const cdp = await context.newCDPSession(tab);
  const call = (method, params) => cdp.send(method, params);
  try {
    await call("Page.enable");
    await call("Network.enable");
    await call("DOM.enable");
    await cutRequests(call, cdp);
    await tab.bringToFront().catch(() => {});

    let topOffset = 88;
    try {
      const { windowId } = await call("Browser.getWindowForTarget");
      const { bounds } = await call("Browser.getWindowBounds", { windowId });
      const metrics = await call("Page.getLayoutMetrics");
      if (bounds?.height && metrics?.cssLayoutViewport?.clientHeight) {
        topOffset = bounds.height - metrics.cssLayoutViewport.clientHeight;
      }
    } catch {
      // fall back to default Chrome top bar height
    }

    // The clearance the profile already holds: a clearance that was there before the navigation says nothing about this visit.
    const targetHost = host(url);
    const clearanceOf = (list) => list.find((c) => c.name === "cf_clearance" && domainMatches(c.domain, targetHost))?.value ?? null;
    const before = clearanceOf((await call("Network.getAllCookies").catch(() => ({ cookies: [] }))).cookies ?? []);

    // A slow site takes longer than the call timeout to answer the navigation, and the navigation itself carries on; the loop
    // below is what decides, so a late answer is not a failure.
    await tab.goto(url, { waitUntil: "commit", timeout: 0 }).catch((error) => console.log(`${host(url)}: ${error.message}, still watching`));

    const startedAt = Date.now();
    let state = "loading";
    let clicks = 0;
    let lastClick = 0;

    while (Date.now() - startedAt < MAX_WAIT_MS) {
      await sleep(1000);
      const { targetInfo } = await call("Target.getTargetInfo").catch(() => ({ targetInfo: null }));
      const title = targetInfo?.title ?? "";
      const currentUrl = targetInfo?.url ?? "";
      state = `${title} ${currentUrl}`.trim() || "no page";

      const { cookies } = await call("Network.getAllCookies");
      const mine = cookies.filter((c) => domainMatches(c.domain, targetHost));
      const hasCf = mine.some((c) => c.name === "cf_clearance");
      const isChallenge = !title || CHALLENGE_TITLE_RE.test(title) || title === targetHost;
      const clearance = clearanceOf(mine);
      const ms = Date.now() - startedAt;

      // The clearance is the whole answer: the tab is closed the moment a new one is set, without waiting for the page to
      // settle (an Under Attack Mode page often keeps its own scripts and checks running long after the cookie is handed out).
      if (clearance && clearance !== before) {
        const htmlA = wantHtml ? (await sleep(5000), await tab.content().catch(() => "")) : undefined;
        return { cookie: mine.map((c) => `${c.name}=${c.value}`).join("; "), user_agent: agent, proxy: currentProxy, passed: `cf_clearance in ${ms} ms`, ...(htmlA !== undefined ? { html: htmlA } : {}) };
      }

      if (!isChallenge && currentUrl && currentUrl !== "about:blank") {
        const htmlB = wantHtml ? (await sleep(5000), await tab.content().catch(() => "")) : undefined;
        return {
          cookie: mine.map((c) => `${c.name}=${c.value}`).join("; "),
          user_agent: agent,
          proxy: currentProxy,
          passed: `no challenge in ${ms} ms`,
          ...(htmlB !== undefined ? { html: htmlB } : {}),
        };
      }

      // The click is decided by the page, not by a cookie: a clearance the profile holds for this host may be one Cloudflare
      // no longer accepts — it still serves the challenge — and a `!hasCf` gate then never clicked, so the tab sat on an
      // unchecked "Verify you are human" until MAX_WAIT (measured 2026-12-11: hentaiomg never got past 85 s with an old
      // profile, and passed in 25 s with the same profile once the stale clearance was gone).
      const elapsed = Date.now() - startedAt;
      if (elapsed > 4000 && clicks < 4 && Date.now() - lastClick > 15_000) {
        const box = await locateTurnstile(call);
        if (box || (!hasCf && elapsed > 8000)) {
          const cx = (box ? box.x : 215) + Math.round(Math.random() * 6 - 3);
          const cy = (box ? box.y : 337) + Math.round(Math.random() * 6 - 3);
          clicks++;
          lastClick = Date.now();
          if (hasXdotool) {
            // the window is one: the tab has to be in front for the click to land on it
            await tab.bringToFront().catch(() => {});
            await sleep(250);
            await osClick(cx, cy + topOffset);
          } else {
            await cdpClick(call, cx, cy);
          }
          if (process.env.DEBUG_SHOT) {
            await sleep(1500);
            const after = await call("Page.captureScreenshot", { format: "png" }).catch(() => null);
            if (after) writeFileSync(`${process.env.DEBUG_SHOT}.click${clicks}.png`, Buffer.from(after.data, "base64"));
          }
        }
      }
    }

    if (process.env.DEBUG_SHOT) {
      const shot = await call("Page.captureScreenshot", { format: "png" }).catch(() => null);
      if (shot) writeFileSync(process.env.DEBUG_SHOT, Buffer.from(shot.data, "base64"));
    }
    throw new Error(`the challenge was not over in ${MAX_WAIT_MS / 1000} s (${state})`);
  } finally {
    cdp.detach().catch(() => {});
    tab.close().catch(() => {});
  }
}

const kept = new Map();
const failed = new Map();
// Consecutive failures per origin; a success empties it.
const strikes = new Map();
const running = new Map();
// One browser, `CONCURRENCY` tabs at a time: a slot is taken before a tab is opened and given back when it closes.
let slots = CONCURRENCY;
const waiting = [];
function takeSlot() {
  if (slots > 0) {
    slots--;
    return Promise.resolve();
  }
  return new Promise((done) => waiting.push(done));
}
function giveSlot() {
  const next = waiting.shift();
  if (next) next();
  else slots++;
}

function solve(origin, fresh, wantHtml = false, fullUrl) {
  const old = kept.get(origin);
  if (!fresh && !wantHtml && old && Date.now() - old.at < KEEP_MS) return Promise.resolve(old.answer);
  if (running.has(origin)) return running.get(origin);
  const bad = failed.get(origin);
  if (!fresh && bad && Date.now() - bad.at < COOLDOWN_MS) {
    const left = Math.ceil((COOLDOWN_MS - (Date.now() - bad.at)) / 1000);
    return Promise.reject(new Error(`it failed ${Math.round((Date.now() - bad.at) / 1000)} s ago and is left alone for ${left} s more: ${bad.message}`));
  }

  const job = takeSlot()
    .then(() => pass(fullUrl || origin, wantHtml))
    .finally(giveSlot)
    .then((answer) => {
      const stored = { ...answer }; delete stored.html;
      kept.set(origin, { at: Date.now(), answer: stored });
      failed.delete(origin);
      strikes.delete(origin);
      return answer;
    }, (error) => {
      failed.set(origin, { at: Date.now(), message: error.message });
      const count = (strikes.get(origin) ?? 0) + 1;
      strikes.set(origin, count);
      if (count >= RESET_AFTER) rebuildProfile(`${origin} failed ${count} times in a row`).catch(() => {});
      throw error;
    });
  running.set(origin, job);
  job.then(() => running.delete(origin), () => running.delete(origin));
  return job;
}

// Takes every slot (so no tab is open), throws the profile away and gives the slots back. The next request starts a
// browser with an empty profile; the clearances are gone, so `kept` is too.
let rebuilding = null;
function rebuildProfile(reason) {
  if (rebuilding) return rebuilding;
  rebuilding = (async () => {
    console.error(`[profile] rebuilding: ${reason}`);
    const taken = [];
    for (let i = 0; i < CONCURRENCY; i++) taken.push(await takeSlot());
    try {
      const gone = browserPromise;
      browserPromise = null;
      const started = gone ? await gone.catch(() => null) : null;
      if (started) {
        await started.context.close().catch(() => {});
        await sleep(500);
      }
      rmSync(PROFILE, { recursive: true, force: true });
      kept.clear();
      failed.clear();
      strikes.clear();
      console.error("[profile] the profile is gone; the next request starts a new browser");
    } finally {
      for (let i = 0; i < CONCURRENCY; i++) giveSlot();
    }
  })().finally(() => {
    rebuilding = null;
  });
  return rebuilding;
}

const server = http.createServer(async (req, res) => {
  const send = (status, body) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  };
  const url = new URL(req.url, "http://x");

  if (url.pathname === "/health") return send(200, { ok: true });
  if (TOKEN && req.headers.authorization !== `Bearer ${TOKEN}`) return send(401, { error: "unauthorized" });

  // Throwing the profile away: the next request starts a browser with an empty one.
  if (url.pathname === "/reset" && req.method === "POST") {
    try {
      await rebuildProfile("asked on /reset");
      return send(200, { ok: true });
    } catch (error) {
      return send(500, { error: error.message });
    }
  }

  const target = url.searchParams.get("url");
  let origin;
  try {
    origin = new URL(target).origin;
    if (!/^https?:$/.test(new URL(target).protocol)) throw new Error("scheme");
  } catch {
    return send(400, { error: "url= is needed" });
  }

  // a request may name the proxy the browser goes through (the Mac of this setup); a change restarts it, because the
  // proxy is a launch argument and the clearance is tied to the address it came from
  const proxyParam = url.searchParams.get("proxy");
  if (proxyParam !== null && proxyParam !== currentProxy) {
    currentProxy = proxyParam || null;
    browserPromise = null;
    await browser().catch(() => {});
  }

  try {
    const wantHtml = url.searchParams.get("html") === "1";
    const { passed, ...answer } = await solve(origin, url.searchParams.get("fresh") === "1", wantHtml, target);
    console.log(`${origin}: ${passed}`);
    send(200, answer);
  } catch (error) {
    console.error(`${origin}: ${error.message}`);
    send(502, { error: error.message });
  }
});

server.listen(PORT, HOST, () => console.log(`cloudflare-solver on ${HOST}:${PORT} (xdotool=${hasXdotool})`));
