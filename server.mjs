#!/usr/bin/env node
// A real Chrome that passes the Cloudflare challenge (including Under Attack Mode / Turnstile) and returns the cookie,
// for okazuri-search-api (`[cloudflare] api`).
//
//   GET /?url=https://example.com   ->  {"cookie":"cf_clearance=...; ...","user_agent":"Mozilla/5.0 ...","proxy":null}
//   GET /health                     ->  {"ok":true}
//
// Avoids CDP JS-runtime leaks (no Runtime.evaluate, no Page.addScriptToEvaluateOnNewDocument stealth overrides,
// no User-Agent override mismatch) and clicks Turnstile via OS-level X11 events (xdotool) located through DOM.getBoxModel.

import { spawn, spawnSync } from "node:child_process";
import http from "node:http";
import { rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HOST = process.env.HOST ?? "127.0.0.1";
const PORT = Number(process.env.PORT ?? 8140);
const TOKEN = process.env.SOLVER_TOKEN ?? "";
const CHROME = process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const PROFILE = resolve(process.env.PROFILE ?? fileURLToPath(new URL("./profile", import.meta.url)));
const HEADLESS = (process.env.HEADLESS ?? "1") !== "0";
const CHROME_ARGS = (process.env.CHROME_ARGS ?? "").split(/\s+/).filter(Boolean);
const PROXY = process.env.PROXY || null;
const KEEP_MS = Number(process.env.KEEP_SECONDS ?? 1500) * 1000;
const MAX_WAIT_MS = Number(process.env.MAX_WAIT_SECONDS ?? 80) * 1000;
const CALL_TIMEOUT_MS = 20_000;
const CHALLENGE_TITLE_RE = /^(Just a moment|Attention Required|Un instant|少々お待ちください|about:blank)/i;

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

class Cdp {
  constructor(socket) {
    this.socket = socket;
    this.last = 0;
    this.pending = new Map();
    socket.addEventListener("close", () => {
      for (const waiting of this.pending.values()) waiting.reject(new Error("the DevTools socket closed"));
      this.pending.clear();
    });
    socket.addEventListener("message", (event) => {
      const message = JSON.parse(event.data);
      const waiting = message.id && this.pending.get(message.id);
      if (!waiting) return;
      this.pending.delete(message.id);
      message.error ? waiting.reject(new Error(message.error.message)) : waiting.resolve(message.result);
    });
  }

  send(method, params = {}, sessionId) {
    const id = ++this.last;
    return new Promise((resolveCall, rejectCall) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        rejectCall(new Error(`${method} was not answered`));
      }, CALL_TIMEOUT_MS);
      this.pending.set(id, {
        resolve: (v) => (clearTimeout(timer), resolveCall(v)),
        reject: (e) => (clearTimeout(timer), rejectCall(e)),
      });
      this.socket.send(JSON.stringify({ id, method, params, sessionId }));
    });
  }
}

function startChrome() {
  spawnSync("pkill", ["-9", "-f", "--", `--user-data-dir=${PROFILE}`]);
  for (const name of ["SingletonLock", "SingletonCookie", "SingletonSocket"]) rmSync(`${PROFILE}/${name}`, { force: true });
  return new Promise((resolveStart, reject) => {
    const proc = spawn(
      CHROME,
      [
        ...(HEADLESS ? ["--headless=new"] : ["--window-position=0,0"]),
        "--window-size=1280,900",
        "--remote-debugging-port=0",
        `--user-data-dir=${PROFILE}`,
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-blink-features=AutomationControlled",
        "--lang=ja",
        ...CHROME_ARGS,
        "about:blank",
      ],
      { stdio: ["ignore", "ignore", "pipe"] },
    );
    let seen = "";
    const timer = setTimeout(() => reject(new Error("Chrome did not start")), 20_000);
    proc.stderr.on("data", (chunk) => {
      seen += chunk;
      const found = seen.match(/DevTools listening on (ws:\/\/\S+)/);
      if (found) (clearTimeout(timer), resolveStart({ proc, url: found[1] }));
    });
    proc.on("error", reject);
    proc.on("exit", (code) => reject(new Error(`Chrome exited with ${code}`)));
  });
}

let browserPromise = null;
function browser() {
  if (browserPromise) return browserPromise;
  const promise = (async () => {
    const { proc, url } = await startChrome();
    const socket = new WebSocket(url);
    await new Promise((done, fail) => (socket.addEventListener("open", done), socket.addEventListener("error", fail)));
    const cdp = new Cdp(socket);
    const gone = () => { if (browserPromise === promise) browserPromise = null; };
    proc.on("exit", gone);
    socket.addEventListener("close", gone);
    return { proc, cdp };
  })();
  browserPromise = promise;
  promise.catch(() => { if (browserPromise === promise) browserPromise = null; });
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

/** Opens the site in a tab, waits until the challenge is over, and returns the cookies and the User-Agent. */
async function pass(url) {
  const { cdp } = await browser();
  const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  const call = (method, params) => cdp.send(method, params, sessionId);

  try {
    await call("Page.enable");
    await call("Network.enable");
    await call("DOM.enable");
    await call("Page.bringToFront").catch(() => {});

    const { userAgent } = await cdp.send("Browser.getVersion");
    const agent = userAgent.replace("HeadlessChrome", "Chrome");

    let topOffset = 88;
    try {
      const { windowId } = await cdp.send("Browser.getWindowForTarget", { targetId });
      const { bounds } = await cdp.send("Browser.getWindowBounds", { windowId });
      const metrics = await call("Page.getLayoutMetrics");
      if (bounds?.height && metrics?.cssLayoutViewport?.clientHeight) {
        topOffset = bounds.height - metrics.cssLayoutViewport.clientHeight;
      }
    } catch {
      // fall back to default Chrome top bar height
    }

    await call("Page.navigate", { url });

    const targetHost = host(url);
    const started = Date.now();
    let state = "loading";
    let clicks = 0;
    let lastClick = 0;

    while (Date.now() - started < MAX_WAIT_MS) {
      await sleep(1500);
      const { targetInfo } = await cdp.send("Target.getTargetInfo", { targetId });
      const title = targetInfo?.title ?? "";
      const currentUrl = targetInfo?.url ?? "";
      state = `${title} ${currentUrl}`.trim() || "no page";

      const { cookies } = await call("Network.getAllCookies");
      const mine = cookies.filter((c) => domainMatches(c.domain, targetHost));
      const hasCf = mine.some((c) => c.name === "cf_clearance");
      const isChallenge = !title || CHALLENGE_TITLE_RE.test(title) || title === targetHost;

      if (!isChallenge && currentUrl && currentUrl !== "about:blank") {
        return {
          cookie: mine.map((c) => `${c.name}=${c.value}`).join("; "),
          user_agent: agent,
          proxy: PROXY,
          passed: hasCf ? "cf_clearance" : "no challenge",
        };
      }

      const elapsed = Date.now() - started;
      if (!hasCf && elapsed > 4000 && clicks < 4 && Date.now() - lastClick > 15_000) {
        const box = await locateTurnstile(call);
        if (box || elapsed > 8000) {
          const cx = (box ? box.x : 215) + Math.round(Math.random() * 6 - 3);
          const cy = (box ? box.y : 337) + Math.round(Math.random() * 6 - 3);
          clicks++;
          lastClick = Date.now();
          if (hasXdotool) {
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
    cdp.send("Target.closeTarget", { targetId }).catch(() => {});
  }
}

const kept = new Map();
const running = new Map();
let queue = Promise.resolve();

function solve(origin, fresh) {
  const old = kept.get(origin);
  if (!fresh && old && Date.now() - old.at < KEEP_MS) return Promise.resolve(old.answer);
  if (running.has(origin)) return running.get(origin);

  const job = queue.then(() => pass(origin)).then((answer) => (kept.set(origin, { at: Date.now(), answer }), answer));
  queue = job.catch(() => {});
  running.set(origin, job);
  job.then(() => running.delete(origin), () => running.delete(origin));
  return job;
}

const server = http.createServer(async (req, res) => {
  const send = (status, body) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  };
  const url = new URL(req.url, "http://x");

  if (url.pathname === "/health") return send(200, { ok: true });
  if (TOKEN && req.headers.authorization !== `Bearer ${TOKEN}`) return send(401, { error: "unauthorized" });

  const target = url.searchParams.get("url");
  let origin;
  try {
    origin = new URL(target).origin;
    if (!/^https?:$/.test(new URL(target).protocol)) throw new Error("scheme");
  } catch {
    return send(400, { error: "url= is needed" });
  }

  try {
    const { passed, ...answer } = await solve(origin, url.searchParams.get("fresh") === "1");
    console.log(`${origin}: ${passed}`);
    send(200, answer);
  } catch (error) {
    console.error(`${origin}: ${error.message}`);
    send(502, { error: error.message });
  }
});

server.listen(PORT, HOST, () => console.log(`cloudflare-solver on ${HOST}:${PORT} (xdotool=${hasXdotool})`));
