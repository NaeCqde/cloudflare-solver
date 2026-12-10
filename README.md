# cloudflare-solver

A small server with a real Chrome behind it: it opens a site, waits until the Cloudflare challenge
(including Under Attack Mode and Turnstile) is over, and answers the cookie, the User-Agent and the proxy
that got through. A plain HTTP client can then read the site with them.

```text
GET /?url=https://example.com        ->  {"cookie":"cf_clearance=...; ...","user_agent":"Mozilla/5.0 ...","proxy":null}
GET /?url=https://example.com&fresh=1  the same, without the kept answer
GET /health                          ->  {"ok":true}
POST /reset                          ->  {"ok":true}, after throwing the profile away
```

The cookie is tied to the address and the User-Agent it was made with, so the answer carries both (and the
proxy, if the browser was behind one). Keep it: the server answers a kept site without opening a tab again
for `KEEP_SECONDS`.

## How it gets through

The browser is driven with Playwright (`playwright-core` over the image's own Chrome), but only with the parts that leave
no mark. The raw CDP sessions Playwright hands out are used for the rest (the request cut, the tab title, the cookies,
the window bounds).

- No `page.evaluate` and no `addInitScript`: those leave marks that Cloudflare's JavaScript fingerprinting finds. The tab
  is watched through `Target.getTargetInfo`, never through the page's own JavaScript.
- The User-Agent is never overridden; it is read from the browser (`Browser.getVersion`), so the two match. No `userAgent`,
  `locale` or `timezoneId` is passed to Playwright, and `viewport: null` keeps the window's own size instead of an
  emulation override.
- Playwright's own `--enable-automation` is taken out (`ignoreDefaultArgs`): with `--disable-blink-features=AutomationControlled`
  that is what keeps `navigator.webdriver` false.
- Every request the challenge never needs is aborted as soon as the browser starts it (`Fetch.failRequest`,
  `BlockedByClient`), so the challenge's own requests do not queue behind images, video, fonts and pings. Set
  `BLOCK_RESOURCE_TYPES` to change the kinds, `BLOCK_RESOURCE_TYPES=` to keep everything.
- The Turnstile checkbox is clicked at operating-system level with `xdotool` under Xvfb, at the place found
  through `DOM.getBoxModel` (and through the OS window offset from `Browser.getWindowBounds`). A CDP click is
  the fallback, with a human-looking path of mouse moves.
- The click is decided by the page, not by a cookie: it happens whenever the tab is still on a challenge and a Turnstile
  box is there, even when the profile already holds a `cf_clearance` for that host (see below).

## Requests it aborts

Images, video/audio, fonts, pings and CSP reports are aborted the moment the browser starts them, so the challenge's own
requests do not queue behind the page's. Nothing else is cut, and an image inside a frame (the Turnstile widget draws its
checkbox inside its own) is never cut: with every image aborted, hentaiomg never got its clearance.

Chrome's own background traffic is off as well (`--disable-background-networking`, component updates, sync, the
phishing list, pings, breakpad, translate and media-router features), so nothing of the browser's competes with the
challenge.

## Keeping the clearances warm

A cold challenge on a small server takes 15-60 s and the search waits for it. `warm.sh` asks the solver for every
site behind a challenge every 20 minutes (the answer is kept 25), so a search meets a kept answer:

```sh
# /etc/cron.d/cloudflare-solver-warm
*/20 * * * * root /w/cloudflare-solver/warm.sh >/dev/null 2>&1
```

## Run

```sh
docker build -t cloudflare-solver .
docker run -d --name cloudflare-solver -p 127.0.0.1:8140:8140 -v solver-profile:/data cloudflare-solver
curl 'http://127.0.0.1:8140/?url=https://www.hentaicore.net'
```

The image is `node:22-bookworm-slim` with Google Chrome (`amd64`) or Debian's `chromium`, plus `xvfb`,
`xdotool` and the CJK fonts, and `playwright-core` (from `package.json`; it never downloads a browser of its
own). The profile is kept in `/data/profile`, so a passed challenge survives a restart.

## Environment

| Name | Default | Meaning |
|---|---|---|
| `HOST` | `127.0.0.1` | where the server listens |
| `PORT` | `8140` | its port |
| `SOLVER_TOKEN` | empty | when set, every request needs `Authorization: Bearer <token>` |
| `CHROME` | the macOS path | the browser binary |
| `CHROME_ARGS` | empty | extra arguments (the image sets `--no-sandbox`) |
| `PROFILE` | `./profile` | the browser profile (`/data/profile` in the image) |
| `HEADLESS` | `1` | `0` runs with a real window, which is what `xdotool` needs |
| `PROXY` | empty | the proxy the browser uses, answered back in `proxy` |
| `KEEP_SECONDS` | `1500` | how long a kept answer is answered without a new tab |
| `BLOCK_RESOURCE_TYPES` | `Image,Media,Font,Ping,CSPViolationReport` | kinds of request aborted the moment the browser starts them (`Image` only in the main frame) |
| `MAX_WAIT_SECONDS` | `60` | how long one challenge may take before it fails with 502 (a cold one took 30-47 s on contabo) |
| `COOLDOWN_SECONDS` | `60` | a site that just failed is answered at once for this long (the browser is one) |
| `DEBUG_SHOT` | empty | a path prefix: save a screenshot when it clicks, and when it gives up |
| `RESET_AFTER` | `2` | a site that fails this many times in a row throws the profile away (a safety net, see below) |

## A profile that stops passing

Measured on 2026-12-11 on contabo (hentaiomg.com, the site that kept failing): what stops a used profile is a
`cf_clearance` for that host that Cloudflare no longer accepts. The cookie is still in the profile and the browser still
sends it, Cloudflare answers with the challenge instead of the page, and the old code never clicked the checkbox because it
only clicked when *no* clearance was there (`!hasCf`). The tab then sat on an unchecked "Verify you are human" until
`MAX_WAIT_SECONDS` — 85 s of nothing per attempt, which is exactly what the owner saw.

The profile itself was never the problem:

| what was changed in a copy of the production profile | result with the old code |
|---|---|
| as it was (valid clearance) | pass, no challenge, 1-5 s |
| hentaiomg's `cf_clearance` corrupted (same length) | stayed on "Just a moment...", 502 after 120 s |
| another site's clearance put on hentaiomg | stayed on "Just a moment...", 502 after 120 s |
| stale `__cf_bm` (clearance valid) | pass, no challenge, 1 s |
| stale `cf_chl_*` retry cookies (clearance valid) | pass, no challenge, 1 s |
| hentaiomg's clearance deleted, the other sites' kept | pass, challenge solved, 26 s |
| empty profile (control) | pass, challenge solved, 25 s |
| only `Default/Cookies` kept, all other storage removed | pass, no challenge, 1 s |

So nothing outside the cookies matters (no IndexedDB, localStorage or service-worker flag), and a clearance is rejected,
not fatal: the challenge is served and solves once it is clicked. The click now happens when the page still shows a
Turnstile box, whatever the cookie says; the same corrupt profile then passed in 24 s. Nothing is deleted from the profile
for this, so the good clearances of the other sites stay.

`RESET_AFTER` (default 2) consecutive failures of one site still rebuild the profile as a safety net for what is not yet
understood: the browser is closed, `PROFILE` is deleted, the kept answers are dropped, and the next request starts a browser
with an empty profile. `POST /reset` does the same on demand. While the profile is being rebuilt, requests wait (a rebuild
takes milliseconds plus the browser start).

## Limits

- One challenge at a time (a queue), because there is one browser.
- Some sites keep checking the browser's TLS fingerprint, so the cookie is no good to a plain client even
  though the browser got it (a `403` with "Just a moment..."). Those sites need the browser itself, not a
  cookie.
- The profile grows; `docker volume rm solver-profile` resets it.
