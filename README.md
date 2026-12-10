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

- No `Runtime.evaluate` and no `Page.addScriptToEvaluateOnNewDocument`: those leave marks that Cloudflare's
  JavaScript fingerprinting finds.
- The User-Agent is never overridden; it is read from the browser (`Browser.getVersion`), so the two match.
- Every request the challenge never needs is aborted as soon as the browser starts it (`Fetch.failRequest`,
  `BlockedByClient`), so the challenge's own requests do not queue behind images, video, audio and fonts. Set
  `BLOCK_RESOURCE_TYPES` to change the kinds, `BLOCK_RESOURCE_TYPES=` to keep everything.
- The Turnstile checkbox is clicked at operating-system level with `xdotool` under Xvfb, at the place found
  through `DOM.getBoxModel` (and through the OS window offset from `Browser.getWindowBounds`). A CDP click is
  the fallback, with a human-looking path of mouse moves.

## Requests it aborts

The challenge only needs its document, its xhr/fetch and its scripts, and it runs behind the same connection as
everything else. So images, video/audio and fonts are aborted the moment the browser starts them, and after
`PAGE_SECONDS` (15) everything outside `KEEP_RESOURCE_TYPES` is aborted too — stylesheets, websockets, pings, the
rest. `PAGE_SECONDS=0` cuts at once, a large value (`3600`) never cuts.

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
`xdotool` and the CJK fonts. The profile is kept in `/data/profile`, so a passed challenge survives a
restart.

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
| `BLOCK_RESOURCE_TYPES` | `Image,Media,Font` | kinds of request aborted the moment the browser starts them |
| `PAGE_SECONDS` | `15` | how long the page may load everything before the cut (see below) |
| `KEEP_RESOURCE_TYPES` | `Document,XHR,Fetch,Script` | after `PAGE_SECONDS` only these are let through |
| `MAX_WAIT_SECONDS` | `60` | how long one challenge may take before it fails with 502 (a cold one took 38-51 s on contabo) |
| `COOLDOWN_SECONDS` | `60` | a site that just failed is answered at once for this long (the browser is one) |
| `DEBUG_SHOT` | empty | a path prefix: save a screenshot when it clicks, and when it gives up |
| `RESET_AFTER` | `2` | a site that fails this many times in a row throws the profile away (see below) |
| `BLOCK_RESOURCE_TYPES` | `Image,Media,Font` | request kinds aborted at once (empty: abort nothing) |

## A profile that stops passing

A profile that has failed a site twice in a row holds something that keeps that site from passing: measured on
2026-12-10, hentaiomg stopped passing for 85 s at a time while the page stayed on "Just a moment...", and the same
site passed in 52 s once the profile was thrown away. So `RESET_AFTER` (default 2) consecutive failures of one
site rebuild the profile: the browser is closed, `PROFILE` is deleted, the kept answers are dropped, and the next
request starts a browser with an empty profile. `POST /reset` does the same on demand. While the profile is being
rebuilt, requests wait (a rebuild takes milliseconds plus the browser start).

## Limits

- One challenge at a time (a queue), because there is one browser.
- Some sites keep checking the browser's TLS fingerprint, so the cookie is no good to a plain client even
  though the browser got it (a `403` with "Just a moment..."). Those sites need the browser itself, not a
  cookie.
- The profile grows; `docker volume rm solver-profile` resets it.
