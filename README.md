# cloudflare-solver

A small server with a real Chrome behind it: it opens a site, waits until the Cloudflare challenge
(including Under Attack Mode and Turnstile) is over, and answers the cookie, the User-Agent and the proxy
that got through. A plain HTTP client can then read the site with them.

```text
GET /?url=https://example.com        ->  {"cookie":"cf_clearance=...; ...","user_agent":"Mozilla/5.0 ...","proxy":null}
GET /?url=https://example.com&fresh=1  the same, without the kept answer
GET /health                          ->  {"ok":true}
```

The cookie is tied to the address and the User-Agent it was made with, so the answer carries both (and the
proxy, if the browser was behind one). Keep it: the server answers a kept site without opening a tab again
for `KEEP_SECONDS`.

## How it gets through

- No `Runtime.evaluate` and no `Page.addScriptToEvaluateOnNewDocument`: those leave marks that Cloudflare's
  JavaScript fingerprinting finds.
- The User-Agent is never overridden; it is read from the browser (`Browser.getVersion`), so the two match.
- The Turnstile checkbox is clicked at operating-system level with `xdotool` under Xvfb, at the place found
  through `DOM.getBoxModel` (and through the OS window offset from `Browser.getWindowBounds`). A CDP click is
  the fallback, with a human-looking path of mouse moves.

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
| `MAX_WAIT_SECONDS` | `80` | how long one challenge may take before it fails with 502 |
| `DEBUG_SHOT` | empty | a path prefix: save a screenshot when it clicks, and when it gives up |

## Limits

- One challenge at a time (a queue), because there is one browser.
- Some sites keep checking the browser's TLS fingerprint, so the cookie is no good to a plain client even
  though the browser got it (a `403` with "Just a moment..."). Those sites need the browser itself, not a
  cookie.
- The profile grows; `docker volume rm solver-profile` resets it.
