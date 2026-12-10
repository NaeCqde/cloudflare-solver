#!/bin/sh
# Keeps the clearances warm: a cold challenge took 38-51 s on contabo, and the search waits for it. Asked every 20 minutes
# (the solver keeps an answer 25 minutes), a search meets a kept answer and never opens a tab.
#
#   /etc/cron.d/cloudflare-solver-warm:
#   */20 * * * * root /w/cloudflare-solver/warm.sh >/dev/null 2>&1
#
# The sites are the ones okazuri-search-api reads behind a challenge (`Support::Cloudflare` in src/sites.rs).
API=${API:-http://127.0.0.1:8140/}

for site in https://niji-gazo.com https://www.hentai.name https://www.hentaipaw.com \
            https://imhentai.xxx https://hentaiomg.com https://nukibooks.com https://www.hentaicore.net; do
  curl -fsS -m 90 "${API}?url=${site}" -o /dev/null || echo "warm: ${site} failed" >&2
done
