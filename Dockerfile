FROM node:22-bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl procps tini tzdata xvfb xauth fonts-noto-cjk fonts-noto-color-emoji fonts-liberation \
 && if [ "$(dpkg --print-architecture)" = amd64 ]; then \
      curl -fsSL -o /tmp/chrome.deb https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb \
      && apt-get install -y --no-install-recommends /tmp/chrome.deb && rm /tmp/chrome.deb; \
    else \
      apt-get install -y --no-install-recommends chromium; \
    fi \
 && ln -s "$(command -v google-chrome-stable || command -v chromium)" /usr/local/bin/chrome \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /data && chown node:node /data

RUN apt-get update \
 && apt-get install -y --no-install-recommends xdotool \
 && rm -rf /var/lib/apt/lists/*

ENV TZ=Asia/Tokyo \
    HEADLESS=0 \
    LANG=C.UTF-8 \
    CHROME=/usr/local/bin/chrome \
    CHROME_ARGS=--no-sandbox \
    HOST=0.0.0.0 \
    PORT=8140 \
    PROFILE=/data/profile

WORKDIR /app
# playwright-core drives the browser; it never downloads one (CHROME is the image's own)
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund && rm -rf /root/.npm
COPY server.mjs .
USER node
VOLUME /data
EXPOSE 8140

ENTRYPOINT ["tini", "--"]
CMD ["xvfb-run", "-a", "-s", "-screen 0 1920x1080x24", "node", "server.mjs"]
