#!/usr/bin/env python3
"""A small forward proxy for the Cloudflare solver on contabo: Chrome goes out through this machine, so the
cf_clearance it gets is tied to this address, and every later request has to come from here too.

Handles plain HTTP forwarding (GET http://host/...) and CONNECT tunnels (https). Listens on every interface;
contabo reaches it at http://100.67.47.91:8899 over Tailscale.

    nohup python3 mac-proxy.py >> mac-proxy.log 2>&1 &
"""
import socket
import socketserver
import threading
from urllib.parse import urlsplit

PORT = 8899


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline().decode("latin-1").strip()
        if not line:
            return
        method, target, _ = line.split(" ", 2)
        if method == "CONNECT":
            self.tunnel(target)
        else:
            self.forward(target)

    def read_headers(self):
        headers = []
        while True:
            line = self.rfile.readline().decode("latin-1").rstrip("\r\n")
            if not line:
                break
            headers.append(line)
        return headers

    def tunnel(self, target):
        host, _, port = target.rpartition(":")
        try:
            upstream = socket.create_connection((host, int(port)), timeout=30)
        except OSError as e:
            self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            self.wfile.write(str(e).encode())
            return
        self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        self.wfile.flush()

        def pipe(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        threading.Thread(target=pipe, args=(self.connection, upstream), daemon=True).start()
        pipe(upstream, self.connection)

    def forward(self, target):
        parts = urlsplit(target)
        host = parts.hostname
        port = parts.port or 80
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        headers = self.read_headers()
        # drop the proxy-only and hop-by-hop headers, keep Host as the origin's
        kept = [h for h in headers if not h.lower().startswith(("proxy-", "connection:"))]
        try:
            upstream = socket.create_connection((host, port), timeout=30)
        except OSError as e:
            self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            self.wfile.write(str(e).encode())
            return
        upstream.sendall((f"GET {path} HTTP/1.1\r\n" + "\r\n".join(kept) + "\r\n\r\n").encode("latin-1"))

        def pipe(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass

        threading.Thread(target=pipe, args=(upstream, self.wfile), daemon=True).start()


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    with Server(("0.0.0.0", PORT), Handler) as server:
        print(f"forward proxy on :{PORT}")
        server.serve_forever()
