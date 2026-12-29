#!/usr/bin/env python3
"""Briefgeheim — matrix-server + blinde bussen (poort 8472).

Protocol:
  GET /matrix          -> matrix.bin (publiek, ondertekend)
  GET /pubkey/<id>     -> hex-pubkey van bus-eigenaar (sleutelpublicatie)
  POST /bus/<id>       -> plaats versleutelde payload (ciphertext)
  GET /bus/<id>        -> haal payload op (afgeleverd = weg)

Geen IP-logging, geen accounts, payload wordt niet gelezen.
"""
import json, os, socket, threading, time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

BASE = Path(__file__).parent
MATRIX_FILE = BASE / "matrix.bin"
KEY_FILE = BASE / "server_ed25519.key"
BUS_DIR = BASE / "bussen"
PUB_DIR = BASE / "pubkeys"
PORT = 8472
BUS_TTL = 24 * 3600

BUS_DIR.mkdir(exist_ok=True)
PUB_DIR.mkdir(exist_ok=True)

VALID = set("abcdefghijklmnopqrstuvwxyz0123456789")

def load_or_make_keys():
    if KEY_FILE.exists():
        return Ed25519PrivateKey.from_private_bytes(KEY_FILE.read_bytes())
    k = Ed25519PrivateKey.generate()
    KEY_FILE.write_bytes(k.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption()))
    os.chmod(KEY_FILE, 0o600)
    return k

def build_matrix():
    key = load_or_make_keys()
    pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    doc = {
        "magic": "BRFGMX1", "version": 1, "name": "Briefgeheim",
        "curve": "X25519 + ChaCha20-Poly1305 (ratchet-achtig)",
        "server_pubkey_hex": pub.hex(),
        "description": "Vind peers zonder elkaar te kennen. "
                       "Bussen zijn blinde opslagtanks: geen metadata.",
        "doc_url": "https://hodc.nl/encode_decode.html",
    }
    body = json.dumps(doc, indent=2).encode()
    sig = key.sign(body)
    blob = json.dumps({"body": body.decode(), "sig_hex": sig.hex()},
                      indent=2).encode()
    MATRIX_FILE.write_bytes(blob)
    return blob

def valid_id(i):
    return bool(i) and len(i) <= 32 and all(c in VALID for c in i)

def handle(conn):
    try:
        conn.settimeout(10)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 65536:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        if not data:
            return
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode(errors="replace").split("\r\n")
        request = lines[0] if lines else ""
        method, _, target = request.partition(" ")
        target = target.split(" ")[0]  # alleen het pad, geen HTTP-version
        headers = {}
        for l in lines[1:]:
            k, _, v = l.partition(":")
            headers[k.strip().lower()] = v.strip()
        clen = int(headers.get("content-length", "0"))

        if method == "GET" and target == "/matrix":
            body = MATRIX_FILE.read_bytes() if MATRIX_FILE.exists() else build_matrix()
            conn.sendall(b"HTTP/1.1 200 OK\r\n"
                         b"Content-Type: application/json\r\n"
                         b"Cache-Control: public, max-age=300\r\n"
                         b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
        elif method == "GET" and target.startswith("/pubkey/"):
            bid = target[8:]
            if valid_id(bid):
                p = PUB_DIR / bid
                if p.exists():
                    body = p.read_bytes()
                    conn.sendall(b"HTTP/1.1 200 OK\r\n"
                                 b"Content-Type: text/plain\r\n"
                                 b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
                else:
                    conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            else:
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        elif method == "POST" and target.startswith("/pubkey/"):
            bid = target[8:]
            body = rest
            while len(body) < clen:
                body += conn.recv(4096)
            body = body[:clen]
            if valid_id(bid):
                (PUB_DIR / bid).write_bytes(body)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            else:
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        elif method == "POST" and target.startswith("/bus/"):
            bid = target[5:]
            body = rest
            while len(body) < clen:
                body += conn.recv(4096)
            body = body[:clen]
            if valid_id(bid):
                bdir = BUS_DIR / bid
                bdir.mkdir(exist_ok=True)
                slot = bdir / f"{time.time_ns():019d}"
                slot.write_bytes(body)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            else:
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        elif method == "GET" and target.startswith("/bus/"):
            bid = target[5:]
            if valid_id(bid):
                bdir = BUS_DIR / bid
                files = sorted(bdir.glob("*")) if bdir.is_dir() else []
                if files:
                    p = files[0]  # oudste eerst — FIFO-wachtrij
                    body = p.read_bytes()
                    p.unlink()
                    conn.sendall(b"HTTP/1.1 200 OK\r\n"
                                 b"Content-Type: application/octet-stream\r\n"
                                 b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
                else:
                    conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            else:
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        else:
            conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass

def janitor():
    while True:
        time.sleep(3600)
        now = time.time()
        for d in (BUS_DIR, PUB_DIR):
            for f in d.iterdir():
                try:
                    if f.is_dir():
                        for sub in f.iterdir():
                            if now - sub.stat().st_mtime > BUS_TTL:
                                sub.unlink()
                        if not any(f.iterdir()):
                            f.rmdir()
                    elif now - f.stat().st_mtime > BUS_TTL:
                        f.unlink()
                except Exception:
                    pass

def main():
    if not MATRIX_FILE.exists():
        build_matrix()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT))
    s.listen(16)
    print(f"briefgeheim-server luistert op :{PORT}", flush=True)
    threading.Thread(target=janitor, daemon=True).start()
    while True:
        conn, _ = s.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()

if __name__ == "__main__":
    main()
