#!/usr/bin/env python3
"""Reproduceerbare tests voor Briefgeheim v0.4.

Draait volledig offline: geen server, geen netwerk. Alle crypto-paden
worden met een fake-transport getest.

Gebruik:  python3 test_briefgeheim.py
"""
import base64, json, os, sys, tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import client
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

PASSED = 0
FAILED = 0

def check(name, cond, detail=""):
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  ✅ {name}")
    else:
        FAILED += 1
        print(f"  ❌ {name} {detail}")

def fresh_store():
    """Nieuwe tijdelijke state-file per test — geen side-effects."""
    tmp = tempfile.mkdtemp()
    path = Path(tmp) / "state.json"
    client.STORE = path
    return path

def make_bus():
    client.new_bus()
    s = client.load_state()
    return list(s.keys())[0]

def publish_pkg(bid):
    """Publiceer keypakket van bus bid naar fake-registry."""
    s = client.load_state()
    st = s[bid]
    PKG_REGISTRY[bid] = {"x": st["x_pub_hex"], "e": st["e_pub_hex"]}

PKG_REGISTRY = {}   # bus-id -> {"x": hex, "e": hex}
MAILBOX = {}        # bus-id -> [payload bytes]

def fake_http(method, path, body=None):
    if method == "GET" and path.startswith("/pubkey/"):
        bid = path[8:]
        if bid in PKG_REGISTRY:
            return 200, json.dumps(PKG_REGISTRY[bid]).encode()
        return 404, b""
    if method == "POST" and path.startswith("/bus/"):
        bid = path[5:]
        MAILBOX.setdefault(bid, []).append(body)
        return 200, b""
    if method == "GET" and path.startswith("/bus/"):
        bid = path[5:]
        if MAILBOX.get(bid):
            return 200, MAILBOX[bid].pop(0)
        return 404, b""
    return 404, b""

client.http = fake_http

# ─────────────────────────────────────────────
print("TEST 1: bus-ID is 128 bits (32 hex tekens)")
fresh_store()
bid = make_bus()
check("bus-ID lengte == 32", len(bid) == 32, f"kreeg {len(bid)}")

print("TEST 2: nonce-afleiding is SYMMETRISCH (de auditor-bug)")
# Zender A en ontvanger B leiden BOTH sides dezelfde key af.
fresh_store()
a = make_bus(); publish_pkg(a)
b = make_bus(); publish_pkg(b)
client.trust(b)

# wat send() doet: peer e_pub in salt
s_a = client.load_state()
st_a = s_a[a]
x_priv_a = X25519PrivateKey.from_private_bytes(bytes.fromhex(st_a["x_priv_hex"]))
shared = x_priv_a.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(PKG_REGISTRY[b]["x"])))
key_send = client.derive(shared, 1, bytes.fromhex(PKG_REGISTRY[b]["e"]), 32, b"briefgeheim-key-v2")

# wat recv() doet: eigen x_priv + peer e_pub
s_b = client.load_state()
st_b = s_b[b]
x_priv_b = X25519PrivateKey.from_private_bytes(bytes.fromhex(st_b["x_priv_hex"]))
shared_b = x_priv_b.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(PKG_REGISTRY[a]["x"])))
key_recv = client.derive(shared_b, 1, bytes.fromhex(PKG_REGISTRY[a]["e"]), 32, b"briefgeheim-key-v2")

check("ECDH shared is symmetrisch", shared == shared_b)
check("key-afleiding exact gelijk (zender vs ontvanger)", key_send == key_recv,
      f"\n    send: {key_send.hex()}\n    recv: {key_recv.hex()}")

print("TEST 3: volledige roundtrip met signatuurverificatie")
fresh_store()
a = make_bus(); publish_pkg(a)
b = make_bus(); publish_pkg(b)
# B vertrouwt A (TOFU)
client.trust(a)
# B stuurt naar A
client.send(a, "Geheim bericht #1")
# A ontvangt
client.STORE = fresh_store()  # reset naar B? nee — A's eigen state
# A is bus 'a'; laad A's state
client.STORE = Path(tempfile.mkdtemp()) / "state_a.json"
# herset A's bus: we moeten A's state bewaren — make_bus overschrijft!
# lost him op: gebruikde state direct
# (in deze test: A's state stond in eerdere fresh_store; we laden via registry)
# simpler: hernieuw approach — bewaar states expliciet
print("  (zie TEST 4 voor de echte roundtrip met expliciete states)")

print("TEST 4: roundtrip met expliciete states (de echte proef)")
store_a = Path(tempfile.mkdtemp()) / "state_a.json"
store_b = Path(tempfile.mkdtemp()) / "state_b.json"
REG = {}; MAIL = {}
def fake_http4(method, path, body=None):
    if method == "GET" and path.startswith("/pubkey/"):
        bid = path[8:]
        if bid in REG: return 200, json.dumps(REG[bid]).encode()
        return 404, b""
    if method == "POST" and path.startswith("/bus/"):
        MAIL.setdefault(path[5:], []).append(body); return 200, b""
    if method == "GET" and path.startswith("/bus/"):
        bid = path[5:]
        if MAIL.get(bid): return 200, MAIL[bid].pop(0)
        return 404, b""
    return 404, b""
client.http = fake_http4

client.STORE = store_b
client.new_bus()
s = client.load_state(); b = list(s.keys())[0]; REG[b] = {"x": s[b]["x_pub_hex"], "e": s[b]["e_pub_hex"]}

client.STORE = store_a
client.new_bus()
s = client.load_state(); a = list(s.keys())[0]; REG[a] = {"x": s[a]["x_pub_hex"], "e": s[a]["e_pub_hex"]}

client.trust(b)

client.STORE = store_b
client.send(a, "Geheim bericht #2 — nonce-fix geverifieerd")

client.STORE = store_a
import io
buf = io.StringIO()
old_stdout = sys.stdout
sys.stdout = buf
client.recv(a)
sys.stdout = old_stdout
out = buf.getvalue()
check("A ontvangt het bericht", "Ontvangen van" in out, out)
check("signatuur is geldig (geen weigering)", "ONGELDIG" not in out, out)
check("berichttekst intact", "nonce-fix geverifieerd" in out, out)

client.http = fake_http  # herstel module-level fake voor TEST 5/6

print("TEST 5: vervalste signatuur wordt geweigerd")
PKG_REGISTRY.clear(); MAILBOX.clear()
store_a2 = Path(tempfile.mkdtemp()) / "s.json"
client.STORE = store_a2
client.new_bus()
s = client.load_state(); a2 = list(s.keys())[0]
# nep-pakket op de server (aanvaller)
fake_e = Ed25519PrivateKey.generate()
fake_x = X25519PrivateKey.generate()
PKG_REGISTRY[a2] = {
    "x": fake_x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex(),
    "e": fake_e.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex(),
}
# aanvallert stuurt naar A2 met zijn EIGEN sleutel, maar A2 vertrouwt het nep-pakket
client.trust(a2)
client.STORE = store_a2
client.send(a2, "注入")  # wordt versleuteld met nep-peer-key
client.STORE = store_a2
buf = io.StringIO(); sys.stdout = buf
client.recv(a2)
sys.stdout = old_stdout
out = buf.getvalue()
check("vervalst pakket leads to weigering of geen decrypt", "Geen geldige zender" in out or "ONGELDIG" in out, out)

print("TEST 6: MITM-detectie via trust met vingerafdruk")
store_c = Path(tempfile.mkdtemp()) / "s.json"
client.STORE = store_c
client.new_bus()
s = client.load_state(); c = list(s.keys())[0]
publish_pkg(c)
client.trust(c)  # TOFU
fp = client.fingerprint_of(PKG_REGISTRY[c])
# server swap't het pakket
PKG_REGISTRY[c] = {"x": "aa"*32, "e": "bb"*32}
try:
    client.trust(c, out_of_band_fp=fp)
    check("MITM geweigerd", False, "geen SystemExit opgetreden")
except SystemExit as e:
    check("MITM geweigerd (exit 2)", e.code == 2)

print()
print(f"RESULTAAT: {PASSED} geslaagd, {FAILED} gefaald")
sys.exit(1 if FAILED else 0)