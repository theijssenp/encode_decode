#!/usr/bin/env python3
"""Briefgeheim — CLI client.

Gebruik:
  client.py new                    -> nieuwe bus + X25519-keypair
  client.py publish                -> eigen pubkey publiceren (GET/POST /pubkey/)
  client.py send <peer-bus> <msg>  -> peer's bus-id ophalen, sleutel uittewisselen,
                                       bericht versleuteld plaatsen
  client.py recv <own-bus>         -> bericht uit eigen bus halen + decrypten

Versleuteling: X25519 (ECDH) + ChaCha20-Poly1305 met counter-based
nonce-afleiding (ratchet-achtig). De server ziet alleen ciphertext.
"""
import base64, json, os, secrets, sys, urllib.request, urllib.error
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

BASE = Path(__file__).parent
SERVER = os.environ.get("BRIEFGEHEIM_SERVER", "http://127.0.0.1:8472")
STORE = BASE / "cli_state.json"

def load_state():
    return json.loads(STORE.read_text()) if STORE.exists() else {}

def save_state(s):
    STORE.write_text(json.dumps(s, indent=2))
    os.chmod(STORE, 0o600)

def http(method, path, body=None):
    req = urllib.request.Request(SERVER + path, data=body, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

def new_bus():
    s = load_state()
    bid = secrets.token_hex(8)
    priv = X25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    s[bid] = {"priv_hex": priv.private_bytes(
                 serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                 serialization.NoEncryption()).hex(),
              "pub_hex": pub.hex(), "counter": 0}
    save_state(s)
    print("Nieuwe bus:", bid)
    print("Pubkey:", pub.hex())
    print("Publiceer met: client.py publish")
    return bid

def publish():
    s = load_state()
    for bid, st in s.items():
        http("POST", "/pubkey/" + bid, body=bytes.fromhex(st["pub_hex"]))
        print("Gepubliceerd:", bid)

def derive_key(shared, counter):
    return HKDF(algorithm=hashes.SHA256(), length=32,
                salt=shared + counter.to_bytes(8, "big"),
                info=b"briefgeheim-v1").derive(shared)

def derive_nonce(shared, counter):
    """Nonce deterministisch afleiden uit (shared, counter) — beide kanten
    kunnen die onafhankelijk berekenen; random nonces zijn onbruikbaar
    omdat de ontvanger ze niet kent."""
    return HKDF(algorithm=hashes.SHA256(), length=12,
                salt=shared + counter.to_bytes(8, "big"),
                info=b"briefgeheim-nonce-v1").derive(shared)

def send(peer_bid, message):
    s = load_state()
    if not s:
        print("Geen bus — doe eerst: client.py new"); sys.exit(1)
    my_bid = list(s.keys())[0]
    my_priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(s[my_bid]["priv_hex"]))
    # peer-pubkey ophalen uit diens gepubliceerde bus
    st, peer_pub = http("GET", "/pubkey/" + peer_bid)
    if st != 200:
        print("Geen pubkey voor bus", peer_bid); sys.exit(1)
    peer_key = X25519PublicKey.from_public_bytes(peer_pub)
    shared = my_priv.exchange(peer_key)
    counter = s[my_bid]["counter"] + 1
    s[my_bid]["counter"] = counter
    save_state(s)
    key = derive_key(shared, counter)
    aead = ChaCha20Poly1305(key)
    nonce = derive_nonce(shared, counter)
    ct = aead.encrypt(nonce, message.encode(), None)
    payload = json.dumps({"v": 1, "from": my_bid, "ctr": counter,
                          "ct": base64.b64encode(ct).decode()}).encode()
    st, _ = http("POST", "/bus/" + peer_bid, body=payload)
    print("Verstuurd naar bus", peer_bid, "(counter", str(counter) + ")" if st == 200 else "FOUT " + str(st))

def recv(own_bid):
    s = load_state()
    if own_bid not in s:
        print("Geen bus", own_bid); sys.exit(1)
    st, blob = http("GET", "/bus/" + own_bid)
    if st != 200:
        print("Bus", own_bid, "is leeg"); return
    d = json.loads(blob)
    my_priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(s[own_bid]["priv_hex"]))
    # peer-pubkey: uit zijn payload (from-veld) — we vragen zijn pubkey op
    peer_bid = d.get("from")
    st, peer_pub = http("GET", "/pubkey/" + peer_bid)
    if st != 200:
        print("Kan peer-pubkey niet ophalen"); return
    shared = my_priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
    # counter reist mee in het payload — geen gokwerk, ook bij berichten
    # die in willekeurige volgorde binnenkomen
    ctr = int(d.get("ctr", s[own_bid].get("recv_counter", 1)))
    key = derive_key(shared, ctr)
    nonce = derive_nonce(shared, ctr)
    aead = ChaCha20Poly1305(key)
    msg = aead.decrypt(nonce, base64.b64decode(d["ct"]), None).decode()
    s[own_bid]["recv_counter"] = max(s[own_bid].get("recv_counter", 1), ctr + 1)
    save_state(s)
    print("Ontvangen van", peer_bid + ":", msg)

def matrix():
    st, blob = http("GET", "/matrix")
    print(blob.decode() if st == 200 else "Matrix niet bereikbaar: " + str(st))

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "matrix"
    if cmd == "new":
        new_bus()
    elif cmd == "publish":
        publish()
    elif cmd == "send" and len(sys.argv) >= 4:
        send(sys.argv[2], sys.argv[3])
    elif cmd == "recv" and len(sys.argv) >= 3:
        recv(sys.argv[2])
    elif cmd == "matrix":
        matrix()
    else:
        print(__doc__)
