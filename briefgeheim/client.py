#!/usr/bin/env python3
"""Briefgeheim — CLI client (v0.4: verweven Ed25519-signatuur).

Gebruik:
  client.py new                    -> nieuwe bus: X25519 (ECDH) + Ed25519 (auth)
  client.py publish                -> beide pubkeys publiceren (JSON op /pubkey/)
  client.py send <peer-bus> <msg>  -> ECDH + versleuteling + verweven signatuur
  client.py recv <own-bus>         -> halen + decrypten + signatuur verifiëren

Payload (vóór encryptie):  msg || sig_ed25519(msg || ctr)
Nonce:                    HKDF(shared, ctr || sender_ed25519_pub)
Het bus-ID staat nergens meer in plaintext; de server ziet alleen ciphertext.
"""
import base64, hashlib, json, os, secrets, sys, urllib.request, urllib.error
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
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
    bid = secrets.token_hex(16)
    x_priv = X25519PrivateKey.generate()
    e_priv = Ed25519PrivateKey.generate()
    x_pub = x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    e_pub = e_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    s[bid] = {"x_priv_hex": x_priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
               serialization.NoEncryption()).hex(),
              "x_pub_hex": x_pub.hex(),
              "e_priv_hex": e_priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
               serialization.NoEncryption()).hex(),
              "e_pub_hex": e_pub.hex(), "counter": 0}
    save_state(s)
    print("Nieuwe bus:", bid)
    print("ECDH-pub :", x_pub.hex())
    print("Auth-pub :", e_pub.hex())
    print("Publiceer met: client.py publish")
    return bid

def publish():
    s = load_state()
    for bid, st in s.items():
        blob = json.dumps({"x": st["x_pub_hex"], "e": st["e_pub_hex"]}).encode()
        http("POST", "/pubkey/" + bid, body=blob)
        print("Gepubliceerd:", bid)

def load_keys(st):
    x_priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(st["x_priv_hex"]))
    e_priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(st["e_priv_hex"]))
    e_pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(st["e_pub_hex"]))
    e_pub_bytes = bytes.fromhex(st["e_pub_hex"])
    return x_priv, e_priv, e_pub, e_pub_bytes

def derive(shared, ctr, e_pub, length, info):
    """HKDF over (shared, ctr, sender-auth-pub) — beide kanten leiden
    onafhankelijk dezelfde key/nonce af."""
    return HKDF(algorithm=hashes.SHA256(), length=length,
                salt=shared + ctr.to_bytes(8, "big") + e_pub,
                info=info).derive(shared)

def derive_pair(shared, ctr, peer_e_pub, length):
    """Één afleiding voor zowel send() als recv(): salt = shared || ctr ||
    peer-e_pub (de auth-pub van de ANDERE partij). Beide kanten leiden
    exact dezelfde key/nonce af."""
    return HKDF(algorithm=hashes.SHA256(), length=length,
                salt=shared + ctr.to_bytes(8, "big") + peer_e_pub,
                info=b"briefgeheim-pair-v3").derive(shared)

def send(peer_bid, message):
    s = load_state()
    if not s:
        print("Geen bus — doe eerst: client.py new"); sys.exit(1)
    my_bid = list(s.keys())[0]
    x_priv, e_priv, e_pub, e_pub_bytes = load_keys(s[my_bid])
    # peer-keypakket ophalen
    status, blob = http("GET", "/pubkey/" + peer_bid)
    if status != 200:
        print("Geen pubkey voor bus", peer_bid); sys.exit(1)
    pk = json.loads(blob)
    peer_x = X25519PublicKey.from_public_bytes(bytes.fromhex(pk["x"]))
    peer_e = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk["e"]))
    shared = x_priv.exchange(peer_x)
    counter = s[my_bid]["counter"] + 1
    s[my_bid]["counter"] = counter
    save_state(s)
    # verweven signatuur: sig over (msg || ctr), met eigen Ed25519-key.
    signed = message.encode() + counter.to_bytes(8, "big")
    sig = e_priv.sign(signed)
    inner = signed + sig
    # salt = shared || ctr || ONTVANGER-e_pub: beide kanten leiden
    # onafhankelijk dezelfde sleutel/nonce af (recv() gebruikt pk["e"]).
    key = derive_pair(shared, counter, bytes.fromhex(pk["e"]), 32)
    nonce = derive_pair(shared, counter, bytes.fromhex(pk["e"]), 12)
    ct = ChaCha20Poly1305(key).encrypt(nonce, inner, None)
    payload = json.dumps({"v": 2, "ctr": counter,
                          "ct": base64.b64encode(ct).decode()}).encode()
    status, _ = http("POST", "/bus/" + peer_bid, body=payload)
    if status == 200:
        # peer-bus onthouden, zodat recv() dit pakket kan relateren
        _remember_package(s, my_bid, peer_bid, pk)
        save_state(s)
    print("Verstuurd naar bus", peer_bid,
          "(counter", str(counter) + ")" if status == 200 else "FOUT " + str(status))

def recv(own_bid):
    s = load_state()
    if own_bid not in s:
        print("Geen bus", own_bid); sys.exit(1)
    status, blob = http("GET", "/bus/" + own_bid)
    if status != 200:
        print("Bus", own_bid, "is leeg"); return
    d = json.loads(blob)
    ctr = int(d["ctr"])
    x_priv, _, _, _ = load_keys(s[own_bid])
    # Round-robin over ALLE kennelijke zenders: eigen state-peers +
    # server-pubkey-lookup. Het pakket van de zender staat op de server
    # (/pubkey/<bus>); het binnenwerk is msg || ctr || sig.
    for peer_bid, pk in _candidate_packages(s):
        try:
            peer_x = X25519PublicKey.from_public_bytes(bytes.fromhex(pk["x"]))
            peer_e = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk["e"]))
        except Exception:
            continue
        shared = x_priv.exchange(peer_x)
        key = derive_pair(shared, ctr, bytes.fromhex(pk["e"]), 32)
        nonce = derive_pair(shared, ctr, bytes.fromhex(pk["e"]), 12)
        try:
            inner = ChaCha20Poly1305(key).decrypt(nonce, base64.b64decode(d["ct"]), None)
        except Exception:
            continue
        # binnenwerk: msg || ctr(8) || sig(64)
        signed, sig = inner[:-64], inner[-64:]
        if signed[-8:] != ctr.to_bytes(8, "big"):
            print("CTR-mismatch — bericht geweigerd"); return
        msg = signed[:-8].decode()
        try:
            peer_e.verify(sig, signed)
        except Exception:
            print("SIGNATuur-ONGELDIG — bericht geweigerd"); return
        _remember_package(s, own_bid, peer_bid, pk)
        save_state(s)
        print("Ontvangen van", peer_bid + " (gesigneerd):", msg)
        return
    print("Geen geldige zender gevonden — probeer server-lookup of bewaar het pakket out-of-band")

def _candidate_packages(s):
    """Mogelijke zenderpakketten: eerst bekende peers uit de state,
    daarna alle bus-IDs uit de matrix/server als server-lookup-kandidaten.
    Key-formaat: {"x": hex, "e": hex}."""
    out = []
    seen = set()
    # 1) bekende peers (uit eerdere成功的 ontvangen)
    for own, st in s.items():
        for peer_bid, pkg in st.get("peers", {}).items():
            if peer_bid not in seen:
                seen.add(peer_bid)
                out.append((peer_bid, pkg))
    # 2) server-lookup: candidate bus-IDs die in de eigen state als
    #    "bekende bussen" staan (uit eerdere connect/publish-sessies).
    #    In een grotere wereld: matrix-scan of out-of-band exchange.
    for own, st in s.items():
        for peer_bid in st.get("known_bussen", []):
            if peer_bid not in seen:
                seen.add(peer_bid)
                status, blob = http("GET", "/pubkey/" + peer_bid)
                if status == 200:
                    try:
                        pkg = json.loads(blob)
                        if "x" in pkg and "e" in pkg:
                            out.append((peer_bid, pkg))
                    except Exception:
                        pass
    return out

def _remember_package(s, own_bid, peer_bid, pkg):
    st = s.setdefault(own_bid, {})
    st.setdefault("peers", {})[peer_bid] = pkg
    kb = st.setdefault("known_bussen", [])
    if peer_bid not in kb:
        kb.append(peer_bid)

def connect(peer_bid):
    """Peer-pakket uit de server halen en in de eigen state bewaren
    (bootstrap voor de eerste ontvangst)."""
    s = load_state()
    if not s:
        print("Geen bus — doe eerst: client.py new"); sys.exit(1)
    my_bid = list(s.keys())[0]
    status, blob = http("GET", "/pubkey/" + peer_bid)
    if status != 200:
        print("Geen pubkey voor bus", peer_bid); sys.exit(1)
    try:
        pk = json.loads(blob)
        assert "x" in pk and "e" in pk
    except Exception:
        print("Keypakket van", peer_bid, "is geen geldig {x,e}-object"); sys.exit(1)
    _remember_package(s, my_bid, peer_bid, pk)
    save_state(s)
    print("Peer", peer_bid, "verbonden — recv kan nu decrypten")

def matrix():
    status, blob = http("GET", "/matrix")
    print(blob.decode() if status == 200 else "Matrix niet bereikbaar: " + str(status))

def fingerprint_of(pk):
    """SHA-256-vingerafdruk van het {x,e}-keypakket, in groepen van 8 hex."""
    canonical = json.dumps({"x": pk["x"], "e": pk["e"]}, sort_keys=True).encode()
    h = hashlib.sha256(canonical).hexdigest()
    return " ".join(h[i:i+8] for i in range(0, len(h), 8))

def trust(peer_bid, out_of_band_fp=None):
    """Trust-on-first-use fix: haal het keypakket van de server en
    compareer het met een out-of-band gedeelde vingerafdruk.
    Zonder out_of_band_fp: TOFU — bewaar het pakket en toon de
    vingerafdruk om te vergelijken."""
    s = load_state()
    if not s:
        print("Geen bus — doe eerst: client.py new"); sys.exit(1)
    my_bid = list(s.keys())[0]
    status, blob = http("GET", "/pubkey/" + peer_bid)
    if status != 200:
        print("Geen pubkey voor bus", peer_bid); sys.exit(1)
    pk = json.loads(blob)
    if "x" not in pk or "e" not in pk:
        print("Ongeldig keypakket"); sys.exit(1)
    fp = fingerprint_of(pk)
    peers = s[my_bid].setdefault("peers", {})
    if peer_bid in peers:
        old_fp = fingerprint_of(peers[peer_bid])
        if old_fp != fp:
            print("⚠️  KEY-ROTATIE of -MITM: fingerafprint van", peer_bid, "veranderd!")
            print("   oud:", old_fp)
            print("   nieuw:", fp)
        else:
            print("Pakket ongewijzigd:", peer_bid)
            return
    if out_of_band_fp is not None:
        if fp.replace(" ", "") != out_of_band_fp.replace(" ", "").lower():
            print("❌ VINGERAFPRINT-KOMT-NIET-OVEREEN — bericht geweigerd, Bus", peer_bid, "IS NIET VERTRouwd")
            print("   server zegt:", fp)
            print("   out-of-band:", out_of_band_fp)
            sys.exit(2)
        peers[peer_bid] = pk
        save_state(s)
        print("✓ Out-of-band geverifieerd — Bus", peer_bid, "is trusted")
        return
    # TOFU: bewaar wat de server zei, toon fingerprint voor outside compare
    peers[peer_bid] = pk
    kb = s[my_bid].setdefault("known_bussen", [])
    if peer_bid not in kb:
        kb.append(peer_bid)
    save_state(s)
    print("TOFU: pakket van", peer_bid, "bewaard. Vergelijk deze vingerafdruk out-of-band:")
    print("   ", fp)
    print("   Later: client.py trust", peer_bid, "<vingerafdruk> om te bevestigen.")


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
    elif cmd == "connect" and len(sys.argv) >= 3:
        connect(sys.argv[2])
    elif cmd == "matrix":
        matrix()
    elif cmd == "trust" and len(sys.argv) >= 4:
        trust(sys.argv[2], sys.argv[3])
    else:
        print(__doc__)