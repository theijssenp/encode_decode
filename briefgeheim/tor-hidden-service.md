# Briefgeheim — Tor hidden service opzet

**Datum:** 29 december 2026  
**Status:** WORKING — .onion-adres live, end-to-end geverifieerd  
**Poort:** 8472 (Species 8472)

---

## 1. Waarom Tor?

De server draait achter **Starlink (SpaceX) + CGNAT** — poortforwarding is
onmogelijk. Tor lost dit op:

| Probleem | Tor-oplossing |
|---|---|
| GEEN publiek IP (CGNAT) | Tor maakt verbinding *uitwaarts* — geen poort open |
| IP-lek bij poort-open | .onion-adres is het enige "adres" — geen IP-visible |
| Metadata-tracking | Tor-circuit vermomt afzender + ontvanger |
| Port-scanning (Shodan) | geen poort = geen scan-target |

**Eerlijke afweging:** Tor is trager (sekonden latency per request) dan direct
IP of Cloudflare Tunnel. Voor briefgeheim (niet realtime) is dat prima.

---

## 2. Installatie (reproduducible)

```bash
# Tor Browser downloaden (bevat tor-binary + libs)
mkdir -p ~/tools/tor && cd ~/tools/tor
curl -sL -o tor-browser.tar.xz \
  'https://dist.torproject.org/torbrowser/16.0.4/tor-browser-linux-x86_64-16.0.4.tar.xz'
tar xf tor-browser.tar.xz

# torrc schrijven
mkdir -p ~/tools/tor/hs
cat > ~/tools/tor/hs/torrc << 'TORRC'
SocksPort 127.0.0.1:9050
ControlPort 0
DataDirectory /home/pieter/tools/tor/hs/data
HiddenServiceDir /home/pieter/tools/tor/hs/hidden_service
HiddenServicePort 8472 127.0.0.1:8472
Log notice file /home/pieter/tools/tor/hs/tor.log
TORRC

# Tor starten (achtergrond)
cd ~/tools/tor/tor-browser/Browser/TorBrowser/Tor
LD_LIBRARY_PATH=. nohup ./tor -f ~/tools/tor/hs/torrc > ~/tools/tor/hs/tor-stdout.log 2>&1 &
```

**Versie:** Tor 0.4.9.18 (Tor Browser 16.0.4)

---

## 3. Het .onion-adres

Na ~30-60s bootstrappt Tor en genereert het een hidden service:

```bash
cat ~/tools/tor/hs/hidden_service/hostname
```

**Huidig adres:**
```
pivbnovbdmrkvi37oasgmvs7jey6yit5p3dvimxinuhd3itmn44re4yd.onion
```

Dit adres is **永久** (immutable) — het verandert niet tenzij je de
`hidden_service/`-map verwijdert. Deel dit out-of-band (QR, USB, telefoon).

---

## 4. Verificatie (end-to-end)

```bash
# Matrix opvragen via onion (door SOCKS-proxy)
curl -s --proxy socks5h://127.0.0.1:9050 \
  'http://pivbnovbdmrkvi37oasgmvs7jey6yit5p3dvimxinuhd3itmn44re4yd.onion:8472/matrix'

# Verwacht: HTTP 200 + matrix JSON
```

**Resultaat 29 dec 2026:** HTTP 200 ✓ — end-to-end werkend via Tor.

---

## 5. Client-aanpassing

De bestaande `client.py` werkt ongewijzigd — het spreekt HTTP. Peers
verbinden via het .onion-adres:

```bash
export BRIEFGEHEIM_SERVER='http://pivbnovbdmrkvi37oasgmvs7jey6yit5p3dvimxinuhd3itmn44re4yd.onion:8472'
python3 client.py matrix
python3 client.py new
python3 client.py publish
python3 client.py send <peer-bus> 'bericht'
python3 client.py recv <eigen-bus>
```

**Let op:** peers moeten een Tor-proxy draaien (of Tor Browser) om het
.onion-adres op te lossen. Zonder Tor-proxy is het adres onbereikbaar.

---

## 6. Beveiligingsanalyse

| Laag | Beschermd tegen | Resterend risico |
|---|---|---|
| **Tor-circuit** | IP-tracking, locatielek | Tor-exit-node kan metadata zien (timing) |
| **Hidden service** | Server-IP-visible | .onion-adres is publiek (maar anoniem) |
| **Briefgeheim-crypto** | Inhoud-lek (ECDH + ChaCha20) | Trust-on-first-use (MITM via malicious matrix) |

**Combinatie:** Tor + Briefgeheim = dubbele anonimiteit.
- Tor vermomt *wie* er verbindt (IP-laag)
- Briefgeheim vermomt *wat* er gezegd wordt (content-laag)

---

## 7. Operatie

### Server starten (beide processen)

```bash
# 1. Briefgeheim-server (poort 8472)
cd ~/hodc/encode_decode/briefgeheim/testrun
python3 server.py &

# 2. Tor hidden service
cd ~/tools/tor/tor-browser/Browser/TorBrowser/Tor
LD_LIBRARY_PATH=. nohup ./tor -f ~/tools/tor/hs/torrc > ~/tools/tor/hs/tor-stdout.log 2>&1 &
```

### Monitoring

```bash
# Tor-status
tail -f ~/tools/tor/hs/tor.log

# Onion-adres
cat ~/tools/tor/hs/hidden_service/hostname

# Server-health
curl -s http://127.0.0.1:8472/matrix | head -c 100
```

### Updaten

```bash
# Nieuwe Tor Browser-versie? Unpack new tar.xz, herstart tor-proces.
# Het .onion-adres BLEEFT (hidden_service/ map blijft).
```

---

## 8. Open punten

- [ ] **Systemd-service** voor automatische start bij boot (tor + server)
- [ ] **client.py uitbreiden** met SOCKS5-proxy-optie (zodat het onion-adres
      automatic resolve't zonder externe proxy)
- [ ] **Trust-on-first-use** (vingerafdruk out-of-band vergelijken)
- [ ] **Cover traffic** (dummy-berichten om volume te camoufleren)

---

## 9. Referenties

- Tor Project: https://www.torproject.org/
- Hidden Services: https://longair.net/blog/2009/04/16/tor-hidden-services-explained/
- Briefgeheim-ontwerp: `~/hodc/encode_decode/ontwerp-briefgeheim.md` (sectie 7.6)
- Repo: https://github.com/theijssenp/encode_decode

---

*Dit dokument beschrijft de Tor hidden service-opzet voor Briefgeheim, 
getest en werkend op 29 december 2026.*
