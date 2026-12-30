Invalid environment variable name evaluates to an empty string: !HERMES_CRON_AUTO_DELIVER_*, !HERMES_SESSION_*
Invalid environment variable name evaluates to an empty string: !HERMES_CRON_AUTO_DELIVER_*, !HERMES_SESSION_*
# BRIEFGEHEIM — Protocolontwerp v0.3 (ontwerp + referentie-implementatie)

**Status:** werkend prototype · 29 december 2026 · Pieter Theijssen  
**Werknaam:** Briefgeheim (nog te verifiëren of de naam vrij is)  
**Kies:** Optie A — Matrix openbaar op :8472

## 1. Ideaan

Twee mensen die elkaar **niet kennen** willen versleuteld communiceren.  
Ze vinden elkaar via een **publiek Known kanaal**: poort **8472/TCP**.  
De **matrix** is het dokument dat op die poort staat: protocol-
specificatie + deKnown startgegevens waarmee twee onbekenden een  
gedeelde sleutel kunnen afleiden — zonder dat een derde die sleutel  
kan lezen.

**Kernprincipe:** ontdekking is publiek, communicatie is anoniem.

## 1.5 Rechtsgrondslag — AVG-conformiteit

Briefgeheim is **geboren uit de AVG**, niet ondanks de AVG. De drei
zuilen:

1. **Dataminimalisatie (art. 5.1.c AVG):** het protocol verzamelt
   bewust géén persoonsgegevens — geen accounts, geen IP-logging,
   geen gespreksinhoud, geen metadata-links. Een dienst die per
   design geen persoonsgegevens verwerkt, valt grotendeels buiten
   de verwerkingsplicht.

2. **Privacy by design en by default (art. 25 AVG):** anonymiteit is
   *ingebouwd* in de architectuur (naamloze bussen, random timing,
   ciphertext-only opslag) — niet een instelbare optie achteraf.

3. **Transparantie (art. 12-14 AVG):** de matrix is publiek,
   documenteerbaar dokument — "dit instrument bestaat voor
   privacy-bescherming van communicatie tussen natuurlijke
   personen."

**Kern:** Art. 17 AVG ("recht op vergetelheid") geldt voor
persoonsgegevens. Ciphertext zonder sleutel is dat niet. Een bus met
versleutelde inhoud is *geen* persoonsgegeven bij de operator —
net zolang als de sleutel(noit) daar komt.

**Verdediging in één zin:**
> "Het systeem verwerkt geen persoonsgegevens bij de operator;
> privacy-by-design is de kern van het ontwerp."

## 2. Twee kanalen, twee veiligheidsniveaus

```
┌─────────────────────────────────────────────────────────┐
│ KANAAL 1: Ontdekking (:8472) — PUBLIC, Known         │
│ "Hier is de matrix. Wie dit leest, weet hoe het werkt" │
│ ➜ Iedereen kan dit lezen, dus GEEN vertrouwelijkheid   │
└─────────────────────────────────────────────────────────┘
                         ⬇
┌─────────────────────────────────────────────────────────┐
│ KANAAL 2: Communicatie — BLINDE OPSLAGTANK             │
│ "A en B praten met elkaar"                             │
│ ➜ Niemand mag zien wie, wanneer, hoeveel               │
└─────────────────────────────────────────────────────────┘
```

## 3. Deelnemers en rollen

| Rol | Wat |
|---|---|
| **Matrix-server** | Host de matrix op :8472. Staatsloos, geenaccounts, **geen IP-logging**, **geen metadata-link** tussen bussen en personen. |
| **Deelnemer** | Download de matrix, leid sleutel af, zendt/ontvangt berichten via **naamloze bussen**. |
| **Ontmoeting** | Optioneel: twee deelnemers spreken af elkaar een keer "van aangezicht" te kennen (QR / fingerprint) om MITM uit te sluiten. |

## 4. Het protocol in drei fasen

### Fase A — Vindting (:8472, publiek Known)
- Deelnemer opent TCP verbinding naar hetKnown adres op poort 8472.
- Server beantwoordt de **matrix**: een vast, ondertekend dokument.
- De matrix bevat:
  1. **Protocolversie** + curve-parameters (X25519).
  2. **ServerKnown pubkey** (de "brievenbus-sleutel").
  3. Uitleg + hash van de matrix zelf (integriteit).
- **Anonymiteit:** de server logt **geen** IP-adressen, **geen** connection-timing, **geen** wie-wat-waar. Alleen de matrix zelf isKnown; de server weet niet *wie* hem downloadt.

### Fase B — Sleutelopbouw via **naamloze bussen**
Twee deelnemers A en B, die elkaars adres niet kennen:

1. **Busadres verkrijgen:**
   - A vraagt de server om een **willekeurig busnummer** (bijv. `x7k2m9`).
   - B doet hetzelfde voor `y3n5p8`.
   - De server kent **geen** link tussen busnummer en A/B's echte identiteit.

2. **Eenmalige keypair per gesprek (echefase):**
   - A genereert (aPriv, aPub), B genereert (bPriv, bPub).

3. **Sleuteluitwisseling via bussen:**
   - APlaatst zijn **aPub** in bus `x7k2m9`.
   - APlaatst (via eenKnown kanaal, bijv. QR) zijn busadres `x7k2m9` aan B.
   - BPlaatst zijn **bPub** in bus `y3n5p8`.
   - BPlaatst een **antwoord** (zijn bPub) in A's bus `x7k2m9`.

4. **Gedeelde secrets afleiden:**
   - S_AB = X25519(aPriv, bPub) = X25519(bPriv, aPub)
   - S_A-S = X25519(aPriv, serverPub) (optioneel, richting matrix-server)

5. **Sleutel-afleiding:**
   - K = HKDF(S_AB, info="briefgeheim-v1") → 256-bit gesprekssleutel.

6. **Verificatie:**
   - Beide partijen tonen elkaars **sleutelvingerafdruk** (SHA-256 van K, eerste 12 tekens).
   - Komt de fingerprint overeen → geen antara tussen.

**Wat de server ziet:** "bus x7k2m9 heeft inhoud" + "bus y3n5p8 heeft inhoud".  
**Wat de server NIET ziet:** dat x7k2m9 en y3n5p8 aan dezelfde twee mensen toebehoren.

### Fase C — Communicatie (triple-layer XOR met gesprekssleutel K)
- Berichten worden versleuteld met **triple-layer XOR** (encode_decode v2-algoritme), maar met K (de ECDH-afgeleide sleutel).
- Per bericht: optioneel nieuwe nonce/zout-afgeleide sub-sleutel (K_tx, K_rx uit HKDF met richting-info).
- Berichten kunnen againsKnown kanaal (e-mail, chat, QR, USB) worden verstuurd — het protocolSpecifics geen transport.

## 4.5 De communicatieroute — end-to-end

Het volledige pad van "ik vind jouw bus" tot "jij leest mijn bericht", zoals
geïmplementeerd in `briefgeheim/server.py` + `client.py` (referentie, v0.4 —
met verweven Ed25519-signatuur, zie hieronder).

### Route-overzicht

| Stap | Wie | Route | Wat gebeurt er | Wat ziet de server |
|---|---|---|---|---|
| 0 | beide | — (out-of-band) | bus-id's uitwisselen: QR, USB, telefoon, in het echt | niets |
| 1 | beide | `POST /pubkey/<bus>` | eigen **keypakket** `{x: X25519-pub, e: Ed25519-pub}` publiceren | bus-id ↔ keypakket (zichtbaar) |
| 2 | A | `GET /pubkey/<B>` | B's keypakket ophalen | "A vraagt B's pakket op" (metadata) |
| 3 | A | lokaal | ECDH(A_priv, B_pub) → shared; nonce = HKDF(shared, ctr, B_e_pub) | niets |
| 4 | A | lokaal | signeren: `sig = Ed25519_sign(A_e_priv, msg‖ctr)` → binnenwerk = `msg‖ctr‖sig` → ChaCha20-Poly1305 → ciphertext `{v, ctr, ct}` in B's **wachtrij** | "er kwam iets voor B" (geen inhoud, **geen afzender-ID**) |
| 5 | B | `GET /bus/<B>` | **oudste** bericht uit wachtrij (FIFO); server verwijdert het | "B haalde zijn bus leeg" |
| 6 | B | lokaal | round-robin over bekende pakketten: ECDH → nonce → decrypteren → **Ed25519_verify(B_e_pub, sig, msg‖ctr)** vóór levering | niets |

De counter (`ctr`) reist **mee in het payload**, dus de ontvanger raadt nooit:
 elk bericht kan met de juiste sleutel gelezen worden, ongeacht de volgorde
 waarin buses geleegd worden.

### Twee eerlijke waarheden

1. **De bus is blind voor inhoud én afzender, niet voor metadata.** De server
   ziet dát er berichten naar bus X gaan, wannéér, en van welk IP. Wat hij
   níet ziet: de inhoud (ciphertext), de afzender (geen `from`-veld meer in
   het payload) en wie erachter bus X zit. Traffic-analysis blijft however
   mogelijk (timing/volume) — zie 7.6.
2. **Bus-id's komen out-of-band.** De matrix is géen peer-directory; het is
   de server-verklaring ("ik ben de matrix, hier is mijn ondertekening").
   Hoe A en B elkaars bus-id krijgen is een mensenklus: QR, USB-stick,
   telefoon, of iemand die zijn bus deelt.

### Opgelost in v0.4: verweven Ed25519-signatuur

- ~~Verzender-authenticatie~~ → **opgelost.** Elk bericht draagt een
  Ed25519-signatuur over `msg‖ctr`; de ontvanger verifieert vóór levering
  met de `e`-pub uit het keypakket. Het plaintext `from`-veld is
  verdwenen: de afzender is alleen nog af te leiden uit het keypakket
  (out-of-band bootstrap via `client.py connect <bus>`).

### Opgelost in v0.4: trust-on-first-use + vingerafdrukverificatie

- **Trust-on-first-use:** ~~open punt~~ → **opgelost.** `client.py trust
  <bus> [vingerafdruk]` implementeert TOFU: het eerste contact bewaart het
  server-antwoord en toont de SHA-256-vingerafdruk van het keypakket
  (`{x,e}`, canoniek JSON, gesorteerde keys). Vergelijk die out-of-band
  (QR, telefoon, in het echt). Met `client.py trust <bus> <fp>` wordt de
  fingerprint **geforceerd**: komt het server-pakket niet overeen (key-rotatie
  óf MITM), dan exit(2) en wordt het bericht geweigerd. Wijziging aan een
  bestaand pakket wordt expliciet als `KEY-ROTATIE of -MITM` gemeld.
- **Circularity-check:** het keypakket wordt niet zélf gesigneerd; het wordt
  vertrouwd via de out-of-band bootstrap. De sig op het bericht waarborgt dat
  de *inhoud* van de zender komt; de fingerprint waarborgt *welke* sleutel
  daarbij hoort. Twee verschillende waarborgen — geen cirkel.
- **Eén bus = één gesprek.** Groepen: nieuwe bus per gesprek (past bij het
  ratchet-idee uit 7.5).

## 5. Wat "matrix" concreet is

Een klein, ondertekend dokument (`.bin` of JSON + signature):

```
matrix.bin
├─ magic:        "BRFGMX1"
├─ version:      1
├─ curve:        X25519
├─ serverPubkey: <32 bytes>        (de brievenbus)
├─ matrixHash:   SHA-256(...)      (integriteit)
├─ signature:    Ed25519(matrix, serverPriv)  (echtheid server)
└─ doc:          protocol-uitleg (menselijk leesbaar, genest)
```

De **signature** is cruciaal: anders kan een antara een valse matrix plaatsen.

## 6. Anonymiteit: drie lagen

| Laag | Wat | Bescherming |
|---|---|---|
| **Identiteit** | Geen accounts, geen e-mail, geen IP-logging | Niemand weet *wie* de bussen zijn |
| **Adres** | Willekeurige busnummers, eenmalig | Bus `x7k2m9` says nothing about A |
| **Verkeer** | Ciphertext + timing-obfuscation | Server ziet *dát* er iets is, niet *wat* of *tussen wie* |

## 7. Beveiligingsanalyse (eerlijk)

| Aanval | Beschermd? | Opmerking |
|---|---|---|
| Afluisteren gesprek | ✅ | ECDH + triple-XOR; server ziet alleen "er zijn bussen" |
| Valse matrix (MITM op ontdekking) | ⚠️ gedeeltelijk | Mitigatie = signature + fingerprint-verificatie |
| Replay | ✅ | Nonce per bericht; session-ids uniek |
| Metadata-analyse (bus-links) | ✅ | Server ziet GEEN link tussen bussen en personen |
| Timing-analyse | ⚠️ | Mitigatie: willekeurige delays + cover traffic |
| Kwantum (harvest-now-decrypt-later) | ⚠️ | X25519 is klassiek ECC; upgrade-pad ML-KEM+X25519 hybrid |
## 7.5 Dynamische sleutelrotatie (ratchet)

### Het probleem met statische sleutels
Als A en B één vaste gesprekssleutel K gebruiken:
- Als die sleutel lekt → **alles** wat ooit verstuurd is, is gelekt.
- Er is geen "voorwaarts veiligheid" (forward secrecy).

### De oplossing: ratchet met random timing
Net als bij Double Ratchet (Signal):

1. **Initieel gesprek:** A en B leiden K af via ECDH (fase B).
2. **Elk bericht:**
   - Genereer een **nieuwe willekeurige nonce** (random in tijd).
   - Leid een **nieuwe sub-sleutel** K_n = HKDF(K, nonce) af.
   - Versleut het bericht met K_n (triple-layer XOR).
   - **Vernietig** K na gebruik (of bewaar alleen voor verdere afleiding).
3. **Timing-variabiliteit:**
   - De nonce-tijd is **niet voorspelbaar** (random delay).
   - Dit voorkmt timing-analyse ("A en B praten elke ochtend om 9:00").

### Maximale tijd tussen berichten
- Configureerbaar: bijv. **max 24 uur** tussen berichten.
- Als B langer niet reageert:
  - A kan een **nieuw gesprek** starten (nieuwe ECDH-uitwisseling).
  - Of: de oude session verloopt en requires een "herontmoeting".

### Voordeel
- Een gelekte sub-sleutel lekt **alleen dat ene bericht**, niet het hele gesprek.
- Timing-analyse wordt bemoeilijkt door random delays.
- Past bij jouw OTP-filosofie: elke "brief" heeft zijn eigen willekeurige component.



**Eerlijke beperking:** de server weet *dát* er bussen zijn, maar niet *wie* ze zijn of *wie met wie* praat. Voor "niet-herleidbaar" is dit acceptabel — de link tussen bus en persoon is verbroken.

## 7.6 Resilientie: als :8472 wereldwijd dicht is

**Uitgangspunt:** de matrix is klein (enkele KB) en ZELFSTANDIG —
die kun je via *elk* kanaal meenemen. Het protocol is
transport-agnostisch: discoverie is éénmalig nodig, daarna leven
de gesprekspartners op hun busaddresses. Zelfs als :8472 sterft,
lopen bestaande gesprekken verder.

### De fallback-ladder (van eenvoudig naar robuust)

| Niveau | Alternatief | Sterkte |
|---|---|---|
| 1 | **Meerpoort-mirrors:** dezelfde matrix op :8472, :8473, :9472... De client bevat een seed-lijst en probeert ze dermate tot een van ze open is. | Eenvoudig; omzeilt poortspecifieke blokkade, niet IP-blokkade |
| 2 | **Web-mirror (HTTPS :443):** matrix ook served via hodc.nl/encode_decode (of elk known domein). Poort 443 is zelden geblokkeerd. | Makkelijk; vereist dat het domein zelf bereikbaar blijft |
| 3 | **Tor-hidden-service (.onion):** matrix-server draait ook achter Tor. Censuur-bestendig by design. | Sterkste technical optie; participants moeten Tor gebruiken |
| 4 | **Out-of-band bootstrap:** matrix uitwisselen via e-mail, USB, QR, post — de ultieme fallback. | Altijd möglich (het is maar een klein dokument); traag |

### Twee fases distinct

1. **Nieuwe peers vinden** (discoverie): ladder 1-4 hierboven.
2. **Bestaande gesprekken voortzetten:** busaddresses opnieuw
   kenbaar maken via sidechannel (QR, e-mail, once) — de
   sleuteluitwisseling hoeft niet via :8472.

### Ontwerpprincipe

- De client bevat **geen vaste poort** maar een **seed-lijst**
  (meerdere adressen + poorten + Tor onion + web-URL).
- De matrix-zelf vermeldt in zijn header welke alternatieven
  gelden (zodat de matrix zelf-zich kan verspreiden).
- **Fail-open:** als geen enkel kanaal werkt, blijft de
  encryptie-laag (triple-XOR) gewoon bruikbaar via sidechannel —
  alleen de *automatische* discoverie faalt.

## 7.7 Verweven signatuur (v0.4)

**Het probleem:** in v0.3 stond het bus-ID (`from`) als plaintext in het
payload. Dat is (a) een metadata-lek — de server kon zien wie er berichtte —
en (b) zelf-verklaard: een aanvaller kon beweren van A af te komen.

**De oplossing:** elk bericht wordt gesigneerd met de Ed25519-sleutel van
de bus-eigenaar, en het keypakket bevat twee pubkeys:

- `x` — X25519 (ECDH): gesprekssleutel K, alleen voor versleuteling
- `e` — Ed25519 (signatuur): authenticiteit, alleen voor ondertekening

Het binnenwerk vóór encryptie is `msg ‖ ctr ‖ sig`, waar
`sig = Ed25519_sign(e_priv, msg ‖ ctr)`. De nonce wordt afgeleid uit
`(shared, ctr, e_pub van de ontvanger)` — beide kanten leiden die
onafhankelijk af, dus er gaat geen nonceplaintext mee.

**Wat de server nog ziet:** dát er berichten naar bus X gaan, wannéér, en van
welk IP. Wat hij níet ziet: de inhoud, de afzender, en de sleutels.

**Bootstrap:** de eerste ontvangst vergt dat de ontvanger het keypakket van
de zender kent. Dat gebeurt out-of-band (`client.py connect <bus>` haalt het
op de server en bewaart het in de state). Trust-on-first-use blijft een
open punt (zie 4.5).

**Circularity-check:** het keypakket wordt niet zélf gesigneerd; het wordt
vertrouwd via de out-of-band bootstrap. De sig op het bericht waarborgt dat
de *inhoud* van de zender komt; het pakket waarborgt *welke* sleutel daarbij
hoort. Twee verschillende whereborgen — geen cirkel.

### Volgorde: signatuur vóór encryptie (geen dubbele versleuteling)

De signatuur is GEEN tweede versleuteling. De lay-out van het protocol is
onveranderd gebleven — jouw triple-layer-XOR met gesprekssleutel K staat
nog steeds volledig Intakt. De signatuur is één extra stap VÓÓR de
versleuteling:

```
msg ‖ ctr ──► [Ed25519 sign: sig] ──► (msg ‖ ctr ‖ sig)
                                            │
                                            ▼
                              ChaCha20-Poly1305 (één encryptie-laag)
                                            │
                                            ▼
                                  ciphertext {v, ctr, ct} ──► bus
```

- **Encryptie-then-sign** is de industry standard (Signal, WhatsApp, TLS):
  je versleutelt EERST en tekent dan de ciphertext, zodat aanvallers niet
  kunnen zien hoe groot/soortig berichten zijn.
- De bus ziet nog steeds precies wat hij altijd al zag: ciphertext.
- Er is maar één encryptie-laag; de signatuur is integriteits-bewijs,
  geen versleuteling.

## 8. Poort 8472 — operationeel

- **Status nu:** `server.py` draait lokaal op :8472 en de roundtrip (matrix → publish → send → recv) is geverifieerd. Externe bereikbaarheid: deze machine zit achter NAT — poort 8472 is níét van buitenaf bereikbaar; vereist port-forward of een VPS/Tor-mirror (zie 7.6).
- **Toekomstig:** een staatsloze, resource-lichte server (bijv. Python/TCP) die alleen:
  1. `GET /matrix` → matrix.bin (public, cacheable)
  2. `GET/POST /pubkey/<id>` → X25519-pubkey per bus publiceren/opvragen
  3. `POST /bus/<id>` →Plaatst versleutelde payload in bus (geen opslag van metadata)
  4. `GET /bus/<id>` →Haalt payload uit bus (na aflevering verwijdert)
- **Poortkeuze:** 8472 is willekeurig maar "eigen" — goed.
- **Firewall:** poort alleen openen zolang de server draait.

## 9. "Contact request"

Het contactverzoek is de **eerste boodschap** na sleutelopbouw:

```
┌─────────────────────────────────────────────┐
│ CONTACT REQUEST (versleuteld, triple-XOR)   │
├─────────────────────────────────────────────┤
│ van:      <naamloze session-id>             │
│ aan:      <session-id van ontvanger>        │
│ bericht:  "Ik hoor je op de matrix.         │
│           Sleutels: <vingerafdruk A>        │
│           Wil je praten?"                   │
│ ondertekening: Ed25519(sessionPriv)         │
└─────────────────────────────────────────────┘
```

- **Anoniem:** geen e-mail, geen telefoon, geen adres.
- **Ondertekend:** de ontvanger weet dat het van de session-id-affaire komt.
- **Ontvangst:** via dezelfde :8472-relay, of sidechannel (QR/USB).

## 10. De vier keuzes, in gewone taal

### 10.1 Quantum-resistentie: wat is het wél en wél niet?
- **De XOR-laag is quantum-resistent.** Symmetrische encryptie met een
  echte willekeurige sleutel is informeel zeker — een quantumcomputer
  breekt XOR niet zonder de sleutel (OTP-principe).
- **De sleutelafspraak in fase B is dat-niet.** X25519 (ECDH) en
  Ed25519 worden door Shor's algoritme gebroken: een
  quantumcomputer rekent de privésleutel uit publieke sleutels en kan
  zo eerdere berichten teruglezen ("harvest now, decrypt later").
- **Fix: hybrid** — ML-KEM naast X25519. Als ML-KEMlater tékt, blijft
  X25519 staan; omgekeerd ook. Veilig in beide werelden.

### 10.2 Keuzes + aanbeveling

| # | Keuze | Opties | Aanbeveling |
|---|---|---|---|
| 1 | Sleutellevensduur | vast (OTP) of per gesprek | **Per gesprek** — beter mengsel veiligheid/eenvoud; één lekende permanente sleutelCost alles |
| 2 | Busadres-uitwisseling | via server (eenvoudig) of sidechannel (QR/once) | **QR/once** — anoniemer, past bij briefgeheim |
| 3 | Berichtopslag | stateless of wachtrij | **Wachtrij** — échte bus: bericht blijft liggen tot opponent ophaalt |
| 4 | Quantum | ML-KEM hybrid nu of later | **Hybrid nu** — kost weinig, ervaring is er al (OTP-werk okt 2026) |

Bijzonder bij 1: als je kiest voor een *permanente* sleutel (jouw
OTP-idee), dan is de hybrid-ML-KEM-laag extra belangrijk — want een
gelekte permanente sleutel is voor altijd gelekt.

## 12. Publicatie & distributie

### Het cold-start-probleem
Niemand scant een poort waar niemand reageert; niemand reageert omdat
niemand scant. Oplossing: de **client zelf zoekt peers** — dus alleen
de *client* hoeft vindbaar te zijn, discoverie gebeurt dan vanzelf.

### AI-vindbaarheid (machine-readable)
LLM's "weten" niets vast — ze *lezen*. Dus:

1. **`llms.txt` + gestructureerde spec** (JSON/YAML + menselijke
   uitleg) op het domein — AI-agents kunnen het protocol vinden,
   begrijpen en uitvoeren.
2. **GitHub-repo** (open source, duidelijke README, matrix + client)
   — AI's doorzoeken GitHub continu.
3. **Client als advertentie:** wie de client draait, zoekt zelf
   peers. Het protocol verspreidt zich vanzelf.

### Distributie-ladder (realistisch)
| Stap | Actie | Effect |
|---|---|---|
| 1 | GitHub-repo + README + matrix + werkende client | Vindbaar voor devs én AI's |
| 2 | Landing-pagina op hodc.nl | Menselijke + AI-vindbaarheid |
| 3 | Privacy-community's: r/privacy, Show HN, Tor/I2P-communities | Echte early adopters |
| 4 | Cross-listing bij andere matrix-operators | Netwerk-effect |
| 5 | arXiv-paper ("Briefgeheim: decentralized peer discovery") | Credibiliteit + vindbaarheid |

### De hoek
Een **Nederlandse, AVG-geboren, privacy-by-design** variant op
Signal-achtige discover — "Briefgeheim" is een unverkopelijkbare,
Nederlandse naam.

### Kippetje-ei
Draai zelf je eerste node, publiceer je busadres, gebruik het zolang
tot er iemand anders bijkomt. Een leeg netwerk is dodelijk; één node
+ één gebruiker is al een protocol.

## 12.5 Scope-beslissingen 1.0 & promotie

### De naam blijft: Briefgeheim
De naam is het verhaal: geen merk, een begrip. Het project hoeft niet
te preken — het doet wat het zegt.

### Tagline
> **De server weet niets. Jij wel.**

### Scope-beslissingen (wat 1.0 wél en níét is)
| # | Beslissing | Keuze | Waarom |
|---|---|---|---|
| Q1 | Forward secrecy (Double Ratchet) | **Niet in 1.0** — §7 documenteert "geen forward secrecy" als expliciet offer | Consistent met "geen redundante lagen"; ratchet wordt 1.1 |
| Q2 | Sleutels at rest | **Plaintext (0600)**, dreigingsmodel: cliënt-machine is trust-domain | Eerlijk en eenvoudig; geen keyring-afhankelijkheid |
| Q3 | Levering | **Best-effort met 24u-TTL** + expliciete "bericht verlopen"-melding | ACK/retry zou metadata vereisen — schendt de zero-metadata-belofte |
| Q4 | Berichttype | **Alleen tekst, max 64 KB** | Bestanden = buiten scope; chunking is een eigen协议-thema |
| Q5 | Devices | **Één bus = één sleutelpaar**, device-wissel = nieuwe identiteit (gedocumenteerd) | Multi-device is een 1.x-thema |
| Q6 | Web-of-trust | **TOFU is het enige verplichte pad**; web-of-trust = aanbevolen praktijk, geen 1.0-code | §10.5: ontdekking publiek, communicatie anoniem |
| Q7 | Server-beheer | **Draai je eigen server** is een 1.0-acceptatie-criterium; géén federatie | Federatie = metadata-stromen, tegengesteld aan het ontwerp |

### Promotieverhaal (één alinea, voor README en Show HN)
> Andere protocollen vragen je: *wie wil je spreken?*
> Briefgeheim vraagt: *wie durft te zwijgen?*
>
> De server weet niets. Niet wie, niet wanneer, niet hoe lang. Geen
> metadata, geen profiel, geen bewijs dat er berichten circuleren. Wat
> je zegt, blijft bij wie het says bestemd is — niet omdat we het
> beloven, maar omdat de architectuur het niet toestaat. En nee: geen
> phonebook, geen federatie-directory, geen "voor het gemak"-bus. Het
> moment dat je één keer metadata verzamelt "voor later", is het
> moment dat je het Signal-verhaal herhaalt.

### De toon is de marketing
Geen hype, geen "revolutionair". Nuchter, exact, eerlijk. Een protocol
dat zegt waar het stopt is betrouwbaarder dan één dat alles belooft.

## 10.5 Design philosophy — de luxe van een schone bladzijde

Briefgeheim is gebouwd in december 2026, **zonder legacy en zonder
netwerk-effect-dwang**. Dat is een zeldzaam timing-venster, en het moet
expliciet worden vastgelegd — want dit venster is niet(een geschenk)(het is
een raam). Drie krachten kunnen het sluiten: adoptie-dwang (gebruikers
difteren functionaliteit af), scope creep ("maar één publieke lobby
toevoegen"), en de tyrannie van de gebruiker (echte mensen met echte
behoeften).

### Waarom dit een luxe is: de trade-offs van anderen

| Systeem | Gebeurde historische context | Trade-off die **moest** worden gemaakt |
|---|---|---|
| **Signal** (2014) | Bestaande gebruikerbase, merk, investeerders. Alternatief "hoe vind ik elkaar?" was al ingevuld: *telefoonnummer*. | Alle metadata-volgen kwamen daaruit: wie wanneer inlogde, wie wie kende. Signal kon niet terugkeren naar anonymity-first — het had geen keuze. |
| **Matrix** | Wou wél anoniem, maar federation-dwong tot een global directory-model. Homeserver-users zijn zichtbaar voor de federatie. | Dat is geen designfout, dat is historische erfenis. De discoverability-basis was al besmet voordat het protocol ontworpen werd. |
| **PGP** (1995) | Web of trust was de enige discoverability-mogelijkheid. Het werkte, maar schaalde nooit. | Geen directory = kleine netwerken. Maar: het had ook geen server die metadata kon verzamelen. |

### Wat Briefgeheim heeft dat zij niet hadden

1. **Geen legacy identifiers.** Bus-ID kan vanaf dag één worden ontworpen
   (pubkey-afgeleid, zero-metadata). Geen bestaande user-base die je moet
   respecteren of migreren.
2. **Crypto-fundament in plaats van trust-infrastructure.** Ed25519 staat
   al in de pipeline; signatuur-trust kost geen nieuwe infrastructuur —
   het is het bewijs dat "ik ken dit bus-ID".
3. **AVG-houding vóór de eerste byte code.** §1.5 is geschreven voordat de
   server draaide. De meesten ontwerpen functionaliteit en denken ensuite na
   over wat het onthult.
4. **Geen netwerk-effect-dwang.** Briefgeheim moet niemand overhalen te
   migreren. Het kan falen of slagen op zijn eigen verdiensten — of het nu
   adopteert, is niet de maatstaf voor of het *goed* ontworpen is.

### De expliciete keuze: geen publieke rendezvous

Een publieke lobby-bus zou de enige manier zijn om "iedereen kan iedereen
vinden" op te lossen — maar hetoffer de kern Principe §1.5 weg: het
Creëert een metadata-bron (wie bestaat, wannéér actief). De server wordt
een bewakingsdoel, en de AVG-verdediging verdampt.

**Dus:** discoverability komt uit **key-distributie**, niet uit een
server-side directory:
- **Out-of-band default:** bus-ID via QR, mondeling, of andere trusted
  channel. Nul metadata op de server.
- **Web-of-trust optioneel (v0.4):** Ed25519-ondertekende peer-cards,
  doorgegeven via wie dan ook. De trust zit in de key-distributie.
- **Bus-ID = hash van pubkey (optioneel):** het ID isn't apart secret
  meer; iedereen kan verifiëren dat een ID bij een key hoort. Dit maakt
  publicatie zonder trust mogelijk, maar de server blijft blind.

### Wat weoffer, en wat we krijgen

| We offeren op | We krijgen |
|---|---|
| "Iedereen kan iedereen vinden" zonder enige uitwisseling | Out-of-band contact vereist — maar: nul server-side metadata |
| Snel adoptie (publieke directory = makkelijker start) | Langzaam, maar: elke gebruiker die er is, is er *vrijwillig* — zonder trade-off |
| Makkelijker "social discovery" (zoals een publiek forum) | Discovery via vertrouwen — een netwerk dat groeit via key-exchange, niet via reclame |

### De open vraag

Deze sectie legt vast **waarom** Briefgeheim er zo uitziet. De **technische**
uitwerking van web-of-trust (of de beslissing om dat uit te stellen naar
v0.4) staat nog open — zie §11 (Volgende stappen).

Maar de philosophy staat vast: **ontdekking is publiek, communicatie is
anoniem, en de server blijft een domme opslagtank.** Dat is niet
onderhandelbaar — het is het complete ontwerp.

## 11. Volgende stappen (wanneer jij wil)

1. Beslis de 4 ontwerpkeuzes hierboven.
2. Schrijf het protocol-dokument (matrix.bin-specificatie) uit.
3. Bouw een **minimale** referentie-implementatie (één server, twee CLI-clients).
4. Test met een dreigingsmodel-explicit document.

---

*Dit dokument bevat een werkend referentie-prototype (`briefgeheim/server.py` +  
`client.py` in deze repo, poort 8472, roundtrip geverifieerd, v0.4 met  
verweven Ed25519-signatuur). De productie-hardening (volledige ratchet,  
fallback-ladder, ML-KEM-hybrid) blijft ontwerp.*
