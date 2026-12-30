# Briefgeheim

**De server weet niets. Jij wel.**

Andere protocollen vragen je: *wie wil je spreken?*
Briefgeheim vraagt: *wie durft te zwijgen?*

De server weet niets. Niet wie, niet wanneer, niet hoe lang. Geen
metadata, geen profiel, geen bewijs dat er berichten circuleren. Wat je
zegt, blijft bij wie het says bestemd is — niet omdat we het beloven,
maar omdat de architectuur het niet toestaat. En nee: geen phonebook,
geen federatie-directory, geen "voor het gemak"-bus. Het moment dat je
één keer metadata verzamelt "voor later", is het moment dat je het
Signal-verhaal herhaalt.

## Hoe het werkt (in vier regels)

1. Je genereert een **bus**: X25519 (ECDH) + Ed25519 (signatuur), 128-bit bus-ID.
2. Je deelt je bus-ID **out-of-band** (QR-code, mondeling) — de server blijft een blinde opslagtank.
3. Berichten: signatuur vóór encryptie (Ed25519 over `msg ‖ ctr`), ChaCha20Poly1305-versleuteling, sleutel per-bericht afgeleid (HKDF).
4. `trust` + vingerafdrukvergelijking out-of-band against MITM (TOFU, exit 2 bij mismatch).

## Snelle start (referentie-implementatie)

```bash
python3 server.py            # luistert op :8472
python3 client.py new        # nieuwe bus + X25519-keypair
python3 client.py publish    # eigen pubkey publiceren
python3 client.py trust <peer-bus>            # eerste kontakt: bewaar fingerprint
python3 client.py trust <peer-bus> <vingerafdruk>  # out-of-band verify
python3 client.py send <peer-bus> "bericht"
python3 client.py recv <eigen-bus>
```

Tests: `python3 test_briefgeheim.py` (draait volledig offline, fake transport).

## Wat 1.0 is — en wat níét (scope-beslissingen §12.5)

| Beslissing | Keuze |
|---|---|
| Forward secrecy | Niet in 1.0 — expliciet offer, gedocumenteerd in §7 |
| Sleutels at rest | Plaintext (0600); cliënt-machine is trust-domain |
| Levering | Best-effort, 24u-TTL — géén ACK/retry (zou metadata kosten) |
| Berichttype | Alleen tekst, max 64 KB |
| Devices | Één bus = één sleutelpaar |
| Vertrauen | TOFU + out-of-band fingerprint; web-of-trust = aanbevolen praktijk |
| Server | Draai je eigen server; geen federatie |

## Status

Referentie-implementatie, nog geen productie-hardening. Zie
`ontwerp-briefgeheim.md` (bovenaan in deze repo) voor het volledige
ontwerp, het dreigingsmodel (§7) en de design philosophy (§10.5).

## Promotie (toelichting)

De toon is de marketing: geen hype, geen "revolutionair". Nuchter,
exact, eerlijk. Een protocol dat zegt waar het stopt is betrouwbaarder
dan één dat alles belooft. Zie §12.5 voor de promotietekst en
distributie-ladder.