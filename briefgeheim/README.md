# Briefgeheim

Verende protocol: peers vinden elkaar zonder elkaar te kennen.

- `ontwerp-briefgeheim.md` (bovenaan in deze repo) — het protocolontwerp v0.2
- `server.py` — matrix-server + blinde bussen op poort 8472
- `client.py` — CLI-client (nieuwe bus, pubkey publiceren, verzenden/ontvangen)

## Snelle start (referentie-implementatie)

```bash
python3 server.py            # luistert op :8472
python3 client.py new        # nieuwe bus + X25519-keypair
python3 client.py publish    # eigen pubkey publiceren
python3 client.py send <peer-bus> "bericht"
python3 client.py recv <eigen-bus>
```

Status: referentie-implementatie, nog geen productie-hardening.
