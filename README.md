# Encode/Decode - Pieter Theijssen Encryption

Triple-layer XOR encoder/decoder web app. Stand-alone HTML, werkt offline vanaf USB-stick.

## Features

- **Pieter Theijssen encryptie**: triple-layer XOR met sleutel in drie delen
- **Versiebeheer**: `V1:` prefix in versleutelde berichten
- **7 talen**: Nederlands, English, Deutsch, Español, Français, Русский, 中文
- **Dark/light theme**
- **Offline gebruik**: download de HTML, zet op USB-stick
- **Bestanden versleutelen**: afbeeldingen, PDF's, etc.

## Gebruik

1. Open `encode_decode.html` in een browser
2. Genereer of upload een sleutelbestand
3. Typ een bericht en klik Encode
4. Deel het versleutelde bericht; ontvanger gebruikt dezelfde sleutel

## Live

https://hodc.nl/encode_decode.html

## Testen

```bash
node test_encrypt.js
```

## Encryptie-algoritme

De sleutel wordt in drie gelijke delen gesplitst. Het bericht wordt drie keer achter elkaar XOR-versleuteld, elk met een ander deel van de sleutel. Dit herhaalt cyclisch voor berichten langer dan de sleuteldeel-lengte.

```
key = key1 + key2 + key3
layer1 = plaintext XOR key1 (cyclisch)
result = layer1 XOR key2 (cyclisch) XOR key3 (cyclisch)
```

Voor opslag wordt een structuur gemaakt: `[marker][metaLen(4 bytes)][encrypted_metadata][encrypted_payload]`, gevolgd door een laatste XOR-laag over het geheel.