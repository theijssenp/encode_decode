# Encode/Decode - Pieter Theijssen Encryption

Triple-layer XOR encoder/decoder web app. Stand-alone HTML, werkt offline vanaf USB-stick.

## Features

- **Pieter Theijssen encryptie**: triple-layer XOR met sleutel in drie delen
- **Versiebeheer**: `V1:` prefix in versleutelde berichten (backwards compatible)
- **7 talen**: Nederlands, English, Deutsch, Español, Français, Русский, 中文
- **Dark/light theme** (wordt onthouden in localStorage)
- **Offline gebruik**: download de HTML, zet op USB-stick
- **Bestanden versleutelen**: afbeeldingen, PDF's, etc.
- **Cryptografisch veilige sleutelgeneratie**: gebruikt `crypto.getRandomValues()` (geen `Math.random()`)
- **Sleutelvingerafdruk**: SHA-256 hash (eerste 12 tekens) om te controleren dat beide partijen dezelfde sleutel hebben
- **Toast-notificaties**: non-invasive feedback i.p.v. modale `alert()` dialogen
- **Clipboard API**: `navigator.clipboard.writeText()` met fallback voor oudere browsers
- **Drag-and-drop**: sleep bestanden direct op het upload-gebied
- **Voortgangsbalk**: visuele voortgang tijdens versleutelen/ontsleutelen
- **QR-code generatie**: toon versleuteld bericht als QR-code (tot ~200 woorden / 2953 bytes)
- **QR-code scanning**: scan QR-codes met de camera (BarcodeDetector API, werkt op Chrome Android en Safari iOS 15.4+)
- **Chunk-splitsing**: splits grote berichten in chunks van 10/25/50/100KB voor versturen via chat of e-mail
- **Geoptimaliseerde base64**: chunked encoding voorkomt O(n²) string concatenation
- **Toetsenbord-sneltoetsen**: Ctrl+Enter = encode/decode
- **Backwards compatibel**: v1 berichten blijven decodeerbaar

## Gebruik

1. Open `encode_decode.html` in een browser
2. Genereer of upload een sleutelbestand
3. Typ een bericht en klik Encode
4. Deel het versleutelde bericht; ontvanger gebruikt dezelfde sleutel

### QR-codes

Berichten tot ongeveer 200 woorden passen in één QR-code. Toon de QR-code op het Encoder-tabblad en scan het met de camera op het Decoder-tabblad (of met een andere QR-scanner). De QR-knop wordt automatisch uitgeschakeld als het bericht te groot is. Voor langere berichten: gebruik de chunk-optie en scan elke chunk apart.

### Camera scanning

Op mobiele apparaten (Chrome Android, Safari iOS 15.4+) kun je de camera gebruiken om een QR-code direct te scannen en te ontsleutelen. Op de Decoder-tabblad, klik "📷 Scan QR-code met camera", houd de camera boven de QR-code, en het bericht wordt automatisch ontsleuteld. Werkt volledig offline - geen externe library nodig (gebruikt de ingebouwde BarcodeDetector API).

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