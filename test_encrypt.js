// Node.js test suite for Pieter Theijssen triple-layer XOR encryption
// Run: node test_encrypt.js

function tripleXOR(data, key) {
  if (key.length < 3) throw new Error('Key too short (minimum 3 bytes)');
  const partSize = Math.floor(key.length / 3);
  const key1 = key.slice(0, partSize);
  const key2 = key.slice(partSize, partSize * 2);
  const key3 = key.slice(partSize * 2);
  const result = new Uint8Array(data.length);
  for (let i = 0; i < data.length; i++) {
    let val = data[i] ^ key1[i % key1.length];
    val = val ^ key2[i % key2.length];
    val = val ^ key3[i % key3.length];
    result[i] = val;
  }
  return result;
}

const APP_VERSION = 1;

function encode(text, keyText) {
  const keyBytes = Buffer.from(keyText, 'utf8');
  const plaintext = Buffer.from(text, 'utf8');
  const layer1 = tripleXOR(plaintext, keyBytes);
  const metadata = Buffer.from(JSON.stringify({ n: '', t: 'text/plain' }), 'utf8');
  const layer2 = tripleXOR(metadata, keyBytes);
  const metaLen = new Uint8Array(4);
  metaLen[0] = (layer2.length >> 24) & 0xFF;
  metaLen[1] = (layer2.length >> 16) & 0xFF;
  metaLen[2] = (layer2.length >> 8) & 0xFF;
  metaLen[3] = layer2.length & 0xFF;
  const combined = new Uint8Array(4 + layer2.length + layer1.length);
  combined.set(metaLen, 0); combined.set(layer2, 4); combined.set(layer1, 4 + layer2.length);
  const finalResult = tripleXOR(combined, keyBytes);
  const marker = new Uint8Array([0x00]);
  const finalWithMarker = new Uint8Array(marker.length + finalResult.length);
  finalWithMarker.set(marker, 0); finalWithMarker.set(finalResult, marker.length);
  let base64 = '';
  for (let i = 0; i < finalWithMarker.length; i++) base64 += String.fromCharCode(finalWithMarker[i]);
  return 'V' + APP_VERSION + ':' + Buffer.from(base64, 'binary').toString('base64');
}

function encodeFile(fileName, fileData, keyText) {
  const keyBytes = Buffer.from(keyText, 'utf8');
  const layer1 = tripleXOR(fileData, keyBytes);
  const metadata = Buffer.from(JSON.stringify({ n: fileName, t: 'application/octet-stream' }), 'utf8');
  const layer2 = tripleXOR(metadata, keyBytes);
  const metaLen = new Uint8Array(4);
  metaLen[0] = (layer2.length >> 24) & 0xFF;
  metaLen[1] = (layer2.length >> 16) & 0xFF;
  metaLen[2] = (layer2.length >> 8) & 0xFF;
  metaLen[3] = layer2.length & 0xFF;
  const combined = new Uint8Array(4 + layer2.length + layer1.length);
  combined.set(metaLen, 0); combined.set(layer2, 4); combined.set(layer1, 4 + layer2.length);
  const finalResult = tripleXOR(combined, keyBytes);
  const marker = new Uint8Array([0xFF]);
  const finalWithMarker = new Uint8Array(marker.length + finalResult.length);
  finalWithMarker.set(marker, 0); finalWithMarker.set(finalResult, marker.length);
  let base64 = '';
  for (let i = 0; i < finalWithMarker.length; i++) base64 += String.fromCharCode(finalWithMarker[i]);
  return 'V' + APP_VERSION + ':' + Buffer.from(base64, 'binary').toString('base64');
}

function decode(encrypted, keyText) {
  const keyBytes = Buffer.from(keyText, 'utf8');
  let base64Data = encrypted;
  if (encrypted.startsWith('V') && encrypted.includes(':')) {
    const colonPos = encrypted.indexOf(':');
    base64Data = encrypted.substring(colonPos + 1);
  }
  const decoded = Uint8Array.from(Buffer.from(base64Data, 'base64'), c => c);
  const marker = decoded[0];
  const data = decoded.slice(1);
  const undoLayer3 = tripleXOR(data, keyBytes);
  const metaLen = (((undoLayer3[0] << 24) | (undoLayer3[1] << 16) | (undoLayer3[2] << 8) | undoLayer3[3]) >>> 0);
  if (metaLen < 0 || metaLen > undoLayer3.length - 4) throw new Error('Invalid meta length');
  const layer2 = undoLayer3.slice(4, 4 + metaLen);
  const layer1 = undoLayer3.slice(4 + metaLen);
  const metadata = tripleXOR(layer2, keyBytes);
  const meta = JSON.parse(Buffer.from(metadata).toString('utf8'));
  const plaintext = tripleXOR(layer1, keyBytes);
  if (marker === 0xFF && meta.n) return { file: true, name: meta.n, data: plaintext };
  return { file: false, text: Buffer.from(plaintext).toString('utf8') };
}

// === Test runner ===
let passed = 0, failed = 0;
function assert(condition, name) {
  if (condition) { console.log('  PASS: ' + name); passed++; }
  else { console.log('  FAIL: ' + name); failed++; }
}

const keyText = 'ditiseentestkey1234567890';
const longKey = 'a'.repeat(3000);

// Test 1: Text roundtrip
console.log('Test 1: Text encode/decode roundtrip');
const enc1 = encode('Hallo wereld!', keyText);
const dec1 = decode(enc1, keyText);
assert(!dec1.file && dec1.text === 'Hallo wereld!', 'simple text');

// Test 2: Version prefix in output
console.log('Test 2: Version prefix');
assert(enc1.startsWith('V1:'), 'output starts with V1:');

// Test 3: Wrong key gives clean error
console.log('Test 3: Wrong key');
try {
  decode(enc1, 'verkeerdesleutel12345678');
  assert(false, 'should throw on wrong key');
} catch(e) {
  assert(e.message === 'Invalid meta length' || e.message.includes('JSON'), 'clean error: ' + e.message);
}

// Test 4: Short key rejected
console.log('Test 4: Short key (< 3 bytes)');
try {
  tripleXOR(Buffer.from('test'), Buffer.from('ab'));
  assert(false, 'should throw on short key');
} catch(e) {
  assert(e.message.includes('too short'), 'rejected: ' + e.message);
}

// Test 5: Unicode
console.log('Test 5: Unicode text');
const unicodeMsg = 'Héllo wörld 🌍 中文 тест';
const enc5 = encode(unicodeMsg, keyText);
const dec5 = decode(enc5, keyText);
assert(!dec5.file && dec5.text === unicodeMsg, 'unicode roundtrip');

// Test 6: Empty message
console.log('Test 6: Empty message');
const enc6 = encode('', keyText);
const dec6 = decode(enc6, keyText);
assert(!dec6.file && dec6.text === '', 'empty roundtrip');

// Test 7: Long key
console.log('Test 7: Long key (3000 bytes)');
const enc7 = encode('Test met lange sleutel', longKey);
const dec7 = decode(enc7, longKey);
assert(!dec7.file && dec7.text === 'Test met lange sleutel', 'long key roundtrip');

// Test 8: Binary file roundtrip
console.log('Test 8: Binary file encode/decode');
const fileData = new Uint8Array([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
const enc8 = encodeFile('test.png', fileData, keyText);
const dec8 = decode(enc8, keyText);
assert(dec8.file && dec8.name === 'test.png', 'file name preserved');
assert(Buffer.from(dec8.data).equals(Buffer.from(fileData)), 'binary data preserved');

// Test 9: Large text
console.log('Test 9: Large text (10KB)');
const largeText = 'A'.repeat(10240);
const enc9 = encode(largeText, keyText);
const dec9 = decode(enc9, keyText);
assert(!dec9.file && dec9.text === largeText, 'large text roundtrip');

// Test 10: Key exactly 3 bytes
console.log('Test 10: Minimum key size (3 bytes)');
const enc10 = encode('test', 'abc');
const dec10 = decode(enc10, 'abc');
assert(!dec10.file && dec10.text === 'test', '3-byte key works');

// Test 11: Backwards compatibility (no version prefix)
console.log('Test 11: Legacy format (no V1: prefix)');
// Simulate legacy by stripping V1: and decoding
const legacyBase64 = enc1.substring(3);
const enc11 = legacyBase64;
const dec11 = decode(enc11, keyText);
assert(!dec11.file && dec11.text === 'Hallo wereld!', 'legacy format decodes');

// Summary
console.log('\n=== Results: ' + passed + ' passed, ' + failed + ' failed ===');
process.exit(failed > 0 ? 1 : 0);