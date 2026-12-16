// Writes flowlink-v1.json from PROTOCOL.md using Node's crypto: a third implementation that the
// C# tests (tests/Interop) and the Rust tests (desktop/core/tests) are both checked against.
// Run: node tests/vectors/make.mjs
import { createCipheriv, createHash, createHmac, pbkdf2Sync } from 'node:crypto';
import { writeFileSync } from 'node:fs';

const hex = (b) => Buffer.from(b).toString('hex');
const hmac = (key, data) => createHmac('sha256', key).update(data).digest();

function derive(key) {
  const normalized = key.replace(/[^A-Za-z0-9]/g, '').toUpperCase();
  const bytes = pbkdf2Sync(normalized, 'flowlink.v1.salt', 100000, 64, 'sha256');
  const mac = bytes.subarray(32);
  return {
    key, normalized, enc: bytes.subarray(0, 32), mac,
    group: createHash('sha256').update(mac).digest('hex').slice(0, 8),
  };
}

const keys = derive('K7Q2-M9XA-P3TR');

const hello = (kind, id, name, platform, port, ts) => {
  const text = `hello|${kind}|${id}|${name}|${platform}|${port}|${ts}`;
  return { kind, id, name, platform, port, ts, text, sig: hex(hmac(keys.mac, text)) };
};

const encrypt = (iv, plain) => {
  const c = createCipheriv('aes-256-ctr', keys.enc, Buffer.from(iv, 'hex'));
  return Buffer.concat([c.update(plain), c.final()]);
};

const pattern = (n) => Buffer.from(Array.from({ length: n }, (_, i) => (i * 7 + 3) & 255));
const encryption = [
  ['000102030405060708090a0b0c0d0e0f', 5],
  ['00000000000000000000000000000000', 64],
  ['0000000000000000ffffffffffffffff', 48], // carry out of the low 64 bits
  ['ffffffffffffffffffffffffffffffff', 48], // the whole counter wraps
].map(([iv, n]) => ({ iv, plain: hex(pattern(n)), cipher: hex(encrypt(iv, pattern(n))) }));

function frame(header, headerJson, plain) {
  const head = Buffer.from(headerJson, 'utf8');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(head.length);
  const cipher = encrypt(header.iv, plain);
  const mac = hmac(keys.mac, Buffer.concat([head, cipher]));
  return { header, headerJson, plain: hex(plain), bytes: hex(Buffer.concat([Buffer.from('FLK1'), len, head, cipher, mac])) };
}

const file = {
  type: 'file', from: '3f2b8c1e-9a4d-4e6f-b1a2-0c9d8e7f6a5b', fromName: 'Desk PC', ts: 1730000000000,
  iv: '000102030405060708090a0b0c0d0e0f', size: 40, mime: null, name: 'photo.jpg', dir: 'Trip/day 1',
};
const clip = {
  type: 'clip', from: file.from, fromName: 'Desk PC', ts: 1730000000000,
  iv: '0f0e0d0c0b0a09080706050403020100', size: 11, mime: 'text/plain', name: null, dir: null,
};
// Exactly what each serializer writes: C# keeps null mime/name, Rust leaves them out.
const csharp = (h) => JSON.stringify(h.dir === null ? { ...h, dir: undefined } : h);
const rust = (h) => JSON.stringify(Object.fromEntries(Object.entries(h).filter(([, v]) => v !== null)));

writeFileSync(new URL('./flowlink-v1.json', import.meta.url), JSON.stringify({
  keys: ['K7Q2-M9XA-P3TR', 'k7q2 m9xa p3tr', 'AAAA-BBBB-CCCC', ' abc_123.xyz-789 '].map((k) => {
    const d = derive(k);
    return { key: k, normalized: d.normalized, enc: hex(d.enc), mac: hex(d.mac), group: d.group };
  }),
  hello: [
    hello('hello', file.from, 'Desk PC', 'windows', 47821, 1730000000000),
    hello('reply', '11111111-2222-3333-4444-555555555555', "Zoë's phone | 📱", 'android', 47821, 1730000012345),
  ],
  encryption,
  csharpFrames: [frame(file, csharp(file), pattern(40)), frame(clip, csharp(clip), Buffer.from('hello world'))],
  rustFrames: [frame(file, rust(file), pattern(40)), frame(clip, rust(clip), Buffer.from('hello world'))],
}, null, 2) + '\n');
