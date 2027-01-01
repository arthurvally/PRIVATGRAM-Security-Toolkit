// Standalone verification of public NIST ACVP fixtures; not a crypto library.
import * as crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures', 'pqc');
const parameters = {
  'ML-KEM-512': { oid: '608648016503040401', dk: 1632, c: 768 },
  'ML-KEM-768': { oid: '608648016503040402', dk: 2400, c: 1088 },
  'ML-KEM-1024': { oid: '608648016503040403', dk: 3168, c: 1568 },
  'ML-DSA-44': { oid: '608648016503040311', pk: 1312, sig: 2420 },
  'SLH-DSA-SHA2-128f': { oid: '608648016503040315', pk: 32, sig: 17088 },
};

function hex(value, bytes, maximum = 65536) {
  if (typeof value !== 'string' || value.length % 2 || !/^[0-9a-f]*$/i.test(value)
      || value.length / 2 > maximum || (bytes !== undefined && value.length !== bytes * 2)) {
    throw new Error('invalid fixture hex or length');
  }
  return Buffer.from(value, 'hex');
}

function der(tag, body) {
  const n = body.length;
  const length = n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n])
    : Buffer.from([0x82, n >> 8, n & 255]);
  if (n > 65535) throw new Error('DER length limit');
  return Buffer.concat([Buffer.from([tag]), length, body]);
}
const seq = (...parts) => der(0x30, Buffer.concat(parts));
const alg = (p) => seq(der(0x06, hex(p.oid)));

function privateKey(p, dk) {
  // RFC 9935: PKCS#8 privateKey OCTET STRING wraps expandedKey OCTET STRING.
  return crypto.createPrivateKey({ key: seq(der(0x02, Buffer.from([0])), alg(p),
    der(0x04, der(0x04, dk))), format: 'der', type: 'pkcs8' });
}
function publicKey(p, pk) {
  return crypto.createPublicKey({ key: seq(alg(p), der(0x03, Buffer.concat([Buffer.from([0]), pk]))),
    format: 'der', type: 'spki' });
}

const manifest = JSON.parse(readFileSync(join(root, 'manifest.json'), 'utf8'));
const rows = [];
for (const file of manifest.files) {
  if (!/^[a-z0-9-]+\.json$/.test(file.name)) throw new Error('invalid fixture path');
  const bytes = readFileSync(join(root, file.name));
  if (crypto.createHash('sha256').update(bytes).digest('hex') !== file.sha256) throw new Error('fixture digest mismatch');
  const fixture = JSON.parse(bytes);
  const p = parameters[fixture.parameterSet];
  if (!p || fixture.schema !== 'pst-pqc-acvp-v1' || fixture.revision !== manifest.revision
      || fixture.source !== file.source || fixture.tgId !== file.tgId
      || JSON.stringify(fixture.cases.map(c => c.tcId)) !== JSON.stringify(file.tcIds)) throw new Error('fixture metadata mismatch');
  for (const c of fixture.cases) {
    let ok;
    if (fixture.operation === 'decapsulate' && p.dk) {
      const actual = crypto.decapsulate(privateKey(p, hex(c.dk, p.dk)), hex(c.c, p.c));
      ok = actual.length === 32 && crypto.timingSafeEqual(actual, hex(c.k, 32));
    } else if (fixture.operation === 'verify' && p.pk && typeof c.testPassed === 'boolean') {
      const actual = crypto.verify(null, hex(c.message), { key: publicKey(p, hex(c.pk, p.pk)),
        context: hex(c.context, undefined, 255) }, hex(c.signature, p.sig));
      ok = actual === c.testPassed;
    } else throw new Error('invalid operation');
    rows.push({ parameterSet: fixture.parameterSet, tgId: fixture.tgId, tcId: c.tcId,
      operation: fixture.operation, status: ok ? 'pass' : 'mismatch' });
  }
}
// Fresh generated test keys: no private material or shared secret in the report.
for (const name of ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024']) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync(name);
  const { sharedKey, ciphertext } = crypto.encapsulate(publicKey);
  const tampered = Buffer.from(ciphertext); tampered[0] ^= 1;
  const check = crypto.decapsulate(privateKey, ciphertext);
  const rejected = crypto.decapsulate(privateKey, tampered);
  rows.push({ parameterSet: name, operation: 'generated-roundtrip-and-implicit-rejection',
    status: sharedKey.length === 32 && check.equals(sharedKey) && rejected.length === 32
      && !rejected.equals(sharedKey) ? 'pass' : 'mismatch' });
}
for (const name of ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'slh-dsa-sha2-128f']) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync(name);
  const data = Buffer.from('PST public synthetic message');
  const context = Buffer.from('PST test context');
  const signature = crypto.sign(null, data, { key: privateKey, context });
  const ok = crypto.verify(null, data, { key: publicKey, context }, signature)
    && !crypto.verify(null, data, { key: publicKey, context: Buffer.from('different') }, signature)
    && !crypto.verify(null, Buffer.from('changed'), { key: publicKey, context }, signature);
  rows.push({ parameterSet: name, operation: 'generated-sign-verify-and-negative', status: ok ? 'pass' : 'mismatch' });
}
const passed = rows.filter(r => r.status === 'pass').length;
const report = { schema: 'pst-pqc-result-v1', sourceRevision: manifest.revision,
  node: process.version, openssl: process.versions.openssl, results: rows, passed, total: rows.length,
  notAssessed: ['hybrid_protocol_vectors', 'all_parameter_sets_and_modes', 'physical_devices'],
  certification: 'not_assessed', implementationIndependence: 'not_established' };
console.log(JSON.stringify(report, null, 2));
if (passed !== rows.length) process.exitCode = 1;
