#!/usr/bin/env node
/** Independent fixture verifier via Node's standard crypto module. */
import { openSync, readSync, closeSync } from 'node:fs';
import { createCipheriv, createDecipheriv, hkdfSync } from 'node:crypto';
import { TextDecoder } from 'node:util';

const MAX_FILE = 1024 * 1024;
const common = ['id','algorithm','operation'];
const gcm = [...common,'key','nonce','aad','ciphertext','tag'];
const hkdf = [...common,'ikm','salt','info','length','okm'];
function requireFields(obj, keys) {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj) ||
      Object.keys(obj).length !== keys.length || keys.some(k => !Object.hasOwn(obj,k))) {
    throw new Error(`expected exactly fields ${keys.join(', ')}`);
  }
}
function hexBytes(value, name, size) {
  if (typeof value !== 'string' || value.length % 2 || /[^0-9a-fA-F]/.test(value))
    throw new Error(`${name}: expected even-length hexadecimal string`);
  const b = Buffer.from(value, 'hex');
  if (size !== undefined && b.length !== size) throw new Error(`${name}: expected ${size} bytes`);
  return b;
}
function validateCase(c) {
  if (!c || typeof c !== 'object' || Array.isArray(c)) throw new Error('case must be an object');
  if (typeof c.id !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,79}$/.test(c.id) || /\s/.test(c.id))
    throw new Error('invalid case id');
  if (c.algorithm === 'aes-256-gcm') {
    if (!['roundtrip','reject'].includes(c.operation)) throw new Error('unsupported AES-GCM operation');
    requireFields(c, c.operation === 'roundtrip' ? [...gcm,'plaintext'] : gcm);
    hexBytes(c.key,'key',32); hexBytes(c.nonce,'nonce',12); hexBytes(c.tag,'tag',16);
    for (const k of ['aad','ciphertext']) hexBytes(c[k],k);
    if (c.operation === 'roundtrip') hexBytes(c.plaintext,'plaintext');
  } else if (c.algorithm === 'hkdf-sha256') {
    requireFields(c, hkdf);
    if (c.operation !== 'derive') throw new Error('unsupported HKDF operation');
    if (!Number.isInteger(c.length) || c.length < 1 || c.length > 8160)
      throw new Error('length must be an integer 1..8160');
    for (const k of ['ikm','salt','info']) hexBytes(c[k],k);
    if (hexBytes(c.info,'info').length > 1024) throw new Error('info exceeds 1024 bytes');
    hexBytes(c.okm,'okm',c.length);
  } else throw new Error('unsupported algorithm');
}
// JSON.parse validates syntax but silently accepts repeated object members.
// Scan valid JSON tokens, decoding keys so escaped spellings compare equally.
function parseUniqueJSON(text) {
  const doc = JSON.parse(text);
  const frames = [];
  for (const match of text.matchAll(/"(?:[^"\\]|\\.)*"|[{}\[\]:]/gs)) {
    const token = match[0];
    if (token === '{') frames.push(new Set());
    else if (token === '[') frames.push(null);
    else if (token === '}' || token === ']') frames.pop();
    else if (token.startsWith('"') && frames.at(-1) instanceof Set) {
      let end = match.index + token.length;
      while (/[ \t\r\n]/.test(text[end] ?? '')) end++;
      if (text[end] === ':') {
        const key = JSON.parse(token);
        const seen = frames.at(-1);
        if (seen.has(key)) throw new Error('duplicate JSON object member');
        seen.add(key);
      }
    }
  }
  return doc;
}
function loadSuite(path) {
  const fd = openSync(path, 'r');
  const buffer = Buffer.alloc(MAX_FILE + 1);
  let count = 0;
  try {
    while (count < buffer.length) {
      const n = readSync(fd,buffer,count,buffer.length-count,null);
      if (!n) break;
      count += n;
    }
  } finally { closeSync(fd); }
  if (count > MAX_FILE) throw new Error('fixture exceeds 1 MiB');
  const doc = parseUniqueJSON(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(buffer.subarray(0,count)));
  requireFields(doc, ['schema','cases']);
  if (doc.schema !== 'pst-fixtures-v1') throw new Error('unsupported schema');
  if (!Array.isArray(doc.cases) || doc.cases.length < 1 || doc.cases.length > 1000)
    throw new Error('expected 1..1000 cases');
  const ids = new Set();
  for (const c of doc.cases) {
    validateCase(c);
    if (ids.has(c.id)) throw new Error(`duplicate case id: ${c.id}`);
    ids.add(c.id);
  }
  return doc.cases;
}
function verifyCase(c) {
  const get = k => Buffer.from(c[k], 'hex');
  if (c.algorithm === 'hkdf-sha256') {
    const out = Buffer.from(hkdfSync('sha256',get('ikm'),get('salt'),get('info'),c.length));
    return out.equals(get('okm'));
  }
  if (c.operation === 'roundtrip') {
    const cipher = createCipheriv('aes-256-gcm',get('key'),get('nonce'),{authTagLength:16});
    cipher.setAAD(get('aad'));
    const ct = Buffer.concat([cipher.update(get('plaintext')),cipher.final()]);
    if (!ct.equals(get('ciphertext')) || !cipher.getAuthTag().equals(get('tag'))) return false;
  }
  const decipher = createDecipheriv('aes-256-gcm',get('key'),get('nonce'),{authTagLength:16});
  decipher.setAAD(get('aad'));
  decipher.setAuthTag(get('tag'));
  const prefix = decipher.update(get('ciphertext'));
  let suffix;
  try { suffix = decipher.final(); }
  catch (error) {
    // A rejected tag is expected only for negative fixtures. Setup errors are not passes.
    if (error.message === 'Unsupported state or unable to authenticate data') return c.operation === 'reject';
    throw error;
  }
  return c.operation === 'roundtrip' && Buffer.concat([prefix,suffix]).equals(get('plaintext'));
}
function main(args) {
  const json = args.includes('--json');
  const paths = args.filter(x => x !== '--json');
  if (paths.length !== 1 || paths[0].startsWith('-')) {
    console.error('Usage: node verify.mjs <fixture.json> [--json]');
    return 2;
  }
  let cases, report;
  try {
    cases = loadSuite(paths[0]);
  } catch(error) {
    console.error('Invalid fixture: ' + error.message);
    return 2;
  }
  try {
    const results = cases.map(c => ({id:c.id,pass:verifyCase(c)}));
    const passed = results.filter(r=>r.pass).length;
    report = {schema:'pst-report-v1',total:results.length,passed,failed:results.length-passed,results};
  } catch(error) {
    console.error('Backend error: ' + error.message);
    return 2;
  }
  if (json) console.log(JSON.stringify(report));
  else {
    for (const r of report.results) console.log(`${r.pass?'PASS':'FAIL'} ${r.id}`);
    console.log(`${report.passed}/${report.total} cases passed`);
  }
  return report.failed ? 1 : 0;
}
process.exitCode = main(process.argv.slice(2));
