// Decrypt one stored repository credential (AES-256-GCM) for the engine.
//
// The engine has no AES-GCM primitive in its Python dependencies, so it runs
// this script with Node's built-in crypto. Input (stdin, JSON): keyPath, aad and
// the stored record {algorithm, keyId, nonce, ciphertext, authTag}. Output: the
// plaintext on stdout, nothing else. Errors print a fixed message to stderr and
// never include key or plaintext material. Same format as
// backend/src/lib/secretBox.js.

import { createDecipheriv, createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';

function fail(message) {
  process.stderr.write(`${message}\n`);
  process.exit(2);
}

let input;
try {
  input = JSON.parse(readFileSync(0, 'utf8'));
} catch {
  fail('invalid input');
}
const { keyPath, aad, record } = input || {};
if (!record || record.algorithm !== 'aes-256-gcm') fail('unknown credential format');
let key;
try {
  const info = statSync(keyPath);
  if (!info.isFile() || info.mode & 0o077) fail('credential key file must be a regular file with mode 0600');
  key = Buffer.from(readFileSync(keyPath, 'utf8').trim(), 'base64');
} catch {
  fail('credential key file is missing or unreadable');
}
if (key.length !== 32) fail('credential key file is invalid');
if (createHash('sha256').update(key).digest('hex').slice(0, 16) !== record.keyId) {
  fail('credential was encrypted with a different key');
}
try {
  const nonce = Buffer.from(record.nonce, 'base64');
  const tag = Buffer.from(record.authTag, 'base64');
  if (nonce.length !== 12 || tag.length !== 16) throw new Error('sizes');
  const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  decipher.setAAD(Buffer.from(String(aad), 'utf8'));
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(Buffer.from(record.ciphertext, 'base64')), decipher.final()]);
  process.stdout.write(plaintext.toString('utf8'));
} catch {
  fail('credential could not be decrypted');
}
