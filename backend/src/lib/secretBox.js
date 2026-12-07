// Encryption at rest for stored repository credentials.
//
// AES-256-GCM with a random 256-bit key that is generated on first use and kept
// in an owner-only (0600) key file outside the database. The database stores
// only the key id, a random 96-bit nonce per value, the ciphertext and the GCM
// tag, so a database dump alone does not reveal the secret. Losing the key file
// means the token must be entered again. The engine decrypts the same format in
// engine/open_kritt_engine/secret_box_decrypt.mjs; keep both in sync.

import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { chmod, mkdir, open, readFile, stat } from 'node:fs/promises';
import { dirname } from 'node:path';

export const REPOSITORY_CREDENTIAL_KEY_PATH =
  process.env.OPEN_KRITT_REPOSITORY_CREDENTIAL_KEY_PATH || '/secret-keys/repository-credentials.key';
export const SECRET_BOX_ALGORITHM = 'aes-256-gcm';
const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

export class SecretBoxError extends Error {
  constructor(message, code = 'credential_key_error') {
    super(message);
    this.name = 'SecretBoxError';
    this.code = code;
  }
}

export function secretKeyId(key) {
  return createHash('sha256').update(key).digest('hex').slice(0, 16);
}

function parseKey(text) {
  const key = Buffer.from(`${text}`.trim(), 'base64');
  if (key.length !== KEY_BYTES) throw new SecretBoxError('The credential encryption key file is invalid.');
  return key;
}

async function readKeyFile(keyPath) {
  const info = await stat(keyPath);
  if (!info.isFile()) throw new SecretBoxError('The credential encryption key path is not a file.');
  if (info.mode & 0o077) {
    throw new SecretBoxError('The credential encryption key file must be readable by its owner only (mode 0600).');
  }
  return parseKey(await readFile(keyPath, 'utf8'));
}

// Load the key; with `create`, generate it on first use (exclusive create, so
// concurrent first uses agree on one key).
export async function loadSecretKey({ keyPath = REPOSITORY_CREDENTIAL_KEY_PATH, create = false } = {}) {
  try {
    const key = await readKeyFile(keyPath);
    return { key, keyId: secretKeyId(key) };
  } catch (error) {
    if (error?.code !== 'ENOENT') {
      if (error instanceof SecretBoxError) throw error;
      throw new SecretBoxError('The credential encryption key file could not be read.');
    }
    if (!create) throw new SecretBoxError('The credential encryption key file is missing.', 'credential_key_missing');
  }
  await mkdir(dirname(keyPath), { recursive: true, mode: 0o700 });
  const key = randomBytes(KEY_BYTES);
  let handle;
  try {
    handle = await open(keyPath, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL, 0o600);
    await handle.writeFile(`${key.toString('base64')}\n`, 'utf8');
    await handle.sync();
  } catch (error) {
    if (error?.code === 'EEXIST') return loadSecretKey({ keyPath, create: false });
    throw new SecretBoxError('The credential encryption key file could not be created.');
  } finally {
    await handle?.close();
  }
  await chmod(keyPath, 0o600);
  return { key, keyId: secretKeyId(key) };
}

export function encryptSecret(plaintext, { key, keyId }, aad) {
  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv(SECRET_BOX_ALGORITHM, key, nonce, { authTagLength: TAG_BYTES });
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(`${plaintext}`, 'utf8')), cipher.final()]);
  return {
    algorithm: SECRET_BOX_ALGORITHM,
    keyId,
    nonce: nonce.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
    authTag: cipher.getAuthTag().toString('base64'),
  };
}

// Fails closed: a different key, a modified ciphertext/nonce/tag/aad all throw.
export function decryptSecret(record, { key, keyId }, aad) {
  if (!record || record.algorithm !== SECRET_BOX_ALGORITHM) {
    throw new SecretBoxError('The stored credential uses an unknown format.', 'credential_undecryptable');
  }
  if (record.keyId !== keyId) {
    throw new SecretBoxError(
      'The stored credential was encrypted with a different key. Enter the token again in Settings.',
      'credential_undecryptable'
    );
  }
  try {
    const nonce = Buffer.from(record.nonce, 'base64');
    const tag = Buffer.from(record.authTag, 'base64');
    if (nonce.length !== NONCE_BYTES || tag.length !== TAG_BYTES) throw new Error('bad sizes');
    const decipher = createDecipheriv(SECRET_BOX_ALGORITHM, key, nonce, { authTagLength: TAG_BYTES });
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(Buffer.from(record.ciphertext, 'base64')), decipher.final()]).toString(
      'utf8'
    );
  } catch {
    throw new SecretBoxError(
      'The stored credential could not be decrypted. Enter the token again in Settings.',
      'credential_undecryptable'
    );
  }
}
