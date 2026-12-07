import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import express from 'express';

import {
  isRepositoryAllowed,
  normalizeAllowlist,
  parseAllowlistEntry,
  parseAzureDevOpsUrl,
} from '../src/lib/azureDevOps.js';
import { basicAuthHeaderValue, lsRemote, parseLsRemote, redactGitText } from '../src/lib/gitRemote.js';
import {
  AZURE_DEVOPS_CREDENTIAL_AAD,
  azureDevOpsCredentialStatus,
  azureDevOpsTokenForRepository,
  removeAzureDevOpsCredential,
  saveAzureDevOpsCredential,
  updateAzureDevOpsAllowlist,
} from '../src/lib/repositoryCredentials.js';
import { createAzureDevOpsRefsProvider } from '../src/lib/repositoryRefsAzureDevOps.js';
import { pinAzureDevOpsRevisions } from '../src/lib/scanRevisions.js';
import { decryptSecret, encryptSecret, loadSecretKey } from '../src/lib/secretBox.js';
import { repoDisplayName, repoProvider } from '../src/lib/serialize.js';
import { validateScan } from '../src/lib/validation.js';
import { createAzureDevOpsSettingsRouter } from '../src/routes/azureDevOpsSettings.js';
import { createRepositoriesRouter } from '../src/routes/repositories.js';

const TOKEN = 'abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst';
const CANONICAL = 'https://dev.azure.com/contoso/My%20Project/_git/api';

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'ado-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function memoryStore() {
  let row = null;
  return {
    rows: () => row,
    get: async () => row,
    put: async (provider, data) => {
      row = { provider, ...data, updatedAt: new Date('2026-01-01T00:00:00Z') };
      return row;
    },
    updateAllowlist: async (provider, allowlist) => {
      row = { ...row, allowlist };
      return row;
    },
    remove: async () => {
      row = null;
    },
  };
}

// ------------------------------------------------------------ URL validation

test('Azure DevOps URLs: accepted forms normalize to the canonical dev.azure.com URL', () => {
  const cases = [
    ['https://dev.azure.com/contoso/My%20Project/_git/api', CANONICAL],
    ['https://dev.azure.com/contoso/My%20Project/_git/api/', CANONICAL],
    ['https://contoso@dev.azure.com/contoso/My%20Project/_git/api', CANONICAL],
    ['https://contoso.visualstudio.com/My%20Project/_git/api', CANONICAL],
    ['https://contoso.visualstudio.com/DefaultCollection/My%20Project/_git/api', CANONICAL],
    ['  https://DEV.AZURE.COM/contoso/My Project/_git/api  ', CANONICAL],
    ['https://dev.azure.com/contoso/_git/Website', 'https://dev.azure.com/contoso/Website/_git/Website'],
    ['https://dev.azure.com/contoso/Proj/_git/my.repo-1', 'https://dev.azure.com/contoso/Proj/_git/my.repo-1'],
  ];
  for (const [input, expected] of cases) {
    const parsed = parseAzureDevOpsUrl(input);
    assert.equal(parsed.ok, true, `${input}: ${parsed.message}`);
    assert.equal(parsed.canonicalUrl, expected, input);
  }
  assert.equal(parseAzureDevOpsUrl(CANONICAL).display, 'contoso/My Project/api');
});

test('Azure DevOps URLs: unsafe or foreign forms are rejected', () => {
  const rejected = [
    ['http://dev.azure.com/contoso/p/_git/r', /https/],
    ['https://user:pat@dev.azure.com/contoso/p/_git/r', /credentials/],
    ['https://abcdefghijklmnop@dev.azure.com/contoso/p/_git/r', /credentials/],
    ['https://:secret@dev.azure.com/contoso/p/_git/r', /credentials/],
    ['https://dev.azure.com.evil.example/contoso/p/_git/r', /dev\.azure\.com/],
    ['https://evil.example/dev.azure.com/contoso/p/_git/r', /dev\.azure\.com/],
    ['https://evil.example/x.visualstudio.com/p/_git/r', /dev\.azure\.com/],
    ['https://contoso.visualstudio.com.evil.example/p/_git/r', /dev\.azure\.com/],
    ['https://dev.azure.com:8443/contoso/p/_git/r', /port/],
    ['https://dev.azure.com/contoso/p/_git/r?path=/x', /query/],
    ['https://dev.azure.com/contoso/p/_git/r#frag', /query string or fragment/],
    ['https://dev.azure.com/contoso/../_git/r', /traversal/],
    ['https://dev.azure.com/contoso/p/_git/%2e%2e', /traversal/],
    ['https://dev.azure.com/contoso/p%2Fq/_git/r', /traversal/],
    ['https://dev.azure.com/contoso/p/_git/r%5Cx', /traversal/],
    ['https://dev.azure.com/contoso/p/_git/%zz', /percent-encoding/],
    ['https://dev.azure.com/contoso/p/_git/r/extra', /Use https/],
    ['https://dev.azure.com/contoso/p/r', /Use https/],
    ['https://dev.azure.com/-bad-/p/_git/r', /organization/],
    ['https://dev.azure.com/contoso/p/_git/.hidden', /repository name/],
    ['https://dev.azure.com/contoso//_git/r', /malformed/],
    ['file:///tmp/repo', /https/],
    ['ssh://git@ssh.dev.azure.com/v3/contoso/p/r', /https/],
  ];
  for (const [input, message] of rejected) {
    const parsed = parseAzureDevOpsUrl(input);
    assert.equal(parsed.ok, false, input);
    assert.match(parsed.message, message, input);
  }
});

test('scan validation: Azure DevOps targets are canonical and GitHub behaviour is unchanged', () => {
  const base = { workflowId: 1, postScriptId: 1, model: 'm', model_provider: 'codex', harness: 'codex' };
  const fieldErrors = (body) => {
    try {
      validateScan({ ...base, ...body });
      return [];
    } catch (error) {
      return error.errors || [];
    }
  };
  const adoErrors = fieldErrors({ repo_full: 'https://contoso@dev.azure.com/contoso/My%20Project/_git/api' });
  assert.equal(
    adoErrors.some((error) => error.field.startsWith('target')),
    false
  );
  assert.match(
    fieldErrors({ repo_full: 'https://u:p@dev.azure.com/contoso/p/_git/r' }).find((e) => e.field === 'target.repo_full')
      .message,
    /credentials/
  );
  assert.match(
    fieldErrors({ repo_full: 'https://dev.azure.com.evil.example/contoso/p/_git/r' }).find(
      (e) => e.field === 'target.repo_full'
    ).message,
    /dev\.azure\.com/
  );
  assert.ok(
    fieldErrors({ repo_full: CANONICAL, commit_sha: '--upload-pack=x' }).some((e) => e.field === 'target.commit_sha')
  );
  assert.equal(
    fieldErrors({ repo_full: 'https://github.com/org/repo' }).some((e) => e.field.startsWith('target')),
    false
  );
  assert.match(
    fieldErrors({ repo_full: 'https://gitlab.com/org/repo' }).find((e) => e.field === 'target.repo_full').message,
    /GitHub/
  );
});

test('scan list shows Azure DevOps repositories as org/project/repo with the provider', () => {
  assert.equal(repoDisplayName(CANONICAL, 'remote'), 'contoso/My Project/api');
  assert.equal(repoProvider(CANONICAL, 'remote'), 'azure-devops');
  assert.equal(repoDisplayName('org/repo', 'remote'), 'org/repo');
  assert.equal(repoProvider('org/repo', 'remote'), 'github');
  assert.equal(repoProvider('folder', 'local'), 'local');
});

// ------------------------------------------------------------ allowlist

test('allowlist entries: exact repositories or an explicit project wildcard only', () => {
  assert.equal(parseAllowlistEntry('contoso/My Project/api').ok, true);
  assert.equal(parseAllowlistEntry('contoso/My%20Project/api').entry, 'contoso/My Project/api');
  assert.equal(parseAllowlistEntry('contoso/proj/*').ok, true);
  for (const bad of ['contoso/*/*', 'contoso/*', '*/proj/api', 'contoso', 'contoso/proj', 'a/b/c/d', 'https://x/y/z']) {
    assert.equal(parseAllowlistEntry(bad).ok, false, bad);
  }
  assert.deepEqual(normalizeAllowlist('contoso/p/a\n\ncontoso/P/A\ncontoso/p/b').entries, [
    'contoso/p/a',
    'contoso/p/b',
  ]);
  assert.equal(normalizeAllowlist(['contoso/p/a', 'bad']).ok, false);
});

test('allowlist matching: case and URL-encoding variants allowed; lookalikes denied', () => {
  const allowlist = ['contoso/My Project/api', 'fabrikam/tools/*'];
  const allowed = [
    'https://dev.azure.com/contoso/My%20Project/_git/api',
    'https://dev.azure.com/CONTOSO/my%20project/_git/API',
    'https://contoso.visualstudio.com/My%20Project/_git/api',
    'https://dev.azure.com/fabrikam/tools/_git/anything',
    'https://dev.azure.com/fabrikam/Tools/_git/other',
  ];
  const denied = [
    'https://dev.azure.com/contoso/My%20Project/_git/api-evil',
    'https://dev.azure.com/contoso/My%20Project/_git/ap',
    'https://dev.azure.com/contoso/My%20Project2/_git/api',
    'https://dev.azure.com/contoso2/My%20Project/_git/api',
    'https://dev.azure.com/contoso/My/_git/api',
    'https://dev.azure.com/fabrikam/tools2/_git/x',
    'https://dev.azure.com.evil.example/contoso/My%20Project/_git/api',
    'https://evil.example/contoso/My%20Project/_git/api',
  ];
  for (const url of allowed) assert.equal(isRepositoryAllowed(url, allowlist), true, url);
  for (const url of denied) assert.equal(isRepositoryAllowed(url, allowlist), false, url);
  assert.equal(isRepositoryAllowed(CANONICAL, []), false);
});

// ------------------------------------------------------------ encryption at rest

test('secret box: random key file 0600, ciphertext differs from plaintext and between runs', async (t) => {
  const dir = tempDir(t);
  const keyPath = join(dir, 'keys', 'repository-credentials.key');
  const key = await loadSecretKey({ keyPath, create: true });
  assert.equal(statSync(keyPath).mode & 0o777, 0o600);
  assert.equal((await loadSecretKey({ keyPath, create: true })).keyId, key.keyId);
  const first = encryptSecret(TOKEN, key, 'aad');
  const second = encryptSecret(TOKEN, key, 'aad');
  assert.notEqual(first.ciphertext, second.ciphertext);
  assert.notEqual(first.nonce, second.nonce);
  assert.equal(JSON.stringify(first).includes(TOKEN), false);
  assert.equal(JSON.stringify(first).includes(Buffer.from(TOKEN).toString('base64')), false);
  assert.equal(decryptSecret(first, key, 'aad'), TOKEN);
});

test('secret box: tampering, wrong key, wrong purpose and a missing or open key file fail closed', async (t) => {
  const dir = tempDir(t);
  const key = await loadSecretKey({ keyPath: join(dir, 'a.key'), create: true });
  const other = await loadSecretKey({ keyPath: join(dir, 'b.key'), create: true });
  const sealed = encryptSecret(TOKEN, key, 'aad');
  const flip = (b64) => {
    const bytes = Buffer.from(b64, 'base64');
    bytes[0] ^= 1;
    return bytes.toString('base64');
  };
  assert.throws(() => decryptSecret({ ...sealed, ciphertext: flip(sealed.ciphertext) }, key, 'aad'), /decrypted/);
  assert.throws(() => decryptSecret({ ...sealed, authTag: flip(sealed.authTag) }, key, 'aad'), /decrypted/);
  assert.throws(() => decryptSecret({ ...sealed, nonce: flip(sealed.nonce) }, key, 'aad'), /decrypted/);
  assert.throws(() => decryptSecret(sealed, key, 'other-purpose'), /decrypted/);
  assert.throws(() => decryptSecret(sealed, other, 'aad'), /different key/);
  assert.throws(() => decryptSecret(sealed, { ...other, keyId: key.keyId }, 'aad'), /decrypted/);
  await assert.rejects(loadSecretKey({ keyPath: join(dir, 'missing.key') }), /missing/);
  const open = join(dir, 'open.key');
  writeFileSync(open, `${Buffer.alloc(32, 1).toString('base64')}\n`);
  chmodSync(open, 0o644);
  await assert.rejects(loadSecretKey({ keyPath: open }), /owner only/);
});

test('stored credential: encrypted in the store, never in status, scoped by the allowlist', async (t) => {
  const dir = tempDir(t);
  const store = memoryStore();
  const options = { store, keyPath: join(dir, 'k.key') };
  await assert.rejects(azureDevOpsTokenForRepository(CANONICAL, options), /No Azure DevOps token/);
  await assert.rejects(saveAzureDevOpsCredential({ token: TOKEN, allowlist: [] }, options), /Validation/);
  await assert.rejects(saveAzureDevOpsCredential({ token: 'short', allowlist: ['contoso/p/r'] }, options));
  const status = await saveAzureDevOpsCredential({ token: TOKEN, allowlist: ['contoso/My Project/api'] }, options);
  assert.deepEqual(status, {
    provider: 'azure-devops',
    configured: true,
    allowlist: ['contoso/My Project/api'],
    updatedAt: store.rows().updatedAt,
  });
  const serializedRow = JSON.stringify(store.rows());
  assert.equal(serializedRow.includes(TOKEN), false);
  assert.equal(serializedRow.includes(basicAuthHeaderValue(TOKEN).slice(6)), false);
  assert.equal(JSON.stringify(await azureDevOpsCredentialStatus(options)).includes(TOKEN.slice(-4)), false);
  assert.equal(await azureDevOpsTokenForRepository(CANONICAL, options), TOKEN);
  await assert.rejects(
    azureDevOpsTokenForRepository('https://dev.azure.com/contoso/My%20Project/_git/other', options),
    (error) => error.code === 'azure_devops_repository_not_allowed'
  );
  await updateAzureDevOpsAllowlist(['contoso/My Project/other'], options);
  await assert.rejects(azureDevOpsTokenForRepository(CANONICAL, options), /allowlist/);
  // A tampered row or a replaced key file fails closed.
  store.rows().ciphertext = Buffer.from('tampered-ciphertext').toString('base64');
  await assert.rejects(
    azureDevOpsTokenForRepository('https://dev.azure.com/contoso/My%20Project/_git/other', options),
    (error) => error.code === 'credential_undecryptable' && !String(error.message).includes(TOKEN)
  );
  assert.equal((await removeAzureDevOpsCredential(options)).configured, false);
  assert.equal(AZURE_DEVOPS_CREDENTIAL_AAD, 'open-kritt/repository-credential/azure-devops/v1');
});

test('settings API never returns the token', async (t) => {
  const dir = tempDir(t);
  const store = memoryStore();
  const options = { store, keyPath: join(dir, 'k.key') };
  const router = createAzureDevOpsSettingsRouter({
    status: () => azureDevOpsCredentialStatus(options),
    save: (body) => saveAzureDevOpsCredential(body, options),
    updateAllowlist: (allowlist) => updateAzureDevOpsAllowlist(allowlist, options),
    remove: () => removeAzureDevOpsCredential(options),
  });
  const app = express();
  app.use(express.json());
  app.use(router);
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const url = `http://127.0.0.1:${server.address().port}/`;
  const put = await fetch(url, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ token: TOKEN, allowlist: ['contoso/p/r'] }),
  });
  const putText = await put.text();
  assert.equal(put.status, 200);
  assert.equal(put.headers.get('cache-control'), 'no-store');
  assert.equal(putText.includes(TOKEN), false);
  assert.equal(JSON.parse(putText).configured, true);
  const get = await (await fetch(url)).text();
  assert.equal(get.includes(TOKEN), false);
  assert.deepEqual(JSON.parse(get).allowlist, ['contoso/p/r']);
  const del = await (await fetch(url, { method: 'DELETE' })).json();
  assert.equal(del.configured, false);
});

// ------------------------------------------------------------ git ls-remote

test('ls-remote parser: branches, peeled tags, default branch; malformed lines ignored', () => {
  const a = 'a'.repeat(40);
  const b = 'b'.repeat(40);
  const c = 'c'.repeat(40);
  const d = 'd'.repeat(40);
  const output = [
    'ref: refs/heads/main\tHEAD',
    `${a}\tHEAD`,
    `${a}\trefs/heads/main`,
    `${b}\trefs/heads/feature/x`,
    `${c}\trefs/tags/v1`,
    `${d}\trefs/tags/v1^{}`,
    `${b}\trefs/tags/light`,
    `${a}\trefs/heads/bad name`,
    `${a}\trefs/heads/../escape`,
    'garbage line',
    `zzzz\trefs/heads/nope`,
    `${a}\trefs/pull/1/head`,
  ].join('\n');
  assert.deepEqual(parseLsRemote(output), {
    branches: [
      { name: 'feature/x', commit: b },
      { name: 'main', commit: a },
    ],
    tags: [
      { name: 'light', commit: b },
      { name: 'v1', commit: d },
    ],
    defaultBranch: 'main',
    headCommit: a,
  });
});

function fixtureRepository(dir) {
  const work = join(dir, 'work');
  const bare = join(dir, 'remote.git');
  const git = (cwd, ...args) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@x', '-c', 'commit.gpgsign=false', ...args], {
      cwd,
      encoding: 'utf8',
    }).trim();
  execFileSync('git', ['init', '-q', '-b', 'main', work]);
  writeFileSync(join(work, 'a.txt'), 'one\n');
  git(work, 'add', '.');
  git(work, 'commit', '-qm', 'one');
  const first = git(work, 'rev-parse', 'HEAD');
  git(work, 'tag', '-a', 'v1', '-m', 'v1');
  git(work, 'checkout', '-qb', 'develop');
  writeFileSync(join(work, 'a.txt'), 'two\n');
  git(work, 'commit', '-qam', 'two');
  const second = git(work, 'rev-parse', 'HEAD');
  git(work, 'checkout', '-q', 'main');
  execFileSync('git', ['clone', '-q', '--bare', work, bare]);
  return { bare, first, second };
}

test('ls-remote against a local fixture lists refs and resolves branch, tag and SHA', async (t) => {
  const dir = tempDir(t);
  const { bare, first, second } = fixtureRepository(dir);
  const fileUrl = `file://${bare}`;
  const provider = createAzureDevOpsRefsProvider({
    tokenForRepository: async () => TOKEN,
    // Test-only transport: map the canonical URL onto the local bare repository.
    lsRemote: (url, options) => lsRemote(fileUrl, { ...options, allowFileProtocol: true }),
  });
  const refs = await provider.listRepositoryRefs(CANONICAL);
  assert.equal(refs.defaultBranch, 'main');
  assert.deepEqual(
    refs.branches.map((b) => b.name),
    ['develop', 'main']
  );
  assert.deepEqual(refs.tags, [{ name: 'v1', commit: first }]);
  assert.deepEqual(await provider.resolveRepositoryRef(CANONICAL, 'develop'), {
    commit: second,
    ref: 'develop',
    kind: 'branch',
  });
  assert.deepEqual(await provider.resolveRepositoryRef(CANONICAL, 'v1'), { commit: first, ref: 'v1', kind: 'tag' });
  assert.deepEqual(await provider.resolveRepositoryRef(CANONICAL, 'refs/heads/main'), {
    commit: first,
    ref: 'main',
    kind: 'branch',
  });
  assert.equal((await provider.resolveRepositoryRef(CANONICAL, first.toUpperCase())).commit, first);
  assert.equal((await provider.resolveRepositoryRef(CANONICAL, 'HEAD')).ref, 'main');
  await assert.rejects(provider.resolveRepositoryRef(CANONICAL, first.slice(0, 10)), /full 40-character/);
  await assert.rejects(provider.resolveRepositoryRef(CANONICAL, 'nope'), (error) => error.code === 'ref_not_found');
  assert.deepEqual(await provider.testConnection(CANONICAL), { ok: true, defaultBranch: 'main' });
  // Production never allows file://.
  await assert.rejects(lsRemote(fileUrl), /https/);
});

test('ls-remote passes the token only as an env header, never on the command line', async (t) => {
  const dir = tempDir(t);
  const record = join(dir, 'record.json');
  const fakeGit = join(dir, 'fake-git');
  writeFileSync(
    fakeGit,
    `#!/usr/bin/env node\nrequire('fs').writeFileSync(${JSON.stringify(record)}, JSON.stringify({ argv: process.argv.slice(2), env: process.env }));\nprocess.stderr.write('fatal: Authentication failed; header Authorization: ${basicAuthHeaderValue(TOKEN)} token ${TOKEN}\\n');\nprocess.exit(128);\n`
  );
  chmodSync(fakeGit, 0o700);
  const error = await lsRemote(CANONICAL, { token: TOKEN, gitBinary: fakeGit }).catch((caught) => caught);
  assert.equal(error.code, 'git_remote_auth_failed');
  assert.equal(String(error.message).includes(TOKEN), false);
  const { argv, env } = JSON.parse(readFileSync(record, 'utf8'));
  assert.equal(JSON.stringify(argv).includes(TOKEN), false);
  assert.equal(JSON.stringify(argv).includes(basicAuthHeaderValue(TOKEN)), false);
  assert.deepEqual(argv, ['ls-remote', '--symref', CANONICAL, 'HEAD', 'refs/heads/*', 'refs/tags/*']);
  const config = {};
  for (let i = 0; i < Number(env.GIT_CONFIG_COUNT); i += 1)
    config[env[`GIT_CONFIG_KEY_${i}`]] = env[`GIT_CONFIG_VALUE_${i}`];
  assert.equal(config[`http.${CANONICAL}.extraHeader`], `Authorization: ${basicAuthHeaderValue(TOKEN)}`);
  assert.equal(config['protocol.file.allow'], 'never');
  assert.equal(config['core.hooksPath'], '/dev/null');
  assert.equal(config['credential.helper'], '');
  assert.equal(env.GIT_CONFIG_GLOBAL, '/dev/null');
  assert.equal(env.GIT_CONFIG_NOSYSTEM, '1');
  assert.equal(env.GIT_TERMINAL_PROMPT, '0');
  assert.equal(env.AZURE_DEVOPS_PAT, undefined);
});

test('git error text is redacted (token, Basic header, URL credentials)', () => {
  const text = `fatal: Authorization: ${basicAuthHeaderValue(TOKEN)} ${TOKEN} https://u:${TOKEN}@dev.azure.com/x`;
  const redacted = redactGitText(text, [TOKEN]);
  assert.equal(redacted.includes(TOKEN), false);
  assert.equal(redacted.includes(Buffer.from(`:${TOKEN}`).toString('base64')), false);
});

// ------------------------------------------------------------ routes + scan pinning

test('repository routes return { error, code } and never echo the token', async (t) => {
  const router = createRepositoriesRouter({
    listRefs: async () => ({ branches: [], tags: [], defaultBranch: null }),
    resolveRef: async () => {
      const error = new Error('This repository is not on the Azure DevOps allowlist.');
      error.code = 'azure_devops_repository_not_allowed';
      error.status = 403;
      throw error;
    },
    testConnection: async () => ({ ok: true, defaultBranch: 'main' }),
  });
  const app = express();
  app.use(express.json());
  app.use(router);
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (path, body) =>
    fetch(`${base}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
  const denied = await post('/resolve-ref', { repository: CANONICAL, ref: 'main' });
  assert.equal(denied.status, 403);
  assert.deepEqual(await denied.json(), {
    error: 'This repository is not on the Azure DevOps allowlist.',
    code: 'azure_devops_repository_not_allowed',
  });
  assert.deepEqual(await (await post('/test-connection', { repository: CANONICAL })).json(), {
    ok: true,
    defaultBranch: 'main',
  });
  assert.equal((await post('/refs', {})).status, 400);
});

test('new Azure DevOps scans are pinned to the resolved 40-hex commit', async () => {
  const sha = 'f'.repeat(40);
  const calls = [];
  const valid = {
    repoKind: 'remote',
    repoProvider: 'azure-devops',
    repoFull: CANONICAL,
    commitSha: 'HEAD',
    dependencies: [
      { kind: 'remote', provider: 'azure-devops', repoFull: CANONICAL, commitSha: 'v1' },
      { kind: 'remote', repoFull: 'org/repo', commitSha: 'HEAD' },
    ],
  };
  const pinned = await pinAzureDevOpsRevisions(valid, {
    resolveRef: async (repository, ref) => {
      calls.push([repository, ref]);
      return { commit: sha, ref, kind: 'branch' };
    },
  });
  assert.equal(pinned.commitSha, sha);
  assert.equal(pinned.dependencies[0].commitSha, sha);
  assert.equal(pinned.dependencies[1].commitSha, 'HEAD');
  assert.deepEqual(calls, [
    [CANONICAL, 'HEAD'],
    [CANONICAL, 'v1'],
  ]);
  await assert.rejects(
    pinAzureDevOpsRevisions(valid, {
      resolveRef: async () => {
        throw new Error('This repository is not on the Azure DevOps allowlist.');
      },
    }),
    (error) => error.errors?.[0]?.field === 'target.commit_sha'
  );
});
