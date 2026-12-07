import assert from 'node:assert/strict';
import test from 'node:test';

import {
  isFullCommitSha,
  listRepositoryRefs,
  parseLsRemote,
  providerFor,
  RepositoryRefError,
  resolveRepositoryRef,
  testRepositoryConnection,
} from '../src/lib/repositoryRefs.js';

const A = 'a'.repeat(40);
const B = 'b'.repeat(40);
const C = 'c'.repeat(40);
const D = 'd'.repeat(40);

const LS_REMOTE = [
  'ref: refs/heads/main\tHEAD',
  `${A}\tHEAD`,
  `${A}\trefs/heads/main`,
  `${B}\trefs/heads/release/1.x`,
  `${C}\trefs/tags/v1.0`,
  `${D}\trefs/tags/v1.0^{}`,
  `${B}\trefs/tags/main`,
  `${A}\trefs/pull/1/head`,
  'garbage line',
  `${A} refs/heads/space-separated`,
].join('\n');

function fakeGit(output = LS_REMOTE, calls = []) {
  return async (args) => {
    calls.push(args);
    if (output instanceof Error) throw output;
    return output;
  };
}

test('parseLsRemote reads branches, peeled tags and the default branch and ignores anything else', () => {
  const parsed = parseLsRemote(LS_REMOTE);
  assert.deepEqual(parsed.branches, [
    { name: 'main', commit: A },
    { name: 'release/1.x', commit: B },
  ]);
  assert.deepEqual(parsed.tags, [
    { name: 'main', commit: B },
    { name: 'v1.0', commit: D },
  ]);
  assert.equal(parsed.defaultBranch, 'main');
  assert.deepEqual(parseLsRemote(''), { branches: [], tags: [], defaultBranch: null });
});

test('providerFor accepts GitHub repositories only', () => {
  assert.deepEqual(providerFor('https://github.com/org/app.git'), { provider: 'github', repoFull: 'org/app' });
  assert.deepEqual(providerFor('org/app'), { provider: 'github', repoFull: 'org/app' });
  assert.throws(
    () => providerFor(''),
    (error) => error.code === 'repository_required'
  );
  assert.throws(
    () => providerFor('https://example.com/a/b'),
    (error) => error.code === 'repository_unsupported'
  );
});

test('listRepositoryRefs runs ls-remote over HTTPS with the URL after --', async () => {
  const calls = [];
  const refs = await listRepositoryRefs('org/app', { runGit: fakeGit(LS_REMOTE, calls) });
  assert.equal(refs.defaultBranch, 'main');
  assert.equal(refs.branches.length, 2);
  assert.equal(refs.truncated, false);
  assert.deepEqual(calls[0].slice(0, 4), ['ls-remote', '--symref', '--', 'https://github.com/org/app.git']);
});

test('resolveRepositoryRef pins branches, tags, HEAD and full commits', async () => {
  const runGit = fakeGit();
  assert.deepEqual(await resolveRepositoryRef('org/app', 'release/1.x', { runGit }), {
    commit: B,
    ref: 'release/1.x',
    kind: 'branch',
  });
  // Annotated tags resolve to the commit they point at.
  assert.deepEqual(await resolveRepositoryRef('org/app', 'v1.0', { runGit }), { commit: D, ref: 'v1.0', kind: 'tag' });
  // git's order without a hint: the tag wins; the picker's hint selects the branch.
  assert.equal((await resolveRepositoryRef('org/app', 'main', { runGit })).kind, 'tag');
  assert.deepEqual(await resolveRepositoryRef('org/app', 'main', { kind: 'branch', runGit }), {
    commit: A,
    ref: 'main',
    kind: 'branch',
  });
  assert.deepEqual(await resolveRepositoryRef('org/app', '', { runGit }), { commit: A, ref: 'main', kind: 'branch' });
  const calls = [];
  const upper = 'ABCDEF0123'.repeat(4);
  assert.deepEqual(await resolveRepositoryRef('org/app', upper, { runGit: fakeGit(LS_REMOTE, calls) }), {
    commit: upper.toLowerCase(),
    ref: upper.toLowerCase(),
    kind: 'commit',
  });
  assert.equal(calls.length, 0, 'a full commit needs no network call');
});

test('resolveRepositoryRef rejects unknown or unsafe refs and maps git failures to stable codes', async () => {
  await assert.rejects(resolveRepositoryRef('org/app', 'nope', { runGit: fakeGit() }), (error) => {
    assert.ok(error instanceof RepositoryRefError);
    assert.equal(error.code, 'ref_not_found');
    return true;
  });
  for (const ref of ['--upload-pack=x', 'a..b', 'a b', 'x\ny']) {
    await assert.rejects(
      resolveRepositoryRef('org/app', ref, { runGit: fakeGit() }),
      (error) => error.code === 'ref_invalid'
    );
  }
  await assert.rejects(
    resolveRepositoryRef('org/app', 'main', { runGit: fakeGit(new Error('git failed')) }),
    (error) => error.code === 'repository_unavailable' && !error.message.includes('git failed')
  );
  await assert.rejects(
    listRepositoryRefs('org/app', { runGit: fakeGit(new Error('timeout')) }),
    (error) => error.code === 'repository_timeout' && error.status === 504
  );
  assert.equal(isFullCommitSha('HEAD'), false);
  assert.equal(isFullCommitSha(A), true);
});

test('Azure DevOps repositories go to the Azure DevOps provider; a kind hint qualifies the ref', async () => {
  const ado = 'https://dev.azure.com/contoso/Orders/_git/api';
  const calls = [];
  const azureDevOps = {
    listRepositoryRefs: async (repository) => {
      calls.push(['list', repository]);
      return { branches: [], tags: [], defaultBranch: null };
    },
    resolveRepositoryRef: async (repository, ref) => {
      calls.push(['resolve', repository, ref]);
      return { commit: A, ref, kind: 'branch' };
    },
    testConnection: async (repository) => {
      calls.push(['test', repository]);
      return { ok: true };
    },
  };
  const runGit = async () => assert.fail('the GitHub git runner is not used for Azure DevOps');
  assert.equal(providerFor(ado).provider, 'azure-devops');
  await listRepositoryRefs(ado, { azureDevOps, runGit });
  await resolveRepositoryRef(ado, 'release', { kind: 'tag', azureDevOps, runGit });
  await resolveRepositoryRef(ado, 'main', { azureDevOps, runGit });
  await resolveRepositoryRef(ado, A, { kind: 'branch', azureDevOps, runGit });
  await testRepositoryConnection(ado, { azureDevOps, runGit });
  assert.deepEqual(calls, [
    ['list', ado],
    ['resolve', ado, 'refs/tags/release'],
    ['resolve', ado, 'main'],
    ['resolve', ado, A],
    ['test', ado],
  ]);
  // Lookalike hosts are still routed to the Azure DevOps provider, which refuses them (fail closed).
  assert.equal(providerFor('https://dev.azure.com.evil.example/x/y/_git/z').provider, 'azure-devops');
});

test('GitHub connection test lists the refs once', async () => {
  const result = await testRepositoryConnection('org/repo', { runGit: async () => LS_REMOTE });
  assert.deepEqual(result, { ok: true, defaultBranch: 'main' });
});
