import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { parseArgs, snapshotLocalRepo, stripUrlCredentials } from './snapshot-local-repo.mjs';

const SCRIPT = fileURLToPath(new URL('./snapshot-local-repo.mjs', import.meta.url));
const FAKE_TOKEN = ['fake', 'token', 'value'].join('-');

function git(cwd, ...args) {
  return execFileSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'test',
      GIT_AUTHOR_EMAIL: 'test@example.invalid',
      GIT_COMMITTER_NAME: 'test',
      GIT_COMMITTER_EMAIL: 'test@example.invalid',
      GIT_CONFIG_NOSYSTEM: '1',
    },
  }).trim();
}

function fixtureRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'snapshot-test-'));
  const repo = path.join(root, 'orders-service');
  fs.mkdirSync(path.join(repo, 'src', 'Api'), { recursive: true });
  git(repo, 'init', '-q');
  git(repo, 'config', 'commit.gpgsign', 'false');
  fs.writeFileSync(path.join(repo, '.gitignore'), 'bin/\nobj/\nlocal.settings\n');
  fs.writeFileSync(path.join(repo, 'src', 'Api', 'Program.txt'), 'first\n');
  git(repo, 'add', '-A');
  git(repo, 'commit', '-q', '-m', 'first');
  const first = git(repo, 'rev-parse', 'HEAD');
  fs.writeFileSync(path.join(repo, 'src', 'Api', 'Program.txt'), 'second\n');
  fs.writeFileSync(path.join(repo, 'README.txt'), 'docs\n');
  git(repo, 'add', '-A');
  git(repo, 'commit', '-q', '-m', 'second');
  // Untracked, ignored and uncommitted changes must never reach the snapshot.
  fs.mkdirSync(path.join(repo, 'bin', 'Debug'), { recursive: true });
  fs.writeFileSync(path.join(repo, 'bin', 'Debug', 'build-output.txt'), 'generated\n');
  fs.writeFileSync(path.join(repo, 'local.settings'), 'not committed\n');
  fs.writeFileSync(path.join(repo, 'untracked.txt'), 'scratch\n');
  fs.writeFileSync(path.join(repo, 'README.txt'), 'edited but not committed\n');
  git(
    repo,
    'remote',
    'add',
    'origin',
    `https://user:${FAKE_TOKEN}@git.example.invalid/org/project/_git/orders-service`
  );
  return { root, repo, first };
}

test('strips credentials from remote URLs', () => {
  assert.equal(
    stripUrlCredentials(`https://user:${FAKE_TOKEN}@git.example.invalid/org/repo`),
    'https://git.example.invalid/org/repo'
  );
  assert.equal(
    stripUrlCredentials(`https://${FAKE_TOKEN}@git.example.invalid/org/repo`),
    'https://git.example.invalid/org/repo'
  );
  assert.equal(
    stripUrlCredentials(`https://git.example.invalid/org/repo?token=${FAKE_TOKEN}&ref=main`),
    'https://git.example.invalid/org/repo?ref=main'
  );
  assert.equal(stripUrlCredentials('git@git.example.invalid:org/repo.git'), 'git.example.invalid:org/repo.git');
  assert.equal(stripUrlCredentials(''), null);
});

test('parses required arguments', () => {
  assert.deepEqual(parseArgs(['--repo', 'a', '--commit=b', '--out', 'c']), { repo: 'a', commit: 'b', out: 'c' });
  assert.throws(() => parseArgs(['--repo', 'a']), /--commit is required/);
  assert.throws(() => parseArgs(['--bogus']), /Unknown argument/);
});

test('exports only the tracked files of the requested commit with a manifest', () => {
  const { root, repo, first } = fixtureRepo();
  try {
    const out = path.join(root, 'local_repos');
    const head = git(repo, 'rev-parse', 'HEAD');
    const { destination, manifestPath, manifest } = snapshotLocalRepo({ repo, commit: 'HEAD', out });

    assert.equal(path.basename(destination), `orders-service@${head.slice(0, 12)}`);
    assert.equal(manifestPath, `${destination}.snapshot.json`);
    assert.deepEqual(fs.readdirSync(destination).sort(), ['.gitignore', 'README.txt', 'src']);
    assert.equal(fs.readFileSync(path.join(destination, 'README.txt'), 'utf8'), 'docs\n');
    assert.equal(fs.existsSync(path.join(destination, '.git')), false);

    const stored = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    assert.deepEqual(stored, manifest);
    assert.equal(manifest.commit, head);
    assert.equal(manifest.tree, git(repo, 'rev-parse', 'HEAD^{tree}'));
    assert.equal(manifest.file_count, 3);
    assert.match(manifest.archive_sha256, /^[0-9a-f]{64}$/);
    assert.equal(manifest.origin, 'https://git.example.invalid/org/project/_git/orders-service');
    assert.equal(fs.readFileSync(manifestPath, 'utf8').includes(FAKE_TOKEN), false);
    assert.deepEqual(manifest.source_revision, { commit: head, tree: manifest.tree, origin: manifest.origin });
    assert.deepEqual(manifest.warnings, []);

    // An older commit gets its own folder; an existing snapshot is never overwritten.
    const older = snapshotLocalRepo({ repo, commit: first, out, name: 'orders' });
    assert.equal(path.basename(older.destination), `orders@${first.slice(0, 12)}`);
    assert.equal(fs.readFileSync(path.join(older.destination, 'src', 'Api', 'Program.txt'), 'utf8'), 'first\n');
    assert.throws(() => snapshotLocalRepo({ repo, commit: 'HEAD', out }), /already exists/);
    assert.deepEqual(
      fs.readdirSync(out).filter((name) => name.startsWith('.')),
      [],
      'no staging folders are left behind'
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('the command line reports errors without leaking remote credentials', () => {
  const { root, repo } = fixtureRepo();
  try {
    let failure;
    try {
      execFileSync(process.execPath, [SCRIPT, '--repo', repo, '--commit', 'no-such-ref', '--out', root], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (error) {
      failure = error;
    }
    assert.equal(failure?.status, 1);
    assert.match(failure.stderr, /snapshot failed/);
    assert.equal(failure.stderr.includes(FAKE_TOKEN), false);

    const output = execFileSync(process.execPath, [SCRIPT, '--repo', repo, '--commit', 'HEAD', '--out', root], {
      encoding: 'utf8',
    });
    assert.match(output, /"source_revision"/);
    assert.equal(output.includes(FAKE_TOKEN), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
