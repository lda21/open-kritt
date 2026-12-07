#!/usr/bin/env node
// Export one commit of an already-cloned git checkout as an immutable local-scan snapshot.
//
//   node scripts/snapshot-local-repo.mjs --repo <checkout> --commit <rev> --out <LOCAL_REPOS_PATH> [--name <name>]
//
// The snapshot folder is <name>@<first 12 hex of the commit>. It contains exactly the files
// tracked at that commit (via `git archive`), so untracked and ignored files (build output,
// dependency folders, local settings overrides) and the .git directory are never copied.
// A manifest is written next to the folder as <name>@<sha12>.snapshot.json (outside the
// folder, so agents do not read it) with the full commit SHA, the origin URL with any
// credentials removed, the tree hash, the file count and the sha256 of the archive.
//
// The script uses only git and Node.js built-ins, works on a local checkout and never
// contacts a remote. Fetch and check out the revision yourself first, with your own
// credentials, on a trusted host.

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SNAPSHOT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

export function usage() {
  return [
    'Usage: node scripts/snapshot-local-repo.mjs --repo <checkout> --commit <rev> --out <dir> [--name <name>]',
    '',
    '  --repo    an existing git checkout (working tree or bare clone); it is only read',
    '  --commit  commit, tag or branch to export; resolved to a full commit SHA',
    '  --out     destination directory, normally the LOCAL_REPOS_PATH folder',
    '  --name    snapshot name (default: the checkout folder name)',
  ].join('\n');
}

export function parseArgs(argv) {
  const options = {};
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '-h' || arg === '--help') return { help: true };
    const match = /^--(repo|commit|out|name)(?:=(.*))?$/.exec(arg);
    if (!match) throw new Error(`Unknown argument: ${arg}`);
    const value = match[2] ?? argv[(index += 1)];
    if (value === undefined || value === '') throw new Error(`--${match[1]} needs a value`);
    options[match[1]] = value;
  }
  for (const required of ['repo', 'commit', 'out']) {
    if (!options[required]) throw new Error(`--${required} is required`);
  }
  return options;
}

// Remove user names, passwords and tokens from a remote URL. scp-style SSH remotes
// (git@host:path) keep their form; only URL userinfo is dropped.
export function stripUrlCredentials(url) {
  if (!url) return null;
  const text = String(url).trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    try {
      const parsed = new URL(text);
      parsed.username = '';
      parsed.password = '';
      for (const key of [...parsed.searchParams.keys()]) {
        if (/token|key|secret|password|sig|auth/i.test(key)) parsed.searchParams.delete(key);
      }
      return parsed.toString();
    } catch {
      return text.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/@]*@/i, '$1');
    }
  }
  return text.replace(/^[^@/:]+@([^:/]+:)/, '$1');
}

function git(repo, args, options = {}) {
  return execFileSync('git', ['-C', repo, ...args], {
    encoding: options.encoding ?? 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 1024 * 1024 * 1024,
  });
}

function countEntries(root) {
  let count = 0;
  const stack = [root];
  while (stack.length) {
    const current = stack.pop();
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) stack.push(full);
      else count += 1;
    }
  }
  return count;
}

function sha256File(file) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  try {
    const buffer = Buffer.alloc(1024 * 1024);
    let read;
    while ((read = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0) hash.update(buffer.subarray(0, read));
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

export function snapshotLocalRepo({ repo, commit, out, name, now = new Date() }) {
  const repoPath = path.resolve(repo);
  const outPath = path.resolve(out);
  const sha = git(repoPath, ['rev-parse', '--verify', '--end-of-options', `${commit}^{commit}`]).trim();
  const tree = git(repoPath, ['rev-parse', '--verify', '--end-of-options', `${sha}^{tree}`]).trim();
  let origin = null;
  try {
    origin = stripUrlCredentials(git(repoPath, ['config', '--get', 'remote.origin.url']).trim());
  } catch {
    origin = null;
  }

  const baseName = name ?? path.basename(repoPath).replace(/\.git$/, '');
  if (!SNAPSHOT_NAME_RE.test(baseName) || baseName.includes('..')) {
    throw new Error(`Invalid snapshot name "${baseName}": use letters, digits, ".", "_" or "-".`);
  }
  const folderName = `${baseName}@${sha.slice(0, 12)}`;
  const destination = path.join(outPath, folderName);
  const manifestPath = path.join(outPath, `${folderName}.snapshot.json`);
  if (fs.existsSync(destination) || fs.existsSync(manifestPath)) {
    throw new Error(`${destination} already exists; snapshots are immutable, so it was left unchanged.`);
  }
  fs.mkdirSync(outPath, { recursive: true });

  const staging = fs.mkdtempSync(path.join(outPath, `.${folderName}.tmp-`));
  try {
    const archive = path.join(staging, 'snapshot.tar');
    git(repoPath, ['archive', '--format=tar', `--output=${archive}`, sha]);
    const archiveSha256 = sha256File(archive);
    const treeDir = path.join(staging, 'tree');
    fs.mkdirSync(treeDir);
    execFileSync('tar', ['-xf', archive, '-C', treeDir], { stdio: ['ignore', 'pipe', 'pipe'] });
    const fileCount = countEntries(treeDir);

    const warnings = [];
    if (fs.existsSync(path.join(treeDir, '.gitmodules'))) {
      warnings.push('The commit declares git submodules; git archive does not include their contents.');
    }
    const attributes = path.join(treeDir, '.gitattributes');
    if (fs.existsSync(attributes) && /filter=lfs/.test(fs.readFileSync(attributes, 'utf8'))) {
      warnings.push('The commit uses Git LFS; LFS-tracked files are exported as pointer files.');
    }

    const manifest = {
      snapshot: folderName,
      commit: sha,
      tree,
      origin,
      file_count: fileCount,
      archive_format: 'git archive --format=tar',
      archive_sha256: archiveSha256,
      created_at: now.toISOString(),
      warnings,
      source_revision: { commit: sha, tree, ...(origin ? { origin } : {}) },
    };
    fs.renameSync(treeDir, destination);
    fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, { flag: 'wx' });
    return { destination, manifestPath, manifest };
  } finally {
    fs.rmSync(staging, { recursive: true, force: true });
  }
}

function main(argv) {
  let options;
  try {
    options = parseArgs(argv);
  } catch (error) {
    console.error(`${error.message}\n\n${usage()}`);
    return 2;
  }
  if (options.help) {
    console.log(usage());
    return 0;
  }
  try {
    const { destination, manifestPath, manifest } = snapshotLocalRepo(options);
    for (const warning of manifest.warnings) console.error(`warning: ${warning}`);
    console.log(`Snapshot: ${destination} (${manifest.file_count} files)`);
    console.log(`Manifest: ${manifestPath}`);
    console.log('Add this to the scan configuration:');
    console.log(JSON.stringify({ source_revision: manifest.source_revision }, null, 2));
    return 0;
  } catch (error) {
    const detail = error.stderr ? String(error.stderr).trim() : error.message;
    console.error(`snapshot failed: ${detail.replace(/(:\/\/)[^\s/@]+@/g, '$1')}`);
    return 1;
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  process.exitCode = main(process.argv.slice(2));
}
