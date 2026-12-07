// Campaign state: one JSON file, written atomically (temporary file, fsync, rename), plus an
// exclusive lock file so two runners never drive the same campaign at once.
import { randomUUID } from 'node:crypto';
import { closeSync, fsyncSync, openSync, readFileSync, renameSync, rmSync, writeSync } from 'node:fs';
import path from 'node:path';

export const STATE_VERSION = 1;

export class StateError extends Error {
  constructor(message) {
    super(message);
    this.name = 'StateError';
  }
}

export function statePaths(outputDir) {
  return {
    state: path.join(outputDir, 'campaign-state.json'),
    lock: path.join(outputDir, 'campaign-state.lock'),
    stopRequest: path.join(outputDir, 'stop-request.json'),
    events: path.join(outputDir, 'campaign-events.jsonl'),
    exports: path.join(outputDir, 'exports'),
  };
}

export function readJsonFile(file) {
  let text;
  try {
    text = readFileSync(file, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new StateError(`${file} is not valid JSON; it was left unchanged. Inspect or restore it before continuing.`);
  }
}

/** Write `data` as JSON so a reader sees either the old or the new file, never a partial one. */
export function writeJsonAtomic(file, data) {
  writeTextAtomic(file, `${JSON.stringify(data, null, 2)}\n`);
}

export function writeTextAtomic(file, content) {
  const temporary = `${file}.${process.pid}.${randomUUID().slice(0, 8)}.tmp`;
  const fd = openSync(temporary, 'wx', 0o600);
  try {
    writeSync(fd, content);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(temporary, file);
  try {
    const dirFd = openSync(path.dirname(file), 'r');
    try {
      fsyncSync(dirFd);
    } finally {
      closeSync(dirFd);
    }
  } catch {
    // Directory fsync is best effort (not supported on every platform).
  }
}

export function newState({ campaignId, identity, name, now }) {
  return {
    stateVersion: STATE_VERSION,
    campaignId,
    identity,
    name,
    createdAt: now,
    updatedAt: now,
    runs: [],
    revision: null,
    resolved: null,
    phases: {},
    units: {},
    toolImport: null,
    assessment: null,
    exports: null,
    pause: null,
    estimate: null,
  };
}

function processAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === 'EPERM';
  }
}

/** Take the campaign lock. A lock left by a process that no longer exists is replaced. */
export function acquireLock(lockFile) {
  const token = randomUUID();
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const fd = openSync(lockFile, 'wx', 0o600);
      writeSync(fd, JSON.stringify({ pid: process.pid, token, at: new Date().toISOString() }));
      closeSync(fd);
      return () => {
        const current = readJsonFile(lockFile);
        if (current?.token === token) rmSync(lockFile, { force: true });
      };
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      let holder;
      try {
        holder = readJsonFile(lockFile);
      } catch {
        holder = null;
      }
      if (holder && processAlive(holder.pid)) {
        throw new StateError(
          `Another campaign runner (pid ${holder.pid}) holds ${lockFile}. Use --status to watch it or --stop to stop it.`
        );
      }
      rmSync(lockFile, { force: true });
    }
  }
  throw new StateError(`Could not take the campaign lock ${lockFile}.`);
}
