// Remote repository refs: list branches/tags and resolve a ref to one commit,
// so scans can be pinned to an exact revision. See lib/repositoryRefs.js.

import { Router } from 'express';

import { listRepositoryRefs, RepositoryRefError, resolveRepositoryRef } from '../lib/repositoryRefs.js';

const router = Router();

export function sendRefError(res, error) {
  if (error instanceof RepositoryRefError) {
    return res.status(error.status).json({ error: error.message, code: error.code });
  }
  return null;
}

// POST /api/repositories/refs — {repository} -> {branches, tags, defaultBranch}
router.post('/refs', async (req, res, next) => {
  try {
    res.json(await listRepositoryRefs(req.body?.repository));
  } catch (error) {
    if (!sendRefError(res, error)) next(error);
  }
});

// POST /api/repositories/resolve-ref — {repository, ref, kind?} -> {commit, ref, kind}
router.post('/resolve-ref', async (req, res, next) => {
  try {
    res.json(await resolveRepositoryRef(req.body?.repository, req.body?.ref, { kind: req.body?.kind ?? null }));
  } catch (error) {
    if (!sendRefError(res, error)) next(error);
  }
});

export default router;
