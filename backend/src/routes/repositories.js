// Remote repository refs for GitHub and Azure DevOps: list branches/tags, resolve
// a ref to one commit (so scans are pinned to an exact revision) and test the
// connection. See lib/repositoryRefs.js. Errors are { error, code }.

import { Router } from 'express';

import { listRepositoryRefs, resolveRepositoryRef, testRepositoryConnection } from '../lib/repositoryRefs.js';

export function sendRefError(res, error) {
  // RepositoryRefError, GitRemoteError and the Azure DevOps credential errors all carry code + status.
  if (error?.code && typeof error.code === 'string' && Number.isInteger(error?.status)) {
    return res.status(error.status).json({ error: error.message, code: error.code });
  }
  return null;
}

export function createRepositoriesRouter({
  listRefs = listRepositoryRefs,
  resolveRef = resolveRepositoryRef,
  testConnection = testRepositoryConnection,
} = {}) {
  const router = Router();
  router.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });

  const handle = (operation) => async (req, res, next) => {
    try {
      const repository = req.body?.repository;
      if (typeof repository !== 'string' || !repository.trim()) {
        return res.status(400).json({ error: 'A repository URL is required.', code: 'invalid_repository' });
      }
      return res.json(await operation(repository.trim(), req.body || {}));
    } catch (error) {
      if (!sendRefError(res, error)) next(error);
    }
  };

  // POST /api/repositories/refs — {repository} -> {branches, tags, defaultBranch}
  router.post(
    '/refs',
    handle((repository) => listRefs(repository))
  );
  // POST /api/repositories/resolve-ref — {repository, ref, kind?} -> {commit, ref, kind}
  router.post(
    '/resolve-ref',
    handle((repository, body) =>
      resolveRef(repository, typeof body.ref === 'string' ? body.ref : '', {
        kind: body.kind === 'branch' || body.kind === 'tag' ? body.kind : null,
      })
    )
  );
  // POST /api/repositories/test-connection — {repository} -> {ok, defaultBranch?}
  router.post(
    '/test-connection',
    handle((repository) => testConnection(repository))
  );
  return router;
}

export default createRepositoriesRouter();
