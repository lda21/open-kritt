import { Router } from 'express';

import { listRepositoryRefs, resolveRepositoryRef, testRepositoryConnection } from '../lib/repositoryRefs.js';

// Remote repository helpers for the Create Scan page. Errors are { error, code }.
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
      return res.json(await operation(repository.trim(), req.body));
    } catch (error) {
      if (error?.code && Number.isInteger(error?.status)) {
        return res.status(error.status).json({ error: error.message, code: error.code });
      }
      return next(error);
    }
  };

  router.post(
    '/refs',
    handle((repository) => listRefs(repository))
  );
  router.post(
    '/resolve-ref',
    handle((repository, body) => resolveRef(repository, typeof body?.ref === 'string' ? body.ref : ''))
  );
  router.post(
    '/test-connection',
    handle((repository) => testConnection(repository))
  );
  return router;
}

export default createRepositoriesRouter();
