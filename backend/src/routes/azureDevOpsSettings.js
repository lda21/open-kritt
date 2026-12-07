import { Router } from 'express';

import {
  azureDevOpsCredentialStatus,
  removeAzureDevOpsCredential,
  saveAzureDevOpsCredential,
  updateAzureDevOpsAllowlist,
} from '../lib/repositoryCredentials.js';

// Azure DevOps token (write-only) and its repository allowlist. Responses only
// ever carry { configured, allowlist, updatedAt }: the token is never returned.
export function createAzureDevOpsSettingsRouter({
  status = azureDevOpsCredentialStatus,
  save = saveAzureDevOpsCredential,
  updateAllowlist = updateAzureDevOpsAllowlist,
  remove = removeAzureDevOpsCredential,
} = {}) {
  const router = Router();
  router.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  const handle = (operation) => async (req, res, next) => {
    try {
      return res.json(await operation(req));
    } catch (error) {
      if (error?.code && Number.isInteger(error?.status)) {
        return res.status(error.status).json({ error: error.message, code: error.code });
      }
      return next(error);
    }
  };

  router.get(
    '/',
    handle(() => status())
  );
  router.put(
    '/',
    handle((req) => {
      const token = req.body?.token;
      const allowlist = req.body?.allowlist;
      if (typeof token === 'string' && token.trim()) return save({ token, allowlist });
      return updateAllowlist(allowlist);
    })
  );
  router.delete(
    '/',
    handle(() => remove())
  );
  return router;
}

export default createAzureDevOpsSettingsRouter();
