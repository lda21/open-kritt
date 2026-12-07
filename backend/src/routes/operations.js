import { Router } from 'express';

import { prisma } from '../db.js';
import { readConcurrencyStatus } from '../lib/concurrencyStatus.js';
import { loadOperationsNames, prismaOperationsLoaders } from '../lib/operationsStatus.js';

const router = Router();

// GET /api/operations — the engine's live concurrency status (sanitized) with the
// display names of the scans and assessments it refers to. Read-only.
router.get('/', async (req, res, next) => {
  try {
    const result = await readConcurrencyStatus();
    if (!result.available) {
      res.json({ ...result, names: { scans: {}, assessments: {} } });
      return;
    }
    const names = await loadOperationsNames(result.status, prismaOperationsLoaders(prisma));
    res.json({ ...result, names });
  } catch (error) {
    next(error);
  }
});

export default router;
