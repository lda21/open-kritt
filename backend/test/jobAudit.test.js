import assert from 'node:assert/strict';
import fs from 'node:fs';
import { once } from 'node:events';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { createApp } from '../src/app.js';
import { prisma } from '../src/db.js';
import {
  DEFAULT_JOB_AUDIT_EVENT_LIMIT,
  MAX_JOB_AUDIT_EVENT_LIMIT,
  jobAuditEventWhere,
  listScanJobAuditEvents,
  parseJobAuditQuery,
  serializeJobAuditEvent,
} from '../src/lib/jobAudit.js';

const here = path.dirname(fileURLToPath(import.meta.url));

async function requestApp(urlPath) {
  const server = createApp().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  try {
    const response = await fetch(`http://127.0.0.1:${port}${urlPath}`);
    return { status: response.status, body: await response.json() };
  } finally {
    await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  }
}

function auditRow(id, overrides = {}) {
  return {
    id: BigInt(id),
    createdAt: new Date(`2026-01-01T00:00:${String(id).padStart(2, '0')}Z`),
    scanId: 7n,
    assessmentId: null,
    jobKind: 'step',
    jobId: 12n,
    attempt: 1,
    event: 'attempt_started',
    payload: { prompt_sha256: 'a'.repeat(64), prompt_chars: 120 },
    ...overrides,
  };
}

test('audit query parsing applies defaults and converts ids to BigInt', () => {
  assert.deepEqual(parseJobAuditQuery({}), {
    jobId: undefined,
    jobKind: undefined,
    event: undefined,
    cursor: undefined,
    limit: DEFAULT_JOB_AUDIT_EVENT_LIMIT,
    order: 'asc',
  });
  assert.deepEqual(
    parseJobAuditQuery({
      jobId: '12',
      jobKind: 'post_script',
      event: 'attempt_finished',
      cursor: '40',
      limit: '25',
      order: 'desc',
    }),
    { jobId: 12n, jobKind: 'post_script', event: 'attempt_finished', cursor: 40n, limit: 25, order: 'desc' }
  );
});

test('audit query parsing rejects malformed filters, cursors and limits', () => {
  assert.throws(
    () =>
      parseJobAuditQuery({
        jobId: '0',
        jobKind: 'Step; DROP',
        event: ['attempt_started', 'job_finished'],
        cursor: '-4',
        limit: String(MAX_JOB_AUDIT_EVENT_LIMIT + 1),
        order: 'sideways',
      }),
    (error) => {
      assert.deepEqual(
        error.errors.map((item) => item.field),
        ['jobId', 'jobKind', 'event', 'cursor', 'limit', 'order']
      );
      return true;
    }
  );
  assert.throws(() => parseJobAuditQuery({ jobId: '99999999999999999999' }), /Validation failed/);
  assert.throws(() => parseJobAuditQuery({ limit: '0' }), /Validation failed/);
});

test('audit filters build a keyset where clause in either direction', () => {
  assert.deepEqual(jobAuditEventWhere(7n, { jobId: 3n, jobKind: 'ranker', event: 'job_finished' }), {
    scanId: 7n,
    jobId: 3n,
    jobKind: 'ranker',
    event: 'job_finished',
  });
  assert.deepEqual(jobAuditEventWhere(7n, { cursor: 10n }), { scanId: 7n, id: { gt: 10n } });
  assert.deepEqual(jobAuditEventWhere(7n, { cursor: 10n, order: 'desc' }), { scanId: 7n, id: { lt: 10n } });
});

test('audit events serialize ids as strings and keep only object payloads', () => {
  assert.deepEqual(serializeJobAuditEvent(auditRow(5)), {
    id: '5',
    createdAt: new Date('2026-01-01T00:00:05Z'),
    scanId: '7',
    assessmentId: null,
    jobKind: 'step',
    jobId: '12',
    attempt: 1,
    event: 'attempt_started',
    payload: { prompt_sha256: 'a'.repeat(64), prompt_chars: 120 },
  });
  const odd = serializeJobAuditEvent(
    auditRow(6, { scanId: null, assessmentId: 4n, jobId: null, attempt: null, payload: ['not', 'object'] })
  );
  assert.equal(odd.scanId, null);
  assert.equal(odd.assessmentId, '4');
  assert.equal(odd.jobId, null);
  assert.equal(odd.attempt, null);
  assert.deepEqual(odd.payload, {});
});

test('audit listing fetches one extra row to report the next cursor', async () => {
  const queries = [];
  const db = {
    jobAuditEvent: {
      findMany: async (options) => {
        queries.push(options);
        return [auditRow(1), auditRow(2), auditRow(3)];
      },
    },
  };

  const page = await listScanJobAuditEvents(db, 7n, { limit: 2, order: 'asc', jobKind: 'step' });

  assert.deepEqual(queries, [{ where: { scanId: 7n, jobKind: 'step' }, orderBy: [{ id: 'asc' }], take: 3 }]);
  assert.deepEqual(
    page.items.map((item) => item.id),
    ['1', '2']
  );
  assert.equal(page.nextCursor, '2');
  assert.equal(page.limit, 2);

  db.jobAuditEvent.findMany = async () => [auditRow(3)];
  const last = await listScanJobAuditEvents(db, 7n, { limit: 2, cursor: 2n });
  assert.equal(last.nextCursor, null);
  assert.equal(last.order, 'asc');
});

test('GET /api/scans/:id/audit-events filters and paginates a scan timeline', async (t) => {
  const originalScan = prisma.scan.findUnique;
  const originalEvents = prisma.jobAuditEvent.findMany;
  const scanQueries = [];
  const eventQueries = [];
  prisma.scan.findUnique = async (options) => {
    scanQueries.push(options);
    return { id: 7n };
  };
  prisma.jobAuditEvent.findMany = async (options) => {
    eventQueries.push(options);
    return [
      auditRow(41, { event: 'attempt_finished', payload: { outcome: 'rejected' } }),
      auditRow(42, { event: 'attempt_finished', attempt: 2, payload: { outcome: 'succeeded' } }),
    ];
  };
  t.after(() => {
    prisma.scan.findUnique = originalScan;
    prisma.jobAuditEvent.findMany = originalEvents;
  });

  const response = await requestApp(
    '/api/scans/7/audit-events?jobId=12&jobKind=step&event=attempt_finished&cursor=40&limit=1'
  );

  assert.equal(response.status, 200);
  assert.deepEqual(scanQueries, [{ where: { id: 7n }, select: { id: true } }]);
  assert.deepEqual(eventQueries, [
    {
      where: { scanId: 7n, jobId: 12n, jobKind: 'step', event: 'attempt_finished', id: { gt: 40n } },
      orderBy: [{ id: 'asc' }],
      take: 2,
    },
  ]);
  assert.deepEqual(response.body, {
    items: [
      {
        id: '41',
        createdAt: '2026-01-01T00:00:41.000Z',
        scanId: '7',
        assessmentId: null,
        jobKind: 'step',
        jobId: '12',
        attempt: 1,
        event: 'attempt_finished',
        payload: { outcome: 'rejected' },
      },
    ],
    nextCursor: '41',
    limit: 1,
    order: 'asc',
  });
});

test('GET /api/scans/:id/audit-events validates input before querying and reports missing scans', async (t) => {
  const originalScan = prisma.scan.findUnique;
  const originalEvents = prisma.jobAuditEvent.findMany;
  let scanLookups = 0;
  prisma.scan.findUnique = async () => {
    scanLookups += 1;
    return null;
  };
  prisma.jobAuditEvent.findMany = async () => assert.fail('events must not load for invalid or missing scans');
  t.after(() => {
    prisma.scan.findUnique = originalScan;
    prisma.jobAuditEvent.findMany = originalEvents;
  });

  const invalid = await requestApp(`/api/scans/7/audit-events?limit=${MAX_JOB_AUDIT_EVENT_LIMIT + 1}&jobKind=Bad`);
  assert.equal(invalid.status, 422);
  assert.deepEqual(
    invalid.body.errors.map((error) => error.field),
    ['jobKind', 'limit']
  );
  assert.equal(scanLookups, 0);

  const badId = await requestApp('/api/scans/not-a-number/audit-events');
  assert.equal(badId.status, 400);

  const missing = await requestApp('/api/scans/99/audit-events');
  assert.equal(missing.status, 404);
  assert.deepEqual(missing.body, { error: 'Scan not found.' });
});

test('job audit migration is additive, append-only and indexed for scan timelines', () => {
  const sql = fs.readFileSync(path.resolve(here, '../../database/init/034_job_audit_events.sql'), 'utf8');

  assert.match(sql, /CREATE TABLE IF NOT EXISTS workflows\.job_audit_events/);
  assert.match(sql, /CREATE INDEX IF NOT EXISTS job_audit_events_scan_idx/);
  assert.match(sql, /CREATE INDEX IF NOT EXISTS job_audit_events_scan_job_idx/);
  assert.match(sql, /BEFORE UPDATE ON workflows\.job_audit_events/);
  assert.doesNotMatch(sql, /\bDROP\b/i);
});
