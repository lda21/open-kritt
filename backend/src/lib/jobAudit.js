// Read access to the engine's append-only job audit trail
// (workflows.job_audit_events). The engine writes one row per job event:
// attempt_started, attempt_finished, retry_feedback_applied and job_finished.
// Payloads contain hashes and bounded summaries only; prompts and raw model
// output are never stored in this table.

import { ValidationError } from './validation.js';

export const DEFAULT_JOB_AUDIT_EVENT_LIMIT = 100;
export const MAX_JOB_AUDIT_EVENT_LIMIT = 500;
export const JOB_AUDIT_ORDERS = Object.freeze(['asc', 'desc']);
const IDENTIFIER_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;
const POSITIVE_INTEGER_PATTERN = /^[1-9]\d{0,18}$/;

function singleQueryValue(value) {
  if (value === undefined) return undefined;
  if (typeof value !== 'string') return null;
  return value.trim();
}

function positiveBigInt(value, field, errors, message) {
  const text = singleQueryValue(value);
  if (text === undefined || text === '') return undefined;
  if (text === null || !POSITIVE_INTEGER_PATTERN.test(text)) {
    errors.push({ field, message });
    return undefined;
  }
  const parsed = BigInt(text);
  if (parsed > 9223372036854775807n) {
    errors.push({ field, message });
    return undefined;
  }
  return parsed;
}

function identifier(value, field, errors, message) {
  const text = singleQueryValue(value);
  if (text === undefined || text === '') return undefined;
  if (text === null || !IDENTIFIER_PATTERN.test(text)) {
    errors.push({ field, message });
    return undefined;
  }
  return text;
}

/**
 * Validate the audit-event query string. Unknown parameters are ignored.
 * Returns { jobId, jobKind, event, cursor, limit, order } with BigInt ids.
 */
export function parseJobAuditQuery(query = {}) {
  const errors = [];
  const jobId = positiveBigInt(query.jobId, 'jobId', errors, 'Job id must be a positive integer.');
  const jobKind = identifier(
    query.jobKind,
    'jobKind',
    errors,
    'Job kind must be a lowercase identifier such as step, dedupe, ranker or post_script.'
  );
  const event = identifier(
    query.event,
    'event',
    errors,
    'Event must be a lowercase identifier such as attempt_started or job_finished.'
  );
  const cursor = positiveBigInt(query.cursor, 'cursor', errors, 'Cursor must be an event id from a previous page.');

  let limit = DEFAULT_JOB_AUDIT_EVENT_LIMIT;
  const rawLimit = singleQueryValue(query.limit);
  if (rawLimit !== undefined && rawLimit !== '') {
    const parsed = rawLimit !== null && /^\d{1,6}$/.test(rawLimit) ? Number(rawLimit) : NaN;
    if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > MAX_JOB_AUDIT_EVENT_LIMIT) {
      errors.push({ field: 'limit', message: `Limit must be between 1 and ${MAX_JOB_AUDIT_EVENT_LIMIT}.` });
    } else {
      limit = parsed;
    }
  }

  let order = 'asc';
  const rawOrder = singleQueryValue(query.order);
  if (rawOrder !== undefined && rawOrder !== '') {
    if (rawOrder === null || !JOB_AUDIT_ORDERS.includes(rawOrder)) {
      errors.push({ field: 'order', message: `Order must be one of: ${JOB_AUDIT_ORDERS.join(', ')}.` });
    } else {
      order = rawOrder;
    }
  }

  if (errors.length) throw new ValidationError(errors);
  return { jobId, jobKind, event, cursor, limit, order };
}

export function jobAuditEventWhere(scanId, { jobId, jobKind, event, cursor, order = 'asc' } = {}) {
  return {
    scanId,
    ...(jobId !== undefined ? { jobId } : {}),
    ...(jobKind !== undefined ? { jobKind } : {}),
    ...(event !== undefined ? { event } : {}),
    ...(cursor !== undefined ? { id: order === 'desc' ? { lt: cursor } : { gt: cursor } } : {}),
  };
}

export function serializeJobAuditEvent(row) {
  const payload = row.payload && typeof row.payload === 'object' && !Array.isArray(row.payload) ? row.payload : {};
  return {
    id: row.id.toString(),
    createdAt: row.createdAt,
    scanId: row.scanId?.toString() ?? null,
    assessmentId: row.assessmentId?.toString() ?? null,
    jobKind: row.jobKind,
    jobId: row.jobId?.toString() ?? null,
    attempt: row.attempt ?? null,
    event: row.event,
    payload,
  };
}

/**
 * Keyset-paginated audit events for one scan, oldest first by default.
 * The response's nextCursor is passed back as ?cursor= to fetch the next page.
 */
export async function listScanJobAuditEvents(db, scanId, filters = {}) {
  const limit = filters.limit ?? DEFAULT_JOB_AUDIT_EVENT_LIMIT;
  const order = filters.order ?? 'asc';
  const rows = await db.jobAuditEvent.findMany({
    where: jobAuditEventWhere(scanId, { ...filters, order }),
    orderBy: [{ id: order }],
    take: limit + 1,
  });
  const hasMore = rows.length > limit;
  const page = hasMore ? rows.slice(0, limit) : rows;
  return {
    items: page.map(serializeJobAuditEvent),
    nextCursor: hasMore ? page[page.length - 1].id.toString() : null,
    limit,
    order,
  };
}
