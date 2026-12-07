// Pure helpers for the security-assessment pages.

export const REQUIREMENT_STATUS_META = {
  pass: { label: 'Pass', color: 'var(--ok)', bg: 'var(--ok-bg)' },
  fail: { label: 'Fail', color: 'var(--fail)', bg: 'var(--fail-bg)' },
  not_applicable: { label: 'Not applicable', color: 'var(--stop)', bg: 'var(--stop-bg)' },
  not_tested: { label: 'Not tested', color: 'var(--pend)', bg: 'var(--pend-bg)' },
};
export const REQUIREMENT_STATUSES = Object.keys(REQUIREMENT_STATUS_META);

export const VERDICT_META = {
  confirmed: { label: 'Confirmed', color: 'var(--fail)', bg: 'var(--fail-bg)' },
  false_positive: { label: 'False positive', color: 'var(--stop)', bg: 'var(--stop-bg)' },
  needs_runtime: { label: 'Needs runtime test', color: 'var(--pend)', bg: 'var(--pend-bg)' },
  needs_human: { label: 'Needs human review', color: 'var(--pend)', bg: 'var(--pend-bg)' },
  inconclusive: { label: 'Inconclusive', color: 'var(--stop)', bg: 'var(--stop-bg)' },
  not_validated: { label: 'Not validated', color: 'var(--stop)', bg: 'var(--stop-bg)' },
};

export const NOT_TESTED_LABELS = {
  needs_runtime: 'Needs runtime verification',
  needs_human: 'Needs human verification',
  not_assessed: 'Not assessed',
  insufficient_evidence: 'Insufficient evidence',
  evidence_unverifiable: 'Evidence unverifiable',
  requires_review: 'Requires review',
};

export const IMPACT_LEVELS = ['critical', 'high', 'medium', 'low', 'informational'];

export const STAGE_LABELS = {
  collect: 'Collect findings',
  tool_normalize: 'Import tool results',
  dedupe: 'Merge duplicates',
  validation: 'Validate findings',
  ranking: 'Rank severity',
  applicability: 'Decide applicability',
  requirements: 'Assess requirements',
  surface: 'Surface coverage',
  report: 'Build report',
  completed: 'Completed',
};

export function humanize(value) {
  const text = String(value ?? '').replace(/_/g, ' ');
  return text ? text[0].toUpperCase() + text.slice(1) : '';
}

export function verdictMeta(verdict) {
  return VERDICT_META[verdict] || { label: humanize(verdict) || 'Unknown', color: 'var(--stop)', bg: 'var(--stop-bg)' };
}

export function requirementStatusMeta(status) {
  return (
    REQUIREMENT_STATUS_META[status] || {
      label: humanize(status) || 'Unknown',
      color: 'var(--stop)',
      bg: 'var(--stop-bg)',
    }
  );
}

export function formatDuration(ms) {
  const total = Math.round(Number(ms) / 1000);
  if (!Number.isFinite(total) || total <= 0) return '—';
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  if (hours) return `${hours} h ${minutes} min`;
  if (minutes) return `${minutes} min`;
  return `${total} s`;
}

export function formatDateTime(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString();
}

function includesText(haystacks, query) {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  return haystacks.some((value) =>
    String(value ?? '')
      .toLowerCase()
      .includes(needle)
  );
}

/** Report findings filtered by verdict, impact level and free text. */
export function filterFindings(items, { verdict = '', impact = '', query = '' } = {}) {
  return (items || []).filter(
    (item) =>
      (!verdict || item.verdict === verdict) &&
      (!impact || item.impact_level === impact) &&
      includesText([item.title, item.cwe, item.location, item.summary, item.finding_class], query)
  );
}

/** Report requirements filtered by status, chapter, follow-up flag and free text. */
export function filterRequirements(rows, { status = '', chapter = '', followUp = '', query = '' } = {}) {
  return (rows || []).filter(
    (row) =>
      (!status || row.status === status) &&
      (!chapter || row.chapter_id === chapter) &&
      (!followUp ||
        (followUp === 'runtime' && row.needs_runtime) ||
        (followUp === 'human' && row.needs_human) ||
        (followUp === 'conflict' && (row.mapping_conflicts || []).length > 0) ||
        (followUp === 'review' && row.reason === 'requires_review')) &&
      includesText([row.requirement_id, row.text, row.section_name, row.rationale], query)
  );
}

export function countBy(items, key) {
  const counts = {};
  for (const item of items || []) {
    const value = item?.[key] ?? 'unknown';
    counts[value] = (counts[value] || 0) + 1;
  }
  return counts;
}

/** Progress of a running assessment from GET /assessments/:id `counts.jobs`. */
export function jobProgress(jobs) {
  let total = 0;
  let done = 0;
  for (const stage of jobs || []) {
    total += stage.jobs || 0;
    done += stage.byStatus?.completed || 0;
  }
  return { total, done, percent: total ? Math.round((100 * done) / total) : 0 };
}

/** One-line label for a requirement evidence item (location or search). */
export function evidencePath(item) {
  if (!item || typeof item !== 'object') return '';
  if (item.kind === 'search') {
    const pattern = item.pattern ? `\`${item.pattern}\`` : '';
    return ['search', item.expectation, pattern, item.path_glob ? `in ${item.path_glob}` : '']
      .filter(Boolean)
      .join(' ');
  }
  const path = item.path || item.file || '';
  const line = item.line_start ?? item.line ?? item.start_line;
  return path ? (line ? `${path}:${line}` : path) : '';
}

/** Render any API value as plain text. Objects are shown as compact JSON. */
export function displayText(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return '';
  }
}

export function stageLabel(stage) {
  return STAGE_LABELS[stage] || humanize(stage);
}

/** A mapping conflict is {finding_id, verdict, cwe}; show it as one short phrase. */
export function conflictLabel(conflict) {
  if (!conflict || typeof conflict !== 'object') return displayText(conflict);
  return [
    conflict.finding_id !== undefined ? `finding #${conflict.finding_id}` : '',
    conflict.cwe,
    conflict.verdict ? `(${String(conflict.verdict).replace(/_/g, ' ')})` : '',
    conflict.mapping ? `via ${conflict.mapping === 'cwe' ? 'CWE link' : `${conflict.mapping} mapping`}` : '',
  ]
    .filter(Boolean)
    .join(' ');
}

/** GET /assessments/:id/report answers 409 until the report exists. */
export function isReportNotReady(error) {
  return error?.status === 409;
}

/** Statuses in which the engine may still produce a report. */
export function isAssessmentActive(status) {
  return status === 'pending' || status === 'running';
}

export function chapterOptions(requirements) {
  const seen = new Map();
  for (const row of requirements || []) {
    if (row.chapter_id && !seen.has(row.chapter_id)) seen.set(row.chapter_id, row.chapter_name || '');
  }
  return [...seen.entries()].map(([id, name]) => ({ id, name }));
}

/** Surface categories as table rows; categories without files are dropped. */
export function surfaceCategoryRows(surface) {
  return Object.entries(surface?.by_category || {})
    .map(([category, stats]) => ({
      category,
      total: stats?.total || 0,
      covered: stats?.covered || 0,
      percent: stats?.coverage_percent ?? null,
      uncovered: surface?.uncovered?.[category] || [],
      uncoveredCount: surface?.uncovered_counts?.[category] ?? (surface?.uncovered?.[category] || []).length,
    }))
    .filter((row) => row.total > 0);
}

export const COMPLETENESS_META = {
  complete: { label: 'Complete', color: 'var(--ok)', bg: 'var(--ok-bg)' },
  incomplete: { label: 'Incomplete', color: 'var(--fail)', bg: 'var(--fail-bg)' },
  unknown: { label: 'Unknown', color: 'var(--pend)', bg: 'var(--pend-bg)' },
};

export const UNIT_STATUS_META = {
  failed: { label: 'Failed', color: 'var(--fail)', bg: 'var(--fail-bg)' },
  refused: { label: 'Refused by provider', color: 'var(--fail)', bg: 'var(--fail-bg)' },
  not_started: { label: 'Not started', color: 'var(--pend)', bg: 'var(--pend-bg)' },
};

/** Coverage status of the analysis; a missing section (older reports) is unknown, never complete. */
export function completenessMeta(status) {
  return COMPLETENESS_META[status] || COMPLETENESS_META.unknown;
}

export function unitStatusMeta(status) {
  return (
    UNIT_STATUS_META[status] || { label: humanize(status) || 'Unknown', color: 'var(--stop)', bg: 'var(--stop-bg)' }
  );
}

/** Whether the report must warn that coverage is incomplete or could not be established. */
export function coverageNeedsWarning(completeness) {
  return completeness?.status !== 'complete';
}

// ---------------------------------------------------------------------------
// Finding validation and severity details (fields added after the first
// reports; every helper tolerates their absence)
// ---------------------------------------------------------------------------

function present(value) {
  return value !== null && value !== undefined && value !== '';
}

/** The validator's own verdict when the engine recorded a different one, else null. */
export function modelVerdictDiffers(finding) {
  if (!finding || !present(finding.model_verdict)) return null;
  const verdictChanged = finding.model_verdict !== finding.verdict;
  const reasonChanged =
    present(finding.model_verdict_reason) &&
    present(finding.verdict_reason) &&
    finding.model_verdict_reason !== finding.verdict_reason;
  if (!verdictChanged && !reasonChanged) return null;
  return { verdict: finding.model_verdict, reason: finding.model_verdict_reason || null };
}

/** One line for the technical severity: level, CVSS 4.0 score and vector, or why CVSS does not apply. */
export function technicalSeverityText(technical) {
  if (!technical || typeof technical !== 'object') return '';
  const level = humanize(technical.level);
  const cvss = technical.cvss && typeof technical.cvss === 'object' ? technical.cvss : null;
  if (cvss && present(cvss.score)) {
    const label = `CVSS ${cvss.version || '4.0'} ${cvss.score}${cvss.severity ? ` ${cvss.severity}` : ''}`;
    return [level, `(${label})`].filter(Boolean).join(' ');
  }
  const na = technical.cvss_not_applicable;
  const why = na && typeof na === 'object' ? [humanize(na.category), na.reason].filter(present).join(': ') : '';
  return [level, why ? `(rubric; CVSS not applicable — ${why})` : technical.method ? `(${technical.method})` : '']
    .filter(Boolean)
    .join(' ');
}

/** One line for exploitability: attacker position, privileges, interaction, maturity and preconditions. */
export function exploitabilityText(exploitability) {
  if (!exploitability || typeof exploitability !== 'object') return '';
  const parts = [
    present(exploitability.attacker_position) ? `attacker: ${humanize(exploitability.attacker_position)}` : '',
    present(exploitability.privileges_required) ? `privileges: ${humanize(exploitability.privileges_required)}` : '',
    present(exploitability.user_interaction) ? `interaction: ${humanize(exploitability.user_interaction)}` : '',
    present(exploitability.maturity) ? `maturity: ${humanize(exploitability.maturity)}` : '',
  ].filter(Boolean);
  const preconditions = Array.isArray(exploitability.preconditions) ? exploitability.preconditions : [];
  if (preconditions.length) parts.push(`preconditions: ${preconditions.map(displayText).join('; ')}`);
  return parts.join(' · ');
}

/** "Level — basis" for confidence and business risk. */
export function levelWithBasis(dimension) {
  if (!dimension || typeof dimension !== 'object') return '';
  return [humanize(dimension.level), displayText(dimension.basis)].filter(Boolean).join(' — ');
}

/**
 * Findings that are not confirmed, grouped like the Markdown report: rejected,
 * unreachable, questions for a reviewer, inconclusive or runtime-dependent and
 * not validated. Empty groups are dropped.
 */
export function verdictSections(items) {
  const list = items || [];
  const groups = [
    {
      key: 'rejected',
      title: 'Rejected as false positives',
      note: 'Rejected with verified evidence; check the reason before dismissing them.',
      items: list.filter((item) => item.verdict === 'false_positive'),
      detail: (item) =>
        [item.verdict_reason && humanize(item.verdict_reason), item.nature && `nature: ${humanize(item.nature)}`]
          .filter(Boolean)
          .join(' · '),
    },
    {
      key: 'unreachable',
      title: 'Unreachable',
      note: 'The affected code or functionality was found not to be reached by untrusted input.',
      items: list.filter(
        (item) =>
          item.reachable === 'no' ||
          item.nature === 'unreachable_functionality' ||
          item.verdict_reason === 'not_reachable'
      ),
      detail: (item) =>
        [verdictMeta(item.verdict).label, item.verdict_reason && humanize(item.verdict_reason)]
          .filter(Boolean)
          .join(' · '),
    },
    {
      key: 'questions',
      title: 'Questions for a reviewer',
      note: '',
      items: list.filter((item) => item.verdict === 'needs_human'),
      detail: (item) => displayText(item.intent_question) || (item.verdict_reason ? humanize(item.verdict_reason) : ''),
    },
    {
      key: 'undecided',
      title: 'Inconclusive or runtime-dependent',
      note: '',
      items: list.filter((item) => item.verdict === 'inconclusive' || item.verdict === 'needs_runtime'),
      detail: (item) =>
        [item.verdict_reason && humanize(item.verdict_reason), displayText(item.downgrade_reason)]
          .filter(Boolean)
          .join(' · '),
    },
    {
      key: 'not_validated',
      title: 'Not validated',
      note: '',
      items: list.filter((item) => item.verdict === 'not_validated'),
      detail: (item) => displayText(item.not_validated_reason),
    },
  ];
  return groups.filter((group) => group.items.length > 0);
}

/** Verification method of a requirement and who supplied it (model or engine). */
export function verificationMethodText(row) {
  if (!row || !present(row.verification_method)) return '';
  const source = row.method_source ? ` (from the ${row.method_source})` : '';
  return `${humanize(row.verification_method)}${source}`;
}
