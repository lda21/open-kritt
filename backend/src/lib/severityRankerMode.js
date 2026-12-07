// Severity ranker modes select the post-processing ranking frame used by the engine.
//
//   bug_bounty  the historical bug bounty triager prompt with reward estimates (default)
//   neutral     an independent application-security assessor prompt that rates
//               vulnerabilities, missing controls, insecure configurations and
//               vulnerable components on one scale, without reward fields
//
// Rankers store their mode in severity_rankers.mode. Scans store the combined ranker
// text rather than ranker ids, so the mode chosen at scan creation is copied to
// scans.severity_ranker_mode, which the engine reads.

export const BUG_BOUNTY_SEVERITY_RANKER_MODE = 'bug_bounty';
export const NEUTRAL_SEVERITY_RANKER_MODE = 'neutral';
export const DEFAULT_SEVERITY_RANKER_MODE = BUG_BOUNTY_SEVERITY_RANKER_MODE;
export const SEVERITY_RANKER_MODES = Object.freeze([BUG_BOUNTY_SEVERITY_RANKER_MODE, NEUTRAL_SEVERITY_RANKER_MODE]);

function isOmitted(value) {
  return value === undefined || value === null || (typeof value === 'string' && !value.trim());
}

// Parse an optional mode from request input. Returns the normalized mode, or
// undefined when the value is omitted so callers can keep a stored value or
// fall back to the default. Invalid values are reported through `push`.
export function parseSeverityRankerMode(value, field, push) {
  if (isOmitted(value)) return undefined;
  const normalized = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!SEVERITY_RANKER_MODES.includes(normalized)) {
    push(field, `Severity ranker mode must be one of: ${SEVERITY_RANKER_MODES.join(', ')}.`);
    return undefined;
  }
  return normalized;
}

// Mode for API responses. Rows written before the mode column existed (or test
// doubles without it) are bug bounty rankers.
export function storedSeverityRankerMode(value) {
  return SEVERITY_RANKER_MODES.includes(value) ? value : DEFAULT_SEVERITY_RANKER_MODE;
}

// Severity ranker scoring selects how security assessments decide technical severity.
//
//   definitions     the ranker text is the level definitions (default; every ranker
//                   created before scoring existed keeps this, so its results stay
//                   reproducible)
//   cvss4_evidence  the model supplies CVSS 4.0 base metrics with evidence and the
//                   engine computes the score and band, or an explicit rubric level
//                   where CVSS does not apply
//
// Scans ignore scoring: their post-processing reads only the ranker mode and text.
export const DEFINITIONS_SEVERITY_RANKER_SCORING = 'definitions';
export const CVSS4_EVIDENCE_SEVERITY_RANKER_SCORING = 'cvss4_evidence';
export const DEFAULT_SEVERITY_RANKER_SCORING = DEFINITIONS_SEVERITY_RANKER_SCORING;
export const SEVERITY_RANKER_SCORINGS = Object.freeze([
  DEFINITIONS_SEVERITY_RANKER_SCORING,
  CVSS4_EVIDENCE_SEVERITY_RANKER_SCORING,
]);

export function parseSeverityRankerScoring(value, field, push) {
  if (isOmitted(value)) return undefined;
  const normalized = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!SEVERITY_RANKER_SCORINGS.includes(normalized)) {
    push(field, `Severity ranker scoring must be one of: ${SEVERITY_RANKER_SCORINGS.join(', ')}.`);
    return undefined;
  }
  return normalized;
}

export function storedSeverityRankerScoring(value) {
  return SEVERITY_RANKER_SCORINGS.includes(value) ? value : DEFAULT_SEVERITY_RANKER_SCORING;
}
