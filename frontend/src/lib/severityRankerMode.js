// Severity ranker modes select the ranking frame the engine uses after a scan.
// Scans store the combined ranker text, so the mode of the selected rankers is
// sent with the scan as severity_ranker_mode.

export const BUG_BOUNTY_RANKER_MODE = 'bug_bounty';
export const NEUTRAL_RANKER_MODE = 'neutral';
export const DEFAULT_RANKER_MODE = BUG_BOUNTY_RANKER_MODE;

export const RANKER_MODE_OPTIONS = Object.freeze([
  Object.freeze({
    value: BUG_BOUNTY_RANKER_MODE,
    label: 'Bug bounty',
    shortLabel: 'bug bounty',
    description:
      'Ranks findings the way a bug bounty triager would, including estimated reward ranges. Payout and scope ' +
      'judgments can demote missing controls and insecure configurations.',
  }),
  Object.freeze({
    value: NEUTRAL_RANKER_MODE,
    label: 'Neutral',
    shortLabel: 'neutral',
    description:
      'Rates vulnerabilities, missing controls, insecure configurations, and vulnerable components on one scale ' +
      'by realistic impact and likelihood. No reward estimates; use it for application security verification.',
  }),
]);

const MODES = new Set(RANKER_MODE_OPTIONS.map((option) => option.value));

export function isRankerMode(value) {
  return MODES.has(value);
}

// Mode of a ranker or scan from the API. Records written before modes existed
// are bug bounty rankers.
export function rankerModeOf(value) {
  const mode = typeof value === 'string' ? value : value?.mode;
  return isRankerMode(mode) ? mode : DEFAULT_RANKER_MODE;
}

export function rankerModeOption(mode) {
  return RANKER_MODE_OPTIONS.find((option) => option.value === rankerModeOf(mode));
}

// Distinct modes of the selected rankers, in selection order.
export function selectedRankerModes(rankers, selectedIds) {
  const byId = new Map((Array.isArray(rankers) ? rankers : []).map((ranker) => [ranker.id, ranker]));
  const modes = [];
  for (const id of Array.isArray(selectedIds) ? selectedIds : []) {
    const ranker = byId.get(id);
    if (!ranker) continue;
    const mode = rankerModeOf(ranker);
    if (!modes.includes(mode)) modes.push(mode);
  }
  return modes;
}

// The scan's ranking mode follows the selected rankers. With no ranker selected
// (custom rules only) the explicitly chosen mode applies. Mixing modes is an
// error: the combined rules would be applied under a single frame.
export function scanRankerModeState(rankers, selectedIds, chosenMode) {
  const modes = selectedRankerModes(rankers, selectedIds);
  if (modes.length > 1) {
    return {
      mode: rankerModeOf(chosenMode),
      conflict: true,
      error: 'Selected rankers use different modes. Pick bug bounty rankers or neutral rankers, not both.',
    };
  }
  return { mode: modes[0] ?? rankerModeOf(chosenMode), conflict: false, error: null };
}
