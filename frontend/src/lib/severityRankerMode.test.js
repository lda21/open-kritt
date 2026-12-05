import { describe, expect, it } from 'vitest';

import {
  DEFAULT_RANKER_MODE,
  RANKER_MODE_OPTIONS,
  isRankerMode,
  rankerModeOf,
  rankerModeOption,
  scanRankerModeState,
  selectedRankerModes,
} from './severityRankerMode.js';

const rankers = [
  { id: '1', name: 'Bounty', mode: 'bug_bounty' },
  { id: '2', name: 'Neutral', mode: 'neutral' },
  { id: '3', name: 'Legacy without mode' },
  { id: '4', name: 'Second neutral', mode: 'neutral' },
];

describe('severity ranker modes', () => {
  it('offers bug bounty and neutral modes with bug bounty as the default', () => {
    expect(RANKER_MODE_OPTIONS.map((option) => option.value)).toEqual(['bug_bounty', 'neutral']);
    expect(DEFAULT_RANKER_MODE).toBe('bug_bounty');
    expect(isRankerMode('neutral')).toBe(true);
    expect(isRankerMode('triage')).toBe(false);
  });

  it('treats rankers and scans without a known mode as bug bounty', () => {
    expect(rankerModeOf({ mode: 'neutral' })).toBe('neutral');
    expect(rankerModeOf({})).toBe('bug_bounty');
    expect(rankerModeOf('unexpected')).toBe('bug_bounty');
    expect(rankerModeOf(null)).toBe('bug_bounty');
    expect(rankerModeOption('neutral').label).toBe('Neutral');
  });

  it('explains how the modes differ', () => {
    expect(rankerModeOption('bug_bounty').description).toMatch(/reward/i);
    expect(rankerModeOption('neutral').description).toMatch(/missing controls, insecure configurations/);
    expect(rankerModeOption('neutral').description).toMatch(/No reward estimates/);
  });

  it('derives the scan mode from the selected rankers', () => {
    expect(selectedRankerModes(rankers, ['3', '1', 'missing'])).toEqual(['bug_bounty']);
    expect(scanRankerModeState(rankers, ['2', '4'], 'bug_bounty')).toEqual({
      mode: 'neutral',
      conflict: false,
      error: null,
    });
    expect(scanRankerModeState(rankers, ['3'], 'neutral').mode).toBe('bug_bounty');
  });

  it('uses the chosen mode when only custom rules are selected', () => {
    expect(scanRankerModeState(rankers, [], 'neutral')).toEqual({ mode: 'neutral', conflict: false, error: null });
    expect(scanRankerModeState(rankers, [], undefined).mode).toBe('bug_bounty');
  });

  it('reports a conflict when the selected rankers use different modes', () => {
    const state = scanRankerModeState(rankers, ['1', '2'], 'bug_bounty');
    expect(state.conflict).toBe(true);
    expect(state.error).toMatch(/different modes/);
  });
});
