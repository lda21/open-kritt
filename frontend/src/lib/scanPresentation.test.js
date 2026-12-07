import { describe, expect, it } from 'vitest';

import {
  defaultRankerIds,
  defaultWorkflowId,
  isScanDeletable,
  postOutputSummary,
  repoSourceLabel,
} from './scanPresentation.js';

describe('defaultWorkflowId', () => {
  const workflows = [
    { id: '99', name: 'test replay' },
    { id: '2', name: 'external-flow-analysis', isDefault: true },
  ];

  it('uses an explicitly requested workflow', () => {
    expect(defaultWorkflowId(workflows, '99')).toBe('99');
  });

  it('prefers the stable built-in and otherwise requires explicit selection', () => {
    expect(defaultWorkflowId(workflows)).toBe('2');
    expect(defaultWorkflowId([{ id: '99', name: 'test replay' }])).toBe('');
  });

  it('keeps external-flow-analysis preselected when newer built-ins are listed first', () => {
    const upgraded = [
      { id: '120', name: 'security-coverage-cross-component', isDefault: true },
      { id: '119', name: 'security-coverage-infrastructure', isDefault: true },
      { id: '99', name: 'test replay' },
      { id: '3', name: 'Cosmos ABCI Panic Halt Review', isDefault: true },
      { id: '2', name: 'external-flow-analysis', isDefault: true },
    ];
    expect(defaultWorkflowId(upgraded)).toBe('2');
    expect(defaultWorkflowId(upgraded, '119')).toBe('119');
  });

  it('falls back to the first built-in when external-flow-analysis is absent', () => {
    expect(
      defaultWorkflowId([
        { id: '99', name: 'test replay' },
        { id: '120', name: 'security-coverage-cross-component', isDefault: true },
        { id: '3', name: 'Cosmos ABCI Panic Halt Review', isDefault: true },
      ])
    ).toBe('120');
  });
});

describe('postOutputSummary', () => {
  it('surfaces primary output even when no _chip field was emitted', () => {
    expect(postOutputSummary({ postScriptAnswer: { severity: 'Critical', explanation: 'reachable' } })).toEqual({
      label: 'severity',
      value: 'Critical',
    });
  });

  it('falls back to enrichment output', () => {
    expect(postOutputSummary({ enrichments: [{ result: { patched: false } }] })).toEqual({
      label: 'patched',
      value: 'false',
    });
  });
});

describe('defaultRankerIds', () => {
  it('selects API-marked defaults without replacing an existing choice', () => {
    const rankers = [
      { id: '1', isDefault: false },
      { id: '2', isDefault: true },
    ];
    expect(defaultRankerIds(rankers)).toEqual(['2']);
    expect(defaultRankerIds(rankers, ['1'])).toEqual(['1']);
  });

  it('keeps the bundled neutral ranker opt-in so new scans default to bug bounty mode', () => {
    const rankers = [
      { id: '1', isDefault: true, mode: 'bug_bounty' },
      { id: '2', isDefault: true, mode: 'neutral' },
      { id: '3', isDefault: false, mode: 'bug_bounty' },
    ];
    expect(defaultRankerIds(rankers)).toEqual(['1']);
    expect(defaultRankerIds(rankers, ['2'])).toEqual(['2']);
  });
});

describe('isScanDeletable', () => {
  it('allows paused and terminal scans to be deleted', () => {
    expect(['paused', 'failed', 'stopped', 'completed'].every(isScanDeletable)).toBe(true);
  });

  it('keeps active and waiting scans from being deleted', () => {
    expect(
      ['queued', 'pending', 'prewarming_cache', 'running', 'rate_limited', 'post_processing'].some(isScanDeletable)
    ).toBe(false);
  });
});

describe('repo source label', () => {
  it('names the provider of a scan source', () => {
    expect(repoSourceLabel({ repoKind: 'remote', repoProvider: 'azure-devops' })).toBe('Azure DevOps');
    expect(repoSourceLabel({ repoKind: 'remote', repoProvider: 'github' })).toBe('GitHub');
    expect(repoSourceLabel({ repoKind: 'local' })).toBe('local snapshot');
  });
});
