import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { portfolioWorkflowIds } from '../lib/assessmentLaunch.js';
import { ExistingScans, WorkflowChecklist, initialAssessmentForm, launchBlocker } from './NewAssessment.jsx';

const SHA = 'd'.repeat(40);
const REFS = {
  severityRankers: [{ id: 5, name: 'Neutral', mode: 'neutral', content: 'x' }],
  postScripts: [{ id: 7, name: 'Triage note' }],
};

function ready(overrides = {}) {
  return {
    ...initialAssessmentForm(),
    name: 'Orders',
    repoUrl: 'org/orders',
    ref: 'main',
    revision: { status: 'resolved', commit: SHA, ref: 'main', kind: 'branch' },
    workflowIds: ['1'],
    ...overrides,
  };
}

describe('new assessment form', () => {
  it('starts with the documented defaults', () => {
    const form = initialAssessmentForm();
    expect(form.neutralPreset).toBe(true);
    expect(form.attackerModel).toMatch(/unauthenticated remote attacker/);
    expect(form.scanJobLimit).toBe('400');
    expect(form.asvsLevel).toBe('2');
    expect(form.codex_access_program).toBeNull();
  });

  it('blocks submitting until the revision is resolved and everything required is set', () => {
    const options = { modelValid: true };
    expect(launchBlocker(ready(), REFS, options)).toBeNull();
    expect(launchBlocker(ready({ name: ' ' }), REFS, options)).toBe('Enter a name');
    expect(launchBlocker(ready({ revision: { status: 'resolving' } }), REFS, options)).toBe('Resolving revision…');
    expect(launchBlocker(ready({ revision: { status: 'error' } }), REFS, options)).toBe('Choose a revision');
    expect(launchBlocker(ready({ repoUrl: 'https://u:p@dev.azure.com/c/p/_git/r' }), REFS, options)).toBe(
      'Fix the repository'
    );
    expect(launchBlocker(ready({ workflowIds: [] }), REFS, options)).toBe('Select at least one workflow');
    expect(launchBlocker(ready(), { severityRankers: [], postScripts: [] }, options)).toBe(
      'Neutral preset unavailable'
    );
    expect(launchBlocker(ready({ scanJobLimit: '0' }), REFS, options)).toBe('Fix the scan job limit');
    expect(launchBlocker(ready(), REFS, { modelValid: false })).toBe('Complete the model configuration');
    expect(launchBlocker(ready(), REFS, { modelValid: true, missingExtra: ['k'] })).toBe('Fill 1 required extra');
    expect(launchBlocker({ ...ready(), source: 'existing' }, REFS, options)).toBe('Select completed scans');
  });

  it('lets the operator pick completed scans of one revision only', () => {
    const groups = [
      {
        key: 'a',
        repoFull: 'o/r',
        commitSha: SHA,
        scans: [{ id: 1, status: 'completed', repoFull: 'o/r', commitSha: SHA, workflowName: 'w1' }],
      },
      {
        key: 'b',
        repoFull: 'o/r',
        commitSha: 'HEAD',
        scans: [{ id: 2, status: 'completed', repoFull: 'o/r', commitSha: 'HEAD', workflowName: 'w2' }],
      },
    ];
    const out = renderToStaticMarkup(
      <MemoryRouter>
        <ExistingScans groups={groups} selected={['1']} selectedGroup="a" onToggle={() => {}} />
      </MemoryRouter>
    );
    expect(out).toContain('unpinned revision HEAD');
    expect(out).toContain('checked=""');
    expect(renderToStaticMarkup(<ExistingScans groups={[]} selected={[]} onToggle={() => {}} />)).toContain(
      'No completed scans yet'
    );
  });
});

describe('workflow checklist', () => {
  const workflows = [
    { id: '1', name: 'external-flow-analysis' },
    { id: '2', name: 'Custom review' },
  ];
  for (let i = 0; i < 9; i += 1) {
    workflows.push({ id: String(10 + i), name: `security-coverage-area-${i}` });
    workflows.push({ id: String(100 + i), name: `security-coverage-area-${i} (pilot-1)` });
  }
  const render = (selectedIds) =>
    renderToStaticMarkup(
      <WorkflowChecklist
        workflows={workflows}
        selectedIds={selectedIds}
        onToggle={() => {}}
        onSelectAll={() => {}}
        onClear={() => {}}
        heading={(extra) => <h3>PORTFOLIO {extra}</h3>}
      />
    );
  const checked = (html) => (html.match(/checked=""/g) || []).length;

  it('defaults to the newest copies, with older ones collapsed and unticked', () => {
    const html = render(portfolioWorkflowIds(workflows));
    expect(html).toContain('Select all assessment workflows (10)');
    expect(html).toContain('10 of 11 selected');
    expect(html).toContain('Show older versions (9)');
    expect(html).not.toContain('<details open');
    expect(checked(html)).toBe(10);
    expect(html).not.toContain('role="alert"');
    // The newest (labelled) copy is listed above the disclosure; the older unlabelled copy only inside it.
    const details = html.indexOf('<details');
    expect(html.indexOf('security-coverage-area-0 (pilot-1)')).toBeLessThan(details);
    expect(html.indexOf('security-coverage-area-0</span>')).toBeGreaterThan(details);
  });

  it('warns when both versions of one workflow are ticked', () => {
    const html = render([...portfolioWorkflowIds(workflows), '10']);
    expect(html).toContain('role="alert"');
    expect(html).toContain('duplicate scans');
    expect(html).toContain('security-coverage-area-0');
    expect(html).toContain('(+1 older)');
  });
});
