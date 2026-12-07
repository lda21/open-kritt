import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import {
  ControlBar,
  LaunchPanel,
  MemberScans,
  RelaunchButton,
  RelaunchSummary,
  ToolImport,
} from './AssessmentControls.jsx';

const SHA = 'b'.repeat(40);
const noop = () => {};
const html = (node) => renderToStaticMarkup(<MemoryRouter>{node}</MemoryRouter>);

function assessment(overrides = {}) {
  return {
    id: '33',
    status: 'waiting_for_scans',
    scanIds: ['19', '20'],
    commitSha: SHA,
    counts: { jobs: [] },
    toolRuns: [],
    configuration: {
      launch: { revision: { kind: 'remote', repository: 'o/r', ref: 'main', refKind: 'branch', commit: SHA } },
    },
    members: [
      {
        id: '19',
        status: 'running',
        workflowName: 'external-flow-analysis',
        progress: 40,
        jobsStarted: 12,
        jobLimit: 400,
        activeJobCount: 2,
        excluded: false,
      },
      {
        id: '20',
        status: 'completed',
        workflowName: 'security-coverage-authn',
        incompleteUnitCount: 3,
        analysisComplete: false,
        excluded: false,
      },
    ],
    ...overrides,
  };
}

describe('assessment controls', () => {
  it('shows the phase, the pinned revision, member progress and links', () => {
    const out = html(<LaunchPanel assessment={assessment()} onChanged={noop} />);
    expect(out).toContain('Scanning');
    expect(out).toContain(`${SHA}`);
    expect(out).toContain('(branch main)');
    expect(out).toContain('href="/scans/19"');
    expect(out).toContain('12 / 400 jobs');
    expect(out).toContain('3 units not analysed');
    expect(out).toContain('starts by itself');
    expect(out).toContain('Pause');
    expect(out).toContain('Cancel');
  });

  it('offers retry and proceed-without for a failed member scan', () => {
    const value = assessment({
      status: 'needs_decision',
      members: [{ id: '19', status: 'failed', workflowName: 'external-flow-analysis', excluded: false }],
    });
    const out = html(<MemberScans assessment={value} onAsk={noop} />);
    expect(out).toContain('Retry');
    expect(out).toContain('Proceed without');
  });

  it('marks excluded workflows and tolerates missing member details', () => {
    const excluded = html(
      <MemberScans
        assessment={assessment({ members: [{ id: '19', status: 'failed', workflowName: 'w', excluded: true }] })}
        onAsk={noop}
      />
    );
    expect(excluded).toContain('reported as not analysed');
    expect(html(<MemberScans assessment={assessment({ members: null })} onAsk={noop} />)).toContain('#19, #20');
    // Old assessments without members render nothing extra.
    expect(html(<MemberScans assessment={assessment({ members: undefined })} onAsk={noop} />)).toBe('');
  });

  it('offers resume for a paused assessment and nothing for a completed one', () => {
    expect(
      html(<ControlBar assessment={assessment({ status: 'stopped', error: 'Paused by the operator.' })} onAsk={noop} />)
    ).toContain('Resume');
    expect(html(<ControlBar assessment={{ status: 'completed', configuration: {} }} onAsk={noop} />)).toBe(
      '<div style="display:flex;gap:8px;flex-wrap:wrap"></div>'
    );
  });

  it('imports tool results only before collection starts', () => {
    const open = html(<ToolImport assessment={assessment()} onImported={noop} />);
    expect(open).toContain('Tool output file');
    expect(open).toContain('<option value="sarif"');
    const closed = html(
      <ToolImport
        assessment={assessment({
          status: 'running',
          counts: { jobs: [{ status: 'running' }] },
          toolRuns: [{ id: '1', toolName: 'semgrep', inputFormat: 'sarif', findingCount: 2, status: 'imported' }],
        })}
      />
    );
    expect(closed).toContain('semgrep');
    expect(closed).toContain('can only be added before');
  });
});

describe('relaunch', () => {
  it('shows the Relaunch button only for launched assessments in a final or stopped state', () => {
    expect(html(<RelaunchButton assessment={assessment({ status: 'stopped' })} />)).toContain('Relaunch');
    expect(html(<RelaunchButton assessment={assessment({ status: 'waiting_for_scans' })} />)).toBe('');
    expect(html(<RelaunchButton assessment={assessment({ status: 'completed', configuration: {} })} />)).toBe('');
  });

  it('confirms the name, revision, workflow count, model and access program', () => {
    const markup = html(
      <RelaunchSummary
        plan={{
          name: 'Orders (relaunch)',
          revision: 'main',
          shortCommit: SHA.slice(0, 12),
          workflowCount: 4,
          model: 'gpt-x',
          codexAccessProgram: 'daybreak_blue',
        }}
      />
    );
    for (const text of ['Orders (relaunch)', `main @ ${SHA.slice(0, 12)}`, '>4<', 'gpt-x', 'Daybreak Blue']) {
      expect(markup).toContain(text);
    }
  });
});
