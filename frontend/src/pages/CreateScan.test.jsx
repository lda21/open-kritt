import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { ApiError } from '../api/client.js';
import {
  AgentSkillSearchInput,
  LocalRepoFilePreflight,
  ScanLaunchDialog,
  ScanRankerModeSection,
  scanLaunchChoiceRequired,
} from './CreateScan.jsx';
import { isValidRemoteRepo, normalizeRemoteRepo, remoteRepoError } from '../lib/repositoryInput.js';

describe('scan launch choice', () => {
  it('recognizes only the structured active-scan conflict', () => {
    expect(
      scanLaunchChoiceRequired(
        new ApiError('Choose a launch policy.', 409, [{ field: 'launchPolicy', message: 'Choose one.' }])
      )
    ).toBe(true);
    expect(scanLaunchChoiceRequired(new ApiError('Conflict.', 409))).toBe(false);
    expect(
      scanLaunchChoiceRequired(
        new ApiError('Choose a launch policy.', 422, [{ field: 'launchPolicy', message: 'Choose one.' }])
      )
    ).toBe(false);
  });

  it('offers concurrent and queued launch choices', () => {
    const html = renderToStaticMarkup(
      createElement(ScanLaunchDialog, {
        onClose: () => {},
        onChoose: () => {},
      })
    );

    expect(html).toContain('A scan is already running');
    expect(html).toContain('Start immediately');
    expect(html).toContain('Queue');
    expect(html).toContain('until capacity is available');
  });
});

describe('local repository file preflight', () => {
  it('shows an advisory comparison when the selected folder exceeds max_files', () => {
    const html = renderToStaticMarkup(
      createElement(LocalRepoFilePreflight, {
        stats: { status: 'ready', fileCount: 4250, complete: true },
        configuration: '{"max_files":4000}',
        onRetry: () => {},
      })
    );

    expect(html).toContain('4,250 / 4,000 files');
    expect(html).toContain('250 files over max_files');
    expect(html).toContain('may fail or skip files');
    expect(html).toContain('snapshot is taken when the scan starts');
  });

  it('keeps a counting error non-blocking and offers retry', () => {
    const html = renderToStaticMarkup(
      createElement(LocalRepoFilePreflight, {
        stats: { status: 'error' },
        configuration: '{}',
        onRetry: () => {},
      })
    );

    expect(html).toContain('You can still create the scan');
    expect(html).toContain('Retry count');
  });

  it('does not flash the previous repository count while a new selection loads', () => {
    const html = renderToStaticMarkup(
      createElement(LocalRepoFilePreflight, {
        stats: { repoName: 'first-repo', status: 'ready', fileCount: 42, complete: true },
        repoName: 'second-repo',
        configuration: '{"max_files":4000}',
        onRetry: () => {},
      })
    );

    expect(html).toContain('Counting snapshot files');
    expect(html).not.toContain('42 / 4,000 files');
  });

  it('does not imply an incomplete lower bound is within max_files', () => {
    const html = renderToStaticMarkup(
      createElement(LocalRepoFilePreflight, {
        stats: { status: 'ready', fileCount: 1000001, complete: false },
        configuration: '{"max_files":2000000}',
        onRetry: () => {},
      })
    );

    expect(html).toContain('cannot confirm');
    expect(html).not.toContain('data-file-count-progress');
  });

  it('warns when the folder currently contains snapshot-incompatible entries', () => {
    const html = renderToStaticMarkup(
      createElement(LocalRepoFilePreflight, {
        stats: {
          status: 'ready',
          fileCount: 12,
          complete: true,
          snapshotIssues: ['invalid_symlink', 'special_file'],
        },
        configuration: '{"max_files":4000}',
        onRetry: () => {},
      })
    );

    expect(html).toContain('absolute or out-of-root symlink');
    expect(html).toContain('unsupported special file');
    expect(html).toContain('scan is expected to fail');
  });
});

describe('agent skill search', () => {
  it('renders an accessible search field and clear action', () => {
    const html = renderToStaticMarkup(
      createElement(AgentSkillSearchInput, {
        value: 'rust',
        onChange: () => {},
        listId: 'skills-list',
      })
    );

    expect(html).toContain('role="searchbox"');
    expect(html).toContain('aria-label="Search agent skills"');
    expect(html).toContain('aria-controls="skills-list"');
    expect(html).toContain('Search by name, slug, description, or license');
    expect(html).toContain('aria-label="Clear agent skill search"');
  });

  it('hides the clear action for an empty query', () => {
    const html = renderToStaticMarkup(
      createElement(AgentSkillSearchInput, {
        value: '',
        onChange: () => {},
        listId: 'skills-list',
      })
    );

    expect(html).not.toContain('Clear agent skill search');
  });
});

describe('scan severity ranker mode', () => {
  const render = (props) =>
    renderToStaticMarkup(createElement(ScanRankerModeSection, { onChange: () => {}, ...props }));

  it('follows the selected rankers and locks the selector', () => {
    const html = render({ state: { mode: 'neutral', conflict: false, error: null }, selectedCount: 1 });

    expect(html).toContain('Follows the selected rankers.');
    const neutralRadio = html.match(/<input[^>]*value="neutral"[^>]*>/)[0];
    expect(neutralRadio).toContain('checked');
    expect(html).toMatch(/<fieldset[^>]*disabled/);
    expect(html).not.toContain('role="alert"');
  });

  it('lets custom-rule-only scans choose the mode', () => {
    const html = render({ state: { mode: 'bug_bounty', conflict: false, error: null }, selectedCount: 0 });

    expect(html).toContain('No saved ranker selected');
    expect(html).not.toMatch(/<fieldset[^>]*disabled/);
  });

  it('blocks rankers of different modes with an explanation', () => {
    const html = render({
      state: { mode: 'bug_bounty', conflict: true, error: 'Selected rankers use different modes.' },
      selectedCount: 2,
    });

    expect(html).toContain('role="alert"');
    expect(html).toContain('Selected rankers use different modes.');
    expect(html).not.toContain('Follows the selected rankers.');
  });
});

describe('remote repository input', () => {
  it('accepts GitHub and Azure DevOps repositories and sends their canonical form', () => {
    expect(isValidRemoteRepo('https://github.com/org/repo')).toBe(true);
    expect(normalizeRemoteRepo('https://github.com/org/repo.git')).toBe('org/repo');
    expect(isValidRemoteRepo('https://contoso@dev.azure.com/contoso/My%20Project/_git/api')).toBe(true);
    expect(normalizeRemoteRepo('https://contoso.visualstudio.com/My%20Project/_git/api')).toBe(
      'https://dev.azure.com/contoso/My%20Project/_git/api'
    );
  });

  it('explains why an Azure DevOps URL is refused', () => {
    expect(isValidRemoteRepo('https://u:pat@dev.azure.com/contoso/p/_git/r')).toBe(false);
    expect(remoteRepoError('https://u:pat@dev.azure.com/contoso/p/_git/r')).toMatch(/credentials/);
    expect(remoteRepoError('https://dev.azure.com.evil.example/contoso/p/_git/r')).toMatch(/dev\.azure\.com/);
    expect(remoteRepoError('gitlab.com/x')).toMatch(/GitHub/);
  });
});
