import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import RepositoryRevisionInput, {
  IDLE_REVISION,
  RevisionFields,
  pinnedCommit,
  usesRevisionPicker,
} from './RepositoryRevisionInput.jsx';

const SHA = 'c'.repeat(40);
const noop = () => {};
const ADO = 'https://dev.azure.com/contoso/Orders/_git/api';

function fields(props) {
  return renderToStaticMarkup(
    <RevisionFields
      repository={ADO}
      refKind="branch"
      selectedRef=""
      revision={IDLE_REVISION}
      refs={{ status: 'idle', data: null, error: null }}
      connection={{ status: 'idle', message: '' }}
      onTestConnection={noop}
      onLoadRefs={noop}
      onKindChange={noop}
      onRefChange={noop}
      {...props}
    />
  );
}

describe('repository revision input', () => {
  it('keeps the free commit_sha field for GitHub on Create Scan and the picker for Azure DevOps', () => {
    const github = { repoKind: 'remote', repoUrl: 'org/repo', commit_sha: '' };
    expect(usesRevisionPicker(github)).toBe(false);
    expect(usesRevisionPicker(github, true)).toBe(true);
    expect(usesRevisionPicker({ repoKind: 'remote', repoUrl: ADO })).toBe(true);
    expect(renderToStaticMarkup(<RepositoryRevisionInput value={github} onChange={noop} />)).toContain('commit_sha');
    const ado = renderToStaticMarkup(
      <RepositoryRevisionInput value={{ repoKind: 'remote', repoUrl: ADO }} onChange={noop} />
    );
    expect(ado).toContain('Test connection');
    expect(ado).not.toContain('commit_sha');
  });

  it('explains a refused Azure DevOps URL', () => {
    const out = renderToStaticMarkup(
      <RepositoryRevisionInput
        value={{ repoKind: 'remote', repoUrl: 'https://u:pat@dev.azure.com/c/p/_git/r' }}
        onChange={noop}
      />
    );
    expect(out).toMatch(/credentials/i);
  });

  it('lists branches, shows the connection, the resolved commit and errors', () => {
    const ready = fields({
      refs: { status: 'ready', data: { branches: [{ name: 'main', commit: SHA }], tags: [], defaultBranch: 'main' } },
      connection: { status: 'ok', message: 'Connected · default branch main' },
      selectedRef: 'main',
      revision: { status: 'resolved', commit: SHA, ref: 'main', kind: 'branch' },
    });
    expect(ready).toContain('main (default)');
    expect(ready).toContain('Connected · default branch main');
    expect(ready).toContain(`resolved commit ${SHA} (branch main)`);
    const denied = fields({
      connection: { status: 'error', message: 'This repository is not on the Azure DevOps allowlist.' },
      revision: { ...IDLE_REVISION, status: 'error', error: 'Azure DevOps rejected the token for this repository.' },
    });
    expect(denied).toContain('role="alert"');
    expect(denied).toContain('allowlist');
    expect(denied).toContain('rejected the token');
    expect(fields({ refKind: 'commit', selectedRef: 'abc123' })).toContain('Use the full 40-character commit SHA.');
    expect(fields({})).toContain('No commit selected yet');
  });

  it('reports a pinned commit only once it is resolved', () => {
    expect(pinnedCommit({ revision: { status: 'resolved', commit: SHA } })).toBe(SHA);
    expect(pinnedCommit({ revision: { status: 'resolving', commit: null } })).toBeNull();
    expect(pinnedCommit({ revision: { status: 'resolved', commit: 'HEAD' } })).toBeNull();
  });
});
