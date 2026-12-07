import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { AzureDevOpsRevisionFields } from './AzureDevOpsRevisionPicker.jsx';

const noop = () => {};
const SHA = 'a'.repeat(40);

function render(props) {
  return renderToStaticMarkup(
    <AzureDevOpsRevisionFields
      refs={null}
      connection={{ status: 'idle', message: '' }}
      mode="ref"
      selectedRef=""
      commit=""
      resolved={null}
      resolving={false}
      error=""
      onTestConnection={noop}
      onModeChange={noop}
      onRefChange={noop}
      onCommitChange={noop}
      {...props}
    />
  );
}

describe('Azure DevOps revision picker', () => {
  it('asks for a connection test before listing refs', () => {
    const html = render();
    expect(html).toContain('Test connection');
    expect(html).toContain('Test the connection to list branches and tags');
    expect(html).toContain('No commit selected yet');
  });

  it('lists branches and tags and shows the resolved commit', () => {
    const html = render({
      refs: { branches: [{ name: 'main', commit: SHA }], tags: [{ name: 'v1.0', commit: SHA }], defaultBranch: 'main' },
      connection: { status: 'ok', message: 'Connected · default branch main' },
      selectedRef: 'refs/heads/main',
      resolved: { commit: SHA, ref: 'main', kind: 'branch' },
    });
    expect(html).toContain('<optgroup label="Branches">');
    expect(html).toContain('value="refs/tags/v1.0"');
    expect(html).toContain(`Scans commit ${SHA} (branch main)`);
    expect(html).toContain('Connected · default branch main');
  });

  it('validates a specific commit and surfaces errors', () => {
    const html = render({ mode: 'commit', commit: 'abc123', error: 'This repository is not on the allowlist.' });
    expect(html).toContain('Use the full 40-character commit SHA.');
    expect(html).toContain('role="alert"');
    expect(html).toContain('not on the allowlist');
  });
});
