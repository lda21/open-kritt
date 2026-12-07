import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { AzureDevOpsSettingsForm } from './AzureDevOpsSettings.jsx';

const noop = () => {};

function render(props) {
  return renderToStaticMarkup(
    <AzureDevOpsSettingsForm
      status={{ configured: false, allowlist: [] }}
      token=""
      allowlistText=""
      saving={false}
      onTokenChange={noop}
      onAllowlistChange={noop}
      onSave={noop}
      onRemove={noop}
      {...props}
    />
  );
}

describe('Azure DevOps settings', () => {
  it('shows a write-only token field and no remove button when nothing is stored', () => {
    const html = render();
    expect(html).toContain('Not configured');
    expect(html).toContain('type="password"');
    expect(html).toContain('Code: Read');
    expect(html).not.toContain('Remove token');
  });

  it('shows the configured indicator, the allowlist and a remove button, never a token value', () => {
    const html = render({
      status: { configured: true, allowlist: ['contoso/Payments/api'] },
      allowlistText: 'contoso/Payments/api',
    });
    expect(html).toContain('Configured');
    expect(html).toContain('Remove token');
    expect(html).toContain('contoso/Payments/api');
    expect(html).toContain('placeholder="Leave empty to keep the stored token"');
    expect(html).toMatch(/id="azure-devops-token"[^>]*value=""/);
    expect(html).toContain('Save allowlist');
  });

  it('flags an invalid allowlist entry inline', () => {
    const html = render({ allowlistText: 'contoso/*/*' });
    expect(html).toContain('settings-field-error');
    expect(html).toContain('disabled=""');
  });
});
