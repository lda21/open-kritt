import { describe, expect, it } from 'vitest';

import { isRepositoryAllowed, normalizeAllowlist, parseAzureDevOpsUrl } from './azureDevOps.js';

const CANONICAL = 'https://dev.azure.com/contoso/My%20Project/_git/api';

describe('Azure DevOps URLs (browser copy)', () => {
  it('normalizes accepted forms to the canonical dev.azure.com URL', () => {
    for (const input of [
      CANONICAL,
      'https://contoso@dev.azure.com/contoso/My%20Project/_git/api',
      'https://contoso.visualstudio.com/My%20Project/_git/api',
      'https://contoso.visualstudio.com/DefaultCollection/My%20Project/_git/api/',
    ]) {
      expect(parseAzureDevOpsUrl(input)).toMatchObject({ ok: true, canonicalUrl: CANONICAL });
    }
  });

  it('rejects credentials, lookalike hosts, query strings and traversal', () => {
    for (const [input, message] of [
      ['https://u:p@dev.azure.com/contoso/p/_git/r', /credentials/],
      ['https://dev.azure.com.evil.example/contoso/p/_git/r', /dev\.azure\.com/],
      ['https://evil.example/dev.azure.com/contoso/p/_git/r', /dev\.azure\.com/],
      ['https://dev.azure.com/contoso/p/_git/r?x=1', /query/],
      ['https://dev.azure.com/contoso/../_git/r', /traversal/],
      ['http://dev.azure.com/contoso/p/_git/r', /https/],
    ]) {
      const parsed = parseAzureDevOpsUrl(input);
      expect(parsed.ok).toBe(false);
      expect(parsed.message).toMatch(message);
    }
  });

  it('matches the allowlist exactly, case-insensitively, with explicit project wildcards only', () => {
    expect(normalizeAllowlist('contoso/My%20Project/api\ncontoso/my project/API').entries).toEqual([
      'contoso/My Project/api',
    ]);
    expect(normalizeAllowlist('contoso/*/*').ok).toBe(false);
    expect(isRepositoryAllowed(CANONICAL, ['contoso/my project/API'])).toBe(true);
    expect(isRepositoryAllowed(CANONICAL, ['contoso/My Project/*'])).toBe(true);
    expect(isRepositoryAllowed(`${CANONICAL}-evil`, ['contoso/My Project/api'])).toBe(false);
  });
});
