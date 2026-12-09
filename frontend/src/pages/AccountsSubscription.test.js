import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { ProviderSignInRequired, providerActionLabel, providerReloginAccountId } from './Accounts.jsx';

describe('Google and Cursor subscription accounts', () => {
  it('offer add and sign-in-again actions like the other login providers', () => {
    expect(providerActionLabel({ id: 'gemini', management: 'login', configured: false, accounts: [] })).toBe(
      'Add Google account'
    );
    expect(providerActionLabel({ id: 'cursor', management: 'login', configured: true, accounts: [] })).toBe(
      'Add Cursor account'
    );
    expect(
      providerActionLabel({
        id: 'gemini',
        management: 'login',
        configured: true,
        accounts: [{ statusKind: 'expired' }],
      })
    ).toBe('Sign in to Google again');
    expect(
      providerReloginAccountId({
        id: 'cursor',
        accounts: [
          { id: 'account-ok', statusKind: 'available' },
          { id: 'account-old', statusKind: 'expired' },
        ],
      })
    ).toBe('account-old');
    expect(providerActionLabel({ id: 'claude', management: 'login', configured: true, accounts: [] })).toBe(
      'Add Claude account'
    );
  });

  it('names the provider in the sign-in-required notice', () => {
    const html = renderToStaticMarkup(createElement(ProviderSignInRequired, { providerId: 'cursor' }));
    expect(html).toContain('Sign in to Cursor again');
  });
});
