import { useEffect, useState } from 'react';

import { api, apiErrorMessages } from '../api/client.js';
import { normalizeAllowlist } from '../lib/azureDevOps.js';
import { Button, Spinner } from './ui.jsx';

// Settings → Azure DevOps: a write-only Personal Access Token and the exact
// repositories it may be used for. The API only reports whether a token is
// configured; the token itself is never loaded back into the page.
export default function AzureDevOpsSettings() {
  const [status, setStatus] = useState(null);
  const [loadError, setLoadError] = useState(null);
  const [token, setToken] = useState('');
  const [allowlistText, setAllowlistText] = useState('');
  const [saving, setSaving] = useState(false);
  const [errors, setErrors] = useState([]);
  const [notice, setNotice] = useState('');

  const apply = (next) => {
    setStatus(next);
    setAllowlistText((next?.allowlist || []).join('\n'));
  };

  useEffect(() => {
    let cancelled = false;
    api
      .azureDevOpsSettings()
      .then((next) => !cancelled && apply(next))
      .catch((error) => !cancelled && setLoadError(error));
    return () => {
      cancelled = true;
    };
  }, []);

  const run = async (operation, message) => {
    setSaving(true);
    setErrors([]);
    setNotice('');
    try {
      apply(await operation());
      setToken('');
      setNotice(message);
    } catch (error) {
      setErrors(apiErrorMessages(error, { includeField: false }));
    } finally {
      setSaving(false);
    }
  };

  const save = () => {
    const allowlist = normalizeAllowlist(allowlistText);
    if (!allowlist.ok) {
      setErrors(allowlist.errors);
      return;
    }
    run(
      () =>
        api.saveAzureDevOpsSettings({ ...(token.trim() ? { token: token.trim() } : {}), allowlist: allowlist.entries }),
      token.trim() ? 'Token saved (encrypted) with its allowlist.' : 'Allowlist saved.'
    );
  };

  const remove = () => run(() => api.removeAzureDevOpsCredential(), 'Azure DevOps token removed.');

  if (loadError) return <div className="settings-error">{apiErrorMessages(loadError).join(' ')}</div>;
  if (!status) return <Spinner label="Loading Azure DevOps settings…" />;
  return (
    <AzureDevOpsSettingsForm
      status={status}
      token={token}
      allowlistText={allowlistText}
      saving={saving}
      errors={errors}
      notice={notice}
      onTokenChange={setToken}
      onAllowlistChange={setAllowlistText}
      onSave={save}
      onRemove={remove}
    />
  );
}

export function AzureDevOpsSettingsForm({
  status,
  token,
  allowlistText,
  saving,
  errors = [],
  notice = '',
  onTokenChange,
  onAllowlistChange,
  onSave,
  onRemove,
}) {
  const configured = Boolean(status?.configured);
  const allowlist = normalizeAllowlist(allowlistText);
  const allowlistIssue = allowlist.ok ? null : allowlist.errors[0];
  const canSave = !saving && allowlist.ok && allowlist.entries.length > 0 && (configured || token.trim().length > 0);
  return (
    <div className="settings-grid">
      <article className="settings-card">
        <div className="settings-card-topline">
          <h3>Personal Access Token</h3>
          <span className={`settings-badge ${configured ? 'settings-badge-live' : 'settings-badge-muted'}`}>
            {configured ? 'Configured' : 'Not configured'}
          </span>
        </div>
        <p>
          Read-only token with only the <b>Code: Read</b> scope. It is encrypted at rest, used only by the server to
          read allowlisted repositories, and never shown again.
        </p>
        <label className="settings-input-label" htmlFor="azure-devops-token">
          <span>{configured ? 'Replace token' : 'Token'}</span>
          <span className="mono">write-only</span>
        </label>
        <input
          id="azure-devops-token"
          className="mono settings-number-input"
          type="password"
          autoComplete="off"
          spellCheck={false}
          placeholder={configured ? 'Leave empty to keep the stored token' : 'Paste the token'}
          value={token}
          disabled={saving}
          onChange={(event) => onTokenChange(event.target.value)}
        />
        {configured && (
          <div className="settings-actions" style={{ marginTop: 10 }}>
            <Button variant="ghost" onClick={onRemove} disabled={saving}>
              Remove token
            </Button>
          </div>
        )}
      </article>
      <article className="settings-card">
        <div className="settings-card-topline">
          <h3>Allowed repositories</h3>
          <span className="settings-badge">{allowlist.ok ? allowlist.entries.length : '!'}</span>
        </div>
        <p>
          One <span className="mono">organization/project/repository</span> per line. The token is refused for any other
          repository. <span className="mono">organization/project/*</span> allows a whole project only when typed
          explicitly.
        </p>
        <label className="settings-input-label" htmlFor="azure-devops-allowlist">
          <span>Allowlist</span>
        </label>
        <textarea
          id="azure-devops-allowlist"
          className="mono settings-number-input"
          rows={5}
          spellCheck={false}
          placeholder="contoso/Payments/api"
          value={allowlistText}
          disabled={saving}
          aria-invalid={Boolean(allowlistIssue)}
          onChange={(event) => onAllowlistChange(event.target.value)}
        />
        {allowlistIssue && <div className="settings-field-error">{allowlistIssue}</div>}
        <div className="settings-actions" style={{ marginTop: 10 }}>
          <Button onClick={onSave} disabled={!canSave}>
            {saving ? 'Saving…' : token.trim() ? 'Save token and allowlist' : 'Save allowlist'}
          </Button>
        </div>
      </article>
      {errors.length > 0 && <div className="settings-error">{errors.join(' ')}</div>}
      {notice && <div className="settings-notice">{notice}</div>}
    </div>
  );
}
