import { useState } from 'react';

import { apiErrorMessages, listRepositoryRefs, resolveRepositoryRef, api } from '../api/client.js';
import { Button } from './ui.jsx';

const FULL_SHA_RE = /^[0-9a-fA-F]{40}$/;

// Create Scan, Azure DevOps target: test the connection, pick a branch or tag
// (or type a full commit SHA) and show the resolved commit the scan will pin.
// The resolved commit is reported through onResolved({ commit, ref, kind }) or null.
// Mount it with key={repository} so a different repository starts from scratch.
export default function AzureDevOpsRevisionPicker({ repository, onResolved }) {
  const [refs, setRefs] = useState(null);
  const [connection, setConnection] = useState({ status: 'idle', message: '' });
  const [mode, setMode] = useState('ref');
  const [ref, setRef] = useState('');
  const [commit, setCommit] = useState('');
  const [resolved, setResolved] = useState(null);
  const [resolving, setResolving] = useState(false);
  const [error, setError] = useState('');

  const resolve = async (value) => {
    setResolved(null);
    onResolved(null);
    setError('');
    if (!value) return;
    setResolving(true);
    try {
      const result = await resolveRepositoryRef(repository, value);
      setResolved(result);
      onResolved(result);
    } catch (caught) {
      setError(apiErrorMessages(caught, { includeField: false }).join(' '));
    } finally {
      setResolving(false);
    }
  };

  const testConnection = async () => {
    setConnection({ status: 'loading', message: '' });
    setError('');
    try {
      const [result, list] = await Promise.all([
        api.testRepositoryConnection(repository),
        listRepositoryRefs(repository),
      ]);
      setRefs(list);
      setConnection({
        status: 'ok',
        message: result.defaultBranch ? `Connected · default branch ${result.defaultBranch}` : 'Connected',
      });
      if (mode === 'ref' && !ref && list.defaultBranch) {
        setRef(list.defaultBranch);
        resolve(`refs/heads/${list.defaultBranch}`);
      }
    } catch (caught) {
      setConnection({ status: 'error', message: apiErrorMessages(caught, { includeField: false }).join(' ') });
    }
  };

  return (
    <AzureDevOpsRevisionFields
      refs={refs}
      connection={connection}
      mode={mode}
      selectedRef={ref}
      commit={commit}
      resolved={resolved}
      resolving={resolving}
      error={error}
      onTestConnection={testConnection}
      onModeChange={(next) => {
        setMode(next);
        setResolved(null);
        onResolved(null);
        setError('');
      }}
      onRefChange={(value) => {
        setRef(value);
        resolve(value);
      }}
      onCommitChange={(value) => {
        setCommit(value);
        if (FULL_SHA_RE.test(value.trim())) resolve(value.trim());
        else {
          setResolved(null);
          onResolved(null);
        }
      }}
    />
  );
}

export function AzureDevOpsRevisionFields({
  refs,
  connection,
  mode,
  selectedRef,
  commit,
  resolved,
  resolving,
  error,
  onTestConnection,
  onModeChange,
  onRefChange,
  onCommitChange,
}) {
  const commitInvalid = mode === 'commit' && commit.trim() && !FULL_SHA_RE.test(commit.trim());
  return (
    <div className="azure-devops-revision" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
        <Button variant="ghost" onClick={onTestConnection} disabled={connection.status === 'loading'}>
          {connection.status === 'loading' ? 'Testing…' : 'Test connection'}
        </Button>
        {connection.message && (
          <span
            role={connection.status === 'error' ? 'alert' : undefined}
            style={{ fontSize: 12, color: connection.status === 'error' ? 'var(--fail)' : 'var(--text-2)' }}
          >
            {connection.message}
          </span>
        )}
      </div>
      <div style={{ display: 'flex', gap: 14, fontSize: 12.5 }}>
        <label>
          <input type="radio" checked={mode === 'ref'} onChange={() => onModeChange('ref')} /> Branch or tag
        </label>
        <label>
          <input type="radio" checked={mode === 'commit'} onChange={() => onModeChange('commit')} /> Specific commit
        </label>
      </div>
      {mode === 'ref' ? (
        <select
          aria-label="Branch or tag"
          className="mono"
          value={selectedRef}
          disabled={!refs}
          onChange={(event) => onRefChange(event.target.value)}
        >
          <option value="">{refs ? 'Select a branch or tag' : 'Test the connection to list branches and tags'}</option>
          {refs?.branches?.length > 0 && (
            <optgroup label="Branches">
              {refs.branches.map((branch) => (
                <option key={`b:${branch.name}`} value={`refs/heads/${branch.name}`}>
                  {branch.name}
                </option>
              ))}
            </optgroup>
          )}
          {refs?.tags?.length > 0 && (
            <optgroup label="Tags">
              {refs.tags.map((tag) => (
                <option key={`t:${tag.name}`} value={`refs/tags/${tag.name}`}>
                  {tag.name}
                </option>
              ))}
            </optgroup>
          )}
        </select>
      ) : (
        <input
          aria-label="Commit SHA"
          className="mono"
          placeholder="Full 40-character commit SHA"
          value={commit}
          spellCheck={false}
          onChange={(event) => onCommitChange(event.target.value)}
        />
      )}
      {commitInvalid && (
        <span style={{ fontSize: 12, color: 'var(--fail)' }}>Use the full 40-character commit SHA.</span>
      )}
      {error && (
        <span role="alert" style={{ fontSize: 12, color: 'var(--fail)' }}>
          {error}
        </span>
      )}
      <div className="mono" style={{ fontSize: 12, color: resolved ? 'var(--text)' : 'var(--text-3)' }}>
        {resolving
          ? 'Resolving…'
          : resolved
            ? `Scans commit ${resolved.commit}${resolved.kind !== 'commit' ? ` (${resolved.kind} ${resolved.ref})` : ''}`
            : 'No commit selected yet: the scan is pinned to the resolved commit.'}
      </div>
    </div>
  );
}
