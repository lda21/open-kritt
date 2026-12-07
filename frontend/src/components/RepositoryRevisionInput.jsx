// Repository source and revision for a scan target, shared by Create Scan and the
// New assessment form, for GitHub and Azure DevOps repositories and local folders.
//
// Create Scan (no `pinRevision`): a GitHub repository keeps the free commit_sha
// field (HEAD by default). An Azure DevOps repository, and every remote
// repository of the New assessment form (`pinRevision`), uses the revision
// picker instead: Test connection, branch or tag list (or a typed name), or a
// specific full commit, resolved by the backend (POST /api/repositories/resolve-ref)
// to one commit, which is shown and reported in `value.revision`. The caller
// keeps its submit button disabled until `pinnedCommit(value)` is set.
//
// value: { repoKind, repoUrl, repoLocal, commit_sha, refKind, ref, revision }
// revision: { status: 'idle' | 'resolving' | 'resolved' | 'error', commit, ref, kind, error }
import { useEffect, useRef, useState } from 'react';
import { api, apiErrorMessages } from '../api/client.js';
import SearchSelect from './SearchSelect.jsx';
import { Button } from './ui.jsx';
import { Field, FieldError, Input, Pills } from './formControls.jsx';
import {
  formatRemoteRepoInput,
  isAzureDevOpsInput,
  isValidRemoteRepo,
  localRepoItems,
  localRepoMeta,
  normalizeRemoteRepo,
  remoteRepoError,
} from '../lib/repositoryInput.js';

export const IDLE_REVISION = Object.freeze({ status: 'idle', commit: null, ref: null, kind: null, error: null });
const RESOLVE_DELAY_MS = 400;
const FULL_COMMIT_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;

/** The pinned commit of a pinned-revision value, or null while it is not resolved. */
export function pinnedCommit(value) {
  return value?.revision?.status === 'resolved' && FULL_COMMIT_RE.test(value.revision.commit || '')
    ? value.revision.commit
    : null;
}

/** Whether this target is chosen with the revision picker (and so must be pinned before submitting). */
export function usesRevisionPicker(value, pinRevision = false) {
  return value?.repoKind === 'remote' && (pinRevision || isAzureDevOpsInput(value?.repoUrl));
}

function errorText(error) {
  return apiErrorMessages(error, { includeField: false }).join(' ') || error?.message || 'Request failed.';
}

export default function RepositoryRevisionInput({
  value,
  onChange,
  localRepos,
  localExtra = null,
  pinRevision = false,
}) {
  const localItems = localRepoItems(localRepos);
  const localMeta = localRepoMeta;
  const repoUrlValid = isValidRemoteRepo((value.repoUrl || '').trim());
  const picker = usesRevisionPicker(value, pinRevision);
  const [blurs, setBlurs] = useState(0);

  return (
    <>
      <Pills
        value={value.repoKind}
        onChange={(k) => onChange({ repoKind: k })}
        options={[
          ['remote', 'Remote'],
          ['local', 'Local'],
        ]}
      />

      {value.repoKind === 'remote' ? (
        <>
          <div
            className="create-scan-two-column"
            style={{ display: 'grid', gridTemplateColumns: picker ? '1fr' : '2fr 1fr', gap: 12, marginBottom: 12 }}
          >
            <Field label="repository">
              <Input
                aria-label="repository"
                value={value.repoUrl || ''}
                onChange={(e) => onChange({ repoUrl: e.target.value, ref: '', revision: IDLE_REVISION })}
                onBlur={() => {
                  onChange({ repoUrl: formatRemoteRepoInput(value.repoUrl || '') });
                  setBlurs((count) => count + 1);
                }}
                placeholder="https://github.com/org/repo or https://dev.azure.com/org/project/_git/repo"
                mono
                style={{ borderColor: value.repoUrl && !repoUrlValid ? 'var(--fail)' : 'var(--border)' }}
              />
              {value.repoUrl && !repoUrlValid && <FieldError>{remoteRepoError(value.repoUrl)}</FieldError>}
            </Field>
            {!picker && (
              <Field label="commit_sha">
                <Input
                  value={value.commit_sha}
                  onChange={(e) => onChange({ commit_sha: e.target.value })}
                  placeholder="HEAD"
                  mono
                />
              </Field>
            )}
          </div>
          {picker && (
            <RevisionPicker
              repository={repoUrlValid ? normalizeRemoteRepo(value.repoUrl) : ''}
              value={value}
              onChange={onChange}
              loadSignal={blurs}
            />
          )}
        </>
      ) : (
        <div style={{ marginBottom: 12 }}>
          <Field label="local repository">
            <SearchSelect
              height={38}
              items={localItems}
              value={value.repoLocal}
              onChange={(name) => onChange({ repoLocal: name })}
              placeholder="Search local repos…"
              emptyText="No local repos found under the configured root."
              renderTrigger={(r) => (
                <span style={{ display: 'flex', alignItems: 'center', gap: 9, minWidth: 0 }}>
                  <span className="mono" style={{ fontSize: 13, color: r ? 'var(--text)' : 'var(--text-3)' }}>
                    {r?.name || 'Select a local repository'}
                  </span>
                  {r && (
                    <span className="mono" style={{ fontSize: 11, color: 'var(--text-3)' }}>
                      {localMeta(r)}
                    </span>
                  )}
                </span>
              )}
              renderItem={(r) => (
                <div style={{ minWidth: 0 }}>
                  <div className="mono" style={{ fontWeight: 600, fontSize: 12.5 }}>
                    {r.name}
                  </div>
                  <div className="mono" style={{ fontSize: 10.5, color: 'var(--text-3)', marginTop: 2 }}>
                    {r.path} · {localMeta(r) || 'not a git repo'}
                  </div>
                </div>
              )}
              filter={(r, q) => r.name.toLowerCase().includes(q)}
            />
          </Field>
          {localExtra}
          <div
            style={{
              display: 'flex',
              alignItems: 'flex-start',
              gap: 7,
              fontSize: 11.5,
              color: 'var(--text-3)',
              marginTop: 7,
              lineHeight: 1.5,
            }}
          >
            <span style={{ flex: 'none' }}>ⓘ</span>
            At scan start, open·kritt takes one snapshot of this folder, including modified and untracked files but
            excluding .git. Git is not required. The selected model provider receives the snapshot contents; create a
            new scan to capture later changes.
          </div>
        </div>
      )}
      {pinRevision && value.repoKind === 'local' && (
        <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-2)', margin: '-4px 0 12px' }}>
          revision: not recorded · every scan snapshots the folder when it starts, so keep it unchanged until all scans
          have started
        </div>
      )}
    </>
  );
}

const REF_KINDS = [
  ['branch', 'Branch'],
  ['tag', 'Tag'],
  ['commit', 'Commit'],
];

export function RevisionPicker({ repository, value, onChange, loadSignal = 0 }) {
  const refKind = value.refKind || 'branch';
  const ref = value.ref || '';
  const revision = value.revision || IDLE_REVISION;
  const [refs, setRefs] = useState({ repository: '', status: 'idle', data: null, error: null });
  const [connection, setConnection] = useState({ repository: '', status: 'idle', message: '' });
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;

  const applyRefs = (data) => {
    setRefs({ repository, status: 'ready', data, error: null });
    if (!ref && data?.defaultBranch && refKind === 'branch') {
      onChangeRef.current({ refKind: 'branch', ref: data.defaultBranch });
    }
  };
  const loadRefs = () => {
    if (!repository || refs.repository === repository) return;
    setRefs({ repository, status: 'loading', data: null, error: null });
    api
      .listRepositoryRefs(repository)
      .then(applyRefs)
      .catch((error) => setRefs({ repository, status: 'error', data: null, error: errorText(error) }));
  };
  const testConnection = async () => {
    if (!repository) return;
    setConnection({ repository, status: 'loading', message: '' });
    try {
      const [result, list] = await Promise.all([
        api.testRepositoryConnection(repository),
        api.listRepositoryRefs(repository),
      ]);
      applyRefs(list);
      setConnection({
        repository,
        status: 'ok',
        message: result?.defaultBranch ? `Connected · default branch ${result.defaultBranch}` : 'Connected',
      });
    } catch (error) {
      setConnection({ repository, status: 'error', message: errorText(error) });
    }
  };

  // Leaving the repository field lists its branches and tags once.
  useEffect(() => {
    if (loadSignal) loadRefs();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loadSignal]);

  // Resolve the chosen ref to one commit whenever the repository or the choice changes.
  useEffect(() => {
    if (!repository || !ref.trim() || (refKind === 'commit' && !FULL_COMMIT_RE.test(ref.trim()))) {
      onChangeRef.current({ revision: IDLE_REVISION });
      return undefined;
    }
    let active = true;
    onChangeRef.current({ revision: { ...IDLE_REVISION, status: 'resolving' } });
    const timer = setTimeout(() => {
      api
        .resolveRepositoryRef(repository, ref.trim(), refKind === 'commit' ? undefined : refKind)
        .then((result) => active && onChangeRef.current({ revision: { status: 'resolved', error: null, ...result } }))
        .catch(
          (error) =>
            active && onChangeRef.current({ revision: { ...IDLE_REVISION, status: 'error', error: errorText(error) } })
        );
    }, RESOLVE_DELAY_MS);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [repository, refKind, ref]);

  return (
    <RevisionFields
      repository={repository}
      refKind={refKind}
      selectedRef={ref}
      revision={revision}
      refs={refs.repository === repository ? refs : { status: 'idle', data: null, error: null }}
      connection={connection.repository === repository ? connection : { status: 'idle', message: '' }}
      onTestConnection={testConnection}
      onLoadRefs={loadRefs}
      onKindChange={(kind) => onChange({ refKind: kind, ref: '', revision: IDLE_REVISION })}
      onRefChange={(next) => onChange({ ref: next })}
    />
  );
}

const linkButtonStyle = (enabled) => ({
  border: 0,
  background: 'none',
  padding: 0,
  color: enabled ? 'var(--accent)' : 'var(--text-3)',
  cursor: enabled ? 'pointer' : 'default',
  font: 'inherit',
  fontSize: 12.5,
});

/** Presentational part of the revision picker. */
export function RevisionFields({
  repository,
  refKind,
  selectedRef,
  revision,
  refs,
  connection,
  onTestConnection,
  onLoadRefs,
  onKindChange,
  onRefChange,
}) {
  const options = refKind === 'tag' ? refs.data?.tags || [] : refs.data?.branches || [];
  const refsLoaded = refs.status === 'ready';
  const commitInvalid = refKind === 'commit' && selectedRef.trim() && !FULL_COMMIT_RE.test(selectedRef.trim());
  return (
    <div style={{ marginBottom: 12 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 10 }}>
        <Button
          variant="ghost"
          onClick={onTestConnection}
          disabled={!repository || connection.status === 'loading'}
          style={{ height: 30, padding: '0 12px', fontSize: 12.5 }}
        >
          {connection.status === 'loading' ? 'Testing…' : 'Test connection'}
        </Button>
        {connection.message && (
          <span
            role={connection.status === 'error' ? 'alert' : 'status'}
            style={{ fontSize: 12, color: connection.status === 'error' ? 'var(--fail)' : 'var(--text-2)' }}
          >
            {connection.message}
          </span>
        )}
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 8 }}>
        <Pills small noMargin value={refKind} onChange={onKindChange} options={REF_KINDS} />
        {refKind !== 'commit' && !refsLoaded && (
          <button
            type="button"
            onClick={onLoadRefs}
            disabled={!repository || refs.status === 'loading'}
            style={linkButtonStyle(Boolean(repository))}
          >
            {refs.status === 'loading' ? 'Loading branches and tags…' : 'Load branches and tags'}
          </button>
        )}
      </div>
      {refKind === 'commit' ? (
        <Field label="commit (full SHA)">
          <Input
            aria-label="commit"
            value={selectedRef}
            onChange={(e) => onRefChange(e.target.value.trim())}
            placeholder="Full 40-character commit SHA"
            mono
          />
          {commitInvalid && <FieldError>Use the full 40-character commit SHA.</FieldError>}
        </Field>
      ) : refsLoaded ? (
        <Field label={refKind}>
          <select
            aria-label={refKind}
            className="mono"
            value={selectedRef}
            onChange={(e) => onRefChange(e.target.value)}
            style={{
              width: '100%',
              height: 38,
              padding: '0 10px',
              borderRadius: 8,
              border: '1px solid var(--border)',
              background: 'var(--surface)',
              color: 'var(--text)',
            }}
          >
            <option value="">
              {options.length ? `Select a ${refKind}` : refKind === 'tag' ? 'No tags found' : 'No branches found'}
            </option>
            {options.map((item) => (
              <option key={item.name} value={item.name}>
                {item.name}
                {refKind === 'branch' && item.name === refs.data?.defaultBranch ? ' (default)' : ''}
              </option>
            ))}
          </select>
        </Field>
      ) : (
        <Field label={`${refKind} name`}>
          <Input
            aria-label={`${refKind} name`}
            value={selectedRef}
            onChange={(e) => onRefChange(e.target.value)}
            placeholder={refKind === 'branch' ? 'main' : 'v1.2.0'}
            mono
          />
        </Field>
      )}
      {refs.status === 'error' && <FieldError>{refs.error || 'Branches and tags could not be listed.'}</FieldError>}
      {revision.status === 'idle' ? (
        <div className="mono" style={{ fontSize: 11.5, marginTop: 8, color: 'var(--text-3)' }}>
          No commit selected yet: the scan is pinned to the resolved commit.
        </div>
      ) : (
        <ResolvedCommit revision={revision} />
      )}
    </div>
  );
}

export function ResolvedCommit({ revision }) {
  if (!revision || revision.status === 'idle') return null;
  if (revision.status === 'error') return <FieldError>{revision.error}</FieldError>;
  return (
    <div
      className="mono"
      role="status"
      style={{ fontSize: 11.5, marginTop: 8, color: revision.status === 'resolved' ? 'var(--ok)' : 'var(--text-3)' }}
    >
      {revision.status === 'resolving'
        ? 'resolving…'
        : `resolved commit ${revision.commit}${revision.kind === 'commit' ? '' : ` (${revision.kind} ${revision.ref})`}`}
    </div>
  );
}
