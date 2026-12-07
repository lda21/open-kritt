// Repository source and revision for a scan target, shared by Create Scan and the
// New assessment form.
//
// Without `pinRevision` it is the Create Scan target input: a GitHub repository
// with a free commit_sha (HEAD by default), or a local folder.
// With `pinRevision` the revision is chosen as a branch, a tag or a specific
// commit and resolved by the backend (POST /api/repositories/resolve-ref) to one
// commit, shown under the picker and reported in `value.revision`. The
// repository text is validated by the backend, so other providers added there
// work here unchanged.
//
// value: { repoKind, repoUrl, repoLocal, commit_sha, refKind, ref, revision }
// revision: { status: 'idle' | 'resolving' | 'resolved' | 'error', commit, ref, kind, error }
import { useEffect, useRef, useState } from 'react';
import { api } from '../api/client.js';
import SearchSelect from './SearchSelect.jsx';
import { Field, FieldError, Input, Pills } from './formControls.jsx';
import { formatRemoteRepoInput, isValidRemoteRepo, localRepoItems, localRepoMeta } from '../lib/repositoryInput.js';

export const IDLE_REVISION = Object.freeze({ status: 'idle', commit: null, ref: null, kind: null, error: null });
const RESOLVE_DELAY_MS = 400;
const FULL_COMMIT_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;

/** The pinned commit of a pinned-revision value, or null while it is not resolved. */
export function pinnedCommit(value) {
  return value?.revision?.status === 'resolved' && FULL_COMMIT_RE.test(value.revision.commit || '')
    ? value.revision.commit
    : null;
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
        pinRevision ? (
          <PinnedRevision value={value} onChange={onChange} />
        ) : (
          <div
            className="create-scan-two-column"
            style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 12, marginBottom: 12 }}
          >
            <Field label="repository">
              <Input
                value={value.repoUrl}
                onChange={(e) => onChange({ repoUrl: e.target.value })}
                onBlur={() => onChange({ repoUrl: formatRemoteRepoInput(value.repoUrl) })}
                placeholder="https://github.com/org/repo"
                mono
                style={{ borderColor: value.repoUrl && !repoUrlValid ? 'var(--fail)' : 'var(--border)' }}
              />
              {value.repoUrl && !repoUrlValid && <FieldError>Use owner/repo or a GitHub URL.</FieldError>}
            </Field>
            <Field label="commit_sha">
              <Input
                value={value.commit_sha}
                onChange={(e) => onChange({ commit_sha: e.target.value })}
                placeholder="HEAD"
                mono
              />
            </Field>
          </div>
        )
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

function PinnedRevision({ value, onChange }) {
  const repository = (value.repoUrl || '').trim();
  const refKind = value.refKind || 'branch';
  const ref = value.ref || '';
  const revision = value.revision || IDLE_REVISION;
  const [refs, setRefs] = useState({ repository: '', status: 'idle', data: null, error: null });
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;

  const loadRefs = () => {
    if (!repository || refs.repository === repository) return;
    setRefs({ repository, status: 'loading', data: null, error: null });
    api
      .listRepositoryRefs(repository)
      .then((data) => {
        setRefs({ repository, status: 'ready', data, error: null });
        if (!ref && data?.defaultBranch) onChangeRef.current({ refKind: 'branch', ref: data.defaultBranch });
      })
      .catch((error) => setRefs({ repository, status: 'error', data: null, error }));
  };

  // Resolve the chosen ref to one commit whenever the repository or the choice changes.
  useEffect(() => {
    if (!repository || !ref.trim()) {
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
            active &&
            onChangeRef.current({ revision: { ...IDLE_REVISION, status: 'error', error: error?.message || 'Failed.' } })
        );
    }, RESOLVE_DELAY_MS);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [repository, refKind, ref]);

  const options = refKind === 'tag' ? refs.data?.tags || [] : refs.data?.branches || [];
  const refsLoaded = refs.status === 'ready' && refs.repository === repository;

  return (
    <div style={{ marginBottom: 12 }}>
      <Field label="repository">
        <Input
          aria-label="repository"
          value={value.repoUrl || ''}
          onChange={(e) => onChange({ repoUrl: e.target.value, ref: '', revision: IDLE_REVISION })}
          onBlur={() => {
            onChange({ repoUrl: formatRemoteRepoInput(value.repoUrl || '') });
            loadRefs();
          }}
          placeholder="https://github.com/org/repo"
          mono
        />
      </Field>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', margin: '12px 0 8px' }}>
        <Pills
          small
          noMargin
          value={refKind}
          onChange={(kind) => onChange({ refKind: kind, ref: '', revision: IDLE_REVISION })}
          options={REF_KINDS}
        />
        {refKind !== 'commit' && !refsLoaded && (
          <button
            type="button"
            onClick={loadRefs}
            disabled={!repository || refs.status === 'loading'}
            style={{
              border: 0,
              background: 'none',
              padding: 0,
              color: repository ? 'var(--accent)' : 'var(--text-3)',
              cursor: repository ? 'pointer' : 'default',
              font: 'inherit',
              fontSize: 12.5,
            }}
          >
            {refs.status === 'loading' ? 'Loading branches and tags…' : 'Load branches and tags'}
          </button>
        )}
      </div>
      {refKind === 'commit' ? (
        <Field label="commit (full SHA)">
          <Input
            aria-label="commit"
            value={ref}
            onChange={(e) => onChange({ ref: e.target.value.trim() })}
            placeholder="40-character commit SHA"
            mono
          />
        </Field>
      ) : refsLoaded ? (
        <Field label={refKind}>
          <select
            aria-label={refKind}
            className="mono"
            value={ref}
            onChange={(e) => onChange({ ref: e.target.value })}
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
            value={ref}
            onChange={(e) => onChange({ ref: e.target.value })}
            placeholder={refKind === 'branch' ? 'main' : 'v1.2.0'}
            mono
          />
        </Field>
      )}
      {refs.status === 'error' && refs.repository === repository && (
        <FieldError>{refs.error?.message || 'Branches and tags could not be listed.'}</FieldError>
      )}
      <ResolvedCommit revision={revision} />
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
