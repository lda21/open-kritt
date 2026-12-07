import { Link } from 'react-router-dom';
import { useState } from 'react';
import { api } from '../api/client.js';
import { useFetch } from '../lib/useFetch.js';
import { usePageChrome } from '../context/ui.jsx';
import { Spinner, ErrorState, EmptyState, StatusBadge, Button } from '../components/ui.jsx';
import Pagination from '../components/Pagination.jsx';
import { formatDateTime, stageLabel } from '../lib/assessments.js';

const PAGE_SIZE = 12;
const DOCS_URL = 'https://docs.kritt.ai/assessments/overview';

const thStyle = {
  textAlign: 'left',
  fontWeight: 500,
  fontSize: 11.5,
  color: 'var(--text-3)',
  padding: '9px 12px',
  borderBottom: '1px solid var(--border)',
  whiteSpace: 'nowrap',
};
const tdStyle = { padding: '11px 12px', borderBottom: '1px solid var(--border-2)', fontSize: 13, verticalAlign: 'top' };

export function AssessmentsEmpty() {
  return (
    <EmptyState
      title="No security assessments yet"
      sub={
        <>
          A security assessment scans one repository revision with the assessment portfolio and combines the scans and
          imported tool output into one verified OWASP ASVS report. Start one with <strong>New assessment</strong>. See{' '}
          <a href={DOCS_URL} target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>
            Security assessments
          </a>{' '}
          in the documentation.
        </>
      }
    />
  );
}

export function AssessmentsTable({ items }) {
  return (
    <div
      style={{ overflowX: 'auto', border: '1px solid var(--border)', borderRadius: 12, background: 'var(--surface)' }}
    >
      <table style={{ width: '100%', minWidth: 880, borderCollapse: 'collapse' }}>
        <thead>
          <tr>
            <th style={thStyle}>Name</th>
            <th style={thStyle}>Target</th>
            <th style={thStyle}>Status</th>
            <th style={thStyle}>Stage</th>
            <th style={thStyle}>Scans</th>
            <th style={thStyle}>Model</th>
            <th style={thStyle}>ASVS</th>
            <th style={thStyle}>Created</th>
            <th style={thStyle}>Completed</th>
          </tr>
        </thead>
        <tbody>
          {items.map((assessment) => (
            <tr key={assessment.id}>
              <td style={tdStyle}>
                <Link
                  to={`/assessments/${encodeURIComponent(assessment.id)}`}
                  style={{ color: 'var(--text)', fontWeight: 600, textDecoration: 'none' }}
                >
                  {assessment.name || `Assessment #${assessment.id}`}
                </Link>
              </td>
              <td className="mono" style={{ ...tdStyle, fontSize: 12, overflowWrap: 'anywhere', minWidth: 150 }}>
                {assessment.repoFull || '—'}
              </td>
              <td style={tdStyle}>
                <StatusBadge status={assessment.status} size="sm" />
              </td>
              <td style={tdStyle}>{stageLabel(assessment.stage) || '—'}</td>
              <td style={tdStyle}>{(assessment.scanIds || []).length}</td>
              <td style={tdStyle}>{assessment.model || '—'}</td>
              <td style={tdStyle}>L{assessment.asvsLevel}</td>
              <td style={{ ...tdStyle, whiteSpace: 'nowrap' }}>{formatDateTime(assessment.createdAt)}</td>
              <td style={{ ...tdStyle, whiteSpace: 'nowrap' }}>{formatDateTime(assessment.completedAt)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function Assessments() {
  const [page, setPage] = useState(1);
  usePageChrome([{ label: 'Assessments', active: true }], { label: '+ New assessment', to: '/assessments/new' }, []);
  const { data, loading, error, reload } = useFetch(() => api.assessments({ page, pageSize: PAGE_SIZE }), [page], {
    pollMs: 5000,
  });
  const items = data?.items || [];

  return (
    <div className="assessments-page" style={{ padding: '30px 32px', maxWidth: 1180 }}>
      <div
        style={{
          marginBottom: 18,
          display: 'flex',
          alignItems: 'flex-end',
          justifyContent: 'space-between',
          gap: 12,
          flexWrap: 'wrap',
        }}
      >
        <div>
          <div style={{ fontSize: 27, fontWeight: 600, letterSpacing: '-0.02em' }}>Assessments</div>
          <div style={{ fontSize: 14, color: 'var(--text-2)', marginTop: 3 }}>
            {data
              ? `${data.totalItems} security assessment${data.totalItems === 1 ? '' : 's'}`
              : 'Verified OWASP ASVS reports combining several scans.'}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <Button variant="ghost" to="/assessments/new?source=existing">
            From existing scans
          </Button>
          <Button to="/assessments/new">New assessment</Button>
        </div>
      </div>
      {loading && !data && <Spinner />}
      {error && <ErrorState error={error} onRetry={reload} />}
      {data && items.length === 0 && <AssessmentsEmpty />}
      {data && items.length > 0 && (
        <>
          <AssessmentsTable items={items} />
          <Pagination
            page={data.page}
            pageSize={data.pageSize}
            totalItems={data.totalItems}
            totalPages={data.totalPages}
            startIndex={(data.page - 1) * data.pageSize}
            endIndex={Math.min(data.page * data.pageSize, data.totalItems)}
            setPage={setPage}
            itemLabel="assessments"
          />
        </>
      )}
    </div>
  );
}
