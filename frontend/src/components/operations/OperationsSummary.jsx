import { Link } from 'react-router-dom';
import { itemSummary } from '../../lib/operations.js';
import { useOperationsStatus } from '../../lib/useOperationsStatus.js';

// Compact, reusable engine-status chip. Drop it into a scan or assessment page:
//   <OperationsSummary scanId={scan.id} />  or  <OperationsSummary assessmentId={id} />
// With no id it summarises the whole engine. It polls /api/operations itself;
// OperationsSummaryView renders a response you already have.
export default function OperationsSummary({ scanId = null, assessmentId = null, pollMs }) {
  const { data } = useOperationsStatus(pollMs ? { pollMs } : undefined);
  return <OperationsSummaryView response={data} scanId={scanId} assessmentId={assessmentId} />;
}

export function OperationsSummaryView({ response, scanId = null, assessmentId = null }) {
  if (!response) return null;
  const summary = itemSummary(response, { scanId, assessmentId });
  const parts = [];
  let tone = 'run';
  if (!summary) {
    parts.push('Engine not reporting');
    tone = 'stop';
  } else {
    const { model, row, stale } = summary;
    if (row) {
      parts.push(`${row.runners} runner${row.runners === 1 ? '' : 's'} (${Math.round(row.share * 100)}% of busy)`);
      parts.push(
        row.estimate.known
          ? `est. ${row.estimate.text}${row.estimate.range ? ` (${row.estimate.range})` : ''}`
          : 'est. unknown'
      );
    } else {
      parts.push(`${model.runners.running}/${model.runners.maximum ?? '—'} runners busy`);
      if (scanId || assessmentId) parts.push('not running now');
    }
    if (model.bottleneck && !['no_queued_work', 'no_waiting_work', 'none'].includes(model.bottleneck.code)) {
      parts.push(model.bottleneck.summary);
      tone = model.bottleneck.code === 'provider_throttling' ? 'pend' : 'run';
    }
    if (stale) {
      parts.unshift('Stale');
      tone = 'pend';
    }
  }
  const text = parts.join(' · ');
  return (
    <Link
      to="/operations"
      className="ops-summary-chip mono"
      aria-label={`Engine operations: ${text}. Open the Operations page.`}
      title="Open the Operations page"
      style={{ color: `var(--${tone})`, background: `var(--${tone}-bg)` }}
    >
      <span aria-hidden="true" className="ops-summary-dot" style={{ background: `var(--${tone})` }} />
      <span style={{ color: 'var(--text-2)' }}>Engine</span>
      <span>{text}</span>
    </Link>
  );
}
