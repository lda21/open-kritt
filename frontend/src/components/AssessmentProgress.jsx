import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Button, StatusBadge } from './ui.jsx';
import Sparkline from './operations/Sparkline.jsx';
import { formatDuration } from '../lib/operations.js';
import { useSecondClock } from '../lib/useOperationsStatus.js';
import { hasStoredTimeline, useAssessmentProgress } from '../lib/useAssessmentProgress.js';
import {
  PROGRESS_POLL_MS,
  SPEED_WINDOW_MINUTES,
  describeKnownQueue,
  formatPerMinute,
  isProgressActive,
  isProgressFinished,
  knownQueueEstimate,
  operationsScanRows,
  overallProgress,
  recentSpeedFromSamples,
  recentSpeedFromTimeline,
  runDuration,
  sampleSeries,
  scanProgressRows,
  timelineSeries,
  timelineTotals,
} from '../lib/assessmentProgress.js';

const cardStyle = {
  border: '1px solid var(--border)',
  borderRadius: 12,
  background: 'var(--surface)',
  padding: '14px 16px',
  marginBottom: 16,
};
const titleStyle = { fontSize: 11, fontWeight: 600, letterSpacing: '0.06em', color: 'var(--text-3)' };
const noteStyle = { fontSize: 12, color: 'var(--text-2)', lineHeight: 1.45 };

// Segment colours; each segment is also named in the text next to the bar.
const SEGMENTS = [
  ['done', 'completed', 'var(--ok)'],
  ['failed', 'failed', 'var(--fail)'],
  ['running', 'running', 'var(--run)'],
  ['waiting', 'waiting', 'var(--pend)'],
];

function Tile({ label, value, unit, sub, title }) {
  return (
    <div className="ops-tile" title={title}>
      <div className="ops-tile-label mono">{label}</div>
      <div className="ops-tile-value">
        {value}
        {unit && <span className="ops-tile-unit"> {unit}</span>}
      </div>
      {sub && <div className="ops-tile-sub">{sub}</div>}
    </div>
  );
}

function SegmentBar({ row, label }) {
  const parts = SEGMENTS.map(([key, name, color]) => ({ key, name, color, value: Number(row[key]) || 0 }));
  const total = parts.reduce((sum, part) => sum + part.value, 0);
  return (
    <div
      role="img"
      aria-label={`${label}: ${parts.map((part) => `${part.value} ${part.name}`).join(', ')}`}
      style={{
        display: 'flex',
        height: 8,
        borderRadius: 4,
        overflow: 'hidden',
        background: 'var(--border-2, var(--border))',
      }}
    >
      {total > 0 &&
        parts
          .filter((part) => part.value > 0)
          .map((part) => (
            <div
              key={part.key}
              title={`${part.value} ${part.name}`}
              style={{ width: `${(100 * part.value) / total}%`, background: part.color }}
            />
          ))}
    </div>
  );
}

function LimitBar({ started, limit }) {
  if (limit === null) return null;
  const percent = limit > 0 ? Math.min(100, Math.round((100 * started) / limit)) : 0;
  return (
    <div
      role="progressbar"
      aria-label="Jobs started of the job limit"
      aria-valuemin={0}
      aria-valuemax={limit}
      aria-valuenow={Math.min(started, limit)}
      style={{ height: 3, borderRadius: 2, background: 'var(--border)', overflow: 'hidden', marginTop: 4 }}
    >
      <div style={{ width: `${percent}%`, height: '100%', background: 'var(--accent)' }} />
    </div>
  );
}

function countText(row) {
  const waiting = row.waiting === null ? 'waiting not reported' : `${row.waiting} waiting`;
  return [
    row.done === null ? 'completed —' : `${row.done} completed`,
    `${row.running} running`,
    waiting,
    row.failed === null ? null : `${row.failed} failed`,
  ]
    .filter(Boolean)
    .join(' · ');
}

export function ScanProgressList({ rows }) {
  if (!rows.length) return null;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {rows.map((row) => (
        <div key={row.id} style={row.excluded ? { opacity: 0.6 } : undefined}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 8,
              flexWrap: 'wrap',
              marginBottom: 5,
              fontSize: 13,
            }}
          >
            <span style={{ minWidth: 0, overflowWrap: 'anywhere' }}>
              <Link to={`/scans/${encodeURIComponent(row.id)}`} className="mono" style={{ color: 'var(--accent)' }}>
                #{row.id}
              </Link>{' '}
              <span className="mono">{row.workflowName || 'workflow'}</span>
              {row.excluded && <span style={{ color: 'var(--text-3)', fontSize: 11.5 }}> · left out</span>}
            </span>
            <StatusBadge status={row.status} size="sm" />
          </div>
          <SegmentBar row={row} label={`Scan ${row.id} jobs`} />
          <div style={{ ...noteStyle, marginTop: 4 }}>
            {countText(row)}
            {row.waitingCapped && ' (capped by the job limit)'}
            {row.progressLabel ? ` · ${row.progressLabel}` : ''}
          </div>
          {row.jobLimit !== null ? (
            <>
              <LimitBar started={row.jobsStarted} limit={row.jobLimit} />
              <div style={{ ...noteStyle, fontSize: 11.5, marginTop: 2 }}>
                {row.jobsStarted} of {row.jobLimit} job limit started
              </div>
            </>
          ) : (
            <div style={{ ...noteStyle, fontSize: 11.5, marginTop: 2 }}>
              {row.jobsStarted} jobs started · no job limit
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

const timeOfDay = (value) => new Date(value).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

export function ProgressChart({ series, source, backfilling, auditFailed }) {
  const points = series.points;
  const timestamps = points.map((point) => point.at);
  const sourceNote =
    source === 'audit'
      ? `From the engine's job audit log (finished jobs of the member scans and the assessment)${
          series.binMinutes ? `, in ${series.binMinutes}-minute bins` : ''
        }. Kept in this browser between visits.`
      : 'Sampled by this browser every ' +
        `${Math.round(PROGRESS_POLL_MS / 1000)} s while this page is open; gaps while it was closed are not filled. ` +
        'Speed is between consecutive samples.';
  return (
    <div>
      <div className="ops-sparks" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))' }}>
        <div className="ops-card">
          <Sparkline
            title="Completed jobs (cumulative)"
            min={0}
            height={90}
            timestamps={timestamps}
            series={[{ label: 'completed', color: 'var(--ok)', values: points.map((point) => point.cumulative) }]}
          />
        </div>
        <div className="ops-card">
          <Sparkline
            title="Speed"
            unit=" jobs/min"
            min={0}
            height={90}
            format={formatPerMinute}
            timestamps={timestamps}
            series={[{ label: 'jobs/min', color: 'var(--run)', values: points.map((point) => point.perMinute) }]}
          />
        </div>
      </div>
      <div
        style={{
          ...noteStyle,
          marginTop: 6,
          display: 'flex',
          justifyContent: 'space-between',
          gap: 8,
          flexWrap: 'wrap',
        }}
      >
        <span>{sourceNote}</span>
        {points.length > 1 && (
          <span className="mono">
            {timeOfDay(points[0].at)} – {timeOfDay(points[points.length - 1].at)}
          </span>
        )}
      </div>
      {backfilling && <div style={{ ...noteStyle, marginTop: 4 }}>Reading earlier history from the audit log…</div>}
      {auditFailed && (
        <div style={{ ...noteStyle, marginTop: 4 }}>
          Part of the job audit log could not be read; the chart may be incomplete.
        </div>
      )}
    </div>
  );
}

/**
 * Everything the section shows, from data already fetched. Pure, so it can be rendered
 * in tests without a network.
 */
export function AssessmentProgressView({
  assessment,
  scanDetails = {},
  operations = null,
  timeline,
  samples = [],
  now = Date.now(),
  updatedAt = null,
  error = null,
  backfilling = false,
  auditFailed = false,
  historyShown = true,
  onShowHistory,
}) {
  const active = isProgressActive(assessment.status);
  const finished = isProgressFinished(assessment.status);
  const rows = scanProgressRows(assessment, scanDetails, operationsScanRows(operations));
  const overall = overallProgress(assessment, rows);
  const totals = timelineTotals(timeline);
  const source = totals.first !== null ? 'audit' : 'browser';
  const speed =
    source === 'audit' ? recentSpeedFromTimeline(timeline, { now }) : recentSpeedFromSamples(samples, { now });
  const estimate = knownQueueEstimate(overall.jobs, speed);
  const queue = describeKnownQueue(estimate, speed);
  const duration = runDuration(assessment, { now });
  const series =
    source === 'audit'
      ? timelineSeries(timeline, { now, end: finished ? duration?.end : null })
      : sampleSeries(samples);
  const engineReporting = Boolean(operations?.available);
  const engine = overall.engine;

  return (
    <section style={cardStyle} aria-labelledby="assessment-progress-title">
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'baseline',
          gap: 8,
          flexWrap: 'wrap',
          marginBottom: 12,
        }}
      >
        <h2 id="assessment-progress-title" style={{ ...titleStyle, margin: 0 }}>
          RUN PROGRESS
        </h2>
        <span style={{ ...noteStyle, fontSize: 11.5 }}>
          {active
            ? `Refreshes every ${Math.round(PROGRESS_POLL_MS / 1000)} s${
                updatedAt ? ` · updated ${Math.max(0, Math.round((now - updatedAt) / 1000))} s ago` : ''
              }`
            : finished
              ? 'Finished'
              : 'Not running'}
        </span>
      </div>

      <div className="ops-tiles" style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(150px, 1fr))' }}>
        <Tile label="Completed jobs" value={overall.jobs.done} />
        <Tile label="Running" value={overall.jobs.running} />
        <Tile
          label="Waiting"
          value={`${overall.jobs.waiting}${overall.jobs.waitingUnknown ? '+' : ''}`}
          sub={
            overall.jobs.waitingUnknown
              ? `queue not reported for ${overall.jobs.waitingUnknown} scan${overall.jobs.waitingUnknown === 1 ? '' : 's'}`
              : active && !engineReporting
                ? 'engine not reporting'
                : 'known now'
          }
          title="Jobs the engine has queued now. Scans add more as they run."
        />
        <Tile label="Failed" value={overall.jobs.failed} sub="failed job attempts" />
        <Tile label="Scans done" value={overall.scans.done} unit={`of ${overall.scans.total}`} />
        {!finished && (
          <Tile
            label="Speed"
            value={speed ? formatPerMinute(speed.perMinute) : '—'}
            unit="jobs/min"
            sub={speed ? `last ${Math.round(speed.minutes)} min` : `needs a minute of data`}
          />
        )}
        <Tile
          label={finished ? 'Total duration' : 'Elapsed'}
          value={duration ? formatDuration(duration.seconds) : '—'}
          sub={finished ? 'created → finished' : 'since created'}
        />
      </div>

      {!finished && (
        <div style={{ marginTop: 12 }} role="status">
          <div style={{ fontSize: 14, fontWeight: 600 }}>{queue.headline}</div>
          <div style={{ ...noteStyle, marginTop: 2 }}>{queue.note}</div>
        </div>
      )}

      {engine.total > 0 && (
        <div style={{ ...noteStyle, marginTop: 10 }}>
          Assessment stages (included above): {engine.done} completed · {engine.running} running · {engine.waiting}{' '}
          waiting · {engine.failed} failed. Later stages are planned when the current one finishes.
        </div>
      )}

      <div style={{ marginTop: 16 }}>
        {historyShown ? (
          <ProgressChart series={series} source={source} backfilling={backfilling} auditFailed={auditFailed} />
        ) : (
          <Button variant="ghost" onClick={onShowHistory}>
            Show run timeline
          </Button>
        )}
      </div>

      {rows.length > 0 && (
        <div style={{ marginTop: 18 }}>
          <div style={{ ...titleStyle, marginBottom: 10 }}>MEMBER SCANS</div>
          <ScanProgressList rows={rows} />
        </div>
      )}

      {overall.jobs.detailsMissing > 0 && (
        <div style={{ ...noteStyle, marginTop: 10 }}>
          Loading job counts for {overall.jobs.detailsMissing} scan{overall.jobs.detailsMissing === 1 ? '' : 's'}…
        </div>
      )}
      {error && (
        <div style={{ ...noteStyle, marginTop: 10, color: 'var(--fail)' }} role="alert">
          {error.message || 'Progress could not be refreshed.'}
        </div>
      )}
      <div style={{ ...noteStyle, fontSize: 11.5, marginTop: 12, color: 'var(--text-3)' }}>
        Job counts are job attempts of the member scans plus the assessment&apos;s own jobs; waiting jobs come from the
        engine&apos;s live queue and cover only work it has enumerated so far. Speed uses the last{' '}
        {SPEED_WINDOW_MINUTES} minutes.
      </div>
    </section>
  );
}

export default function AssessmentProgress({ assessment }) {
  const active = isProgressActive(assessment.status);
  // A finished run reads the audit log only on request, or when this browser already has its timeline.
  const [historyRequested, setHistoryRequested] = useState(() => hasStoredTimeline(assessment.id));
  const historyShown = active || historyRequested;
  const progress = useAssessmentProgress(assessment, { active, history: historyShown });
  const now = useSecondClock();
  return (
    <AssessmentProgressView
      assessment={assessment}
      scanDetails={progress.scanDetails}
      operations={progress.operations}
      timeline={progress.timeline}
      samples={progress.samples}
      now={now}
      updatedAt={progress.updatedAt}
      error={progress.error}
      backfilling={progress.backfilling}
      auditFailed={progress.auditFailed}
      historyShown={historyShown}
      onShowHistory={() => setHistoryRequested(true)}
    />
  );
}
