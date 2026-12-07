import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Button, StatusBadge } from './ui.jsx';
import Sparkline from './operations/Sparkline.jsx';
import BurndownChart from './BurndownChart.jsx';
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
import {
  averageSpeed,
  burndownSeries,
  knownWork,
  peakSpeedFromSamples,
  peakSpeedFromTimeline,
  projectRemaining,
  remainingRows,
  runnersInUse,
} from '../lib/burndown.js';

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

const intervalText = `${Math.round(PROGRESS_POLL_MS / 1000)} s`;

function scopeNote(burndown) {
  if (burndown.source !== 'audit') {
    return (
      `Every line is sampled by this browser every ${intervalText} while this page is open (about one point a minute is kept); ` +
      'gaps while it was closed are not filled.'
    );
  }
  const audit =
    "Completed, failed and jobs started come from the engine's job audit log and cover the whole run" +
    `${burndown.binMinutes ? ` (${burndown.binMinutes}-minute steps)` : ''}.`;
  const noQueueHistory =
    'The engine keeps no history of its waiting queue, so known jobs and remaining are recorded by this browser';
  if (burndown.observedFrom === null) {
    return `${audit} ${noQueueHistory} while this page is open during the run, and none was recorded for this run yet.${
      burndown.hasStarts ? ' Jobs started is a lower bound on the known work.' : ''
    }`;
  }
  return (
    `${audit} ${noQueueHistory}: since ${timeOfDay(burndown.observedFrom)}, every ${intervalText} while this page is open, ` +
    `kept between visits.${burndown.hasStarts ? ' Before that only jobs started is known, a lower bound on the known work.' : ''}`
  );
}

export function ProgressChart({ burndown, projection, active, series, backfilling, auditFailed }) {
  const points = series.points;
  return (
    <div>
      <div className="ops-card">
        <div style={{ ...titleStyle, marginBottom: 8 }}>BURNDOWN</div>
        <BurndownChart series={burndown} projection={projection} active={active} />
        <div style={{ ...noteStyle, marginTop: 8 }}>
          {scopeNote(burndown)}
          {burndown.partial &&
            ' Some samples miss the queue of a scan that did not report it, so known jobs is a lower bound there.'}
        </div>
      </div>
      {points.length > 1 && (
        <div className="ops-card" style={{ marginTop: 12 }}>
          <Sparkline
            title={`Speed${series.binMinutes ? ` (${series.binMinutes}-minute steps)` : ''}`}
            unit=" jobs/min"
            min={0}
            height={70}
            format={formatPerMinute}
            timestamps={points.map((point) => point.at)}
            series={[{ label: 'jobs/min', color: 'var(--run)', values: points.map((point) => point.perMinute) }]}
          />
        </div>
      )}
      {backfilling && <div style={{ ...noteStyle, marginTop: 4 }}>Reading earlier history from the audit log…</div>}
      {auditFailed && (
        <div style={{ ...noteStyle, marginTop: 4 }}>
          Part of the job audit log could not be read; the chart may be incomplete.
        </div>
      )}
    </div>
  );
}

const cell = { padding: '3px 8px', textAlign: 'right' };

export function RemainingTable({ rows }) {
  if (!rows.length) return null;
  const show = (value) => (value === null || value === undefined ? '—' : value);
  return (
    <div style={{ overflowX: 'auto' }}>
      <table className="mono" style={{ fontSize: 12, borderCollapse: 'collapse', width: '100%' }}>
        <thead>
          <tr style={{ color: 'var(--text-3)', fontSize: 11 }}>
            <th style={{ ...cell, textAlign: 'left', fontWeight: 500 }}>scan</th>
            <th style={{ ...cell, fontWeight: 500 }}>completed</th>
            <th style={{ ...cell, fontWeight: 500 }}>failed</th>
            <th style={{ ...cell, fontWeight: 500 }}>running</th>
            <th style={{ ...cell, fontWeight: 500 }}>waiting</th>
            <th style={{ ...cell, fontWeight: 600 }}>remaining</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.id} style={{ borderTop: '1px solid var(--border-2, var(--border))' }}>
              <td style={{ ...cell, textAlign: 'left', overflowWrap: 'anywhere' }}>
                {row.kind === 'scan' ? (
                  <Link to={`/scans/${encodeURIComponent(row.id)}`} style={{ color: 'var(--accent)' }}>
                    #{row.id}
                  </Link>
                ) : null}{' '}
                {row.label}
              </td>
              <td style={cell}>{show(row.done)}</td>
              <td style={cell}>{show(row.failed)}</td>
              <td style={cell}>{show(row.running)}</td>
              <td style={cell}>{row.waiting === null ? 'not reported' : row.waiting}</td>
              <td style={{ ...cell, fontWeight: 600 }}>{row.remaining === null ? `${row.running}+` : row.remaining}</td>
            </tr>
          ))}
        </tbody>
      </table>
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
  const known = knownWork(overall.jobs);
  const burndown = burndownSeries({
    timeline,
    samples,
    start: assessment.createdAt,
    end: finished ? duration?.end : null,
    now,
  });
  const projection = active ? projectRemaining(burndown.points, speed?.perMinute) : null;
  const average = averageSpeed(known.done, duration?.seconds);
  const peak = source === 'audit' ? peakSpeedFromTimeline(timeline) : peakSpeedFromSamples(samples);
  const runners = runnersInUse(operations, assessment);
  const plus = known.partial ? '+' : '';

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

      <div className="ops-tiles" style={{ gridTemplateColumns: 'repeat(auto-fill, minmax(140px, 1fr))' }}>
        <Tile
          label={finished ? 'Total duration' : 'Elapsed'}
          value={duration ? formatDuration(duration.seconds) : '—'}
          sub={finished ? 'created → finished' : 'since created'}
        />
        <Tile
          label="Known jobs"
          value={`${known.total}${plus}`}
          sub="finished + running + waiting"
          title="All jobs known now. Scans add more as they run, so this total grows."
        />
        <Tile label="Completed" value={known.done} />
        <Tile
          label="Remaining"
          value={`${known.remaining}${plus}`}
          sub={
            overall.jobs.waitingUnknown
              ? `queue not reported for ${overall.jobs.waitingUnknown} scan${overall.jobs.waitingUnknown === 1 ? '' : 's'}`
              : active && !engineReporting
                ? 'engine not reporting'
                : `${known.running} running · ${known.waiting} waiting`
          }
          title="Running plus waiting jobs the engine knows now. Scans add more as they run."
        />
        <Tile label="Failed" value={known.failed} sub="failed job attempts" />
        <Tile
          label="Finished"
          value={known.percent === null ? '—' : `${Math.floor(known.percent)}%`}
          sub={`of known jobs${known.partial ? ' (queue partly unknown)' : ''}`}
          title="Completed or failed jobs as a share of the jobs known now; not a share of the final total."
        />
        {!finished && (
          <Tile
            label="Speed now"
            value={speed ? formatPerMinute(speed.perMinute) : '—'}
            unit="jobs/min"
            sub={speed ? `last ${Math.round(speed.minutes)} min` : `needs a minute of data`}
          />
        )}
        <Tile
          label="Average speed"
          value={average ? formatPerMinute(average.perMinute) : '—'}
          unit="jobs/min"
          sub="since created"
        />
        <Tile
          label="Peak speed"
          value={peak ? formatPerMinute(peak.perMinute) : '—'}
          unit="jobs/min"
          sub={
            peak
              ? `best ${peak.windowMinutes} min, at ${timeOfDay(peak.at)}`
              : `needs ${SPEED_WINDOW_MINUTES} min of data`
          }
        />
        {active && (
          <Tile
            label="Runners in use"
            value={runners ? runners.mine : '—'}
            unit={runners ? `of ${runners.engine}` : undefined}
            sub={runners ? 'this assessment · engine-wide' : 'engine not reporting'}
          />
        )}
        <Tile label="Scans done" value={overall.scans.done} unit={`of ${overall.scans.total}`} />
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
          <ProgressChart
            burndown={burndown}
            projection={projection}
            active={active}
            series={series}
            backfilling={backfilling}
            auditFailed={auditFailed}
          />
        ) : (
          <Button variant="ghost" onClick={onShowHistory}>
            Show run timeline
          </Button>
        )}
      </div>

      {rows.length > 0 && (
        <div style={{ marginTop: 18 }}>
          <div style={{ ...titleStyle, marginBottom: 6 }}>REMAINING BY SCAN</div>
          <RemainingTable rows={remainingRows(rows, engine)} />
          <div style={{ ...titleStyle, margin: '16px 0 10px' }}>MEMBER SCANS</div>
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
