import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Button, StatusBadge } from './ui.jsx';
import Sparkline from './operations/Sparkline.jsx';
import BurndownChart, { BurnupTable } from './BurndownChart.jsx';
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
  roundedDuration,
  runDuration,
  sampleSeries,
  scanProgressRows,
  timelineSeries,
  timelineTotals,
} from '../lib/assessmentProgress.js';
import {
  averageSpeed,
  burndownSeries,
  formatCount,
  knownWork,
  peakSpeedFromSamples,
  peakSpeedFromTimeline,
  projectBurnup,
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

function Headline({ label, value, unit, color, small = false, title, children }) {
  return (
    <div title={title} style={{ minWidth: 0 }}>
      <div className="ops-tile-label mono" style={{ fontSize: 11.5 }}>
        {label}
      </div>
      <div
        style={{
          fontSize: small ? 17 : 34,
          fontWeight: 700,
          letterSpacing: small ? 0 : '-0.02em',
          lineHeight: small ? 1.3 : 1.1,
          marginTop: small ? 8 : 4,
          color: color || 'var(--text)',
          overflowWrap: 'anywhere',
        }}
      >
        {value}
        {unit && (
          <span style={{ fontSize: 14, fontWeight: 500, color: 'var(--text-2)', letterSpacing: 0 }}> {unit}</span>
        )}
      </div>
      {children && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 8,
            fontSize: 13,
            color: 'var(--text-2)',
            marginTop: 5,
          }}
        >
          {children}
        </div>
      )}
    </div>
  );
}

function PercentBar({ percent }) {
  if (percent === null) return null;
  return (
    <div
      role="progressbar"
      aria-label="Done of the jobs known now"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={percent}
      style={{ flex: 1, maxWidth: 140, height: 6, borderRadius: 3, background: 'var(--border)', overflow: 'hidden' }}
    >
      <div style={{ width: `${percent}%`, height: '100%', background: 'var(--ok)' }} />
    </div>
  );
}

function Fact({ label, value, color, title }) {
  return (
    <span title={title} style={{ whiteSpace: 'nowrap' }}>
      {label}{' '}
      <span style={{ fontWeight: 600, fontVariantNumeric: 'tabular-nums', color: color || 'var(--text)' }}>
        {value}
      </span>
    </span>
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

function measuredNotes(burndown) {
  const notes = [];
  if (burndown.source !== 'audit') {
    notes.push(
      `Every line is sampled by this browser every ${intervalText} while this page is open (about one point a minute is kept); ` +
        'stretches while it was closed are drawn as straight lines between the samples around them.'
    );
  } else {
    notes.push(
      "Completed and failed jobs come from the engine's job audit log and cover the whole run" +
        `${burndown.binMinutes ? ` (${burndown.binMinutes}-minute steps)` : ''}.`
    );
    notes.push(
      'The engine keeps no history of its waiting queue, so the known total (finished + running + waiting jobs) is ' +
        `recorded by this browser every ${intervalText} while this page is open, and kept between visits` +
        (burndown.observedFrom === null
          ? '; none was recorded for this run yet.'
          : `, since ${timeOfDay(burndown.observedFrom)}. Where the page was closed the line is a thin dashed straight ` +
            'line between the recorded values: not observed.')
    );
  }
  if (burndown.partial) {
    notes.push(
      'Some samples miss the queue of a scan that did not report it, so the known total is a lower bound there.'
    );
  }
  notes.push(
    'The total only counts work the scans have enumerated so far; they add jobs as they run, so it grows. ' +
      'The dashed green line continues the current speed until the total known now is reached: not a finish time.'
  );
  notes.push(
    "Job counts are job attempts of the member scans plus the assessment's own jobs; waiting jobs come from the " +
      `engine's live queue. Speed uses the last ${SPEED_WINDOW_MINUTES} minutes.`
  );
  return notes;
}

export function ProgressChart({ burndown, projection, active, series, backfilling, auditFailed }) {
  const points = series.points;
  return (
    <div>
      <div className="ops-card">
        <div style={{ ...titleStyle, marginBottom: 6 }}>PROGRESS</div>
        <BurndownChart series={burndown} projection={projection} active={active} />
        {active && (
          <div style={{ ...noteStyle, fontSize: 13, marginTop: 6 }}>
            Scans keep adding jobs, so the total can still grow.
          </div>
        )}
        <details style={{ marginTop: 6 }}>
          <summary style={{ ...noteStyle, cursor: 'pointer', color: 'var(--text-3)' }}>How this is measured</summary>
          <div style={{ ...noteStyle, marginTop: 6, display: 'flex', flexDirection: 'column', gap: 6 }}>
            {measuredNotes(burndown).map((note) => (
              <p key={note} style={{ margin: 0 }}>
                {note}
              </p>
            ))}
          </div>
          {burndown.points.length > 1 && (
            <details style={{ marginTop: 6 }}>
              <summary style={{ ...noteStyle, cursor: 'pointer' }}>Data table</summary>
              <BurnupTable series={burndown} />
            </details>
          )}
        </details>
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
  const projection = active ? projectBurnup(burndown.points, speed?.perMinute) : null;
  const average = averageSpeed(known.done, duration?.seconds);
  const peak = source === 'audit' ? peakSpeedFromTimeline(timeline) : peakSpeedFromSamples(samples);
  const runners = runnersInUse(operations, assessment);
  const plus = known.partial ? '+' : '';
  const donePercent = known.total > 0 ? Math.floor((100 * known.done) / known.total) : null;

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

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))',
          gap: '14px 20px',
        }}
      >
        <Headline
          label="Done"
          value={formatCount(known.done)}
          color="var(--ok)"
          unit={`of ${formatCount(known.total)}${plus} known`}
          title="Completed jobs of all jobs known now. Scans add more as they run, so the total grows."
        >
          <PercentBar percent={donePercent} />
          <span>{donePercent === null ? '—' : `${donePercent}%`}</span>
        </Headline>
        {finished ? (
          <Headline label="Failed" value={formatCount(known.failed)} color={known.failed ? 'var(--fail)' : undefined}>
            failed job attempts
          </Headline>
        ) : (
          <Headline
            label="Left"
            value={`${formatCount(known.remaining)}${plus}`}
            color="var(--run)"
            title="Running plus waiting jobs the engine knows now. Scans add more as they run."
          >
            {overall.jobs.waitingUnknown
              ? `queue not reported for ${overall.jobs.waitingUnknown} scan${overall.jobs.waitingUnknown === 1 ? '' : 's'}`
              : active && !engineReporting
                ? 'engine not reporting'
                : `${formatCount(known.running)} running · ${formatCount(known.waiting)} waiting`}
          </Headline>
        )}
        {finished ? (
          <Headline label="Total duration" value={duration ? formatDuration(duration.seconds) : '—'}>
            created → finished
          </Headline>
        ) : (
          <Headline label="Speed" value={speed ? formatPerMinute(speed.perMinute) : '—'} unit="jobs/min">
            {speed ? `last ${Math.round(speed.minutes)} min` : 'needs a minute of data'}
          </Headline>
        )}
        {finished ? (
          <Headline label="Average speed" value={average ? formatPerMinute(average.perMinute) : '—'} unit="jobs/min">
            over the whole run
          </Headline>
        ) : (
          <Headline
            label="Known work done in"
            value={estimate.kind === 'estimate' ? `~${roundedDuration(estimate.seconds)}` : queue.headline}
            small={estimate.kind !== 'estimate'}
            title={queue.note}
          >
            {estimate.kind === 'estimate' ? 'at this speed · total can grow' : null}
          </Headline>
        )}
      </div>

      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          gap: '4px 18px',
          marginTop: 12,
          paddingTop: 10,
          borderTop: '1px solid var(--border-2, var(--border))',
          fontSize: 13,
          color: 'var(--text-2)',
        }}
      >
        {!finished && <Fact label="Elapsed" value={duration ? formatDuration(duration.seconds) : '—'} />}
        {!finished && (
          <Fact
            label="Failed"
            value={formatCount(known.failed)}
            color={known.failed ? 'var(--fail)' : undefined}
            title="Failed job attempts"
          />
        )}
        {active && (
          <Fact
            label="Runners"
            value={runners ? `${runners.mine} of ${runners.engine}` : '—'}
            title={
              runners
                ? 'Runners working for this assessment, of all runners busy in the engine'
                : 'Engine not reporting'
            }
          />
        )}
        {!finished && (
          <Fact
            label="Avg"
            value={average ? `${formatPerMinute(average.perMinute)}/min` : '—'}
            title="Average completed jobs per minute since the assessment was created"
          />
        )}
        <Fact
          label="Peak"
          value={peak ? `${formatPerMinute(peak.perMinute)}/min` : '—'}
          title={
            peak
              ? `Best ${peak.windowMinutes} minutes, at ${timeOfDay(peak.at)}`
              : `Needs ${SPEED_WINDOW_MINUTES} minutes of data`
          }
        />
        <Fact label="Scans done" value={`${overall.scans.done} of ${overall.scans.total}`} />
      </div>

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
