import { Link } from 'react-router-dom';
import { usePageChrome } from '../context/ui.jsx';
import { Button, EmptyState, ErrorState, Spinner } from '../components/ui.jsx';
import Sparkline from '../components/operations/Sparkline.jsx';
import {
  bottleneckTone,
  LEVEL_LABEL,
  OPERATIONS_POLL_MS,
  backoffRemainingNow,
  formatBytes,
  formatDuration,
  formatMbPerSecond,
  formatOpsPerSecond,
  formatPercent,
  formatRate,
  levelFor,
  operationsModel,
  viewState,
} from '../lib/operations.js';
import { useOperationsStatus, useSecondClock } from '../lib/useOperationsStatus.js';

export default function Operations() {
  usePageChrome([{ label: 'Operations', active: true }], null, []);
  const { data, error, fetchedAt, refresh } = useOperationsStatus();
  const now = useSecondClock();
  return <OperationsView response={data} error={error} fetchedAt={fetchedAt} now={now} onRetry={refresh} />;
}

const LEVEL_COLOR = { ok: 'var(--ok)', warn: 'var(--pend)', crit: 'var(--fail)', unknown: 'var(--text-3)' };
const LEVEL_ICON = { ok: '●', warn: '▲', crit: '■', unknown: '○' };
const IDLE_CODES = new Set(['no_queued_work', 'no_waiting_work', 'none']);

function ago(seconds) {
  if (seconds === null || seconds === undefined) return 'unknown';
  return seconds < 90 ? `${Math.round(seconds)} s ago` : `${formatDuration(seconds)} ago`;
}

export function OperationsView({ response, error = null, fetchedAt = null, now = Date.now(), onRetry }) {
  const state = viewState(response, { error });
  const sinceFetch = fetchedAt ? Math.max(0, (now - fetchedAt) / 1000) : null;

  return (
    <div className="ops-page" style={{ padding: '30px 32px 56px', maxWidth: 1240 }}>
      <div className="ops-heading">
        <div>
          <h1 style={{ fontSize: 27, fontWeight: 600, letterSpacing: '-0.02em', margin: 0 }}>Operations</h1>
          <div style={{ fontSize: 13, color: 'var(--text-2)', marginTop: 4 }}>
            Live engine concurrency, what limits it and how long the running work should take.
          </div>
        </div>
        <div className="ops-updated mono" role="status" aria-live="polite">
          {fetchedAt ? (
            <>
              Updated {ago(sinceFetch)}
              {response?.available && response.ageSeconds !== null && response.ageSeconds !== undefined
                ? ` · engine report ${ago(response.ageSeconds + (sinceFetch || 0))}`
                : ''}
            </>
          ) : (
            'Loading…'
          )}
          <span className="ops-updated-note">
            Refreshes every {OPERATIONS_POLL_MS / 1000} s while this tab is visible
          </span>
        </div>
      </div>

      {state === 'loading' && <Spinner label="Loading engine status…" />}
      {state === 'error' && <ErrorState error={error} onRetry={onRetry} />}
      {error && response && (
        <Banner tone="fail" title="Refresh failed">
          {error.message || 'The API did not answer.'} Showing the figures from {ago(sinceFetch)}.
        </Banner>
      )}
      {state === 'not_reported' && (
        <EmptyState
          title="The engine is not reporting"
          sub={
            response?.reason === 'unreadable' ? (
              'The engine status file could not be read. It is rewritten at the next metrics interval.'
            ) : (
              <>
                The engine is offline or has not written its first status yet. Metrics are written every{' '}
                <code className="mono" style={{ overflowWrap: 'anywhere' }}>
                  ENGINE_CONCURRENCY_METRICS_INTERVAL_SECONDS
                </code>{' '}
                (0 turns them off).
              </>
            )
          }
          action={
            <Button variant="ghost" onClick={onRetry}>
              Check again
            </Button>
          }
        />
      )}
      {(state === 'live' || state === 'stale') && (
        <OperationsBody response={response} stale={state === 'stale'} sinceFetch={sinceFetch || 0} />
      )}
    </div>
  );
}

function Banner({ tone, title, children }) {
  return (
    <div
      role={tone === 'fail' ? 'alert' : 'status'}
      className="ops-banner"
      style={{ borderColor: `var(--${tone})`, background: `var(--${tone}-bg)` }}
    >
      <span aria-hidden="true" style={{ color: `var(--${tone})`, fontWeight: 700 }}>
        {tone === 'fail' ? '■' : '▲'}
      </span>
      <div>
        <strong>{title}.</strong> <span style={{ color: 'var(--text-2)' }}>{children}</span>
      </div>
    </div>
  );
}

function OperationsBody({ response, stale, sinceFetch }) {
  const m = operationsModel(response);
  const idle = m.bottleneck ? IDLE_CODES.has(m.bottleneck.code) : true;
  const backoffLeft = backoffRemainingNow(m.throttling.backoffRemaining, response.ageSeconds, sinceFetch);
  const bottleneckSummary =
    m.bottleneck?.code === 'provider_throttling' && backoffLeft !== null && m.throttling.backoffActive
      ? `Provider throttling (backing off, ${Math.round(backoffLeft)} s left)`
      : m.bottleneck?.summary || 'Not reported';
  const queuedTotal = m.queued.scanJobs + m.queued.assessmentJobs;
  const nothingRunning = !m.scans.length && !m.assessments.length;

  return (
    <>
      {stale && (
        <Banner tone="pend" title="Stale figures">
          The engine last reported {ago(response.ageSeconds + sinceFetch)} (expected every{' '}
          {m.intervalSeconds ? formatDuration(m.intervalSeconds) : 'minute'}). It may be offline or busy; the values
          below are from that report.
        </Banner>
      )}

      <section aria-labelledby="ops-now" className="ops-section">
        <h2 id="ops-now" className="ops-h2">
          Now
        </h2>
        <div className="ops-tiles">
          <Tile
            label="Bottleneck"
            value={bottleneckSummary}
            small
            wide
            tone={idle ? null : bottleneckTone(m.bottleneck?.code)}
            sub={
              m.bottleneck?.limit
                ? `${m.bottleneck.limit.name}${
                    m.bottleneck.limit.value !== null && m.bottleneck.limit.value !== undefined
                      ? ` = ${m.bottleneck.limit.value}`
                      : ''
                  }`
                : m.bottleneck?.detail || null
            }
            title={m.bottleneck?.detail}
          />
          <Tile
            label="Active runners"
            value={`${m.runners.running}`}
            unit={m.runners.target !== null ? `of ${m.runners.target}` : null}
            sub={`${m.assessmentPool.running} assessment · ${Math.max(0, m.runners.running - m.assessmentPool.running)} scan`}
          />
          <Tile
            label="Queued jobs"
            value={`${queuedTotal}${m.queued.unknownQueued ? '+' : ''}`}
            sub={[
              `${m.queued.scanJobs} scan · ${m.queued.assessmentJobs} assessment`,
              m.queued.waitingScans ? `${m.queued.waitingScans} scan(s) waiting to start` : null,
              m.queued.accountWaiting ? `${m.queued.accountWaiting} waiting for an account slot` : null,
              m.queued.unknownQueued ? '+ not yet enumerated' : null,
            ]
              .filter(Boolean)
              .join(' · ')}
          />
          <Tile
            label="Effective concurrency"
            value={`${m.runners.target ?? '—'}`}
            unit={m.runners.maximum !== null ? `of max ${m.runners.maximum}` : null}
            sub={`${m.mode === 'adaptive' ? 'Adaptive' : 'Fixed'} mode${
              m.runners.state && m.runners.state !== 'fixed' ? ` · ${m.runners.state.replace(/_/g, ' ')}` : ''
            }`}
          />
          <Tile
            label="Throughput"
            value={formatRate(m.runners.jobsPerMinute)}
            unit="jobs/min"
            sub={`Last ${m.windowMinutes} min`}
          />
          <Tile
            label="Job duration"
            value={m.durations.avg !== null ? formatDuration(m.durations.avg) : '—'}
            unit="avg"
            sub={
              m.durations.completed
                ? `p95 ${formatDuration(m.durations.p95)} · ${m.durations.completed} jobs, last ${m.durations.windowMinutes} min`
                : `No jobs finished in the last ${m.durations.windowMinutes} min`
            }
          />
          <Tile
            label="Estimated completion"
            value={nothingRunning ? '—' : m.overall.text}
            small={!m.overall.known}
            sub={
              nothingRunning
                ? 'Nothing is running'
                : m.overall.known
                  ? m.overall.range
                    ? `Estimate, range ${m.overall.range}`
                    : 'Estimate'
                  : m.overall.note
            }
            title={m.overall.basis || undefined}
          />
        </div>
        <CurrentBottleneck
          bottleneck={m.bottleneck}
          summary={bottleneckSummary}
          tone={idle ? null : bottleneckTone(m.bottleneck?.code)}
          tally={m.bottleneckTally}
          // Only reports that name their bottleneck count (older history points do not).
          reports={m.bottleneckTally.reduce((total, entry) => total + entry.count, 0)}
        />
      </section>

      <section aria-labelledby="ops-work" className="ops-section">
        <h2 id="ops-work" className="ops-h2">
          Running work
        </h2>
        <WorkTable
          caption="Running scans"
          rows={m.scans}
          stageLabel="Phase"
          empty="No scan is running."
          windowMinutes={m.windowMinutes}
        />
        <WorkTable
          caption="Running assessments"
          rows={m.assessments}
          stageLabel="Stage"
          empty="No assessment is running."
          windowMinutes={m.windowMinutes}
        />
        <p className="ops-note">
          Estimates divide the remaining jobs by the jobs each scan or assessment finished in the last {m.windowMinutes}{' '}
          minutes. Work the engine has not enumerated yet (later workflow depths, post-processing, later assessment
          stages) is shown as unknown rather than guessed.
        </p>
      </section>

      <div className="ops-two-col">
        <section aria-labelledby="ops-host" className="ops-section ops-card">
          <h2 id="ops-host" className="ops-h2">
            Host and engine
          </h2>
          <Gauge
            label="CPU busy"
            fraction={m.host.cpu}
            level={levelFor(pct(m.host.cpu), m.thresholds.cpuLow, m.thresholds.cpuHigh)}
            detail={`${m.host.cpuCount ? `${m.host.cpuCount} CPUs · ` : ''}grows below ${m.thresholds.cpuLow}%, lowers at ${m.thresholds.cpuHigh}%`}
          />
          <Gauge
            label="Memory used"
            fraction={m.host.memoryUsed}
            level={levelFor(pct(m.host.memoryUsed), 100 - m.thresholds.memoryLow * 2, 100 - m.thresholds.memoryLow)}
            detail={`${formatBytes(m.host.memoryAvailable)} available of ${formatBytes(m.host.memoryTotal)}`}
          />
          <Gauge
            label="Disk free"
            valueText={formatBytes(m.host.diskFree)}
            fraction={
              m.host.diskFree !== null && m.host.diskFloorGb
                ? Math.min(1, m.host.diskFloorGb / (m.host.diskFree / 1024 ** 3))
                : null
            }
            level={
              m.host.diskFree === null || !m.host.diskFloorGb
                ? m.host.diskFree === null
                  ? 'unknown'
                  : 'ok'
                : m.host.diskFree / 1024 ** 3 < m.host.diskFloorGb
                  ? 'crit'
                  : m.host.diskFree / 1024 ** 3 < m.host.diskFloorGb * 1.5
                    ? 'warn'
                    : 'ok'
            }
            detail={m.host.diskFloorGb ? `floor ${m.host.diskFloorGb} GiB (bar: floor ÷ free)` : 'no floor configured'}
          />
          <Gauge
            label="I/O stall"
            valueText={m.host.ioPressure === null ? null : `${fmtPsi(m.host.ioPressure)} now`}
            fraction={m.host.ioPressure === null ? null : m.host.ioPressure / 100}
            // A short dip in the 10 s figure does not hide a stall that lasts a minute.
            level={levelFor(
              maxOf(m.host.ioPressure, m.host.ioPressureAvg60),
              m.thresholds.pressureHigh / 2,
              m.thresholds.pressureHigh
            )}
            detail={`${fmtPsi(m.host.ioPressureAvg60)} over 1 min · ${fmtPsi(m.host.ioPressureAvg300)} over 5 min · lowers concurrency at ${m.thresholds.pressureHigh}% (10 s figure) · memory stall ${fmtPsi(m.host.memoryPressure)}`}
          />
          <DiskActivityGauge disk={m.host.disk} />
          <Gauge
            label="Engine container memory"
            fraction={m.host.engineMemory}
            level={levelFor(pct(m.host.engineMemory), 75, 90)}
            detail={`of its limit · CPU stall ${fmtPsi(m.host.engineCpuPressure)} · memory stall ${fmtPsi(
              m.host.engineMemoryPressure
            )}`}
          />
          <Gauge
            label="Database connections"
            valueText={m.database ? `${m.database.open} / ${m.database.max}` : '—'}
            fraction={m.database ? m.database.open / m.database.max : null}
            level={
              m.database
                ? levelFor((m.database.open / m.database.max) * 100, m.thresholds.dbHigh * 0.8, m.thresholds.dbHigh)
                : 'unknown'
            }
            detail={`growth holds at ${m.thresholds.dbHigh}% of max_connections`}
          />
        </section>

        <section aria-labelledby="ops-provider" className="ops-section ops-card">
          <h2 id="ops-provider" className="ops-h2">
            Provider throttling
          </h2>
          <div className="ops-kv">
            <span>Backoff</span>
            <strong>
              {m.throttling.backoffActive ? (
                <>
                  <span aria-hidden="true" style={{ color: 'var(--pend)' }}>
                    ▲{' '}
                  </span>
                  Active · {formatDuration(backoffLeft)} left
                </>
              ) : (
                'None'
              )}
            </strong>
            <span>Throttle events</span>
            <strong>{m.throttling.events}</strong>
          </div>
          {Object.keys(m.throttling.kinds).length > 0 ? (
            <ul className="ops-kinds" aria-label="Throttle events by kind">
              {Object.entries(m.throttling.kinds)
                .sort((a, b) => b[1] - a[1])
                .map(([kind, count]) => (
                  <li key={kind}>
                    <span className="mono">{kind.replace(/_/g, ' ')}</span>
                    <strong>{count}</strong>
                  </li>
                ))}
            </ul>
          ) : (
            <p className="ops-muted">No provider throttling since the engine started.</p>
          )}
          {m.accounts && (
            <div className="ops-kv" style={{ marginTop: 14 }}>
              <span>Per-account limit</span>
              <strong>{m.accounts.limit_per_account ?? '—'} calls</strong>
              <span>Accounts in use</span>
              <strong>
                {m.accounts.accounts_in_use ?? 0}
                {m.accounts.accounts_at_limit ? ` (${m.accounts.accounts_at_limit} at the limit)` : ''}
              </strong>
              <span>Waiting for an account slot</span>
              <strong>{m.accounts.waiting ?? 0}</strong>
            </div>
          )}
          <h3 className="ops-h3">Job latency</h3>
          <div className="ops-kv">
            <span>Recent</span>
            <strong>{formatDuration(m.runners.latencyRecent)}</strong>
            <span>Baseline</span>
            <strong>{formatDuration(m.runners.latencyBaseline)}</strong>
          </div>
        </section>
      </div>

      <section aria-labelledby="ops-trends" className="ops-section">
        <h2 id="ops-trends" className="ops-h2">
          Trends{' '}
          <span className="ops-muted" style={{ fontWeight: 400, fontSize: 12.5 }}>
            last {m.history.length} report{m.history.length === 1 ? '' : 's'}
            {m.intervalSeconds ? `, one every ${formatDuration(m.intervalSeconds)}` : ''}
          </span>
        </h2>
        <div className="ops-sparks">
          <div className="ops-card">
            <Sparkline
              title="Concurrency"
              timestamps={m.history.map((p) => p.timestamp)}
              min={0}
              series={[
                { label: 'running', color: 'var(--run)', values: m.history.map((p) => p.running) },
                { label: 'target', color: 'var(--text-3)', dashed: true, values: m.history.map((p) => p.target) },
              ]}
            />
          </div>
          <div className="ops-card">
            <Sparkline
              title="Throughput"
              unit=" jobs/min"
              min={0}
              format={formatRate}
              timestamps={m.history.map((p) => p.timestamp)}
              series={[{ label: 'jobs/min', color: 'var(--ok)', values: m.history.map((p) => p.jobs_per_minute) }]}
            />
          </div>
          <div className="ops-card">
            <Sparkline
              title="Host memory used"
              unit="%"
              min={0}
              max={100}
              format={(v) => Math.round(v)}
              timestamps={m.history.map((p) => p.timestamp)}
              series={[
                { label: 'memory', color: 'var(--accent)', values: m.history.map((p) => p.memory_used_percent) },
              ]}
            />
          </div>
          <div className="ops-card">
            <Sparkline
              title="I/O stall"
              unit="%"
              min={0}
              max={100}
              format={(v) => v.toFixed(1)}
              timestamps={m.history.map((p) => p.timestamp)}
              series={[
                { label: '10 s', color: 'var(--pend)', values: m.history.map((p) => p.io_pressure) },
                {
                  label: '1 min',
                  color: 'var(--text-3)',
                  dashed: true,
                  values: m.history.map((p) => p.io_pressure_avg60),
                },
              ]}
            />
          </div>
          <div className="ops-card">
            <Sparkline
              title="Disk writes"
              unit=" MB/s"
              min={0}
              format={(v) => v.toFixed(1)}
              timestamps={m.history.map((p) => p.timestamp)}
              series={[
                { label: 'writes', color: 'var(--run)', values: m.history.map((p) => p.disk_write_mb_per_second) },
              ]}
            />
          </div>
        </div>
      </section>
    </>
  );
}

const pct = (fraction) => (fraction === null || fraction === undefined ? null : fraction * 100);
const fmtPsi = (value) => (value === null || value === undefined ? '—' : `${value.toFixed(1)}%`);
const maxOf = (...values) => {
  const present = values.filter((value) => value !== null && value !== undefined);
  return present.length ? Math.max(...present) : null;
};

function CurrentBottleneck({ bottleneck, summary, tone, tally, reports }) {
  return (
    <div className="ops-card" style={{ marginTop: 12 }} role="group" aria-labelledby="ops-bottleneck">
      <div id="ops-bottleneck" className="ops-tile-label mono">
        Current bottleneck
      </div>
      <div style={{ fontSize: 15, fontWeight: 600, marginTop: 4 }}>
        {tone && (
          <span aria-hidden="true" style={{ color: `var(--${tone})`, marginRight: 6 }}>
            {tone === 'pend' ? '▲' : '●'}
          </span>
        )}
        {summary}
        {bottleneck?.code && (
          <code className="mono ops-muted" style={{ marginLeft: 8, fontWeight: 400 }}>
            {bottleneck.code}
          </code>
        )}
      </div>
      {bottleneck?.detail && (
        <p className="ops-note">
          <strong>Why:</strong> {bottleneck.detail}
        </p>
      )}
      <h3 className="ops-h3">
        What held concurrency back{' '}
        <span className="ops-muted" style={{ fontWeight: 400 }}>
          reports per reason, last {reports} report{reports === 1 ? '' : 's'}
        </span>
      </h3>
      {tally.length ? (
        <ul className="ops-kinds" aria-label="Reports per bottleneck" style={{ marginTop: 0 }}>
          {tally.map(({ code, count }) => (
            <li key={code} title={code}>
              <span className="mono">{code.replace(/_/g, ' ')}</span>
              <strong>{count}</strong>
            </li>
          ))}
        </ul>
      ) : (
        <p className="ops-muted" style={{ margin: 0 }}>
          Not recorded yet: the count starts with the next engine report.
        </p>
      )}
    </div>
  );
}

function DiskActivityGauge({ disk }) {
  if (!disk.available || !disk.measured) {
    return (
      <Gauge
        label="Disk activity"
        valueText={disk.available ? '—' : 'Not available'}
        level={null}
        detail={[disk.reason, disk.device ? `disk ${disk.device}` : null].filter(Boolean).join(' · ') || null}
      />
    );
  }
  const provisioned = [
    disk.provisionedIops ? `${disk.provisionedIops} IOPS` : null,
    disk.provisionedMb ? `${disk.provisionedMb} MB/s` : null,
  ].filter(Boolean);
  return (
    <Gauge
      label="Disk activity"
      valueText={`${formatOpsPerSecond(disk.ops)} · ${formatMbPerSecond(disk.mb)}`}
      fraction={disk.usedFraction}
      level={disk.usedFraction === null ? null : levelFor(pct(disk.usedFraction), 75, 90)}
      detail={[
        `read ${formatOpsPerSecond(disk.readOps)}, ${formatMbPerSecond(disk.readMb)}`,
        `write ${formatOpsPerSecond(disk.writeOps)}, ${formatMbPerSecond(disk.writeMb)}`,
        disk.device ? `disk ${disk.device}` : null,
        provisioned.length ? `bar: share of the provisioned ${provisioned.join(' / ')}` : null,
      ]
        .filter(Boolean)
        .join(' · ')}
    />
  );
}

function Tile({ label, value, unit, sub, small = false, wide = false, tone = null, title }) {
  return (
    <div className={wide ? 'ops-tile ops-tile-wide' : 'ops-tile'} title={title}>
      <div className="ops-tile-label mono">{label}</div>
      <div className={small ? 'ops-tile-value ops-tile-value-small' : 'ops-tile-value'}>
        {tone && (
          <span aria-hidden="true" style={{ color: `var(--${tone})`, marginRight: 6 }}>
            {tone === 'pend' ? '▲' : '●'}
          </span>
        )}
        {value}
        {unit && <span className="ops-tile-unit"> {unit}</span>}
      </div>
      {sub && <div className="ops-tile-sub">{sub}</div>}
    </div>
  );
}

// level null: a plain figure with nothing to compare it against (no bar, no level).
function Gauge({ label, fraction, valueText, level, detail }) {
  const known = fraction !== null && fraction !== undefined && Number.isFinite(fraction);
  const clamped = known ? Math.max(0, Math.min(1, fraction)) : 0;
  const text = valueText || (known ? formatPercent(fraction) : '—');
  return (
    <div className="ops-gauge">
      <div className="ops-gauge-head">
        <span>{label}</span>
        <span className="mono">
          <strong>{text}</strong>
          {level && (
            <>
              {' '}
              <span style={{ color: LEVEL_COLOR[level] }}>
                <span aria-hidden="true">{LEVEL_ICON[level]}</span> {LEVEL_LABEL[level]}
              </span>
            </>
          )}
        </span>
      </div>
      {level && (
        <div
          className="ops-gauge-track"
          role="meter"
          aria-label={label}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={known ? Math.round(clamped * 100) : undefined}
          aria-valuetext={`${text}, ${LEVEL_LABEL[level]}`}
        >
          <div className="ops-gauge-fill" style={{ width: `${clamped * 100}%`, background: LEVEL_COLOR[level] }} />
        </div>
      )}
      {detail && <div className="ops-gauge-detail">{detail}</div>}
    </div>
  );
}

function WorkTable({ caption, rows, stageLabel, empty, windowMinutes }) {
  if (!rows.length) {
    return (
      <div className="ops-table-empty">
        <strong>{caption}:</strong> {empty}
      </div>
    );
  }
  return (
    <div className="ops-table-wrap" role="region" aria-label={caption} tabIndex={0}>
      <table className="ops-table">
        <caption>{caption}</caption>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">{stageLabel}</th>
            <th scope="col" className="num">
              Running
            </th>
            <th scope="col" className="num">
              Queued
            </th>
            <th scope="col" className="num">
              Done
            </th>
            <th scope="col">Share of runners</th>
            <th scope="col" className="num">
              Incomplete
            </th>
            <th scope="col">Estimate</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={`${row.kind}-${row.id}`}>
              <th scope="row">
                <Link to={row.href}>{row.name}</Link>
                {row.detail && <div className="ops-muted mono">{row.detail}</div>}
              </th>
              <td data-label={stageLabel}>{row.phase}</td>
              <td data-label="Running" className="num">
                {row.running}
              </td>
              <td data-label="Queued" className="num">
                {row.queued === null ? 'unknown' : row.queued}
              </td>
              <td data-label="Done" className="num">
                <div>
                  {row.done}
                  {row.failed ? <div className="ops-muted">{row.failed} failed</div> : null}
                </div>
              </td>
              <td data-label="Share of runners">
                <div className="ops-share">
                  <div
                    className="ops-share-track"
                    role="meter"
                    aria-label={`${row.name} share of busy runners`}
                    aria-valuemin={0}
                    aria-valuemax={100}
                    aria-valuenow={Math.round(row.share * 100)}
                  >
                    <div className="ops-share-fill" style={{ width: `${row.share * 100}%` }} />
                  </div>
                  <span className="mono">
                    {row.runners} · {Math.round(row.share * 100)}%{row.runners === 0 ? ' (none)' : ''}
                  </span>
                </div>
              </td>
              <td data-label="Incomplete" className="num">
                {row.incomplete === null ? 'unknown' : row.incomplete}
              </td>
              <td data-label="Estimate">
                <div>
                  <div style={{ fontWeight: 500 }}>
                    {row.estimate.text}
                    {row.estimate.known && row.estimate.range && (
                      <span className="ops-muted"> ({row.estimate.range})</span>
                    )}
                  </div>
                  <div className="ops-muted ops-estimate-note" title={row.estimate.basis || undefined}>
                    {row.estimate.known
                      ? `estimate${row.estimate.scope ? ` for the ${row.estimate.scope}` : ''} · ${
                          row.estimate.basis || `last ${windowMinutes} min`
                        }`
                      : row.estimate.note}
                  </div>
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
