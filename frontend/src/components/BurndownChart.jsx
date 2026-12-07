import { useEffect, useRef, useState } from 'react';
import { roundedDuration } from '../lib/assessmentProgress.js';
import { chartTimeEnd, clipProjection, elapsedTicks, formatElapsed, niceTicks } from '../lib/burndown.js';

// Burndown of a running assessment, hand-rolled SVG on one y axis (jobs) and elapsed time.
// Identity is never colour alone: every series is named in the legend with its own line
// style, and the hover readout names each value. Colours come from the theme variables, so
// light and dark mode both work.

const HEIGHT = 280;
const MARGIN = { top: 24, right: 18, bottom: 34, left: 50 };

export const BURNDOWN_SERIES = [
  { key: 'scope', label: 'Known jobs', color: 'var(--text-2)', width: 2 },
  { key: 'started', label: 'Jobs started', color: 'var(--text-3)', width: 1.5, dash: '1.5 3' },
  { key: 'completed', label: 'Completed', color: 'var(--ok)', width: 2 },
  { key: 'remaining', label: 'Remaining', color: 'var(--run)', width: 2.5 },
  { key: 'failed', label: 'Failed', color: 'var(--fail)', width: 1.5 },
];
const PROJECTION = { label: 'Projection', color: 'var(--run)', width: 2, dash: '6 4' };

const noteStyle = { fontSize: 12, color: 'var(--text-2)', lineHeight: 1.45 };
const clockTime = (value) => new Date(value).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

function Swatch({ color, width, dash }) {
  return (
    <svg width="18" height="8" aria-hidden="true" style={{ flex: 'none' }}>
      <line
        x1="1"
        y1="4"
        x2="17"
        y2="4"
        stroke={color}
        strokeWidth={Math.max(2, width)}
        strokeDasharray={dash}
        strokeLinecap="round"
      />
    </svg>
  );
}

// Path through the points with a value; a null value breaks the line.
function linePath(points, key, x, y) {
  let d = '';
  let open = false;
  for (const point of points) {
    const value = point[key];
    if (value === null || value === undefined) {
      open = false;
      continue;
    }
    d += `${open ? 'L' : 'M'}${x(point.at).toFixed(1)},${y(value).toFixed(1)}`;
    open = true;
  }
  return d;
}

// Closed areas under the line, one per unbroken run.
function areaPath(points, key, x, y, baseline) {
  const runs = [];
  let run = [];
  for (const point of points) {
    if (point[key] === null || point[key] === undefined) {
      if (run.length) runs.push(run);
      run = [];
    } else {
      run.push(point);
    }
  }
  if (run.length) runs.push(run);
  return runs
    .filter((items) => items.length > 1)
    .map(
      (items) =>
        `M${x(items[0].at).toFixed(1)},${baseline}` +
        items.map((point) => `L${x(point.at).toFixed(1)},${y(point[key]).toFixed(1)}`).join('') +
        `L${x(items[items.length - 1].at).toFixed(1)},${baseline}Z`
    )
    .join('');
}

function useWidth(fallback) {
  const ref = useRef(null);
  const [width, setWidth] = useState(fallback);
  useEffect(() => {
    const element = ref.current;
    if (!element || typeof ResizeObserver === 'undefined') return undefined;
    const observer = new ResizeObserver((entries) => {
      const next = Math.round(entries[0]?.contentRect?.width || 0);
      if (next > 0) setWidth(next);
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  return [ref, width];
}

const fmt = (value) => (value === null || value === undefined ? '—' : String(Math.round(value)));

/**
 * @param series      burndownSeries(...)
 * @param projection  projectRemaining(...) or null
 * @param active      the run is still going (shows the "now" marker)
 */
export default function BurndownChart({ series, projection = null, active = false, width: fixedWidth = null }) {
  const [wrapRef, measured] = useWidth(fixedWidth || 720);
  const width = fixedWidth || measured;
  const [hover, setHover] = useState(null);
  const points = series.points;
  const visible = BURNDOWN_SERIES.filter((item) =>
    item.key === 'started' ? series.hasStarts : points.some((point) => point[item.key] !== null)
  );

  if (points.length < 2) {
    return (
      <div ref={wrapRef} style={{ ...noteStyle, padding: '18px 0' }}>
        No job history yet: the burndown appears once jobs start finishing.
      </div>
    );
  }

  const from = series.from;
  const until = series.until;
  const end = chartTimeEnd(from, until, projection);
  const shownProjection = clipProjection(projection, end);
  const values = points.flatMap((point) => visible.map((item) => point[item.key])).filter((v) => v !== null);
  const yAxis = niceTicks(Math.max(1, ...values, shownProjection?.from.value ?? 0));
  const plotW = Math.max(120, width - MARGIN.left - MARGIN.right);
  const plotH = HEIGHT - MARGIN.top - MARGIN.bottom;
  const x = (at) => MARGIN.left + ((at - from) / Math.max(1, end - from)) * plotW;
  const y = (value) => MARGIN.top + plotH - (value / yAxis.max) * plotH;
  const baseline = MARGIN.top + plotH;
  const xTicks = elapsedTicks(end - from, Math.max(3, Math.floor(plotW / 90)));
  const observed = series.observedFrom;
  const unobservedUntil = observed === null ? until : observed;
  const showUnobserved = unobservedUntil - from > (series.binMinutes || 1) * 60_000;

  const pointIndexAt = (clientX, rect) => {
    const px = ((clientX - rect.left) / rect.width) * width;
    const at = from + ((px - MARGIN.left) / plotW) * (end - from);
    if (at > until + 1 && shownProjection) return { projectionAt: Math.min(at, end) };
    let best = 0;
    for (let index = 1; index < points.length; index += 1) {
      if (Math.abs(points[index].at - at) < Math.abs(points[best].at - at)) best = index;
    }
    return { index: best };
  };

  const onMove = (event) => {
    const rect = event.currentTarget.getBoundingClientRect();
    setHover(pointIndexAt(event.clientX, rect));
  };
  const onKey = (event) => {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
    event.preventDefault();
    const current = hover?.index ?? points.length - 1;
    const next = Math.max(0, Math.min(points.length - 1, current + (event.key === 'ArrowLeft' ? -1 : 1)));
    setHover({ index: next });
  };

  const hovered = hover?.index !== undefined ? points[hover.index] : null;
  let readout = null;
  if (hovered) {
    readout = {
      at: hovered.at,
      x: x(hovered.at),
      rows: visible.map((item) => ({ ...item, value: hovered[item.key] })),
      note:
        hovered.scope === null && hovered.remaining === null && hovered.at < (observed ?? Infinity)
          ? 'Known jobs not recorded at this time'
          : hovered.partial
            ? 'Some scans did not report their queue'
            : null,
    };
  } else if (hover?.projectionAt !== undefined && shownProjection) {
    const { from: p0, to: p1 } = projection;
    const share = (hover.projectionAt - p0.at) / (p1.at - p0.at);
    readout = {
      at: hover.projectionAt,
      x: x(hover.projectionAt),
      rows: [{ ...PROJECTION, key: 'projection', label: 'Projected remaining', value: p0.value * (1 - share) }],
      note: 'Projection for currently known work only',
      projected: true,
    };
  }

  const ariaSummary = (() => {
    const last = points[points.length - 1];
    const parts = visible.map((item) => `${item.label} ${fmt(last[item.key])}`);
    return `Burndown over ${formatElapsed(until - from)}. Latest: ${parts.join(', ')}.`;
  })();

  const tooltipLeft = readout ? Math.min(Math.max(readout.x + 12, 0), width - 210) : 0;
  const flip = readout && readout.x + 12 + 200 > width;

  return (
    <div>
      <div
        style={{ display: 'flex', flexWrap: 'wrap', gap: '6px 14px', fontSize: 12, marginBottom: 6 }}
        aria-label="Legend"
      >
        {visible.map((item) => (
          <span key={item.key} style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <Swatch color={item.color} width={item.width} dash={item.dash} />
            {item.label}
            {item.key === 'started' && <span style={{ color: 'var(--text-3)' }}>(lower bound)</span>}
          </span>
        ))}
        {shownProjection && (
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <Swatch color={PROJECTION.color} width={PROJECTION.width} dash={PROJECTION.dash} />
            Projection <span style={{ color: 'var(--text-3)' }}>(known work only)</span>
          </span>
        )}
      </div>
      <div ref={wrapRef} style={{ position: 'relative', width: '100%' }}>
        <svg
          width={width}
          height={HEIGHT}
          viewBox={`0 0 ${width} ${HEIGHT}`}
          role="img"
          aria-label={ariaSummary}
          tabIndex={0}
          onPointerMove={onMove}
          onPointerLeave={() => setHover(null)}
          onKeyDown={onKey}
          onBlur={() => setHover(null)}
          style={{ display: 'block', width: '100%', height: HEIGHT, outline: 'none', touchAction: 'pan-y' }}
        >
          {showUnobserved && (
            <g>
              <rect
                x={x(from)}
                y={MARGIN.top}
                width={Math.max(0, x(unobservedUntil) - x(from))}
                height={plotH}
                fill="var(--surface-2)"
              />
              {x(unobservedUntil) - x(from) > 110 && (
                <text x={x(from) + 6} y={MARGIN.top + 13} fontSize="10.5" fill="var(--text-3)">
                  {observed === null ? 'known-job total not recorded' : 'before known-job tracking'}
                </text>
              )}
            </g>
          )}
          {yAxis.ticks.map((tick) => (
            <g key={`y${tick}`}>
              <line
                x1={MARGIN.left}
                x2={MARGIN.left + plotW}
                y1={y(tick)}
                y2={y(tick)}
                stroke="var(--border)"
                strokeWidth="1"
                strokeDasharray={tick === 0 ? undefined : '2 3'}
              />
              <text
                x={MARGIN.left - 8}
                y={y(tick)}
                dy="0.32em"
                textAnchor="end"
                fontSize="11"
                fill="var(--text-3)"
                className="mono"
              >
                {tick}
              </text>
            </g>
          ))}
          {xTicks.map((tick) => (
            <g key={`x${tick}`}>
              <line
                x1={x(from + tick)}
                x2={x(from + tick)}
                y1={baseline}
                y2={baseline + 4}
                stroke="var(--border)"
                strokeWidth="1"
              />
              <text
                x={x(from + tick)}
                y={baseline + 17}
                textAnchor={tick === 0 ? 'start' : 'middle'}
                fontSize="11"
                fill="var(--text-3)"
                className="mono"
              >
                {formatElapsed(tick)}
              </text>
            </g>
          ))}
          <text x={MARGIN.left + plotW} y={HEIGHT - 2} textAnchor="end" fontSize="10.5" fill="var(--text-3)">
            elapsed since the assessment started
          </text>
          <text x={MARGIN.left - 8} y={10} textAnchor="end" fontSize="10.5" fill="var(--text-3)">
            jobs
          </text>
          {observed !== null && showUnobserved && (
            <line
              x1={x(observed)}
              x2={x(observed)}
              y1={MARGIN.top}
              y2={baseline}
              stroke="var(--text-3)"
              strokeWidth="1"
              strokeDasharray="3 3"
            />
          )}
          {active && shownProjection && (
            <g>
              <line x1={x(until)} x2={x(until)} y1={MARGIN.top} y2={baseline} stroke="var(--border)" strokeWidth="1" />
              <text x={x(until) + 4} y={MARGIN.top + 11} fontSize="10.5" fill="var(--text-3)">
                now
              </text>
            </g>
          )}
          {visible.some((item) => item.key === 'remaining') && (
            <path
              d={areaPath(points, 'remaining', x, y, baseline)}
              fill="color-mix(in srgb, var(--run) 10%, transparent)"
            />
          )}
          {visible.map((item) => (
            <path
              key={item.key}
              d={linePath(points, item.key, x, y)}
              fill="none"
              stroke={item.color}
              strokeWidth={item.width}
              strokeDasharray={item.dash}
              strokeLinejoin="round"
              strokeLinecap="round"
            />
          ))}
          {shownProjection && (
            <path
              d={`M${x(shownProjection.from.at).toFixed(1)},${y(shownProjection.from.value).toFixed(1)}L${x(
                shownProjection.to.at
              ).toFixed(1)},${y(shownProjection.to.value).toFixed(1)}`}
              fill="none"
              stroke={PROJECTION.color}
              strokeWidth={PROJECTION.width}
              strokeDasharray={PROJECTION.dash}
              strokeLinecap="round"
              opacity="0.85"
            />
          )}
          {readout && (
            <g pointerEvents="none">
              <line
                x1={readout.x}
                x2={readout.x}
                y1={MARGIN.top}
                y2={baseline}
                stroke="var(--text-3)"
                strokeWidth="1"
              />
              {readout.rows
                .filter((row) => row.value !== null && row.value !== undefined)
                .map((row) => (
                  <circle
                    key={row.key}
                    cx={readout.x}
                    cy={y(row.value)}
                    r="4"
                    fill={row.color}
                    stroke="var(--surface)"
                    strokeWidth="2"
                  />
                ))}
            </g>
          )}
        </svg>
        {readout && (
          <div
            role="status"
            style={{
              position: 'absolute',
              top: MARGIN.top + 4,
              left: flip ? Math.max(0, readout.x - 12 - 200) : tooltipLeft,
              width: 200,
              pointerEvents: 'none',
              background: 'var(--surface)',
              border: '1px solid var(--border)',
              borderRadius: 8,
              boxShadow: 'var(--shadow)',
              padding: '8px 10px',
              fontSize: 12,
              lineHeight: 1.5,
            }}
          >
            <div style={{ fontWeight: 600 }}>
              {readout.projected ? '~' : '+'}
              {formatElapsed(readout.at - from)}
              <span style={{ fontWeight: 400, color: 'var(--text-2)' }}>
                {' '}
                · {readout.projected ? 'not a finish time' : clockTime(readout.at)}
              </span>
            </div>
            {readout.rows.map((row) => (
              <div key={row.key} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Swatch color={row.color} width={row.width} dash={row.dash} />
                <span style={{ flex: 1, color: 'var(--text-2)' }}>{row.label}</span>
                <span className="mono">{fmt(row.value)}</span>
              </div>
            ))}
            {readout.note && <div style={{ color: 'var(--text-3)', fontSize: 11, marginTop: 2 }}>{readout.note}</div>}
          </div>
        )}
      </div>
      {shownProjection && (
        <div style={{ ...noteStyle, marginTop: 4 }}>
          Dashed line: projection for currently known work only — scans add more as they run. At the current speed the{' '}
          {fmt(projection.from.value)} known remaining jobs take ~{roundedDuration(projection.minutes * 60)}
          {shownProjection.clipped ? ' (continues past the right edge)' : ''}.
        </div>
      )}
      <details style={{ marginTop: 6 }}>
        <summary style={{ ...noteStyle, cursor: 'pointer' }}>Data table</summary>
        <div style={{ maxHeight: 240, overflow: 'auto', marginTop: 6 }}>
          <table className="mono" style={{ fontSize: 11.5, borderCollapse: 'collapse', width: '100%' }}>
            <thead>
              <tr style={{ color: 'var(--text-3)', textAlign: 'right' }}>
                <th style={{ textAlign: 'left', padding: '2px 6px' }}>elapsed</th>
                <th style={{ textAlign: 'left', padding: '2px 6px' }}>time</th>
                {visible.map((item) => (
                  <th key={item.key} style={{ padding: '2px 6px', fontWeight: 500 }}>
                    {item.label.toLowerCase()}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {points.map((point) => (
                <tr key={point.at} style={{ textAlign: 'right', borderTop: '1px solid var(--border-2)' }}>
                  <td style={{ textAlign: 'left', padding: '2px 6px' }}>{formatElapsed(point.at - from)}</td>
                  <td style={{ textAlign: 'left', padding: '2px 6px' }}>{clockTime(point.at)}</td>
                  {visible.map((item) => (
                    <td key={item.key} style={{ padding: '2px 6px' }}>
                      {fmt(point[item.key])}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}
