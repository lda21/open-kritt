import { useEffect, useRef, useState } from 'react';
import { roundedDuration } from '../lib/assessmentProgress.js';
import {
  chartTimeEnd,
  clipProjection,
  elapsedTicks,
  formatCount,
  formatElapsed,
  niceTicks,
  scopeSegments,
  spreadLabels,
  standing,
} from '../lib/burndown.js';

// Burn-up chart of an assessment run, hand-rolled SVG: jobs over elapsed time.
//   green area   completed jobs (job audit log, whole run, always continuous)
//   dark line    known total (recorded by this browser; thin dashed where the page was closed)
//   the gap      remaining work, labelled directly at "now"
//   dashed green the completed jobs at the current speed until the known total is reached
// Every line is named by a direct label, not by colour alone; colours are theme variables so
// light and dark mode both work.

const HEIGHT = 390;
const MARGIN = { top: 30, right: 22, bottom: 38, left: 54 };
const LABEL_GAP = 19;
const MINUTE = 60_000;

const COLORS = {
  completed: 'var(--ok)',
  completedFill: 'color-mix(in srgb, var(--ok) 24%, transparent)',
  failed: 'var(--fail)',
  failedFill: 'color-mix(in srgb, var(--fail) 45%, transparent)',
  total: 'var(--text)',
  muted: 'var(--text-3)',
  label: 'var(--text-2)',
};

const noteStyle = { fontSize: 12.5, color: 'var(--text-2)', lineHeight: 1.45 };
const clockTime = (value) => new Date(value).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
// Text drawn over lines stays readable on a halo of the card background.
const halo = { stroke: 'var(--surface)', strokeWidth: 4, strokeLinejoin: 'round', paintOrder: 'stroke' };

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

const pathOf = (items, x, y) =>
  items.map((item, index) => `${index ? 'L' : 'M'}${x(item.at).toFixed(1)},${y(item.value).toFixed(1)}`).join('');

// Closed area between `upper` and `lower` value getters over the points.
function bandPath(points, upper, lower, x, y) {
  if (points.length < 2) return '';
  const top = points.map(
    (point, index) => `${index ? 'L' : 'M'}${x(point.at).toFixed(1)},${y(upper(point)).toFixed(1)}`
  );
  const bottom = [...points].reverse().map((point) => `L${x(point.at).toFixed(1)},${y(lower(point)).toFixed(1)}`);
  return `${top.join('')}${bottom.join('')}Z`;
}

/** Rough text width for label placement (system UI font). */
const textWidth = (text, size) => text.length * size * 0.56;

/**
 * @param series      burndownSeries(...)
 * @param projection  projectBurnup(...) or null
 * @param active      the run is still going (shows "now" and the projection)
 */
export default function BurndownChart({ series, projection = null, active = false, width: fixedWidth = null }) {
  const [wrapRef, measured] = useWidth(fixedWidth || 720);
  const width = fixedWidth || measured;
  const [hover, setHover] = useState(null);
  const points = series.points.filter((point) => point.completed !== null);

  if (points.length < 2) {
    return (
      <div ref={wrapRef} style={{ ...noteStyle, padding: '18px 0' }}>
        No job history yet: the chart appears once jobs start finishing.
      </div>
    );
  }

  const from = series.from;
  const until = series.until;
  const end = chartTimeEnd(from, until, projection);
  const shownProjection = clipProjection(projection, end);
  const segments = scopeSegments(points);
  const last = points[points.length - 1];
  const now = standing(last);
  const finishedOf = (point) => point.completed + (point.failed || 0);
  const maxValue = Math.max(
    1,
    ...points.map((point) => Math.max(finishedOf(point), point.scope ?? 0)),
    shownProjection?.to.value ?? 0
  );
  // Headroom above the highest line for its label.
  const yAxis = niceTicks(maxValue * 1.04, 5);
  const plotW = Math.max(160, width - MARGIN.left - MARGIN.right);
  const plotH = HEIGHT - MARGIN.top - MARGIN.bottom;
  const x = (at) => MARGIN.left + ((at - from) / Math.max(1, end - from)) * plotW;
  const y = (value) => MARGIN.top + plotH - (value / yAxis.max) * plotH;
  const baseline = MARGIN.top + plotH;
  const right = MARGIN.left + plotW;
  const xTicks = elapsedTicks(end - from, Math.max(3, Math.floor(plotW / 100)));
  const lastFailed = last.failed || 0;
  // Failed jobs get their own band only when it would be visible at all.
  const showFailed = lastFailed > 0 && (lastFailed / yAxis.max) * plotH >= 2;
  const observedFrom = segments.length ? segments[0].points[0].at : null;
  const xNow = x(until);

  // Direct labels at the end of the data ("now" while running).
  const labels = [];
  if (now) {
    labels.push({
      key: 'total',
      want: y(now.total) - 9,
      text: `Known total ${formatCount(now.total)}`,
      color: COLORS.total,
      weight: 600,
    });
    if (now.remaining > 0) {
      labels.push({
        key: 'remaining',
        want: (y(now.total) + y(now.finished)) / 2 + 5,
        text: `${formatCount(now.remaining)} left`,
        color: 'var(--run)',
        weight: 700,
        size: 15,
      });
    }
  }
  const placed = spreadLabels(
    labels.map((label) => label.want),
    { gap: LABEL_GAP, top: MARGIN.top + 4, bottom: baseline - 6 }
  );
  const labelRight = xNow - 12;
  const labelsFitLeft =
    labelRight - MARGIN.left >= Math.max(0, ...labels.map((label) => textWidth(label.text, label.size || 13)));

  // Completed: right of "now" under the rising projection while running; otherwise inside the
  // green area, below the highest point of the line over the label's width.
  const completedText = `Completed ${formatCount(last.completed)}`;
  const completedW = textWidth(completedText, 13);
  let completedLabel;
  if (projection && xNow + 12 + completedW < right) {
    completedLabel = { x: xNow + 12, y: Math.min(baseline - 6, y(finishedOf(last)) + 20), anchor: 'start' };
  } else {
    const spanFrom = xNow - 12 - completedW;
    const lowest = Math.max(
      y(finishedOf(last)),
      ...points.filter((point) => x(point.at) >= spanFrom).map((point) => y(finishedOf(point)))
    );
    completedLabel =
      spanFrom >= MARGIN.left
        ? { x: xNow - 12, y: Math.min(baseline - 8, lowest + 19), anchor: 'end' }
        : { x: xNow + 12, y: Math.min(baseline - 6, y(finishedOf(last)) + 20), anchor: 'start' };
  }

  // Projection label: above the known-total line, right of "now", ending at the projection's end.
  let projectionLabel = null;
  if (shownProjection) {
    const text = `${shownProjection.clipped ? 'Known work done in' : 'Done in'} ~${roundedDuration(
      shownProjection.minutes * 60
    )} at this speed`;
    const w = textWidth(text, 13);
    const endX = x(shownProjection.to.at);
    const anchorX = Math.max(xNow + 10, Math.min(endX - w, right - w));
    projectionLabel = { text, x: anchorX, y: Math.max(MARGIN.top + 2, y(projection.to.value) - 10) };
  }

  const pointAt = (clientX, rect) => {
    const px = ((clientX - rect.left) / rect.width) * width;
    const at = from + ((px - MARGIN.left) / plotW) * (end - from);
    if (at > until + 1 && shownProjection) return { projectionAt: Math.min(at, end) };
    let best = 0;
    for (let index = 1; index < points.length; index += 1) {
      if (Math.abs(points[index].at - at) < Math.abs(points[best].at - at)) best = index;
    }
    return { index: best };
  };
  const onMove = (event) => setHover(pointAt(event.clientX, event.currentTarget.getBoundingClientRect()));
  const onKey = (event) => {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
    event.preventDefault();
    const current = hover?.index ?? points.length - 1;
    const next = Math.max(0, Math.min(points.length - 1, current + (event.key === 'ArrowLeft' ? -1 : 1)));
    setHover({ index: next });
  };

  let readout = null;
  const hovered = hover?.index !== undefined ? points[hover.index] : null;
  if (hovered) {
    const state = standing(hovered);
    const inGap = !state && observedFrom !== null && hovered.at > observedFrom;
    readout = {
      at: hovered.at,
      x: x(hovered.at),
      dots: [
        { key: 'completed', value: finishedOf(hovered), color: COLORS.completed },
        ...(state ? [{ key: 'total', value: state.total, color: COLORS.total }] : []),
      ],
      rows: [
        { key: 'completed', label: 'Completed', value: hovered.completed, color: COLORS.completed },
        ...(hovered.failed ? [{ key: 'failed', label: 'Failed', value: hovered.failed, color: COLORS.failed }] : []),
        ...(state
          ? [
              { key: 'total', label: 'Known total', value: state.total, color: COLORS.total },
              { key: 'remaining', label: 'Left', value: state.remaining, color: 'var(--run)' },
            ]
          : []),
      ],
      note: state
        ? hovered.partial
          ? 'Some scans did not report their queue'
          : null
        : inGap
          ? 'Total not recorded (page was closed)'
          : 'Total not recorded yet',
    };
  } else if (hover?.projectionAt !== undefined && shownProjection) {
    const { from: p0, to: p1 } = projection;
    const share = Math.min(1, (hover.projectionAt - p0.at) / (p1.at - p0.at));
    const value = p0.value + (p1.value - p0.value) * share;
    readout = {
      at: hover.projectionAt,
      x: x(hover.projectionAt),
      dots: [{ key: 'projection', value, color: COLORS.completed }],
      rows: [{ key: 'projection', label: 'Done at this speed', value, color: COLORS.completed }],
      note: `Of the ${formatCount(p1.value)} jobs known now`,
      projected: true,
    };
  }

  const ariaSummary = [
    `Burn-up chart over ${formatElapsed(until - from)}.`,
    `Completed ${formatCount(last.completed)}`,
    now ? `of ${formatCount(now.total)} known jobs, ${formatCount(now.remaining)} left.` : '.',
    projection
      ? `At the current speed the known work is done in about ${roundedDuration(projection.minutes * 60)}.`
      : '',
  ].join(' ');

  const tooltipW = 196;
  const tooltipLeft = readout
    ? readout.x + 14 + tooltipW > width
      ? Math.max(0, readout.x - 14 - tooltipW)
      : readout.x + 14
    : 0;

  return (
    <div>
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
          {yAxis.ticks.map((tick) => (
            <g key={`y${tick}`}>
              <line
                x1={MARGIN.left}
                x2={right}
                y1={y(tick)}
                y2={y(tick)}
                stroke={tick === 0 ? 'var(--text-3)' : 'var(--border)'}
                strokeWidth="1"
              />
              <text
                x={MARGIN.left - 10}
                y={y(tick)}
                dy="0.35em"
                textAnchor="end"
                fontSize="13"
                fill="var(--text-2)"
                style={{ fontVariantNumeric: 'tabular-nums' }}
              >
                {formatCount(tick)}
              </text>
            </g>
          ))}
          {xTicks.map((tick) => (
            <text
              key={`x${tick}`}
              x={x(from + tick)}
              y={baseline + 22}
              textAnchor={tick === 0 ? 'start' : x(from + tick) > right - 30 ? 'end' : 'middle'}
              fontSize="13"
              fill="var(--text-2)"
              style={{ fontVariantNumeric: 'tabular-nums' }}
            >
              {formatElapsed(tick)}
            </text>
          ))}
          <text x={MARGIN.left - 10} y={MARGIN.top - 14} textAnchor="end" fontSize="12" fill="var(--text-3)">
            jobs
          </text>

          {/* Completed (and failed on top of it) */}
          {showFailed && (
            <path
              d={bandPath(points, finishedOf, (point) => point.completed, x, y)}
              fill={COLORS.failedFill}
              stroke="none"
            />
          )}
          <path
            d={bandPath(
              points,
              (point) => point.completed,
              () => 0,
              x,
              y
            )}
            fill={COLORS.completedFill}
          />
          <path
            d={pathOf(
              points.map((point) => ({ at: point.at, value: point.completed })),
              x,
              y
            )}
            fill="none"
            stroke={COLORS.completed}
            strokeWidth="2.5"
            strokeLinejoin="round"
          />

          {/* Known total */}
          {segments.map((segment, index) =>
            segment.kind === 'bridge' ? (
              <path
                key={`s${index}`}
                d={pathOf(segment.points, x, y)}
                fill="none"
                stroke={COLORS.muted}
                strokeWidth="1.5"
                strokeDasharray="3 4"
              />
            ) : segment.points.length === 1 ? (
              <circle
                key={`s${index}`}
                cx={x(segment.points[0].at)}
                cy={y(segment.points[0].value)}
                r="2.5"
                fill={COLORS.total}
              />
            ) : (
              <path
                key={`s${index}`}
                d={pathOf(segment.points, x, y)}
                fill="none"
                stroke={COLORS.total}
                strokeWidth="2.5"
                strokeLinejoin="round"
              />
            )
          )}
          {observedFrom !== null && observedFrom - from > 2 * MINUTE && (
            <g>
              <circle
                cx={x(observedFrom)}
                cy={y(segments[0].points[0].value)}
                r="3.5"
                fill="var(--surface)"
                stroke={COLORS.total}
                strokeWidth="1.5"
              />
              {(() => {
                const text = 'total tracked from here';
                const fitsLeft = x(observedFrom) - MARGIN.left > textWidth(text, 12) + 10;
                return (
                  <text
                    x={fitsLeft ? x(observedFrom) - 8 : x(observedFrom) + 6}
                    y={y(segments[0].points[0].value) + (fitsLeft ? 4 : 19)}
                    textAnchor={fitsLeft ? 'end' : 'start'}
                    fontSize="12"
                    fill={COLORS.muted}
                    style={halo}
                  >
                    {text}
                  </text>
                );
              })()}
            </g>
          )}

          {/* Now, the remaining bracket and the projection */}
          {active && (
            <g>
              <line
                x1={xNow}
                x2={xNow}
                y1={MARGIN.top - 6}
                y2={baseline}
                stroke="var(--text-3)"
                strokeWidth="1"
                strokeDasharray="2 3"
              />
              {xNow < right - 20 && (
                <text x={xNow} y={MARGIN.top - 12} textAnchor="middle" fontSize="12" fill="var(--text-2)">
                  now
                </text>
              )}
            </g>
          )}
          {now && now.remaining > 0 && (
            <g stroke="var(--run)" strokeWidth="2" fill="none">
              <line x1={xNow - 4} x2={xNow - 4} y1={y(now.total) + 2} y2={y(now.finished) - 2} />
              <line x1={xNow - 9} x2={xNow - 4} y1={y(now.total) + 2} y2={y(now.total) + 2} />
              <line x1={xNow - 9} x2={xNow - 4} y1={y(now.finished) - 2} y2={y(now.finished) - 2} />
            </g>
          )}
          {shownProjection && (
            <g>
              <line
                x1={xNow}
                x2={x(shownProjection.to.at)}
                y1={y(projection.to.value)}
                y2={y(projection.to.value)}
                stroke={COLORS.muted}
                strokeWidth="1.5"
                strokeDasharray="2 4"
              />
              <line
                x1={x(shownProjection.from.at)}
                y1={y(shownProjection.from.value)}
                x2={x(shownProjection.to.at)}
                y2={y(shownProjection.to.value)}
                stroke={COLORS.completed}
                strokeWidth="2.5"
                strokeDasharray="7 5"
                strokeLinecap="round"
              />
              {shownProjection.clipped ? (
                <path
                  d={(() => {
                    const x1 = x(shownProjection.from.at);
                    const y1 = y(shownProjection.from.value);
                    const x2 = x(shownProjection.to.at);
                    const y2 = y(shownProjection.to.value);
                    const angle = Math.atan2(y2 - y1, x2 - x1);
                    const head = (turn) =>
                      `${(x2 - 10 * Math.cos(angle + turn)).toFixed(1)},${(y2 - 10 * Math.sin(angle + turn)).toFixed(1)}`;
                    return `M${head(0.5)}L${x2.toFixed(1)},${y2.toFixed(1)}L${head(-0.5)}`;
                  })()}
                  fill="none"
                  stroke={COLORS.completed}
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              ) : (
                <circle
                  cx={x(shownProjection.to.at)}
                  cy={y(shownProjection.to.value)}
                  r="5"
                  fill="var(--surface)"
                  stroke={COLORS.completed}
                  strokeWidth="2.5"
                />
              )}
              <text
                x={projectionLabel.x}
                y={projectionLabel.y}
                fontSize="13"
                fontWeight="600"
                fill={COLORS.completed}
                style={halo}
              >
                {projectionLabel.text}
              </text>
            </g>
          )}
          <text
            x={completedLabel.x}
            y={completedLabel.y}
            textAnchor={completedLabel.anchor}
            fontSize="13"
            fontWeight="600"
            fill={COLORS.completed}
            style={halo}
          >
            {completedText}
          </text>
          {labels.map((label, index) => (
            <text
              key={label.key}
              x={labelsFitLeft ? labelRight : xNow + 12}
              y={placed[index]}
              textAnchor={labelsFitLeft ? 'end' : 'start'}
              fontSize={label.size || 13}
              fontWeight={label.weight}
              fill={label.color}
              style={halo}
            >
              {label.text}
            </text>
          ))}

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
              {readout.dots.map((dot) => (
                <circle
                  key={dot.key}
                  cx={readout.x}
                  cy={y(dot.value)}
                  r="4.5"
                  fill={dot.color}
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
              left: tooltipLeft,
              width: tooltipW,
              pointerEvents: 'none',
              background: 'var(--surface)',
              border: '1px solid var(--border)',
              borderRadius: 8,
              boxShadow: 'var(--shadow)',
              padding: '8px 10px',
              fontSize: 12.5,
              lineHeight: 1.55,
            }}
          >
            <div style={{ fontWeight: 600 }}>
              {readout.projected ? `in ~${formatElapsed(readout.at - until)}` : formatElapsed(readout.at - from)}
              <span style={{ fontWeight: 400, color: 'var(--text-2)' }}>
                {' '}
                · {readout.projected ? 'projected' : clockTime(readout.at)}
              </span>
            </div>
            {readout.rows.map((row) => (
              <div key={row.key} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <span
                  aria-hidden="true"
                  style={{ width: 8, height: 8, borderRadius: 2, background: row.color, flex: 'none' }}
                />
                <span style={{ flex: 1, color: 'var(--text-2)' }}>{row.label}</span>
                <span className="mono">{formatCount(row.value)}</span>
              </div>
            ))}
            {readout.note && <div style={{ color: 'var(--text-3)', fontSize: 11.5, marginTop: 2 }}>{readout.note}</div>}
          </div>
        )}
      </div>
    </div>
  );
}

/** The chart's points as a table (for the "How this is measured" details). */
export function BurnupTable({ series }) {
  const from = series.from;
  const rows = series.points.filter((point) => point.completed !== null);
  const cell = { padding: '2px 6px' };
  return (
    <div style={{ maxHeight: 240, overflow: 'auto', marginTop: 6 }}>
      <table className="mono" style={{ fontSize: 11.5, borderCollapse: 'collapse', width: '100%' }}>
        <thead>
          <tr style={{ color: 'var(--text-3)', textAlign: 'right' }}>
            <th style={{ ...cell, textAlign: 'left', fontWeight: 500 }}>elapsed</th>
            <th style={{ ...cell, textAlign: 'left', fontWeight: 500 }}>time</th>
            <th style={{ ...cell, fontWeight: 500 }}>completed</th>
            <th style={{ ...cell, fontWeight: 500 }}>failed</th>
            <th style={{ ...cell, fontWeight: 500 }}>known total</th>
            <th style={{ ...cell, fontWeight: 500 }}>left</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((point) => {
            const state = standing(point);
            return (
              <tr key={point.at} style={{ textAlign: 'right', borderTop: '1px solid var(--border-2)' }}>
                <td style={{ ...cell, textAlign: 'left' }}>{formatElapsed(point.at - from)}</td>
                <td style={{ ...cell, textAlign: 'left' }}>{clockTime(point.at)}</td>
                <td style={cell}>{formatCount(point.completed)}</td>
                <td style={cell}>{formatCount(point.failed)}</td>
                <td style={cell}>{formatCount(state?.total)}</td>
                <td style={cell}>{formatCount(state?.remaining)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
