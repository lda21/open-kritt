import { sparklinePath, sparklinePoints } from '../../lib/operations.js';

// Hand-rolled SVG sparkline: one or two series on one axis, recessive baseline,
// 2px lines. Identity is never colour alone: each series is named in the legend
// (two series) or the title (one series), the second one is dashed, and the
// latest values are written out. Each point carries a native tooltip.
export default function Sparkline({
  title,
  series,
  timestamps = [],
  unit = '',
  min = null,
  max = null,
  width = 240,
  height = 56,
  format = (value) => String(value),
}) {
  const all = series.flatMap((item) => item.values).filter((v) => typeof v === 'number' && Number.isFinite(v));
  const lo = min ?? (all.length ? Math.min(...all) : 0);
  const hi = max ?? (all.length ? Math.max(...all) : 1);
  const enough = series.some((item) => item.values.filter((v) => typeof v === 'number').length >= 2);
  const latest = series.map((item) => {
    const values = item.values.filter((v) => typeof v === 'number' && Number.isFinite(v));
    return values.length ? values[values.length - 1] : null;
  });
  const count = Math.max(0, ...series.map((item) => item.values.length));
  const slot = count > 1 ? width / (count - 1) : width;
  const describe = series
    .map((item, index) => `${item.label}: ${latest[index] === null ? 'no data' : `${format(latest[index])}${unit}`}`)
    .join(', ');

  return (
    <figure className="ops-spark" style={{ margin: 0 }}>
      <figcaption className="ops-spark-head">
        <span className="ops-spark-title">{title}</span>
        <span className="ops-spark-latest mono">
          {series.map((item, index) => (
            <span key={item.label} className="ops-spark-legend">
              <svg width="14" height="6" aria-hidden="true" style={{ flex: 'none' }}>
                <line
                  x1="0"
                  y1="3"
                  x2="14"
                  y2="3"
                  stroke={item.color}
                  strokeWidth="2"
                  strokeDasharray={item.dashed ? '3 2' : undefined}
                />
              </svg>
              {series.length > 1 ? `${item.label} ` : ''}
              {latest[index] === null ? '—' : `${format(latest[index])}${unit}`}
            </span>
          ))}
        </span>
      </figcaption>
      {enough ? (
        <svg
          viewBox={`0 0 ${width} ${height}`}
          preserveAspectRatio="none"
          role="img"
          aria-label={`${title}, last ${count} samples. Latest ${describe}.`}
          style={{ width: '100%', height, display: 'block' }}
        >
          <line x1="0" y1={height - 1} x2={width} y2={height - 1} stroke="var(--border)" strokeWidth="1" />
          {series.map((item) => (
            <path
              key={item.label}
              d={sparklinePath(sparklinePoints(item.values, { width, height, min: lo, max: hi }))}
              fill="none"
              stroke={item.color}
              strokeWidth="2"
              strokeLinejoin="round"
              strokeLinecap="round"
              strokeDasharray={item.dashed ? '4 3' : undefined}
              vectorEffect="non-scaling-stroke"
            />
          ))}
          {Array.from({ length: count }, (_, index) => (
            <rect key={index} x={(index - 0.5) * slot} y="0" width={slot} height={height} fill="transparent">
              <title>
                {[
                  timestamps[index] ? new Date(timestamps[index]).toLocaleTimeString() : null,
                  ...series.map((item) =>
                    typeof item.values[index] === 'number'
                      ? `${item.label}: ${format(item.values[index])}${unit}`
                      : null
                  ),
                ]
                  .filter(Boolean)
                  .join(' · ')}
              </title>
            </rect>
          ))}
        </svg>
      ) : (
        <div className="ops-spark-empty" style={{ height }}>
          Not enough samples yet
        </div>
      )}
    </figure>
  );
}
