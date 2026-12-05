import { RANKER_MODE_OPTIONS, rankerModeOf, rankerModeOption } from '../lib/severityRankerMode.js';

// Radio group choosing a severity ranker mode, with a short explanation of each.
export default function SeverityRankerModeSelector({
  value,
  onChange,
  name = 'severity-ranker-mode',
  label = 'Ranking mode',
  disabled = false,
  hint = null,
}) {
  const selected = rankerModeOf(value);
  return (
    <fieldset
      disabled={disabled}
      style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}
      aria-describedby={hint ? `${name}-hint` : undefined}
    >
      <legend
        className="mono"
        style={{ fontSize: 10, letterSpacing: '0.07em', color: 'var(--text-3)', marginBottom: 8, padding: 0 }}
      >
        {label.toUpperCase()}
      </legend>
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
        {RANKER_MODE_OPTIONS.map((option) => {
          const on = option.value === selected;
          return (
            <label
              key={option.value}
              style={{
                display: 'flex',
                gap: 9,
                alignItems: 'flex-start',
                border: `1.5px solid ${on ? 'var(--accent)' : 'var(--border)'}`,
                background: on ? 'var(--accent-subtle)' : 'var(--surface)',
                borderRadius: 10,
                padding: '11px 13px',
                cursor: disabled ? 'default' : 'pointer',
                opacity: disabled && !on ? 0.6 : 1,
              }}
            >
              <input
                type="radio"
                name={name}
                value={option.value}
                checked={on}
                disabled={disabled}
                onChange={() => onChange?.(option.value)}
                style={{ marginTop: 3, accentColor: 'var(--accent)' }}
              />
              <span style={{ minWidth: 0 }}>
                <span style={{ display: 'block', fontWeight: 600, fontSize: 13 }}>{option.label}</span>
                <span
                  style={{ display: 'block', fontSize: 11.5, color: 'var(--text-2)', marginTop: 3, lineHeight: 1.45 }}
                >
                  {option.description}
                </span>
              </span>
            </label>
          );
        })}
      </div>
      {hint && (
        <div id={`${name}-hint`} style={{ fontSize: 11.5, color: 'var(--text-3)', marginTop: 7, lineHeight: 1.45 }}>
          {hint}
        </div>
      )}
    </fieldset>
  );
}

// Small badge naming a ranker's mode on cards and lists.
export function SeverityRankerModeBadge({ mode, style }) {
  const option = rankerModeOption(mode);
  return (
    <span
      className="mono"
      title={option.description}
      style={{
        fontSize: 10,
        color: option.value === 'neutral' ? 'var(--accent)' : 'var(--text-3)',
        border: `1px solid ${option.value === 'neutral' ? 'var(--accent)' : 'var(--border)'}`,
        padding: '2px 7px',
        borderRadius: 5,
        flex: 'none',
        ...style,
      }}
    >
      {option.shortLabel}
    </span>
  );
}
