import { codexAccessProgramLabel } from '../lib/codexAccessPrograms.js';

/**
 * Selector for the Codex cyber access program of a scan. Standard access (no
 * program) is always the default; other programs appear only when the Codex
 * catalog lists them for every Codex model of the scan.
 */
export default function CodexAccessProgramSelect({ value, onChange, selectable, disabled = false }) {
  const unavailable = selectable.length === 0;
  return (
    <label style={{ display: 'block', maxWidth: 280, marginTop: 16 }}>
      <span className="mono" style={{ display: 'block', fontSize: 10, color: 'var(--text-3)', marginBottom: 6 }}>
        CODEX ACCESS PROGRAM
      </span>
      <select
        className="mono"
        aria-label="Codex access program"
        value={unavailable ? '' : value || ''}
        disabled={disabled || unavailable}
        onChange={(event) => onChange(event.target.value)}
        style={{
          width: '100%',
          height: 36,
          padding: '0 10px',
          borderRadius: 7,
          border: '1px solid var(--border)',
          background: 'var(--surface)',
          color: 'var(--text)',
        }}
      >
        <option value="">Standard (provider default)</option>
        {selectable.map((program) => (
          <option key={program} value={program}>
            {codexAccessProgramLabel(program)}
          </option>
        ))}
      </select>
      <span style={{ display: 'block', fontSize: 11, color: 'var(--text-3)', marginTop: 6 }}>
        {unavailable
          ? 'Only standard access is available for the selected models on the connected Codex account.'
          : 'Programs listed by Codex for every selected Codex model on the connected account. The scan fails closed if the provider does not apply it.'}
      </span>
    </label>
  );
}
