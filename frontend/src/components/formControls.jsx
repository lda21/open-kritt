// Small form controls shared by the scan and assessment forms.

export function Label({ children, style }) {
  return (
    <div
      className="mono"
      style={{ fontSize: 10, letterSpacing: '0.07em', color: 'var(--text-3)', marginBottom: 10, ...style }}
    >
      {children}
    </div>
  );
}
export function Field({ label, children, small }) {
  return (
    <div>
      <div className="mono" style={{ fontSize: small ? 11 : 11.5, color: 'var(--text-2)', marginBottom: 5 }}>
        {label}
      </div>
      {children}
    </div>
  );
}
export function FieldError({ children }) {
  return (
    <div className="mono" style={{ fontSize: 10.5, color: 'var(--fail)', marginTop: 5 }}>
      {children}
    </div>
  );
}
export function Input({ mono, small, style, ...props }) {
  return (
    <input
      {...props}
      spellCheck={false}
      className={mono ? 'mono' : undefined}
      style={{
        width: '100%',
        height: small ? 36 : 38,
        padding: '0 12px',
        border: '1px solid var(--border)',
        borderRadius: small ? 7 : 8,
        background: 'var(--surface)',
        color: 'var(--text)',
        fontSize: small ? 12.5 : 13,
        outline: 'none',
        ...style,
      }}
    />
  );
}
export function Pills({ value, onChange, options, small, noMargin }) {
  return (
    <div
      style={{
        display: 'inline-flex',
        background: small ? 'var(--bg)' : 'var(--surface-2)',
        border: small ? '1px solid var(--border)' : 'none',
        borderRadius: small ? 8 : 9,
        padding: 3,
        marginBottom: noMargin ? 0 : 14,
      }}
    >
      {options.map(([val, label]) => {
        const active = value === val;
        return (
          <button
            type="button"
            key={val}
            onClick={() => onChange(val)}
            aria-pressed={active}
            style={{
              fontSize: small ? 12 : 12.5,
              padding: small ? '5px 12px' : '6px 14px',
              borderRadius: small ? 6 : 7,
              border: 0,
              cursor: 'pointer',
              background: active ? 'var(--surface)' : 'transparent',
              color: active ? 'var(--text)' : 'var(--text-2)',
              boxShadow: active ? 'var(--shadow)' : 'none',
              font: 'inherit',
            }}
          >
            {label}
          </button>
        );
      })}
    </div>
  );
}
