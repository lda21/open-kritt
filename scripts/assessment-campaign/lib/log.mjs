// Event log: every event is one JSON line (appended to the campaign's events file) plus a
// human one-liner on stdout. Known sensitive strings (account labels and e-mail addresses
// seen in the accounts API, the API token) and anything shaped like an e-mail address are
// replaced before anything is written.
import { appendFileSync } from 'node:fs';

const REDACTED = '[redacted]';
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;

export function createRedactor() {
  const secrets = new Set();
  const redactor = {
    add(value) {
      if (typeof value === 'string' && value.trim().length >= 3) secrets.add(value.trim());
    },
    /** Replace every known secret, and anything shaped like an e-mail address, in `text`. */
    text(value, { emails = true } = {}) {
      let out = String(value);
      for (const secret of [...secrets].sort((left, right) => right.length - left.length)) {
        out = out.split(secret).join(REDACTED);
      }
      return emails ? out.replace(EMAIL_RE, REDACTED) : out;
    },
    /** Redact every string inside a JSON-compatible value. Object keys are kept. */
    value(input, options) {
      if (typeof input === 'string') return redactor.text(input, options);
      if (Array.isArray(input)) return input.map((item) => redactor.value(item, options));
      if (input && typeof input === 'object') {
        return Object.fromEntries(Object.entries(input).map(([key, item]) => [key, redactor.value(item, options)]));
      }
      return input;
    },
    /** Whether `text` contains a known secret. */
    contains(value) {
      const textValue = String(value);
      return [...secrets].some((secret) => textValue.includes(secret));
    },
    get size() {
      return secrets.size;
    },
  };
  return redactor;
}

export function createLogger({
  eventsFile = null,
  stdout = (line) => process.stdout.write(`${line}\n`),
  jsonStdout = false,
  redactor = createRedactor(),
  now = () => new Date(),
} = {}) {
  const events = [];
  const emit = (level, event, human, fields = {}) => {
    const record = redactor.value({ ts: now().toISOString(), level, event, ...fields, message: human });
    events.push(record);
    const line = JSON.stringify(record);
    if (eventsFile) {
      try {
        appendFileSync(eventsFile, `${line}\n`, { mode: 0o600 });
      } catch {
        // The events file is a copy of what stdout shows; never fail the campaign over it.
      }
    }
    stdout(jsonStdout ? line : `${record.ts} ${level.padEnd(5)} ${record.message}`);
  };
  return {
    redactor,
    events,
    setEventsFile(file) {
      eventsFile = file;
    },
    info: (event, human, fields) => emit('info', event, human, fields),
    warn: (event, human, fields) => emit('warn', event, human, fields),
    error: (event, human, fields) => emit('error', event, human, fields),
  };
}
