// Codex cyber access programs (OpenAI Daybreak).
//
// The engine copies `availableAccessPrograms.cyber` from Codex App Server
// `model/list` into the stored Codex catalog as `accessPrograms`. That list is
// specific to the model and to every connected Codex login, so the API accepts
// a program only when the stored catalog lists it for each Codex model the scan
// will run. No program (the default) keeps the provider's standard access and
// passes no flag to Codex.
import { CODEX_ACCESS_PROGRAMS, modelCatalogEntry, normalizedAccessPrograms } from './modelCatalog.js';
import { ValidationError } from './validation.js';

export { CODEX_ACCESS_PROGRAMS, normalizedAccessPrograms };
export const CODEX_ACCESS_PROGRAM_KEY = 'codex_access_program';
const CODEX_ACCESS_PROGRAM_CAMEL_KEY = 'codexAccessProgram';
const FIELD = 'codex_access_program';

function hasOwn(value, key) {
  return Boolean(value) && typeof value === 'object' && Object.prototype.hasOwnProperty.call(value, key);
}

/** Whether the request names an access program, in the body or inside `configuration`. */
export function hasCodexAccessProgramInput(body, configuration = {}) {
  return (
    hasOwn(body, CODEX_ACCESS_PROGRAM_KEY) ||
    hasOwn(body, CODEX_ACCESS_PROGRAM_CAMEL_KEY) ||
    hasOwn(configuration, CODEX_ACCESS_PROGRAM_KEY) ||
    hasOwn(configuration, CODEX_ACCESS_PROGRAM_CAMEL_KEY)
  );
}

function rawCodexAccessProgram(body, configuration = {}) {
  if (hasOwn(body, CODEX_ACCESS_PROGRAM_KEY)) return body[CODEX_ACCESS_PROGRAM_KEY];
  if (hasOwn(body, CODEX_ACCESS_PROGRAM_CAMEL_KEY)) return body[CODEX_ACCESS_PROGRAM_CAMEL_KEY];
  if (hasOwn(configuration, CODEX_ACCESS_PROGRAM_KEY)) return configuration[CODEX_ACCESS_PROGRAM_KEY];
  return configuration?.[CODEX_ACCESS_PROGRAM_CAMEL_KEY];
}

/**
 * Parse the requested program. Empty, null and "default" mean the provider
 * default (no flag). Any other value must be a known program name.
 */
export function validateCodexAccessProgram(body, configuration = {}) {
  const raw = rawCodexAccessProgram(body, configuration);
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'string') {
    throw new ValidationError([{ field: FIELD, message: 'Codex access program must be a string.' }]);
  }
  const value = raw.trim().toLowerCase();
  if (!value || value === 'default' || value === 'provider_default') return null;
  if (!CODEX_ACCESS_PROGRAMS.includes(value)) {
    throw new ValidationError([
      { field: FIELD, message: `Codex access program must be one of: ${CODEX_ACCESS_PROGRAMS.join(', ')}.` },
    ]);
  }
  return value;
}

/** Remove access-program keys from a client-supplied configuration; only the validated value is stored. */
export function withoutCodexAccessProgram(configuration) {
  if (!configuration || typeof configuration !== 'object' || Array.isArray(configuration)) return {};
  const { [CODEX_ACCESS_PROGRAM_KEY]: _snake, [CODEX_ACCESS_PROGRAM_CAMEL_KEY]: _camel, ...rest } = configuration;
  return rest;
}

/** The program stored on a scan's configuration, or null. */
export function storedCodexAccessProgram(configuration) {
  if (!configuration || typeof configuration !== 'object' || Array.isArray(configuration)) return null;
  const value = configuration[CODEX_ACCESS_PROGRAM_KEY] ?? configuration[CODEX_ACCESS_PROGRAM_CAMEL_KEY];
  return typeof value === 'string' && value.trim() ? value.trim() : null;
}

function isCodexSelection(selection) {
  const harness = selection?.harness ?? 'codex';
  return selection?.modelProvider === 'codex' && (harness === 'codex' || harness === 'codex-cli');
}

/**
 * Fail closed unless the stored Codex catalog lists `program` for every Codex
 * model the scan will run. `selections` is a list of `{ field, selection }`;
 * the first entry is the scan's main model, which must itself be a Codex model.
 */
export async function assertCodexAccessProgramAvailable(program, selections, { getCatalog }) {
  if (program === null || program === undefined) return;
  const [main] = selections;
  if (!main || !isCodexSelection(main.selection)) {
    throw new ValidationError([
      { field: FIELD, message: 'Codex access programs can only be used with the Codex provider and harness.' },
    ]);
  }
  const catalog = modelCatalogEntry('codex', await getCatalog('codex'));
  if (catalog.status !== 'ready') {
    throw new ValidationError([{ field: FIELD, message: 'The Codex model catalog is not available yet.' }]);
  }
  const errors = [];
  const checked = new Set();
  for (const { field, selection } of selections) {
    if (!isCodexSelection(selection) || checked.has(selection.model)) continue;
    checked.add(selection.model);
    const model = catalog.models.find((candidate) => candidate.id === selection.model);
    const available = model?.accessPrograms ?? [];
    if (!available.includes(program)) {
      errors.push({
        field: field ? `${field}.${FIELD}` : FIELD,
        message: available.length
          ? `Codex access program "${program}" is not available for model "${selection.model}" on the connected account (available: ${available.join(', ')}).`
          : `Codex access program "${program}" is not available for model "${selection.model}" on the connected account.`,
      });
    }
  }
  if (errors.length) throw new ValidationError(errors);
}

/**
 * Supplemental post-script runs of a scan run with the scan's access program
 * whenever their own model is a Codex model, so the stored catalog must list the
 * program for that model too. Other providers never receive the program.
 */
export async function assertScanCodexAccessProgramForSelection(scan, selection, { getCatalog }) {
  const program = storedCodexAccessProgram(scan?.configuration);
  if (!program || !isCodexSelection(selection)) return;
  await assertCodexAccessProgramAvailable(program, [{ field: '', selection }], { getCatalog });
}

/** Every model selection a scan will run, for access-program validation. */
export function scanModelSelections({ main, postProcessing, modelOverrides }) {
  const selections = [{ field: '', selection: main }];
  if (postProcessing) selections.push({ field: 'post_processing', selection: postProcessing });
  for (const [depth, override] of Object.entries(modelOverrides || {})) {
    if (!override || typeof override !== 'object') continue;
    selections.push({
      field: `model_overrides.${depth}`,
      selection: {
        model: override.model ?? main.model,
        modelProvider: override.model_provider ?? override.modelProvider ?? main.modelProvider,
        harness: override.harness ?? main.harness,
      },
    });
  }
  return selections;
}
