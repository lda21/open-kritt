// Codex cyber access programs (OpenAI Daybreak).
//
// The Codex catalog lists, per model, the access programs that the connected
// Codex login(s) may use (from Codex `model/list`). The scan form offers a
// program only when every Codex model the scan will run lists it. No program
// is the default and keeps the provider's standard access.
import { modelSelectionDraft, modelOverridesDraft } from './modelOverrides.js';
import { CODEX_ACCESS_PROGRAMS, modelsForModelProvider } from './modelProviders.js';

export const CODEX_ACCESS_PROGRAM_LABELS = {
  standard: 'Standard',
  daybreak_blue: 'Daybreak Blue',
  daybreak_red: 'Daybreak Red',
};

function isCodexSelection(selection) {
  const harness = selection.harness || 'codex';
  return selection.model_provider === 'codex' && (harness === 'codex' || harness === 'codex-cli');
}

/** Every model selection the scan form will run: main, post-processing and per-depth overrides. */
export function scanFormModelSelections(form) {
  const main = modelSelectionDraft(form);
  const selections = [main];
  if (form?.post_processing_model_override) {
    selections.push(
      modelSelectionDraft({
        model: form.post_processing_model,
        model_provider: form.post_processing_model_provider,
        harness: form.post_processing_harness,
      })
    );
  }
  for (const override of Object.values(modelOverridesDraft(form?.model_overrides))) {
    selections.push({
      model: override.model || main.model,
      model_provider: override.model_provider || main.model_provider,
      harness: override.harness || main.harness,
    });
  }
  return selections;
}

/**
 * Access programs, other than the standard default, that may be selected for
 * the form. Empty unless the main model is a Codex model and every Codex model
 * of the scan lists the program in the catalog.
 */
export function selectableCodexAccessPrograms(catalog, form) {
  const selections = scanFormModelSelections(form);
  if (!selections[0].model || !isCodexSelection(selections[0])) return [];
  const models = modelsForModelProvider(catalog, 'codex');
  let available = null;
  for (const selection of selections) {
    if (!isCodexSelection(selection)) continue;
    const programs = models.find((model) => model.id === selection.model)?.accessPrograms || [];
    available = available === null ? new Set(programs) : new Set(programs.filter((p) => available.has(p)));
  }
  return CODEX_ACCESS_PROGRAMS.filter((program) => program !== 'standard' && available?.has(program));
}

/** The form's program if it is still selectable, otherwise '' (standard). */
export function reconcileCodexAccessProgram(program, selectable) {
  return program && selectable.includes(program) ? program : '';
}

/**
 * The program a form preselects before the user chooses one: Daybreak Blue when
 * it is selectable, otherwise '' (standard).
 */
export function preferredCodexAccessProgram(selectable) {
  return selectable.includes('daybreak_blue') ? 'daybreak_blue' : '';
}

/**
 * Like reconcileCodexAccessProgram, but a program of null or undefined means the
 * user has not chosen yet and yields the preferred program. An explicit choice,
 * including '' (standard), is kept.
 */
export function defaultedCodexAccessProgram(program, selectable) {
  if (program === null || program === undefined) return preferredCodexAccessProgram(selectable);
  return reconcileCodexAccessProgram(program, selectable);
}

export function codexAccessProgramLabel(program) {
  return CODEX_ACCESS_PROGRAM_LABELS[program] || program || CODEX_ACCESS_PROGRAM_LABELS.standard;
}
