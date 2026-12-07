import { describe, expect, it } from 'vitest';
import { configuredModelCatalog } from './modelProviders.js';
import {
  codexAccessProgramLabel,
  defaultedCodexAccessProgram,
  preferredCodexAccessProgram,
  reconcileCodexAccessProgram,
  selectableCodexAccessPrograms,
} from './codexAccessPrograms.js';

const catalog = configuredModelCatalog({
  providers: [
    {
      provider: 'codex',
      status: 'ready',
      models: [
        { id: 'gpt-6-sol', accessPrograms: ['standard', 'daybreak_blue', 'bogus'] },
        { id: 'gpt-6-luna', accessPrograms: ['standard', 'daybreak_blue', 'daybreak_red'] },
        { id: 'gpt-6.2-astra', accessPrograms: ['standard'] },
        { id: 'gpt-legacy' },
      ],
    },
    { provider: 'claude', status: 'ready', models: [{ id: 'claude-mythos-5-2', accessPrograms: ['daybreak_blue'] }] },
  ],
});
const codex = (model) => ({ model, model_provider: 'codex', harness: 'codex' });

describe('codex access programs', () => {
  it('keeps only known programs from the catalog', () => {
    expect(catalog.codex.models[0].accessPrograms).toEqual(['standard', 'daybreak_blue']);
    expect(catalog.codex.models[3].accessPrograms).toBeUndefined();
  });

  it('offers only programs listed for the selected Codex model', () => {
    expect(selectableCodexAccessPrograms(catalog, codex('gpt-6-sol'))).toEqual(['daybreak_blue']);
    expect(selectableCodexAccessPrograms(catalog, codex('gpt-6-luna'))).toEqual(['daybreak_blue', 'daybreak_red']);
    expect(selectableCodexAccessPrograms(catalog, codex('gpt-6.2-astra'))).toEqual([]);
    expect(selectableCodexAccessPrograms(catalog, codex('gpt-legacy'))).toEqual([]);
  });

  it('offers nothing for non-Codex main models', () => {
    expect(
      selectableCodexAccessPrograms(catalog, {
        model: 'claude-mythos-5-2',
        model_provider: 'claude',
        harness: 'claude-code',
      })
    ).toEqual([]);
  });

  it('intersects across post-processing and depth overrides', () => {
    const form = {
      ...codex('gpt-6-luna'),
      post_processing_model_override: true,
      post_processing_model: 'gpt-6-sol',
      post_processing_model_provider: 'codex',
      post_processing_harness: 'codex',
    };
    expect(selectableCodexAccessPrograms(catalog, form)).toEqual(['daybreak_blue']);
    expect(selectableCodexAccessPrograms(catalog, { ...form, model_overrides: { 1: codex('gpt-6.2-astra') } })).toEqual(
      []
    );
    expect(
      selectableCodexAccessPrograms(catalog, {
        ...codex('gpt-6-sol'),
        model_overrides: { 1: { model: 'claude-mythos-5-2', model_provider: 'claude', harness: 'claude-code' } },
      })
    ).toEqual(['daybreak_blue']);
  });

  it('falls back to standard when the program is no longer selectable', () => {
    expect(reconcileCodexAccessProgram('daybreak_blue', ['daybreak_blue'])).toBe('daybreak_blue');
    expect(reconcileCodexAccessProgram('daybreak_red', ['daybreak_blue'])).toBe('');
    expect(reconcileCodexAccessProgram('', [])).toBe('');
    expect(codexAccessProgramLabel('')).toBe('Standard');
    expect(codexAccessProgramLabel('daybreak_blue')).toBe('Daybreak Blue');
  });

  it('preselects Daybreak Blue until the user chooses, then keeps the choice', () => {
    expect(preferredCodexAccessProgram(['daybreak_blue', 'daybreak_red'])).toBe('daybreak_blue');
    expect(preferredCodexAccessProgram(['daybreak_red'])).toBe('');
    expect(defaultedCodexAccessProgram(null, ['daybreak_blue'])).toBe('daybreak_blue');
    expect(defaultedCodexAccessProgram(undefined, ['daybreak_blue'])).toBe('daybreak_blue');
    expect(defaultedCodexAccessProgram(null, [])).toBe('');
    expect(defaultedCodexAccessProgram('', ['daybreak_blue'])).toBe('');
    expect(defaultedCodexAccessProgram('daybreak_red', ['daybreak_blue', 'daybreak_red'])).toBe('daybreak_red');
    expect(defaultedCodexAccessProgram('daybreak_red', ['daybreak_blue'])).toBe('');
  });
});
