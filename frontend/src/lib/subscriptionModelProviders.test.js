import { describe, expect, it } from 'vitest';
import {
  configuredModelCatalog,
  configuredModelProviders,
  defaultHarnessForModelProvider,
  harnessesForModelProvider,
  isModelSelectionValid,
  thinkingEffortsForModel,
} from './modelProviders.js';
import { selectableCodexAccessPrograms } from './codexAccessPrograms.js';

const catalogPayload = {
  providers: [
    {
      provider: 'gemini',
      input: 'select',
      status: 'ready',
      defaultModel: 'auto',
      models: [
        { id: 'auto', label: 'Auto', isDefault: true, thinkingEfforts: ['default'] },
        // A catalog entry must never make a cyber access program selectable for these providers.
        { id: 'gemini-2.5-pro', thinkingEfforts: ['default'], accessPrograms: ['daybreak_red'] },
      ],
    },
    { provider: 'cursor', input: 'select', status: 'ready', defaultModel: 'auto', models: [{ id: 'auto' }] },
  ],
};

describe('Google and Cursor model providers', () => {
  it('are selectable only through their own CLI harness', () => {
    expect(configuredModelProviders(['cursor', 'gemini', 'unknown'])).toEqual(['gemini', 'cursor']);
    expect(harnessesForModelProvider('gemini')).toEqual(['gemini-cli']);
    expect(defaultHarnessForModelProvider('cursor')).toBe('cursor');
  });

  it('use the catalog models and only the default effort', () => {
    const catalog = configuredModelCatalog(catalogPayload);
    expect(isModelSelectionValid('gemini-2.5-pro', catalog, 'gemini')).toBe(true);
    expect(isModelSelectionValid('not-listed', catalog, 'gemini')).toBe(false);
    expect(thinkingEffortsForModel(catalog, 'gemini', 'auto', [], 'gemini-cli')).toEqual(['default']);
    expect(thinkingEffortsForModel(catalog, 'cursor', 'auto', [], 'cursor')).toEqual([]);
  });

  it('never offer an access program other than standard', () => {
    const catalog = configuredModelCatalog(catalogPayload);
    const form = { model: 'gemini-2.5-pro', model_provider: 'gemini', harness: 'gemini-cli' };
    expect(selectableCodexAccessPrograms(catalog, form)).toEqual([]);
  });
});
