import assert from 'node:assert/strict';
import { test } from 'node:test';

import { modelCatalogEntry } from '../src/lib/modelCatalog.js';
import { assertModelSelectionAvailable } from '../src/lib/modelSelection.js';
import { ValidationError } from '../src/lib/validation.js';

// Shape written by the engine's Claude subscription catalog: the v1.4.1 Claude
// Code models, then models Claude Code reports for the login, then
// verification-gated models that a real Claude Code request confirmed.
const ALL_EFFORTS = ['low', 'medium', 'high', 'xhigh', 'max'];
const subscriptionCatalog = {
  provider: 'claude',
  defaultModel: 'claude-sonnet-5',
  models: [
    { id: 'claude-opus-5', label: 'Opus 5', thinkingEfforts: ALL_EFFORTS },
    { id: 'claude-sonnet-5', label: 'Sonnet 5', thinkingEfforts: ALL_EFFORTS, isDefault: true },
    { id: 'claude-example-large', label: 'Example Large', thinkingEfforts: ALL_EFFORTS },
    { id: 'claude-mythos-5-2', label: 'Mythos 5.2', thinkingEfforts: ALL_EFFORTS },
  ],
};

test('a stored Claude subscription catalog replaces the built-in suggestions', () => {
  const entry = modelCatalogEntry('claude', subscriptionCatalog);
  assert.equal(entry.status, 'ready');
  assert.equal(entry.defaultModel, 'claude-sonnet-5');
  const mythos = entry.models.find((model) => model.id === 'claude-mythos-5-2');
  assert.deepEqual(mythos, {
    id: 'claude-mythos-5-2',
    label: 'Mythos 5.2',
    thinkingEfforts: ALL_EFFORTS,
    isDefault: false,
  });
});

test('without a stored catalog, subscription logins keep the built-in list and Mythos is not offered', () => {
  const entry = modelCatalogEntry('claude', undefined);
  assert.equal(entry.defaultModel, 'claude-sonnet-5');
  assert.ok(entry.models.some((model) => model.id === 'claude-opus-5'));
  assert.ok(!entry.models.some((model) => model.id === 'claude-mythos-5-2'));
});

test('scan validation accepts verified Mythos at documented efforts only when the catalog lists it', async () => {
  const configured = { providerConfigured: async () => true };
  for (const thinkingEffort of ALL_EFFORTS) {
    await assertModelSelectionAvailable(
      { modelProvider: 'claude', model: 'claude-mythos-5-2', thinkingEffort },
      { ...configured, getCatalog: async () => subscriptionCatalog }
    );
  }
  await assert.rejects(
    () =>
      assertModelSelectionAvailable(
        { modelProvider: 'claude', model: 'claude-mythos-5-2', thinkingEffort: 'ultra' },
        { ...configured, getCatalog: async () => subscriptionCatalog }
      ),
    (error) => error instanceof ValidationError && error.errors[0].field === 'thinking_effort'
  );
  // Not verified (no stored catalog): the built-in list applies and Mythos is rejected.
  await assert.rejects(
    () =>
      assertModelSelectionAvailable(
        { modelProvider: 'claude', model: 'claude-mythos-5-2', thinkingEffort: 'high' },
        { ...configured, getCatalog: async () => null }
      ),
    (error) => error instanceof ValidationError && error.errors[0].field === 'model'
  );
  // Existing selections remain valid.
  await assertModelSelectionAvailable(
    { modelProvider: 'claude', model: 'claude-opus-5', thinkingEffort: 'high' },
    { ...configured, getCatalog: async () => subscriptionCatalog }
  );
});
