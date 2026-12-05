import assert from 'node:assert/strict';
import test from 'node:test';

import {
  assertCodexAccessProgramAvailable,
  assertScanCodexAccessProgramForSelection,
  scanModelSelections,
  storedCodexAccessProgram,
  validateCodexAccessProgram,
  withoutCodexAccessProgram,
} from '../src/lib/codexAccessProgram.js';
import { buildModelCatalogResponse, modelCatalogModels } from '../src/lib/modelCatalog.js';
import { ValidationError } from '../src/lib/validation.js';
import { createSupplementalPostScriptRun, patchScanIfPresent } from '../src/routes/scans.js';

const CODEX_CATALOG = {
  provider: 'codex',
  models: [
    { id: 'gpt-6-sol', label: 'GPT-6-Sol', thinkingEfforts: ['high'], accessPrograms: ['standard', 'daybreak_blue'] },
    { id: 'gpt-6.2-astra', label: 'GPT-6.2-Astra', thinkingEfforts: ['high'], accessPrograms: ['standard'] },
    { id: 'gpt-legacy', label: 'Legacy', thinkingEfforts: ['high'] },
  ],
  defaultModel: 'gpt-6-sol',
  fetchedAt: new Date(),
  lastError: null,
};
const getCatalog = async (provider) => (provider === 'codex' ? CODEX_CATALOG : null);
const sol = { model: 'gpt-6-sol', modelProvider: 'codex', harness: 'codex' };
const astra = { model: 'gpt-6.2-astra', modelProvider: 'codex', harness: 'codex' };
const claude = { model: 'claude-x', modelProvider: 'claude', harness: 'claude-code' };

function rejectsWith(field) {
  return (error) => error instanceof ValidationError && error.errors.some((item) => item.field === field);
}

test('catalog keeps only known access programs and omits them when absent', () => {
  const models = modelCatalogModels({
    models: [
      { id: 'gpt-6-sol', accessPrograms: ['daybreak_blue', 'standard', 'unknown', 'DAYBREAK_RED'] },
      { id: 'gpt-legacy' },
    ],
    defaultModel: 'gpt-6-sol',
  });
  assert.deepEqual(models[0].accessPrograms, ['standard', 'daybreak_blue', 'daybreak_red']);
  assert.equal('accessPrograms' in models[1], false);
  const response = buildModelCatalogResponse(['codex'], [CODEX_CATALOG]);
  const codex = response.providers?.codex ?? response.codex ?? response;
  assert.ok(JSON.stringify(codex).includes('daybreak_blue'));
});

test('no program, empty and "default" mean the provider default', () => {
  assert.equal(validateCodexAccessProgram({}), null);
  assert.equal(validateCodexAccessProgram({ codex_access_program: null }), null);
  assert.equal(validateCodexAccessProgram({ codexAccessProgram: '' }), null);
  assert.equal(validateCodexAccessProgram({ codexAccessProgram: 'default' }), null);
  assert.equal(validateCodexAccessProgram({ codexAccessProgram: ' Daybreak_Blue ' }), 'daybreak_blue');
  assert.equal(validateCodexAccessProgram({}, { codex_access_program: 'standard' }), 'standard');
});

test('unknown or malformed programs are rejected', () => {
  assert.throws(
    () => validateCodexAccessProgram({ codexAccessProgram: 'daybreak_purple' }),
    rejectsWith('codex_access_program')
  );
  assert.throws(
    () => validateCodexAccessProgram({ codex_access_program: ['daybreak_blue'] }),
    rejectsWith('codex_access_program')
  );
});

test('a program is accepted only when the catalog lists it for every Codex model of the scan', async () => {
  await assertCodexAccessProgramAvailable(null, scanModelSelections({ main: astra }), { getCatalog });
  await assertCodexAccessProgramAvailable('daybreak_blue', scanModelSelections({ main: sol, postProcessing: sol }), {
    getCatalog,
  });
  await assert.rejects(
    assertCodexAccessProgramAvailable('daybreak_blue', scanModelSelections({ main: astra }), { getCatalog }),
    rejectsWith('codex_access_program')
  );
  await assert.rejects(
    assertCodexAccessProgramAvailable('daybreak_red', scanModelSelections({ main: sol }), { getCatalog }),
    rejectsWith('codex_access_program')
  );
  await assert.rejects(
    assertCodexAccessProgramAvailable(
      'daybreak_blue',
      scanModelSelections({ main: sol, postProcessing: { ...sol, model: 'gpt-legacy' } }),
      { getCatalog }
    ),
    rejectsWith('post_processing.codex_access_program')
  );
  await assert.rejects(
    assertCodexAccessProgramAvailable(
      'daybreak_blue',
      scanModelSelections({ main: sol, modelOverrides: { 2: { model: 'gpt-6.2-astra' } } }),
      { getCatalog }
    ),
    rejectsWith('model_overrides.2.codex_access_program')
  );
});

test('non-Codex post-processing or overrides do not need the program, but the main model must be Codex', async () => {
  await assertCodexAccessProgramAvailable(
    'daybreak_blue',
    scanModelSelections({
      main: sol,
      postProcessing: claude,
      modelOverrides: { 1: { model: 'claude-x', model_provider: 'claude', harness: 'claude-code' } },
    }),
    { getCatalog }
  );
  await assert.rejects(
    assertCodexAccessProgramAvailable('daybreak_blue', scanModelSelections({ main: claude }), { getCatalog }),
    rejectsWith('codex_access_program')
  );
});

test('a missing Codex catalog fails closed', async () => {
  await assert.rejects(
    assertCodexAccessProgramAvailable('daybreak_blue', scanModelSelections({ main: sol }), {
      getCatalog: async () => null,
    }),
    rejectsWith('codex_access_program')
  );
});

test('raw configuration keys are dropped so only validated values are stored', () => {
  assert.deepEqual(withoutCodexAccessProgram({ codex_access_program: 'daybreak_red', codexAccessProgram: 'x', a: 1 }), {
    a: 1,
  });
  assert.equal(storedCodexAccessProgram({ codex_access_program: 'daybreak_blue' }), 'daybreak_blue');
  assert.equal(storedCodexAccessProgram({}), null);
});

function patchFixture(existing) {
  const calls = [];
  const current = {
    id: 9n,
    workflowId: 4n,
    status: 'paused',
    model: 'gpt-6-sol',
    modelProvider: 'codex',
    harness: 'codex',
    thinkingEffort: 'high',
    modelOverrides: {},
    configuration: {},
    ...existing,
  };
  const tx = {
    $queryRaw: async () => [],
    modelCatalog: { findUnique: async ({ where }) => getCatalog(where.provider) },
    workflow: { findUnique: async () => ({ stepIds: [] }) },
    step: { findMany: async () => [] },
    scan: {
      findUnique: async () => current,
      update: async ({ data }) => {
        calls.push(data);
        return { ...current, ...data };
      },
    },
  };
  return { tx, calls };
}

test('PATCH sets and clears the program after validating it', async () => {
  const { tx, calls } = patchFixture({ configuration: { post_script_ids: ['3'] } });
  await patchScanIfPresent(tx, 9n, { codexAccessProgram: 'daybreak_blue' }, { assertAvailable: async () => {} });
  assert.deepEqual(calls.at(-1).configuration, { post_script_ids: ['3'], codex_access_program: 'daybreak_blue' });
  await patchScanIfPresent(tx, 9n, { codexAccessProgram: null }, { assertAvailable: async () => {} });
  assert.deepEqual(calls.at(-1).configuration, { post_script_ids: ['3'] });
  await assert.rejects(
    patchScanIfPresent(tx, 9n, { codexAccessProgram: 'daybreak_red' }, { assertAvailable: async () => {} }),
    rejectsWith('codex_access_program')
  );
});

test('PATCH refuses a model change that the stored program does not support', async () => {
  const { tx } = patchFixture({ configuration: { codex_access_program: 'daybreak_blue' } });
  await assert.rejects(
    patchScanIfPresent(
      tx,
      9n,
      { model: 'gpt-6.2-astra', modelProvider: 'codex', harness: 'codex', thinkingEffort: 'high' },
      { assertAvailable: async () => {} }
    ),
    rejectsWith('codex_access_program')
  );
});

test('supplemental post-script runs need the scan program listed for their own Codex model', async () => {
  const scan = { configuration: { codex_access_program: 'daybreak_blue' } };
  await assertScanCodexAccessProgramForSelection(scan, sol, { getCatalog });
  await assert.rejects(
    assertScanCodexAccessProgramForSelection(scan, astra, { getCatalog }),
    rejectsWith('codex_access_program')
  );
  await assert.rejects(
    assertScanCodexAccessProgramForSelection(scan, sol, { getCatalog: async () => null }),
    rejectsWith('codex_access_program')
  );
  const unread = async () => assert.fail('the catalog is only read for a Codex run of a scan with a program');
  await assertScanCodexAccessProgramForSelection(scan, claude, { getCatalog: unread });
  await assertScanCodexAccessProgramForSelection({ configuration: {} }, astra, { getCatalog: unread });
});

test('a supplemental post-script run is refused when its Codex model lacks the scan program', async () => {
  const created = [];
  const tx = {
    $queryRaw: async () => [],
    modelCatalog: { findUnique: async ({ where }) => getCatalog(where.provider) },
    scan: {
      findUnique: async () => ({
        id: 9n,
        status: 'completed',
        model: 'gpt-6-sol',
        modelProvider: 'codex',
        harness: 'codex',
        thinkingEffort: 'high',
        configuration: { codex_access_program: 'daybreak_blue' },
      }),
    },
    postScript: {
      findUnique: async () => ({ id: 4n, name: 'Report', content: 'Inspect {{repo_full}}', outputFormat: '{}' }),
    },
    vulnerability: { findMany: async () => [{ id: 31n }] },
    supplementalPostScriptRun: {
      create: async ({ data }) => {
        created.push(data);
        return { id: 71n, ...data };
      },
    },
    supplementalPostScriptTarget: { createMany: async () => {}, findMany: async () => [] },
  };
  const request = { postScriptId: '4', vulnerabilityIds: ['31'] };

  await assert.rejects(
    createSupplementalPostScriptRun(
      tx,
      9n,
      { ...request, model: 'gpt-6.2-astra', model_provider: 'codex', harness: 'codex' },
      { assertAvailable: async () => {} }
    ),
    rejectsWith('codex_access_program')
  );
  assert.equal(created.length, 0);

  const result = await createSupplementalPostScriptRun(tx, 9n, request, { assertAvailable: async () => {} });
  assert.equal(result.kind, 'created');
  assert.equal(created.length, 1);
});
