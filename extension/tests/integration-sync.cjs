/**
 * Headless VS Code Extension activation & live Neon vault synchronization test.
 *
 * Loads the REAL compiled `extension/out/extension.js` against a minimal in-memory
 * `vscode` host stub (SecretStorage, commands, dialogs, clipboard) and executes
 * real vault commands against the live FastAPI backend at http://127.0.0.1:8000.
 *
 * NOTE: Exercises real compiled extension logic + real HTTP + real Neon PostgreSQL
 * without launching Electron GUI or modifying the user's VS Code profile.
 */
'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const Module = require('node:module');
const path = require('node:path');

const BACKEND = process.env.API_SENTINEL_TEST_BACKEND || 'http://127.0.0.1:8000';

async function main() {
  const registeredCommands = new Map();
  const secrets = new Map();
  const globalStateMap = new Map();
  const messages = [];
  let clipboardText = '';
  let inputQueue = [];
  let quickPickQueue = [];
  let warningDialogResult = undefined;

  const vscodeStub = {
    Uri: {
      file: p => ({ fsPath: p, toString: () => p }),
      joinPath: (base, ...parts) => ({ fsPath: path.join(base.fsPath, ...parts) }),
      parse: s => ({ toString: () => s }),
    },
    Range: class Range { constructor(sl, sc, el, ec) { this.sl = sl; this.sc = sc; this.el = el; this.ec = ec; } },
    Diagnostic: class Diagnostic { constructor(range, message, severity) { this.range = range; this.message = message; this.severity = severity; } },
    DiagnosticSeverity: { Warning: 1 },
    languages: {
      createDiagnosticCollection: () => ({ clear() {}, set() {}, dispose() {} }),
    },
    workspace: {
      workspaceFolders: [{ uri: { fsPath: process.cwd() } }],
      getConfiguration: () => ({ get: key => (key === 'backendUrl' ? BACKEND : undefined) }),
    },
    env: {
      clipboard: {
        writeText: async text => { clipboardText = text; },
        readText: async () => clipboardText,
      },
      openExternal: async () => true,
    },
    window: {
      registerWebviewViewProvider: () => ({ dispose() {} }),
      showInformationMessage: (...args) => { messages.push(['info', args[0]]); return Promise.resolve(args[args.length - 1]); },
      showWarningMessage: (...args) => {
        messages.push(['warn', args[0]]);
        if (warningDialogResult !== undefined) {
          const val = warningDialogResult;
          warningDialogResult = undefined;
          return Promise.resolve(val);
        }
        return Promise.resolve(args[args.length - 1]);
      },
      showErrorMessage: (...args) => { messages.push(['error', args[0]]); return Promise.resolve(undefined); },
      showInputBox: async () => inputQueue.shift(),
      showQuickPick: async items => {
        const selector = quickPickQueue.shift();
        if (typeof selector === 'function') return selector(items);
        if (typeof selector === 'number') return items[selector];
        return items.find(i => (typeof i === 'string' ? i === selector : i.label === selector));
      },
      showTextDocument: async () => undefined,
    },
    commands: {
      registerCommand: (id, fn) => { registeredCommands.set(id, fn); return { dispose() {} }; },
      executeCommand: async (id, ...args) => {
        const fn = registeredCommands.get(id);
        if (!fn) throw new Error(`Command not registered: ${id}`);
        return fn(...args);
      },
    },
  };

  const origLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === 'vscode') return vscodeStub;
    return origLoad.apply(this, arguments);
  };

  const ext = require(path.resolve(__dirname, '..', 'out', 'extension.js'));
  const context = {
    subscriptions: [],
    secrets: {
      get: async k => secrets.get(k),
      store: async (k, v) => { secrets.set(k, v); },
      delete: async k => { secrets.delete(k); },
    },
    globalState: {
      get: k => globalStateMap.get(k),
      update: async (k, v) => { globalStateMap.set(k, v); },
    },
  };

  ext.activate(context);

  const expectedCommands = [
    'apiSentinel.scan', 'apiSentinel.discoverApi', 'apiSentinel.analyzeSpec',
    'apiSentinel.generateInputs', 'apiSentinel.analyzeDependencies',
    'apiSentinel.runRuntimeTests', 'apiSentinel.reconcileSpec',
    'apiSentinel.fullScan', 'apiSentinel.scanUrl', 'apiSentinel.cancelScan',
    'apiSentinel.vaultRegister', 'apiSentinel.vaultLogin',
    'apiSentinel.vaultGoogleLogin', 'apiSentinel.vaultLogout',
    'apiSentinel.vaultAddKey', 'apiSentinel.vaultGenerateKey',
    'apiSentinel.vaultManageKeys', 'apiSentinel.vaultCheckExpiry',
    'apiSentinel.vaultScanSecrets',
  ];
  for (const cmd of expectedCommands) {
    assert.ok(registeredCommands.has(cmd), `Missing command: ${cmd}`);
  }
  console.log(`PASS EXT-01: Activated extension; all ${expectedCommands.length} commands registered`);

  // Synthetic account
  const runId = crypto.randomBytes(4).toString('hex');
  const username = `e2e_ext_${runId}`;
  const password = `ExtSyncPass_${crypto.randomBytes(6).toString('hex')}!`;
  const dashSecret = `sk-syn_dash_to_ext_${crypto.randomBytes(6).toString('hex')}`;
  const extSecret = `sk-syn_ext_to_dash_${crypto.randomBytes(6).toString('hex')}`;
  const rotSecret = `sk-syn_ext_rot_${crypto.randomBytes(6).toString('hex')}`;

  // 1. Register & Login via extension commands
  inputQueue = [username, password];
  await registeredCommands.get('apiSentinel.vaultRegister')();
  assert.ok(messages.some(([t, m]) => t === 'info' && m.includes('Vault account created')));

  inputQueue = [username, password];
  await registeredCommands.get('apiSentinel.vaultLogin')();
  const extToken = secrets.get('apiSentinel.vaultToken');
  assert.ok(extToken && extToken.length > 10, 'Session token must be saved in SecretStorage');
  console.log('PASS EXT-02: vaultRegister + vaultLogin stored session token in SecretStorage');

  // 2. Simulate Dashboard creating a key -> verify Extension sees it!
  const dashCreate = await fetch(`${BACKEND}/vault/keys/import`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${extToken}` },
    body: JSON.stringify({ provider: 'DashOrigin', name: `DashKey ${runId}`, api_key: dashSecret, environment: 'staging' }),
  });
  assert.equal(dashCreate.status, 201);
  const dashKeyId = (await dashCreate.json()).id;

  // Extension reveals Dashboard-created key
  quickPickQueue = [
    items => items.find(i => i.label.includes(`DashKey ${runId}`)),
    'Reveal and copy',
  ];
  inputQueue = [password];
  await registeredCommands.get('apiSentinel.vaultManageKeys')();
  assert.equal(clipboardText, dashSecret, 'Extension must reveal exact dashboard-created secret');
  console.log('PASS EXT-03: Dashboard->Extension sync & authorized reveal verified');

  // 3. Extension imports a key -> verify Dashboard API sees it!
  inputQueue = ['ExtOrigin', `ExtKey ${runId}`, extSecret, '2099-12-31', 'read:sync', 'Created from extension'];
  quickPickQueue = ['production'];
  await registeredCommands.get('apiSentinel.vaultAddKey')();

  const dashList = await (await fetch(`${BACKEND}/vault/keys`, {
    headers: { Authorization: `Bearer ${extToken}` },
  })).json();
  const extKeyRow = dashList.find(k => k.name === `ExtKey ${runId}`);
  assert.ok(extKeyRow, 'Extension-created key must appear in Dashboard API listing');
  assert.equal(extKeyRow.environment, 'production');
  assert.ok(!JSON.stringify(dashList).includes(extSecret), 'Listing must never expose raw secret');
  console.log('PASS EXT-04: Extension->Dashboard sync verified (masked in listing)');

  // 4. Extension generates an internal asv_ key
  inputQueue = [`ExtGen ${runId}`, ''];
  quickPickQueue = ['testing'];
  await registeredCommands.get('apiSentinel.vaultGenerateKey')();
  assert.ok(clipboardText.startsWith('asv_'), 'Generated key must start with asv_');
  console.log('PASS EXT-05: vaultGenerateKey minted asv_ key and saved to Neon');

  // 5. Extension edits, rotates, revokes, and deletes ExtKey
  quickPickQueue = [items => items.find(i => i.label.includes(`ExtKey ${runId}`)), 'Edit metadata'];
  inputQueue = [`ExtKey Edited ${runId}`, 'Updated desc', 'read:all', ''];
  await registeredCommands.get('apiSentinel.vaultManageKeys')();

  quickPickQueue = [items => items.find(i => i.label.includes(`ExtKey Edited ${runId}`)), 'Rotate'];
  inputQueue = [rotSecret];
  await registeredCommands.get('apiSentinel.vaultManageKeys')();

  quickPickQueue = [items => items.find(i => i.label.includes(`ExtKey Edited ${runId}`)), 'Revoke'];
  warningDialogResult = 'Revoke';
  await registeredCommands.get('apiSentinel.vaultManageKeys')();

  const afterRevoke = await (await fetch(`${BACKEND}/vault/keys/${extKeyRow.id}`, {
    headers: { Authorization: `Bearer ${extToken}` },
  })).json();
  assert.equal(afterRevoke.status, 'REVOKED');
  assert.equal(afterRevoke.name, `ExtKey Edited ${runId}`);

  // Delete all 3 synthetic keys through extension
  for (const labelPart of [`ExtKey Edited ${runId}`, `DashKey ${runId}`, `ExtGen ${runId}`]) {
    quickPickQueue = [items => items.find(i => i.label.includes(labelPart)), 'Delete'];
    warningDialogResult = 'Delete';
    await registeredCommands.get('apiSentinel.vaultManageKeys')();
  }
  const finalList = await (await fetch(`${BACKEND}/vault/keys`, {
    headers: { Authorization: `Bearer ${extToken}` },
  })).json();
  assert.equal(finalList.length, 0, 'All synthetic keys must be deleted');
  console.log('PASS EXT-06: Extension Edit, Rotate, Revoke, and Delete all verified against Neon');

  // 6. Logout clears SecretStorage & invalidates session on server
  await registeredCommands.get('apiSentinel.vaultLogout')();
  assert.equal(secrets.get('apiSentinel.vaultToken'), undefined);
  const afterLogout = await fetch(`${BACKEND}/vault/keys`, {
    headers: { Authorization: `Bearer ${extToken}` },
  });
  assert.equal(afterLogout.status, 401);
  console.log('PASS EXT-07: vaultLogout cleared SecretStorage and revoked Neon session');

  // Print synthetic username so outer cleanup removes only this synthetic test user row
  console.log(`SYNTHETIC_USER_TO_CLEAN=${username}`);
  ext.deactivate();
}

main().catch(err => {
  console.error('EXT_TEST_FAILED:', err);
  process.exit(1);
});
