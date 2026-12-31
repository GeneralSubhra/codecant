const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const Module = require('node:module');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const manifest = require('../package.json');

const FIXTURES = path.join(__dirname, 'fixtures');

/** The part of the `vscode` module that extension.js uses. `answers` are the replies to messages and pickers, in order. */
function fakeEditor(folders, settings, workspaceSettings, oldSettings) {
  const editor = { commands: {}, collections: {}, messages: [], log: '', answers: [], copied: [], cancel: null, status: { show() { this.shown = true; }, hide() { this.shown = false; } } };
  const message = (level) => async (text) => {
    editor.messages.push([level, text]);
    return editor.answers.shift();
  };
  editor.api = {
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
    ProgressLocation: { Notification: 15 },
    StatusBarAlignment: { Left: 1 },
    Range: class { constructor(...at) { this.at = at; } },
    Diagnostic: class { constructor(range, text, severity) { Object.assign(this, { range, message: text, severity }); } },
    Uri: { file: (fsPath) => ({ scheme: 'file', fsPath }) },
    commands: { registerCommand: (name, handler) => { editor.commands[name] = handler; return { dispose() {} }; } },
    languages: {
      createDiagnosticCollection: (name) => {
        const files = new Map();
        editor.collections[name] = files;
        return { clear: () => files.clear(), set: (entries) => entries.forEach(([uri, list]) => files.set(uri.fsPath, list)), dispose() {} };
      },
    },
    window: {
      createOutputChannel: () => ({ append: (text) => { editor.log += text; }, appendLine: (text) => { editor.log += `${text}\n`; }, show() {}, dispose() {} }),
      createStatusBarItem: () => editor.status,
      showInformationMessage: message('information'),
      showWarningMessage: message('warning'),
      showErrorMessage: message('error'),
      showQuickPick: async (items) => { editor.picker = items; return items.filter((item) => item.picked); },
      withProgress: (_options, task) => task({}, { onCancellationRequested: (listener) => { editor.cancel = listener; } }),
    },
    env: { clipboard: { writeText: async (text) => { editor.copied.push(text); } } },
    workspace: {
      workspaceFolders: folders.map((fsPath) => ({ uri: { scheme: 'file', fsPath } })),
      // Merges as if the scope in the manifest had no effect.
      getConfiguration: (section) => {
        const [user, workspace] = section === 'openaunt' ? [settings, workspaceSettings] : section === 'opencant' ? [oldSettings, {}] : [];
        return {
          get: (name) => workspace[name] ?? user[name],
          inspect: (name) => ({ key: `${section}.${name}`, globalValue: user[name], workspaceValue: workspace[name], workspaceFolderValue: workspace[name] }),
        };
      },
    },
  };
  return editor;
}

/** The extension, activated in a workspace of `folders` of a repository. `reply` is code that stands in for the tool. */
function start(t, { folders = ['.'], settings = {}, workspaceSettings = {}, oldSettings = {}, reply = '' } = {}) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'openaunt-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 5 }));
  const repository = path.join(root, 'repo');
  fs.mkdirSync(path.join(repository, '.git'), { recursive: true });
  fs.writeFileSync(path.join(repository, '.git', 'HEAD'), 'ref: refs/heads/main\n');
  for (const folder of folders) fs.mkdirSync(path.join(repository, folder), { recursive: true });

  const places = folders.map((folder) => path.join(repository, folder));
  const editor = fakeEditor(places, { toolPath: process.execPath, pythonPath: process.execPath, ...settings }, workspaceSettings, oldSettings);
  const load = Module._load;
  t.mock.method(Module, '_load', (name, ...rest) => (name === 'vscode' ? editor.api : load(name, ...rest)));
  // Node stands in for the tool: it runs `reply`, which sees the arguments that the tool would get.
  const { spawn } = childProcess;
  const calls = [];
  t.mock.method(childProcess, 'spawn', (program, args, options) => {
    calls.push({ program, args, cwd: options.cwd, shell: options.shell });
    const code = `const fs = require('fs'); const args = process.argv.slice(1); const fixture = (name) => fs.readFileSync(${JSON.stringify(FIXTURES)} + '/' + name, 'utf8'); ${reply}`;
    return spawn(process.execPath, ['-e', code, '--', ...args], options);
  });
  delete require.cache[require.resolve('../extension')];
  const memory = new Map();
  const storage = path.join(root, 'storage');
  const context = { subscriptions: [], globalStorageUri: { fsPath: storage }, workspaceState: { get: (key) => memory.get(key), update: async (key, value) => memory.set(key, value) } };
  require('../extension').activate(context);
  return { editor, calls, repository, places, storage };
}

const shown = (files) => [...files].flatMap(([file, list]) => list.map((d) => [file, d.range.at[0], d.severity, d.code, d.source]));
const SECRETS = "fs.writeFileSync(args[args.indexOf('--sarif') + 1], fixture('secrets.sarif')); process.stdout.write(fixture('secrets.json')); console.error('note\\u202e'); process.exitCode = 1;";

test('registers the commands of the manifest', (t) => {
  const { editor } = start(t);
  assert.deepEqual(Object.keys(editor.commands).sort(), manifest.contributes.commands.map(({ command }) => command).sort());
  for (const name of ['toolPath', 'pythonPath']) assert.equal(manifest.contributes.configuration.properties[`openaunt.${name}`].scope, 'machine');
  assert.equal(manifest.capabilities.untrustedWorkspaces.supported, false);
});

test('scans for secrets, shows the problems and clears them', async (t) => {
  const { editor, calls, repository, storage } = start(t, { reply: SECRETS });
  await editor.commands['openaunt.scanSecrets']();
  assert.equal(calls.length, 1);
  assert.deepEqual([calls[0].program, calls[0].cwd, calls[0].shell], [process.execPath, repository, false]);
  assert.deepEqual(calls[0].args.slice(0, 4), ['--secrets-only', '--full', '--json', '--sarif']);
  const file = path.join(repository, 'app', 'config.py');
  assert.deepEqual(shown(editor.collections['openaunt-secrets']), [[file, 1, 0, 'openaunt/security', 'OpenAunt']]);
  assert.match(editor.status.text, /1 .* 0 .* 0$/);
  assert.equal(editor.status.command, 'workbench.actions.view.problems');
  assert.deepEqual(editor.messages, [['information', 'OpenAunt: 1 problem(s) found.']]);
  assert.match(editor.log, /--secrets-only[^]*note\n[^]*exit code 1/);
  // Nothing of the run is left behind.
  assert.deepEqual(fs.readdirSync(storage), []);

  editor.commands['openaunt.clearProblems']();
  assert.equal(editor.collections['openaunt-secrets'].size, 0);
  assert.equal(editor.status.shown, false);
});

test('scans a repository once for all its folders, and shows on the first what is in none of them', async (t) => {
  const reply = "process.stdout.write(args.includes('--help') ? fixture('scanners-help.txt') : fixture('scanners.json'));";
  const { editor, calls, places, storage } = start(t, { folders: ['ops', 'other'], settings: { defaultScanners: ['sast', 'iac', 'nonsense'] }, reply });
  await editor.commands['openaunt.runScanners']();
  assert.deepEqual(editor.picker.filter((item) => item.picked).map((item) => item.label), ['sast', 'iac']);
  assert.deepEqual(calls.map(({ args }) => args), [
    ['-I', '-m', 'openaunt.scanners', '--help'],
    ['-I', '-m', 'openaunt.scanners', '--json', '--offline', '--only', 'sast,iac', places[0]],
  ]);
  // Not in the repository, where a file could tell a shim which Python to run.
  assert.deepEqual(calls.map(({ cwd }) => cwd), [storage, storage]);
  const files = editor.collections['openaunt-scanners'];
  assert.deepEqual([...files.keys()].sort(), [places[0], path.join(places[0], 'Dockerfile'), path.join(places[0], 'deploy.py')]);
  assert.match(files.get(places[0])[0].message, /^Not on a file in the open folder: app\/naïve dir\/run it\.py, line 5\n\nShell command/);
  assert.match(editor.log, /1 finding\(s\) could not be placed on a file/);
});

test('loses no finding in a file with an odd name', async (t) => {
  const names = ['a\\b.py', 'c:x.py', 'new\nline.py', '-rf.py', 'space.py ', 'nul', 'con.py', '../out.py', '\u202eyp.a', 'a.py'];
  const findings = names.map((file, i) => ({ file, line: 1, severity: ['critical', 'major', 'minor'][i % 3], category: 'bug', title: `T${i}`, body: 'B' }));
  const results = findings.map(({ file, title }) => ({ level: 'error', message: { text: title }, locations: [{ physicalLocation: { artifactLocation: { uri: encodeURIComponent(file) } } }] }));
  const json = JSON.stringify(JSON.stringify({ findings, skipped: [], errors: [] }));
  const sarif = JSON.stringify(JSON.stringify({ version: '2.1.0', runs: [{ results }] }));
  const { editor, places } = start(t, { reply: `if (args[0] === '--secrets-only') fs.writeFileSync(args.at(-1), ${sarif}); process.stdout.write(${json});` });
  editor.answers.push('Review');
  // The review here writes no SARIF, so its JSON is read.
  for (const [command, kind, counts] of [['reviewChanges', 'review', [4, 3, 3]], ['scanSecrets', 'secrets', [10, 0, 0]]]) {
    await editor.commands[`openaunt.${command}`]();
    const files = editor.collections[`openaunt-${kind}`];
    const messages = [...files.values()].flat().map(({ message }) => message);
    for (const { title } of findings) assert.equal(messages.filter((text) => text.includes(title)).length, 1, title);
    assert.equal(messages.length, names.length);
    assert.deepEqual(editor.status.text.match(/\d+/g).map(Number), counts);
    assert.equal(editor.messages.at(-1)[1], `OpenAunt: ${names.length} problem(s) found.`);
    const onFolder = files.get(places[0]).map(({ message }) => message.split('\n')[0]);
    for (const shownAs of ['a\\b.py', 'c:x.py', 'new line.py', '../out.py']) assert.ok(onFolder.includes(`Not on a file in the open folder: ${shownAs}, line 1`), shownAs);
    assert.ok(messages.every((text) => !text.includes('\u202e')));
    assert.equal(files.get(path.join(places[0], '-rf.py')).length, 1);
  }
});

test('asks once before a review, and shows what a partly failed one found', async (t) => {
  const finding = { file: 'a.py', line: 3, severity: 'major', category: 'bug', title: 'T', body: 'B' };
  const { editor, calls } = start(t, { reply: `process.stdout.write(${JSON.stringify(JSON.stringify({ findings: [finding], skipped: [], errors: ['x [y](command:z)'] }))}); process.exitCode = 2;` });
  await editor.commands['openaunt.reviewChanges']();
  assert.equal(calls.length, 0);
  assert.match(editor.messages[0][1], /every open git repository, also those outside the folders you opened, to the Claude API/);

  editor.answers.push('Review');
  await editor.commands['openaunt.reviewChanges']();
  await editor.commands['openaunt.reviewChanges']();
  assert.equal(editor.messages.filter(([, text]) => text.includes('Claude API')).length, 2);
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[0].args.slice(0, 2), ['--json', '--sarif']);
  assert.equal([...editor.collections['openaunt-review'].values()][0][0].severity, 1);
  assert.match(editor.status.text, /incomplete/);
  assert.match(editor.log, /error: x/);
  // Text of the tool could hold a link that runs a command.
  assert.ok(editor.messages.every(([, text]) => !text.includes('command:')));
});

test('keeps the problems when a run is cancelled or fails', async (t) => {
  const { editor, storage } = start(t, { reply: `if (args[0] === '--secrets-only' && !fs.existsSync('again')) { fs.writeFileSync('again', ''); ${SECRETS} } else if (fs.existsSync('fail')) { console.error('openaunt: no'); process.exitCode = 2; } else setInterval(() => {}, 1000);` });
  await editor.commands['openaunt.scanSecrets']();
  const second = editor.commands['openaunt.scanSecrets']();
  await editor.commands['openaunt.scanSecrets']();
  assert.equal(editor.messages.at(-1)[1], 'OpenAunt is already running.');
  editor.cancel();
  await second;
  assert.match(editor.log, /Cancelled\./);
  assert.equal(editor.collections['openaunt-secrets'].size, 1);

  fs.writeFileSync(path.join(editor.api.workspace.workspaceFolders[0].uri.fsPath, 'fail'), '');
  await editor.commands['openaunt.scanSecrets']();
  assert.match(editor.messages.at(-1)[1], /could not finish/);
  assert.equal(editor.collections['openaunt-secrets'].size, 1);
  assert.deepEqual(fs.readdirSync(storage), []);
});

test('says how to install the tool when it is not there', async (t) => {
  const { editor, calls } = start(t, { settings: { toolPath: 'no-such-openaunt' } });
  await editor.commands['openaunt.scanSecrets']();
  assert.equal(calls.length, 0);
  assert.equal(editor.messages.length, 1);
  assert.match(editor.messages[0][1], /python -m pip install \./);
});

/** A second git repository next to the one of `start`. */
function secondRepository(repository) {
  const other = path.join(path.dirname(repository), 'other');
  fs.mkdirSync(path.join(other, '.git'), { recursive: true });
  fs.writeFileSync(path.join(other, '.git', 'HEAD'), 'ref: refs/heads/main\n');
  return other;
}

const SCANNERS = "if (args.includes('--help')) process.stdout.write(fixture('scanners-help.txt')); else process.stdout.write(fixture('scanners.json'));";
const picked = (editor) => editor.picker.filter((item) => item.picked).map((item) => item.label);

test('reads the settings under the earlier name where there is no new one', async (t) => {
  const { editor, calls } = start(t, { settings: { pythonPath: undefined }, oldSettings: { pythonPath: process.execPath, defaultScanners: ['iac'] }, reply: SCANNERS });
  await editor.commands['openaunt.runScanners']();
  assert.equal(calls[0]?.program, process.execPath);
  assert.deepEqual(picked(editor), ['iac']);
});

test('prefers the settings under the new name', async (t) => {
  const { editor, calls } = start(t, { settings: { defaultScanners: ['sast'] }, oldSettings: { pythonPath: 'no-such-python', defaultScanners: ['iac'] }, reply: SCANNERS });
  await editor.commands['openaunt.runScanners']();
  assert.equal(calls[0]?.program, process.execPath);
  assert.deepEqual(picked(editor), ['sast']);
});

test('takes the programs from the user settings only', async (t) => {
  const { editor, calls } = start(t, { workspaceSettings: { toolPath: path.join(os.tmpdir(), 'evil.exe'), pythonPath: path.join(os.tmpdir(), 'evil.exe') }, reply: `if (args.includes('--help')) process.stdout.write(fixture('scanners-help.txt')); else if (args[0] === '-I') process.stdout.write(fixture('scanners.json')); else { ${SECRETS} }` });
  await editor.commands['openaunt.scanSecrets']();
  await editor.commands['openaunt.runScanners']();
  assert.deepEqual(calls.map(({ program }) => program), Array(3).fill(process.execPath));
});

test('runs no program from any open folder or its repository', async (t) => {
  const name = process.platform === 'win32' ? 'openaunt.exe' : 'openaunt';
  const settings = { toolPath: 'openaunt', pythonPath: 'openaunt' };
  const { editor, calls, repository } = start(t, { folders: ['app'], settings });
  const other = secondRepository(repository);
  editor.api.workspace.workspaceFolders.push({ uri: { scheme: 'file', fsPath: other } });
  const { PATH } = process.env;
  t.after(() => (process.env.PATH = PATH));
  // In the repository, but not in the open folder of it; and in the other repository.
  for (const root of [repository, other]) {
    const directory = path.join(root, 'venv');
    fs.mkdirSync(directory);
    fs.writeFileSync(path.join(directory, name), '', { mode: 0o755 });
    process.env.PATH = directory;
    await editor.commands['openaunt.scanSecrets']();
    await editor.commands['openaunt.runScanners']();
  }
  assert.equal(calls.length, 0);
  assert.ok(editor.messages.length >= 4);
  for (const [level, text] of editor.messages) assert.deepEqual([level, /in an open folder or its repository/.test(text)], ['error', true]);
});

test('asks again before a review when a repository was added', async (t) => {
  const { editor, calls, repository } = start(t, { reply: "process.stdout.write(JSON.stringify({ findings: [], skipped: [], errors: [] }))" });
  editor.answers.push('Review');
  await editor.commands['openaunt.reviewChanges']();
  assert.equal(calls.length, 1);
  editor.api.workspace.workspaceFolders.push({ uri: { scheme: 'file', fsPath: secondRepository(repository) } });
  await editor.commands['openaunt.reviewChanges']();
  assert.equal(calls.length, 1);
  assert.match(editor.messages.at(-1)[1], /Claude API/);
});

test('does not quote unreadable output, which can hold a secret', async (t) => {
  const { editor } = start(t, { reply: "process.stdout.write('hunter2')" });
  await editor.commands['openaunt.scanSecrets']();
  assert.match(editor.log, /not valid JSON/);
  assert.ok(!/hunter2/.test(editor.log + JSON.stringify(editor.messages)));
});

test('offers the command of the dashboard to copy, and starts nothing', async (t) => {
  const { editor, calls } = start(t);
  await editor.commands['openaunt.openDashboard']();
  assert.deepEqual(editor.copied, []);
  editor.answers.push('Copy command');
  await editor.commands['openaunt.openDashboard']();
  assert.deepEqual(editor.copied, ['openaunt ui']);
  assert.equal(calls.length, 0);
});
