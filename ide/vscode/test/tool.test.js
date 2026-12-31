const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const tool = require('../tool');

const windows = process.platform === 'win32';

function tempDir(t) {
  const directory = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'openaunt-')));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true, maxRetries: 5 }));
  return directory;
}

const runNode = (code, args = [], more = {}) => tool.runTool(process.execPath, ['-e', code, '--', ...args], { cwd: os.tmpdir(), timeoutMs: 60_000, untrusted: [], ...more });

test('builds the arguments of each command', () => {
  assert.deepEqual(tool.secretsArgs('/s/r.sarif'), ['--secrets-only', '--full', '--json', '--sarif', '/s/r.sarif']);
  assert.deepEqual(tool.reviewArgs('/s/r.sarif'), ['--json', '--sarif', '/s/r.sarif']);
  assert.deepEqual(tool.scannerListArgs(), ['-I', '-m', 'openaunt.scanners', '--help']);
  assert.deepEqual(tool.scannerArgs(['sast', 'iac'], '/w/a b;c'), ['-I', '-m', 'openaunt.scanners', '--json', '--offline', '--only', 'sast,iac', '/w/a b;c']);
});

test('reads the list of scanners from the help of the tool', () => {
  const help = fs.readFileSync(path.join(__dirname, 'fixtures', 'scanners-help.txt'), 'utf8');
  assert.deepEqual(tool.parseScannerNames(help), {
    all: ['complexity', 'dependencies', 'sast', 'iac', 'crypto', 'docstrings', 'deadcode', 'duplicates', 'antipattern'],
    defaults: ['complexity', 'dependencies', 'sast', 'iac'],
  });
  assert.equal(tool.parseScannerNames('usage: something else'), null);
});

test('starts a program at a path with spaces and odd characters, and nothing is interpreted by a shell', async (t) => {
  const directory = path.join(tempDir(t), "a b & c; $(x) %PATH% 'q'");
  fs.mkdirSync(directory);
  const program = path.join(directory, windows ? 'my tool.exe' : 'my tool');
  try {
    fs.linkSync(process.execPath, program);
  } catch {
    fs.copyFileSync(process.execPath, program);
  }
  const marker = path.join(directory, 'made');
  const odd = [`"; echo x > "${marker}"`, '$(id)', '`id`', '%PATH%', '& calc', '| more', '> out', 'a b', '*', '^', 'ü\u202e', '"', '\\', 'end\\', ''];
  assert.equal(tool.findProgram(program, []), program);
  const { code, stdout } = await tool.runTool(program, ['-e', 'process.stdout.write(JSON.stringify(process.argv.slice(1)))', '--', ...odd], { cwd: directory, timeoutMs: 60_000, untrusted: [] });
  assert.equal(code, 0);
  assert.deepEqual(JSON.parse(stdout), odd);
  assert.deepEqual(fs.readdirSync(directory), [path.basename(program)]);
});

/** An empty program at `parts` in `root`, with the extension that this platform needs. */
function makeProgram(root, ...parts) {
  const file = path.join(root, ...parts) + (windows ? '.exe' : '');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, '', { mode: 0o755 });
  return file;
}

test('finds a program on PATH, but not in an open folder or by a relative path', (t) => {
  const root = tempDir(t);
  const [a, b] = ['a', 'b'].map((name) => path.join(root, name));
  makeProgram(a, 'openaunt');
  makeProgram(a, 'bin', 'openaunt');
  makeProgram(b, 'venv', 'openaunt');
  const good = makeProgram(root, 'good', 'openaunt');
  const search = (folders, ...entries) => tool.findProgram('openaunt', folders, entries.join(path.delimiter));
  assert.equal(search([a, b], '', '.', 'bin', a, path.join(a, 'bin'), path.join(b, 'venv'), path.join(root, 'none'), path.dirname(good)), good);
  assert.equal(search([a], path.dirname(good), path.join(a, 'bin')), good);
  // Either folder, whichever is scanned.
  for (const entry of [a, path.join(a, 'bin'), path.join(b, 'venv')]) assert.throws(() => search([a, b], entry), { kind: 'untrusted' });
  // Not in the working directory either, which has a program of this name here.
  const before = process.cwd();
  process.chdir(a);
  try {
    assert.throws(() => search([], '', '.', 'bin'), { kind: 'missing' });
    assert.throws(() => search([]), { kind: 'missing' });
  } finally {
    process.chdir(before);
  }
  // A folder whose name only starts like that of an open one is another folder.
  const sibling = makeProgram(root, 'a-tools', 'openaunt');
  assert.equal(search([a], path.dirname(sibling)), sibling);
  for (const name of ['./openaunt', '..\\openaunt', 'bin/openaunt']) assert.throws(() => tool.findProgram(name, [], a), { kind: 'name' });
});

test('takes an absolute path as it is, unless it is in an open folder', (t) => {
  const root = tempDir(t);
  const open = path.join(root, 'Repo');
  const good = makeProgram(root, 'good', 'openaunt');
  const bad = makeProgram(open, 'openaunt');
  assert.equal(tool.findProgram(good, [open], ''), good);
  assert.throws(() => tool.findProgram(bad, [open], ''), { kind: 'untrusted' });
  assert.throws(() => tool.findProgram(path.join(root, 'none', 'openaunt.exe'), [open], ''), { kind: 'missing' });
});

test('is not misled by a link into an open folder', (t) => {
  const root = tempDir(t);
  const open = path.join(root, 'repo');
  const program = makeProgram(open, 'bin', 'openaunt');
  const link = path.join(root, 'link');
  // A junction needs no rights on Windows.
  fs.symlinkSync(path.dirname(program), link, 'junction');
  assert.throws(() => tool.findProgram('openaunt', [open], link), { kind: 'untrusted' });
  assert.throws(() => tool.findProgram(path.join(link, path.basename(program)), [open], ''), { kind: 'untrusted' });
  // The other way round: the folder was opened through a link.
  const opened = path.join(root, 'opened');
  fs.symlinkSync(open, opened, 'junction');
  assert.throws(() => tool.findProgram(program, [opened], ''), { kind: 'untrusted' });
});

test('is not misled by a link to a program in an open folder', (t) => {
  const root = tempDir(t);
  const open = path.join(root, 'repo');
  const program = makeProgram(open, 'openaunt');
  const link = path.join(root, 'good', path.basename(program));
  fs.mkdirSync(path.dirname(link));
  try {
    fs.symlinkSync(program, link);
  } catch (err) {
    return t.skip(`no right to make a symbolic link (${err.code})`);
  }
  assert.throws(() => tool.findProgram('openaunt', [open], path.dirname(link)), { kind: 'untrusted' });
  assert.throws(() => tool.findProgram(link, [open], ''), { kind: 'untrusted' });
});

test('on Windows ignores letter case, honours PATHEXT and takes no script', { skip: !windows }, (t) => {
  const root = tempDir(t);
  const open = path.join(root, 'Repo');
  const inside = makeProgram(open, 'openaunt');
  assert.throws(() => tool.findProgram(inside.toUpperCase(), [open.toLowerCase()], ''), { kind: 'untrusted' });
  assert.throws(() => tool.findProgram('openaunt', [open.toLowerCase()], open.toUpperCase()), { kind: 'untrusted' });

  const directory = path.join(root, 'good');
  fs.mkdirSync(directory);
  for (const extension of ['exe', 'com', 'cmd', 'bat']) fs.writeFileSync(path.join(directory, `tool.${extension}`), '');
  const search = (name, pathExt) => path.basename(tool.findProgram(name, [], directory, pathExt)).toLowerCase();
  assert.equal(search('tool', '.CMD;.COM;.EXE'), 'tool.com');
  assert.equal(search('tool', '.EXE;.COM'), 'tool.exe');
  assert.equal(search('tool.exe', '.COM'), 'tool.exe');
  assert.throws(() => search('tool', '.CMD;.BAT'), { kind: 'missing' });
  // They would go through a shell.
  assert.throws(() => search('tool.cmd', '.CMD'), { kind: 'missing' });
  assert.throws(() => tool.findProgram(path.join(directory, 'tool.cmd'), [], ''), { kind: 'name' });
  // Depends on the current drive.
  assert.throws(() => tool.findProgram('\\tool.exe', [], ''), { kind: 'name' });
});

test('gives the tool an environment that cannot make Python or a program load from the repository', (t) => {
  const root = tempDir(t);
  const open = path.join(root, 'repo');
  const good = path.join(root, 'good');
  for (const folder of [open, good]) fs.mkdirSync(folder);
  const source = {
    PYTHONPATH: '.', PYTHONHOME: 'x', PYTHONSTARTUP: 'x', PYTHONSAFEPATH: '', PIP_CONFIG_FILE: 'x', VIRTUAL_ENV: open, GIT_DIR: 'x', GIT_CONFIG_COUNT: '1', GIT_EXEC_PATH: '.', GITHUB_TOKEN: 'x', LD_PRELOAD: 'x', KEPT: 'x', PIPX_HOME: 'x',
    PATH: ['', '.', 'bin', open, path.join(open, 'bin'), good].join(path.delimiter),
  };
  assert.deepEqual(tool.childEnvironment([open], source), { GITHUB_TOKEN: 'x', LD_PRELOAD: 'x', KEPT: 'x', PIPX_HOME: 'x', PATH: good, PYTHONSAFEPATH: '1', PYTHONNOUSERSITE: '1', NO_COLOR: '1' });
  if (!windows) return;
  assert.deepEqual(tool.childEnvironment([open], { PythonPath: '.', pythonhome: 'x', Pip_Index_Url: 'x', Git_Dir: 'x', Path: `.;${good}` }), { Path: good, PYTHONSAFEPATH: '1', PYTHONNOUSERSITE: '1', NO_COLOR: '1' });
});

test('starts the tool with that environment', async (t) => {
  const { PYTHONPATH } = process.env;
  process.env.PYTHONPATH = '.';
  t.after(() => (PYTHONPATH === undefined ? delete process.env.PYTHONPATH : (process.env.PYTHONPATH = PYTHONPATH)));
  const { stdout } = await runNode("process.stdout.write(JSON.stringify(Object.entries(process.env).filter(([name]) => /^python/i.test(name)).sort()))");
  assert.deepEqual(JSON.parse(stdout), [['PYTHONNOUSERSITE', '1'], ['PYTHONSAFEPATH', '1']]);
});

test('gives the exit code and stderr of the tool', async () => {
  const seen = [];
  const result = await runNode('console.log("out"); console.error("err"); process.exitCode = 1', [], { onStderr: (chunk) => seen.push(chunk) });
  assert.deepEqual(result, { code: 1, stdout: 'out\n', stderr: 'err\n' });
  assert.equal(seen.join(''), 'err\n');
});

test('ends the program and what it started on cancellation, after the timeout and with too much output', async () => {
  // It starts a program, says both process ids and then never ends. On POSIX the second one stays in the group of the first.
  const code = (more) => `const child = require('child_process').spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' }); console.error(process.pid + ' ' + child.pid); setInterval(() => {}, 1000); ${more}`;
  const gone = async (pid) => {
    for (let i = 0; i < 100; i++) {
      try {
        process.kill(pid, 0);
      } catch {
        return true;
      }
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    return false;
  };
  const controller = new AbortController();
  for (const [kind, more, options] of [
    ['cancelled', '', { signal: controller.signal }],
    ['timeout', '', { timeoutMs: 3000 }],
    ['size', "setTimeout(() => process.stdout.write('x'.repeat(2000)), 500)", { maxBytes: 1000 }],
  ]) {
    let pids;
    const onStderr = (chunk) => {
      pids = chunk.trim().split(' ').map(Number);
      if (kind === 'cancelled') controller.abort();
    };
    await assert.rejects(runNode(code(more), [], { ...options, onStderr }), { kind });
    assert.equal(pids.length, 2);
    for (const pid of pids) assert.ok(await gone(pid), kind);
  }
  await assert.rejects(runNode('', [], { signal: controller.signal }), { kind: 'cancelled' });
});

test('refuses 50 MB of output, on stdout and in the SARIF file', async (t) => {
  await assert.rejects(runNode('const b = Buffer.alloc(1 << 20, 97); for (let i = 0; i < 50; i++) process.stdout.write(b)'), { kind: 'size' });
  const file = path.join(tempDir(t), 'r.sarif');
  assert.equal(tool.readOutput(file), null);
  fs.writeFileSync(file, '');
  fs.truncateSync(file, 50 * 1024 * 1024);
  assert.throws(() => tool.readOutput(file), { kind: 'size' });
});

test('says when a program is not there, or is not OpenAunt or too old', async (t) => {
  await assert.rejects(tool.runTool(path.join(tempDir(t), 'none.exe'), [], { cwd: os.tmpdir(), timeoutMs: 1000, untrusted: [] }), { kind: 'missing' });
  for (const text of [
    "openaunt: Unknown option '--sarif'. To specify",
    'Unknown option: -P',
    "python: Error while finding module specification for 'openaunt.scanners' (ModuleNotFoundError: No module named 'openaunt')",
    'python: No module named openaunt.scanners',
  ]) assert.ok(tool.isMissing(text), text);
  assert.ok(!tool.isMissing('openaunt: fatal: not a git repository'));
});
