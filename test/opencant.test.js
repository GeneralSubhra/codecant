import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import Anthropic from '@anthropic-ai/sdk';
import { collectChanges, git, newLines, parseDiff } from '../src/diff.js';
import { anthropicStage, review, reviewChanges, scanRepository, shouldFail } from '../src/review.js';
import { toSarif } from '../src/sarif.js';
import { grep, listFiles, makeTools, readFile, readGuidance } from '../src/tools.js';

/** A repository with one commit, removed when the test ends. */
function tempRepo(t, files) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'opencant-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  git(root, 'init');
  git(root, 'config', 'user.name', 'test');
  git(root, 'config', 'user.email', 'test@example.com');
  write(root, files);
  git(root, 'add', '.');
  git(root, 'commit', '-m', 'init');
  return root;
}

function write(root, files) {
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  }
}

const section = (name, body = '@@ -1 +1 @@\n-a\n+b\n') =>
  `diff --git a/${name} b/${name}\nindex 111..222 100644\n--- a/${name}\n+++ b/${name}\n${body}`;
const paths = (entries) => entries.map((e) => e.path).sort();

test('parseDiff separates reviewable files from skipped ones', () => {
  const { files, skipped } = parseDiff(
    section('src/a.js') +
      'diff --git a/gone.js b/gone.js\ndeleted file mode 100644\nindex 111..000\n--- a/gone.js\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n' +
      'diff --git a/logo.png b/logo.png\nindex 111..222 100644\nBinary files a/logo.png and b/logo.png differ\n' +
      section('package-lock.json'),
  );
  assert.deepEqual(files, [{ path: 'src/a.js', diff: section('src/a.js') }]);
  assert.deepEqual(skipped, [
    { path: 'gone.js', reason: 'deleted' },
    { path: 'logo.png', reason: 'binary' },
    { path: 'package-lock.json', reason: 'generated' },
  ]);
});

test('parseDiff reads a file name with a space', () => {
  // git ends the +++ line with a tab when the name contains a space.
  const { files } = parseDiff('diff --git a/my file.js b/my file.js\n--- a/my file.js\t\n+++ b/my file.js\t\n@@ -1 +1 @@\n-a\n+b\n');
  assert.deepEqual(paths(files), ['my file.js']);
});

test('parseDiff is not fooled by a carriage return in a changed line', () => {
  const diff = section('a.js', '@@ -1 +1 @@\n-a\n+b\rdeleted file mode\rdiff --git a/x b/x\n');
  assert.deepEqual(parseDiff(diff), { files: [{ path: 'a.js', diff }], skipped: [] });
});

test('parseDiff reports a file name it cannot read', () => {
  const { skipped } = parseDiff('diff --git "a/q\\"q" "b/q\\"q"\n--- "a/q\\"q"\n+++ "b/q\\"q"\n@@ -1 +1 @@\n-a\n+b\n');
  assert.equal(skipped[0].reason, 'unsupported file name');
});

test('collectChanges returns unstaged and untracked files, or only staged ones', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n', 'b.js': 'one\n' });
  write(root, { 'a.js': 'two\n', 'b.js': 'two\n', 'new.js': 'new\n' });
  git(root, 'add', 'b.js');
  assert.deepEqual(paths(collectChanges(root).files), ['a.js', 'b.js', 'new.js']);
  assert.deepEqual(paths(collectChanges(root, { staged: true }).files), ['b.js']);
});

test('collectChanges handles diff.mnemonicPrefix, nested repositories and large files', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  git(root, 'config', 'diff.mnemonicPrefix', 'true');
  write(root, { 'a.js': 'two\n', 'nested/f.js': 'x\n', 'big.txt': 'x'.repeat(201 * 1024) });
  git(path.join(root, 'nested'), 'init');
  const { files, skipped } = collectChanges(root);
  assert.deepEqual(paths(files), ['a.js']);
  assert.deepEqual(skipped, [
    { path: 'big.txt', reason: 'diff too large' },
    { path: 'nested/', reason: 'not a regular file' },
  ]);
});

test('collectChanges works before the first commit', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  git(root, 'update-ref', '-d', 'HEAD');
  write(root, { 'new.js': 'new\n' });
  assert.deepEqual(paths(collectChanges(root).files), ['a.js', 'new.js']);
});

test('tools read tracked files and refuse everything else', (t) => {
  const root = tempRepo(t, { '.gitignore': '.env\nsecretsdir/\n', 'a.js': 'first\nneedle\n' });
  write(root, { '.env': 'needle hidden\n', 'secretsdir/key': 'needle hidden\n' });
  assert.match(readFile(root, { path: 'a.js' }), /^1\tfirst\n2\tneedle/);

  const outside = path.join(os.tmpdir(), `${path.basename(root)}-outside`);
  fs.writeFileSync(outside, 'needle hidden\n');
  t.after(() => fs.rmSync(outside));
  assert.throws(() => readFile(root, { path: `../${path.basename(outside)}` }), /outside the repository/);
  assert.throws(() => readFile(root, { path: outside }), /outside the repository/);
  assert.throws(() => readFile(root, { path: '.env' }), /ignored by git/);
  assert.throws(() => readFile(root, { path: '.git/config' }), /ignored by git/);

  assert.equal(grep(root, { pattern: 'needle' }), 'a.js:2:needle');
  assert.equal(grep(root, { pattern: 'hidden' }), 'no matches');
});

test('tools refuse absolute, network and device paths without touching them', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  const touched = [];
  const { native } = fs.realpathSync;
  fs.realpathSync.native = (p, ...rest) => (touched.push(p), native(p, ...rest));
  t.after(() => (fs.realpathSync.native = native));
  for (const p of ['\\\\host.invalid\\share\\x', '//host.invalid/share/x', '\\\\.\\C:\\x', '\\\\?\\C:\\x', 'C:\\x', '/etc/passwd', path.join(root, 'a.js')]) {
    for (const run of [() => readFile(root, { path: p }), () => grep(root, { pattern: 'x', path: p }), () => listFiles(root, { pattern: p })]) {
      assert.throws(run, { message: 'path is outside the repository' }, p);
    }
  }
  // Nor is a relative path that leaves the repository looked up; only the root is.
  assert.throws(() => readFile(root, { path: '../none' }), { message: 'path is outside the repository' });
  assert.deepEqual(touched, [root]);
});

test('tools refuse Windows aliases of ignored paths', { skip: process.platform !== 'win32' }, (t) => {
  const root = tempRepo(t, { '.gitignore': 'secretsdir/\n' });
  write(root, { 'secretsdir/key': 'needle\n' });
  for (const p of ['GIT~1/config', 'SECRET~1/key', '.git::$INDEX_ALLOCATION/config']) {
    // "no such file" instead on a volume with short names turned off.
    assert.throws(() => readFile(root, { path: p }), /ignored by git|no such file/, p);
    assert.equal(grep(root, { pattern: '.', path: p }), 'no matches', p);
    assert.equal(listFiles(root, { pattern: p }), 'no matches', p);
  }
});

const file = (name) => ({ path: name, diff: section(name) });
const SIX = ['1.js', '2.js', '3.js', '4.js', '5.js', '6.js'].map(file);
const finding = (name, severity = 'major', title = 'bug') => ({ file: name, line: 1, severity, category: 'bug', title, body: 'b' });

/** Answers each stage by the schema it asks for, and counts the calls. */
function fakeStage({ generate = () => [], keep = () => true }) {
  const calls = { plan: 0, generate: 0, verify: 0 };
  const stage = async (prompt, schema) => {
    if (schema.properties.hypotheses) {
      calls.plan++;
      return { hypotheses: [] };
    }
    if (schema.properties.findings) {
      calls.generate++;
      return { findings: generate(prompt) };
    }
    calls.verify++;
    const indexes = [...prompt.matchAll(/^(\d+)\. .* \[\w+\] (.*)$/gm)];
    return { verdicts: indexes.map(([, i, title]) => ({ index: Number(i), keep: keep(title), reason: '' })) };
  };
  return { stage, calls };
}

test('review plans only when there is more than one batch', async () => {
  const six = fakeStage({});
  await review(SIX, six.stage);
  assert.deepEqual(six.calls, { plan: 1, generate: 2, verify: 0 });
  const one = fakeStage({});
  await review([file('1.js')], one.stage);
  assert.deepEqual(one.calls, { plan: 0, generate: 1, verify: 0 });
});

test('review drops rejected and out-of-batch findings and sorts by severity', async () => {
  const { stage } = fakeStage({
    generate: () => [
      finding('1.js', 'minor'),
      finding('1.js', 'major', 'rejected'),
      finding('elsewhere.js', 'critical'),
      finding('2.js', 'critical'),
      finding('1.js', 'major'),
    ],
    keep: (title) => title !== 'rejected',
  });
  const { findings, errors } = await review([file('1.js'), file('2.js')], stage);
  assert.deepEqual(findings, [finding('2.js', 'critical'), finding('1.js', 'major'), finding('1.js', 'minor')]);
  assert.deepEqual(errors, []);
});

test('review keeps other batches when one fails', async () => {
  const { stage } = fakeStage({
    generate: (prompt) => {
      if (prompt.includes('6.js')) throw new Error('boom');
      return [finding('1.js')];
    },
  });
  const { findings, errors } = await review(SIX, stage);
  assert.deepEqual(findings, [finding('1.js')]);
  assert.deepEqual(errors, ['review failed for 6.js: boom']);
});

test('review throws authentication errors instead of recording them', async () => {
  for (const err of [new Anthropic.CredentialsError('none'), new Anthropic.AuthenticationError(401, {}, 'bad key', new Headers())]) {
    const stage = async () => {
      throw err;
    };
    await assert.rejects(review(SIX, stage), err);
    await assert.rejects(review([file('1.js')], stage), err);
  }
});

test('shouldFail compares against the threshold', () => {
  const table = { critical: [true, false, false], major: [true, true, false], minor: [true, true, true] };
  for (const [failOn, expected] of Object.entries(table)) {
    assert.deepEqual(['critical', 'major', 'minor'].map((s) => shouldFail([finding('a', s)], failOn)), expected, failOn);
    assert.equal(shouldFail([], failOn), false);
  }
});

const windowsOnly = { skip: process.platform !== 'win32' };
const junction = (link, target) => execFileSync('cmd', ['/c', 'mklink', '/J', link, target], { stdio: 'ignore' });

test('junctions do not expose ignored files, .git or files outside the repository', windowsOnly, (t) => {
  const root = tempRepo(t, { '.gitignore': 'secretsdir/\n', 'a.js': 'needle\n', 'd/key': 'needle public\n' });
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'opencant-outside-'));
  t.after(() => fs.rmSync(outside, { recursive: true, force: true }));
  write(root, { 'secretsdir/key': 'needle hidden\n' });
  write(outside, { 'cred.txt': 'needle outside\n' });
  fs.rmSync(path.join(root, 'd'), { recursive: true });
  junction(path.join(root, 'd'), path.join(root, 'secretsdir'));
  junction(path.join(root, 'jin'), path.join(root, 'secretsdir'));
  junction(path.join(root, 'jout'), outside);
  junction(path.join(root, 'jgit'), path.join(root, '.git'));

  assert.equal(grep(root, { pattern: 'needle' }), 'a.js:1:needle');
  assert.equal(grep(root, { pattern: '.', path: 'jin/key' }), 'no matches');
  assert.equal(grep(root, { pattern: '.', path: 'jgit/config' }), 'no matches');
  assert.equal(listFiles(root, {}), '.gitignore\na.js');
  assert.deepEqual(paths(collectChanges(root).files), []);
});

test('collectChanges lists conflicted files as skipped with --staged', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n', 'z.js': 'one\n' });
  git(root, 'checkout', '-b', 'other');
  write(root, { 'a.js': 'other\n' });
  git(root, 'commit', '-am', 'other');
  git(root, 'checkout', '-');
  write(root, { 'a.js': 'mine\n' });
  git(root, 'commit', '-am', 'mine');
  assert.throws(() => git(root, 'merge', 'other'));
  const { files, skipped } = collectChanges(root, { staged: true });
  assert.deepEqual(files, []);
  assert.deepEqual(skipped, [{ path: 'a.js', reason: 'unmerged' }]);
});

test('collectChanges lists submodule changes as skipped whatever diff.submodule says', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  const sub = path.join(root, 'sub');
  const commit = () => git(sub, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '--allow-empty', '-m', 'x');
  git(root, 'init', 'sub');
  commit();
  git(root, 'add', 'sub');
  git(root, 'commit', '-m', 'sub');
  commit();
  for (const format of ['short', 'log']) {
    git(root, 'config', 'diff.submodule', format);
    const { files, skipped } = collectChanges(root);
    assert.deepEqual({ files, skipped }, { files: [], skipped: [{ path: 'sub', reason: 'submodule' }] }, format);
  }
});

test('collectChanges skips an untracked file it cannot read', { skip: process.getuid?.() === 0 }, (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  write(root, { 'locked.db': 'x\n', 'new.js': 'x\n' });
  const locked = path.join(root, 'locked.db');
  const UV_FS_O_EXLOCK = 0x10000000;
  const fd = process.platform === 'win32' ? fs.openSync(locked, fs.constants.O_RDONLY | UV_FS_O_EXLOCK) : undefined;
  if (fd === undefined) fs.chmodSync(locked, 0);
  let result;
  try {
    result = collectChanges(root);
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
  const { files, skipped } = result;
  assert.deepEqual(paths(files), ['new.js']);
  assert.deepEqual(skipped, [{ path: 'locked.db', reason: 'unreadable' }]);
});

test('collectChanges stops reading untracked files at the file limit', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  write(root, Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`f${i}.js`, 'x\n'])));
  // Only reading it would show that this one is binary.
  write(root, { 'z.bin': '\0' });
  const { files, skipped } = collectChanges(root);
  assert.equal(files.length, 50);
  assert.deepEqual(skipped, [{ path: 'z.bin', reason: 'over the 50-file limit' }]);
});

test('readFile accepts a name that starts with two dots', (t) => {
  const root = tempRepo(t, { '..notes.md': 'hello\n' });
  assert.match(readFile(root, { path: '..notes.md' }), /hello/);
});

test('tool errors do not contain local paths', (t) => {
  const root = tempRepo(t, { 'src/a.js': 'one\n' });
  const real = fs.realpathSync.native(root);
  for (const run of [
    () => readFile(root, { path: 'missing.js' }),
    () => readFile(root, { path: 'src' }),
    () => grep(root, { pattern: 'x', path: '../' }),
    () => grep(root, { pattern: '(' }),
    () => listFiles(root, { pattern: '../' }),
  ]) {
    assert.throws(run, ({ message }) => {
      const text = message.replaceAll('\\', '/');
      return [root, real].every((dir) => !text.includes(dir.replaceAll('\\', '/'))) && !/[A-Za-z]:\/|\/tmp/.test(text);
    });
  }
});

test('review throws an expired login, recognised by name', async () => {
  const err = Object.assign(new Error('expired'), { name: 'WorkloadIdentityError' });
  await assert.rejects(review([file('1.js')], () => Promise.reject(err)), err);
});

/**
 * Run the CLI with a dummy key and `fetch` replaced, so nothing reaches the network.
 * `event` is the pull_request of a GitHub event; `calls` lists the GitHub requests made.
 * With `readPath`, the model first calls read_file on it, and `calls` gets the result.
 * With `showSystem`, `calls` gets the system prompt of each model request.
 * With `showPosts`, `calls` gets the body of each GitHub request that has one, after the request.
 * With `rejectKeyFor`, the batch holding that file gets a 401 and the others answer later.
 */
function runCli(cwd, args, { findings = [], status = 200, event, githubStatus = 200, readPath, rejectKeyFor, showSystem, showPosts } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opencant-cli-'));
  const eventPath = path.join(dir, 'event.json');
  const log = path.join(dir, 'calls');
  fs.writeFileSync(eventPath, JSON.stringify({ pull_request: event }));
  fs.writeFileSync(log, '');
  const answer = { hypotheses: [], findings, verdicts: findings.map((_, index) => ({ index, keep: true, reason: '' })) };
  const stub = `import fs from 'node:fs';
  globalThis.fetch = async (url, init) => {
    if (String(url).startsWith('https://api.github.com')) {
      fs.appendFileSync(${JSON.stringify(log)}, init.method + ' ' + String(url).slice(22) + '\\n');
      if (${showPosts} && init.body) fs.appendFileSync(${JSON.stringify(log)}, init.body + '\\n');
      return Response.json([], { status: init.method === 'GET' ? 200 : ${githubStatus} });
    }
    let status = ${status};
    if (${showSystem}) fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify(JSON.parse(init.body).system) + '\\n');
    const rejected = ${JSON.stringify(rejectKeyFor)};
    if (rejected && !init.body.includes('Here is the whole change')) {
      if (init.body.includes(rejected)) status = 401;
      else await new Promise((done) => setTimeout(done, 300));
    }
    const readPath = ${JSON.stringify(readPath)};
    const last = JSON.parse(init.body).messages.at(-1).content;
    if (readPath && last[0].type === 'tool_result') fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify(last[0].content) + '\\n');
    else if (readPath) {
      return Response.json({ id: 'm', type: 'message', role: 'assistant', model: 'm', stop_reason: 'tool_use', usage: {},
        content: [{ type: 'tool_use', id: 't', name: 'read_file', input: { path: readPath } }] });
    }
    return Response.json({ id: 'm', type: 'message', role: 'assistant', model: 'm', stop_reason: 'end_turn', usage: {},
      content: [{ type: 'text', text: ${JSON.stringify(JSON.stringify(answer))} }] }, { status });
  };`;
  const cli = path.resolve(import.meta.dirname, '../src/cli.js');
  const { status: exit, stdout, stderr } = spawnSync(
    process.execPath,
    ['--import', `data:text/javascript,${encodeURIComponent(stub)}`, cli, ...args],
    {
      cwd,
      encoding: 'utf8',
      env: {
        ...process.env,
        ANTHROPIC_API_KEY: 'dummy',
        GITHUB_API_URL: undefined,
        GITHUB_EVENT_PATH: event && eventPath,
        GITHUB_REPOSITORY: 'o/r',
        GITHUB_TOKEN: 'sekret-token',
      },
    },
  );
  const calls = fs.readFileSync(log, 'utf8').split('\n').filter(Boolean);
  fs.rmSync(dir, { recursive: true });
  return { exit, stdout, stderr, calls };
}

test('the CLI rejects an empty --base and --base with --staged', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  for (const args of [['--base', ''], ['--base='], ['--staged', '--base', 'HEAD']]) {
    const { exit, stdout, stderr } = runCli(root, args);
    assert.equal(exit, 2, args.join(' '));
    assert.equal(stdout, '');
    assert.match(stderr, /^opencant: .*--base.*\n$/);
  }
});

test('the CLI says the review is incomplete when a batch failed', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  write(root, { 'a.js': 'two\n' });
  const { exit, stdout } = runCli(root, [], { status: 403 });
  assert.equal(exit, 2);
  assert.match(stdout, /incomplete: 1 error\(s\).*\n$/);
});

test('the CLI strips control characters from human output only', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  write(root, { 'a.js': 'two\n' });
  const bad = { ...finding('a.js', 'critical', 'x\x1b[2J\ny'), body: 'l1\x1b]0;t\x07\r\nl2\x9b' };
  const human = runCli(root, [], { findings: [bad] });
  assert.equal(human.exit, 1);
  assert.match(human.stdout, /^a\.js:1  CRITICAL  bug  x\[2Jy\n  l1\]0;t\n  l2\n/);
  assert.deepEqual(JSON.parse(runCli(root, ['--json'], { findings: [bad] }).stdout).findings, [bad]);
});

test('collectChanges with committed returns only what the commits changed', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n', 'b.js': 'one\n' });
  git(root, 'branch', 'base');
  write(root, { 'a.js': 'two\n' });
  git(root, 'commit', '-am', 'change');
  write(root, { 'a.js': 'three\n', 'b.js': 'edited\n', 'creds.json': 'secret\n' });
  assert.deepEqual(paths(collectChanges(root, { base: 'base' }).files), ['a.js', 'b.js', 'creds.json']);
  const { files, skipped } = collectChanges(root, { base: 'base', committed: true });
  assert.deepEqual(paths(files), ['a.js']);
  assert.match(files[0].diff, /\+two\n$/);
  assert.deepEqual(skipped, []);
});

/** A pull request branch that changes `names`, one line each, and leaves an untracked file behind. */
function pullRequest(t, names = ['a.js']) {
  const root = tempRepo(t, { 'readme.md': 'x\n' });
  git(root, 'branch', 'base');
  write(root, Object.fromEntries(names.map((name) => [name, 'new\n'])));
  git(root, 'add', '.');
  git(root, 'commit', '-m', 'change');
  write(root, { 'untracked.js': 'x\n' });
  const event = { number: 7, user: { login: 'me' }, head: { sha: git(root, 'rev-parse', 'HEAD').trim(), repo: { full_name: 'o/r' } } };
  return { root, event };
}
const GITHUB_ARGS = ['--base', 'base', '--github'];

/** Everything must be on stdout between a stop-commands line and its resume line. Returns the lines after that. */
function afterStopped({ stdout, stderr }) {
  assert.equal(stderr, '');
  const lines = stdout.trimEnd().split('\n');
  const token = lines[0].match(/^::stop-commands::([0-9a-f-]{36})$/)?.[1];
  assert.ok(token, stdout);
  const end = lines.indexOf(`::${token}::`);
  assert.ok(end > 0, stdout);
  return { token, inside: lines.slice(1, end), after: lines.slice(end + 1) };
}

test('--github reviews the pull request and posts, with runner commands stopped', (t) => {
  const { root, event } = pullRequest(t);
  const evil = { ...finding('a.js', 'critical', '##[add-mask]a'), body: '::error file=a.js::Forged\n::stop-commands::x' };
  const first = runCli(root, GITHUB_ARGS, { event, findings: [evil] });
  assert.equal(first.exit, 1);
  assert.deepEqual(first.calls, [
    'GET /repos/o/r/pulls/7/comments?per_page=100',
    'POST /repos/o/r/pulls/7/reviews',
    'GET /repos/o/r/issues/7/comments?per_page=100',
    'POST /repos/o/r/issues/7/comments',
  ]);
  const { token, inside, after } = afterStopped(first);
  assert.equal(inside[0], 'Reviewing a.js');
  assert.ok(inside.includes('  ::error file=a.js::Forged'));
  assert.deepEqual(after, []);
  assert.notEqual(afterStopped(runCli(root, GITHUB_ARGS, { event })).token, token);
});

test('--github resumes runner commands after a failure, and prints nothing later', (t) => {
  const { root, event } = pullRequest(t);
  const refused = runCli(root, GITHUB_ARGS, { event, findings: [finding('a.js')], githubStatus: 403 });
  assert.equal(refused.exit, 2);
  assert.match(afterStopped(refused).inside.at(-1), /^opencant: GitHub API 403 on POST/);
  assert.deepEqual(afterStopped(refused).after, []);

  // The first batch is still running when the second one's 401 ends the review.
  const six = pullRequest(t, SIX.map((f) => f.path));
  const signedOut = runCli(six.root, GITHUB_ARGS, { event: six.event, findings: [finding('1.js')], rejectKeyFor: 'a/6.js' });
  assert.equal(signedOut.exit, 2);
  assert.match(afterStopped(signedOut).inside.at(-1), /^Not signed in/);
  assert.deepEqual(afterStopped(signedOut).after, []);
});

test('--github skips fork and Dependabot pull requests with a notice', (t) => {
  const { root, event } = pullRequest(t);
  const fork = { ...event, head: { ...event.head, repo: { full_name: 'someone/r' } } };
  for (const [pull, who] of [[fork, /forks/], [{ ...event, user: { login: 'dependabot[bot]' } }, /Dependabot/]]) {
    const result = runCli(root, GITHUB_ARGS, { event: pull });
    assert.equal(result.exit, 0);
    assert.deepEqual(result.calls, []);
    const { inside, after } = afterStopped(result);
    assert.deepEqual(inside, []);
    assert.equal(after.length, 1);
    assert.match(after[0], /^::notice::/);
    assert.match(after[0], who);
  }
});

test('--github refuses a wrong checkout, a missing event and a missing --base', (t) => {
  const { root, event } = pullRequest(t);
  for (const [args, pull, message] of [
    [GITHUB_ARGS, { ...event, head: { ...event.head, sha: '0'.repeat(40) } }, /not the pull request head/],
    [GITHUB_ARGS, undefined, /needs a pull_request event/],
    [['--github'], event, /needs --base/],
  ]) {
    const result = runCli(root, args, { event: pull });
    assert.equal(result.exit, 2);
    assert.deepEqual(result.calls, []);
    assert.match(result.stdout, message);
    assert.deepEqual(afterStopped(result).after, []);
  }
});

test('tools with trackedOnly hide untracked files', async (t) => {
  const root = tempRepo(t, { 'a.js': 'needle\n' });
  write(root, { 'creds.json': 'needle secret\n' });
  const run = (options) => {
    const [read, search, list] = makeTools(root, options).map((tool) => tool.run);
    return { read, search: search({ pattern: 'needle' }), list: list({}), direct: search({ pattern: 'needle', path: 'creds.json' }) };
  };
  const tracked = run({ trackedOnly: true });
  assert.match(tracked.read({ path: 'a.js' }), /needle/);
  assert.throws(() => tracked.read({ path: 'creds.json' }), /not a file/);
  assert.equal(tracked.search, 'a.js:1:needle');
  assert.equal(tracked.direct, 'no matches');
  assert.equal(tracked.list, 'a.js');

  const all = run();
  assert.match(all.read({ path: 'creds.json' }), /secret/);
  assert.equal(all.search, 'a.js:1:needle\ncreds.json:1:needle secret');
  assert.deepEqual(all.list.split('\n').sort(), ['a.js', 'creds.json']);
});

test('only --github hides untracked files from the model', (t) => {
  const { root, event } = pullRequest(t);
  const read = (args) => runCli(root, args, { event, readPath: 'untracked.js' }).calls[0];
  assert.match(read(GITHUB_ARGS), /not a file/);
  assert.match(read(['--base', 'base']), /1\\tx/);
});

test('collectChanges with committed works when a file is named HEAD', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  git(root, 'branch', 'base');
  git(root, 'checkout', '-b', 'change');
  write(root, { 'a.js': 'two\n', HEAD: 'x\n' });
  git(root, 'add', '.');
  git(root, 'commit', '-m', 'change');
  assert.deepEqual(paths(collectChanges(root, { base: 'base', committed: true }).files), ['HEAD', 'a.js']);
});

test('readFile with trackedOnly refuses an untracked file that replaced a tracked directory', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n', 'dir/a.txt': 'one\n' });
  fs.rmSync(path.join(root, 'dir'), { recursive: true });
  write(root, { dir: 'secret\n' });
  assert.throws(() => readFile(root, { path: 'dir' }, true), /not a file/);
  assert.match(readFile(root, { path: 'a.js' }, true), /one/);
});

const RULES = '.opencant/rules.md';
const LEARNINGS = '.opencant/learnings.md';

test('readGuidance reads both files and says nothing about missing ones', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  assert.deepEqual(readGuidance(root), { guidance: {}, skipped: [] });
  write(root, { [RULES]: 'flag eval\n', [LEARNINGS]: 'ids are trusted\n' });
  assert.deepEqual(readGuidance(root), { guidance: { rules: 'flag eval\n', learnings: 'ids are trusted\n' }, skipped: [] });
});

test('readGuidance refuses a gitignored file', (t) => {
  const root = tempRepo(t, { '.gitignore': RULES });
  write(root, { [RULES]: 'hidden\n' });
  const { guidance, skipped } = readGuidance(root);
  assert.deepEqual(guidance, {});
  assert.deepEqual(paths(skipped), [RULES]);
  assert.match(skipped[0].reason, /ignored by git.*, not applied$/);
});

test('readGuidance does not follow a link out of the repository or to an ignored file', (t) => {
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'opencant-outside-'));
  t.after(() => fs.rmSync(outside, { recursive: true, force: true }));
  write(outside, { 'rules.md': 'outside\n' });
  const root = tempRepo(t, { '.gitignore': 'private/\n' });
  write(root, { 'private/rules.md': 'hidden\n' });
  const link = path.join(root, '.opencant');
  for (const target of [outside, path.join(root, 'private')]) {
    // A junction on Windows, which needs no special rights; the type is ignored elsewhere.
    fs.symlinkSync(target, link, 'junction');
    assert.deepEqual(readGuidance(root), { guidance: {}, skipped: [{ path: RULES, reason: 'reached through a link, not applied' }] });
    fs.unlinkSync(link);
  }
});

test('readGuidance does not use a file over 32 KB, in the working tree or in a commit', (t) => {
  const limit = 32 * 1024;
  const root = tempRepo(t, { [RULES]: 'x'.repeat(limit + 1), [LEARNINGS]: 'x'.repeat(limit) });
  for (const options of [undefined, { base: 'HEAD', committed: true }]) {
    const { guidance, skipped } = readGuidance(root, options);
    assert.deepEqual(Object.keys(guidance), ['learnings']);
    assert.equal(guidance.learnings.length, limit);
    assert.deepEqual(skipped, [{ path: RULES, reason: 'over 32 KB, not applied' }]);
  }
});

test('readGuidance does not take the target of a committed symlink as rules', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  const blob = git(root, 'hash-object', '-w', 'a.js').trim();
  git(root, 'update-index', '--add', '--cacheinfo', `120000,${blob},${RULES}`);
  git(root, 'commit', '-m', 'link');
  assert.deepEqual(readGuidance(root, { base: 'HEAD', committed: true }), { guidance: {}, skipped: [{ path: RULES, reason: 'not a regular file, not applied' }] });
});

test('readGuidance does not use a UTF-16 or binary file', (t) => {
  const utf16 = (text) => Buffer.from('\ufeff' + text, 'utf16le');
  // The second has no NUL byte, only the byte order mark, and the third is big-endian.
  for (const bytes of [utf16('flag eval\r\n'), utf16('\u89c4\u5219'), utf16('flag eval').swap16()]) {
    const root = tempRepo(t, { [RULES]: bytes });
    for (const options of [undefined, { base: 'HEAD', committed: true }]) {
      assert.deepEqual(readGuidance(root, options), { guidance: {}, skipped: [{ path: RULES, reason: 'UTF-16 or binary, not applied' }] });
    }
  }
});

test('readGuidance with committed never falls back to the working tree', (t) => {
  const root = tempRepo(t, { [RULES]: 'WORKTREE-RULES\n' });
  for (const base of [undefined, '', 'gone']) assert.throws(() => readGuidance(root, { base, committed: true }), String(base));
});

test('an oversized rules file is reported and the review still runs', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n', [RULES]: 'x'.repeat(33 * 1024) });
  write(root, { 'a.js': 'two\n' });
  const { exit, stdout, stderr } = runCli(root, []);
  assert.equal(exit, 0);
  assert.match(stdout, /0 finding\(s\) in 1 file/);
  assert.match(stderr, /^skipped \.opencant\/rules\.md: over 32 KB, not applied$/m);
});

test('rules and learnings reach the plan, review and verify stages in a delimited block', async (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  const run = async (guidance) => {
    const systems = [];
    const { stage: answer } = fakeStage({ generate: () => [finding('1.js')] });
    const toolRunner = async ({ system, messages, output_config }) => {
      systems.push(system);
      const json = await answer(messages[0].content, output_config.format.schema);
      return { stop_reason: 'end_turn', content: [{ type: 'text', text: JSON.stringify(json) }] };
    };
    const client = { beta: { messages: { toolRunner } } };
    const { errors } = await review(SIX, anthropicStage({ model: 'm', effort: 'low', root, client, guidance }));
    assert.deepEqual(errors, []);
    return systems;
  };
  // The plan, two batches, and one verification: only the first batch holds 1.js.
  const systems = await run({ rules: 'FLAG-EVAL', learnings: 'IDS-ARE-TRUSTED' });
  assert.equal(systems.length, 4);
  for (const system of systems) {
    const block = system.match(/\n<(maintainer-guidance-[0-9a-f-]{36})>\n([^]*)\n<\/\1>$/)?.[2];
    assert.ok(block?.includes('FLAG-EVAL') && block.includes('IDS-ARE-TRUSTED'), system);
  }
  for (const system of await run(undefined)) assert.doesNotMatch(system, /guidance/);
});

/** The system prompts the CLI sends when it reviews HEAD as a pull request, and what it prints. */
function runForSystem(root, args) {
  const event = { number: 7, head: { sha: git(root, 'rev-parse', 'HEAD').trim(), repo: { full_name: 'o/r' } } };
  const { calls, stdout } = runCli(root, args, { event, showSystem: true });
  return { system: calls.filter((c) => c.startsWith('"')).join('\n'), stdout };
}
const commitAll = (root, files) => {
  write(root, files);
  git(root, 'add', '.');
  git(root, 'commit', '-m', 'change');
};

test('--github takes the rules from the tip of the base branch, not from the pull request', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n', [RULES]: 'OLD-RULES\n' });
  git(root, 'checkout', '-b', 'base');
  git(root, 'branch', 'change');
  commitAll(root, { [RULES]: 'BASE-RULES\n' });
  git(root, 'checkout', 'change');
  commitAll(root, { 'a.js': 'two\n', [RULES]: 'HEAD-RULES\n', [LEARNINGS]: 'HEAD-LEARNINGS\n' });
  write(root, { [RULES]: 'WORKTREE-RULES\n' });

  const github = runForSystem(root, GITHUB_ARGS).system;
  assert.match(github, /BASE-RULES/);
  assert.doesNotMatch(github, /OLD-|HEAD-|WORKTREE-/);
  const local = runForSystem(root, ['--base', 'base']).system;
  assert.match(local, /WORKTREE-RULES[^]*HEAD-LEARNINGS/);
  assert.doesNotMatch(local, /BASE-RULES/);
});

test('a tag named like the base branch does not change what the Action reviews', (t) => {
  const action = fs.readFileSync(path.resolve(import.meta.dirname, '../action.yml'), 'utf8');
  const base = action.match(/--base "(.+?)"/)[1].replace('$BASE_REF', 'main');
  const root = tempRepo(t, { 'a.js': 'one\n', [RULES]: 'BASE-RULES\n' });
  git(root, 'update-ref', 'refs/remotes/origin/main', 'HEAD');
  commitAll(root, { [RULES]: 'HEAD-RULES\n' });
  git(root, 'tag', 'origin/main');
  commitAll(root, { 'a.js': 'two\n' });
  const { system, stdout } = runForSystem(root, ['--base', base, '--github']);
  assert.match(system, /BASE-RULES/);
  assert.doesNotMatch(system, /HEAD-RULES/);
  assert.match(stdout, /^Reviewing \.opencant\/rules\.md, a\.js$/m);
});

test('exclude removes matching files before the file limit, in every mode', (t) => {
  const root = tempRepo(t, { 'z.js': 'one\n' });
  git(root, 'branch', 'base');
  const vendored = Array.from({ length: 50 }, (_, i) => `gen/deep/${i}.js`);
  write(root, { 'z.js': 'two\n', ...Object.fromEntries(vendored.map((name) => [name, 'x\n'])) });
  const exclude = ['gen/**'];
  const check = (options) => {
    const { files, skipped } = collectChanges(root, { ...options, exclude });
    assert.deepEqual(paths(files), ['z.js']);
    assert.deepEqual(paths(skipped), [...vendored].sort());
    assert.ok(skipped.every((s) => s.reason === 'excluded'));
  };
  check({});
  git(root, 'add', '.');
  check({});
  check({ staged: true });
  git(root, 'commit', '-m', 'change');
  check({ base: 'base' });
  check({ base: 'base', committed: true });
});

test('exclude patterns are git glob pathspecs from the repository root', (t) => {
  const names = ['a.js', 'lib/a.js', 'lib/sub/a.js', 'lib/b.ts', 'A.JS.txt'];
  const root = tempRepo(t, { 'x.md': 'x\n' });
  write(root, Object.fromEntries(names.map((name) => [name, 'x\n'])));
  const excluded = (...exclude) => paths(collectChanges(root, { exclude }).skipped);
  for (const tracked of [false, true]) {
    if (tracked) git(root, 'add', '.');
    assert.deepEqual(excluded('*.js'), ['a.js']);
    assert.deepEqual(excluded('**/*.js'), ['a.js', 'lib/a.js', 'lib/sub/a.js']);
    assert.deepEqual(excluded('lib/*'), ['lib/a.js', 'lib/b.ts']);
    assert.deepEqual(excluded('lib'), ['lib/a.js', 'lib/b.ts', 'lib/sub/a.js']);
    assert.deepEqual(excluded('lib/sub/', 'a.js'), ['a.js', 'lib/sub/a.js']);
    assert.deepEqual(excluded('none/**'), []);
  }
});

test('a rename out of an excluded directory is still reviewed as a rename', (t) => {
  const root = tempRepo(t, { 'gen/a.js': 'one\ntwo\nthree\nfour\n' });
  git(root, 'mv', 'gen/a.js', 'a.js');
  write(root, { 'a.js': 'one\ntwo\nthree\n4\n' });
  const { files, skipped } = collectChanges(root, { exclude: ['gen'] });
  assert.deepEqual(paths(files), ['a.js']);
  assert.match(files[0].diff, /^rename from gen\/a\.js$/m);
  assert.deepEqual(skipped, []);
});

test('security-only drops other findings whatever the model returns', async () => {
  const security = { ...finding('1.js', 'minor'), category: 'security' };
  const prompts = [];
  const { stage, calls } = fakeStage({
    generate: (prompt) => {
      prompts.push(prompt);
      return ['bug', 'performance', 'quality'].map((category) => ({ ...finding('1.js', 'critical'), category })).concat(security);
    },
  });
  const { findings } = await review([file('1.js')], stage, undefined, { securityOnly: true });
  assert.deepEqual(findings, [security]);
  assert.match(prompts[0], /Report only security problems/);
  assert.equal((await review([file('1.js')], stage)).findings.length, 4);
  assert.doesNotMatch(prompts[1], /only security/);
  assert.equal(calls.verify, 2);
});

test('the CLI applies --security-only and --exclude', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n', 'b.js': 'one\n', 'c.js': 'one\n' });
  write(root, { 'a.js': 'two\n', 'b.js': 'two\n', 'c.js': 'two\n' });
  const findings = [finding('a.js', 'critical'), { ...finding('a.js', 'minor'), category: 'security' }];
  const { exit, stdout, stderr } = runCli(root, ['--json', '--security-only', '--exclude', 'b.js', '--exclude=c.*'], { findings });
  assert.equal(exit, 0);
  assert.deepEqual(JSON.parse(stdout), {
    findings: [findings[1]],
    skipped: [{ path: 'b.js', reason: 'excluded' }, { path: 'c.js', reason: 'excluded' }],
    errors: [],
  });
  assert.match(stderr, /^Security-only review: other problems are not reported\.$/m);
  assert.doesNotMatch(runCli(root, []).stderr, /Security-only/);
});

test('the CLI rejects malformed --exclude and --security-only', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  for (const [args, message] of [
    [['--exclude', ''], /--exclude needs a pattern/],
    [['--exclude', 'a.js', '--exclude= '], /--exclude needs a pattern/],
    [['--exclude'], /--exclude/],
    [['--exclude', '../x'], /outside repository/],
    [['--security-only=yes'], /--security-only/],
  ]) {
    const { exit, stdout, stderr } = runCli(root, args);
    assert.equal(exit, 2, args.join(' '));
    assert.equal(stdout, '');
    assert.match(stderr, /^opencant: .*\n$/);
    assert.match(stderr, message);
  }
});

test('the CLI tells the pull request summary that the review was security-only', (t) => {
  const { root, event } = pullRequest(t);
  assert.match(runCli(root, [...GITHUB_ARGS, '--security-only'], { event, showPosts: true }).calls.at(-1), /Security-only review/);
  assert.doesNotMatch(runCli(root, GITHUB_ARGS, { event, showPosts: true }).calls.at(-1), /Security-only/);
});

// Joined at runtime so that no secret-shaped string sits in this file.
const SECRET = 'gh' + 'p_' + 'a'.repeat(36);
const REDACTED = 'ghp_…(40)';
const withSecret = (name, body = `@@ -1,2 +1,3 @@\n one\n-two\n+2\n+key = "${SECRET}"\n`) => ({ path: name, diff: section(name, body) });

test('review reports a secret on an added line, at its line in the new file', async () => {
  const { stage, calls } = fakeStage({});
  const { findings, errors } = await review([file('1.js'), withSecret('2.js')], stage);
  assert.deepEqual(errors, []);
  assert.equal(findings.length, 1);
  const [{ body, ...rest }] = findings;
  assert.deepEqual(rest, { file: '2.js', line: 3, severity: 'critical', category: 'security', title: 'GitHub token', fingerprint: 'github-token:ba94fef9' });
  for (const part of [REDACTED, 'Remove it from the code', 'If it was ever committed or pushed, revoke and rotate it', 'opencant:allow-secret', '--exclude']) assert.ok(body.includes(part), part);
  assert.ok(!body.includes(SECRET));
  assert.equal(calls.verify, 0);
});

test('a secret after a blank line has the right line number whatever diff.suppressBlankEmpty says', async (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n\nthree\n' });
  git(root, 'config', 'diff.suppressBlankEmpty', 'true');
  write(root, { 'a.js': `one\n\nthree\n${SECRET}\n` });
  const { findings } = await review(collectChanges(root).files, fakeStage({}).stage);
  assert.deepEqual(findings.map((f) => f.line), [4]);
});

test('review ignores secrets on removed, context and allow-marked lines', async () => {
  const body = `@@ -1,2 +1,2 @@\n ${SECRET}\n-${SECRET}\n+${SECRET} // opencant:allow-secret\n`;
  assert.deepEqual((await review([withSecret('1.js', body)], fakeStage({}).stage)).findings, []);
});

test('review keeps one security finding per secret and redacts what the model quotes', async () => {
  const at = (line, category) => ({ ...finding('1.js', 'major', `leak ${SECRET}`), line, category, body: `_${SECRET}_` });
  const { stage } = fakeStage({ generate: () => [at(3, 'security'), at(3, 'bug'), at(2, 'security')] });
  const { findings } = await review([withSecret('1.js')], stage);
  assert.deepEqual(findings.map((f) => [f.line, f.category, f.title]), [
    [3, 'security', 'GitHub token'],
    [2, 'security', `leak ${REDACTED}`],
    [3, 'bug', `leak ${REDACTED}`],
  ]);
  assert.ok(!JSON.stringify(findings).includes(SECRET));
});

test('review drops a fingerprint the model sets', async () => {
  const { stage } = fakeStage({ generate: () => [{ ...finding('1.js'), fingerprint: 'github-token:00000000' }] });
  const { findings } = await review([file('1.js')], stage);
  assert.equal(findings.length, 1);
  assert.ok(!('fingerprint' in findings[0]));
});

test('review reports secrets when the model stage throws, and redacts the error', async () => {
  const { findings, errors } = await review([withSecret('1.js')], async () => {
    throw new Error(`bad answer: ${SECRET}`);
  });
  assert.deepEqual(findings.map((f) => f.title), ['GitHub token']);
  assert.deepEqual(errors, [`review failed for 1.js: bad answer: ${REDACTED}`]);
});

test('the CLI never prints or posts a secret, even one the model quotes', (t) => {
  const { root, event } = pullRequest(t);
  commitAll(root, { 'a.js': `x\n${SECRET}\n` });
  event.head.sha = git(root, 'rev-parse', 'HEAD').trim();
  const findings = ['major', 'minor'].map((severity) => ({ ...finding('a.js', severity, SECRET), body: SECRET }));
  const github = runCli(root, GITHUB_ARGS, { event, findings, showPosts: true });
  const json = runCli(root, ['--base', 'base', '--json'], { findings });
  for (const { exit, stdout, stderr, calls } of [github, json, runCli(root, ['--base', 'base'], { findings })]) {
    assert.equal(exit, 1);
    assert.ok(stdout.includes(REDACTED));
    assert.ok(![stdout, stderr, ...calls].join('\n').includes(SECRET));
  }
  assert.equal(JSON.parse(json.stdout).findings.length, 3);
  const [comments, summary] = github.calls.filter((c) => c.startsWith('{')).map((c) => JSON.parse(c));
  assert.deepEqual(comments.comments.map((c) => c.line), [2, 1]);
  assert.ok(comments.comments[0].body.includes(REDACTED));
  assert.match(summary.body, /Risk: High/);
});

test('the CLI reports secrets when it is not signed in', (t) => {
  const { root, event } = pullRequest(t);
  commitAll(root, { 'a.js': SECRET });
  event.head.sha = git(root, 'rev-parse', 'HEAD').trim();
  const local = runCli(root, ['--base', 'base', '--json'], { status: 401 });
  assert.equal(local.exit, 1);
  const { findings, errors } = JSON.parse(local.stdout);
  assert.deepEqual(findings.map((f) => f.title), ['GitHub token']);
  assert.match(errors[0], /^Not signed in/);
  assert.match(local.stderr, /^error: Not signed in/m);
  const github = runCli(root, GITHUB_ARGS, { event, status: 401 });
  assert.equal(github.exit, 1);
  assert.equal(github.calls.filter((c) => c.startsWith('POST')).length, 2);
});

test('--secrets-only never calls the model, and honors --exclude, --staged and --base', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  const run = (...args) => {
    // A model request would show up in `calls`, and its finding in the output.
    const result = runCli(root, ['--secrets-only', ...args], { findings: [finding('a.js', 'critical')], showSystem: true });
    assert.deepEqual(result.calls, []);
    assert.match(result.stderr, /^Secrets scan only/m);
    return result;
  };
  write(root, { 'a.js': 'two\n' });
  assert.equal(run().exit, 0);
  write(root, { 'a.js': `two\n${SECRET}\n` });
  const found = run();
  assert.equal(found.exit, 1);
  assert.match(found.stdout, /^a\.js:2  CRITICAL  security  GitHub token\n/);
  assert.deepEqual(JSON.parse(run('--json').stdout).findings.map((f) => [f.file, f.line]), [['a.js', 2]]);
  assert.equal(run('--exclude', 'a.js').exit, 0);
  assert.equal(run('--staged').exit, 0);
  git(root, 'add', '.');
  assert.equal(run('--staged').exit, 1);
  git(root, 'commit', '-m', 'change');
  assert.equal(run().exit, 0);
  assert.equal(run('--base', 'HEAD~1').exit, 1);
});

test('--secrets-only with --github is a usage error', (t) => {
  const { root, event } = pullRequest(t);
  const { exit, stdout, stderr, calls } = runCli(root, [...GITHUB_ARGS, '--secrets-only'], { event });
  assert.equal(exit, 2);
  assert.equal(stdout, '');
  assert.match(stderr, /^opencant: .*--secrets-only and --github.*\n$/);
  assert.deepEqual(calls, []);
});

test('toSarif maps findings to rules, levels and locations', () => {
  const { version } = JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname, '../package.json'), 'utf8'));
  const log = toSarif([
    { ...finding('a.js', 'critical', 'Leak'), category: 'security', line: 4 },
    { ...finding('src/my dir/c#.js'), line: 2 },
    { ...finding('b.js', 'minor'), line: 0 },
  ]);
  assert.equal(log.version, '2.1.0');
  assert.match(log.$schema, /sarif.*2\.1\.0/);
  assert.equal(log.runs.length, 1);
  const [{ tool, results }] = log.runs;
  assert.deepEqual([tool.driver.name, tool.driver.version], ['OpenCAnt', version]);
  assert.deepEqual(tool.driver.rules.map((r) => r.id), ['opencant/security', 'opencant/bug']);
  const result = (ruleId, level, text, uri, startLine) => ({
    ruleId, level, message: { text }, locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine } } }],
  });
  assert.deepEqual(results, [
    result('opencant/security', 'error', 'Leak\n\nb', 'a.js', 4),
    result('opencant/bug', 'warning', 'bug\n\nb', 'src/my%20dir/c%23.js', 2),
    // SARIF does not allow a line below 1.
    result('opencant/bug', 'note', 'bug\n\nb', 'b.js', 1),
  ]);
});

const readSarif = (root) => JSON.parse(fs.readFileSync(path.join(root, 'out.sarif'), 'utf8')).runs[0];

test('--sarif writes a file next to the normal output, also with no findings', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  const args = ['--json', '--exclude', 'out.sarif'];
  runCli(root, args);
  assert.ok(!fs.existsSync(path.join(root, 'out.sarif')));
  assert.equal(runCli(root, [...args, '--sarif', 'out.sarif']).exit, 0);
  assert.deepEqual([readSarif(root).results, readSarif(root).tool.driver.rules], [[], []]);

  write(root, { 'a.js': 'two\n' });
  const findings = [finding('a.js', 'critical'), { ...finding('a.js'), category: 'security' }];
  const { exit, stdout } = runCli(root, [...args, '--security-only', '--sarif', 'out.sarif'], { findings });
  assert.equal(exit, 0);
  assert.deepEqual(JSON.parse(stdout).findings, [findings[1]]);
  assert.deepEqual(readSarif(root).results.map((r) => r.ruleId), ['opencant/security']);
});

test('--sarif keeps secrets out of the file, and writes it when posting fails', (t) => {
  const { root, event } = pullRequest(t);
  commitAll(root, { 'a.js': `x\n${SECRET}\n` });
  event.head.sha = git(root, 'rev-parse', 'HEAD').trim();
  const findings = [{ ...finding('a.js', 'major', SECRET), body: SECRET }];
  for (const [options, exit, count] of [[{ findings }, 1, 2], [{ findings, githubStatus: 403 }, 2, 2]]) {
    fs.rmSync(path.join(root, 'out.sarif'), { force: true });
    assert.equal(runCli(root, [...GITHUB_ARGS, '--sarif', 'out.sarif'], { event, ...options }).exit, exit);
    const run = readSarif(root);
    assert.equal(run.results.length, count);
    assert.ok(JSON.stringify(run).includes(REDACTED));
    assert.ok(!JSON.stringify(run).includes(SECRET));
  }
});

test('--secrets-only --sarif writes the redacted secret', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  write(root, { 'a.js': `one\n${SECRET}\n` });
  assert.equal(runCli(root, ['--secrets-only', '--sarif', 'out.sarif']).exit, 1);
  const { results } = readSarif(root);
  assert.deepEqual(results.map((r) => [r.ruleId, r.level, r.locations[0].physicalLocation.region.startLine]), [['opencant/security', 'error', 2]]);
  assert.ok(results[0].message.text.includes(REDACTED));
  assert.ok(!JSON.stringify(results).includes(SECRET));
});

test('--sarif leaves the file alone when part of the review failed', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  const args = ['--exclude', 'out.sarif', '--sarif', 'out.sarif'];
  // A 403 fails the batch, a 401 the whole model stage. Without a secret, both exit 2.
  for (const [text, status, exit] of [[SECRET, 403, 1], [SECRET, 401, 1], ['two', 403, 2], ['two', 401, 2]]) {
    write(root, { 'a.js': `${text}\n` });
    fs.rmSync(path.join(root, 'out.sarif'), { force: true });
    const result = runCli(root, args, { status });
    assert.equal(result.exit, exit);
    assert.match(result.stderr, /^The SARIF file was not written, because part of the review failed\.$/m);
    if (text === SECRET) assert.match(result.stdout, /^a\.js:1  CRITICAL  security  GitHub token$/m);
    assert.ok(!fs.existsSync(path.join(root, 'out.sarif')));
    write(root, { 'out.sarif': 'old' });
    assert.equal(runCli(root, args, { status }).exit, exit);
    assert.equal(fs.readFileSync(path.join(root, 'out.sarif'), 'utf8'), 'old');
  }
});

test('an unwritable --sarif path exits 2, with the findings still printed and posted', (t) => {
  const { root, event } = pullRequest(t);
  const { exit, stdout, calls } = runCli(root, [...GITHUB_ARGS, '--sarif', 'missing/out.sarif'], { event, findings: [finding('a.js', 'critical')] });
  assert.equal(exit, 2);
  assert.match(stdout, /^a\.js:1  CRITICAL  bug  bug$/m);
  assert.match(stdout, /^opencant: cannot write the SARIF file: ENOENT/m);
  assert.equal(calls.filter((c) => c.startsWith('POST')).length, 2);
});

test('the CLI rejects --sarif without a path, and writes no file when it cannot run', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  for (const args of [['--sarif'], ['--sarif', ''], ['--sarif='], ['--sarif', 'out.sarif', '--effort', 'x']]) {
    const { exit, stdout, stderr } = runCli(root, args);
    assert.equal(exit, 2, args.join(' '));
    assert.equal(stdout, '');
    assert.match(stderr, args.length > 2 ? /^opencant: --effort/ : /^opencant: .*--sarif.*\n$/);
  }
  assert.ok(!fs.existsSync(path.join(root, 'out.sarif')));
});

test('a full collection has every file at HEAD, with its own line numbers', (t) => {
  const root = tempRepo(t, { 'old.js': 'one\n\nthree\n', 'a.js': 'one\n', 'dir/é b.md': 'no newline' });
  for (const text of ['two\n', 'three\n', 'x\n@@ -1 +9 @@\n']) commitAll(root, { 'a.js': text });
  write(root, { 'a.js': 'uncommitted\n', 'staged.js': 'x\n', 'untracked.js': 'x\n' });
  git(root, 'add', 'staged.js');
  const { files, skipped, totals } = collectChanges(path.join(root, 'dir'), { full: true });
  assert.deepEqual(files.map((f) => [f.path, newLines(f.diff)]), [
    ['a.js', [{ line: 1, added: true, text: 'x' }, { line: 2, added: true, text: '@@ -1 +9 @@' }]],
    ['old.js', ['one', '', 'three'].map((text, i) => ({ line: i + 1, added: true, text }))],
    ['dir/é b.md', [{ line: 1, added: true, text: 'no newline' }]],
  ]);
  assert.deepEqual(skipped, []);
  assert.deepEqual(totals, { files: 3, bytes: 'x\n@@ -1 +9 @@\n'.length + 'one\n\nthree\n'.length + 'no newline'.length, skipped: {} });
});

test('a full collection works before the first commit', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n' });
  git(root, 'update-ref', '-d', 'HEAD');
  const { files, skipped, totals } = collectChanges(root, { full: true, exclude: ['a.js'] });
  assert.deepEqual({ files, skipped, totals }, { files: [], skipped: [], totals: { files: 0, bytes: 0, skipped: {} } });
});

test('a full collection follows the skip rules and exclusions, and counts the skipped files', (t) => {
  const root = tempRepo(t, { 'a.js': 'one\n', 'x.bin': '\0', 'yarn.lock': 'x\n', 'b.min.js': 'x\n', 'big.txt': 'x'.repeat(201 * 1024), 'gen/a.js': 'x\n', 'gen/b.js': 'x\n' });
  git(root, 'update-index', '--add', '--cacheinfo', `160000,${git(root, 'rev-parse', 'HEAD').trim()},sub`);
  git(root, 'commit', '-m', 'sub');
  // Still in HEAD, so it must still be excluded.
  git(root, 'rm', '--cached', 'gen/b.js');
  const { files, skipped, totals } = collectChanges(root, { full: true, exclude: ['gen/**'] });
  assert.deepEqual(paths(files), ['a.js']);
  assert.deepEqual(Object.fromEntries(skipped.map((s) => [s.path, s.reason])), {
    'x.bin': 'binary', 'yarn.lock': 'generated', 'b.min.js': 'generated', 'big.txt': 'diff too large', 'gen/a.js': 'excluded', 'gen/b.js': 'excluded', sub: 'submodule',
  });
  assert.deepEqual(totals, { files: 1, bytes: 4, skipped: { binary: 1, generated: 2, 'diff too large': 1, excluded: 2, submodule: 1 } });
});

test('a full collection admits source code first, then path order, up to either limit', (t) => {
  const root = tempRepo(t, { 'a.md': '1234\n', 'b.txt': '1\n', 'src/z.PY': '1234\n', 'src/m.go': '1234\n', 'z.js': '1234\n' });
  const admitted = (limits) => {
    const { files, skipped, totals } = collectChanges(root, { full: true, limits });
    assert.equal(totals.files, files.length);
    assert.deepEqual(totals.skipped, skipped.length ? { 'over the full-review limit': skipped.length } : {});
    assert.equal(files.length + skipped.length, 5);
    return [files.map((f) => f.path).join(' '), totals.bytes];
  };
  assert.deepEqual(admitted(undefined), ['src/m.go src/z.PY z.js a.md b.txt', 22]);
  assert.deepEqual(admitted({ files: 2, bytes: 1000 }), ['src/m.go src/z.PY', 10]);
  assert.deepEqual(admitted({ files: 9, bytes: 15 }), ['src/m.go src/z.PY z.js', 15]);
  // a.md does not fit, and b.txt, which would, comes after it.
  assert.deepEqual(admitted({ files: 9, bytes: 17 }), ['src/m.go src/z.PY z.js', 15]);
});

test('a full collection goes past the 50-file limit, to 200 files', (t) => {
  const root = tempRepo(t, Object.fromEntries(Array.from({ length: 201 }, (_, i) => [`${i}.js`, 'x\n'])));
  const { files, skipped } = collectChanges(root, { full: true });
  assert.equal(files.length, 200);
  assert.deepEqual(skipped, [{ path: '99.js', reason: 'over the full-review limit' }]);
});

/** The prompts of a review of six files that plans, reviews and verifies, and its progress. */
async function promptsOf(options) {
  const prompts = [];
  const progress = [];
  const stage = async (prompt, { properties }) => {
    prompts.push(prompt);
    if (properties.hypotheses) return { hypotheses: ['h1', 'h2'] };
    return properties.findings ? { findings: [{ ...finding('1.js'), category: 'security' }] } : { verdicts: [] };
  };
  await review(SIX, stage, (line) => progress.push(line), options);
  return { prompts, progress };
}

test('the prompts of a review of changes stay as they are, and a full review adds one paragraph to each', async () => {
  // If you change a prompt on purpose, update these.
  for (const [securityOnly, pinned] of [
    [false, '79e7a800d02c10462b48a32295927b73386693f624b5a25f1c27c27c5138d19a'],
    [true, '876c628d62e378e0a94c5f99564d9549145df02123c80ff028fd42e10961b664'],
  ]) {
    const { prompts } = await promptsOf({ securityOnly });
    assert.equal(createHash('sha256').update(prompts.join('\0')).digest('hex'), pinned);
    const full = (await promptsOf({ securityOnly, totals: { bytes: 200 * 1024 } })).prompts;
    assert.equal(full.length, 4);
    const paragraph = full[0].slice(prompts[0].length);
    assert.match(paragraph, /^\n\nThis is a review of whole files as they stand, not of a change\. [^\n]+$/);
    assert.deepEqual(full.map((p) => p.replace(paragraph, '')), prompts);
    assert.ok(full.every((p) => p.includes(paragraph)));
  }
});

test('a full review over 200 KB skips the plan and says so', async () => {
  const over = await promptsOf({ totals: { bytes: 200 * 1024 + 1 } });
  assert.equal(over.prompts.length, 3);
  assert.ok(!over.prompts.some((p) => p.includes('Here is the whole change')));
  assert.equal(over.progress[0], 'Skipping the planning across files: they are over 200 KB in total');
  const under = await promptsOf({ totals: { bytes: 200 * 1024 } });
  assert.equal(under.progress[0], 'Planning across 6 files');
  // One batch is never planned, so there is nothing to say.
  const progress = [];
  await review([file('1.js')], fakeStage({}).stage, (line) => progress.push(line), { totals: { bytes: 300 * 1024 } });
  assert.deepEqual(progress, ['Reviewing 1.js']);
});

test('a full review applies rules, security-only and the secrets scan to unchanged files', async (t) => {
  const root = tempRepo(t, { 'old.js': `one\n${SECRET}\nthree\n`, [RULES]: 'FLAG-EVAL\n' });
  commitAll(root, { 'new.js': 'x\n' });
  const at = (line, category) => ({ ...finding('old.js', 'major', `leak ${SECRET}`), line, category });
  const { stage, calls } = fakeStage({ generate: () => [at(2, 'security'), at(3, 'security'), at(3, 'bug')] });
  let options;
  const makeStage = (given) => ((options = given), stage);
  const { findings, errors } = await reviewChanges(collectChanges(root, { full: true }), { securityOnly: true }, () => {}, makeStage);
  assert.deepEqual(errors, []);
  assert.deepEqual(findings.map((f) => [f.file, f.line, f.title]), [['old.js', 2, 'GitHub token'], ['old.js', 3, `leak ${REDACTED}`]]);
  assert.ok(!JSON.stringify(findings).includes(SECRET));
  assert.equal(options.guidance.rules, 'FLAG-EVAL\n');
  assert.equal(calls.verify, 1);
});

test('--full reviews a clean repository, and says what it sends before the first request', (t) => {
  const root = tempRepo(t, { 'a.js': `${'x'.repeat(1535)}\n`, 'b.js': 'one\n', 'yarn.lock': 'x\n' });
  const findings = [finding('a.js', 'critical'), { ...finding('a.js'), category: 'security' }];
  const human = runCli(root, ['--full', '--exclude', 'b.js'], { findings });
  assert.equal(human.exit, 1);
  assert.match(human.stderr, /^Full review: 1 file\(s\), 1\.5 KB, to send to the Claude API; 2 file\(s\) skipped\nReviewing a\.js\n/);
  assert.match(human.stdout, /^2 finding\(s\) in 1 file\(s\)\.$/m);
  const json = runCli(root, ['--full', '--json', '--security-only', '--sarif', 'out.sarif', '--fail-on', 'major'], { findings });
  assert.equal(json.exit, 1);
  assert.deepEqual(JSON.parse(json.stdout), { findings: [findings[1]], skipped: [{ path: 'yarn.lock', reason: 'generated' }], errors: [] });
  assert.deepEqual(readSarif(root).results.map((r) => r.ruleId), ['opencant/security']);
  assert.match(runCli(root, ['--full', '--exclude', '**']).stdout, /^No reviewable files\.$/m);
  assert.doesNotMatch(runCli(root, []).stderr, /Full review/);
});

test('--full with --staged, --base or --github is a usage error', (t) => {
  const { root, event } = pullRequest(t);
  for (const args of [['--staged'], ['--base', 'base'], ['--github']]) {
    const { exit, stdout, stderr, calls } = runCli(root, ['--full', ...args], { event, showSystem: true });
    assert.equal(exit, 2);
    assert.equal(stdout, '');
    assert.equal(stderr, `opencant: --full and ${args[0]} cannot be used together\n`);
    assert.deepEqual(calls, []);
  }
});

test('--full --secrets-only scans every tracked file, from any directory, without the model', (t) => {
  const root = tempRepo(t, { 'old.js': `one\n${SECRET}\n`, 'sub/a.js': 'one\n' });
  commitAll(root, { 'sub/a.js': 'two\n' });
  const run = (...args) => {
    const result = runCli(path.join(root, 'sub'), ['--full', '--secrets-only', ...args], { findings: [finding('sub/a.js', 'critical')], showSystem: true });
    assert.deepEqual(result.calls, []);
    assert.match(result.stderr, /^Secrets scan only/);
    assert.ok(!(result.stdout + result.stderr).includes(SECRET));
    return result;
  };
  const found = run();
  assert.equal(found.exit, 1);
  assert.match(found.stdout, /^old\.js:2  CRITICAL  security  GitHub token\n[^]*\n1 finding\(s\) in the repository\.\n$/);
  const json = JSON.parse(run('--json', '--sarif', path.join(root, 'out.sarif')).stdout);
  assert.deepEqual(json, { findings: json.findings, skipped: [], errors: [] });
  assert.deepEqual(json.findings.map((f) => [f.file, f.line]), [['old.js', 2]]);
  assert.equal(readSarif(root).results.length, 1);
  assert.equal(run('--exclude', 'old.js').exit, 0);
});

test('the whole-repository secrets scan does not read through a linked directory', async (t) => {
  const root = tempRepo(t, { '.gitignore': 'private/\n', 'd/key': 'one\n' });
  write(root, { 'private/key': `${SECRET}\n` });
  fs.rmSync(path.join(root, 'd'), { recursive: true });
  fs.symlinkSync(path.join(root, 'private'), path.join(root, 'd'), 'junction');
  assert.deepEqual(await scanRepository(root), { findings: [], skipped: [{ path: 'd/key', reason: 'reached through a link' }] });
});

test('review runs at most 6 batches at a time, and keeps the order of the findings', async () => {
  const files = Array.from({ length: 100 }, (_, i) => file(`${i}.js`));
  let running = 0;
  let most = 0;
  const { stage: answer, calls } = fakeStage({
    generate: (prompt) => {
      const [, name] = prompt.match(/^\+\+\+ b\/(.+)$/m);
      if (name === '10.js') throw new Error('boom');
      // Same file, line and severity, so only the batch order decides.
      return [{ ...finding(name), file: name, title: name }];
    },
  });
  const stage = async (prompt, schema) => {
    most = Math.max(most, ++running);
    // Later batches answer sooner.
    const first = Number(prompt.match(/^\+\+\+ b\/(\d+)/m)[1]);
    await new Promise((done) => setTimeout(done, (100 - first) / 5));
    try {
      return await answer(prompt, schema);
    } finally {
      running--;
    }
  };
  const { findings, errors } = await review(files, stage);
  assert.equal(most, 6);
  assert.deepEqual(calls, { plan: 1, generate: 20, verify: 19 });
  assert.deepEqual(errors, ['review failed for 10.js, 11.js, 12.js, 13.js, 14.js: boom']);
  const expected = Array.from({ length: 20 }, (_, i) => `${i * 5}.js`).filter((name) => name !== '10.js');
  assert.deepEqual(findings.map((f) => f.title), expected.sort((a, b) => a.localeCompare(b)));
});

test('findings that sort equal keep the order of their batches, whichever finishes first', async () => {
  const files = Array.from({ length: 40 }, () => file('same.js'));
  let started = 0;
  const stage = async (prompt, { properties }) => {
    if (properties.hypotheses) return { hypotheses: [] };
    if (properties.verdicts) return { verdicts: [{ index: 0, keep: true, reason: '' }] };
    const batch = started++;
    await new Promise((done) => setTimeout(done, (8 - batch) * 5));
    return { findings: [finding('same.js', 'major', `batch ${batch}`)] };
  };
  const { findings } = await review(files, stage);
  assert.deepEqual(findings.map((f) => f.title), Array.from({ length: 8 }, (_, i) => `batch ${i}`));
});

test('review starts no more batches once the login is rejected', async () => {
  const files = Array.from({ length: 100 }, (_, i) => file(`${i}.js`));
  let started = 0;
  const err = new Anthropic.CredentialsError('none');
  const stage = async (prompt, { properties }) => {
    if (properties.hypotheses) return { hypotheses: [] };
    if (++started === 1) throw err;
    await new Promise((done) => setTimeout(done, 5));
    return { findings: [] };
  };
  await assert.rejects(review(files, stage), err);
  await new Promise((done) => setTimeout(done, 50));
  assert.equal(started, 6);
});

test('a batch holds at most 5 files and 250 KB of diff', async () => {
  const KB = 1024;
  const grouped = async (...sizes) => {
    const groups = [];
    // Two bytes per character, so that bytes are what counts.
    const files = sizes.map((size, i) => ({ path: String(i), diff: 'é'.repeat(Math.floor(size / 2)) + 'x'.repeat(size % 2) }));
    await review(files, fakeStage({}).stage, (line) => line.startsWith('Reviewing ') && groups.push(line.slice(10)));
    return groups;
  };
  assert.deepEqual(await grouped(...Array(11).fill(50 * KB)), ['0, 1, 2, 3, 4', '5, 6, 7, 8, 9', '10']);
  assert.deepEqual(await grouped(125 * KB, 125 * KB, 1), ['0, 1', '2']);
  assert.deepEqual(await grouped(125 * KB, 125 * KB + 1, 1), ['0', '1, 2']);
  assert.deepEqual(await grouped(1, 251 * KB, 1, 1), ['0', '1', '2, 3']);
  assert.deepEqual(await grouped(), []);
});
