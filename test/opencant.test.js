import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import Anthropic from '@anthropic-ai/sdk';
import { collectChanges, git, parseDiff } from '../src/diff.js';
import { review, shouldFail } from '../src/review.js';
import { grep, listFiles, makeTools, readFile } from '../src/tools.js';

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
 * With `rejectKeyFor`, the batch holding that file gets a 401 and the others answer later.
 */
function runCli(cwd, args, { findings = [], status = 200, event, githubStatus = 200, readPath, rejectKeyFor } = {}) {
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
      return Response.json([], { status: init.method === 'GET' ? 200 : ${githubStatus} });
    }
    let status = ${status};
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
