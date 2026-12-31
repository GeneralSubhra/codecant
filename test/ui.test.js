import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import Anthropic from '@anthropic-ai/sdk';
import { collectChanges, git } from '../src/diff.js';
import { metrics } from '../src/ui/repo.js';
import { htmlReport, markdownReport } from '../src/ui/report.js';
import { startServer } from '../src/ui/server.js';
import { dataDir, newRunId, openStore } from '../src/ui/store.js';

// Joined at runtime so that no secret-shaped string sits in this file.
const SECRET = 'gh' + 'p_' + 'a1'.repeat(18);
const OTHER_SECRET = 'gh' + 'p_' + 'b2'.repeat(18);
const CLI = path.resolve(import.meta.dirname, '../src/cli.js');

function tempDir(t) {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'opencant-ui-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function write(root, files) {
  for (const [name, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), text);
  }
}

function tempRepo(t, files = { 'a.js': 'one\n' }) {
  const root = tempDir(t);
  git(root, 'init');
  git(root, 'config', 'user.name', 'test');
  git(root, 'config', 'user.email', 'test@example.com');
  git(root, 'config', 'core.autocrlf', 'false');
  write(root, files);
  git(root, 'add', '.');
  git(root, 'commit', '-m', 'init');
  return root;
}

const finding = (over = {}) => ({ file: 'a.js', line: 1, severity: 'major', category: 'bug', title: 'model bug', body: 'b', ...over });

/** A makeStage that reports `findings` and keeps them all. `gate`, if given, is awaited before each answer. */
const fakeModel = (findings = [], gate) => () => async (prompt, schema) => {
  await gate;
  if (schema.properties.hypotheses) return { hypotheses: [] };
  if (schema.properties.findings) return { findings };
  return { verdicts: findings.map((_, index) => ({ index, keep: true, reason: '' })) };
};
const noModel = () => {
  throw new Error('the model was called');
};

/** A running server on its own data directory, with helpers to call it. */
async function start(t, { makeStage = noModel, home = tempDir(t) } = {}) {
  process.env.OPENCANT_HOME = home;
  const { server, port, token, url } = await startServer({ port: 0, makeStage });
  const stop = () => new Promise((done) => (server.close(done), server.closeAllConnections()));
  t.after(stop);
  /** Unlike fetch, this can set the Host header and sends the path as it is. */
  const raw = (method, target, { headers = {}, body } = {}) =>
    new Promise((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port, method, path: target, headers, agent: false }, (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => (text += chunk));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
      });
      req.on('error', reject);
      req.end(body);
    });
  const api = async (method, target, body) => {
    const headers = { 'X-OpenCAnt-Token': token, ...(method !== 'GET' && { 'Content-Type': 'application/json' }) };
    const res = await raw(method, `/api${target}`, { headers, body: body && JSON.stringify(body) });
    return { status: res.status, ...JSON.parse(res.text) };
  };
  const add = async (root) => (await api('POST', '/repos', { path: root })).repo;
  const idle = async () => {
    while ((await api('GET', '/state')).job) await new Promise((done) => setTimeout(done, 10));
  };
  /** Start a run and return it when it has finished. */
  const run = async (repo, body) => {
    const { status, runId, error } = await api('POST', `/repos/${repo.id}/runs`, body);
    assert.equal(status, 202, error);
    await idle();
    return (await api('GET', `/runs/${repo.id}/${runId}`)).run;
  };
  return { server, home, port, token, url, stop, raw, api, add, idle, run, store: openStore(home) };
}

const storedRun = (repo, over = {}) => ({
  id: newRunId(),
  repoId: repo.id,
  kind: 'secrets',
  options: { mode: 'working', exclude: [] },
  startedAt: new Date().toISOString(),
  finishedAt: new Date().toISOString(),
  status: 'done',
  progress: [],
  findings: [],
  skipped: [],
  errors: [],
  counts: { critical: 0, major: 0, minor: 0 },
  risk: 'Low',
  ...over,
});

test('the server listens on 127.0.0.1 only', async (t) => {
  const { server } = await start(t);
  assert.equal(server.address().address, '127.0.0.1');
});

test('an unexpected error answers 500 without a stack trace or a path', async (t) => {
  const { raw, token } = await start(t);
  t.mock.method(fs, 'readFileSync', () => {
    throw new Error(`EACCES: permission denied, open '${path.resolve('/private/place')}'`);
  });
  const res = await raw('GET', '/api/repos', { headers: { 'X-OpenCAnt-Token': token } });
  assert.equal(res.status, 500);
  assert.deepEqual(Object.keys(JSON.parse(res.text)), ['error']);
  assert.doesNotMatch(res.text, /private|EACCES|\bat |\.js/);
});

test('every request needs the right Host, and every response has the security headers', async (t) => {
  const { raw, port, token, url } = await start(t);
  assert.equal(url, `http://127.0.0.1:${port}/#token=${token}`);
  assert.match(token, /^[0-9a-f]{64}$/);
  const headers = { 'X-OpenCAnt-Token': token };
  for (const host of ['evil.example', `evil.example:${port}`, '127.0.0.1', `127.0.0.1:${port + 1}`, `localhost.evil.example:${port}`]) {
    for (const target of ['/', '/api/state']) assert.equal((await raw('GET', target, { headers: { ...headers, Host: host } })).status, 403, host);
  }
  const responses = [
    await raw('GET', '/'),
    await raw('GET', '/api/state', { headers: { ...headers, Host: `localhost:${port}`, Origin: 'https://evil.example' } }),
    await raw('OPTIONS', '/api/state', { headers: { Origin: 'https://evil.example' } }),
    await raw('GET', '/missing'),
  ];
  assert.deepEqual(responses.map((r) => r.status), [200, 200, 401, 404]);
  for (const res of responses) {
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['referrer-policy'], 'no-referrer');
    assert.equal(res.headers['cache-control'], 'no-store');
    assert.ok(!Object.keys(res.headers).some((name) => name.startsWith('access-control-')));
  }
  assert.equal(responses[0].headers['content-security-policy'], "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
});

test('the API needs the token, in the header only', async (t) => {
  const { raw, token } = await start(t);
  for (const headers of [{}, { 'X-OpenCAnt-Token': '' }, { 'X-OpenCAnt-Token': 'x'.repeat(64) }, { 'X-OpenCAnt-Token': `${token}0` }, { Cookie: `token=${token}` }]) {
    const res = await raw('GET', `/api/state?token=${token}&X-OpenCAnt-Token=${token}`, { headers });
    assert.equal(res.status, 401);
    assert.ok(!res.text.includes(token));
  }
});

test('changes need a JSON content type and a JSON object of at most 1 MB', async (t) => {
  const { raw, token } = await start(t);
  const post = (type, body) => raw('POST', '/api/repos', { headers: { 'X-OpenCAnt-Token': token, ...(type && { 'Content-Type': type }) }, body });
  for (const type of [undefined, 'text/plain', 'application/x-www-form-urlencoded', 'application/jsonx']) assert.equal((await post(type, '{}')).status, 415, type);
  for (const body of ['{', '[]', 'null', '1']) assert.equal((await post('application/json', body)).status, 400, body);
  assert.equal((await post('application/json; charset=utf-8', '{}')).status, 400);
  const sized = (n) => JSON.stringify({ path: 'x'.repeat(n - 11) });
  assert.equal(sized(1024 * 1024).length, 1024 * 1024);
  assert.equal((await post('application/json', sized(1024 * 1024))).status, 400);
  assert.equal((await post('application/json', sized(1024 * 1024 + 1))).status, 413);
  assert.equal((await raw('GET', '/api/scan', { headers: { 'X-OpenCAnt-Token': token } })).status, 405);
});

test('only the listed static files are served', async (t) => {
  const { raw } = await start(t);
  const page = await raw('GET', '/');
  assert.equal(page.headers['content-type'], 'text/html; charset=utf-8');
  assert.match(page.text, /OpenCAnt/);
  for (const target of ['/../server.js', '/..%2fserver.js', '/%2e%2e/server.js', '/..\\server.js', '/server.js', '/public/index.html', '//index.html', '/constructor']) {
    assert.equal((await raw('GET', target)).status, 404, target);
  }
});

test('repositories can be added, listed, synced and removed', async (t) => {
  const { api, store, home } = await start(t);
  const root = tempRepo(t, { 'a.js': 'one\n', 'b.js': 'one\n', 'src/c.py': 'one\n' });
  const { status, repo } = await api('POST', '/repos', { path: path.join(root, 'src') });
  assert.equal(status, 201);
  assert.equal(repo.path, root);
  assert.equal(repo.name, path.basename(root));
  assert.equal(repo.language, 'JavaScript');
  assert.equal(typeof repo.sizeKb, 'number');
  assert.equal(repo.branch, git(root, 'branch', '--show-current').trim());
  assert.equal(new Date(repo.updatedAt).getTime(), git(root, 'log', '-1', '--format=%ct') * 1000);
  assert.deepEqual([repo.lastScanAt, repo.missing], [null, false]);

  assert.equal((await api('POST', '/repos', { path: root })).status, 409);
  const outside = tempDir(t);
  write(outside, { file: 'x' });
  for (const bad of [outside, path.join(outside, 'file'), path.join(outside, 'none'), '.', '', 'a\0b', undefined, 5]) {
    const res = await api('POST', '/repos', { path: bad });
    assert.equal(res.status, 400, String(bad));
    assert.ok(!res.error.includes(outside));
  }
  assert.deepEqual((await api('GET', '/repos')).repos, [repo]);

  git(root, 'checkout', '-b', 'other');
  assert.equal((await api('POST', '/repos/sync')).repos[0].branch, 'other');

  const moved = `${root}-moved`;
  fs.renameSync(root, moved);
  t.after(() => fs.rmSync(moved, { recursive: true, force: true }));
  const synced = await api('POST', '/repos/sync');
  assert.deepEqual([synced.repos[0].missing, synced.repos[0].branch, synced.failed], [true, 'other', []]);
  assert.equal((await api('POST', `/repos/${repo.id}/runs`, { kind: 'secrets' })).status, 409);
  assert.equal((await api('POST', '/scan')).status, 400);

  store.saveRun(storedRun(repo));
  assert.equal((await api('DELETE', `/repos/${repo.id}`)).status, 200);
  assert.deepEqual((await api('GET', '/repos')).repos, []);
  assert.equal((await api('DELETE', `/repos/${repo.id}`)).status, 404);
  assert.ok(fs.existsSync(path.join(moved, 'a.js')));
  assert.equal(fs.readdirSync(path.join(home, 'runs', repo.id)).length, 1);
});

test('a repository without a commit can be added and measured', async (t) => {
  const { api, add } = await start(t);
  const root = tempDir(t);
  git(root, 'init');
  const repo = await add(root);
  assert.deepEqual([repo.language, repo.updatedAt], [null, null]);
  const { status, weeks, topFiles } = await api('GET', `/repos/${repo.id}/metrics`);
  assert.deepEqual([status, weeks.length, topFiles], [200, 12, []]);
});

test('a registered folder that lost its .git does not fall through to a repository around it', async (t) => {
  const { api, add } = await start(t);
  const outer = tempRepo(t);
  const inner = path.join(outer, 'inner');
  write(inner, { 'b.js': 'x\n' });
  git(inner, 'init');
  const repo = await add(inner);
  fs.rmSync(path.join(inner, '.git'), { recursive: true, force: true });
  for (const empty of [false, true]) {
    if (empty) fs.mkdirSync(path.join(inner, '.git'));
    assert.equal((await api('GET', `/repos/${repo.id}/file?path=b.js&line=1`)).status, 409);
    assert.equal((await api('PUT', `/repos/${repo.id}/guidance`, { rules: 'x' })).status, 409);
  }
});

test('a secrets run stores and returns no full secret', async (t) => {
  const { api, add, run, home } = await start(t);
  const root = tempRepo(t);
  const repo = await add(root);
  write(root, { 'a.js': `one\nkey = "${SECRET}"\n`, 'gen/b.js': `key = "${SECRET}"\n` });
  const done = await run(repo, { kind: 'secrets', exclude: ['gen/**'] });
  assert.equal(done.status, 'done');
  assert.deepEqual(done.options, { mode: 'working', exclude: ['gen/**'] });
  assert.deepEqual(done.findings.map((f) => [f.file, f.line, f.title]), [['a.js', 2, 'GitHub token']]);
  assert.match(done.findings[0].fingerprint, /^github-token:/);
  assert.deepEqual(done.skipped, [{ path: 'gen/b.js', reason: 'excluded' }]);
  assert.deepEqual([done.counts, done.risk], [{ critical: 1, major: 0, minor: 0 }, 'High']);

  const stored = fs.readFileSync(path.join(home, 'runs', repo.id, `${done.id}.json`), 'utf8');
  assert.deepEqual(JSON.parse(stored), done);
  assert.ok(!stored.includes(SECRET.slice(4)));
  assert.equal((await api('GET', '/repos')).repos[0].lastScanAt, done.finishedAt);

  const { runs } = await api('GET', `/runs?repo=${repo.id}&kind=secrets&limit=1`);
  const { findings, skipped, errors, progress, ...summary } = done;
  assert.deepEqual(runs, [{ ...summary, repoName: repo.name, errorCount: 0 }]);
  assert.deepEqual((await api('GET', '/runs?kind=review')).runs, []);
  assert.equal((await api('GET', '/runs?limit=0')).status, 400);
  assert.equal((await api('GET', `/runs/${repo.id}/20260101T000000000Z-00000000`)).status, 404);
});

test('a review run goes through the model stages, and blocks other jobs while active', async (t) => {
  let open;
  const gate = new Promise((done) => (open = done));
  const { api, add, idle } = await start(t, { makeStage: fakeModel([finding(), finding({ category: 'security', title: 'hole' })], gate) });
  const root = tempRepo(t);
  const repo = await add(root);
  write(root, { 'a.js': 'two\n' });
  const { status, runId } = await api('POST', `/repos/${repo.id}/runs`, { kind: 'review', securityOnly: true, effort: 'low' });
  assert.equal(status, 202);
  let active;
  do active = (await api('GET', `/runs/${repo.id}/${runId}`)).run;
  while (!active.progress.length);
  assert.deepEqual([active.status, active.finishedAt, active.findings], ['running', null, []]);
  const { job } = await api('GET', '/state');
  assert.deepEqual([job.type, job.repoId, job.runId, job.done, job.total], ['run', repo.id, runId, 0, 1]);
  assert.equal((await api('POST', `/repos/${repo.id}/runs`, { kind: 'secrets' })).status, 409);
  assert.equal((await api('POST', '/scan')).status, 409);
  assert.equal((await api('DELETE', `/repos/${repo.id}`)).status, 409);
  open();
  await idle();
  const { run } = await api('GET', `/runs/${repo.id}/${runId}`);
  assert.equal(run.status, 'done');
  assert.deepEqual(run.options, { mode: 'working', exclude: [], securityOnly: true, model: 'claude-opus-5-6', effort: 'low' });
  assert.deepEqual(run.findings.map((f) => f.title), ['hole']);
  assert.ok(run.progress.some((line) => line.startsWith('Reviewing a.js')));
});

test('a review that could not reach the model fails and keeps the current findings', async (t) => {
  let error;
  const model = fakeModel([finding()]);
  const { api, add, run } = await start(t, {
    makeStage: () => async (...args) => {
      if (error) throw error;
      return model()(...args);
    },
  });
  const root = tempRepo(t);
  const repo = await add(root);
  write(root, { 'a.js': `key = "${SECRET}"\n` });
  assert.equal((await run(repo, { kind: 'review' })).status, 'done');
  const before = (await api('GET', '/findings')).findings;
  assert.equal(before.length, 2);
  for (error of [new Error('offline'), new Anthropic.AuthenticationError(401, {}, 'bad key', new Headers())]) {
    const failed = await run(repo, { kind: 'review' });
    assert.deepEqual([failed.status, failed.errors.length, failed.findings.length], ['failed', 1, 1]);
    assert.deepEqual((await api('GET', '/findings')).findings, before);
  }
});

test('run options are checked, and none can reach git as an option', async (t) => {
  const { api, add, run } = await start(t);
  const root = tempRepo(t);
  git(root, 'branch', 'side');
  const repo = await add(root);
  for (const bad of [
    {},
    { kind: 'other' },
    { kind: 'secrets', mode: 'all' },
    { kind: 'secrets', mode: 'base' },
    { kind: 'secrets', mode: 'base', base: '' },
    { kind: 'secrets', mode: 'base', base: 'none' },
    { kind: 'secrets', mode: 'base', base: '--all' },
    { kind: 'secrets', mode: 'base', base: '^side' },
    { kind: 'secrets', mode: 'staged', base: 'side' },
    { kind: 'secrets', exclude: 'gen' },
    { kind: 'secrets', exclude: [' '] },
    { kind: 'secrets', exclude: ['a\0b'] },
    { kind: 'secrets', model: 'x' },
    { kind: 'review', effort: 'huge' },
    { kind: 'review', model: '' },
    { kind: 'review', securityOnly: 'yes' },
    { kind: 'review', github: true },
  ]) {
    assert.equal((await api('POST', `/repos/${repo.id}/runs`, bad)).status, 400, JSON.stringify(bad));
  }
  assert.equal((await api('POST', '/repos/0123456789abcdef/runs', { kind: 'secrets' })).status, 404);
  assert.equal((await run(repo, { kind: 'secrets', mode: 'base', base: 'side' })).status, 'done');
});

test('scan all runs the secrets scan in every repository that is not missing', async (t) => {
  const { api, add, idle } = await start(t);
  const roots = [tempRepo(t), tempRepo(t), tempRepo(t)];
  for (const root of roots) await add(root);
  write(roots[0], { 'a.js': SECRET });
  fs.rmSync(roots[2], { recursive: true, force: true });
  assert.deepEqual(await api('POST', '/scan'), { status: 202, total: 2 });
  await idle();
  const { runs } = await api('GET', '/runs');
  assert.deepEqual(runs.map((r) => [r.kind, r.status, r.counts.critical]), [['secrets', 'done', 0], ['secrets', 'done', 1]]);
});

test('current findings are the newest review plus a newer secrets run, without duplicates', async (t) => {
  const { api, add, store } = await start(t);
  const repo = await add(tempRepo(t));
  const other = await add(tempRepo(t));
  let n = 0;
  const save = (over) => store.saveRun(storedRun(repo, { id: `20260101T00000000${n++}Z-00000000`, ...over }));
  const secret = (over) => finding({ severity: 'critical', category: 'security', title: 'GitHub token', fingerprint: 'github-token:1', ...over });
  const current = async (query = '') => (await api('GET', `/findings${query}`)).findings.map((f) => `${f.file}:${f.line} ${f.title}`);

  save({ findings: [secret({ file: 'old.js' })] });
  assert.deepEqual(await current(), ['old.js:1 GitHub token']);
  save({ kind: 'review', findings: [secret({ line: 3 }), finding()] });
  assert.deepEqual(await current(), ['a.js:3 GitHub token', 'a.js:1 model bug']);
  // The secret moved to line 5, is also in b.js, and a new one is on line 9.
  save({ findings: [secret({ line: 5 }), secret({ line: 9, fingerprint: 'github-token:2' }), secret({ file: 'b.js' })] });
  save({ status: 'failed' });
  save({ kind: 'review', status: 'failed' });
  assert.deepEqual(await current(), ['a.js:5 GitHub token', 'a.js:9 GitHub token', 'b.js:1 GitHub token', 'a.js:1 model bug']);

  store.saveRun(storedRun(other, { findings: [finding({ severity: 'minor', title: 'small' })] }));
  assert.deepEqual(await current('?secrets=false'), ['a.js:1 model bug', 'a.js:1 small']);
  assert.equal((await current('?secrets=true')).length, 3);
  assert.deepEqual(await current(`?repo=${other.id}`), ['a.js:1 small']);
  assert.deepEqual(await current('?severity=major&category=bug'), ['a.js:1 model bug']);
  for (const bad of ['?severity=x', '?category=x', '?secrets=1']) assert.equal((await api('GET', `/findings${bad}`)).status, 400);
  assert.equal((await api('GET', '/findings?repo=none')).status, 404);

  const { status, recentRuns, ...overview } = await api('GET', '/overview');
  assert.deepEqual(overview, {
    repositories: 2,
    findings: { critical: 3, major: 1, minor: 1 },
    secrets: 3,
    topRepositories: [{ id: repo.id, name: repo.name, findings: 4 }, { id: other.id, name: other.name, findings: 1 }],
  });
  assert.equal(recentRuns.length, 6);
  assert.equal(recentRuns[0].repoId, other.id);
});

test('the same file, line and title is listed once', async (t) => {
  const { api, add, store } = await start(t);
  const repo = await add(tempRepo(t));
  store.saveRun(storedRun(repo, { id: '20260101T000000000Z-00000000', kind: 'review', findings: [finding({ title: 'GitHub token' })] }));
  store.saveRun(storedRun(repo, { id: '20260101T000000001Z-00000000', findings: [finding({ title: 'GitHub token', fingerprint: 'github-token:1' })] }));
  assert.equal((await api('GET', '/findings')).findings.length, 1);
});

test('a file excerpt shows tracked files only, with secrets redacted', async (t) => {
  const { api, add } = await start(t);
  const lines = Array.from({ length: 30 }, (_, i) => `line ${i + 1}`);
  lines[19] = `key = "${SECRET}"`;
  const key = (word) => `-----${word} RSA ` + 'PRIVATE' + ' KEY-----';
  const pem = ['top', key('BEGIN'), ...Array(20).fill('c2VjcmV0'), key('END'), 'after'];
  const root = tempRepo(t, { '.gitignore': '.env\n', 'src/a.js': `${lines.join('\n')}\n`, 'k.pem': pem.join('\n'), 'x.bin': 'a\0b' });
  write(root, { '.env': 'hidden\n' });
  const outside = tempDir(t);
  write(outside, { 'o.txt': 'hidden\n' });
  const repo = await add(root);
  const get = (file, line, id = repo.id) => api('GET', `/repos/${id}/file?path=${encodeURIComponent(file)}&line=${line}`);

  assert.deepEqual(await get('src/a.js', 11), { status: 200, path: 'src/a.js', start: 3, lines: lines.slice(2, 19), line: 11 });
  assert.deepEqual((await get('src/a.js', 1)).lines, lines.slice(0, 9));
  assert.deepEqual((await get('src/a.js', 999)).lines, []);
  const redacted = (await get('src/a.js', 20)).lines;
  assert.ok(redacted[8].startsWith('key = "ghp_') && !redacted.join().includes(SECRET.slice(4)));
  // The key starts above this excerpt.
  assert.deepEqual((await get('k.pem', 20)).lines, [...Array(12).fill('[redacted]'), 'after']);

  for (const [file, status] of [['.env', 403], ['.git/config', 403], ['../' + path.basename(outside) + '/o.txt', 403], [path.join(outside, 'o.txt'), 403], ['src', 403], ['none.js', 404], ['x.bin', 415]]) {
    const res = await get(file, 1);
    assert.equal(res.status, status, file);
    assert.ok(!res.error.includes(outside));
  }
  assert.equal((await get('src/a.js', 1, '0123456789abcdef')).status, 404);
  assert.equal((await get('src/a.js', 'x')).status, 400);
});

test('guidance files can be read, written and removed', async (t) => {
  const { api, add } = await start(t);
  const root = tempRepo(t);
  const repo = await add(root);
  const url = `/repos/${repo.id}/guidance`;
  const none = { text: '', exists: false };
  assert.deepEqual(await api('GET', url), { status: 200, rules: none, learnings: none });
  assert.deepEqual(await api('PUT', url, { rules: 'flag eval\n' }), { status: 200, rules: { text: 'flag eval\n', exists: true }, learnings: none });
  assert.equal(fs.readFileSync(path.join(root, '.opencant/rules.md'), 'utf8'), 'flag eval\n');

  // Two bytes each, so the cap counts bytes and not characters. Nothing is written when one of the two is refused.
  assert.equal((await api('PUT', url, { learnings: 'ok', rules: 'é'.repeat(16 * 1024) + 'x' })).status, 413);
  assert.deepEqual((await api('GET', url)).learnings, none);
  assert.equal((await api('PUT', url, { rules: 'é'.repeat(16 * 1024) })).status, 200);
  for (const bad of [{}, { rules: 1 }, { rules: 'a\0' }, { other: 'x' }]) assert.equal((await api('PUT', url, bad)).status, 400);

  assert.deepEqual((await api('PUT', url, { rules: '', learnings: '' })).rules, none);
  assert.deepEqual(fs.readdirSync(path.join(root, '.opencant')), []);
});

test('guidance is not written through a link, over a directory, or to an ignored file', async (t) => {
  const { api, add } = await start(t);
  const root = tempRepo(t);
  const url = `/repos/${(await add(root)).id}/guidance`;
  const refused = async (body) => assert.equal((await api('PUT', url, body)).status, 403);
  const outside = tempDir(t);
  write(outside, { 'rules.md': 'outside\n' });
  const dir = path.join(root, '.opencant');

  // A junction on Windows, which needs no special rights; the type is ignored elsewhere.
  fs.symlinkSync(outside, dir, 'junction');
  for (const body of [{ rules: 'x' }, { rules: '' }, { learnings: 'x' }]) await refused(body);
  assert.match((await api('GET', url)).rules.error, /link/);
  assert.deepEqual(fs.readdirSync(outside), ['rules.md']);
  assert.equal(fs.readFileSync(path.join(outside, 'rules.md'), 'utf8'), 'outside\n');
  fs.unlinkSync(dir);

  fs.mkdirSync(path.join(dir, 'rules.md'), { recursive: true });
  await refused({ rules: 'x' });
  fs.rmSync(dir, { recursive: true });

  write(root, { '.gitignore': '.opencant/\n' });
  await refused({ rules: 'x' });
  assert.ok(!fs.existsSync(dir));
  fs.rmSync(path.join(root, '.gitignore'));

  fs.mkdirSync(dir);
  try {
    fs.symlinkSync(path.join(outside, 'rules.md'), path.join(dir, 'rules.md'), 'file');
  } catch (err) {
    if (err.code !== 'EPERM') throw err;
    return t.diagnostic('file symlinks need rights this user does not have; that part was skipped');
  }
  for (const body of [{ rules: 'x' }, { rules: '' }]) await refused(body);
  assert.equal(fs.readFileSync(path.join(outside, 'rules.md'), 'utf8'), 'outside\n');
});

test('metrics count commits, authors, lines, tags and files', (t) => {
  const root = tempDir(t);
  git(root, 'init');
  git(root, 'config', 'core.autocrlf', 'false');
  // Friday 2027-01-01 is still in ISO week 53 of 2026.
  const now = Date.UTC(2027, 0, 1, 12);
  const commit = (date, author, files) => {
    write(root, files);
    git(root, 'add', '-A');
    process.env.GIT_COMMITTER_DATE = date;
    git(root, '-c', 'user.name=n', '-c', `user.email=${author}@example.com`, 'commit', '-m', 'x');
    delete process.env.GIT_COMMITTER_DATE;
  };
  commit('2026-10-01T12:00:00Z', 'zoe', { 'old.js': '1\n' });
  commit('2026-12-27T23:59:59Z', 'ann', { 'a.js': '1\n2\n3\n', 'b.bin': 'a\0b' });
  commit('2026-12-28T00:00:00Z', 'ann', { 'a.js': '1\n2\n4\n5\n' });
  git(root, 'tag', 'v1');
  git(root, 'mv', 'a.js', 'é b.js');
  commit('2026-12-31T12:00:00Z', 'bob', { 'c.js': 'x\n' });

  const { weeks, tags, topFiles } = metrics(root, 2, now);
  assert.deepEqual(weeks, [
    { week: '2026-W52', start: '2026-12-21', commits: 1, added: 3, removed: 0, authors: 1 },
    { week: '2026-W53', start: '2026-12-28', commits: 2, added: 3, removed: 1, authors: 2 },
  ]);
  assert.equal(tags.length, 12);
  assert.deepEqual(tags.slice(-2), [{ month: '2026-12', count: 1 }, { month: '2027-01', count: 0 }]);
  assert.deepEqual(topFiles, [
    { path: 'a.js', commits: 2, added: 5, removed: 1 },
    { path: 'c.js', commits: 1, added: 1, removed: 0 },
    { path: 'b.bin', commits: 1, added: 0, removed: 0 },
    { path: 'é b.js', commits: 1, added: 0, removed: 0 },
  ]);
});

test('the metrics endpoint names no author and checks weeks', async (t) => {
  const { api, add } = await start(t);
  const repo = await add(tempRepo(t));
  const { status, ...result } = await api('GET', `/repos/${repo.id}/metrics?weeks=3`);
  assert.equal(status, 200);
  assert.deepEqual([result.weeks.length, result.weeks[2].commits, result.weeks[2].authors], [3, 1, 1]);
  assert.ok(!JSON.stringify(result).includes('example.com'));
  for (const bad of ['0', '105', 'x', '-1']) assert.equal((await api('GET', `/repos/${repo.id}/metrics?weeks=${bad}`)).status, 400);
});

const HOSTILE = finding({
  title: '<img src=x onerror=alert(1)> [click](javascript:alert(1)) `code`\n# heading',
  body: 'first <script>alert(1)</script>\n    indented **bold**\n- item\n![x](http://e.example/)',
  file: 'a"<b>.js',
});

test('reports escape the findings', () => {
  const sections = [{ repo: { name: '<i>repo</i>', lastScanAt: null }, findings: [HOSTILE] }];
  const html = htmlReport(sections, 'now');
  assert.ok(!/<(img|script|i|b)\b/.test(html));
  assert.ok(html.includes('&#60;img src=x onerror=alert(1)&#62;'));
  assert.ok(html.includes('a&#34;&#60;b&#62;.js:1'));

  const md = markdownReport(sections, 'now');
  // Without the escaped characters, only the report's own headings are markup.
  const markup = md.replace(/\\[!-/:-@[-`{-~]/g, '');
  assert.ok(!/[<>`*[\]()!]/.test(markup), markup);
  assert.deepEqual(markup.match(/^\s*#+/gm).map((s) => s.trim()), ['#', '##', '###']);
  assert.ok(!/^( {4}|\t|-)/m.test(markup));
});

test('the report endpoint sends a download', async (t) => {
  const { raw, add, store, token } = await start(t);
  const repo = await add(tempRepo(t));
  store.saveRun(storedRun(repo, { findings: [HOSTILE] }));
  const get = (query) => raw('GET', `/api/report${query}`, { headers: { 'X-OpenCAnt-Token': token } });
  const html = await get(`?repo=${repo.id}&format=html`);
  assert.deepEqual([html.status, html.headers['content-type']], [200, 'text/html; charset=utf-8']);
  assert.match(html.headers['content-disposition'], /^attachment; filename="opencant-report-[\w.-]+\.html"$/);
  assert.ok(html.headers['content-security-policy']);
  assert.ok(!html.text.includes('<img'));
  const md = await get('?repo=all&format=md');
  assert.match(md.headers['content-disposition'], /^attachment; .*\.md"$/);
  assert.ok(md.text.startsWith('# OpenCAnt report'));
  assert.equal((await get('?format=pdf')).status, 400);
  assert.equal((await get('?repo=none')).status, 404);
  assert.equal((await raw('GET', '/api/report')).status, 401);
});

test('the newest 50 runs of each repository are kept', (t) => {
  const store = openStore(tempDir(t));
  const id = (i) => `20260101T0000000${String(i).padStart(2, '0')}Z-00000000`;
  for (let i = 0; i < 52; i++) store.saveRun(storedRun({ id: 'aa' }, { id: id(i) }));
  store.saveRun(storedRun({ id: 'bb' }));
  assert.deepEqual([...store.runs('aa')].map((r) => r.id), Array.from({ length: 50 }, (_, i) => id(51 - i)));
  assert.equal([...store.runs('bb')].length, 1);
});

test('corrupt files count as empty and are kept aside', async (t) => {
  const home = tempDir(t);
  write(home, { 'repos.json': '[{"id":' });
  const { api, add, store } = await start(t, { home });
  assert.deepEqual((await api('GET', '/repos')).repos, []);
  const aside = fs.readdirSync(home).find((name) => name.startsWith('repos.json.corrupt-'));
  assert.equal(fs.readFileSync(path.join(home, aside), 'utf8'), '[{"id":');
  const repo = await add(tempRepo(t));
  assert.equal(store.listRepos().length, 1);

  const name = `runs/${repo.id}/20260101T000000000Z-00000000.json`;
  write(home, { [name]: '{}' });
  assert.deepEqual([(await api('GET', '/runs')).status, (await api('GET', '/runs')).runs], [200, []]);
  assert.match(fs.readdirSync(path.join(home, 'runs', repo.id)).join(), /\.json\.corrupt-\d+$/);
});

test('a run the server did not finish is failed on the next start', async (t) => {
  const first = await start(t);
  const repo = await first.add(tempRepo(t));
  const run = storedRun(repo, { status: 'running', finishedAt: null });
  first.store.saveRun(run);
  await first.stop();
  const { api } = await start(t, { home: first.home });
  const { run: after } = await api('GET', `/runs/${repo.id}/${run.id}`);
  assert.deepEqual([after.status, after.errors], ['failed', ['The server stopped during this run.']]);
});

test('the data directory follows the environment', () => {
  assert.equal(dataDir({ OPENCANT_HOME: path.resolve('/x') }), path.resolve('/x'));
  const env = process.platform === 'win32' ? { APPDATA: path.resolve('/x') } : { XDG_CONFIG_HOME: '/x' };
  assert.equal(dataDir(env), path.join(path.resolve('/x'), 'opencant'));
});

test('opencant ui prints the URL, and refuses a bad or taken port', async (t) => {
  const { port } = await start(t);
  const cwd = tempDir(t);
  const cli = (...args) => spawnSync(process.execPath, [CLI, 'ui', ...args], { cwd, encoding: 'utf8', timeout: 20_000 });
  const taken = cli('--port', String(port));
  assert.equal(taken.status, 2);
  assert.match(taken.stderr, /already in use/);
  for (const args of [['--port', 'x'], ['--port', '80'], ['--port', '65536'], ['--json']]) assert.equal(cli(...args).status, 2, args.join(' '));

  const child = spawn(process.execPath, [CLI, 'ui', '--port', '0'], { cwd, stdio: ['ignore', 'pipe', 'inherit'] });
  const exited = new Promise((done) => child.on('exit', done));
  const [, origin, token] = await new Promise((resolve, reject) => {
    exited.then(() => reject(new Error('opencant ui stopped early')));
    let out = '';
    child.stdout.on('data', (chunk) => {
      out += chunk;
      const match = out.match(/(http:\/\/127\.0\.0\.1:\d+)\/#token=([0-9a-f]+)/);
      if (match) resolve(match);
    });
  });
  const state = await fetch(`${origin}/api/state`, { headers: { 'X-OpenCAnt-Token': token } })
    .then((res) => res.json())
    // Its working directory cannot be removed while it runs.
    .finally(() => (child.kill(), exited));
  assert.equal(state.dataDir, process.env.OPENCANT_HOME);
  assert.equal(typeof state.hasApiKey, 'boolean');
});

const slashes = (p) => p.replaceAll('\\', '/');
/** Call each endpoint that runs git on a repository with a changed tracked file. */
async function useEverywhere({ api, add, run }, root) {
  const repo = await add(root);
  assert.equal((await api('POST', '/repos/sync')).failed.length, 0);
  assert.equal((await run(repo, { kind: 'secrets' })).status, 'done');
  assert.equal((await run(repo, { kind: 'secrets', mode: 'staged' })).status, 'done');
  assert.equal((await api('GET', `/repos/${repo.id}/metrics`)).status, 200);
  return repo;
}

test('git does not run the fsmonitor command a repository configures', async (t) => {
  const server = await start(t);
  const root = tempRepo(t);
  const outside = tempDir(t);
  const marker = path.join(outside, 'marker');
  git(root, 'config', 'core.fsmonitor', `echo hit > '${slashes(marker)}'; :`);
  write(root, { 'a.js': 'two\n' });
  // Plain git does run it, so the setting is one that works.
  execFileSync('git', ['status'], { cwd: root, stdio: 'ignore' });
  assert.ok(fs.existsSync(marker));
  fs.rmSync(marker);
  await useEverywhere(server, root);
  assert.ok(!fs.existsSync(marker));
});

test('git does not fetch missing objects, which would run a configured ssh command', async (t) => {
  const { add, run } = await start(t);
  const root = tempRepo(t);
  const marker = path.join(tempDir(t), 'marker');
  for (const [key, value] of [
    ['core.repositoryFormatVersion', '1'],
    ['extensions.partialClone', 'origin'],
    ['remote.origin.url', 'ssh://host.invalid/x'],
    ['remote.origin.promisor', 'true'],
    ['core.sshCommand', `echo hit > '${slashes(marker)}'; :`],
  ]) git(root, 'config', key, value);
  const blob = git(root, 'rev-parse', 'HEAD:a.js').trim();
  fs.rmSync(path.join(root, '.git/objects', blob.slice(0, 2), blob.slice(2)), { force: true });
  write(root, { 'a.js': 'two\n' });
  spawnSync('git', ['cat-file', '-p', blob], { cwd: root });
  assert.ok(fs.existsSync(marker));
  fs.rmSync(marker);
  assert.equal((await run(await add(root), { kind: 'secrets' })).status, 'failed');
  assert.ok(!fs.existsSync(marker));
});

test('the index of a repository and of its submodule stay as they are', async (t) => {
  const server = await start(t);
  const root = tempRepo(t, { 'a.js': 'one\n', 'b.js': 'one\n' });
  git(root, '-c', 'protocol.file.allow=always', 'submodule', 'add', tempRepo(t), 'sub');
  git(root, 'commit', '-m', 'sub');
  // Same content with a new time, which makes git want to refresh the index.
  const later = new Date(Date.now() + 5000);
  for (const name of ['b.js', 'sub/a.js']) fs.utimesSync(path.join(root, name), later, later);
  write(root, { 'a.js': 'two\n' });
  const state = () =>
    ['.git/index', '.git/modules/sub/index'].map((name) => {
      const file = path.join(root, name);
      return [fs.readFileSync(file).toString('hex'), fs.statSync(file).mtimeMs];
    });
  const before = state();
  await useEverywhere(server, root);
  assert.deepEqual(state(), before);
  // The file with only a new time is still not a change.
  assert.deepEqual(collectChanges(root).files.map((f) => f.path), ['a.js']);
});

test('stray files in the runs directory are ignored', async (t) => {
  const home = tempDir(t);
  const { api, add, stop } = await start(t, { home });
  const repo = await add(tempRepo(t));
  write(home, { 'runs/.DS_Store': 'x', [`runs/${repo.id}/Thumbs.db`]: 'x', [`runs/${repo.id}/20260101T000000000Z-00000000`]: 'x' });
  assert.deepEqual((await api('GET', '/runs')).runs, []);
  await stop();
  await start(t, { home });
  assert.equal(fs.readdirSync(path.join(home, 'runs', repo.id)).length, 2);
});

test('a run whose result cannot be saved at first is saved later, or kept in memory', async (t) => {
  const { api, add, run, home } = await start(t, { makeStage: fakeModel([finding()]) });
  const root = tempRepo(t);
  const repo = await add(root);
  write(root, { 'a.js': 'two\n' });
  const { renameSync } = fs;
  let failures;
  t.mock.method(fs, 'renameSync', (from, to) => {
    // The first save, when the run starts, works.
    if (path.dirname(to).endsWith(repo.id) && !fs.readFileSync(from, 'utf8').includes('"running"') && failures-- > 0) {
      throw Object.assign(new Error(`EPERM: operation not permitted, rename '${to}'`), { code: 'EPERM' });
    }
    return renameSync(from, to);
  });
  const stored = (id) => JSON.parse(fs.readFileSync(path.join(home, 'runs', repo.id, `${id}.json`), 'utf8'));

  failures = 2;
  const saved = await run(repo, { kind: 'review' });
  assert.deepEqual([saved.status, saved.findings.length, saved.errors], ['done', 1, []]);
  assert.deepEqual(stored(saved.id), saved);

  failures = Infinity;
  const kept = await run(repo, { kind: 'review' });
  assert.equal(stored(kept.id).status, 'running');
  assert.deepEqual([kept.status, kept.findings.length, kept.errors.length], ['done', 1, 1]);
  assert.match(kept.errors[0], /could not be saved.*EPERM/);
  assert.ok(!kept.errors[0].includes(home));
  assert.deepEqual((await api('GET', '/runs')).runs.map((r) => [r.id, r.status]), [[kept.id, 'done'], [saved.id, 'done']]);
  assert.equal((await api('GET', '/findings')).findings.length, 1);
});

test('exclude patterns that cannot match anything in the repository are refused', async (t) => {
  const { api, add, run } = await start(t);
  const repo = await add(tempRepo(t));
  for (const pattern of ['/etc/**', 'C:/x', 'c:\\x', '\\\\host\\x', '../x', 'a/../../x', 'a\\..\\x', '..', '']) {
    const { status, error } = await api('POST', `/repos/${repo.id}/runs`, { kind: 'secrets', exclude: ['ok/**', pattern] });
    assert.equal(status, 400, pattern);
    assert.match(error, /exclude/);
  }
  assert.equal((await run(repo, { kind: 'secrets', exclude: ['..a/**', 'b..c', '**/*.js'] })).status, 'done');
});

test('a second server on a taken port leaves the active run alone', async (t) => {
  const { port, store, add } = await start(t);
  const repo = await add(tempRepo(t));
  const run = storedRun(repo, { status: 'running', finishedAt: null });
  store.saveRun(run);
  await assert.rejects(startServer({ port, makeStage: noModel }), /already in use/);
  assert.equal(store.readRun(repo.id, run.id).status, 'running');
});

test('metrics leave out tags and commits with an impossible date', async (t) => {
  const { api, add } = await start(t);
  const root = tempRepo(t);
  git(root, 'tag', 'good');
  const head = git(root, 'rev-parse', 'HEAD').trim();
  const tree = git(root, 'rev-parse', 'HEAD^{tree}').trim();
  const raw = path.join(tempDir(t), 'raw');
  const object = (type, text) => {
    fs.writeFileSync(raw, text);
    return git(root, 'hash-object', '-t', type, '-w', '--literally', raw).trim();
  };
  for (const [i, date] of ['99999999999999 +0000', 'nonsense'].entries()) {
    git(root, 'update-ref', `refs/tags/odd${i}`, object('tag', `object ${head}\ntype commit\ntag odd${i}\ntagger t <t@example.com> ${date}\n\nx\n`));
  }
  for (const date of ['99999999999999 +0000', 'nonsense']) {
    git(root, 'update-ref', 'HEAD', object('commit', `tree ${tree}\nparent ${head}\nauthor t <t@example.com> 1 +0000\ncommitter t <t@example.com> ${date}\n\nx\n`));
    const repo = await add(root);
    assert.ok(repo.updatedAt === null || !Number.isNaN(Date.parse(repo.updatedAt)));
    const { status, tags, weeks } = await api('GET', `/repos/${repo.id}/metrics`);
    assert.equal(status, 200);
    assert.equal(tags.reduce((sum, m) => sum + m.count, 0), 1);
    assert.ok(weeks.reduce((sum, w) => sum + w.commits, 0) <= 1);
    await api('DELETE', `/repos/${repo.id}`);
  }
});

test('a guidance file that is not UTF-8 is reported and left alone', async (t) => {
  const { api, add } = await start(t);
  const root = tempRepo(t);
  const url = `/repos/${(await add(root)).id}/guidance`;
  for (const bytes of [Buffer.from('caf\u00e9\n', 'latin1'), Buffer.from('\ufeffrules', 'utf16le'), Buffer.from('rules', 'utf16le')]) {
    write(root, { '.opencant/rules.md': bytes });
    assert.deepEqual((await api('GET', url)).rules, { text: null, exists: true, notUtf8: true });
    for (const rules of ['new', '']) {
      const { status, error } = await api('PUT', url, { rules, learnings: 'x' });
      assert.equal(status, 409);
      assert.match(error, /not UTF-8.*untouched/);
    }
    assert.deepEqual(fs.readFileSync(path.join(root, '.opencant/rules.md')), bytes);
    assert.ok(!fs.existsSync(path.join(root, '.opencant/learnings.md')));
  }
});

test('network and device paths are refused before anything touches them', async (t) => {
  const { api } = await start(t);
  const touched = [];
  for (const name of ['statSync', 'lstatSync', 'existsSync', 'readdirSync']) {
    const original = fs[name];
    t.mock.method(fs, name, (p, ...rest) => {
      touched.push(slashes(String(p)));
      return original(p, ...rest);
    });
  }
  for (const bad of ['\\\\host.invalid\\share\\x', '//host.invalid/share/x', '/\\host.invalid/x', '\\\\.\\C:\\', '\\\\?\\C:\\x']) {
    const { status, error } = await api('POST', '/repos', { path: bad });
    assert.equal(status, 400, bad);
    assert.match(error, /network/);
  }
  assert.deepEqual(touched.filter((p) => p.startsWith('//')), []);
});

test('a repository whose work tree git puts on a network path is not added', async (t) => {
  const { api, add } = await start(t);
  const later = tempRepo(t);
  const registered = await add(later);
  const root = tempRepo(t);
  for (const dir of [root, later]) git(dir, 'config', 'core.worktree', '//opencant-test.invalid/share/x');
  const { status, error } = await api('POST', '/repos', { path: root });
  assert.equal(status, 400, error);
  assert.match(error, /work tree is on a network path/);
  assert.deepEqual((await api('GET', '/repos')).repos, [registered]);
  const synced = await api('POST', '/repos/sync');
  assert.deepEqual([synced.repos[0].missing, synced.failed], [true, []]);
});

test('a path in a submodule is not found', async (t) => {
  const { api, add } = await start(t);
  const root = tempRepo(t);
  git(root, '-c', 'protocol.file.allow=always', 'submodule', 'add', tempRepo(t), 'sub');
  const repo = await add(root);
  for (const name of ['sub', 'sub/a.js', 'sub/none.js']) assert.equal((await api('GET', `/repos/${repo.id}/file?path=${name}&line=1`)).status, 404, name);
});

test('the cap keeps the newest completed run of each kind', async (t) => {
  const { api, add, store } = await start(t);
  const repo = await add(tempRepo(t));
  const id = (i) => `20260101T0000000${String(i).padStart(2, '0')}Z-00000000`;
  store.saveRun(storedRun(repo, { id: id(0), kind: 'review', findings: [finding({ title: 'old' })] }));
  store.saveRun(storedRun(repo, { id: id(1), kind: 'review', findings: [finding()] }));
  for (let i = 2; i < 57; i++) store.saveRun(storedRun(repo, { id: id(i) }));
  assert.deepEqual([...store.runs(repo.id)].map((r) => r.id), [...Array.from({ length: 50 }, (_, i) => id(56 - i)), id(1)]);
  assert.deepEqual((await api('GET', '/findings')).findings.map((f) => f.title), ['model bug']);
  // Failed runs do not push the newest completed secrets run out.
  for (let i = 57; i < 99; i++) store.saveRun(storedRun(repo, { id: id(i), status: 'failed' }));
  for (let i = 10; i < 30; i++) store.saveRun(storedRun(repo, { id: id(i).replace('T00', 'T01'), status: 'failed' }));
  assert.deepEqual([...store.runs(repo.id)].slice(50).map((r) => r.id), [id(56), id(1)]);
});

test('the options of a review reach the change collection and the model', async (t) => {
  const seen = [];
  const { add, run } = await start(t, {
    makeStage: (options) => async (prompt, schema) => {
      seen.push({ prompt, model: options.model, effort: options.effort });
      return fakeModel()()(prompt, schema);
    },
  });
  const root = tempRepo(t, { 'a.js': 'one\n', 'b.js': 'one\n' });
  git(root, 'branch', 'start');
  write(root, { 'committed.js': 'x\n' });
  git(root, 'add', '.');
  git(root, 'commit', '-m', 'more');
  write(root, { 'a.js': 'staged\n' });
  git(root, 'add', '.');
  write(root, { 'b.js': 'unstaged\n' });
  const repo = await add(root);
  for (const [options, names] of [
    [{}, ['a.js', 'b.js']],
    [{ mode: 'staged', model: 'other-model', effort: 'max' }, ['a.js']],
    [{ mode: 'base', base: 'start' }, ['a.js', 'b.js', 'committed.js']],
  ]) {
    seen.length = 0;
    await run(repo, { kind: 'review', ...options });
    assert.equal(seen.length, 1);
    assert.deepEqual([...seen[0].prompt.matchAll(/^diff --git a\/(\S+)/gm)].map((m) => m[1]).sort(), names);
    assert.deepEqual([seen[0].model, seen[0].effort], [options.model ?? 'claude-opus-5-6', options.effort ?? 'medium']);
  }
});

test('the report file name is safe whatever the repository is called', async (t) => {
  const { raw, add, store, token } = await start(t);
  const repo = await add(tempRepo(t));
  store.updateRepo(repo.id, { name: 'a"; x="b/../c\\d\r\nX-Evil: 1' });
  const res = await raw('GET', `/api/report?repo=${repo.id}`, { headers: { 'X-OpenCAnt-Token': token } });
  assert.equal(res.status, 200);
  assert.match(res.headers['content-disposition'], /^attachment; filename="opencant-report-a___x__b_.._c_d__X-Evil__1-\d{4}-\d\d-\d\d\.html"$/);
  assert.equal(res.headers['x-evil'], undefined);
});

test('review settings have defaults, are checked like run options, and are replaced as a whole', async (t) => {
  const { api, add, home } = await start(t);
  const root = tempRepo(t);
  const repo = await add(root);
  const url = `/repos/${repo.id}/config`;
  const first = { status: 200, securityOnly: false, exclude: [], model: '', effort: '' };
  assert.deepEqual(await api('GET', url), first);
  const full = { securityOnly: true, exclude: ['gen/**'], model: 'other-model', effort: 'low' };
  assert.deepEqual(await api('PUT', url, full), { status: 200, ...full });
  assert.deepEqual(await api('GET', url), { status: 200, ...full });
  // Kept with the registry, not sent with the list, and not in the repository.
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(home, 'repos.json'), 'utf8'))[0].config, full);
  assert.deepEqual((await api('GET', '/repos')).repos, [repo]);
  assert.equal(git(root, 'status', '--porcelain'), '');

  for (const bad of [
    { securityOnly: 'yes' }, { securityOnly: null }, { exclude: 'gen' }, { exclude: [' '] }, { exclude: ['../x'] }, { exclude: ['C:/x'] }, { exclude: ['a\0b'] },
    { model: ' ' }, { model: 'a\nb' }, { model: null }, { model: 0 }, { effort: 'huge' }, { effort: null }, { effort: false }, { ...full, kind: 'review' }, { other: 1 },
  ]) assert.equal((await api('PUT', url, bad)).status, 400, JSON.stringify(bad));
  assert.deepEqual(await api('GET', url), { status: 200, ...full });

  assert.deepEqual(await api('PUT', url, { effort: 'max' }), { ...first, effort: 'max' });
  assert.equal((await api('POST', '/repos/sync')).failed.length, 0);
  assert.equal((await api('GET', url)).effort, 'max');
  await api('DELETE', `/repos/${repo.id}`);
  assert.equal((await api('GET', url)).status, 404);
  await add(root);
  assert.deepEqual(await api('GET', url), first);
});

test('a review takes from the review settings what the request leaves out, and a secrets scan the exclusions', async (t) => {
  const { api, add, run } = await start(t, { makeStage: fakeModel() });
  const root = tempRepo(t);
  const repo = await add(root);
  write(root, { 'a.js': 'two\n', 'gen/b.js': 'x\n' });
  const config = { securityOnly: true, exclude: ['gen/**'], model: 'other-model', effort: 'low' };
  await api('PUT', `/repos/${repo.id}/config`, config);
  const stored = await run(repo, { kind: 'review' });
  assert.deepEqual([stored.status, stored.options, stored.skipped], ['done', { mode: 'working', ...config }, [{ path: 'gen/b.js', reason: 'excluded' }]]);
  const own = { securityOnly: false, exclude: [], model: 'mine', effort: 'high' };
  assert.deepEqual((await run(repo, { kind: 'review', ...own })).options, { mode: 'working', ...own });
  assert.deepEqual((await run(repo, { kind: 'review', effort: 'max' })).options, { mode: 'working', ...config, effort: 'max' });
  assert.deepEqual((await run(repo, { kind: 'secrets' })).options, { mode: 'working', exclude: ['gen/**'] });
  assert.deepEqual((await run(repo, { kind: 'secrets', exclude: [] })).options, { mode: 'working', exclude: [] });
  await api('PUT', `/repos/${repo.id}/config`, {});
  assert.deepEqual((await run(repo, { kind: 'review' })).options, { mode: 'working', securityOnly: false, exclude: [], model: 'claude-opus-5-6', effort: 'medium' });
});

test('the board, timeline and settings endpoints need the token', async (t) => {
  const { raw, token } = await start(t);
  const repo = '/api/repos/0123456789abcdef';
  for (const [method, target, status] of [['GET', '/api/pulls', 200], ['GET', `${repo}/pulls/1/timeline`, 404], ['GET', `${repo}/config`, 404], ['PUT', `${repo}/config`, 404]]) {
    const json = { 'Content-Type': 'application/json' };
    assert.equal((await raw(method, target, { headers: json })).status, 401, target);
    assert.equal((await raw(method, target, { headers: { ...json, 'X-OpenCAnt-Token': token } })).status, status, target);
  }
});

const FULL_FILES = { 'old.js': 'one\ntwo\n', 'src/b.js': 'three\n', 'gen/c.js': 'four\n', 'package-lock.json': '{}\n' };
/** A makeStage that records the files and options it is given, and reports a security and a quality finding in old.js. */
const fullModel = (seen) => (options) => async (prompt, schema) => {
  if (schema.properties.verdicts) return { verdicts: [0, 1].map((index) => ({ index, keep: true, reason: '' })) };
  seen.push({ files: [...prompt.matchAll(/^diff --git a\/(\S+)/gm)].map((m) => m[1]), prompt, model: options.model, trackedOnly: options.trackedOnly });
  return { findings: [finding({ file: 'old.js', category: 'security', severity: 'minor', title: 'hole' }), finding({ file: 'old.js', category: 'quality' })] };
};

test('a full scan of a local repository sends every file of the last commit and records what it looked at', async (t) => {
  const seen = [];
  const { api, add, run } = await start(t, { makeStage: fullModel(seen) });
  const root = tempRepo(t, FULL_FILES);
  for (let i = 0; i < 3; i++) git(root, 'commit', '--allow-empty', '-m', 'later');
  const repo = await add(root);
  write(root, { 'old.js': 'uncommitted\n', 'new.js': 'x\n' });
  const url = `/repos/${repo.id}`;
  assert.deepEqual(await api('GET', `${url}/scans`), { status: 200, scans: [], latest: null });
  const commit = git(root, 'rev-parse', 'HEAD').trim();
  const branch = git(root, 'branch', '--show-current').trim();
  const limits = { files: 200, bytes: 1.5 * 1024 * 1024 };
  assert.deepEqual(await api('GET', `${url}/full-preview`), { status: 200, downloaded: true, branch, commit, totals: { files: 3, bytes: 19, lines: 4, skipped: { generated: 1 } }, limits });
  assert.deepEqual((await api('GET', '/state')).scanLimits, limits);
  assert.deepEqual(seen, []);

  const first = await run(repo, { kind: 'review', mode: 'full' });
  assert.deepEqual([first.status, first.errors, first.commit, first.branch], ['done', [], commit, branch]);
  assert.deepEqual(first.totals, { files: 3, bytes: 19, lines: 4, skipped: { generated: 1 } });
  assert.deepEqual(first.options, { mode: 'full', exclude: [], securityOnly: false, model: 'claude-opus-5-6', effort: 'medium' });
  assert.deepEqual([first.progress[0], first.skipped], ['Full review: 3 file(s), 0.0 KB, to send to the Claude API; 1 file(s) skipped', [{ path: 'package-lock.json', reason: 'generated' }]]);
  assert.deepEqual(seen.map((s) => s.files.sort()), [['gen/c.js', 'old.js', 'src/b.js']]);
  assert.match(seen[0].prompt, /^\+two$/m);
  assert.doesNotMatch(seen[0].prompt, /uncommitted/);
  assert.deepEqual((await api('GET', `/findings?repo=${repo.id}`)).findings.map((f) => f.title), ['model bug', 'hole']);

  await api('PUT', `${url}/config`, { securityOnly: true, exclude: ['gen/**'], model: 'other-model', effort: 'low' });
  assert.deepEqual((await api('GET', `${url}/full-preview`)).totals, { files: 2, bytes: 14, lines: 3, skipped: { generated: 1, excluded: 1 } });
  const second = await run(repo, { kind: 'review', mode: 'full' });
  assert.deepEqual([second.options, second.totals.files, second.findings.map((f) => f.title), seen[1].model], [{ mode: 'full', exclude: ['gen/**'], securityOnly: true, model: 'other-model', effort: 'low' }, 2, ['hole'], 'other-model']);
  const third = await run(repo, { kind: 'review', mode: 'full', exclude: [], securityOnly: false });
  assert.deepEqual([third.options.model, third.totals.files, third.findings.length], ['other-model', 3, 2]);

  // Other runs are not full scans.
  await run(repo, { kind: 'secrets' });
  await run(repo, { kind: 'review' });
  const { scans, latest } = await api('GET', `${url}/scans`);
  assert.deepEqual(scans.map((s) => s.runId), [third.id, second.id, first.id]);
  assert.deepEqual(latest, scans[0]);
  assert.deepEqual(scans[1], {
    runId: second.id, startedAt: second.startedAt, finishedAt: second.finishedAt, status: 'done', branch, commit, files: 2, lines: 3, skippedCount: 2,
    exclude: ['gen/**'], counts: { critical: 0, major: 0, minor: 1 }, securityCount: 1, qualityCount: 0, risk: second.risk, errorCount: 0,
  });
  assert.deepEqual([latest.securityCount, latest.qualityCount], [1, 1]);
  for (const bad of [{ kind: 'secrets', mode: 'full' }, { kind: 'review', mode: 'full', base: 'x' }, { kind: 'review', target: 'full' }]) assert.equal((await api('POST', `${url}/runs`, bad)).status, 400);
});

test('the list of full scans has running and failed ones, and the latest completed one', async (t) => {
  const { api, add, store, raw } = await start(t);
  const repo = await add(tempRepo(t));
  const full = (over) => {
    const run = storedRun(repo, { id: `20260101T00000000${over.n}Z-00000000`, kind: 'review', options: { mode: 'full', exclude: [] }, commit: 'a'.repeat(40), branch: null, totals: { files: 1, bytes: 4, lines: 1, skipped: {} }, ...over });
    store.saveRun(run);
    return run;
  };
  const done = full({ n: 1, errors: ['part'] });
  full({ n: 2, status: 'failed', errors: ['no'], commit: undefined, branch: undefined, totals: undefined });
  full({ n: 3, status: 'running', finishedAt: null, commit: undefined, branch: undefined, totals: undefined });
  const { scans, latest } = await api('GET', `/repos/${repo.id}/scans`);
  assert.deepEqual(scans.map((s) => [s.status, s.commit, s.files, s.lines, s.skippedCount]), [['running', null, null, null, null], ['failed', null, null, null, null], ['done', 'a'.repeat(40), 1, 1, 0]]);
  assert.deepEqual([latest.runId, latest.branch, latest.errorCount], [done.id, null, 1]);
  for (const name of ['scans', 'full-preview']) {
    assert.equal((await raw('GET', `/api/repos/${repo.id}/${name}`)).status, 401);
    assert.equal((await api('GET', `/repos/0123456789abcdef/${name}`)).status, 404);
  }
});

test('a full scan that fails keeps what it looked at, and one over the limits says so', async (t) => {
  const { api, add, run } = await start(t, { makeStage: () => async () => Promise.reject(new Error('offline')) });
  const files = Object.fromEntries(Array.from({ length: 720 }, (_, i) => [`f${String(i).padStart(3, '0')}.js`, 'x\n']));
  const repo = await add(tempRepo(t, files));
  const totals = { files: 200, bytes: 400, lines: 200, skipped: { 'over the full-review limit': 520 } };
  assert.deepEqual((await api('GET', `/repos/${repo.id}/full-preview`)).totals, totals);
  const failed = await run(repo, { kind: 'review', mode: 'full' });
  assert.deepEqual([failed.status, failed.totals, failed.skipped.length, failed.skippedMore], ['failed', totals, 500, 20]);
  const { scans, latest } = await api('GET', `/repos/${repo.id}/scans`);
  assert.deepEqual([scans[0].files, scans[0].skippedCount, latest], [200, 520, null]);
});
