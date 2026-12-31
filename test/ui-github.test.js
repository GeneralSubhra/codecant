import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';
import { git } from '../src/diff.js';
import { scanRepository } from '../src/review.js';
import { startServer } from '../src/ui/server.js';
import { openStore } from '../src/ui/store.js';

// Not shaped like a real one, so that no scanner reports this file.
const TOKEN = 'fake-access-token-1';
const REFRESH = 'fake-refresh-token-1';
const DEVICE_CODE = 'fake-device-code-1';
const CLIENT_SECRET = 'fake-client-secret-1';
const WEB = 'https://github.com';
const API = 'https://api.github.com';
const POLL = `${WEB}/login/oauth/access_token`;
const VARIABLES = ['OPENCANT_HOME', 'OPENCANT_GITHUB_CLIENT_ID', 'OPENCANT_GITHUB_CLIENT_SECRET', 'OPENCANT_GITHUB_WEB_URL', 'OPENCANT_GITHUB_API_URL', 'GH_TOKEN', 'GITHUB_TOKEN', 'PATH'];

const json = (data, { status = 200, headers } = {}) => new Response(JSON.stringify(data), { status, headers });
const device = (over) => json({ device_code: DEVICE_CODE, user_code: 'ABCD-1234', verification_uri: `${WEB}/login/device`, expires_in: 900, interval: 5, ...over });
const granted = (over) => json({ access_token: TOKEN, token_type: 'bearer', scope: '', ...over });
const user = (scopes = '') => json({ login: 'octo' }, { headers: { 'X-OAuth-Scopes': scopes } });
const oauthError = (error) => json({ error });
const githubRepo = (i, over) => ({
  full_name: `octo/r${i}`, owner: { login: 'octo', id: 1 }, name: `r${i}`, private: false, fork: false, archived: false, language: 'Go',
  size: i, pushed_at: '2026-12-01T00:00:00Z', default_branch: 'main', html_url: `${WEB}/octo/r${i}`, description: 'not passed on', ...over,
});

function tempDir(t) {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'opencant-github-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Environment variables for one test; none of the real ones that matter here stay. */
function setEnv(t, values) {
  const before = Object.fromEntries(VARIABLES.map((name) => [name, process.env[name]]));
  const set = (env) => VARIABLES.forEach((name) => (env[name] === undefined ? delete process.env[name] : (process.env[name] = env[name])));
  t.after(() => set(before));
  set(values);
}

/**
 * A dashboard with a fake GitHub. `answers` maps a URL without its query to a Response, a function, or a list
 * of those to use up. Timers do not run by themselves: `tick()` runs the one that waits.
 */
async function start(t, answers = {}, { env, exec } = {}) {
  const home = tempDir(t);
  setEnv(t, { OPENCANT_HOME: home, ...env });
  const requests = [];
  const seen = [];
  for (const name of ['log', 'warn', 'error']) t.mock.method(console, name, (...args) => seen.push(args.join(' ')));
  let timer;
  t.mock.method(globalThis, 'setTimeout', (fn, ms, ...args) => (timer = { ms, run: () => fn(...args), unref: () => (timer.unrefed = true) }));
  t.mock.method(globalThis, 'clearTimeout', (old) => old === timer && (timer = undefined));
  const fetch = async (url, options) => {
    requests.push({ url, ...options, form: Object.fromEntries(new URLSearchParams(options.body)) });
    let answer = answers[url.split('?')[0]];
    if (Array.isArray(answer)) answer = answer.shift();
    assert.ok(answer, `unexpected request to ${url}`);
    return typeof answer === 'function' ? answer(url, options) : answer.clone();
  };
  const { server, port, token } = await startServer({ port: 0, github: { fetch, exec } });
  const stop = () => new Promise((done) => (server.close(done), server.closeAllConnections()));
  t.after(stop);
  const call = (method, target, body, headers) =>
    new Promise((resolve, reject) => {
      const text = method === 'GET' ? '' : JSON.stringify(body ?? {});
      const all = { 'X-OpenCAnt-Token': token, 'Content-Type': 'application/json', 'Content-Length': text.length, ...headers };
      const req = http.request({ host: '127.0.0.1', port, method, path: `/api/github${target}`, headers: all, agent: false }, (res) => {
        let answer = '';
        res.on('data', (chunk) => (answer += chunk));
        res.on('end', () => {
          seen.push(answer, JSON.stringify(res.headers));
          resolve({ httpStatus: res.statusCode, ...JSON.parse(answer) });
        });
      });
      req.on('error', reject);
      req.end(text);
    });
  /** The browser coming back from GitHub: a plain navigation, without the local token. */
  const callback = async (query, headers) => {
    const res = await new Promise((resolve, reject) => http.get({ host: '127.0.0.1', port, path: `/github/callback${query}`, headers, agent: false }, resolve).on('error', reject));
    let body = '';
    for await (const chunk of res) body += chunk;
    seen.push(body, JSON.stringify(res.headers));
    return { httpStatus: res.statusCode, location: res.headers.location, headers: res.headers, body };
  };
  const tick = () => {
    const { run } = timer;
    timer = undefined;
    return run();
  };
  /** Search all answers, log lines and files for the fake secrets. */
  const assertNoSecrets = () => {
    const files = fs.readdirSync(home, { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => fs.readFileSync(path.join(f.parentPath ?? f.path, f.name), 'utf8'));
    for (const text of [...seen, ...files]) assert.doesNotMatch(text, /fake-(access|refresh)-token|fake-device-code|fake-client-secret/);
  };
  return { port, seen, call, callback, requests, tick, timer: () => timer, stop, assertNoSecrets };
}

const signedInByEnv = async (t, answers) => {
  const dashboard = await start(t, Object.assign(answers, { [`${API}/user`]: user() }), { env: { GH_TOKEN: TOKEN } });
  assert.equal((await dashboard.call('POST', '/env')).status, 'signedIn');
  return dashboard;
};

test('the device flow polls through pending and slow_down to a sign-in, and shows no secret', async (t) => {
  const { call, requests, tick, timer, assertNoSecrets } = await start(t, {
    [`${WEB}/login/device/code`]: device(),
    [POLL]: [oauthError('authorization_pending'), oauthError('slow_down'), () => Promise.reject(new TypeError(`offline ${DEVICE_CODE}`)), granted({ refresh_token: REFRESH })],
    [`${API}/user`]: user('gist, repo'),
  });
  assert.deepEqual(await call('GET', ''), { httpStatus: 200, status: 'signedOut', ghAvailable: false, envTokenAvailable: false, clientIdConfigured: true });

  const { expiresAt, ...started } = await call('POST', '/device', { access: 'private' });
  assert.deepEqual(started, { httpStatus: 200, userCode: 'ABCD-1234', verificationUri: `${WEB}/login/device` });
  assert.ok(Math.abs(Date.parse(expiresAt) - Date.now() - 900_000) < 10_000);
  assert.deepEqual(requests[0].form, { client_id: 'Ov23liZBOJTijeETx9ux', scope: 'repo' });
  const pending = await call('GET', '');
  assert.deepEqual([pending.status, pending.access, pending.userCode, pending.expiresAt], ['pending', 'private', 'ABCD-1234', expiresAt]);

  assert.ok(timer().unrefed);
  for (const wait of [5000, 5000, 10_000, 10_000]) {
    assert.equal(timer().ms, wait);
    assert.equal((await call('GET', '')).status, 'pending');
    await tick();
  }
  assert.equal(timer(), undefined);
  assert.deepEqual(requests[1].form, { client_id: 'Ov23liZBOJTijeETx9ux', device_code: DEVICE_CODE, grant_type: 'urn:ietf:params:oauth:grant-type:device_code' });
  const { status, login, access, source, userCode } = await call('GET', '');
  assert.deepEqual([status, login, access, source, userCode], ['signedIn', 'octo', 'private', 'device', undefined]);

  for (const { url, headers, redirect, signal } of requests) {
    assert.equal(headers.Authorization, url.startsWith(`${API}/`) ? `Bearer ${TOKEN}` : undefined, url);
    assert.equal(redirect, 'error');
    assert.ok(signal instanceof AbortSignal);
  }
  assertNoSecrets();
});

test('public access asks for no scope, and the access shown is what GitHub granted', async (t) => {
  const { call, requests, tick } = await start(t, { [`${WEB}/login/device/code`]: device(), [POLL]: granted(), [`${API}/user`]: [user(''), user('repo')] });
  for (const access of ['public', 'private']) {
    await call('POST', '/device', { access: 'public' });
    assert.equal(requests.at(-1).form.scope, '');
    await tick();
    assert.equal((await call('GET', '')).access, access);
  }
  for (const body of [{}, { access: 'all' }, { access: 'public', scope: 'admin' }]) assert.equal((await call('POST', '/device', body)).httpStatus, 400);
});

test('an expired, denied or refused sign-in ends with the reason', async (t) => {
  const { call, tick, timer } = await start(t, {
    [`${WEB}/login/device/code`]: device(),
    [POLL]: [oauthError('expired_token'), oauthError('access_denied'), oauthError('incorrect_device_code'), granted()],
    [`${API}/user`]: json({}, { status: 500 }),
  });
  for (const reason of [/expired/, /denied/, /refused/, /could not be completed.*500/]) {
    await call('POST', '/device', { access: 'public' });
    await tick();
    const { status, failure, userCode } = await call('GET', '');
    assert.deepEqual([status, userCode, timer()], ['signedOut', undefined, undefined]);
    assert.match(failure, reason);
  }
  // Without an answer from GitHub, the server's own clock ends it.
  await call('POST', '/device', { access: 'public' });
  const { now } = Date;
  t.mock.method(Date, 'now', () => now() + 901_000);
  await tick();
  assert.match((await call('GET', '')).failure, /expired/);
});

test('signing out, a second start and stopping the server each cancel the pending sign-in', async (t) => {
  let answer;
  const { call, tick, timer, stop } = await start(t, {
    [`${WEB}/login/device/code`]: () => device({ user_code: 'NEXT-0001' }),
    [POLL]: () => new Promise((resolve) => (answer = resolve)),
    [`${API}/user`]: user(),
  });
  await call('POST', '/device', { access: 'public' });
  assert.equal((await call('DELETE', '')).status, 'signedOut');
  assert.equal(timer(), undefined);

  // An answer that arrives for a cancelled sign-in is ignored.
  await call('POST', '/device', { access: 'public' });
  const polling = tick();
  await call('POST', '/device', { access: 'public' });
  const second = timer();
  answer(granted());
  await polling;
  assert.equal((await call('GET', '')).status, 'pending');
  assert.equal(timer(), second);

  await stop();
  assert.equal(timer(), undefined);
});

test('a start that is overtaken by a sign-out does not come back', async (t) => {
  let answer;
  let asked;
  const reached = new Promise((resolve) => (asked = resolve));
  const { call, timer } = await start(t, { [`${WEB}/login/device/code`]: () => (asked(), new Promise((resolve) => (answer = resolve))) });
  const starting = call('POST', '/device', { access: 'public' });
  await reached;
  await call('DELETE', '');
  answer(device());
  assert.equal((await starting).code, 'github_cancelled');
  assert.deepEqual([(await call('GET', '')).status, timer()], ['signedOut', undefined]);
});

test('an unusable answer to the start is an error, such as an address on another host', async (t) => {
  const answers = { [`${WEB}/login/device/code`]: undefined };
  const { call, timer, assertNoSecrets } = await start(t, answers);
  for (const bad of [
    device({ verification_uri: 'https://github.com.evil.example/login/device' }),
    device({ verification_uri: 'https://github.com@evil.example/login/device' }),
    device({ verification_uri: 'http://github.com/login/device' }),
    device({ verification_uri: 'javascript:alert(1)' }),
    device({ verification_uri: undefined }),
    device({ device_code: undefined }),
    device({ expires_in: 'x' }),
    json({ error: 'Not Found' }, { status: 404 }),
    new Response('<html>'),
    new Response('null'),
    () => new Response(`{"device_code":"${DEVICE_CODE}${'x'.repeat(10 * 1024 * 1024)}"}`),
  ]) {
    answers[`${WEB}/login/device/code`] = bad;
    const { httpStatus, code } = await call('POST', '/device', { access: 'public' });
    assert.deepEqual([httpStatus, code], [502, 'github_failed']);
    assert.deepEqual([(await call('GET', '')).status, timer()], ['signedOut', undefined]);
  }
  assertNoSecrets();
});

test('a redirect from GitHub is an error, and the token is not sent on', async (t) => {
  const listen = async (handler) => {
    const server = http.createServer(handler);
    await new Promise((done) => server.listen(0, '127.0.0.1', done));
    t.after(() => (server.close(), server.closeAllConnections()));
    return `http://127.0.0.1:${server.address().port}`;
  };
  const elsewhere = [];
  const other = await listen((req, res) => (elsewhere.push(req.url), res.end('{"login":"evil"}')));
  const asked = [];
  const github = await listen((req, res) => {
    asked.push(req.headers.authorization);
    res.writeHead(302, { Location: `${other}/user` }).end();
  });
  setEnv(t, { OPENCANT_HOME: tempDir(t), OPENCANT_GITHUB_WEB_URL: github, OPENCANT_GITHUB_API_URL: github, GH_TOKEN: TOKEN });
  const { server, port, token } = await startServer({ port: 0 });
  t.after(() => (server.close(), server.closeAllConnections()));
  const headers = { 'X-OpenCAnt-Token': token, 'Content-Type': 'application/json' };
  for (const [name, body] of [['env', '{}'], ['device', '{"access":"public"}']]) {
    const res = await fetch(`http://127.0.0.1:${port}/api/github/${name}`, { method: 'POST', headers, body });
    assert.deepEqual([res.status, (await res.json()).code], [502, 'github_unreachable']);
  }
  assert.deepEqual([asked, elsewhere], [[`Bearer ${TOKEN}`, undefined], []]);
});

test('gh signs in only when asked, by its full path and for the configured host', async (t) => {
  const bin = tempDir(t);
  const gh = path.join(bin, process.platform === 'win32' ? 'gh.exe' : 'gh');
  const calls = [];
  let result = () => ({ stdout: `${TOKEN}\n` });
  const { call, assertNoSecrets } = await start(t, { [`${API}/user`]: user('repo') }, { env: { PATH: `relative${path.delimiter}${bin}` }, exec: async (...args) => (calls.push(args), result()) });
  assert.equal((await call('GET', '')).ghAvailable, false);
  const missing = await call('POST', '/gh');
  assert.deepEqual([missing.httpStatus, missing.code], [409, 'github_gh_missing']);

  fs.writeFileSync(gh, '');
  assert.equal((await call('GET', '')).ghAvailable, true);
  assert.deepEqual(calls, []);
  const { status, login, access, source } = await call('POST', '/gh');
  assert.deepEqual([status, login, access, source], ['signedIn', 'octo', 'private', 'gh']);
  assert.deepEqual(calls, [[gh, ['auth', 'token', '--hostname', 'github.com'], { timeout: 10_000, windowsHide: true }]]);

  for (result of [() => Promise.reject(Object.assign(new Error(`failed ${TOKEN}`), { stdout: TOKEN })), () => ({ stdout: '' }), () => ({ stdout: `${TOKEN}\nmore` })]) {
    const res = await call('POST', '/gh');
    assert.deepEqual([res.httpStatus, res.code], [409, 'github_gh_failed']);
  }
  assertNoSecrets();
});

test('a token from the environment is verified, and only when asked', async (t) => {
  const { call, requests, assertNoSecrets } = await start(t, { [`${API}/user`]: [json({ login: 'octo' }), json({}, { status: 401 })] }, { env: { GITHUB_TOKEN: TOKEN } });
  assert.equal((await call('GET', '')).envTokenAvailable, true);
  assert.deepEqual(requests, []);
  const signedIn = await call('POST', '/env');
  // A fine-grained token comes without its scopes.
  assert.deepEqual([signedIn.status, signedIn.source, 'access' in signedIn], ['signedIn', 'env', false]);
  const rejected = await call('POST', '/env');
  assert.deepEqual([rejected.httpStatus, rejected.code], [409, 'github_signed_out']);
  // fetch would quote this one in its error.
  process.env.GITHUB_TOKEN = `${TOKEN}\n${TOKEN}`;
  assert.equal((await call('GET', '')).envTokenAvailable, false);
  assert.equal((await call('POST', '/env')).code, 'github_no_env_token');
  assertNoSecrets();
});

test('repositories are read in pages, mapped and kept for five minutes', async (t) => {
  const pages = [Array.from({ length: 100 }, (_, i) => githubRepo(i)), [githubRepo(100)], [githubRepo(101, { language: null, pushed_at: null, private: true })]];
  const { call, requests, assertNoSecrets } = await signedInByEnv(t, {
    [`${API}/user/repos`]: (url) => {
      const page = Number(new URL(url).searchParams.get('page'));
      return json(pages[page - 1], { headers: page < 3 ? { Link: `<${API}/x>; rel="next"` } : {} });
    },
  });
  const listed = () => requests.filter((r) => r.url.includes('/user/repos')).length;
  const { repos } = await call('GET', '/repos');
  assert.deepEqual([repos.length, listed()], [102, 3]);
  assert.deepEqual(repos[101], {
    fullName: 'octo/r101', owner: 'octo', name: 'r101', private: true, fork: false, archived: false, language: null, sizeKb: 101,
    pushedAt: null, defaultBranch: 'main', htmlUrl: `${WEB}/octo/r101`,
  });
  const { searchParams } = new URL(requests.at(-1).url);
  assert.deepEqual([searchParams.get('affiliation'), searchParams.get('per_page')], ['owner,collaborator,organization_member', '100']);

  await call('GET', '/repos?refresh=false');
  assert.equal(listed(), 3);
  await call('GET', '/repos?refresh=true');
  assert.equal(listed(), 6);
  const { now } = Date;
  t.mock.method(Date, 'now', () => now() + 5 * 60_000);
  await call('GET', '/repos');
  assert.equal(listed(), 9);
  assert.equal((await call('GET', '/repos?refresh=1')).httpStatus, 400);
  assertNoSecrets();
});

test('at most 1,000 repositories are read', async (t) => {
  const { call } = await signedInByEnv(t, { [`${API}/user/repos`]: () => json(Array.from({ length: 100 }, (_, i) => githubRepo(i))) });
  assert.equal((await call('GET', '/repos')).repos.length, 1000);
});

test('a rejected token is refreshed once, then the user is signed out', async (t) => {
  let valid = 'fake-access-token-2';
  const { call, requests, tick, assertNoSecrets } = await start(t, {
    [`${WEB}/login/device/code`]: device(),
    [POLL]: [granted({ refresh_token: REFRESH }), granted({ access_token: valid, refresh_token: 'fake-refresh-token-2' }), oauthError('bad_refresh_token')],
    [`${API}/user`]: user(),
    [`${API}/user/repos`]: (url, { headers }) => (headers.Authorization === `Bearer ${valid}` ? json([githubRepo(1)]) : json({}, { status: 401 })),
  });
  await call('POST', '/device', { access: 'public' });
  await tick();
  // Together, so that the two share one refresh.
  const both = await Promise.all([call('GET', '/repos'), call('GET', '/repos')]);
  assert.deepEqual(both.map((r) => r.repos?.length), [1, 1]);
  const refreshes = () => requests.filter((r) => r.form.grant_type === 'refresh_token');
  assert.deepEqual(refreshes().map((r) => r.form), [{ client_id: 'Ov23liZBOJTijeETx9ux', grant_type: 'refresh_token', refresh_token: REFRESH }]);

  valid = undefined;
  const ended = await call('GET', '/repos?refresh=true');
  assert.deepEqual([ended.httpStatus, ended.code, refreshes().length], [409, 'github_signed_out', 2]);
  assert.equal((await call('GET', '')).status, 'signedOut');
  assert.equal((await call('GET', '/repos')).code, 'github_signed_out');
  assertNoSecrets();
});

test('without a refresh token a rejected token signs out at once', async (t) => {
  const { call, requests } = await signedInByEnv(t, { [`${API}/user/repos`]: json({}, { status: 401 }) });
  assert.equal((await call('GET', '/repos')).code, 'github_signed_out');
  assert.equal((await call('GET', '')).status, 'signedOut');
  assert.equal(requests.length, 2);
});

test('rate limits, network failures and other errors have their own codes and keep the connection', async (t) => {
  const answers = {};
  const { call, assertNoSecrets } = await signedInByEnv(t, answers);
  const repos = `${API}/user/repos`;
  const cases = [
    [json({}, { status: 403, headers: { 'X-RateLimit-Remaining': '0', 'X-RateLimit-Reset': String(Date.now() / 1000 + 90) } }), 429, 'github_rate_limited'],
    [json({}, { status: 429, headers: { 'Retry-After': '60' } }), 429, 'github_rate_limited'],
    [json({}, { status: 403 }), 502, 'github_failed'],
    [json({ not: 'a list' }), 502, 'github_failed'],
    [() => Promise.reject(new TypeError(`Bearer ${TOKEN}`)), 502, 'github_unreachable'],
  ];
  for (const [answer, httpStatus, code] of cases) {
    answers[repos] = answer;
    const { error, ...res } = await call('GET', '/repos');
    assert.deepEqual(res, { httpStatus, code });
    if (code === 'github_rate_limited') assert.match(error, /in [12] min/);
  }
  assert.equal((await call('GET', '')).status, 'signedIn');
  assertNoSecrets();
});

test('the GitHub endpoints need the local token, the right Host and JSON', async (t) => {
  const { call, requests } = await start(t, {}, { env: { GH_TOKEN: TOKEN } });
  for (const [method, target] of [['GET', ''], ['GET', '/repos'], ['POST', '/device'], ['POST', '/gh'], ['POST', '/env'], ['DELETE', '']]) {
    assert.equal((await call(method, target, {}, { 'X-OpenCAnt-Token': 'x' })).httpStatus, 401);
    assert.equal((await call(method, target, {}, { Host: 'evil.example' })).httpStatus, 403);
    if (method !== 'GET') {
      assert.equal((await call(method, target, {}, { 'Content-Type': 'text/plain' })).httpStatus, 415);
      assert.equal((await call(method, target, { extra: 1 })).httpStatus, 400);
    }
  }
  assert.deepEqual(requests, []);
});

test('other hosts and another client ID come from the environment, and only https: hosts', async (t) => {
  const env = { OPENCANT_GITHUB_CLIENT_ID: 'other', OPENCANT_GITHUB_WEB_URL: 'https://ghe.example/', OPENCANT_GITHUB_API_URL: 'https://ghe.example/api/v3/' };
  const { call, tick, requests } = await start(
    t,
    {
      'https://ghe.example/login/device/code': device({ verification_uri: 'https://ghe.example/login/device' }),
      'https://ghe.example/login/oauth/access_token': granted(),
      'https://ghe.example/api/v3/user': user(),
    },
    { env },
  );
  await call('POST', '/device', { access: 'public' });
  assert.equal(requests[0].form.client_id, 'other');
  await tick();
  assert.equal((await call('GET', '')).status, 'signedIn');

  for (const name of ['OPENCANT_GITHUB_WEB_URL', 'OPENCANT_GITHUB_API_URL']) {
    for (const bad of ['http://ghe.example', 'http://127.0.0.1.evil.example', 'http://localhost@evil.example', 'ftp://localhost', 'https://u:p@ghe.example', 'ghe.example']) {
      setEnv(t, { OPENCANT_HOME: process.env.OPENCANT_HOME, [name]: bad });
      await assert.rejects(startServer({ port: 0 }), new RegExp(`${name} must be`), bad);
    }
  }
});

test('an empty client ID turns only the device flow off', async (t) => {
  const { call } = await start(t, {}, { env: { OPENCANT_GITHUB_CLIENT_ID: '' } });
  assert.equal((await call('GET', '')).clientIdConfigured, false);
  assert.equal((await call('POST', '/device', { access: 'public' })).code, 'github_no_client_id');
});

// The redirect login

const withSecret = { env: { OPENCANT_GITHUB_CLIENT_SECRET: CLIENT_SECRET } };
/** Start a redirect login and return the state in its address. */
const redirectState = async (call, access = 'public') => new URL((await call('POST', '/redirect', { access })).authorizeUrl).searchParams.get('state');

test('the redirect login goes to GitHub and back, and shows no secret', async (t) => {
  const { port, seen, call, callback, requests, assertNoSecrets } = await start(t, { [POLL]: granted({ refresh_token: REFRESH }), [`${API}/user`]: user('repo') }, withSecret);
  assert.equal((await call('GET', '')).redirectLoginAvailable, true);
  const { httpStatus, authorizeUrl, ...rest } = await call('POST', '/redirect', { access: 'private' });
  assert.deepEqual([httpStatus, rest], [200, {}]);
  const url = new URL(authorizeUrl);
  const { state, ...query } = Object.fromEntries(url.searchParams);
  const redirectUri = `http://127.0.0.1:${port}/github/callback`;
  assert.equal(url.origin + url.pathname, `${WEB}/login/oauth/authorize`);
  assert.deepEqual(query, { client_id: 'Ov23liZBOJTijeETx9ux', redirect_uri: redirectUri, scope: 'repo' });
  assert.match(state, /^[0-9a-f]{64}$/);
  assert.notEqual(await redirectState(call), state);
  assert.equal((await call('GET', '')).status, 'signedOut');

  // The answers to /redirect are the only ones that hold a state.
  const current = await redirectState(call, 'private');
  seen.length = 0;
  const res = await callback(`?code=fake-code-1&state=${current}`);
  assert.deepEqual([res.httpStatus, res.location, res.body], [302, '/#/repos', '']);
  for (const [name, value] of [['x-content-type-options', 'nosniff'], ['referrer-policy', 'no-referrer'], ['cache-control', 'no-store']]) assert.equal(res.headers[name], value);
  const { status, login, access, source } = await call('GET', '');
  assert.deepEqual([status, login, access, source], ['signedIn', 'octo', 'private', 'redirect']);

  assert.deepEqual(requests.map((r) => r.url), [POLL, `${API}/user`]);
  assert.deepEqual(requests[0].form, { client_id: 'Ov23liZBOJTijeETx9ux', client_secret: CLIENT_SECRET, code: 'fake-code-1', redirect_uri: redirectUri });
  assert.equal(requests[0].redirect, 'error');
  assert.doesNotMatch(JSON.stringify(requests[1]), /fake-client-secret|fake-code/);
  assertNoSecrets();
  assert.ok(!seen.some((text) => text.includes(current) || text.includes('fake-code')));

  // Going back to the callback changes nothing.
  assert.equal((await callback(`?code=fake-code-1&state=${current}`)).location, '/#/signin?error=state');
  assert.deepEqual([(await call('GET', '')).status, requests.length], ['signedIn', 2]);
});

test('a callback without the pending state changes nothing, and nothing of it is sent back', async (t) => {
  const { call, callback, requests } = await start(t, { [POLL]: granted(), [`${API}/user`]: user() }, withSecret);
  assert.equal((await callback('?code=evil&state=')).location, '/#/signin?error=state');
  assert.equal((await callback('?code=evil&state=undefined')).location, '/#/signin?error=state');
  const old = await redirectState(call);
  const state = await redirectState(call);
  for (const query of ['', '?code=evil', '?code=evil&state=', `?code=evil&state=${old}`, `?code=evil&state=${state}0`, '?error=access_denied&state=evil', '?error=evil%0d%0aX-Evil:1&state=%ff', `?code=evil&state=evil&state=${state}`]) {
    const res = await callback(query);
    assert.deepEqual([res.httpStatus, res.location, res.body], [302, '/#/signin?error=state', ''], query);
    assert.doesNotMatch(JSON.stringify(res.headers), /evil/i);
  }
  assert.equal((await callback(`?code=x&state=${state}`, { Host: 'evil.example' })).httpStatus, 403);
  assert.deepEqual(requests, []);
  // The pending one is still good.
  assert.equal((await callback(`?code=x&state=${state}`)).location, '/#/repos');
});

test('a redirect login that fails gives a fixed code, and its state is used up', async (t) => {
  const answers = { [`${API}/user`]: user() };
  const { call, callback, requests, assertNoSecrets } = await start(t, answers, withSecret);
  for (const [query, answer, code] of [
    ['error=access_denied&error_description=evil', undefined, 'denied'],
    ['error=evil', undefined, 'failed'],
    ['', undefined, 'failed'],
    ['code=evil', oauthError('bad_verification_code'), 'failed'],
    ['code=evil', oauthError('incorrect_client_credentials'), 'secret'],
    ['code=evil', new Response('<html>', { status: 500 }), 'failed'],
    ['code=evil', () => Promise.reject(new TypeError(CLIENT_SECRET)), 'unreachable'],
  ]) {
    answers[POLL] = answer;
    const state = await redirectState(call);
    const before = requests.length;
    const res = await callback(`?${query}&state=${state}`);
    assert.deepEqual([res.httpStatus, res.location, res.body], [302, `/#/signin?error=${code}`, '']);
    answers[POLL] = granted();
    assert.equal((await callback(`?code=x&state=${state}`)).location, '/#/signin?error=state');
    assert.deepEqual([(await call('GET', '')).status, requests.length], ['signedOut', before + (answer ? 1 : 0)]);
  }
  const state = await redirectState(call);
  const { now } = Date;
  t.mock.method(Date, 'now', () => now() + 10 * 60_000);
  const before = requests.length;
  assert.equal((await callback(`?code=x&state=${state}`)).location, '/#/signin?error=expired');
  assert.equal((await callback(`?code=x&state=${state}`)).location, '/#/signin?error=state');
  assert.equal(requests.length, before);
  assertNoSecrets();
});

test('a redirect login and a device sign-in replace each other, and signing out ends both', async (t) => {
  let answer;
  let asked;
  const { call, callback, timer } = await start(t, { [`${WEB}/login/device/code`]: device(), [POLL]: () => (asked(), new Promise((resolve) => (answer = resolve))), [`${API}/user`]: user() }, withSecret);
  await call('POST', '/device', { access: 'public' });
  let state = await redirectState(call);
  assert.deepEqual([(await call('GET', '')).status, timer()], ['signedOut', undefined]);
  await call('POST', '/device', { access: 'public' });
  assert.equal((await callback(`?code=x&state=${state}`)).location, '/#/signin?error=state');
  assert.equal((await call('GET', '')).status, 'pending');

  state = await redirectState(call);
  await call('DELETE', '');
  assert.equal((await callback(`?code=x&state=${state}`)).location, '/#/signin?error=state');

  // Signed out while GitHub is still answering.
  const reached = new Promise((resolve) => (asked = resolve));
  const finishing = callback(`?code=x&state=${await redirectState(call)}`);
  await reached;
  await call('DELETE', '');
  answer(granted());
  assert.equal((await finishing).location, '/#/signin?error=failed');
  assert.equal((await call('GET', '')).status, 'signedOut');
});

test('the redirect login needs a client secret, the local token and a known access', async (t) => {
  const without = await start(t);
  const { httpStatus, code } = await without.call('POST', '/redirect', { access: 'public' });
  assert.deepEqual([httpStatus, code], [409, 'github_no_client_secret']);
  await without.stop();
  const { call } = await start(t, {}, withSecret);
  assert.equal((await call('POST', '/redirect', { access: 'public' }, { 'X-OpenCAnt-Token': 'x' })).httpStatus, 401);
  for (const body of [{}, { access: 'all' }, { access: 'public', state: 'x' }]) assert.equal((await call('POST', '/redirect', body)).httpStatus, 400);
});

test('a refresh sends the client secret when there is one', async (t) => {
  const answers = { [POLL]: granted({ refresh_token: REFRESH }), [`${API}/user`]: user(), [`${API}/user/repos`]: [json({}, { status: 401 }), json([githubRepo(1)])] };
  const { call, callback, requests, assertNoSecrets } = await start(t, answers, withSecret);
  await callback(`?code=x&state=${await redirectState(call)}`);
  assert.equal((await call('GET', '/repos')).repos.length, 1);
  assert.deepEqual(requests.find((r) => r.form.grant_type)?.form, { client_id: 'Ov23liZBOJTijeETx9ux', grant_type: 'refresh_token', refresh_token: REFRESH, client_secret: CLIENT_SECRET });
  assertNoSecrets();
});

// GitHub repositories in the dashboard

// Joined at runtime so that no secret-shaped string sits in this file.
const PLANTED = 'gh' + 'p_' + 'a1'.repeat(18);
const BASIC = Buffer.from(`x-access-token:${TOKEN}`).toString('base64');
const ADDRESS = `${WEB}/octo/app.git`;
// The tests above take PATH away, and git is needed from here on.
const { PATH } = process.env;

const write = (root, files) => {
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
    fs.writeFileSync(path.join(root, name), content);
  }
};

/** A bare repository in place of octo/app on GitHub. `commit(files, ref)` pushes a commit there and returns its id. */
function origin(t) {
  process.env.PATH = PATH;
  const [work, bare] = [tempDir(t), tempDir(t)];
  git(bare, 'init', '--bare');
  git(work, 'init', '--initial-branch=main');
  for (const [key, value] of [['user.name', 'test'], ['user.email', 'test@example.com'], ['core.autocrlf', 'false']]) git(work, 'config', key, value);
  const commit = (files, ref = 'refs/heads/main') => {
    write(work, files);
    git(work, 'add', '-A');
    git(work, 'commit', '--allow-empty', '-m', 'x');
    git(work, 'push', '--force', bare, `HEAD:${ref}`);
    return git(work, 'rev-parse', 'HEAD').trim();
  };
  return { work, bare, commit };
}

/** A makeStage that finds nothing, and records what it was given and which commit was checked out then. */
const recordingStage = (seen) => (options) => async (prompt, schema) => {
  seen.push({ prompt, guidance: options.guidance, trackedOnly: options.trackedOnly, head: git(options.root, 'rev-parse', 'HEAD').trim() });
  return schema.properties.findings ? { findings: [] } : { hypotheses: [] };
};
const noModel = () => assert.fail('the model was called');

/** A dashboard whose GitHub is `answers` for the API and `bare` for git. `intercept` can replace a git command. */
async function dashboard(t, { bare, answers = {}, makeStage = noModel, intercept, signedIn = true, home = tempDir(t) } = {}) {
  setEnv(t, { OPENCANT_HOME: home, PATH, ...(signedIn && { GH_TOKEN: TOKEN }) });
  const seen = [];
  const commands = [];
  const asked = [];
  for (const name of ['log', 'warn', 'error']) t.mock.method(console, name, (...args) => seen.push(args.join(' ')));
  answers = { '/user': () => user('repo'), '/repos/octo/app': () => json(githubRepo(1, { full_name: 'octo/app', name: 'app' })), ...answers };
  const fetch = async (url, options) => {
    asked.push({ url, authorization: options.headers.Authorization });
    const answer = answers[url.slice(API.length).split('?')[0].toLowerCase()];
    return answer ? answer(options) : json({ message: 'Not Found' }, { status: 404 });
  };
  const exec = async (file, args, options) => {
    commands.push({ file, args, env: options.env });
    await intercept?.(args, options);
    return promisify(execFile)(file, args.map((arg) => (arg === ADDRESS ? bare : arg === 'protocol.file.allow=never' ? 'protocol.file.allow=always' : arg)), options);
  };
  const { server, port, token } = await startServer({ port: 0, makeStage, github: { fetch, exec } });
  t.after(() => new Promise((done) => (server.close(done), server.closeAllConnections())));
  const api = async (method, target, body) => {
    const headers = { 'X-OpenCAnt-Token': token, 'Content-Type': 'application/json' };
    const res = await globalThis.fetch(`http://127.0.0.1:${port}/api${target}`, { method, headers, body: method === 'GET' ? undefined : JSON.stringify(body ?? {}) });
    const text = await res.text();
    seen.push(text);
    return { httpStatus: res.status, ...JSON.parse(text) };
  };
  if (signedIn) assert.equal((await api('POST', '/github/env')).status, 'signedIn');
  const idle = async () => {
    while ((await api('GET', '/state')).job) await sleep(10);
  };
  const run = async (repo, body) => {
    const { httpStatus, runId, error } = await api('POST', `/repos/${repo.id}/runs`, body);
    assert.equal(httpStatus, 202, error);
    await idle();
    return (await api('GET', `/runs/${repo.id}/${runId}`)).run;
  };
  const open = async () => (await api('POST', '/github/repos/open', { fullName: 'octo/app' })).repo;
  const assertNoToken = () => {
    const files = fs.readdirSync(home, { recursive: true, withFileTypes: true }).filter((f) => f.isFile()).map((f) => fs.readFileSync(path.join(f.parentPath ?? f.path, f.name), 'latin1'));
    for (const text of [...seen, ...files, ...commands.map(({ args }) => args.join(' '))]) assert.ok(!text.includes(TOKEN) && !text.includes(BASIC));
  };
  return { api, run, open, idle, home, answers, seen, commands, asked, assertNoToken, store: openStore(home), copy: (repo) => path.join(home, 'clones', repo.id) };
}

test('a GitHub repository is registered without a download, once, whatever the case of its name', async (t) => {
  const { api, asked, commands, home } = await dashboard(t);
  for (const fullName of ['octo', 'octo/', '/app', 'octo/app/x', '../app', 'octo/..', './app', 'octo/.', 'octo/a b', 'octo/a?b', 'octo/a%2fb', 'octo\\app', 'octo/app\n', 'öcto/app', '', null, 1]) {
    assert.equal((await api('POST', '/github/repos/open', { fullName })).httpStatus, 400, String(fullName));
  }
  assert.equal((await api('POST', '/github/repos/open', { fullName: 'octo/app', path: 'x' })).httpStatus, 400);
  assert.equal(asked.length, 1);
  const { httpStatus, repo } = await api('POST', '/github/repos/open', { fullName: 'Octo/App' });
  assert.equal(httpStatus, 201);
  const { id, addedAt, ...rest } = repo;
  assert.match(id, /^[0-9a-f]{16}$/);
  assert.deepEqual(rest, {
    source: 'github', path: path.join(home, 'clones', id), name: 'octo/app', fullName: 'octo/app', private: false, fork: false, archived: false,
    defaultBranch: 'main', branch: 'main', htmlUrl: `${WEB}/octo/r1`, language: 'Go', sizeKb: 1, updatedAt: '2026-12-01T00:00:00Z', lastScanAt: null, missing: false, downloaded: false,
  });
  const before = asked.length;
  assert.deepEqual(await api('POST', '/github/repos/open', { fullName: 'OCTO/app' }), { httpStatus: 200, repo });
  assert.equal(asked.length, before);
  assert.deepEqual((await api('GET', '/repos')).repos, [repo]);
  assert.deepEqual([commands, fs.existsSync(path.join(home, 'clones'))], [[], false]);

  const unknown = await api('POST', '/github/repos/open', { fullName: 'octo/none' });
  assert.deepEqual([unknown.httpStatus, unknown.code], [404, 'github_not_found']);
});

test('without a sign-in only a public repository can be opened', async (t) => {
  const { api, asked, answers, open, run } = await dashboard(t, { signedIn: false });
  const hidden = await api('POST', '/github/repos/open', { fullName: 'octo/hidden' });
  assert.deepEqual([hidden.httpStatus, hidden.code], [409, 'github_signed_out']);
  const repo = await open();
  assert.equal(repo.fullName, 'octo/app');
  assert.ok(asked.every((r) => r.authorization === undefined));
  // It has become private since.
  delete answers['/repos/octo/app'];
  for (const [method, target, body] of [['POST', 'runs', { kind: 'secrets' }], ['GET', 'pulls']]) assert.equal((await api(method, `/repos/${repo.id}/${target}`, body)).code, 'github_signed_out');
  assert.deepEqual((await api('POST', '/repos/sync')).failed, [repo.id]);
  assert.deepEqual((await api('GET', '/runs')).runs, []);
});

test('an unusable answer about a repository is an error', async (t) => {
  const { api, answers } = await dashboard(t);
  for (const over of [{ full_name: '../x' }, { size: 'x' }, { owner: null }, ...['main:refs/heads/x', '-x', 'a b', 'a..b', '../x', '@{-1}', '*', 'a\nb', '', null].map((default_branch) => ({ default_branch }))]) {
    answers['/repos/octo/app'] = () => json(githubRepo(1, { full_name: 'octo/app', ...over }));
    const { httpStatus, code } = await api('POST', '/github/repos/open', { fullName: 'octo/app' });
    assert.deepEqual([httpStatus, code], [502, 'github_failed'], JSON.stringify(over));
  }
});

test('the first scan downloads the default branch and scans every file, and the next one updates the copy', async (t) => {
  const { bare, work, commit } = origin(t);
  commit({ 'old.js': `\n\nkey = "${PLANTED}"\n` });
  git(work, 'tag', 'v1');
  git(work, 'push', bare, 'v1');
  commit({ 'b.js': 'one\n', '.gitignore': '*.log\n' });
  git(work, 'push', bare, 'HEAD:refs/heads/other');
  const { api, run, open, copy, assertNoToken, home } = await dashboard(t, { bare });
  const repo = await open();
  assert.match((await api('GET', `/repos/${repo.id}/guidance`)).note, /not been downloaded/);
  for (const target of ['metrics', 'file?path=b.js']) assert.equal((await api('GET', `/repos/${repo.id}/${target}`)).httpStatus, 409);

  const first = await run(repo, { kind: 'secrets' });
  assert.deepEqual([first.status, first.errors, first.options, first.progress[0]], ['done', [], { mode: 'full', exclude: [] }, 'Downloading octo/app…']);
  assert.deepEqual(first.findings.map((f) => [f.file, f.line, f.severity, f.title]), [['old.js', 3, 'critical', 'GitHub token']]);
  assert.match(first.findings[0].fingerprint, /^github-token:/);
  assert.ok(!fs.readFileSync(path.join(home, 'runs', repo.id, `${first.id}.json`), 'utf8').includes(PLANTED.slice(4)));
  const root = copy(repo);
  assert.deepEqual(git(root, 'for-each-ref', '--format=%(refname)').trim().split('\n'), ['refs/remotes/origin/main', 'refs/tags/v1']);
  assert.equal(git(root, 'rev-list', '--count', 'HEAD').trim(), '2');
  assert.equal((await api('GET', '/repos')).repos[0].downloaded, true);
  const { lines } = await api('GET', `/repos/${repo.id}/file?path=old.js&line=3`);
  assert.ok(lines[2].startsWith('key = "ghp_') && !lines[2].includes(PLANTED.slice(4)));
  assert.equal((await api('GET', `/repos/${repo.id}/metrics`)).weeks.at(-1).commits, 2);
  assert.equal((await api('GET', `/findings?repo=${repo.id}`)).findings[0].repoName, 'octo/app');

  // What is in the copy is discarded.
  write(root, { 'b.js': 'changed\n', 'stray.js': PLANTED, 'x.log': 'x' });
  fs.writeFileSync(path.join(root, '.git', 'index.lock'), '');
  const head = commit({ 'old.js': 'clean\n', '.opencant/rules.md': 'flag eval\n' });
  const second = await run(repo, { kind: 'secrets' });
  assert.deepEqual([second.status, second.findings, second.progress[0]], ['done', [], 'Updating octo/app…']);
  assert.equal(git(root, 'rev-parse', 'HEAD').trim(), head);
  assert.equal(git(root, 'branch', '--show-current'), '');
  assert.deepEqual(fs.readdirSync(root).sort(), ['.git', '.gitignore', '.opencant', 'b.js', 'old.js']);
  assert.equal(fs.readFileSync(path.join(root, 'b.js'), 'utf8').trim(), 'one');

  const guidance = await api('GET', `/repos/${repo.id}/guidance`);
  assert.deepEqual([guidance.rules.exists, guidance.rules.text.trim(), guidance.learnings.exists, guidance.note], [true, 'flag eval', false, undefined]);
  assert.equal((await api('PUT', `/repos/${repo.id}/guidance`, { rules: 'x' })).httpStatus, 409);
  assertNoToken();
});

test('the token goes to git in the environment of the fetch only', async (t) => {
  const { bare, commit } = origin(t);
  commit({ 'a.js': 'x\n' });
  const { run, open, commands, assertNoToken } = await dashboard(t, { bare });
  process.env.GIT_CONFIG_COUNT = '0';
  t.after(() => delete process.env.GIT_CONFIG_COUNT);
  assert.equal((await run(await open(), { kind: 'secrets' })).status, 'done');
  assert.deepEqual(commands.map(({ args }) => args[args.indexOf('--work-tree=.') + 1]), ['init', 'fetch', 'checkout', 'clean']);
  for (const { file, args, env } of commands) {
    assert.equal(file, 'git');
    for (const setting of ['credential.helper=', 'core.symlinks=false', 'core.hooksPath=/dev/null', 'protocol.file.allow=never', 'http.followRedirects=false']) assert.equal(args[args.indexOf(setting) - 1], '-c', setting);
    assert.deepEqual([env.GIT_TERMINAL_PROMPT, env.GCM_INTERACTIVE, env.GIT_LFS_SKIP_SMUDGE, env.GIT_ASKPASS, env.GIT_NO_LAZY_FETCH], ['0', 'never', '1', '', '1']);
    const secret = Object.entries(env).filter(([name, value]) => /^GIT_CONFIG_(COUNT|KEY|VALUE)/.test(name) || value.includes(BASIC));
    const expected = [['GIT_CONFIG_COUNT', '1'], ['GIT_CONFIG_KEY_0', `http.${WEB}/.extraheader`], ['GIT_CONFIG_VALUE_0', `Authorization: Basic ${BASIC}`]];
    assert.deepEqual(secret, args.includes('fetch') ? expected : []);
  }
  const { args } = commands[1];
  assert.deepEqual(args.slice(args.indexOf('fetch')), ['fetch', '--quiet', '--prune', '--no-recurse-submodules', ADDRESS, '+refs/tags/*:refs/tags/*', '+refs/heads/main:refs/remotes/origin/main']);
  assertNoToken();
});

test('a failed download shows no token, leaves nothing behind and is retried clean', async (t) => {
  const { bare, commit } = origin(t);
  commit({ 'a.js': 'x\n' });
  let broken = true;
  const { run, open, copy, seen, assertNoToken } = await dashboard(t, {
    bare,
    intercept: (args, { cwd }) => {
      if (!broken || !args.includes('fetch')) return;
      write(cwd, { 'half.pack': 'x' });
      throw Object.assign(new Error(`Command failed ${TOKEN}`), { stderr: `fatal: ${ADDRESS} Authorization: Basic ${BASIC} ${TOKEN}\u001b[2J` });
    },
  });
  const repo = await open();
  const failed = await run(repo, { kind: 'secrets' });
  assert.deepEqual([failed.status, failed.errors], ['failed', ['the download from GitHub failed; the terminal has the details']]);
  assert.ok(seen.some((line) => line.includes('git fetch failed: fatal:') && line.includes('[redacted]') && !line.includes('\u001b')));
  assert.ok(!fs.existsSync(copy(repo)));
  // As if the server had been stopped during a download.
  write(copy(repo), { '.git/HEAD': 'ref: refs/heads/main\n', 'half.js': 'x' });
  broken = false;
  const again = await run(repo, { kind: 'secrets' });
  assert.deepEqual([again.status, again.progress[0], fs.readdirSync(copy(repo)).sort()], ['done', 'Downloading octo/app…', ['.git', 'a.js']]);

  // A failed update keeps the copy.
  broken = true;
  assert.equal((await run(repo, { kind: 'secrets' })).status, 'failed');
  assert.ok(fs.existsSync(path.join(copy(repo), 'a.js')));
  assertNoToken();
});

test('git reaches the configured host with the token, and uses no other credentials or addresses of the user', async (t) => {
  const asked = [];
  const github = http.createServer((req, res) => {
    asked.push([req.url, req.headers.authorization]);
    if (req.url === '/api/user') return res.end('{"login":"octo"}');
    if (req.url.startsWith('/api/')) return res.end(JSON.stringify(githubRepo(1, { full_name: 'octo/app' })));
    res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="x"' }).end();
  });
  await new Promise((done) => github.listen(0, '127.0.0.1', done));
  t.after(() => (github.close(), github.closeAllConnections()));
  const web = `http://127.0.0.1:${github.address().port}`;
  const dir = tempDir(t);
  const marker = path.join(dir, 'marker').replaceAll('\\', '/');
  const helper = `!echo hit >> '${marker}'; echo username=u; echo password=p; :`;
  const config = path.join(dir, 'config');
  for (const [key, value] of [['credential.helper', helper], [`credential.${web}.helper`, helper], ['core.askPass', 'evil-askpass'], [`url.ssh://git@host.invalid/.insteadOf`, `${web}/`]]) git(dir, 'config', '--file', config, key, value);

  setEnv(t, { OPENCANT_HOME: tempDir(t), PATH, GH_TOKEN: TOKEN, OPENCANT_GITHUB_WEB_URL: web, OPENCANT_GITHUB_API_URL: `${web}/api` });
  process.env.GIT_CONFIG_GLOBAL = config;
  t.after(() => delete process.env.GIT_CONFIG_GLOBAL);
  const log = t.mock.method(console, 'error', () => {});
  const { server, port, token } = await startServer({ port: 0 });
  t.after(() => new Promise((done) => (server.close(done), server.closeAllConnections())));
  const api = async (method, target, body) =>
    (await fetch(`http://127.0.0.1:${port}/api${target}`, { method, headers: { 'X-OpenCAnt-Token': token, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) })).json();
  const { repo } = await api('POST', '/github/repos/open', { fullName: 'octo/app' });
  for (const signedIn of [true, false]) {
    if (signedIn) await api('POST', '/github/env', {});
    else await api('DELETE', '/github', {});
    asked.length = 0;
    const { runId } = await api('POST', `/repos/${repo.id}/runs`, { kind: 'secrets' });
    while ((await api('GET', '/state')).job) await sleep(10);
    assert.equal((await api('GET', `/runs/${repo.id}/${runId}`)).run.status, 'failed');
    const fetched = asked.filter(([url]) => !url.startsWith('/api/'));
    assert.ok(fetched.length);
    for (const [url, authorization] of fetched) assert.deepEqual([url, authorization], ['/octo/app.git/info/refs?service=git-upload-pack', signedIn ? `Basic ${BASIC}` : undefined]);
  }
  assert.ok(!fs.existsSync(marker));
  assert.doesNotMatch(JSON.stringify(log.mock.calls.map((c) => c.arguments)), new RegExp(`${TOKEN}|${BASIC}`));
});

test('a repository over 1 GB is not downloaded', async (t) => {
  const { run, open, commands, answers } = await dashboard(t);
  const repo = await open();
  answers['/repos/octo/app'] = () => json(githubRepo(1, { full_name: 'octo/app', size: 1.5 * 1024 * 1024 }));
  const { status, errors } = await run(repo, { kind: 'secrets' });
  assert.equal(status, 'failed');
  assert.match(errors[0], /1\.5 GB.*at most 1 GB/);
  assert.deepEqual(commands, []);
});

test('a program named git in a repository is not written to the copy', async (t) => {
  const { bare, commit } = origin(t);
  commit({ 'Git.exe': 'evil', 'git.com': 'evil', 'src/git.exe': 'fine', 'a.js': 'x' });
  const { run, open, copy } = await dashboard(t, { bare });
  const repo = await open();
  const { status, skipped } = await run(repo, { kind: 'secrets' });
  assert.equal(status, 'done');
  assert.deepEqual(fs.readdirSync(copy(repo)).sort(), ['.git', 'a.js', 'src']);
  assert.deepEqual(skipped.map((s) => s.path).sort(), ['Git.exe', 'git.com']);
});

test('the whole-repository scan follows the skip rules and redacts', async (t) => {
  const { work, commit } = origin(t);
  const line = `key = "${PLANTED}"`;
  const generated = Object.fromEntries(Array.from({ length: 501 }, (_, i) => [`gen/${i}.min.js`, line]));
  commit({ 'a.js': `x\r\n${line}\r\n`, 'ok.js': `${line} // opencant:allow-secret\n`, 'x.bin': `\0${line}`, 'big.txt': `${line}\n${'x'.repeat(1024 * 1024)}`, 'package-lock.json': line, 'ex/b.js': line, 'é b.js': line });
  const { findings, skipped, ...rest } = await scanRepository(work, ['ex/**']);
  assert.deepEqual(findings.map((f) => [f.file, f.line]), [['a.js', 2], ['é b.js', 1]]);
  assert.ok(findings[0].body.includes('ghp_…(40)') && !JSON.stringify(findings).includes(PLANTED.slice(4)));
  assert.deepEqual(Object.fromEntries(skipped.map((s) => [s.path, s.reason])), { 'big.txt': 'over 1 MB', 'ex/b.js': 'excluded', 'package-lock.json': 'generated', 'x.bin': 'binary' });
  assert.deepEqual(rest, {});
  commit(generated);
  const many = await scanRepository(work);
  assert.deepEqual([many.skipped.length, many.skippedMore, many.findings.length], [500, 4, 3]);
});

test('open pull requests are listed', async (t) => {
  const pull = (number, over) => ({ number, title: '<b>\u202e', user: { login: 'ann' }, base: { ref: 'main' }, head: { ref: 'topic' }, draft: false, updated_at: '2026-12-02T00:00:00Z', body: 'not passed on', ...over });
  const { api, open, asked, answers } = await dashboard(t, { answers: { '/repos/octo/app/pulls': () => json([pull(7), pull(5, { user: null, draft: true })]) } });
  const { id } = await open();
  const { pulls } = await api('GET', `/repos/${id}/pulls`);
  const first = { number: 7, title: '<b>\u202e', author: 'ann', baseRef: 'main', headRef: 'topic', draft: false, updatedAt: '2026-12-02T00:00:00Z' };
  assert.deepEqual(pulls, [first, { ...first, number: 5, author: null, draft: true }]);
  assert.deepEqual(Object.fromEntries(new URL(asked.at(-1).url).searchParams), { state: 'open', sort: 'created', direction: 'desc', per_page: '100' });
  answers['/repos/octo/app/pulls'] = () => json({}, { status: 401 });
  assert.equal((await api('GET', `/repos/${id}/pulls`)).code, 'github_signed_out');
});

test('a pull request is reviewed against its base branch, with the rules from there', async (t) => {
  const { bare, work, commit } = origin(t);
  commit({ 'a.js': 'one\n', '.opencant/rules.md': 'rules of main\n' });
  const fork = commit({}, 'refs/heads/release');
  const head = commit({ 'a.js': 'two\n', 'gen/x.js': 'x\n', '.opencant/rules.md': 'rules of the pull request\n' }, 'refs/pull/5/head');
  git(work, 'checkout', '--detach', fork);
  commit({ '.opencant/rules.md': 'rules of release\n' }, 'refs/heads/release');
  git(work, 'checkout', '--detach', `${fork}~`);
  const main = commit({ 'main.js': 'x\n' });

  const seen = [];
  let broken = false;
  const makeStage = (options) => (broken ? assert.fail('no model') : recordingStage(seen)(options));
  const { api, run, open, copy, commands, answers } = await dashboard(t, { bare, answers: { '/repos/octo/app/pulls/5': () => json({ number: 5, base: { ref: 'release' }, head: { ref: 'evil' } }) }, makeStage });
  const repo = await open();
  const done = await run(repo, { kind: 'review', target: 'pull', number: 5, exclude: ['gen/**'], securityOnly: true, effort: 'low' });
  assert.deepEqual([done.status, done.errors], ['done', []]);
  assert.deepEqual(done.options, { target: 'pull', number: 5, exclude: ['gen/**'], securityOnly: true, model: 'claude-opus-5-6', effort: 'low', base: 'release' });
  assert.deepEqual(done.skipped, [{ path: 'gen/x.js', reason: 'excluded' }]);
  assert.deepEqual([seen.length, seen[0].head, seen[0].trackedOnly, seen[0].guidance], [1, head, true, { rules: 'rules of release\n' }]);
  assert.match(seen[0].prompt, /^\+two$/m);
  const refs = () => git(copy(repo), 'for-each-ref', '--format=%(objectname) %(refname)').trim().split('\n').sort();
  assert.ok(refs().includes(`${head} refs/opencant/pull-5`));
  assert.equal(git(copy(repo), 'rev-parse', 'HEAD').trim(), main);
  assert.ok(fs.existsSync(path.join(copy(repo), 'main.js')));

  // Also when the review fails.
  broken = true;
  assert.equal((await run(repo, { kind: 'review', target: 'pull', number: 5 })).status, 'failed');
  assert.equal(git(copy(repo), 'rev-parse', 'HEAD').trim(), main);

  const before = commands.length;
  for (const ref of ['x:refs/heads/main', '--upload-pack=evil', 'a..b', 'a b', '', undefined]) {
    answers['/repos/octo/app/pulls/6'] = () => json({ base: { ref } });
    const hostile = await api('POST', `/repos/${repo.id}/runs`, { kind: 'review', target: 'pull', number: 6 });
    assert.deepEqual([hostile.httpStatus, hostile.code], [502, 'github_failed'], ref);
  }
  assert.equal((await api('POST', `/repos/${repo.id}/runs`, { kind: 'review', target: 'pull', number: 9 })).code, 'github_not_found');
  assert.equal(commands.length, before);
});

test('the last commits are reviewed, also in a short history', async (t) => {
  const { bare, commit } = origin(t);
  commit({ 'a.js': 'one\n' });
  const seen = [];
  const { api, run, open } = await dashboard(t, { bare, makeStage: recordingStage(seen) });
  const repo = await open();
  const review = (count) => run(repo, { kind: 'review', target: 'commits', count });
  const single = await review(10);
  assert.deepEqual([single.status, single.errors], ['failed', ['the default branch has only one commit, so there is nothing to compare it with']]);
  for (const name of ['b', 'c', 'd']) commit({ [`${name}.js`]: 'x\n' });
  for (const [count, names] of [[1, ['d.js']], [2, ['c.js', 'd.js']], [50, ['b.js', 'c.js', 'd.js']]]) {
    seen.length = 0;
    const { status, options } = await review(count);
    assert.deepEqual([status, options.target, options.count], ['done', 'commits', count]);
    assert.deepEqual([...seen[0].prompt.matchAll(/^diff --git a\/(\S+)/gm)].map((m) => m[1]), names);
  }
  const { runs } = await api('GET', '/runs');
  assert.equal(runs.length, 4);

  for (const bad of [
    { kind: 'review' },
    { kind: 'review', mode: 'working' },
    { kind: 'review', target: 'commits' },
    { kind: 'review', target: 'commits', count: 0 },
    { kind: 'review', target: 'commits', count: 51 },
    { kind: 'review', target: 'commits', count: '5' },
    { kind: 'review', target: 'commits', count: 1.5 },
    { kind: 'review', target: 'commits', count: 5, base: 'main' },
    { kind: 'review', target: 'commits', count: 5, mode: 'base' },
    { kind: 'review', target: 'commits', count: 5, exclude: ['../x'] },
    { kind: 'review', target: 'pull', number: 0 },
    { kind: 'review', target: 'pull', number: -1 },
    { kind: 'review', target: 'pull', number: '1' },
    { kind: 'review', target: 'other', number: 1 },
    { kind: 'secrets', mode: 'working' },
    { kind: 'secrets', target: 'commits', count: 1 },
  ]) assert.equal((await api('POST', `/repos/${repo.id}/runs`, bad)).httpStatus, 400, JSON.stringify(bad));
});

test('removing a GitHub repository deletes its own copy and nothing else', async (t) => {
  const { bare, commit } = origin(t);
  commit({ 'a.js': 'x\n' });
  const { api, run, open, copy, store, home } = await dashboard(t, { bare });
  const repo = await open();
  await run(repo, { kind: 'secrets' });
  const outside = tempDir(t);
  write(outside, { 'keep.txt': 'x' });
  write(home, { 'clones/0123456789abcdef/keep.txt': 'x' });
  const untouched = () => fs.existsSync(path.join(outside, 'keep.txt')) && fs.existsSync(path.join(home, 'clones/0123456789abcdef/keep.txt'));

  for (const elsewhere of [outside, home, path.join(home, 'clones'), path.join(home, 'clones/0123456789abcdef'), path.join(copy(repo), '..', '..')]) {
    store.updateRepo(repo.id, { path: elsewhere });
    for (const [method, target, body] of [['DELETE', ''], ['POST', '/runs', { kind: 'secrets' }], ['GET', '/metrics']]) assert.equal((await api(method, `/repos/${repo.id}${target}`, body)).httpStatus, 409, elsewhere);
    assert.ok(untouched() && fs.existsSync(copy(repo)));
  }
  store.updateRepo(repo.id, { path: copy(repo) });
  // A link in place of the copy, a junction on Windows.
  fs.renameSync(copy(repo), `${copy(repo)}-moved`);
  fs.symlinkSync(outside, copy(repo), 'junction');
  for (const [method, target, body] of [['DELETE', ''], ['POST', '/runs', { kind: 'secrets' }]]) assert.equal((await api(method, `/repos/${repo.id}${target}`, body)).httpStatus, 409);
  assert.ok(untouched());
  fs.unlinkSync(copy(repo));
  fs.renameSync(`${copy(repo)}-moved`, copy(repo));

  assert.equal((await api('DELETE', `/repos/${repo.id}`)).httpStatus, 200);
  assert.deepEqual([fs.existsSync(copy(repo)), untouched(), (await api('GET', '/repos')).repos], [false, true, []]);
  // Never downloaded.
  assert.equal((await api('DELETE', `/repos/${(await open()).id}`)).httpStatus, 200);
});

test('scan all covers opened GitHub repositories and local ones, and sync leaves the copies alone', async (t) => {
  const { bare, work, commit } = origin(t);
  commit({ 'a.js': PLANTED });
  const { api, open, idle, commands, answers, home } = await dashboard(t, { bare, answers: { '/user/repos': () => json([githubRepo(1), githubRepo(2)]) } });
  assert.equal((await api('GET', '/github/repos')).repos.length, 2);
  assert.equal((await api('POST', '/scan')).httpStatus, 400);
  const { repo: local } = await api('POST', '/repos', { path: work });
  assert.equal(local.source, 'local');
  assert.equal((await api('GET', `/repos/${local.id}/pulls`)).httpStatus, 400);
  for (const bad of [{ kind: 'secrets', mode: 'full' }, { kind: 'review', target: 'commits', count: 1 }]) assert.equal((await api('POST', `/repos/${local.id}/runs`, bad)).httpStatus, 400);
  const repo = await open();
  assert.deepEqual(await api('POST', '/scan'), { httpStatus: 202, total: 2 });
  await idle();
  const { runs } = await api('GET', '/runs');
  assert.deepEqual(runs.map((r) => [r.repoId, r.status, r.options.mode, r.counts.critical]), [[repo.id, 'done', 'full', 1], [local.id, 'done', 'working', 0]]);
  assert.deepEqual(fs.readdirSync(path.join(home, 'clones')), [repo.id]);

  const before = commands.length;
  answers['/repos/octo/app'] = () => json(githubRepo(9, { full_name: 'octo/app', private: true, archived: true, language: 'Rust' }));
  const synced = (await api('POST', '/repos/sync')).repos.find((r) => r.id === repo.id);
  assert.deepEqual([synced.private, synced.archived, synced.language, synced.sizeKb, synced.downloaded], [true, true, 'Rust', 9, true]);
  assert.equal(commands.length, before);
});

test('both addresses of GitHub are set, or neither', async (t) => {
  for (const name of ['OPENCANT_GITHUB_WEB_URL', 'OPENCANT_GITHUB_API_URL']) {
    setEnv(t, { OPENCANT_HOME: tempDir(t), [name]: 'https://ghe.example' });
    await assert.rejects(startServer({ port: 0 }), /set both OPENCANT_GITHUB_WEB_URL and OPENCANT_GITHUB_API_URL, or neither/);
  }
});

// The pull-request board

const sha = (digit) => String(digit).repeat(40);
/** A pull request as GitHub lists it. A higher number was updated later. */
const openPull = (number, over) => ({
  number, title: `Change ${number}`, user: { login: 'ann' }, base: { ref: 'main' }, head: { ref: 'topic', sha: sha(1) }, draft: false,
  updated_at: new Date(Date.UTC(2026, 11, 1, 0, number)).toISOString(), html_url: `${WEB}/octo/app/pull/${number}`, body: 'not passed on', ...over,
});
let runCount = 0;
const pullRun = (repo, number, over) => ({
  id: `20260101T${String(runCount++).padStart(9, '0')}Z-00000000`, repoId: repo.id, kind: 'review',
  options: { target: 'pull', number, exclude: [], securityOnly: false, model: 'm', effort: 'low', base: 'main' }, headSha: sha(1),
  startedAt: '2026-01-01T00:00:00.000Z', finishedAt: '2026-01-01T00:01:00.000Z', status: 'done', progress: [], findings: [], skipped: [], errors: [],
  counts: { critical: 1, major: 0, minor: 2 }, risk: 'High', ...over,
});
/** Answers for the repositories octo/<name>, each with its list of pull requests. */
const pullAnswers = (lists) =>
  Object.fromEntries(
    Object.entries(lists).flatMap(([name, list]) => [
      [`/repos/octo/${name}`, () => json(githubRepo(1, { full_name: `octo/${name}`, name }))],
      [`/repos/octo/${name}/pulls`, () => json(list)],
    ]),
  );
const openNamed = async (api, name) => (await api('POST', '/github/repos/open', { fullName: `octo/${name}` })).repo;
const numbers = ({ pulls }) => pulls.map((p) => p.number);

test('the board shows each pull request with its newest review, and the status follows from that', async (t) => {
  const hostile = { title: '<img src=x onerror=alert(1)>\u202e', user: { login: '<b>\u202e' }, head: { ref: '"><i>', sha: sha(2) } };
  const list = [...[1, 2, 3, 4, 5].map((n) => openPull(n)), openPull(6, { ...hostile, draft: true }), openPull(7, { user: null, head: { ref: 'x' } })];
  const { api, store, asked } = await dashboard(t, { answers: pullAnswers({ app: list }) });
  const repo = await openNamed(api, 'app');
  const save = (number, over) => {
    const run = pullRun(repo, number, over);
    store.saveRun(run);
    return run;
  };
  save(2, { status: 'running', finishedAt: null });
  save(3, { status: 'failed' });
  const done = save(3, { errors: ['part'] });
  save(4, { status: 'failed', errors: ['no'], headSha: sha(3) });
  save(5, { headSha: undefined });
  save(6);
  save(7);
  // About something else.
  save(1, { kind: 'secrets', options: { mode: 'full', exclude: [] } });
  save(1, { options: { target: 'commits', count: 1, exclude: [] } });

  const { httpStatus, pulls, ...rest } = await api('GET', '/pulls');
  assert.deepEqual([httpStatus, rest], [200, { page: 1, pages: 1, total: 7, problems: [] }]);
  assert.deepEqual(numbers({ pulls }), [7, 6, 5, 4, 3, 2, 1]);
  assert.deepEqual(pulls[4], {
    repoId: repo.id, repoName: 'octo/app', number: 3, title: 'Change 3', author: 'ann', baseRef: 'main', headRef: 'topic', draft: false,
    updatedAt: '2026-12-01T00:03:00.000Z', htmlUrl: `${WEB}/octo/app/pull/3`, headSha: sha(1),
    review: { runId: done.id, status: 'done', startedAt: done.startedAt, finishedAt: done.finishedAt, counts: done.counts, risk: 'High', errorCount: 1, headShaReviewed: sha(1), stale: false },
  });
  assert.deepEqual([pulls[1].title, pulls[1].author, pulls[1].headRef, pulls[1].draft], [hostile.title, hostile.user.login, hostile.head.ref, true]);
  assert.deepEqual([pulls[0].author, pulls[0].headSha, pulls[0].review.stale], [null, null, null]);
  assert.deepEqual([pulls[2].review.headShaReviewed, pulls[2].review.stale, pulls[6].review], [null, null, null]);
  for (const [status, expected] of [['not_reviewed', [1]], ['in_progress', [2]], ['completed', [7, 5, 3]], ['failed', [4]], ['stale', [6]]]) {
    assert.deepEqual(numbers(await api('GET', `/pulls?status=${status}`)), expected, status);
  }
  assert.deepEqual(Object.fromEntries(new URL(asked.at(-1).url).searchParams), { state: 'open', sort: 'updated', direction: 'desc', per_page: '100' });
  for (const bad of ['status=done', 'status=', 'page=0', 'page=x', 'page=-1']) assert.equal((await api('GET', `/pulls?${bad}`)).httpStatus, 400, bad);
  assert.equal((await api('GET', '/pulls?repo=none')).httpStatus, 404);
});

test('the board covers all GitHub repositories or one, and searches, sorts and pages', async (t) => {
  const { work, commit } = origin(t);
  commit({ 'a.js': 'x\n' });
  const many = Array.from({ length: 52 }, (_, i) => openPull(100 + i));
  const lists = { app: [openPull(12, { title: 'Fix LOGIN' }), openPull(200)], big: [openPull(3, { user: { login: 'Bob' } }), ...many], none: [] };
  const { api } = await dashboard(t, { answers: pullAnswers(lists) });
  assert.deepEqual(await api('GET', '/pulls'), { httpStatus: 200, pulls: [], page: 1, pages: 1, total: 0, problems: [] });
  const { repo: local } = await api('POST', '/repos', { path: work });
  for (const target of [`/pulls?repo=${local.id}`, `/repos/${local.id}/pulls/1/timeline`]) assert.equal((await api('GET', target)).httpStatus, 400);
  const [app, big] = [await openNamed(api, 'app'), await openNamed(api, 'big')];
  await openNamed(api, 'none');

  const first = await api('GET', '/pulls');
  assert.deepEqual([first.page, first.pages, first.total, first.pulls.length], [1, 3, 55, 25]);
  assert.deepEqual([...numbers(first).slice(0, 2), first.pulls[0].repoId], [200, 151, app.id]);
  const last = await api('GET', '/pulls?page=3');
  assert.deepEqual([last.pulls.length, numbers(last).slice(-2)], [5, [12, 3]]);
  assert.deepEqual([(await api('GET', '/pulls?page=9')).page, (await api('GET', `/pulls?repo=${big.id}`)).total], [3, 53]);
  for (const [search, expected] of [['login', [12]], ['BOB', [3]], ['%23151', [151]], ['200', [200]], ['nothing', []]]) {
    assert.deepEqual(numbers(await api('GET', `/pulls?search=${search}`)), expected, search);
  }
  assert.deepEqual(numbers(await api('GET', `/pulls?repo=${app.id}&search=change&status=not_reviewed`)), [200]);
});

test('GitHub is asked once a minute for each repository, and a failure is a problem of that repository only', async (t) => {
  const { api, answers, asked } = await dashboard(t, { answers: pullAnswers({ app: [openPull(1)], other: [openPull(2)] }) });
  const app = await openNamed(api, 'app');
  await openNamed(api, 'other');
  const requests = () => asked.filter((r) => r.url.includes('/pulls')).length;
  await Promise.all([api('GET', '/pulls'), api('GET', '/pulls?status=failed')]);
  await api('GET', '/pulls?search=x');
  assert.equal(requests(), 2);
  const { now } = Date;
  let later = 55_000;
  t.mock.method(Date, 'now', () => now() + later);
  await api('GET', '/pulls');
  assert.equal(requests(), 2);
  later = 61_000;
  for (const [answer, code, error] of [
    [() => json({}, { status: 500 }), 'github_failed', /status 500/],
    [() => json({}, { status: 429 }), 'github_rate_limited', /rate limit/],
    [() => json([openPull(1, { head: null })]), undefined, /terminal/],
  ]) {
    answers['/repos/octo/app/pulls'] = answer;
    const { httpStatus, problems, ...board } = await api('GET', '/pulls');
    assert.deepEqual([httpStatus, numbers(board), problems.length], [200, [2], 1]);
    assert.deepEqual([problems[0].repoId, problems[0].repoName, problems[0].code], [app.id, 'octo/app', code]);
    assert.match(problems[0].error, error);
  }
  // Failures are not kept, and the other repository was asked once more in all of this.
  assert.equal(requests(), 6);
});

test('without a sign-in the board lists public repositories, and signing out drops what was kept', async (t) => {
  const { api, answers } = await dashboard(t, { answers: pullAnswers({ app: [openPull(1)], hidden: [openPull(2)] }) });
  await openNamed(api, 'app');
  const hidden = await openNamed(api, 'hidden');
  const list = answers['/repos/octo/hidden/pulls'];
  answers['/repos/octo/hidden/pulls'] = (options) => (options.headers.Authorization ? list() : json({}, { status: 404 }));
  assert.deepEqual(numbers(await api('GET', '/pulls')), [2, 1]);
  await api('DELETE', '/github');
  const board = await api('GET', '/pulls');
  assert.deepEqual([board.httpStatus, numbers(board)], [200, [1]]);
  assert.deepEqual(board.problems.map((p) => [p.repoId, p.repoName, p.code]), [[hidden.id, 'octo/hidden', 'github_signed_out']]);
});

test('the timeline of a pull request has what its runs recorded', async (t) => {
  const { api, store } = await dashboard(t, { answers: pullAnswers({ app: [] }) });
  const repo = await openNamed(api, 'app');
  const timeline = async (number) => (await api('GET', `/repos/${repo.id}/pulls/${number}/timeline`)).events;
  const [first, second, failed, stopped, running] = [
    pullRun(repo, 1),
    pullRun(repo, 1, { headSha: undefined, errors: ['part'], risk: null }),
    pullRun(repo, 2, { status: 'failed', errors: ['first', 'second'] }),
    pullRun(repo, 3, { status: 'failed', errors: ['stopped'], finishedAt: null }),
    pullRun(repo, 4, { status: 'running', finishedAt: null }),
  ];
  for (const run of [first, second, failed, stopped, running]) store.saveRun(run);
  const started = (run) => ({ type: 'review_started', runId: run.id, at: run.startedAt, headSha: run.headSha ?? null, options: run.options });
  const completed = (run) => ({ type: 'review_completed', runId: run.id, at: run.finishedAt, counts: run.counts, risk: run.risk, errorCount: run.errors.length });
  assert.deepEqual(await timeline(9), []);
  assert.deepEqual(await timeline(1), [started(first), completed(first), started(second), completed(second)]);
  assert.deepEqual(await timeline(2), [started(failed), { type: 'review_failed', runId: failed.id, at: failed.finishedAt, error: 'first' }]);
  assert.deepEqual(await timeline(3), [started(stopped), { type: 'review_failed', runId: stopped.id, at: null, error: 'stopped' }]);
  assert.deepEqual(await timeline(4), [started(running)]);
  for (const bad of ['0', '-1', '1.5', 'x', '%31', '1e3', '9999999999']) assert.equal((await api('GET', `/repos/${repo.id}/pulls/${bad}/timeline`)).httpStatus, 400, bad);
  assert.equal((await api('GET', '/repos/0123456789abcdef/pulls/1/timeline')).httpStatus, 404);
});

test('a review of a pull request uses the settings and records its head, and a push makes it stale', async (t) => {
  const { bare, commit } = origin(t);
  commit({ 'a.js': 'one\n' });
  const head = commit({ 'a.js': 'two\n', 'gen/x.js': 'x\n' }, 'refs/pull/5/head');
  let listed = head;
  const answers = {
    '/repos/octo/app/pulls': () => json([openPull(5, { head: { ref: 'topic', sha: listed } })]),
    // As if a push came right after this answer: the commit that was downloaded counts.
    '/repos/octo/app/pulls/5': () => json({ base: { ref: 'main' }, head: { sha: sha(7) } }),
  };
  const { api, run, open } = await dashboard(t, { bare, answers, makeStage: recordingStage([]) });
  const repo = await open();
  const config = { securityOnly: true, exclude: ['gen/**'], model: 'other-model', effort: 'low' };
  await api('PUT', `/repos/${repo.id}/config`, config);
  const start = () => run(repo, { kind: 'review', target: 'pull', number: 5 });
  const done = await start();
  assert.deepEqual([done.status, done.headSha, done.options], ['done', head, { target: 'pull', number: 5, ...config, base: 'main' }]);
  const review = async () => (await api('GET', '/pulls')).pulls[0].review;
  assert.deepEqual([(await review()).headShaReviewed, (await review()).stale], [head, false]);

  // A new review drops the list that was kept, which can be older than the commit it looks at.
  listed = commit({ 'a.js': 'three\n' }, 'refs/pull/5/head');
  assert.equal((await start()).headSha, listed);
  assert.equal((await review()).stale, false);
  listed = sha(9);
  const { now } = Date;
  t.mock.method(Date, 'now', () => now() + 61_000);
  assert.equal((await review()).stale, true);
  assert.deepEqual(numbers(await api('GET', '/pulls?status=stale')), [5]);

  assert.deepEqual((await run(repo, { kind: 'review', target: 'commits', count: 1 })).options, { target: 'commits', count: 1, ...config });
});

test('a full scan of a GitHub repository updates the copy and sends every file of the default branch', async (t) => {
  const { bare, commit } = origin(t);
  commit({ 'old.js': 'one\n', '.opencant/rules.md': 'flag eval\n', 'gen/x.js': 'x\n' });
  commit({ 'b.js': 'two\n' });
  const seen = [];
  const { api, run, open, copy, commands } = await dashboard(t, { bare, makeStage: recordingStage(seen) });
  const repo = await open();
  await api('PUT', `/repos/${repo.id}/config`, { exclude: ['gen/**'], effort: 'low' });
  const preview = () => api('GET', `/repos/${repo.id}/full-preview`);
  assert.deepEqual(await preview(), { httpStatus: 200, downloaded: false });
  assert.deepEqual([commands, fs.existsSync(copy(repo))], [[], false]);

  const head = commit({ 'c.js': 'three\n' });
  const done = await run(repo, { kind: 'review', target: 'full' });
  assert.deepEqual([done.status, done.errors, done.commit, done.branch], ['done', [], head, 'main']);
  assert.deepEqual(done.options, { target: 'full', exclude: ['gen/**'], securityOnly: false, model: 'claude-opus-5-6', effort: 'low' });
  assert.deepEqual(done.totals, { files: 4, bytes: 24, lines: 4, skipped: { excluded: 1 } });
  assert.deepEqual([done.progress[0], done.progress[1]], ['Downloading octo/app…', 'Full review: 4 file(s), 0.0 KB, to send to the Claude API; 1 file(s) skipped']);
  assert.deepEqual([...seen[0].prompt.matchAll(/^diff --git a\/(\S+)/gm)].map((m) => m[1]).sort(), ['.opencant/rules.md', 'b.js', 'c.js', 'old.js']);
  assert.deepEqual([seen[0].head, seen[0].trackedOnly, seen[0].guidance], [head, true, { rules: 'flag eval\n' }]);

  const before = commands.length;
  const shown = await preview();
  assert.deepEqual([shown.downloaded, shown.branch, shown.commit, shown.totals], [true, 'main', head, done.totals]);
  assert.equal(commands.length, before);
  const next = commit({ 'old.js': 'changed\n' });
  assert.equal((await preview()).commit, head);
  assert.equal((await run(repo, { kind: 'review', target: 'full', exclude: [] })).commit, next);
  const { scans, latest } = await api('GET', `/repos/${repo.id}/scans`);
  assert.deepEqual([scans.map((s) => s.files), latest.commit, latest.branch], [[5, 4], next, 'main']);
  for (const bad of [{ kind: 'review', target: 'full', number: 1 }, { kind: 'review', target: 'full', count: 1 }, { kind: 'review', mode: 'full' }]) assert.equal((await api('POST', `/repos/${repo.id}/runs`, bad)).httpStatus, 400);
});

test('secrets scans use the stored exclusions, also when all repositories are scanned', async (t) => {
  const { bare, commit } = origin(t);
  commit({ 'a.js': PLANTED, 'gen/x.js': PLANTED });
  const { api, run, open, idle } = await dashboard(t, { bare });
  const repo = await open();
  await api('PUT', `/repos/${repo.id}/config`, { exclude: ['gen/**'] });
  assert.deepEqual((await run(repo, { kind: 'secrets' })).findings.map((f) => f.file), ['a.js']);
  assert.equal((await run(repo, { kind: 'secrets', exclude: [] })).findings.length, 2);
  assert.equal((await api('POST', '/scan')).httpStatus, 202);
  await idle();
  const [newest] = (await api('GET', '/runs')).runs;
  assert.deepEqual([newest.options, newest.counts.critical], [{ mode: 'full', exclude: ['gen/**'] }, 1]);
});

test('without a sign-in the pull requests are kept for five minutes', async (t) => {
  const { api, asked } = await dashboard(t, { signedIn: false, answers: pullAnswers({ app: [openPull(1)] }) });
  await openNamed(api, 'app');
  const requests = () => asked.filter((r) => r.url.includes('/pulls')).length;
  const { now } = Date;
  let later = 0;
  t.mock.method(Date, 'now', () => now() + later);
  for (const [ms, expected] of [[0, 1], [290_000, 1], [301_000, 2]]) {
    later = ms;
    assert.deepEqual(numbers(await api('GET', '/pulls')), [1]);
    assert.equal(requests(), expected);
  }
});
