import { execFile } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { git } from '../diff.js';
import { HttpError } from './repo.js';

// The project's OAuth app. Public by design: the device flow has no client secret.
const CLIENT_ID = 'Ov23liZBOJTijeETx9ux';
const WEB_URL = 'https://github.com';
const TIMEOUT_MS = 15_000;
const GH_TIMEOUT_MS = 10_000;
const MAX_RESPONSE = 10 * 1024 * 1024;
const PAGE_SIZE = 100;
// ponytail: 1,000 repositories, all read before the first is shown. Page through them in the browser if that is too few.
const MAX_PAGES = 10;
const CACHE_MS = 5 * 60_000;
const PULLS_CACHE_MS = 60_000;
// Without a sign-in GitHub allows about 60 requests an hour.
const PULLS_CACHE_ANONYMOUS_MS = 5 * 60_000;
const REDIRECT_MS = 10 * 60_000;
const GIT_TIMEOUT_MS = 10 * 60_000;
const EXPIRED = 'The code expired before it was entered on GitHub.';

// For every git command in the dashboard's copies of GitHub repositories, whose content anyone can have written.
// The first four are those of git() in ../diff.js.
const GIT_SETTINGS = [
  'core.quotePath=false',
  'diff.suppressBlankEmpty=false',
  'core.fsmonitor=false',
  'diff.autoRefreshIndex=false',
  // Empties the list of helpers, so that the user's stored credentials are neither used nor changed.
  'credential.helper=',
  'core.symlinks=false',
  'core.hooksPath=/dev/null',
  'protocol.file.allow=never',
  // As fetch() below: the token must not follow a redirect to another host.
  'http.followRedirects=false',
  // What is checked out is limited by .git/info/sparse-checkout, see clone.js.
  'core.sparseCheckout=true',
  'core.sparseCheckoutCone=false',
  // In the background it would hold files open that are to be deleted.
  'gc.autoDetach=false',
  'maintenance.autoDetach=false',
].flatMap((setting) => ['-c', setting]);
// Inherited variables that point git at another repository, or make it log or ask for credentials.
const GIT_INHERITED = /^GIT_(DIR|WORK_TREE|INDEX_FILE|COMMON_DIR|OBJECT_DIRECTORY|ALTERNATE_OBJECT_DIRECTORIES|NAMESPACE|TRACE.*|CURL_VERBOSE|CONFIG_(COUNT|KEY_.*|VALUE_.*|PARAMETERS))$/i;

/**
 * The one connection to GitHub: {status: "signedOut", failure?, redirect?}, {status: "pending", deviceCode, timer, ...}
 * or {status: "signedIn", token, refreshToken, ...}. Replaced as a whole, so work that was started
 * for an earlier one can tell. `redirect` is a redirect login that waits for the browser to come back. Only status() may leave this module: it picks the fields without secrets.
 * The token itself goes to the API and, in the environment of one command, to git.
 * ponytail: in memory only, so signing in repeats after a restart. Use the credential store of the system if that becomes a nuisance.
 */
let connection = { status: 'signedOut' };

function replace(next) {
  clearTimeout(connection.timer);
  connection = next;
  return next;
}
const signOut = () => replace({ status: 'signedOut' });

const signedOut = (message) => new HttpError(409, message, 'github_signed_out');
const failed = (message) => new HttpError(502, message, 'github_failed');

/** Compare in constant time. */
export function sameText(given, expected) {
  const [a, b] = [Buffer.from(given), Buffer.from(expected)];
  return a.length === b.length && timingSafeEqual(a, b);
}

/** A token that is safe to put in a header. fetch quotes a header value it refuses in its error. */
const cleanToken = (text) => (typeof text === 'string' && /^[\x21-\x7e]+$/.test(text.trim()) ? text.trim() : undefined);

/** True for `owner/name` in the characters that GitHub allows, which are safe in an address. */
export const isFullName = (text) => typeof text === 'string' && /^[\w.-]{1,100}\/[\w.-]{1,100}$/.test(text) && !text.split('/').some((part) => part === '.' || part === '..');

/** True for a branch name that git accepts. It comes from GitHub, and goes into refspecs and commands. */
function isBranch(name) {
  if (typeof name !== 'string' || name.startsWith('-')) return false;
  try {
    git(process.cwd(), 'check-ref-format', `refs/heads/${name}`);
    return true;
  } catch {
    return false;
  }
}

const toRepo = (r) => ({
  fullName: r.full_name,
  owner: r.owner.login,
  name: r.name,
  private: r.private,
  fork: r.fork,
  archived: r.archived,
  language: r.language,
  sizeKb: r.size,
  pushedAt: r.pushed_at,
  defaultBranch: r.default_branch,
  htmlUrl: r.html_url,
});

/** A full commit id from GitHub, or null. */
const commitId = (text) => (typeof text === 'string' && /^[0-9a-f]{40,64}$/.test(text) ? text : null);

/** The base URL in the environment variable `name`, or `fallback`. It may have a path, as the API of GitHub Enterprise Server does. */
function baseUrl(name, fallback) {
  const text = process.env[name] || fallback;
  const url = URL.canParse(text) ? new URL(text) : undefined;
  const local = url?.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(url.hostname);
  if (!url || !(url.protocol === 'https:' || local) || url.username || url.password || url.search || url.hash) {
    throw new Error(`${name} must be a plain https: URL (http: only for 127.0.0.1 and localhost)`);
  }
  return url.href.replace(/\/+$/, '');
}

/** The `gh` executable on PATH, or undefined. Run by its full path: Windows would look in the working directory first. */
const findGh = () =>
  (process.env.PATH ?? '')
    .split(path.delimiter)
    .filter((dir) => path.isAbsolute(dir))
    .map((dir) => path.join(dir, process.platform === 'win32' ? 'gh.exe' : 'gh'))
    .find((file) => fs.existsSync(file));

const envToken = () => cleanToken(process.env.GH_TOKEN || process.env.GITHUB_TOKEN);

/** The JSON of a successful answer. */
function dataOf({ status, headers, data }) {
  if (status === 429 || (status === 403 && (headers.get('x-ratelimit-remaining') === '0' || headers.has('retry-after')))) {
    const seconds = Number(headers.get('retry-after')) || Number(headers.get('x-ratelimit-reset')) - Date.now() / 1000;
    const when = seconds > 0 ? `in ${Math.ceil(seconds / 60)} min` : 'later';
    throw new HttpError(429, `GitHub's rate limit is reached; try again ${when}`, 'github_rate_limited');
  }
  if (status < 200 || status > 299) throw failed(`GitHub answered with status ${status}`);
  return data;
}

/** The GitHub side of the dashboard. `fetch` and `exec` are replaced in tests. Throws when a URL in the environment is refused. */
export function openGithub({ fetch = globalThis.fetch, exec = promisify(execFile) } = {}) {
  const clientId = process.env.OPENCANT_GITHUB_CLIENT_ID ?? CLIENT_ID;
  const clientSecret = process.env.OPENCANT_GITHUB_CLIENT_SECRET?.trim();
  const webUrl = baseUrl('OPENCANT_GITHUB_WEB_URL', WEB_URL);
  const apiUrl = baseUrl('OPENCANT_GITHUB_API_URL', 'https://api.github.com');
  if (!process.env.OPENCANT_GITHUB_WEB_URL !== !process.env.OPENCANT_GITHUB_API_URL) {
    throw new Error('set both OPENCANT_GITHUB_WEB_URL and OPENCANT_GITHUB_API_URL, or neither: a token for one host must not go to the other');
  }

  /** Every request to GitHub. Errors never quote what was sent or received. */
  async function request(url, { headers, ...options }) {
    let res;
    let text;
    try {
      res = await fetch(url, { ...options, headers: { 'User-Agent': 'opencant', ...headers }, redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS) });
      const chunks = [];
      let size = 0;
      for await (const chunk of res.body ?? []) {
        size += chunk.length;
        if (size > MAX_RESPONSE) throw failed('the answer from GitHub is too large');
        chunks.push(chunk);
      }
      text = Buffer.concat(chunks).toString('utf8');
    } catch (err) {
      throw err instanceof HttpError ? err : new HttpError(502, 'GitHub could not be reached, or answered with a redirect', 'github_unreachable');
    }
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      // The callers check what they need.
    }
    return { status: res.status, headers: res.headers, data };
  }
  const postWeb = (name, form) => request(`${webUrl}${name}`, { method: 'POST', headers: { Accept: 'application/json' }, body: new URLSearchParams({ client_id: clientId, ...form }) });
  // The only place that sends a token as Authorization, besides fetchInto().
  const getApi = (name, token) =>
    request(`${apiUrl}${name}`, { headers: { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', ...(token && { Authorization: `Bearer ${token}` }) } });

  /** The signed-in connection for a new token, once GitHub has accepted it. */
  async function verify({ token, refreshToken, source, access }) {
    const res = await getApi('/user', token);
    if (res.status === 401) throw signedOut('GitHub rejected this token');
    const login = dataOf(res)?.login;
    if (typeof login !== 'string') throw failed('GitHub gave no login name for this token');
    // What was granted, which can be more than was asked for when the app was authorised before. Fine-grained tokens do not have it.
    const scopes = res.headers.get('x-oauth-scopes');
    if (scopes !== null) access = scopes.split(/[\s,]+/).includes('repo') ? 'private' : 'public';
    return { status: 'signedIn', token, refreshToken, source, access, login };
  }

  function status() {
    const { status, login, access, source, userCode, verificationUri, expiresAt, failure } = connection;
    return {
      status, login, access, source, userCode, verificationUri, expiresAt, failure,
      ghAvailable: findGh() !== undefined,
      envTokenAvailable: envToken() !== undefined,
      clientIdConfigured: clientId !== '',
      redirectLoginAvailable: clientSecret ? true : undefined,
      webUrl: webUrl === WEB_URL ? undefined : webUrl,
    };
  }

  const stillCurrent = (mine) => {
    if (connection !== mine) throw new HttpError(409, 'this sign-in was cancelled, or another one was started', 'github_cancelled');
  };

  function needClientId() {
    if (!clientId) throw new HttpError(409, 'OPENCANT_GITHUB_CLIENT_ID is empty, so this sign-in is not available', 'github_no_client_id');
  }
  const scopeOf = (access) => (access === 'private' ? 'repo' : '');

  /** Begin a redirect login. GitHub sends the browser back to `redirectUri`, which finishRedirect() handles. */
  function startRedirect(access, redirectUri) {
    needClientId();
    if (!clientSecret) throw new HttpError(409, 'OPENCANT_GITHUB_CLIENT_SECRET is not set, so this sign-in is not available', 'github_no_client_secret');
    const state = randomBytes(32).toString('hex');
    replace({ status: 'signedOut', redirect: { state, access, redirectUri, expires: Date.now() + REDIRECT_MS } });
    return { authorizeUrl: `${webUrl}/login/oauth/authorize?${new URLSearchParams({ client_id: clientId, redirect_uri: redirectUri, scope: scopeOf(access), state })}` };
  }

  /** Finish it with the query of the callback, which anyone can send. Resolves to an error code of the contract, or undefined when signed in. */
  async function finishRedirect(query) {
    const mine = connection;
    const { redirect } = mine;
    if (!redirect || !sameText(query.get('state') ?? '', redirect.state)) return 'state';
    // Used up, whatever comes next.
    mine.redirect = undefined;
    if (Date.now() >= redirect.expires) return 'expired';
    if (query.has('error')) return query.get('error') === 'access_denied' ? 'denied' : 'failed';
    const code = query.get('code');
    if (!code) return 'failed';
    try {
      const { data } = await postWeb('/login/oauth/access_token', { client_secret: clientSecret, code, redirect_uri: redirect.redirectUri });
      const token = cleanToken(data?.access_token);
      if (!token) return data?.error === 'incorrect_client_credentials' ? 'secret' : 'failed';
      const next = await verify({ token, refreshToken: cleanToken(data.refresh_token), source: 'redirect', access: redirect.access });
      stillCurrent(mine);
      replace(next);
    } catch (err) {
      return err.code === 'github_unreachable' ? 'unreachable' : 'failed';
    }
  }

  async function startDevice(access) {
    needClientId();
    const mine = signOut();
    const res = await postWeb('/login/device/code', { scope: scopeOf(access) });
    stillCurrent(mine);
    // Any other status, such as the 404 for an unknown client ID, comes without the fields and is explained below.
    const data = [403, 429].includes(res.status) ? dataOf(res) : res.data;
    const { device_code: deviceCode, user_code: userCode, verification_uri: uri, expires_in: seconds, interval } = data ?? {};
    if (typeof deviceCode !== 'string' || typeof userCode !== 'string' || !(seconds > 0)) throw failed('GitHub did not start the sign-in; check the client ID and that its app has Device Flow enabled');
    if (!URL.canParse(uri) || new URL(uri).origin !== new URL(webUrl).origin) throw failed('GitHub gave a sign-in address on another host, so the sign-in was stopped');
    Object.assign(mine, {
      status: 'pending',
      access,
      deviceCode,
      userCode,
      verificationUri: new URL(uri).href,
      expiresAt: new Date(Date.now() + Math.min(seconds, 3600) * 1000).toISOString(),
      interval: Math.min(Math.max(Number(interval) || 5, 1), 60),
    });
    schedule(mine);
    return { userCode, verificationUri: mine.verificationUri, expiresAt: mine.expiresAt };
  }

  function schedule(mine) {
    mine.timer = setTimeout(poll, mine.interval * 1000, mine);
    mine.timer.unref();
  }

  /** Ask once whether the user has entered the code. Handles its own errors. */
  async function poll(mine) {
    const stop = (failure) => connection === mine && replace({ status: 'signedOut', failure });
    if (Date.now() >= Date.parse(mine.expiresAt)) return stop(EXPIRED);
    let data;
    try {
      ({ data } = await postWeb('/login/oauth/access_token', { device_code: mine.deviceCode, grant_type: 'urn:ietf:params:oauth:grant-type:device_code' }));
    } catch {
      // Offline for a moment. Asked again until the code expires.
    }
    if (connection !== mine) return;
    const token = cleanToken(data?.access_token);
    if (token) {
      try {
        const next = await verify({ token, refreshToken: cleanToken(data.refresh_token), source: 'device', access: mine.access });
        if (connection === mine) replace(next);
      } catch (err) {
        stop(`The sign-in could not be completed: ${err.message}.`);
      }
      return;
    }
    const error = data?.error;
    if (error === 'expired_token') return stop(EXPIRED);
    if (error === 'access_denied') return stop('The sign-in was denied on GitHub.');
    if (error === 'slow_down') mine.interval += 5;
    else if (error && error !== 'authorization_pending') return stop('GitHub refused the sign-in.');
    schedule(mine);
  }

  async function signInWith(source, getToken) {
    const mine = signOut();
    const next = await verify({ token: await getToken(), source });
    stillCurrent(mine);
    replace(next);
    return status();
  }

  function signInWithGh() {
    const gh = findGh();
    if (!gh) throw new HttpError(409, 'the gh command-line tool is not on PATH', 'github_gh_missing');
    return signInWith('gh', async () => {
      // With the host: the token of one host must not go to another.
      const { stdout } = await exec(gh, ['auth', 'token', '--hostname', new URL(webUrl).host], { timeout: GH_TIMEOUT_MS, windowsHide: true }).catch(() => ({}));
      const token = cleanToken(stdout);
      if (!token) throw new HttpError(409, 'gh gave no token; run "gh auth login" in a terminal first', 'github_gh_failed');
      return token;
    });
  }

  function signInWithEnv() {
    const token = envToken();
    if (!token) throw new HttpError(409, 'there is no usable GH_TOKEN or GITHUB_TOKEN in the environment', 'github_no_env_token');
    return signInWith('env', () => token);
  }

  /** Exchange the refresh token, which works once. False when that fails. */
  async function renew(mine) {
    const { refreshToken } = mine;
    mine.refreshToken = undefined;
    const { data } = await postWeb('/login/oauth/access_token', { grant_type: 'refresh_token', refresh_token: refreshToken, ...(clientSecret && { client_secret: clientSecret }) }).catch(() => ({}));
    const token = cleanToken(data?.access_token);
    if (!token) return false;
    Object.assign(mine, { token, refreshToken: cleanToken(data.refresh_token) });
    return true;
  }

  /** GET from the API as the signed-in user, with one refresh when GitHub rejects the token. */
  async function getAs(mine, name) {
    const { token } = mine;
    let res = await getApi(name, token);
    if (res.status === 401) {
      // Requests that fail together share one refresh.
      if (mine.token === token && mine.refreshToken) mine.renewing = renew(mine);
      if (mine.token !== token || (await mine.renewing)) res = await getApi(name, mine.token);
    }
    if (res.status === 401) {
      if (connection === mine) signOut();
      throw signedOut('the GitHub session ended; sign in again');
    }
    return res;
  }

  async function repos(refresh) {
    const mine = connection;
    if (mine.status !== 'signedIn') throw signedOut('not signed in to GitHub');
    if (refresh || !(Date.now() - mine.reposAt < CACHE_MS)) {
      const all = [];
      for (let page = 1; page <= MAX_PAGES; page++) {
        const res = await getAs(mine, `/user/repos?affiliation=owner,collaborator,organization_member&per_page=${PAGE_SIZE}&page=${page}`);
        const list = dataOf(res);
        if (!Array.isArray(list)) throw failed('GitHub gave no list of repositories');
        all.push(...list);
        // A page can be short and still not be the last.
        if (list.length < PAGE_SIZE && !/rel="next"/.test(res.headers.get('link') ?? '')) break;
      }
      mine.repos = all.map(toRepo);
      mine.reposAt = Date.now();
    }
    if (connection !== mine) throw signedOut('not signed in to GitHub any more');
    return { repos: mine.repos };
  }

  /** The data of a GET from the API about one repository: as the signed-in user, or without a sign-in as anyone. */
  async function repoData(name) {
    const mine = connection;
    const signedIn = mine.status === 'signedIn';
    const res = await (signedIn ? getAs(mine, name) : getApi(name));
    if (res.status !== 404) return dataOf(res);
    if (signedIn) throw new HttpError(404, 'GitHub does not have this, or your sign-in does not give access to it', 'github_not_found');
    // GitHub does not tell a private repository from one that does not exist.
    throw signedOut('GitHub does not show this without a sign-in; a private repository needs one');
  }

  /** One repository, as in repos(). */
  async function repo(fullName) {
    const data = await repoData(`/repos/${fullName}`);
    if (!isFullName(data?.full_name) || typeof data.owner?.login !== 'string' || !Number.isFinite(data.size) || !isBranch(data.default_branch)) throw failed('GitHub gave an unusable answer about this repository');
    return toRepo(data);
  }

  /** The open pull requests of a repository, newest first by `sort`: "created" or "updated". */
  // ponytail: the first page only. Read more pages if 100 are too few.
  async function pulls(fullName, sort = 'created') {
    const list = await repoData(`/repos/${fullName}/pulls?state=open&sort=${sort}&direction=desc&per_page=${PAGE_SIZE}`);
    if (!Array.isArray(list)) throw failed('GitHub gave no list of pull requests');
    // The author is null when the account was deleted.
    return list.map((p) => ({
      number: p.number, title: p.title, author: p.user?.login ?? null, baseRef: p.base.ref, headRef: p.head.ref, draft: Boolean(p.draft), updatedAt: p.updated_at,
      htmlUrl: p.html_url, headSha: commitId(p.head.sha),
    }));
  }

  /** The most recently updated open pull requests, kept for a minute, or five without a sign-in. With the connection, so that signing out drops them. */
  function recentPulls(fullName) {
    const kept = (connection.pulls ??= new Map());
    let entry = kept.get(fullName);
    if (!(Date.now() - entry?.at < (connection.status === 'signedIn' ? PULLS_CACHE_MS : PULLS_CACHE_ANONYMOUS_MS))) {
      // The promise, so that requests that come together share one answer.
      entry = { at: Date.now(), list: pulls(fullName, 'updated') };
      kept.set(fullName, entry);
      entry.list.catch(() => kept.delete(fullName));
    }
    return entry.list;
  }
  const forgetPulls = (fullName) => connection.pulls?.delete(fullName);

  /** The base branch of a pull request and its newest commit. */
  async function pull(fullName, number) {
    const data = await repoData(`/repos/${fullName}/pulls/${number}`);
    if (!isBranch(data?.base?.ref)) throw failed('GitHub gave no usable base branch for this pull request');
    return { base: data.base.ref, headSha: commitId(data.head?.sha) };
  }

  /** Run git in a copy of a GitHub repository. `env` can hold `secrets`: they are kept out of the log. */
  async function gitIn(root, args, { settings = [], env, secrets = [] } = {}) {
    const inherited = Object.entries(process.env).filter(([name]) => !GIT_INHERITED.test(name));
    try {
      // With the two paths, git does not look for a repository around a damaged copy.
      await exec('git', [...GIT_SETTINGS, ...settings, '--git-dir=.git', '--work-tree=.', ...args], {
        cwd: root,
        env: {
          ...Object.fromEntries(inherited),
          GIT_NO_LAZY_FETCH: '1',
          GIT_OPTIONAL_LOCKS: '0',
          GIT_TERMINAL_PROMPT: '0',
          // Set but empty, it also turns off core.askPass and SSH_ASKPASS.
          GIT_ASKPASS: '',
          GCM_INTERACTIVE: 'never',
          GIT_LFS_SKIP_SMUDGE: '1',
          LC_ALL: 'C',
          ...env,
        },
        timeout: GIT_TIMEOUT_MS,
        windowsHide: true,
      });
    } catch (err) {
      // Not err.message, which has the whole command.
      const said = secrets.reduce((text, secret) => text.replaceAll(secret, '[redacted]'), String(err.stderr || err.code || 'no message')).replace(/[^\P{Cc}\n]/gu, '');
      console.error(`opencant: git ${args[0]} failed: ${said.trim()}`);
      if (err.killed) throw new HttpError(504, `git ${args[0]} took longer than 10 minutes and was stopped`);
      if (/couldn't find remote ref/.test(said)) throw new HttpError(409, 'GitHub does not have this branch or pull request; the repository may be empty');
      throw new HttpError(502, args[0] === 'fetch' ? 'the download from GitHub failed; the terminal has the details' : 'the files of the copy could not be written; the terminal has the details');
    }
  }

  /** Fetch into a copy. The token goes to git in the environment only, for the web host only, and into no file. */
  function fetchInto(root, fullName, refspecs) {
    const address = `${webUrl}/${fullName}.git`;
    // The longest match wins, so this keeps an insteadOf rule of the user from sending git elsewhere, such as to ssh with the user's key.
    const settings = ['-c', `url.${address}.insteadOf=${address}`];
    const args = ['fetch', '--quiet', '--prune', '--no-recurse-submodules', address, ...refspecs];
    if (connection.status !== 'signedIn') return gitIn(root, args, { settings });
    const { token } = connection;
    const basic = Buffer.from(`x-access-token:${token}`).toString('base64');
    const env = { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: `http.${webUrl}/.extraheader`, GIT_CONFIG_VALUE_0: `Authorization: Basic ${basic}` };
    return gitIn(root, args, { settings, env, secrets: [token, basic] });
  }

  return { repo, pulls, recentPulls, forgetPulls, pull, fetchInto, git: (root, args) => gitIn(root, args), status, startRedirect, finishRedirect, startDevice, signInWithGh, signInWithEnv, signOut, repos };
}
