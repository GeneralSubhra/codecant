/*
OpenCAnt's local dashboard: a JSON API and the static files in public/.

Every /api/ request needs the header `X-OpenCAnt-Token`, whose value is in the fragment of the
printed URL (`/#token=...`). POST, PUT and DELETE also need `Content-Type: application/json`;
where no request body is listed, send none or `{}`. Unknown body fields are a 400.
An error is `{error: "<message>"}`: 400 bad input, 401 token, 403 refused, 404 not found,
405 method, 409 conflict, 413 too large, 415 wrong type, 500 failure (details in the terminal).
The /api/github paths add `code` for what went wrong with GitHub, and also answer 429 and 502.
Dates are ISO 8601 in UTC, or null. git commands block the server, so any request can take a few seconds.

Repo     {id, source: "local"|"github", path, name, language|null, sizeKb, branch|null, updatedAt|null, lastScanAt|null, addedAt, missing}
         sizeKb is git's object store on disk; branch is null when HEAD is detached;
         missing is true when the path no longer holds the repository.
         With source "github" also {fullName, private, fork, archived, defaultBranch, htmlUrl, downloaded}. Then language,
         sizeKb and updatedAt (the last push) are what GitHub says, name is fullName, branch is defaultBranch, missing is
         false, and path is <dataDir>/clones/<id>: the dashboard's own copy, there when downloaded is true.
Finding  {file, line, severity: "critical"|"major"|"minor", category: "bug"|"security"|"performance"|"quality",
         title, body, fingerprint?}
         Only secrets have a fingerprint. title and body can contain anything: never render them as HTML.
Run      {id, repoId, kind: "review"|"secrets", options, startedAt, finishedAt|null, status: "running"|"done"|"failed",
         progress: [string], findings: [Finding], skipped: [{path, reason}], errors: [string],
         counts: {critical, major, minor}, risk: "High"|"Medium"|"Low"|null}
         options is {mode, base?, exclude} and, for a review, also {securityOnly, model, effort}.
         For a GitHub repository mode is "full" for secrets, and a review has, instead of mode, {target: "pull", number, base}
         with the base branch, or {target: "commits", count}. A full scan is a review of every tracked file at the newest commit:
         mode "full" in a local repository, {target: "full"} in a GitHub one.
         headSha, when present, is the commit that the review of a pull request looked at.
         commit, branch|null and totals: Totals, when present, are what a full scan looked at.
         skippedMore, when present, is how many skipped files are not in skipped, which has at most 500 of a "full" scan.
         A "done" run with errors is incomplete: part of the review failed. A "failed" run can still
         have findings (secrets, when the model could not be reached). risk is null when nothing was
         assessed. finishedAt is null while running, and when the server stopped during the run.
Config   {securityOnly: boolean, exclude: [string], model, effort}: the review settings of a repository, false, [], "" and "" at first.
         "" means the default in /api/state.
Totals   {files, bytes, lines, skipped: {<reason>: <number of files>}}: what a full scan sends to the model, and what it leaves out.
Scan     {runId, startedAt, finishedAt|null, status, branch|null, commit|null, files|null, lines|null, skippedCount|null, exclude, counts,
         securityCount, qualityCount, risk|null, errorCount}: a full scan. securityCount is the number of findings in the category
         security, qualityCount that of all others. The fields that can be null are so until the run ends, or when it failed early.
Pull     {repoId, repoName, number, title, author|null, baseRef, headRef, draft, updatedAt, htmlUrl, headSha|null, review: null or
         {runId, status, startedAt, finishedAt|null, counts, risk|null, errorCount, headShaReviewed|null, stale: boolean|null}}
         review is the newest review run of the pull request. stale is true when the pull request has another newest commit
         than the one reviewed, and null when either is not known. Text from GitHub is untrusted, like findings.
Summary  a Run without findings, skipped, skippedMore, errors and progress, plus {repoName, errorCount}
Job      {type: "run"|"scan", startedAt, repoId|null, runId|null, done, total}
         What runs now; done and total count repositories.

"Current findings" of a repository: those of its newest "done" review, plus those of its newest "done"
secrets run if that is newer. Where both report the same thing, the secrets run's finding is kept.

GET    /api/state                {version, dataDir, hasApiKey, job: Job|null, defaults: {model, effort}, efforts: [string],
                                 scanLimits: {files, bytes}}: the most a full scan sends.
                                 hasApiKey is about ANTHROPIC_API_KEY only; an `ant auth login` also works without it.
GET    /api/repos                {repos: [Repo]}, in the order they were added
POST   /api/repos                {path}: an absolute path in a git work tree; its root is registered.
                                 Network (\\server\share) and device paths are a 400.
                                 201 {repo: Repo}; 409 if already registered
DELETE /api/repos/:id            {}; forgets the repository, leaves it and its runs on disk; 409 while it is being scanned.
                                 The copy of a GitHub repository is deleted; 409, and nothing happens, when path is not that copy.
POST   /api/repos/sync           reads language, size, branch and last commit again.
                                 {repos: [Repo], failed: [id]}; failed ones are neither missing nor readable by git.
                                 For GitHub repositories it asks GitHub and leaves the copies alone; failed when that fails.
POST   /api/repos/:id/runs       {kind, mode?: "working"|"staged"|"base", base?, exclude?: [string],
                                 securityOnly?: boolean, model?, effort?}
                                 exclude patterns are relative to the repository root, without "..";
                                 mode defaults to "working"; base is required with mode "base" and refused otherwise;
                                 securityOnly, model and effort are refused for kind "secrets".
                                 202 {runId}; 409 while a job is active. A review calls the model and costs money.
                                 A GitHub repository takes {kind: "secrets", mode?: "full", exclude?}, which scans every tracked
                                 file of the default branch, or {kind: "review", target: "pull", number, ...} or
                                 {kind: "review", target: "commits", count: 1 to 50, ...} with exclude, securityOnly, model and
                                 effort as above. "commits" are the last ones on the default branch, or all but the first
                                 if there are fewer. Rules and learnings come from the base. The run first
                                 downloads or updates the copy. Also answers with the GitHub codes below.
                                 {kind: "review", mode: "full"}, or {kind: "review", target: "full"} for a GitHub repository, is a full scan.
                                 A review takes exclude, securityOnly, model and effort from the Config of the repository
                                 where the body does not have them, and a secrets run exclude.
GET    /api/repos/:id/full-preview
                                 {downloaded: true, branch|null, commit|null, totals: Totals, limits: {files, bytes}}: what a full scan with the
                                 exclusions of the Config would send, from what is on disk now. {downloaded: false}
                                 for a GitHub repository without a copy, which this does not download.
GET    /api/repos/:id/scans      {scans: [Scan], latest: Scan|null}: the stored full scans, newest first, and the newest "done" one
GET    /api/repos/:id/config     Config
PUT    /api/repos/:id/config     a Config, checked like the options of a run. It replaces the whole one: a field left out gets its first
                                 value again. Answers like GET. It is kept in the data directory until the repository is removed.
GET    /api/repos/:id/pulls      {pulls: [{number, title, author|null, baseRef, headRef, draft, updatedAt}]}: the open pull requests
                                 on GitHub, at most 100, newest first; 400 for a local repository
GET    /api/repos/:id/pulls/:number/timeline
                                 {events: [Event]}, oldest first, from the review runs of the pull request that are still stored:
                                 {type: "review_started", runId, at, headSha|null, options}, and once the run has ended
                                 {type: "review_completed", runId, at, counts, risk|null, errorCount} or
                                 {type: "review_failed", runId, at|null, error|null}, with the first error;
                                 at is null when the server stopped during the run. 400 for a local repository.
GET    /api/pulls                ?repo=<id>&status=<status>&search=<text>&page=<number, default 1>: {pulls: [Pull], page, pages, total, problems}
                                 the open pull requests of the registered GitHub repositories, last updated first, 25 on a page;
                                 a page past the end gives the last one. GitHub is asked once a minute for each repository, or every
                                 five minutes without a sign-in, for at most 100. search looks in title, number and author. status is one of
                                 not_reviewed, in_progress (running), completed (done), stale (done, and stale is true), failed.
                                 problems is [{repoId, repoName, error, code?}]: repositories that could not be read, with a GitHub code
                                 below, such as github_signed_out for a private one without a sign-in.
POST   /api/scan                 a secrets run on the uncommitted changes of every local repository that is not missing,
                                 and on all files of every registered GitHub repository, which downloads or updates its copy.
                                 Uses the exclusions of each Config.
                                 202 {total}; 400 if there is none; 409 while a job is active. Poll /api/state.
GET    /api/runs                 ?repo=<id>&kind=<kind>&limit=<1 to 1000, default 50>: {runs: [Summary]}, newest first
GET    /api/runs/:repoId/:runId  {run: Run}; while it is running, progress grows and findings are empty
GET    /api/findings             ?repo=<id>&severity=<severity>&category=<category>&secrets=true|false
                                 {findings: [Finding + {repoId, repoName}]}: current findings, by severity, repository, file, line
GET    /api/overview             {repositories: number, findings: {critical, major, minor}, secrets: number,
                                 recentRuns: [Summary] (10), topRepositories: [{id, name, findings: number}] (5, none with 0)}
GET    /api/repos/:id/file       ?path=<path in the repository>&line=<number>: {path, start, lines: [string], line}
                                 8 lines before and after; start is the number of the first one. Secrets are redacted.
                                 lines is empty when the file is now shorter than that.
                                 This, guidance and metrics read the copy of a GitHub repository; 409 before its download.
GET    /api/repos/:id/guidance   {rules: Text, learnings: Text}, Text = {text, exists, error?}
                                 error says why a review does not apply the file (text is then empty).
                                 A file that is not UTF-8 text is {exists: true, text: null, notUtf8: true}.
                                 Before a GitHub repository is downloaded both are {text: "", exists: false}, with a note beside them.
PUT    /api/repos/:id/guidance   {rules?, learnings?}: each at most 32 KB of UTF-8; "" removes the file. Answers like GET.
                                 409, and nothing is written, when a named file is not UTF-8 text now, and always for a GitHub
                                 repository: its rules are edited in the repository.
GET    /api/repos/:id/metrics    ?weeks=<1 to 104, default 12>, from the history of HEAD, in UTC:
                                 {weeks: [{week: "2026-W53", start: "2026-12-28", commits, authors, added, removed}],
                                 tags: [{month: "2026-12", count}] (12), topFiles: [{path, commits, added, removed}] (10)}
                                 weeks and tags run from oldest to newest and include empty ones.
GET    /api/report               ?repo=<id|all, default all>&format=<html|md, default html>: current findings as a file
                                 download. A link cannot send the token: fetch it and save the blob.

GitHub. The connection is in the server's memory only. No answer ever has the access token,
the refresh token, the device code or the client secret (OPENCANT_GITHUB_CLIENT_SECRET, read at the start).
Github   {status: "signedOut"|"pending"|"signedIn", ghAvailable, envTokenAvailable, clientIdConfigured} and, where they apply,
         redirectLoginAvailable: true             a client secret is configured; absent without one
         webUrl                                   the web address of GitHub, when it is not https://github.com
         login, source: "redirect"|"device"|"gh"|"env"  signedIn
         access: "public"|"private"               signedIn, as granted, absent when GitHub does not say; pending, as asked for
         userCode, verificationUri, expiresAt     pending: the code to enter at that address, which is on the GitHub host
         failure: "<sentence>"                    signedOut: why the last device sign-in ended
GitHubRepo {fullName, owner, name, private, fork, archived, language|null, sizeKb, pushedAt|null, defaultBranch, htmlUrl}
         Text from GitHub is untrusted, like findings.
Codes    409 github_signed_out (not signed in, or GitHub rejected the token; never a 401, which is about X-OpenCAnt-Token),
         409 github_cancelled, github_no_client_id, github_no_client_secret, github_gh_missing, github_gh_failed, github_no_env_token,
         404 github_not_found, 429 github_rate_limited, 502 github_unreachable, 502 github_failed (an answer that cannot be used)

GET    /api/github               Github. Poll it while pending; the server asks GitHub by itself.
POST   /api/github/redirect      {access: "public"|"private"}: {authorizeUrl}, the page of GitHub to go to in the same tab.
                                 It holds a random state that works once, for 10 minutes; the status stays signedOut meanwhile.
POST   /api/github/device        {access: "public"|"private"}: {userCode, verificationUri, expiresAt}
POST   /api/github/gh            signs in with the token of the gh command-line tool. Github
POST   /api/github/env           signs in with GH_TOKEN or GITHUB_TOKEN. Github
                                 Each of the four ends the sign-in or connection there was.
DELETE /api/github               signs out, or cancels a pending sign-in. Github
GET    /api/github/repos         ?refresh=true|false (default): {repos: [GitHubRepo]}, at most 1,000, kept for five minutes
POST   /api/github/repos/open    {fullName: "owner/name"}: registers a GitHub repository, also a public one of someone else, and
                                 downloads nothing. 201 {repo: Repo}, or 200 {repo: Repo} if it is registered already, without
                                 asking GitHub. Without a sign-in only public ones can be opened; others are github_signed_out.

GET    /github/callback          ?code=&state=: where GitHub sends the browser back to. A navigation has no X-OpenCAnt-Token,
                                 so the state stands in for it: without the pending one, nothing changes. Always a 302, to
                                 /#/repos when signed in, else to /#/signin?error=<code>, with nothing from the query in it:
                                 denied, state (wrong, used or none pending), expired, secret (GitHub refused the client
                                 secret), unreachable, failed
*/
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { FULL_LIMITS, collectChanges, git, newLines } from '../diff.js';
import { riskLevel } from '../github.js';
import { CATEGORIES, DEFAULT_EFFORT, DEFAULT_MODEL, EFFORTS, SEVERITIES, anthropicStage, bySeverity, describe, isAuthError, reviewChanges, scanRepository, secretFindings } from '../review.js';
import { version } from '../sarif.js';
import { checkOut, copyPath, hasCopy, openCopy, pullRef, remoteBranch, removeCopy, updateCopy } from './clone.js';
import { isFullName, openGithub, sameText } from './github.js';
import { HttpError, excerpt, getGuidance, gitInfo, isMissing, isNetworkPath, metrics, openRepo, putGuidance, rootOf } from './repo.js';
import { htmlReport, markdownReport } from './report.js';
import { dataDir, newRunId, openStore, repoId } from './store.js';

const MAX_BODY = 1024 * 1024;
const KINDS = ['review', 'secrets'];
const MODES = ['working', 'staged', 'base'];
const TARGETS = ['pull', 'commits', 'full'];
const MAX_SKIPPED = 500;
const PULL_STATUSES = ['not_reviewed', 'in_progress', 'completed', 'failed', 'stale'];
const PULLS_ON_PAGE = 25;
const MAX_COMMITS = 50;
const HTML = 'text/html; charset=utf-8';

// The only files served, by request path. No part of a URL is ever used as a file name.
const STATIC = new Map([
  ['/', ['index.html', HTML]],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
  ['/style.css', ['style.css', 'text/css; charset=utf-8']],
  ['/favicon.svg', ['favicon.svg', 'image/svg+xml']],
]);

// Where GitHub sends the browser back to after a redirect login.
const CALLBACK = '/github/callback';

const SAVE_ATTEMPTS = 5;
const SAVE_DELAY_MS = 200;

const nextTurn = () => new Promise((resolve) => setImmediate(resolve));
const oneOf = (name, value, allowed) => {
  if (!allowed.includes(value)) throw new HttpError(400, `${name} must be one of ${allowed.join(', ')}`);
  return value;
};
const textOption = (name, value) => {
  if (typeof value !== 'string' || !value.trim() || /[\u0000-\u001f\u007f]/.test(value)) throw new HttpError(400, `${name} must be non-empty text on one line`);
  return value;
};
function integer(name, value, min, max) {
  if (!/^\d{1,9}$/.test(value) || Number(value) < min || Number(value) > max) throw new HttpError(400, `${name} must be a number from ${min} to ${max}`);
  return Number(value);
}
function onlyFields(body, allowed) {
  const unknown = Object.keys(body).find((key) => !allowed.includes(key));
  if (unknown !== undefined) throw new HttpError(400, `unknown or unsuitable field "${unknown}"`);
}

function checkExclude(exclude) {
  if (!Array.isArray(exclude)) throw new HttpError(400, 'exclude must be a list of patterns');
  // git gets these after `--` and with a `:(glob)` prefix, so a leading dash is harmless.
  for (const pattern of exclude) {
    textOption('exclude', pattern);
    if (path.win32.isAbsolute(pattern) || /^[a-z]:/i.test(pattern) || pattern.split(/[\\/]/).includes('..')) {
      throw new HttpError(400, 'exclude patterns must be relative to the repository root, without ".."');
    }
  }
}

function reviewOptions({ securityOnly = false, model = DEFAULT_MODEL, effort = DEFAULT_EFFORT }) {
  if (typeof securityOnly !== 'boolean') throw new HttpError(400, 'securityOnly must be true or false');
  return { securityOnly, model: textOption('model', model), effort: oneOf('effort', effort, EFFORTS) };
}

/** Review settings, checked like the options of a run. An empty model or effort stands for the default. */
function reviewConfig({ securityOnly = false, exclude = [], model = '', effort = '', ...rest }) {
  onlyFields(rest, []);
  checkExclude(exclude);
  reviewOptions({ securityOnly, model: model === '' ? undefined : model, effort: effort === '' ? undefined : effort });
  return { securityOnly, exclude, model, effort };
}

/** The body that starts a run, with the settings of the repository for what it leaves out. */
function withConfig({ config = {} }, body) {
  const { model, effort, ...rest } = reviewConfig(config);
  if (body.kind === 'secrets') return { exclude: rest.exclude, ...body };
  return { ...rest, model: model || undefined, effort: effort || undefined, ...body };
}

/** The options of a run, checked the way the CLI checks its flags. */
function runOptions(root, { kind, mode = 'working', base, exclude = [], ...review }) {
  oneOf('mode', mode, kind === 'review' ? [...MODES, 'full'] : MODES);
  checkExclude(exclude);
  const options = { mode, exclude };
  if (mode === 'base') {
    textOption('base', base);
    let commit = '';
    try {
      if (!base.startsWith('-')) commit = git(root, 'rev-parse', '--verify', '--quiet', `${base}^{commit}`);
    } catch {
      // No such branch.
    }
    // `^main` also passes --verify, but names what to leave out.
    if (!/^[0-9a-f]{40,64}\n$/.test(commit)) throw new HttpError(400, 'base is not a branch or commit in this repository');
    options.base = base;
  } else if (base !== undefined) {
    throw new HttpError(400, 'base needs mode "base"');
  }
  return kind === 'secrets' ? options : { ...options, ...reviewOptions(review) };
}

/** The same for a GitHub repository. A pull request still needs its base branch. */
function githubRunOptions({ kind, mode = 'full', target, number, count, exclude = [], ...review }) {
  checkExclude(exclude);
  if (kind === 'secrets') return { mode: oneOf('mode', mode, ['full']), exclude };
  if (oneOf('target', target, TARGETS) === 'full') return { target, exclude, ...reviewOptions(review) };
  const [name, value, max] = target === 'pull' ? ['number', number, 999_999_999] : ['count', count, MAX_COMMITS];
  if (!Number.isInteger(value)) throw new HttpError(400, `${name} must be a whole number`);
  return { target, [name]: integer(name, value, 1, max), exclude, ...reviewOptions(review) };
}

/** The fields a request for a run may have. */
function runFields(repo, { kind, target }) {
  const review = kind === 'review' ? ['securityOnly', 'model', 'effort'] : [];
  if (repo.source !== 'github') return ['kind', 'mode', 'base', 'exclude', ...review];
  if (kind === 'secrets') return ['kind', 'mode', 'exclude'];
  const extra = target === 'full' ? [] : [target === 'commits' ? 'count' : 'number'];
  return ['kind', 'target', ...extra, 'exclude', ...review];
}

/** The registry fields that come from GitHub. */
const githubFields = ({ private: isPrivate, fork, archived, defaultBranch, htmlUrl, language, sizeKb, pushedAt }) => ({
  private: isPrivate, fork, archived, defaultBranch, htmlUrl, language, sizeKb, branch: defaultBranch, updatedAt: pushedAt,
});

const isFullScan = ({ kind, options }) => kind === 'review' && (options.mode === 'full' || options.target === 'full');

/** Every file at HEAD as changes, and what a full scan records about them. */
function collectFull(root, exclude) {
  const changes = collectChanges(root, { full: true, exclude });
  let commit = null;
  try {
    commit = git(root, 'rev-parse', '--verify', '--quiet', 'HEAD').trim();
  } catch {
    // No commits yet.
  }
  return { changes, commit, totals: { ...changes.totals, lines: changes.files.reduce((sum, f) => sum + newLines(f.diff).length, 0) } };
}
const skippedCount = ({ skipped }) => Object.values(skipped).reduce((sum, n) => sum + n, 0);

function toScan({ id, startedAt, finishedAt, status, branch = null, commit = null, totals, options, findings, counts, risk, errors }) {
  const securityCount = findings.filter((f) => f.category === 'security').length;
  return {
    runId: id, startedAt, finishedAt, status, branch, commit, files: totals?.files ?? null, lines: totals?.lines ?? null, skippedCount: totals ? skippedCount(totals) : null,
    exclude: options.exclude, counts, securityCount, qualityCount: findings.length - securityCount, risk, errorCount: errors.length,
  };
}

const currentBranch = (root) => git(root, 'branch', '--show-current').trim() || null;

/** The status of a pull request on the board, from its `review`. The page derives it in the same way. */
function pullStatus(review) {
  if (!review) return 'not_reviewed';
  if (review.status === 'running') return 'in_progress';
  if (review.status === 'failed') return 'failed';
  return review.stale ? 'stale' : 'completed';
}

const countBySeverity = (findings) => Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]));

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      // Past the cap the rest is thrown away, until the answer closes the connection.
      if (size > MAX_BODY) reject(new HttpError(413, 'the request body is over 1 MB'));
      else chunks.push(chunk);
    });
    req.on('error', reject);
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      let body;
      try {
        body = text ? JSON.parse(text) : {};
      } catch {
        // Answered below.
      }
      if (body && typeof body === 'object' && !Array.isArray(body)) resolve(body);
      else reject(new HttpError(400, 'the request body must be a JSON object'));
    });
  });
}

/**
 * Start the dashboard on 127.0.0.1. `port` 0 picks a free one. `makeStage` replaces the model in tests,
 * and `github` what openGithub() uses to reach GitHub and to run git in the copies.
 * Resolves to `{server, port, token, url}`; the URL carries the token.
 */
export async function startServer({ port, makeStage = anthropicStage, github: githubOptions }) {
  const github = openGithub(githubOptions);
  const dir = dataDir();
  const store = openStore(dir);
  const token = randomBytes(32).toString('hex');
  let job = null;

  const findRepo = (id) => {
    const repo = store.listRepos().find((r) => r.id === id);
    if (!repo) throw new HttpError(404, 'no such repository');
    return repo;
  };
  const findGithubRepo = (id) => {
    const repo = findRepo(id);
    if (repo.source !== 'github') throw new HttpError(400, 'only a GitHub repository has pull requests here');
    return repo;
  };
  const withMissing = ({ config, ...repo }) => ({ source: 'local', ...repo, missing: isMissing(repo), ...(repo.source === 'github' && { downloaded: hasCopy(repo.path) }) });
  const rootToRead = (repo) => (repo.source === 'github' ? openCopy(dir, repo) : openRepo(repo));
  const lastScanAt = (id) => {
    for (const run of store.runs(id)) if (run.finishedAt) return run.finishedAt;
    return null;
  };

  function currentFindings(repo) {
    let secrets;
    // Newest first, so a secrets run found before the review is newer than it.
    for (const run of store.runs(repo.id)) {
      if (run.status !== 'done') continue;
      if (run.kind === 'secrets') secrets ??= run.findings;
      else {
        if (!secrets) return run.findings;
        const same = (a, b) => (a.file === b.file && a.line === b.line && a.title === b.title) || (a.fingerprint !== undefined && a.fingerprint === b.fingerprint);
        return [...secrets, ...run.findings.filter((f) => !secrets.some((s) => same(s, f)))].sort(bySeverity);
      }
    }
    return secrets ?? [];
  }

  // ponytail: reads the runs of every repository on each call. Keep an index if that gets slow.
  function summaries(repos, kind, limit) {
    return repos
      .flatMap((repo) =>
        [...store.runs(repo.id)]
          .filter((run) => !kind || run.kind === kind)
          .map(({ findings, skipped, skippedMore, errors, progress, ...run }) => ({ ...run, repoName: repo.name, errorCount: errors.length })),
      )
      .sort((a, b) => (a.id < b.id ? 1 : -1))
      .slice(0, limit);
  }

  const reviewsPull = (run, number) => run.kind === 'review' && run.options.target === 'pull' && run.options.number === number;

  function toReview({ id, status, startedAt, finishedAt, counts, risk, errorCount, headSha = null }, currentSha) {
    return { runId: id, status, startedAt, finishedAt, counts, risk, errorCount, headShaReviewed: headSha, stale: headSha && currentSha ? headSha !== currentSha : null };
  }

  async function pullBoard(query) {
    const [id, status, search] = ['repo', 'status', 'search'].map((name) => query.get(name));
    if (status !== null) oneOf('status', status, PULL_STATUSES);
    const wanted = integer('page', query.get('page') ?? '1', 1, 999_999_999);
    const repos = id === null ? store.listRepos().filter((r) => r.source === 'github') : [findGithubRepo(id)];
    const problems = [];
    // ponytail: asks for all repositories at once. Limit that if GitHub refuses it for people who open very many.
    const lists = await Promise.all(
      repos.map(async (repo) => {
        try {
          return [repo, await github.recentPulls(repo.fullName)];
        } catch (err) {
          if (!(err instanceof HttpError)) console.error(describe(err));
          return [repo, [], err instanceof HttpError ? { error: err.message, code: err.code } : { error: 'this failed; the terminal has the details' }];
        }
      }),
    );
    const text = (search ?? '').trim().toLowerCase();
    const all = lists.flatMap(([repo, pulls, problem]) => {
      if (problem) problems.push({ repoId: repo.id, repoName: repo.name, ...problem });
      if (!pulls.length) return [];
      const runs = summaries([repo], 'review', Infinity);
      return pulls.map((pull) => {
        const run = runs.find((r) => reviewsPull(r, pull.number));
        return { repoId: repo.id, repoName: repo.name, ...pull, review: run ? toReview(run, pull.headSha) : null };
      });
    });
    const shown = all
      .filter((p) => (status === null || pullStatus(p.review) === status) && [p.title, `#${p.number}`, p.author ?? ''].some((part) => String(part).toLowerCase().includes(text)))
      .sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt));
    const pages = Math.max(1, Math.ceil(shown.length / PULLS_ON_PAGE));
    const page = Math.min(wanted, pages);
    return { pulls: shown.slice((page - 1) * PULLS_ON_PAGE, page * PULLS_ON_PAGE), page, pages, total: shown.length, problems };
  }

  function timeline(repo, number) {
    const runs = [...store.runs(repo.id)].filter((run) => reviewsPull(run, number)).reverse();
    return runs.flatMap(({ id: runId, status, startedAt, finishedAt: at, headSha = null, options, counts, risk, errors }) => [
      { type: 'review_started', runId, at: startedAt, headSha, options },
      ...(status === 'done' ? [{ type: 'review_completed', runId, at, counts, risk, errorCount: errors.length }] : []),
      ...(status === 'failed' ? [{ type: 'review_failed', runId, at, error: errors[0] ?? null }] : []),
    ]);
  }

  /** `headSha` is the newest commit of the pull request that a review looks at. */
  function createRun(repo, kind, options, headSha) {
    const run = {
      id: newRunId(),
      repoId: repo.id,
      kind,
      options,
      ...(headSha && { headSha }),
      startedAt: new Date().toISOString(),
      finishedAt: null,
      status: 'running',
      progress: [],
      findings: [],
      skipped: [],
      errors: [],
      counts: countBySeverity([]),
      risk: null,
    };
    store.saveRun(run);
    return run;
  }

  /** Store a finished run. On Windows a program that holds the file open, such as a virus scanner, makes this fail for a moment. */
  async function saveFinished(run) {
    for (let attempt = 1; ; attempt++) {
      try {
        store.saveRun(run);
        break;
      } catch (err) {
        if (attempt < SAVE_ATTEMPTS) {
          await new Promise((resolve) => setTimeout(resolve, SAVE_DELAY_MS));
          continue;
        }
        console.error(describe(err));
        // The message names the data directory, so only the code.
        run.errors.push(`The result could not be saved (${err.code ?? 'unknown error'}) and is lost when the server stops.`);
        store.keepRun(run);
        break;
      }
    }
    try {
      store.updateRepo(run.repoId, { lastScanAt: run.finishedAt });
    } catch (err) {
      console.error(describe(err));
    }
  }

  function fullPreview(repo) {
    if (repo.source === 'github' && !hasCopy(repo.path)) return { downloaded: false };
    const root = rootToRead(repo);
    const { commit, totals } = collectFull(root, reviewConfig(repo.config ?? {}).exclude);
    return { downloaded: true, branch: repo.source === 'github' ? repo.defaultBranch : currentBranch(root), commit, totals, limits: FULL_LIMITS };
  }

  function fullScans(repo) {
    const scans = [...store.runs(repo.id)].filter(isFullScan).map(toScan);
    return { scans, latest: scans.find((s) => s.status === 'done') ?? null };
  }

  /** The changes of a full scan. The run gets the facts now, so that it has them also when the review fails. */
  function startFull(root, run, branch) {
    const { changes, commit, totals } = collectFull(root, run.options.exclude);
    Object.assign(run, { commit, branch, totals });
    run.progress.push(`Full review: ${totals.files} file(s), ${(totals.bytes / 1024).toFixed(1)} KB, to send to the Claude API; ${skippedCount(totals)} file(s) skipped`);
    return changes;
  }

  /**
   * The work of a run in a GitHub repository, on its copy. `info` is what GitHub says about it, read here if not given.
   * `review` is given the changes and what reviewChanges() needs to know about them.
   */
  async function runOnCopy(repo, run, info, review) {
    const { kind, options, progress } = run;
    const { target, number, count, base, exclude } = options;
    const say = (line) => progress.push(line);
    const root = copyPath(dir, repo);
    info ??= await github.repo(repo.fullName);
    store.updateRepo(repo.id, githubFields(info));
    await updateCopy(github, root, info, { base, number }, say);
    if (kind === 'secrets') {
      say('Scanning every file for secrets…');
      return { ...(await scanRepository(root, exclude)), errors: [] };
    }
    if (target === 'full') {
      const changes = startFull(root, run, info.defaultBranch);
      return { ...(await review(changes, { base: 'HEAD', committed: true })), skipped: changes.skipped };
    }
    if (target === 'pull') {
      // There can be a newer commit than when the run started. The board must not go on with the list from before it.
      run.headSha = git(root, 'rev-parse', pullRef(number)).trim();
      github.forgetPulls(repo.fullName);
    }
    let from = base && remoteBranch(base);
    if (target === 'commits') {
      // Along the first parents, as ~ counts.
      const older = git(root, 'rev-list', '--first-parent', '--count', `--max-count=${count + 1}`, 'HEAD') - 1;
      if (!older) throw new HttpError(409, 'the default branch has only one commit, so there is nothing to compare it with');
      say(`Reviewing the last ${older === 1 ? 'commit' : `${older} commits`} on ${info.defaultBranch}`);
      from = `HEAD~${older}`;
    }
    try {
      if (target === 'pull') await checkOut(github, root, pullRef(number));
      const changes = collectChanges(root, { base: from, committed: true, exclude });
      return { ...(await review(changes, { base: from, committed: true })), skipped: changes.skipped };
    } finally {
      // A failure here must not lose the review. The next run checks out the default branch again.
      if (target === 'pull') await checkOut(github, root, remoteBranch(info.defaultBranch)).catch((err) => console.error(describe(err)));
    }
  }

  /** Do the work of a run and store the result. Handles its own errors. */
  // ponytail: git runs synchronously, so the server answers nothing meanwhile, at most 30 seconds per command. Use a worker if that hurts.
  async function performRun(repo, active, info) {
    // A page that polls must not see the run finished before it is saved.
    const run = { ...active, errors: [] };
    // Let the 202, or requests that wait between two repositories, go out first.
    await nextTurn();
    const { mode, base, exclude, securityOnly, model, effort } = run.options;
    let reviewed = false;
    const review = (changes, from) =>
      reviewChanges(changes, { ...from, securityOnly, model, effort }, (line) => run.progress.push(line), (stageOptions) => {
        const stage = makeStage(stageOptions);
        return async (prompt, schema) => {
          const answer = await stage(prompt, schema);
          if (answer.findings) reviewed = true;
          return answer;
        };
      });
    try {
      if (repo.source === 'github') {
        Object.assign(run, await runOnCopy(repo, run, info, review));
      } else {
        const root = openRepo(repo);
        const changes = mode === 'full' ? startFull(root, run, currentBranch(root)) : collectChanges(root, { staged: mode === 'staged', base, exclude });
        const result = run.kind === 'secrets' ? { findings: secretFindings(changes.files), errors: [] } : await review(changes, { base });
        Object.assign(run, result, { skipped: changes.skipped });
      }
      if (isFullScan(run) && run.skipped.length > MAX_SKIPPED) Object.assign(run, { skippedMore: run.skipped.length - MAX_SKIPPED, skipped: run.skipped.slice(0, MAX_SKIPPED) });
      // If no batch was reviewed, as when offline, "done" would replace the current findings with none.
      run.status = run.errors.length && !reviewed ? 'failed' : 'done';
    } catch (err) {
      console.error(describe(err));
      run.status = 'failed';
      // git's own message can name paths outside the repository.
      run.errors.push(err instanceof HttpError ? err.message : isAuthError(err) ? describe(err) : 'The run failed; the terminal has the details.');
    }
    run.counts = countBySeverity(run.findings);
    if (run.status === 'done' || run.findings.length) run.risk = riskLevel(run.findings);
    run.finishedAt = new Date().toISOString();
    await saveFinished(run);
    Object.assign(active, run);
  }

  function assertIdle() {
    if (job) throw new HttpError(409, 'a run is already active');
  }

  function startRun(repo, kind, options, info, headSha) {
    assertIdle();
    const run = createRun(repo, kind, options, headSha);
    job = { type: 'run', startedAt: run.startedAt, run, done: 0, total: 1 };
    performRun(repo, run, info).finally(() => (job = null));
    return run.id;
  }

  /** Start a run in a GitHub repository once GitHub has answered, so that its errors go to the browser and leave no run. */
  async function startGithubRun(repo, body) {
    const options = githubRunOptions(body);
    assertIdle();
    copyPath(dir, repo);
    const info = await github.repo(repo.fullName);
    let headSha;
    if (options.target === 'pull') ({ base: options.base, headSha } = await github.pull(repo.fullName, options.number));
    // It may have been removed meanwhile.
    return startRun(findRepo(repo.id), body.kind, options, info, headSha);
  }

  async function scanAll(repos) {
    for (const { id } of repos) {
      // It may have been removed since the scan started.
      const repo = store.listRepos().find((r) => r.id === id);
      if (repo) {
        job.run = createRun(repo, 'secrets', { mode: repo.source === 'github' ? 'full' : 'working', exclude: reviewConfig(repo.config ?? {}).exclude });
        await performRun(repo, job.run);
      }
      job.done++;
    }
  }

  function startScan() {
    assertIdle();
    const repos = store.listRepos().filter((repo) => !isMissing(repo));
    if (!repos.length) throw new HttpError(400, 'there is no repository to scan');
    job = { type: 'scan', startedAt: new Date().toISOString(), run: null, done: 0, total: repos.length };
    scanAll(repos)
      .catch((err) => console.error(describe(err)))
      .finally(() => (job = null));
    return repos.length;
  }

  function addRepo(body) {
    onlyFields(body, ['path']);
    textOption('path', body.path);
    // Before anything looks the path up: opening a network path can send the user's Windows credentials to that server.
    if (isNetworkPath(body.path)) throw new HttpError(400, 'network and device paths are not supported; use a local path');
    if (!path.isAbsolute(body.path)) throw new HttpError(400, 'path must be an absolute path');
    if (!fs.statSync(body.path, { throwIfNoEntry: false })?.isDirectory()) throw new HttpError(400, 'there is no directory at this path');
    const root = rootOf(body.path);
    if (!root) throw new HttpError(400, 'this path is not in a git work tree, or git refuses to open it; run git status there to see why');
    if (isNetworkPath(root)) throw new HttpError(400, "the repository's work tree is on a network path and cannot be added");
    const id = repoId(root);
    const info = gitInfo(root);
    const repos = store.listRepos();
    if (repos.some((r) => r.id === id)) throw new HttpError(409, 'this repository is already registered');
    const repo = { id, source: 'local', path: root, name: path.basename(root) || root, ...info, lastScanAt: lastScanAt(id), addedAt: new Date().toISOString() };
    store.saveRepos([...repos, repo]);
    return withMissing(repo);
  }

  /** Returns the status and the answer of the endpoint. */
  async function openGithubRepo(body) {
    onlyFields(body, ['fullName']);
    if (!isFullName(body.fullName)) throw new HttpError(400, 'fullName must be owner/name, with letters, digits, "-", "_" and "." only');
    const registered = (fullName) => store.listRepos().find((r) => r.id === repoId(`github:${fullName.toLowerCase()}`));
    let repo = registered(body.fullName);
    if (repo) return [200, { repo: withMissing(repo) }];
    const info = await github.repo(body.fullName);
    // Another request can have been faster.
    repo = registered(info.fullName);
    if (repo) return [200, { repo: withMissing(repo) }];
    const id = repoId(`github:${info.fullName.toLowerCase()}`);
    repo = { id, source: 'github', path: path.join(dir, 'clones', id), name: info.fullName, fullName: info.fullName, ...githubFields(info), lastScanAt: lastScanAt(id), addedAt: new Date().toISOString() };
    store.saveRepos([...store.listRepos(), repo]);
    return [201, { repo: withMissing(repo) }];
  }

  async function sync() {
    const failed = [];
    for (const repo of store.listRepos()) {
      await nextTurn();
      if (isMissing(repo)) continue;
      try {
        if (repo.source === 'github') {
          store.updateRepo(repo.id, githubFields(await github.repo(repo.fullName)));
          continue;
        }
        // ponytail: stored, so it stays missing until the repository is removed and added again.
        const offline = isNetworkPath(rootOf(repo.path) ?? '');
        store.updateRepo(repo.id, offline ? { missing: true } : gitInfo(openRepo(repo)));
      } catch (err) {
        console.error(describe(err));
        failed.push(repo.id);
      }
    }
    return { repos: store.listRepos().map(withMissing), failed };
  }

  function removeRepo(id) {
    const repo = findRepo(id);
    if (job?.run?.repoId === id) throw new HttpError(409, 'a run is active in this repository');
    if (repo.source === 'github') removeCopy(dir, repo);
    store.saveRepos(store.listRepos().filter((r) => r.id !== id));
    return {};
  }

  function findings(query) {
    const [repo, severity, category, secrets] = ['repo', 'severity', 'category', 'secrets'].map((name) => query.get(name));
    if (severity !== null) oneOf('severity', severity, SEVERITIES);
    if (category !== null) oneOf('category', category, CATEGORIES);
    if (secrets !== null) oneOf('secrets', secrets, ['true', 'false']);
    return (repo === null ? store.listRepos() : [findRepo(repo)])
      .flatMap((r) => currentFindings(r).map((f) => ({ ...f, repoId: r.id, repoName: r.name })))
      .filter(
        (f) => (severity === null || f.severity === severity) && (category === null || f.category === category) && (secrets === null || (f.fingerprint !== undefined) === (secrets === 'true')),
      )
      .sort(
        (a, b) =>
          SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.repoName.localeCompare(b.repoName) || a.repoId.localeCompare(b.repoId) || bySeverity(a, b),
      );
  }

  function overview() {
    const repos = store.listRepos();
    const perRepo = repos.map((repo) => ({ id: repo.id, name: repo.name, findings: currentFindings(repo) }));
    const all = perRepo.flatMap((r) => r.findings);
    return {
      repositories: repos.length,
      findings: countBySeverity(all),
      secrets: all.filter((f) => f.fingerprint !== undefined).length,
      recentRuns: summaries(repos, null, 10),
      topRepositories: perRepo
        .map((r) => ({ ...r, findings: r.findings.length }))
        .filter((r) => r.findings)
        .sort((a, b) => b.findings - a.findings)
        .slice(0, 5),
    };
  }

  function report(res, query) {
    const id = query.get('repo') ?? 'all';
    const format = oneOf('format', query.get('format') ?? 'html', ['html', 'md']);
    const repos = id === 'all' ? store.listRepos() : [findRepo(id)];
    const sections = repos.map((repo) => ({ repo, findings: currentFindings(repo) }));
    const date = new Date().toISOString();
    const name = (id === 'all' ? 'all' : repos[0].name).replace(/[^\w.-]/g, '_');
    res.setHeader('Content-Disposition', `attachment; filename="opencant-report-${name}-${date.slice(0, 10)}.${format}"`);
    if (format === 'html') send(res, 200, HTML, htmlReport(sections, date));
    else send(res, 200, 'text/markdown; charset=utf-8', markdownReport(sections, date));
  }

  // [method, path, handler]. A handler returns the JSON to send, `[status, JSON]`, or undefined when it has answered itself.
  const ROUTES = [
    ['GET', /^\/api\/state$/, () => ({
      version,
      dataDir: dir,
      hasApiKey: Boolean(process.env.ANTHROPIC_API_KEY),
      job: job && { type: job.type, startedAt: job.startedAt, repoId: job.run?.repoId ?? null, runId: job.run?.id ?? null, done: job.done, total: job.total },
      defaults: { model: DEFAULT_MODEL, effort: DEFAULT_EFFORT },
      efforts: EFFORTS,
      scanLimits: FULL_LIMITS,
    })],
    ['GET', /^\/api\/repos$/, () => ({ repos: store.listRepos().map(withMissing) })],
    ['POST', /^\/api\/repos$/, ({ body }) => [201, { repo: addRepo(body) }]],
    ['POST', /^\/api\/repos\/sync$/, ({ body }) => (onlyFields(body, []), sync())],
    ['DELETE', /^\/api\/repos\/([0-9a-f]+)$/, ({ ids, body }) => (onlyFields(body, []), removeRepo(ids[0]))],
    ['POST', /^\/api\/repos\/([0-9a-f]+)\/runs$/, async ({ ids, body }) => {
      const repo = findRepo(ids[0]);
      oneOf('kind', body.kind, KINDS);
      onlyFields(body, runFields(repo, body));
      const full = withConfig(repo, body);
      if (repo.source === 'github') return [202, { runId: await startGithubRun(repo, full) }];
      return [202, { runId: startRun(repo, body.kind, runOptions(openRepo(repo), full)) }];
    }],
    ['GET', /^\/api\/repos\/([0-9a-f]+)\/config$/, ({ ids }) => reviewConfig(findRepo(ids[0]).config ?? {})],
    ['PUT', /^\/api\/repos\/([0-9a-f]+)\/config$/, ({ ids, body }) => {
      const { id } = findRepo(ids[0]);
      const config = reviewConfig(body);
      store.updateRepo(id, { config });
      return config;
    }],
    ['GET', /^\/api\/repos\/([0-9a-f]+)\/full-preview$/, ({ ids }) => fullPreview(findRepo(ids[0]))],
    ['GET', /^\/api\/repos\/([0-9a-f]+)\/scans$/, ({ ids }) => fullScans(findRepo(ids[0]))],
    ['GET', /^\/api\/repos\/([0-9a-f]+)\/pulls$/, async ({ ids }) => {
      const pulls = await github.pulls(findGithubRepo(ids[0]).fullName);
      return { pulls: pulls.map(({ htmlUrl, headSha, ...pull }) => pull) };
    }],
    ['GET', /^\/api\/repos\/([0-9a-f]+)\/pulls\/([^/]+)\/timeline$/, ({ ids: [id, number] }) => ({ events: timeline(findGithubRepo(id), integer('number', number, 1, 999_999_999)) })],
    ['GET', /^\/api\/pulls$/, ({ query }) => pullBoard(query)],
    ['POST', /^\/api\/scan$/, ({ body }) => (onlyFields(body, []), [202, { total: startScan() }])],
    ['GET', /^\/api\/runs$/, ({ query }) => {
      const [repo, kind] = [query.get('repo'), query.get('kind')];
      if (kind !== null) oneOf('kind', kind, KINDS);
      const limit = integer('limit', query.get('limit') ?? '50', 1, 1000);
      return { runs: summaries(repo === null ? store.listRepos() : [findRepo(repo)], kind, limit) };
    }],
    ['GET', /^\/api\/runs\/([0-9a-f]+)\/([0-9TZa-f-]+)$/, ({ ids: [repo, id] }) => {
      findRepo(repo);
      // The file of the active run has no progress yet.
      const run = job?.run?.id === id && job.run.repoId === repo ? job.run : store.readRun(repo, id);
      if (!run) throw new HttpError(404, 'no such run');
      return { run };
    }],
    ['GET', /^\/api\/findings$/, ({ query }) => ({ findings: findings(query) })],
    ['GET', /^\/api\/overview$/, overview],
    ['GET', /^\/api\/repos\/([0-9a-f]+)\/file$/, ({ ids, query }) => {
      const repo = findRepo(ids[0]);
      const name = textOption('path', query.get('path'));
      // The model can give line 0.
      const line = integer('line', query.get('line') ?? '1', 0, 999_999_999);
      return excerpt(rootToRead(repo), name, line);
    }],
    ['GET', /^\/api\/repos\/([0-9a-f]+)\/guidance$/, ({ ids }) => {
      const repo = findRepo(ids[0]);
      if (repo.source !== 'github' || hasCopy(repo.path)) return getGuidance(rootToRead(repo));
      const none = { text: '', exists: false };
      return { rules: none, learnings: none, note: 'This repository has not been downloaded yet. Its first review or secrets scan downloads it.' };
    }],
    ['PUT', /^\/api\/repos\/([0-9a-f]+)\/guidance$/, ({ ids, body }) => {
      const repo = findRepo(ids[0]);
      if (repo.source === 'github') throw new HttpError(409, 'the rules and learnings of a GitHub repository are edited in the repository');
      const root = openRepo(repo);
      putGuidance(root, body);
      return getGuidance(root);
    }],
    ['GET', /^\/api\/repos\/([0-9a-f]+)\/metrics$/, ({ ids, query }) => {
      const weeks = integer('weeks', query.get('weeks') ?? '12', 1, 104);
      return metrics(rootToRead(findRepo(ids[0])), weeks);
    }],
    ['GET', /^\/api\/report$/, ({ res, query }) => report(res, query)],
    ['GET', /^\/api\/github$/, github.status],
    ['POST', /^\/api\/github\/redirect$/, ({ body }) => (onlyFields(body, ['access']), github.startRedirect(oneOf('access', body.access, ['public', 'private']), `http://127.0.0.1:${actualPort}${CALLBACK}`))],
    ['POST', /^\/api\/github\/device$/, ({ body }) => (onlyFields(body, ['access']), github.startDevice(oneOf('access', body.access, ['public', 'private'])))],
    ['POST', /^\/api\/github\/gh$/, ({ body }) => (onlyFields(body, []), github.signInWithGh())],
    ['POST', /^\/api\/github\/env$/, ({ body }) => (onlyFields(body, []), github.signInWithEnv())],
    ['DELETE', /^\/api\/github$/, ({ body }) => {
      onlyFields(body, []);
      github.signOut();
      return github.status();
    }],
    ['POST', /^\/api\/github\/repos\/open$/, ({ body }) => openGithubRepo(body)],
    ['GET', /^\/api\/github\/repos$/, ({ query }) => github.repos(oneOf('refresh', query.get('refresh') ?? 'false', ['true', 'false']) === 'true')],
  ];

  function send(res, status, type, content) {
    if (type === HTML) res.setHeader('Content-Security-Policy', "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    res.writeHead(status, { 'Content-Type': type });
    res.end(content);
  }
  const sendJson = (res, status, value) => send(res, status, 'application/json; charset=utf-8', JSON.stringify(value));

  function hasToken(req) {
    return sameText(req.headers['x-opencant-token'] ?? '', token);
  }

  async function answer(req, res) {
    // DNS rebinding: a hostile page can point its own name at 127.0.0.1, but the browser still sends that name.
    if (![`127.0.0.1:${actualPort}`, `localhost:${actualPort}`].includes(req.headers.host)) throw new HttpError(403, 'wrong Host header');
    const [pathname, search = ''] = req.url.split(/\?(.*)/s);
    if (pathname === CALLBACK) {
      if (req.method !== 'GET') throw new HttpError(405, 'method not allowed');
      const error = await github.finishRedirect(new URLSearchParams(search));
      return res.writeHead(302, { Location: error ? `/#/signin?error=${error}` : '/#/repos' }).end();
    }
    if (!pathname.startsWith('/api/')) {
      const file = STATIC.get(pathname);
      if (!file) throw new HttpError(404, 'not found');
      if (req.method !== 'GET') throw new HttpError(405, 'method not allowed');
      let content;
      try {
        content = fs.readFileSync(new URL(`public/${file[0]}`, import.meta.url));
      } catch {
        throw new HttpError(404, 'not found');
      }
      return send(res, 200, file[1], content);
    }
    if (!hasToken(req)) throw new HttpError(401, 'missing or wrong token; open the URL that opencant ui printed');

    const matching = ROUTES.filter(([, pattern]) => pattern.test(pathname));
    if (!matching.length) throw new HttpError(404, 'not found');
    const route = matching.find(([method]) => method === req.method);
    if (!route) throw new HttpError(405, 'method not allowed');
    let body;
    if (req.method !== 'GET') {
      if (!/^application\/json\s*(;|$)/i.test(req.headers['content-type'] ?? '')) throw new HttpError(415, 'Content-Type must be application/json');
      body = await readBody(req);
    }
    const result = await route[2]({ res, body, query: new URLSearchParams(search), ids: pathname.match(route[1]).slice(1) });
    if (result === undefined) return;
    if (Array.isArray(result)) sendJson(res, ...result);
    else sendJson(res, 200, result);
  }

  // Without a Host header Node would answer by itself, without the headers below.
  const server = http.createServer({ requireHostHeader: false }, (req, res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store');
    answer(req, res).catch((err) => {
      // The request may not have been read to its end.
      res.setHeader('Connection', 'close');
      if (err instanceof HttpError) return sendJson(res, err.status, { error: err.message, code: err.code });
      console.error(describe(err));
      sendJson(res, 500, { error: 'this failed; the terminal has the details' });
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', (err) => reject(err.code === 'EADDRINUSE' ? new Error(`port ${port} is already in use; choose another with --port, or --port 0 for any free one`) : err));
    server.listen(port, '127.0.0.1', resolve);
  });
  const actualPort = server.address().port;
  server.on('close', github.signOut);
  // After listening: if another server holds the port, its active run must stay as it is.
  try {
    store.failInterrupted();
  } catch (err) {
    server.close();
    throw err;
  }
  return { server, port: actualPort, token, url: `http://127.0.0.1:${actualPort}/#token=${token}` };
}
