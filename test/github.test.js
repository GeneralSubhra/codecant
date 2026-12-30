import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
  SUMMARY_MARKER,
  commentableLines,
  findingMarker,
  inlineBody,
  postReview,
  readContext,
  riskLevel,
  splitFindings,
  summaryBody,
} from '../src/github.js';
import { secretFindings } from '../src/review.js';

const DIFF = `diff --git a/a.js b/a.js
--- a/a.js
+++ b/a.js
@@ -1,3 +1,4 @@
 one
-two
+TWO
+two and a half
 three
@@ -10,2 +11,2 @@
 ten
-eleven
+ELEVEN
`;
const f = (over) => ({ file: 'a.js', line: 2, severity: 'major', category: 'bug', title: 'T', body: 'B', ...over });

test('commentableLines covers added and context lines of the new file', () => {
  assert.deepEqual([...commentableLines(DIFF)].sort((a, b) => a - b), [1, 2, 3, 4, 11, 12]);
});
test('splitFindings keeps only anchored findings at or above the threshold inline', () => {
  const files = [{ path: 'a.js', diff: DIFF }];
  const { inline, summaryOnly } = splitFindings(
    [f({ line: 2 }), f({ line: 4, severity: 'critical' }), f({ line: 7 }), f({ line: 3, severity: 'minor' }), f({ file: 'gone.js' })], files, 'major');
  assert.deepEqual(inline.map((x) => x.line), [2, 4]);
  assert.equal(summaryOnly.length, 3);
});
test('riskLevel follows the worst severity', () => {
  assert.equal(riskLevel([f({ severity: 'minor' }), f({ severity: 'critical' })]), 'High');
  assert.equal(riskLevel([f()]), 'Medium');
  assert.equal(riskLevel([f({ severity: 'minor' })]), 'Low');
  assert.equal(riskLevel([]), 'Low');
});
test('findingMarker is stable across rewording and changes with the line', () => {
  assert.equal(findingMarker(f({ title: 'x' })), findingMarker(f({ title: 'y' })));
  assert.notEqual(findingMarker(f({ line: 2 })), findingMarker(f({ line: 3 })));
  assert.match(findingMarker(f()), /^<!-- opencant:[0-9a-f]{16} -->$/);
});
test('findingMarker of a finding without a fingerprint never changes, so comments already posted are recognised', () => {
  assert.equal(findingMarker(f({ file: 'config.js', line: 10, category: 'security' })), '<!-- opencant:c1e1c77765f1bd20 -->');
});
test('comment text cannot mention anyone', () => {
  const body = inlineBody(f({ title: 'ask @alice', body: 'cc @org/team' }));
  assert.ok(!/@alice|@org\/team/.test(body));
  assert.ok(body.endsWith(findingMarker(f({ title: 'ask @alice', body: 'cc @org/team' }))));
});
const summary = { files: [{ path: 'a.js', diff: DIFF }], findings: [], inline: [], skipped: [], errors: [], sha: 'a1b2c3d4e5', commentOn: 'major' };

test('summaryBody starts with the marker and lists what was not posted inline', () => {
  // `inline` holds an equal but distinct object, and the second finding differs from it only in severity and title.
  const body = summaryBody({ ...summary, inline: [f({ title: 'Big' })],
    findings: [f({ title: 'Big' }), f({ severity: 'minor', title: 'Same line' }), f({ line: 7, severity: 'minor', title: 'Small' })],
    skipped: [{ path: 'package-lock.json', reason: 'generated' }], errors: ['review failed for b.js: boom'], sha: 'a1b2c3d4e5' });
  assert.ok(body.startsWith(SUMMARY_MARKER));
  for (const part of ['Risk: Medium', '1 finding posted inline', 'a1b2c3d', 'a.js:7', 'Small', 'Same line', 'package-lock.json', 'boom']) assert.ok(body.includes(part), part);
  assert.ok(!body.includes('Big'));
});

test('readContext reads a pull_request event and detects forks', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opencant-event-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const read = (event) => {
    const file = path.join(dir, 'event.json');
    fs.writeFileSync(file, JSON.stringify(event));
    return readContext({ GITHUB_EVENT_PATH: file, GITHUB_REPOSITORY: 'o/r', GITHUB_TOKEN: 't' });
  };
  const pull = (full_name) => ({ pull_request: { number: 7, head: { sha: 'abc', repo: { full_name } } } });
  const expected = { repo: 'o/r', pr: 7, sha: 'abc', isFork: false, isDependabot: false, apiUrl: 'https://api.github.com', token: 't' };
  assert.deepEqual(read(pull('o/r')), expected);
  assert.deepEqual(read(pull('someone/r')), { ...expected, isFork: true });
  assert.deepEqual(read({ pull_request: { ...pull('o/r').pull_request, user: { login: 'dependabot[bot]' } } }), { ...expected, isDependabot: true });
  assert.equal(read({ ref: 'refs/heads/main' }), null);
  assert.equal(readContext({}), null);
});

const ctx = { repo: 'o/r', pr: 7, sha: 'abc', isFork: false, apiUrl: 'https://api.github.com', token: 'sekret-token' };
const input = { ctx, files: [{ path: 'a.js', diff: DIFF }], findings: [f()], skipped: [], errors: [], commentOn: 'major' };
const BOT = { login: 'github-actions[bot]' };
const COMMENTS = '/repos/o/r/pulls/7/comments?per_page=100';
const REVIEWS = '/repos/o/r/pulls/7/reviews';
const ISSUE_COMMENTS = '/repos/o/r/issues/7/comments';

/** Records each call and answers from `answers`, keyed by "METHOD path". Anything not listed gets an empty list. */
function fakeFetch(answers = {}) {
  const calls = [];
  const fetch = async (url, { method, headers, body }) => {
    const path = url.slice(ctx.apiUrl.length);
    assert.equal(headers.Authorization, `Bearer ${ctx.token}`);
    calls.push({ method, path, body: body && JSON.parse(body) });
    const { status = 200, json = [] } = answers[`${method} ${path}`] ?? {};
    return new Response(JSON.stringify(json), { status });
  };
  return { fetch, calls };
}

test('postReview posts one review and creates the summary', async () => {
  const { fetch, calls } = fakeFetch();
  assert.deepEqual(await postReview({ ...input, fetch }), { posted: 1, alreadyPosted: 0 });
  assert.deepEqual(calls, [
    { method: 'GET', path: COMMENTS, body: undefined },
    {
      method: 'POST',
      path: REVIEWS,
      body: { commit_id: 'abc', event: 'COMMENT', comments: [{ path: 'a.js', line: 2, side: 'RIGHT', body: inlineBody(f()) }] },
    },
    { method: 'GET', path: `${ISSUE_COMMENTS}?per_page=100`, body: undefined },
    {
      method: 'POST',
      path: ISSUE_COMMENTS,
      body: { body: summaryBody({ ...input, inline: input.findings, sha: 'abc' }) },
    },
  ]);
});

test('postReview does not repeat a finding that is already posted', async () => {
  const { fetch, calls } = fakeFetch({ [`GET ${COMMENTS}`]: { json: [{ id: 1, user: BOT, body: `old words\n\n${findingMarker(f())}` }] } });
  assert.deepEqual(await postReview({ ...input, fetch }), { posted: 0, alreadyPosted: 1 });
  assert.ok(!calls.some((c) => c.path === REVIEWS));
});

// Joined at runtime so that no secret-shaped string sits in this file.
const [SECRET, OTHER_SECRET] = ['a', 'b'].map((c) => 'gh' + 'p_' + c.repeat(36));
/** Post the secrets on config.js:10, where the bot already commented `existing`. */
async function postSecrets(line, existing, answers) {
  const files = [{ path: 'config.js', diff: `@@ -9,0 +10 @@\n+${line}\n` }];
  const { fetch, calls } = fakeFetch({ [`GET ${COMMENTS}`]: { json: existing.map((body, id) => ({ id, user: BOT, body })) }, ...answers });
  const result = await postReview({ ...input, files, findings: secretFindings(files), fetch }).catch((err) => err.message);
  const comments = calls.find((c) => c.path === REVIEWS)?.body.comments.map((c) => c.body) ?? [];
  assert.ok(![SECRET, OTHER_SECRET].some((secret) => JSON.stringify(calls).includes(secret)));
  return { result, comments, summary: calls.at(-1).body.body };
}

test('postReview posts a new secret on a line that has a model security comment', async () => {
  const { result, comments, summary } = await postSecrets(SECRET, [inlineBody(f({ file: 'config.js', line: 10, category: 'security' }))]);
  assert.deepEqual(result, { posted: 1, alreadyPosted: 0 });
  assert.equal(comments.length, 1);
  assert.match(summary, /1 finding posted inline/);
});

test('postReview does not repeat a secret, but posts a different one on the same line', async () => {
  const { comments } = await postSecrets(SECRET, []);
  const same = await postSecrets(SECRET, comments);
  assert.deepEqual([same.result, same.comments], [{ posted: 0, alreadyPosted: 1 }, []]);
  assert.match(same.summary, /1 finding posted inline/);
  const other = await postSecrets(OTHER_SECRET, comments);
  assert.deepEqual([other.result, other.comments.length], [{ posted: 1, alreadyPosted: 0 }, 1]);
  assert.match(other.summary, /1 finding posted inline/);
});

test('postReview gives two secrets on one line their own comments', async () => {
  const both = `${SECRET} ${OTHER_SECRET}`;
  const { result, comments, summary } = await postSecrets(both, []);
  assert.deepEqual(result, { posted: 2, alreadyPosted: 0 });
  assert.equal(new Set(comments.map((body) => body.split('\n').at(-1))).size, 2);
  assert.match(summary, /2 findings posted inline/);
  // One is already posted and GitHub rejects the other, so the summary carries that one.
  const rejected = await postSecrets(both, [comments[0]], { [`POST ${REVIEWS}`]: { status: 422 } });
  assert.match(rejected.result, /422/);
  assert.match(rejected.summary, /1 finding posted inline[^]*Could not be posted inline:/);
});

test('postReview edits the existing summary', async () => {
  const { fetch, calls } = fakeFetch({
    [`GET ${ISSUE_COMMENTS}?per_page=100`]: { json: [{ id: 98, user: BOT, body: 'hi' }, { id: 99, user: BOT, body: `${SUMMARY_MARKER}\nold` }] },
  });
  await postReview({ ...input, fetch });
  assert.deepEqual([calls.at(-1).method, calls.at(-1).path], ['PATCH', '/repos/o/r/issues/comments/99']);
  assert.ok(!calls.some((c) => c.method === 'POST' && c.path === ISSUE_COMMENTS));
});

test('postReview with no inline findings posts only the summary', async () => {
  const { fetch, calls } = fakeFetch();
  const result = await postReview({ ...input, findings: [f({ line: 7 })], fetch });
  assert.deepEqual(result, { posted: 0, alreadyPosted: 0 });
  assert.deepEqual(calls.filter((c) => c.method !== 'GET').map((c) => c.path), [ISSUE_COMMENTS]);
  assert.match(calls.at(-1).body.body, /a\.js:7/);
});

test('a GitHub error names the status and endpoint and never the token', async () => {
  const { fetch } = fakeFetch({ [`POST ${REVIEWS}`]: { status: 422, json: { message: ctx.token } } });
  await assert.rejects(postReview({ ...input, fetch }), ({ message }) => {
    assert.ok(message.includes('422') && message.includes(REVIEWS), message);
    return !message.includes(ctx.token);
  });
  // fetch itself quotes a header value it refuses, such as a token with a newline in it.
  const refuse = async () => {
    throw new TypeError(`Bearer ${ctx.token} is an invalid header value`);
  };
  await assert.rejects(postReview({ ...input, fetch: refuse }), ({ message }) => message.includes(COMMENTS) && !message.includes(ctx.token));
});

test('postReview ignores markers written by anyone else', async () => {
  const mallory = { login: 'mallory' };
  const { fetch, calls } = fakeFetch({
    [`GET ${COMMENTS}`]: { json: [{ id: 1, user: mallory, body: findingMarker(f()) }, { id: 2, user: null, body: findingMarker(f()) }] },
    [`GET ${ISSUE_COMMENTS}?per_page=100`]: { json: [{ id: 99, user: mallory, body: `${SUMMARY_MARKER}\nNo problems found.` }] },
  });
  assert.deepEqual(await postReview({ ...input, fetch }), { posted: 1, alreadyPosted: 0 });
  assert.deepEqual(calls.filter((c) => c.method !== 'GET').map((c) => `${c.method} ${c.path}`), [`POST ${REVIEWS}`, `POST ${ISSUE_COMMENTS}`]);
});

test('postReview still posts the summary when GitHub rejects the review', async () => {
  const { fetch, calls } = fakeFetch({ [`POST ${REVIEWS}`]: { status: 422 } });
  await assert.rejects(postReview({ ...input, findings: [f({ body: 'Whole explanation' })], fetch }), /422/);
  const { path, body } = calls.at(-1);
  assert.equal(path, ISSUE_COMMENTS);
  for (const part of ['0 findings posted inline', 'Whole explanation', 'GitHub API 422']) assert.ok(body.body.includes(part), part);
  assert.ok(!body.body.includes('<details>'));
});

test('summaryBody disarms file names, titles, bodies and errors', () => {
  const body = summaryBody({
    ...summary,
    findings: [f({ file: 'a`@victim`.js', line: 99, title: '@victim', body: '@victim <!-- x' }), f({ file: 'b`@victim.js', severity: 'minor', title: '@victim' })],
    skipped: [{ path: 'c`@victim`.map', reason: 'generated' }],
    errors: ['review failed for @victim/x.js: boom'],
  });
  assert.ok(!body.includes('@victim'), body);
  assert.ok(!body.replace(SUMMARY_MARKER, '').includes('<!--'));
  assert.ok(body.includes("- `c'@\u200bvictim'.map` (generated)"), body);
});

test('summaryBody does not claim a clean result when nothing was checked', () => {
  const skipped = [{ path: 'x.map', reason: 'generated' }];
  const nothing = summaryBody({ ...summary, files: [], skipped });
  assert.match(nothing, /Nothing was reviewed\./);
  assert.match(nothing, /x\.map/);
  const failed = summaryBody({ ...summary, errors: ['boom'] });
  assert.match(failed, /incomplete/);
  for (const body of [nothing, failed]) assert.doesNotMatch(body, /Risk|No problems/);
  assert.match(summaryBody(summary), /Risk: Low[^]*No problems found\./);
});

test('summaryBody shows an unattached finding in full, outside the collapsed list', () => {
  const body = summaryBody({ ...summary, findings: [f({ line: 99, severity: 'critical', title: 'Lost', body: 'Why it breaks' }), f({ severity: 'minor' })] });
  const [open, collapsed] = body.split('<details>');
  for (const part of ['a.js:99', 'Lost', 'Why it breaks']) assert.ok(open.includes(part), part);
  assert.ok(!collapsed.includes('Lost'));
});

test('summaryBody keeps errors and skipped files when a long list is cut', () => {
  const findings = Array.from({ length: 900 }, (_, i) => f({ line: i, severity: 'minor', title: 'long '.repeat(20) }));
  const body = summaryBody({ ...summary, findings, skipped: [{ path: 'x.map', reason: 'generated' }], errors: ['boom'] });
  assert.ok(body.length <= 65_000);
  assert.ok(body.includes('x.map') && body.includes('boom'));
});

test('the posted summary says when the review was security-only', async () => {
  const post = async (options) => {
    const { fetch, calls } = fakeFetch();
    await postReview({ ...input, findings: [], fetch, ...options });
    return calls.at(-1).body.body;
  };
  assert.match(await post({ securityOnly: true }), /^Security-only review: other problems are not reported\.$/m);
  assert.doesNotMatch(await post({}), /Security-only/);
});
