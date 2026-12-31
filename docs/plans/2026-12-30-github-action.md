# OpenCAnt GitHub Action Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run OpenCAnt on every pull request from a GitHub Action and post the review as inline comments plus one summary comment.

**Architecture:** A composite action runs the existing CLI with a new `--github` flag. A new module, `src/github.js`, turns findings into GitHub API calls made with Node's built-in `fetch`. The review pipeline (`src/review.js`) is not changed.

**Tech Stack:** Node (ESM, no build step), `node:test`, GitHub REST API, GitHub Actions composite action.

**Spec:** `docs/design/2026-12-30-github-action.md`

## Global Constraints

- No new dependencies. `@anthropic-ai/sdk` stays the only one.
- No TypeScript, no build step, no config file.
- `D:\codeant` is not a git repository. Do not run `git init` there and do not commit. Skip commit steps.
- Never read, edit or import anything under `research/`. Never open `.env`.
- Tests make no network calls. `fetch` is injected and faked.
- No real GitHub or Claude API call during this work.
- The GitHub token must never appear in an error message, a log line or a comment body.
- Action inputs reach shell steps through `env:` only. Never interpolate `${{ ... }}` inside a `run:` script.
- Mark a deliberate shortcut with a `// ponytail:` comment naming its ceiling.
- Test command: `node --test test/opencant.test.js test/github.test.js`. Update the `test` script in `package.json` to exactly that.

## Review Focus

1. A finding whose line is not inside a diff hunk: it must appear in the summary and must not be in the review payload (GitHub rejects the whole review otherwise). Test in Task 1.
2. A second run that produces a finding already posted: no second inline comment. Test in Task 2.
3. GitHub answers 403 or 422: the run ends with one error line naming the status and the endpoint, without the token. Test in Task 2.
4. The checked-out commit is not the pull request's head commit (the default `actions/checkout` gives a merge commit, whose line numbers differ): stop before reviewing, with a message telling the owner to check out the head SHA. Check in Task 3.
5. Model-written text containing `@name`: it must not notify anyone. Test in Task 1.

---

### Task 1: Turn findings into comment text

**Files:**
- Create: `src/github.js`
- Test: `test/github.test.js`

**Interfaces:**
- Consumes: a finding is `{file, line, severity, category, title, body}` with severity one of `SEVERITIES` from `src/review.js`; a file is `{path, diff}` from `src/diff.js`.
- Produces (all exported from `src/github.js`):
  - `commentableLines(diff: string): Set<number>`: new-file line numbers of the added and context lines in one file's diff.
  - `findingMarker(finding): string`: `<!-- opencant:XXXXXXXXXXXXXXXX -->`, 16 hex characters of the SHA-256 of `` `${file}\n${line}\n${category}` ``.
  - `SUMMARY_MARKER = '<!-- opencant-summary -->'`
  - `splitFindings(findings, files, commentOn): {inline: Finding[], summaryOnly: Finding[]}`
  - `riskLevel(findings): 'High' | 'Medium' | 'Low'`
  - `inlineBody(finding): string`
  - `summaryBody({findings, inline, skipped, errors, sha}): string`

- [ ] **Step 1: Write the failing tests** in `test/github.test.js`

```js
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
    [f({ line: 2 }), f({ line: 7 }), f({ line: 3, severity: 'minor' }), f({ file: 'gone.js' })], files, 'major');
  assert.deepEqual(inline.map((x) => x.line), [2]);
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
test('comment text cannot mention anyone', () => {
  const body = inlineBody(f({ title: 'ask @alice', body: 'cc @org/team' }));
  assert.ok(!/@alice|@org\/team/.test(body));
  assert.ok(body.endsWith(findingMarker(f({ title: 'ask @alice', body: 'cc @org/team' }))));
});
test('summaryBody starts with the marker and lists what was not posted inline', () => {
  const body = summaryBody({ findings: [f(), f({ line: 7, severity: 'minor', title: 'Small' })], inline: [f()],
    skipped: [{ path: 'package-lock.json', reason: 'generated' }], errors: ['review failed for b.js: boom'], sha: 'a1b2c3d4e5' });
  assert.ok(body.startsWith(SUMMARY_MARKER));
  for (const part of ['Risk: Medium', '1 finding posted inline', 'a1b2c3d', 'a.js:7', 'Small', 'package-lock.json', 'boom']) assert.ok(body.includes(part), part);
});
```

- [ ] **Step 2: Run** `node --test test/github.test.js`. Expected: fails, `src/github.js` does not exist.
- [ ] **Step 3: Implement the exports above.** Decisions the tests do not fix:
  - Mentions are disarmed by inserting a zero-width space (`\u200b`) after every `@` in model-written title and body.
  - Inline body layout: `**Major · bug** Title`, blank line, body, blank line, marker. Severity is capitalised.
  - Summary layout: marker, `## OpenCAnt review`, then `**Risk: X** · N finding(s) posted inline · commit \`<first 7 of sha>\``, then one collapsed `<details>` list of the findings not posted inline (each `` `file:line` title ``, with its severity), then `Skipped:` and `Errors:` lists when non-empty. With no findings at all, say `No problems found.`
- [ ] **Step 4: Run** `node --test test/github.test.js`. Expected: all pass.

### Task 2: Talk to GitHub

**Files:**
- Modify: `src/github.js`
- Test: `test/github.test.js`

**Interfaces:**
- Consumes: Task 1 exports.
- Produces:
  - `readContext(env = process.env): {repo, pr, sha, token, apiUrl, isFork} | null`. Reads the JSON file at `env.GITHUB_EVENT_PATH`; returns `null` when there is no `pull_request` in it. `repo` is `env.GITHUB_REPOSITORY`, `pr` is `pull_request.number`, `sha` is `pull_request.head.sha`, `token` is `env.GITHUB_TOKEN`, `apiUrl` is `env.GITHUB_API_URL` or `https://api.github.com`, `isFork` is true when `pull_request.head.repo.full_name` differs from `repo`.
  - `postReview({ctx, files, findings, skipped, errors, commentOn, fetch = globalThis.fetch}): Promise<{posted: number, alreadyPosted: number}>`

- [ ] **Step 1: Write the failing tests.** Use a fake `fetch` that records `{method, path, body}` for each call and answers from a table.

```js
test('readContext reads a pull_request event and detects forks', ...);
// event file: {pull_request: {number: 7, head: {sha: 'abc', repo: {full_name: 'o/r'}}}}, GITHUB_REPOSITORY 'o/r'
// -> {repo: 'o/r', pr: 7, sha: 'abc', isFork: false, apiUrl: 'https://api.github.com', token: 't'}
// head.repo.full_name 'someone/r' -> isFork true; an event file without pull_request -> null

test('postReview posts one review and creates the summary', ...);
// no existing comments -> calls in order:
//   GET  /repos/o/r/pulls/7/comments?per_page=100
//   POST /repos/o/r/pulls/7/reviews   body {commit_id: 'abc', event: 'COMMENT',
//        comments: [{path: 'a.js', line: 2, side: 'RIGHT', body: inlineBody(finding)}]}
//   GET  /repos/o/r/issues/7/comments?per_page=100
//   POST /repos/o/r/issues/7/comments body {body: summaryBody(...)}
// resolves {posted: 1, alreadyPosted: 0}

test('postReview does not repeat a finding that is already posted', ...);
// existing review comment whose body contains findingMarker(finding) -> no POST to /reviews; {posted: 0, alreadyPosted: 1}

test('postReview edits the existing summary', ...);
// existing issue comment {id: 99, body: SUMMARY_MARKER + '...'} -> PATCH /repos/o/r/issues/comments/99, no POST to /issues/7/comments

test('postReview with no inline findings posts only the summary', ...);

test('a GitHub error names the status and endpoint and never the token', ...);
// fetch answers 422 on POST /reviews -> rejects; message includes '422' and '/repos/o/r/pulls/7/reviews'; message does not include ctx.token
```

- [ ] **Step 2: Run** `node --test test/github.test.js`. Expected: the new tests fail.
- [ ] **Step 3: Implement.** Request headers: `Authorization: Bearer <token>`, `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`, `User-Agent: opencant`. A non-2xx response throws `Error(\`GitHub API ${status} on ${method} ${path}\`)`. The two lookups read the first 100 comments only; mark that with a `// ponytail:` comment.
- [ ] **Step 4: Run** `node --test test/github.test.js`. Expected: all pass.

### Task 3: Wire the CLI and the action

**Files:**
- Modify: `src/cli.js`, `package.json` (test script only), `README.md`
- Create: `action.yml`

**Interfaces:**
- Consumes: `readContext`, `postReview` from Task 2; `collectChanges`, `git` from `src/diff.js`.
- Produces: CLI flags `--github` (boolean) and `--comment-on <critical|major|minor>` (default `major`, validated like `--fail-on`); the action's inputs.

- [ ] **Step 1: CLI behaviour with `--github`**, in this order:
  1. `readContext()` returns `null`: print `opencant: --github needs a pull_request event (GITHUB_EVENT_PATH)`, exit 2.
  2. `isFork`: print `::notice::OpenCAnt does not review pull requests from forks` on stdout, exit 0. No review, no API call.
  3. `git rev-parse HEAD` differs from `ctx.sha`: print `opencant: the checked-out commit is not the pull request head. Use actions/checkout with ref: ${{ github.event.pull_request.head.sha }} and fetch-depth: 0`, exit 2. No review.
  4. Run the review as today. With no reviewable files, still call `postReview` with empty findings so an older summary is replaced.
  5. `postReview` rejects: print `opencant: <message>` on stderr, exit 2. Otherwise the existing exit-code rule applies.
  Without `--github` nothing changes.
- [ ] **Step 2: `action.yml`**, a composite action. Inputs: `anthropic-api-key` (required), `github-token` (default `${{ github.token }}`), `model` (`claude-sonnet-5-6`), `effort` (`medium`), `fail-on` (`critical`), `comment-on` (`major`). Steps: `actions/setup-node@v4` with `node-version: 22`; `npm ci --omit=dev` in `${{ github.action_path }}`; run `node "$GITHUB_ACTION_PATH/src/cli.js" --base "refs/remotes/origin/$BASE_REF" --github --model "$MODEL" --effort "$EFFORT" --fail-on "$FAIL_ON" --comment-on "$COMMENT_ON"` with `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, `BASE_REF` (`${{ github.base_ref }}`), `MODEL`, `EFFORT`, `FAIL_ON`, `COMMENT_ON` set under `env:`.
- [ ] **Step 3: README.** Add a "GitHub Action" section, keeping the file under 110 lines: the workflow below, the required secret, the required permissions, what gets posted, and that fork pull requests are skipped.

```yaml
name: OpenCAnt
on:
  pull_request:
    types: [opened, synchronize, reopened]
permissions:
  contents: read
  pull-requests: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
      - uses: GeneralSubhra/codecant@v1
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
```

- [ ] **Step 4: `package.json`.** Set `scripts.test` to `node --test test/opencant.test.js test/github.test.js`. Add `action.yml` nowhere else.
- [ ] **Step 5: Verify.** Run each and record the output:
  1. `npm test`: every test in both files passes.
  2. In a temp git repo with one commit, with `GITHUB_EVENT_PATH` pointing at `{"pull_request":{"number":1,"head":{"sha":"0000000000000000000000000000000000000000","repo":{"full_name":"o/r"}}}}`, `GITHUB_REPOSITORY=o/r`, `GITHUB_TOKEN=x`: `node <path>/src/cli.js --github` prints the not-the-head message, exit 2.
  3. Same, with `full_name` set to `someone/r`: prints the fork notice, exit 0.
  4. Same repo, `GITHUB_EVENT_PATH` unset: prints the needs-a-pull_request-event message, exit 2.
  5. `node src/cli.js --help` lists `--github` and `--comment-on`.
  6. `action.yml` parses as YAML and contains no `${{` inside any `run:` value.
