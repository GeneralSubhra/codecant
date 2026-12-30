# OpenCAnt GitHub Action: design

Date: 2026-12-30. Status: awaiting approval.

## Intent

Post an OpenCAnt review on every pull request, with no server to run. A repo owner adopts it
by adding one workflow file and one secret.

## Goals

- On a pull request, review the change and post the confirmed findings where a reviewer looks:
  inline on the diff, plus one summary comment.
- A second push to the same PR updates the summary and does not repeat inline comments.
- The check fails when a finding is at or above a chosen severity.

## Not in this version

Sequence diagrams, PR description writing, auto-resolving old comments, `@opencant` chat
commands, committable suggestion blocks, GitLab, Bitbucket and Azure DevOps, reviews of PRs
from forks.

## Would make it a failure

- Posting a secret, or reading files git ignores.
- A review that spams: the same finding posted again on every push.
- One bad line number making GitHub reject the whole review, so nothing is posted.

## Approaches considered

| | What it is | Trade-off |
|---|---|---|
| **A. GitHub Action (chosen)** | A workflow runs OpenCAnt in the repo's own CI and posts with the built-in token | No server. Comments come from `github-actions[bot]`. No fork PRs. |
| B. GitHub App + webhook server | An installable app with its own bot identity, as CodeAnt does | Works org-wide and on forks, but needs a hosted server, app registration and key handling. |
| C. `opencant pr <n>` run by hand | Fetches the PR with `gh` and posts as the user | Tiny, but nothing runs unless someone runs it. |

Chosen by the user on 2026-12-30: A. The code that turns findings into PR comments is the
part B would also need.

## How it works

1. **Trigger.** The `pull_request` event (opened, synchronize, reopened). Never
   `pull_request_target`, which would run untrusted PR code with secrets.
2. **Run.** `action.yml` at the repo root is a composite action: set up Node, install
   dependencies, run `opencant --base refs/remotes/origin/<base branch> --github`. The calling workflow
   checks the repo out with full history so the merge-base exists.
3. **Review.** Unchanged: plan, review in batches, verify.
4. **Post.** A new module `src/github.js`, using Node's built-in `fetch` and the job's
   `GITHUB_TOKEN`. No GitHub client library.
   - Findings at or above `--comment-on` (default `major`) whose line is inside a diff hunk
     become inline comments, sent as one PR review.
   - Everything else goes in the summary comment: lower-severity findings collapsed, findings
     that could not be attached to a diff line, skipped files, errors.
5. **Exit.** Same rule as the CLI: fail at or above `--fail-on` (default `critical`).

## Decisions (my calls, open to correction)

- **Line check before posting.** GitHub rejects a whole review if one comment points at a
  line outside the diff. Each finding's line is checked against the hunks first; a miss goes
  to the summary.
- **No repeats.** Every inline comment carries a hidden marker made from the file, line and
  category (not the title, which the model words differently from run to run). Before posting,
  existing comments are listed and matches are skipped.
- **The PR head must be checked out.** `actions/checkout` defaults to a merge commit, whose
  line numbers can differ from the head commit the comments attach to. The action stops with
  a clear message if the checked-out commit is not the PR head.
- **No pings.** Model-written text has its `@` mentions disarmed, so a crafted PR cannot make
  the bot notify people.
- **One summary, edited in place.** Found by a hidden marker, updated on each run.
- **Risk level is computed, not asked for.** High if any critical finding, Medium if any
  major, otherwise Low. No extra model call.
- **Fork PRs.** GitHub gives them no secrets and a read-only token. The action detects this,
  writes a notice to the job log and exits 0.
- **Permissions** the workflow must grant: `contents: read`, `pull-requests: write`.

## What a reviewer sees

Inline, on the changed line:

```
**Major · bug** Off-by-one drops the last page

When `total` is an exact multiple of `pageSize`, `pages` is one too small, so the
last page is never fetched. Use `Math.ceil(total / pageSize)`.
```

Summary comment:

```
## OpenCAnt review

**Risk: Medium** · 2 findings posted inline · commit `a1b2c3d`

<details><summary>3 minor findings</summary>
- `src/api.js:88` Unused retry counter
- ...
</details>

Skipped: `package-lock.json` (generated)
```

## Workflow a repo owner adds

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

## Testing

- Unit tests with a fake `fetch`: line check, marker-based skip, summary create versus update,
  fork detection, risk level.
- End to end needs the project pushed to a GitHub repo and a real pull request. That is a
  publishing step and waits for the owner's go-ahead.

## Left to the builder

Exact wording of comments, pagination of the existing-comments lookup (first 100 is enough
for a first version, noted in code), and how `action.yml` passes inputs.

## Changes after independent review (2026-12-30)

- **Only the pull request's commits are reviewed.** In the action, the diff is merge-base to
  `HEAD`, tree to tree. Working-tree changes and untracked files on the runner (build output,
  credential files written by other steps) are never reviewed. The local CLI is unchanged.
- **Only the bot's own comments are trusted.** Hidden markers count only on comments written
  by `github-actions[bot]`, so a commenter cannot suppress a finding or have the summary
  written over their comment. With a custom token the login differs and nothing is recognised
  as already posted.
- **Job log is inert.** Output in the action is wrapped in GitHub's stop-commands mechanism, so
  text from the model or the repository cannot issue runner commands.
- **Everything the bot did not write is disarmed** in comments: file names, titles, bodies and
  error messages.
- **The summary survives a rejected review.** If GitHub rejects the inline comments, they are
  shown in full in the summary instead.
- **No false all-clear.** With nothing reviewed the summary says so and shows no risk level.
- **Dependabot pull requests are skipped** with a notice, like forks.
- **No `setup-node` step.** The action uses the runner's Node (20 or newer).
- **The workflow uses a `concurrency` group** so two quick pushes do not post twice.

Known limits, accepted for this version:

- A finding is posted again if a later push moves its line. GitHub marks the older comment
  as outdated.
- Model-written comment text can contain links. GitHub proxies images, so viewers are not
  tracked, but a crafted pull request could get a link posted under the bot's name.
- Whether GitHub accepts the review request without a top-level `body` is unconfirmed until
  the first real run.
- In the action the model's tools read only git-tracked files, as they are on the runner's
  disk. If an earlier step in the same job writes a secret into a tracked file, the model can
  read it. Run the action in its own job, as the example workflow does.
