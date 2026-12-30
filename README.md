# OpenCAnt

OpenCAnt is a command-line tool that reviews local git changes with a Claude model and prints the problems it finds. It does not modify your code.

## Install

Requires Node 20 or later and git. In a clone of this repository:

```sh
npm install
npm link              # puts `opencant` on your PATH
```

Without `npm link`, run `node /path/to/opencant/src/cli.js` instead of `opencant`.

## Sign in

```sh
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

## Usage

Run it inside a git repository:

```sh
opencant                      # everything not yet committed, including untracked files
opencant --staged             # only what is staged
opencant --base main          # everything since the merge-base with main, plus uncommitted work; not with --staged
opencant --exclude 'gen/**'   # do not review matching files; can be repeated
opencant --security-only      # report only security findings
opencant --secrets-only       # only the secrets scan: no model, API key or network; not with --github
opencant --json               # one JSON document on stdout: {findings, skipped, errors}
opencant --sarif ../out.sarif # also write the findings to a file as SARIF 2.1.0
opencant --fail-on major      # exit 1 on major or critical findings (default: critical)
opencant --effort high        # low, medium (default), high, xhigh or max
opencant --model <model-id>   # use another Claude model
```

Findings go to stdout. Progress, skipped files and errors go to stderr.

`--sarif` works in every mode and does not change the other output. The file is written only when no part of the review failed, even with no findings, so a failed run does not close alerts; a file already at that path is then left as it is. It does not cover files OpenCAnt skipped, such as excluded files and those over the file or size limits. If it cannot be written, the exit code is 2, whatever was found. When running locally, write it outside the repository or to a gitignored path, otherwise the next run reviews it as a change.

`--exclude` takes a git `:(glob)` pathspec relative to the repository root: `*` does not match `/`, `**` matches any number of directories, matching is case-sensitive, and the plain name of a directory covers everything under it. A pattern with wildcards needs a trailing `/**` to cover a directory: `**/node_modules/**`, not `**/node_modules`. Excluded files are listed as skipped and do not count toward the file limit. The model can still read them as context.

To check for secrets before every commit, put this in `.git/hooks/pre-commit` and make it executable:

```sh
#!/bin/sh
opencant --staged --secrets-only
```

## Secrets

Every review also scans the added lines for secrets, without the model. Each one is reported as a critical security finding, even if the model part of the review fails. It finds AWS access key IDs, GitHub tokens, GitLab tokens, Slack tokens, Slack webhook URLs, Stripe live keys, Google API keys, Anthropic API keys, OpenAI API keys, npm tokens, SendGrid API keys and private keys.

The secret itself is never printed or posted, only its kind, its first four characters and its length, or a fixed text for a private key. If the model quotes a secret of one of these kinds in a finding, it is redacted there too. A private key quoted without its header line is not recognised as one. The hidden marker in a secret's comment and the `--json` output carry a short hash of the secret (`fingerprint` in the JSON).

To silence a false match, put `opencant:allow-secret` on that line, or leave the file out with `--exclude`.

The scan does not look for passwords or random-looking strings in general, and it does not search git history. Skipped files and anything after the first 10,000 characters of a line are not scanned. A token joined directly to other letters, digits, `_` or `-` is not matched. Values that look like placeholders are ignored: those containing `example`, `your`, `placeholder` or `xxxx`, and Slack, Anthropic and OpenAI keys without a digit.

On a line that holds a secret, a security finding from the model is replaced by the secret finding.

## Rules and learnings

Two optional Markdown files steer every review:

- `.opencant/rules.md`: what the reviewer must apply, such as project conventions and things to always flag.
- `.opencant/learnings.md`: facts about the project that explain away findings, so the same false finding is not reported again.

They apply to all files. They can change what is reported, but not the output format or what the tools may read. With `--security-only`, a broken rule is reported only if the model labels it a security problem.

A file that is over 32 KB, starts with a UTF-16 byte order mark or contains NUL bytes is not applied and is listed as skipped. Local reviews read both files from the working tree, where the same goes for a gitignored file or one reached through a link.

With `--github`, OpenCAnt reads both files from the base branch as it is when the review runs. A pull request that adds or edits them is reviewed under the base branch's version until it is merged. This does not cover the workflow file: a pull request from the same repository can still edit that.

## GitHub Action

Add your Anthropic API key to the repository as a secret named `ANTHROPIC_API_KEY`, then add this workflow. It needs the two permissions shown, and a runner with Node 20 or newer, which GitHub-hosted runners have.

```yaml
name: OpenCAnt
on:
  pull_request:
    types: [opened, synchronize, reopened]
permissions:
  contents: read
  pull-requests: write
concurrency:
  group: opencant-${{ github.event.pull_request.number }}
  cancel-in-progress: true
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

- Findings at or above `comment-on` (default `major`) are posted inline on the changed lines. A later push does not repeat a comment already posted for the same file, line and category. A secret is matched by which secret it is as well, so a different secret on that line still gets its own comment.
- With a custom `github-token`, comments from earlier runs are not recognised, so every run posts again.
- One summary comment, updated on each push, holds the risk level, the findings not posted inline, skipped files and errors.
- The check fails when a finding is at or above `fail-on` (default `critical`). `model` and `effort` are also inputs.
- `exclude` takes `--exclude` patterns, one per line. `security-only: true` reports only security findings (default `false`).
- Only committed changes in the pull request are reviewed, and the model can read only files git tracks, not untracked files left by earlier steps. Pull requests from forks and from Dependabot are skipped, because GitHub does not give them secrets.
- To skip draft pull requests, add `if: github.event.pull_request.draft == false` to the `review` job and `ready_for_review` to the event `types`.
- `sarif-file` writes the findings to that path as SARIF, as `--sarif` does. The Action refuses to run if something already exists at that path, and it does not upload the file. Its output `sarif-written` is `true` when the file was written.

To show the findings in the repository's Security tab, add `security-events: write` to the workflow's `permissions`, set `sarif-file`, and upload the file in an extra step. Private repositories also need `actions: read` and GitHub's code security feature enabled.

```yaml
      - uses: GeneralSubhra/codecant@v1
        id: opencant
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          sarif-file: ${{ runner.temp }}/opencant.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always() && steps.opencant.outputs.sarif-written == 'true'
        with:
          sarif_file: ${{ runner.temp }}/opencant.sarif
```

`always()` uploads the file even when the check fails, and the `sarif-written` part skips the step when no file was written, such as for a failed review or a pull request from a fork. Dismissing an alert there is handled by GitHub, not by OpenCAnt.

## How it works

1. Plan: if more than five files changed, the model reads the whole diff and lists possible cross-file problems.
2. Review: files are reviewed in batches of five.
3. Verify: a second pass checks each finding against the code and drops the ones it cannot confirm.

The model has three read-only tools: read a file, search file contents, and list files. They only reach files in the repository that git tracks or would track.

## What leaves your machine

- The diff, the rules and learnings files, and any repository file the model chooses to read are sent to the Claude API. Conversation state is not kept on the server between turns.
- Secrets in the diff are sent too: the secrets scan reports them, it does not remove them from what the model gets. `--secrets-only` sends nothing.
- Gitignored files are never read. A file that is committed to git is not treated as ignored, even if it matches `.gitignore`.
- The default model, `claude-opus-5-6`, requires your organization to allow 30-day data retention. `--model` changes the model.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No finding at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on` |
| 2 | The review could not run, or part of it failed |

If part of the review failed and there is also a finding at or above `--fail-on`, the exit code is 1.

## Limits

- 50 files per review and 200 KB of diff per file. Anything over is listed as skipped.
- Deleted, binary and unreadable files, submodules, lockfiles and generated files (`.min.js`, `.min.css`, `.map`, `.snap`) are skipped and listed. So are conflicted files, but only with `--staged`.
- With `--staged`, the model's tools read the working tree, so line numbers can be off if a staged file also has unstaged edits.

## License

MIT. OpenCAnt is not affiliated with CodeAnt AI.
