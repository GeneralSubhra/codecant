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
opencant --json               # one JSON document on stdout: {findings, skipped, errors}
opencant --fail-on major      # exit 1 on major or critical findings (default: critical)
opencant --effort high        # low, medium (default), high, xhigh or max
opencant --model <model-id>   # use another Claude model
```

Findings go to stdout. Progress, skipped files and errors go to stderr.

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

- Findings at or above `comment-on` (default `major`) are posted inline on the changed lines. A later push does not repeat a comment already posted for the same file, line and category.
- With a custom `github-token`, comments from earlier runs are not recognised, so every run posts again.
- One summary comment, updated on each push, holds the risk level, the findings not posted inline, skipped files and errors.
- The check fails when a finding is at or above `fail-on` (default `critical`). `model` and `effort` are also inputs.
- Only committed changes in the pull request are reviewed, and the model can read only files git tracks, not untracked files left by earlier steps. Pull requests from forks and from Dependabot are skipped, because GitHub does not give them secrets.

## How it works

1. Plan: if more than five files changed, the model reads the whole diff and lists possible cross-file problems.
2. Review: files are reviewed in batches of five.
3. Verify: a second pass checks each finding against the code and drops the ones it cannot confirm.

The model has three read-only tools: read a file, search file contents, and list files. They only reach files in the repository that git tracks or would track.

## What leaves your machine

- The diff and any repository file the model chooses to read are sent to the Claude API. Conversation state is not kept on the server between turns.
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
