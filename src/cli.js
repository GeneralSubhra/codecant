#!/usr/bin/env node
import { randomUUID } from 'node:crypto';
import { parseArgs } from 'node:util';
import { collectChanges, git } from './diff.js';
import { postReview, readContext } from './github.js';
import { SEVERITIES, anthropicStage, isAuthError, review, shouldFail } from './review.js';

const EFFORTS = ['low', 'medium', 'high', 'xhigh', 'max'];
const USAGE = `Usage: opencant [review] [options]

Review uncommitted changes in the current git repository.

  --staged            review only what is staged
  --base <branch>     review everything since the merge-base with <branch>
  --json              print one JSON document: {findings, skipped, errors}
  --fail-on <level>   exit 1 at this severity or above: ${SEVERITIES.join(', ')} (default critical)
  --github            post the review to the pull request of the current GitHub Actions run
  --comment-on <level>  with --github, comment inline at this severity or above (default major)
  --model <id>        Claude model (default claude-opus-5-6)
  --effort <level>    ${EFFORTS.join(', ')} (default medium)
  --help              show this help`;

function parse() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      staged: { type: 'boolean' },
      base: { type: 'string' },
      json: { type: 'boolean' },
      'fail-on': { type: 'string', default: 'critical' },
      github: { type: 'boolean' },
      'comment-on': { type: 'string', default: 'major' },
      model: { type: 'string', default: 'claude-opus-5-6' },
      effort: { type: 'string', default: 'medium' },
      help: { type: 'boolean' },
    },
  });
  if (positionals.length > 1 || (positionals.length && positionals[0] !== 'review')) {
    throw new Error(`unknown command "${positionals.join(' ')}", see --help`);
  }
  if (values.base === '') throw new Error('--base needs a branch name');
  if (values.base && values.staged) throw new Error('--staged and --base cannot be used together');
  for (const flag of ['fail-on', 'comment-on']) {
    if (!SEVERITIES.includes(values[flag])) throw new Error(`--${flag} must be one of ${SEVERITIES.join(', ')}`);
  }
  if (!EFFORTS.includes(values.effort)) throw new Error(`--effort must be one of ${EFFORTS.join(', ')}`);
  return values;
}

// Findings are model text about an untrusted diff: keep escape sequences off the terminal.
const printable = (s) => s.replace(/[\u0000-\u001f\u007f-\u009f]/g, '');

/**
 * The Actions runner obeys commands such as `::error::` and `##[add-mask]` found in the
 * log, and findings can quote them from the pull request. Turn commands off around `run`.
 * `run` handles its own errors and may return a notice to show.
 */
async function withoutRunnerCommands(run) {
  const { log } = console;
  const token = randomUUID();
  // One stream only: the runner reads stdout and stderr separately, so their order is not fixed.
  console.error = console.warn = log;
  log(`::stop-commands::${token}`);
  const notice = await run();
  log(`::${token}::`);
  // After a failure other batches may still be running. They must not print from here on.
  console.log = console.error = console.warn = () => {};
  if (notice) log(`::notice::${notice}`);
}

async function main({ staged, base, json, 'fail-on': failOn, github, 'comment-on': commentOn, model, effort }) {
  let ctx;
  if (github) {
    ctx = readContext();
    if (!ctx) throw new Error('--github needs a pull_request event (GITHUB_EVENT_PATH)');
    if (ctx.isFork) return 'OpenCAnt does not review pull requests from forks';
    if (ctx.isDependabot) return 'OpenCAnt does not review pull requests from Dependabot, because GitHub gives them no secrets';
    if (git(process.cwd(), 'rev-parse', 'HEAD').trim() !== ctx.sha) {
      throw new Error(
        'the checked-out commit is not the pull request head. Use actions/checkout with ref: ${{ github.event.pull_request.head.sha }} and fetch-depth: 0',
      );
    }
    if (!base) throw new Error('--github needs --base');
  }

  const { root, files, skipped } = collectChanges(process.cwd(), { staged, base, committed: github });
  let result = { findings: [], errors: [] };
  // Findings are posted publicly, so the model must not see files an earlier step left in the workspace.
  const stageOptions = { model, effort, root, trackedOnly: github };
  if (files.length) result = await review(files, anthropicStage(stageOptions), (line) => console.error(line));
  const { findings, errors } = result;

  for (const s of skipped) console.error(`skipped ${s.path}: ${s.reason}`);
  for (const e of errors) console.error(`error: ${e}`);
  if (json) {
    console.log(JSON.stringify({ findings, skipped, errors }, null, 2));
  } else if (!files.length) {
    console.log('No reviewable changes.');
  } else {
    for (const f of findings) {
      console.log(`${printable(f.file)}:${f.line}  ${f.severity.toUpperCase()}  ${f.category}  ${printable(f.title)}`);
      console.log(`${f.body.split('\n').map((line) => `  ${printable(line)}`).join('\n')}\n`);
    }
    const count = `${findings.length} finding(s) in ${files.length} file(s)`;
    console.log(errors.length ? `Review incomplete: ${errors.length} error(s), ${count}.` : `${count}.`);
  }
  if (ctx) await postReview({ ctx, files, findings, skipped, errors, commentOn });
  if (shouldFail(findings, failOn)) process.exitCode = 1;
  else if (errors.length) process.exitCode = 2;
}

function describe(err) {
  if (isAuthError(err)) {
    return 'Not signed in to the Claude API, or the key was rejected. Run "ant auth login" or set ANTHROPIC_API_KEY.';
  }
  // Failed git commands carry git's own message in stderr.
  return `opencant: ${(err.stderr || err.message).trim().split('\n')[0]}`;
}

function fail(err) {
  console.error(describe(err));
  process.exitCode = 2;
}

try {
  const options = parse();
  if (options.help) console.log(USAGE);
  else if (options.github) await withoutRunnerCommands(() => main(options).catch(fail));
  else await main(options);
} catch (err) {
  fail(err);
}
