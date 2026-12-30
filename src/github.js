import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { newLines } from './diff.js';
import { SECURITY_ONLY_NOTICE, SEVERITIES } from './review.js';

export const SUMMARY_MARKER = '<!-- opencant-summary -->';

const capital = (s) => s[0].toUpperCase() + s.slice(1);
const plural = (n) => `${n} finding${n === 1 ? '' : 's'}`;
const atLeast = (finding, severity) => SEVERITIES.indexOf(finding.severity) <= SEVERITIES.indexOf(severity);

// Text the bot did not write must not notify anyone, or forge the hidden markers that later runs look for.
const disarm = (s) => s.replaceAll('@', '@\u200b').replaceAll('<!--', '<\u200b!--');
/** A file name as inline code. It may contain a backtick, which would end the code early. */
const code = (s) => `\`${disarm(s).replaceAll('`', "'")}\``;

/** New-file line numbers of the added and context lines in one file's diff. */
export const commentableLines = (diff) => new Set(newLines(diff).map(({ line }) => line));

/**
 * Identifies a finding across runs. The title is left out because the model words it differently each time.
 * A secret has a fingerprint, so that another finding on its line does not pass for it.
 */
export function findingMarker({ file, line, category, fingerprint }) {
  const key = [file, line, category, ...(fingerprint ? [fingerprint] : [])].join('\n');
  const hash = createHash('sha256').update(key).digest('hex').slice(0, 16);
  return `<!-- opencant:${hash} -->`;
}

/** GitHub rejects a whole review if one comment is on a line outside the diff, so those go to the summary. */
export function splitFindings(findings, files, commentOn) {
  const lines = new Map(files.map((f) => [f.path, commentableLines(f.diff)]));
  const inline = [];
  const summaryOnly = [];
  for (const f of findings) (atLeast(f, commentOn) && lines.get(f.file)?.has(f.line) ? inline : summaryOnly).push(f);
  return { inline, summaryOnly };
}

export function riskLevel(findings) {
  if (findings.some((f) => f.severity === 'critical')) return 'High';
  return findings.some((f) => f.severity === 'major') ? 'Medium' : 'Low';
}

export const inlineBody = (f) =>
  `**${capital(f.severity)} · ${f.category}** ${disarm(f.title)}\n\n${disarm(f.body)}\n\n${findingMarker(f)}`;

const fullText = (f) => `**${capital(f.severity)} · ${f.category}** ${code(`${f.file}:${f.line}`)} ${disarm(f.title)}\n\n${disarm(f.body)}`;

export function summaryBody({ files, findings, inline, skipped, errors, sha, commentOn, securityOnly }) {
  const posted = new Set(inline.map(findingMarker));
  // Findings below the threshold are never inline, but can share a marker with one that is.
  const rest = findings.filter((f) => !atLeast(f, commentOn) || !posted.has(findingMarker(f)));
  const full = rest.filter((f) => atLeast(f, commentOn));
  const collapsed = rest.filter((f) => !atLeast(f, commentOn));
  const commit = `commit \`${sha.slice(0, 7)}\``;

  const parts = [SUMMARY_MARKER, '## OpenCAnt review'];
  if (securityOnly) parts.push(SECURITY_ONLY_NOTICE);
  if (!files.length) parts.push(`Nothing was reviewed. · ${commit}`);
  else if (!findings.length && errors.length) parts.push(`The review is incomplete. · ${commit}`);
  else parts.push(`**Risk: ${riskLevel(findings)}** · ${plural(inline.length)} posted inline · ${commit}`);
  if (files.length && !findings.length && !errors.length) parts.push('No problems found.');
  if (errors.length) parts.push(`Errors:\n${errors.map((e) => `- ${disarm(e)}`).join('\n')}`);
  if (full.length) parts.push('Could not be posted inline:', ...full.map(fullText));
  if (skipped.length) parts.push(`Skipped:\n${skipped.map((s) => `- ${code(s.path)} (${s.reason})`).join('\n')}`);
  if (collapsed.length) {
    const items = collapsed.map((f) => `- ${code(`${f.file}:${f.line}`)} ${disarm(f.title)} (${f.severity})`);
    parts.push(`<details><summary>${plural(collapsed.length)} not posted inline</summary>\n\n${items.join('\n')}\n\n</details>`);
  }
  // ponytail: GitHub refuses comments over 65,536 characters, so a very long summary loses its end.
  return parts.join('\n\n').slice(0, 65_000);
}

/** The pull request this workflow run is about, or null when the event is not a pull request. */
export function readContext(env = process.env) {
  if (!env.GITHUB_EVENT_PATH) return null;
  const { pull_request: pull } = JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
  if (!pull) return null;
  const repo = env.GITHUB_REPOSITORY;
  return {
    repo,
    pr: pull.number,
    sha: pull.head.sha,
    token: env.GITHUB_TOKEN,
    apiUrl: env.GITHUB_API_URL || 'https://api.github.com',
    // `repo` is null when the fork has been deleted.
    isFork: pull.head.repo?.full_name !== repo,
    isDependabot: pull.user?.login === 'dependabot[bot]',
  };
}

// Anyone can write a comment containing our markers, so only the bot's own comments count.
// ponytail: this is the login of the default token. With a custom `github-token` the login
// differs, so nothing is recognised and every run posts again. Look the login up if that matters.
const ownComments = (comments) => comments.filter((c) => c.user?.login === 'github-actions[bot]');

/** Post new findings as one review, then create or update the summary comment. */
export async function postReview({ ctx, files, findings, skipped, errors, commentOn, securityOnly, fetch = globalThis.fetch }) {
  const api = async (method, path, body) => {
    let response;
    try {
      response = await fetch(ctx.apiUrl + path, {
        method,
        headers: {
          Authorization: `Bearer ${ctx.token}`,
          Accept: 'application/vnd.github+json',
          'X-GitHub-Api-Version': '2022-11-28',
          'User-Agent': 'opencant',
        },
        body: body && JSON.stringify(body),
      });
    } catch {
      // The original message can quote the Authorization header.
      throw new Error(`GitHub API request failed on ${method} ${path}`);
    }
    if (!response.ok) throw new Error(`GitHub API ${response.status} on ${method} ${path}`);
    return response.json();
  };

  // ponytail: both lookups read the first 100 comments only. On a longer pull
  // request findings can repeat and a second summary can appear; add paging then.
  const { inline } = splitFindings(findings, files, commentOn);
  let fresh = inline;
  let failure;
  if (inline.length) {
    try {
      const existing = ownComments(await api('GET', `/repos/${ctx.repo}/pulls/${ctx.pr}/comments?per_page=100`));
      fresh = inline.filter((f) => !existing.some((c) => c.body.includes(findingMarker(f))));
      if (fresh.length) {
        await api('POST', `/repos/${ctx.repo}/pulls/${ctx.pr}/reviews`, {
          commit_id: ctx.sha,
          event: 'COMMENT',
          comments: fresh.map((f) => ({ path: f.file, line: f.line, side: 'RIGHT', body: inlineBody(f) })),
        });
      }
    } catch (err) {
      failure = err;
    }
  }

  // If the review was not accepted, the summary carries its findings instead.
  const body = summaryBody({
    files,
    findings,
    inline: failure ? inline.filter((f) => !fresh.includes(f)) : inline,
    skipped,
    errors: failure ? [...errors, failure.message] : errors,
    sha: ctx.sha,
    commentOn,
    securityOnly,
  });
  try {
    const comments = ownComments(await api('GET', `/repos/${ctx.repo}/issues/${ctx.pr}/comments?per_page=100`));
    const summary = comments.find((c) => c.body.startsWith(SUMMARY_MARKER));
    if (summary) await api('PATCH', `/repos/${ctx.repo}/issues/comments/${summary.id}`, { body });
    else await api('POST', `/repos/${ctx.repo}/issues/${ctx.pr}/comments`, { body });
  } catch (err) {
    throw failure ?? err;
  }
  if (failure) throw failure;
  return { posted: fresh.length, alreadyPosted: inline.length - fresh.length };
}
