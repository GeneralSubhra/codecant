import { createHash } from 'node:crypto';

// A token must not be a slice of a longer identifier-like run. Every body is one character class, so no pattern backtracks badly.
const token = (body) => new RegExp(`(?<![A-Za-z0-9_-])(?:${body})(?![A-Za-z0-9_-])`, 'g');

export const SECRET_RULES = [
  { id: 'aws-access-key-id', name: 'AWS access key ID', pattern: token('(?:AKIA|ASIA)[0-9A-Z]{16}') },
  { id: 'github-token', name: 'GitHub token', pattern: token('gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}') },
  { id: 'gitlab-token', name: 'GitLab token', pattern: token('glpat-[A-Za-z0-9_-]{20,}') },
  { id: 'slack-token', name: 'Slack token', pattern: token('xox[baprs]-[A-Za-z0-9-]{10,}') },
  {
    id: 'slack-webhook',
    name: 'Slack webhook URL',
    pattern: token('https://hooks\\.slack\\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+'),
  },
  { id: 'stripe-live-key', name: 'Stripe live key', pattern: token('[sr]k_live_[A-Za-z0-9]{20,}') },
  { id: 'google-api-key', name: 'Google API key', pattern: token('AIza[0-9A-Za-z_-]{35}') },
  { id: 'anthropic-api-key', name: 'Anthropic API key', pattern: token('sk-ant-[A-Za-z0-9_-]{20,}') },
  { id: 'openai-api-key', name: 'OpenAI API key', pattern: token('sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}') },
  { id: 'npm-token', name: 'npm token', pattern: token('npm_[A-Za-z0-9]{36}') },
  { id: 'sendgrid-api-key', name: 'SendGrid API key', pattern: token('SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}') },
  // Not wrapped in token(): the header starts and ends with dashes. The PGP alternative is itself a
  // header, so the scan would report this line without the marker.
  { id: 'private-key', name: 'Private key', pattern: /-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----/g }, // opencant:allow-secret
];

const PLACEHOLDER = /example|your|placeholder|xxxx/i;
// Words joined by dashes fit these patterns, but a real token of these kinds has a digit.
const NEEDS_DIGIT = ['slack-token', 'anthropic-api-key', 'openai-api-key'];
const isPlaceholder = (id, match) => id !== 'private-key' && (PLACEHOLDER.test(match) || (NEEDS_DIGIT.includes(id) && !/\d/.test(match)));

const redact = (id, match) => (id === 'private-key' ? '-----BEGIN … PRIVATE KEY-----' : `${match.slice(0, 4)}…(${match.length})`);

/** Tells secrets apart without showing them. */
const fingerprint = (id, match) => `${id}:${createHash('sha256').update(match).digest('hex').slice(0, 8)}`;

/** The secrets in one line of text, in order of position, redacted. */
export function findSecrets(line) {
  if (line.includes('opencant:allow-secret')) return [];
  const head = line.slice(0, 10_000);
  return SECRET_RULES.flatMap(({ id, name, pattern }) =>
    [...head.matchAll(pattern)]
      .filter(([match]) => !isPlaceholder(id, match))
      .map(({ 0: match, index }) => ({ index, rule: id, name, redacted: redact(id, match), fingerprint: fingerprint(id, match) })),
  )
    .sort((a, b) => a.index - b.index)
    .map(({ index, ...found }) => found);
}

// Without _ and - at the edges, so that Markdown emphasis such as _token_ does not hide a secret.
// A private key runs from its header to its footer, or to the end of the text. It goes first:
// a token glued to the header would take the dashes and BEGIN with it, and leave the key.
const LOOSE_RULES = SECRET_RULES.map(({ id, pattern: { source } }) => ({
  id,
  pattern: new RegExp(
    id === 'private-key' ? `(?:${source})[^]*?(?:${source.replaceAll('BEGIN', 'END')}|$)` : source.replaceAll('![A-Za-z0-9_-])', '![A-Za-z0-9])'),
    'g',
  ),
})).sort((a, b) => (b.id === 'private-key') - (a.id === 'private-key'));

/** `text` with every secret in it redacted. For text the model wrote, which can quote the diff. */
export const redactSecrets = (text) =>
  LOOSE_RULES.reduce((out, { id, pattern }) => out.replace(pattern, (match) => redact(id, match)), text);
