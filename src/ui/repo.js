import { isUtf8 } from 'node:buffer';
import fs from 'node:fs';
import path from 'node:path';
import { git, inPlace } from '../diff.js';
import { SECRET_RULES, redactSecrets } from '../secrets.js';
import { MAX_GUIDANCE_BYTES, readGuidanceFile, resolveReadable } from '../tools.js';
import { writeAtomic } from './store.js';

/** An error whose message may be shown to the browser. */
export class HttpError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/** Run `fn`; undefined when it fails. For git commands that fail when there is nothing to report. */
function optional(fn) {
  try {
    return fn();
  } catch {
    return undefined;
  }
}

/** Network and device paths. Opening one can send the user's Windows credentials to that server. */
export const isNetworkPath = (p) => /^[\\/]{2}/.test(p);

/** The root of the work tree `dir` is in, or undefined. A network root, which git's config can name, is returned unopened. */
export const rootOf = (dir) =>
  optional(() => {
    const root = git(dir, 'rev-parse', '--show-toplevel').trim();
    return isNetworkPath(root) ? root : fs.realpathSync.native(root);
  });

/** True when a local repository is no longer at its registered path. */
export const isMissing = (repo) => repo.source !== 'github' && (repo.missing || !fs.existsSync(path.join(repo.path, '.git')));

/** The root of a registered local repository. Checked each time: without its .git, git would use a repository around it. */
export function openRepo(repo) {
  if (isMissing(repo) || rootOf(repo.path) !== repo.path) throw new HttpError(409, 'the repository is no longer at its registered path');
  return repo.path;
}

const LANGUAGES = new Map(
  Object.entries({
    JavaScript: 'js mjs cjs jsx',
    TypeScript: 'ts mts cts tsx',
    Python: 'py',
    Java: 'java',
    Kotlin: 'kt',
    Go: 'go',
    Rust: 'rs',
    C: 'c h',
    'C++': 'cpp cc hpp',
    'C#': 'cs',
    Ruby: 'rb',
    PHP: 'php',
    Swift: 'swift',
    Dart: 'dart',
    Scala: 'scala',
    Shell: 'sh',
    PowerShell: 'ps1',
    Vue: 'vue',
    HTML: 'html',
    CSS: 'css scss',
  }).flatMap(([language, extensions]) => extensions.split(' ').map((ext) => [`.${ext}`, language])),
);

/** The key with the highest count, the first one on a tie; null when empty. */
const mostCommon = (counts) => [...counts].reduce((best, entry) => (entry[1] > best[1] ? entry : best), [null, 0])[0];
const add = (counts, key) => counts.set(key, (counts.get(key) ?? 0) + 1);

/** A git date in ISO 8601; undefined when it is none, or beyond what a Date can hold. */
const isoDate = (seconds) => optional(() => new Date(seconds.trim() * 1000).toISOString());

/** The registry fields that come from git. */
export function gitInfo(root) {
  const languages = new Map();
  for (const name of git(root, 'ls-files', '-z').split('\0')) {
    const language = LANGUAGES.get(path.posix.extname(name).toLowerCase());
    if (language) add(languages, language);
  }
  // The object store, loose and packed: what the history takes on disk, without the working tree.
  const objects = git(root, 'count-objects', '-v');
  const kb = (key) => Number(objects.match(new RegExp(`^${key}: (\\d+)$`, 'm'))[1]);
  // Fails before the first commit.
  const committed = optional(() => git(root, 'log', '-1', '--no-show-signature', '--format=%ct'));
  return {
    language: mostCommon(languages),
    sizeKb: kb('size') + kb('size-pack'),
    // Empty when HEAD is detached.
    branch: git(root, 'branch', '--show-current').trim() || null,
    updatedAt: (committed && isoDate(committed)) ?? null,
  };
}

const DAY = 86_400_000;

/** Start of the ISO week, a Monday, in UTC. Day 0 of the epoch was a Thursday. */
function weekStart(ms) {
  const day = Math.floor(ms / DAY);
  return (day - ((day + 3) % 7)) * DAY;
}

/** ISO week name such as 2026-W53. The Thursday decides the year. */
function weekName(monday) {
  const thursday = new Date(monday + 3 * DAY);
  const year = thursday.getUTCFullYear();
  const week = Math.floor((thursday - Date.UTC(year, 0, 1)) / DAY / 7) + 1;
  return `${year}-W${String(week).padStart(2, '0')}`;
}

/** Counts from the history of HEAD for the last `weeks` ISO weeks. Authors are counted, never named. */
export function metrics(root, weeks, now = Date.now()) {
  const thisWeek = weekStart(now);
  const buckets = new Map();
  for (let i = weeks - 1; i >= 0; i--) buckets.set(thisWeek - i * 7 * DAY, { commits: 0, authors: new Set(), added: 0, removed: 0 });
  const files = new Map();

  if (optional(() => git(root, 'rev-parse', '--verify', '--quiet', 'HEAD'))) {
    const since = new Date(thisWeek - (weeks - 1) * 7 * DAY).toISOString().slice(0, 19);
    const log = git(root, 'log', '-z', '--numstat', '-M', '--diff-merges=off', '--no-show-signature', '--no-ext-diff', '--no-textconv', `--since=${since}Z`, '--format=%x01%ct%x01%aE', 'HEAD', '--');
    const tokens = log.split('\0');
    let week;
    for (let i = 0; i < tokens.length; i++) {
      const commit = tokens[i].match(/^\x01([^\x01]*)\x01(.*)$/s);
      if (commit) {
        // Undefined for a commit dated outside the window, or with no usable date.
        week = buckets.get(weekStart(commit[1] * 1000));
        if (week) {
          week.commits++;
          week.authors.add(commit[2].toLowerCase());
        }
        continue;
      }
      const stat = tokens[i].match(/^\n?(\d+|-)\t(\d+|-)\t(.*)$/s);
      if (!stat) continue;
      let name = stat[3];
      // A rename: the old and the new name follow.
      if (!name) name = tokens[(i += 2)];
      if (!week) continue;
      // Binary files have "-" for both.
      const [added, removed] = [Number(stat[1]) || 0, Number(stat[2]) || 0];
      week.added += added;
      week.removed += removed;
      const file = files.get(name) ?? { path: name, commits: 0, added: 0, removed: 0 };
      files.set(name, { path: name, commits: file.commits + 1, added: file.added + added, removed: file.removed + removed });
    }
  }

  const months = new Map();
  const today = new Date(now);
  for (let i = 11; i >= 0; i--) months.set(new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth() - i)).toISOString().slice(0, 7), 0);
  for (const seconds of git(root, 'for-each-ref', '--format=%(creatordate:unix)', 'refs/tags').split('\n').filter(Boolean)) {
    const month = isoDate(seconds)?.slice(0, 7);
    if (months.has(month)) add(months, month);
  }

  return {
    weeks: [...buckets].map(([start, { authors, ...counts }]) => ({
      week: weekName(start),
      start: new Date(start).toISOString().slice(0, 10),
      ...counts,
      authors: authors.size,
    })),
    tags: [...months].map(([month, count]) => ({ month, count })),
    topFiles: [...files.values()].sort((a, b) => b.commits - a.commits || b.added + b.removed - a.added - a.removed || a.path.localeCompare(b.path)).slice(0, 10),
  };
}

const CONTEXT = 8;
const MAX_FILE_BYTES = 5 * 1024 * 1024;
const KEY_HEADER = new RegExp(SECRET_RULES.find((r) => r.id === 'private-key').pattern.source);

/** Resolve a path from the browser with the checks the model's tools use. */
function resolveFile(root, name) {
  try {
    return resolveReadable(root, name);
  } catch (err) {
    // git does not list what is in a submodule or a nested repository.
    if (/git/.test(err.message)) {
      for (let dir = path.dirname(path.resolve(root, name)); dir.length > root.length; dir = path.dirname(dir)) {
        if (fs.existsSync(path.join(dir, '.git'))) throw new HttpError(404, 'the file is in another repository, such as a submodule');
      }
    }
    throw new HttpError(/no such file/.test(err.message) ? 404 : 403, err.message);
  }
}

/** The lines around `line`, with secrets redacted. */
export function excerpt(root, name, line) {
  const file = resolveFile(root, name);
  const stat = fs.statSync(file);
  // A submodule is a directory git lists.
  if (!stat.isFile()) throw new HttpError(404, 'not a file');
  if (stat.size > MAX_FILE_BYTES) throw new HttpError(413, 'the file is too large to show');
  const text = fs.readFileSync(file, 'utf8');
  if (text.includes('\0')) throw new HttpError(415, 'the file is binary');
  const start = Math.max(1, line - CONTEXT);
  const lines = [];
  // From the top of the file: a private key can start above the excerpt.
  let inKey = false;
  for (const [i, raw] of text.replace(/\n$/, '').split('\n').slice(0, line + CONTEXT).entries()) {
    const allowed = raw.includes('opencant:allow-secret');
    const shown = inKey ? '[redacted]' : allowed ? raw : redactSecrets(raw);
    if (!inKey && !allowed) inKey = KEY_HEADER.test(raw);
    if (inKey && /-----END [A-Z ]*PRIVATE KEY/.test(raw)) inKey = false;
    if (i + 1 >= start) lines.push(shown.replace(/\r$/, ''));
  }
  return { path: path.relative(root, file).split(path.sep).join('/'), start, lines, line };
}

const GUIDANCE_DIR = '.opencant';
const GUIDANCE = { rules: `${GUIDANCE_DIR}/rules.md`, learnings: `${GUIDANCE_DIR}/learnings.md` };

/** False for UTF-16 without a byte order mark too: that is valid UTF-8, but full of NUL bytes. */
const isText = (bytes) => isUtf8(bytes) && !bytes.includes(0);

/** Both guidance files. One that a review would not apply has `error` with the reason, and no text. */
export function getGuidance(root) {
  const read = (name) => {
    // As text such a file would lose bytes, and saving it from the page would destroy them.
    if (optional(() => inPlace(root, name) && !isText(fs.readFileSync(resolveReadable(root, name))))) return { text: null, exists: true, notUtf8: true };
    try {
      const text = readGuidanceFile(root, name);
      return { text: text ?? '', exists: text !== undefined };
    } catch (err) {
      return { text: '', exists: true, error: err.message };
    }
  };
  return { rules: read(GUIDANCE.rules), learnings: read(GUIDANCE.learnings) };
}

/** Refuse to write through a link, over something that is not a file, or to a file git ignores. */
function checkGuidanceTarget(root, name) {
  const lstat = (p) => fs.lstatSync(path.join(root, p), { throwIfNoEntry: false });
  const dir = lstat(GUIDANCE_DIR);
  if (dir && !(dir.isDirectory() && inPlace(root, GUIDANCE_DIR))) throw new HttpError(403, `${GUIDANCE_DIR} is not a regular directory`);
  const stat = lstat(name);
  if (stat) {
    if (!stat.isFile() || !inPlace(root, name)) throw new HttpError(403, `${name} is not a regular file`);
    if (!isText(fs.readFileSync(resolveFile(root, name)))) throw new HttpError(409, `${name} is not UTF-8 text and was left untouched`);
    return;
  }
  try {
    git(root, 'check-ignore', '-q', '--', name);
  } catch (err) {
    // 1 means not ignored.
    if (err.status === 1) return;
    throw new HttpError(403, `git could not check ${name}`);
  }
  throw new HttpError(403, `${name} is ignored by git`);
}

/** Write the given guidance files; an empty text removes the file. Nothing is written unless all of it can be. */
export function putGuidance(root, body) {
  const entries = Object.entries(body);
  if (!entries.length) throw new HttpError(400, 'give rules, learnings or both');
  for (const [kind, text] of entries) {
    if (!Object.hasOwn(GUIDANCE, kind)) throw new HttpError(400, `unknown field "${kind}"`);
    if (typeof text !== 'string' || text.includes('\0')) throw new HttpError(400, `${kind} must be text`);
    if (Buffer.byteLength(text) > MAX_GUIDANCE_BYTES) throw new HttpError(413, `${kind} is over ${MAX_GUIDANCE_BYTES / 1024} KB`);
    checkGuidanceTarget(root, GUIDANCE[kind]);
  }
  for (const [kind, text] of entries) {
    const file = path.join(root, GUIDANCE[kind]);
    if (text) {
      fs.mkdirSync(path.join(root, GUIDANCE_DIR), { recursive: true });
      writeAtomic(file, text);
    } else {
      fs.rmSync(file, { force: true });
    }
  }
}
