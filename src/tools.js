import fs from 'node:fs';
import path from 'node:path';
import { betaTool } from '@anthropic-ai/sdk/helpers/beta/json-schema';
import { git, inPlace } from './diff.js';

// ponytail: output past this is cut off, not paged. Narrow the search or use offset and limit to see more.
const MAX_OUTPUT = 60_000;
const clip = (s) => (s.length > MAX_OUTPUT ? s.slice(0, MAX_OUTPUT) + '\n[output truncated]' : s);

/** Run `fn`; on failure throw only `message`, because the original can name local paths and goes to the model. */
function attempt(message, fn) {
  try {
    return fn();
  } catch {
    throw new Error(message);
  }
}

/**
 * Refuse an absolute path. This must come before anything looks the path up: on Windows,
 * opening `\\host\share` connects to that host and can send it the user's credentials.
 */
function relativeOnly(p) {
  // On Windows `D:x` is relative, but to another drive.
  if (path.win32.isAbsolute(p) || (process.platform === 'win32' && /^[a-z]:/i.test(p))) throw new Error('path is outside the repository');
  return p;
}

const lsFiles = (trackedOnly) => ['ls-files', '--cached', ...(trackedOnly ? [] : ['--others', '--exclude-standard'])];

/**
 * Resolve a model-supplied path to a file the review may read.
 * Tool arguments come from the model, and the model reads untrusted diffs, so
 * this is a trust boundary: the path must stay inside the repository (after
 * following symlinks and Windows short names) and must be a file git tracks or
 * would track. Ignored files such as .env and everything under .git are refused.
 * With `trackedOnly`, so are files git would track but does not yet.
 */
export function resolveReadable(root, p, trackedOnly) {
  relativeOnly(String(p));
  const realRoot = fs.realpathSync.native(root);
  const relative = (to) => {
    const rel = path.relative(realRoot, to);
    if (rel === '' || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
      throw new Error('path is outside the repository');
    }
    return rel;
  };
  const named = path.resolve(realRoot, String(p));
  relative(named);
  const real = attempt('no such file in the repository', () => fs.realpathSync.native(named));
  const rel = relative(real);
  const relPosix = rel.split(path.sep).join('/');
  const known = attempt('git could not check this path', () =>
    git(realRoot, '--literal-pathspecs', ...lsFiles(trackedOnly), '-z', '--', relPosix),
  );
  // Exact match: a path that replaced a tracked directory still lists the files that were under it.
  if (!known.split('\0').includes(relPosix)) {
    throw new Error('path is ignored by git or not a file in the repository');
  }
  return real;
}

export function readFile(root, { path: p, offset = 1, limit = 2000 }, trackedOnly) {
  const file = resolveReadable(root, p, trackedOnly);
  const lines = attempt('the file could not be read', () => fs.readFileSync(file, 'utf8')).split('\n');
  const start = Math.max(1, offset);
  return clip(
    lines
      .slice(start - 1, start - 1 + limit)
      .map((line, i) => `${start + i}\t${line}`)
      .join('\n'),
  );
}

export const MAX_GUIDANCE_BYTES = 32 * 1024;

/** Read one guidance file, from `commit` if given; undefined when there is none. Throws the reason when it cannot be used. */
export function readGuidanceFile(root, name, commit) {
  let size;
  let read;
  if (commit) {
    const entry = attempt('unreadable', () => git(root, 'ls-tree', '-lz', commit, '--', name));
    if (!entry) return undefined;
    const [mode, , blob, bytes] = entry.split(/\s+/);
    if (!mode.startsWith('100')) throw new Error('not a regular file');
    size = Number(bytes);
    read = () => attempt('unreadable', () => git(root, 'cat-file', 'blob', blob));
  } else {
    const stat = attempt('unreadable', () => fs.lstatSync(path.join(root, name), { throwIfNoEntry: false }));
    if (!stat) return undefined;
    if (!inPlace(fs.realpathSync.native(root), name)) throw new Error('reached through a link');
    const file = resolveReadable(root, name);
    size = stat.size;
    read = () => attempt('unreadable', () => fs.readFileSync(file, 'utf8'));
  }
  if (size > MAX_GUIDANCE_BYTES) throw new Error(`over ${MAX_GUIDANCE_BYTES / 1024} KB`);
  const text = read();
  // UTF-16, which Windows PowerShell 5.1 writes: its byte order mark is not valid UTF-8, or there are NUL bytes.
  if (/^\ufffd\ufffd|\0/.test(text)) throw new Error('UTF-16 or binary');
  return text;
}

/**
 * Read the maintainers' rules and learnings from the working tree, or with `committed` from the tip of `base`.
 * They steer the review, so a pull request must not supply them: not from its head, not from the
 * working tree, and not from the merge-base, which its author picks by choosing where to branch.
 */
export function readGuidance(root, { base, committed = false } = {}) {
  if (committed && !base) throw new Error('no base branch to read the rules from');
  const commit = committed ? git(root, 'rev-parse', '--verify', `${base}^{commit}`).trim() : undefined;
  const guidance = {};
  const skipped = [];
  for (const kind of ['rules', 'learnings']) {
    const name = `.opencant/${kind}.md`;
    try {
      const text = readGuidanceFile(root, name, commit);
      if (text?.trim()) guidance[kind] = text;
    } catch (err) {
      skipped.push({ path: name, reason: `${err.message}, not applied` });
    }
  }
  return { guidance, skipped };
}

// Given a plain path, git opens that directory directly, and on Windows aliases
// such as GIT~1 then get past the ignore rules. An icase pathspec makes it walk
// down from the root instead.
const pathspec = (p) => `:(icase)${relativeOnly(p)}`;

/** Run a git command that prints NUL-separated paths and keep the entries that are really in the repository. */
function gitEntries(root, separator, args) {
  let raw;
  try {
    raw = git(root, ...args);
  } catch (err) {
    if (err.status === 1) return 'no matches';
    // Not git's own message: it can name local paths.
    throw new Error('git could not run this; check that the pattern is valid and the path is inside the repository');
  }
  const realRoot = fs.realpathSync.native(root);
  const seen = new Map();
  let out = '';
  for (const entry of raw.split(separator)) {
    const name = entry.split('\0', 1)[0];
    if (!name) continue;
    if (!seen.has(name)) seen.set(name, inPlace(realRoot, name));
    if (seen.get(name)) out += `${entry.replaceAll('\0', ':')}\n`;
    if (out.length > MAX_OUTPUT) break;
  }
  return clip(out.trim()) || 'no matches';
}

// With -z, grep prints path NUL line NUL text.
export const grep = (root, { pattern, path: p = '.' }, trackedOnly) =>
  gitEntries(root, '\n', ['grep', '-nIz', '--no-color', ...(trackedOnly ? [] : ['--untracked']), '--no-recurse-submodules', '-E', '-e', pattern, '--', pathspec(p)]);

export const listFiles = (root, { pattern = '.' }, trackedOnly) =>
  gitEntries(root, '\0', [...lsFiles(trackedOnly), '-z', '--', pathspec(pattern)]);

const str = (description) => ({ type: 'string', description });

export const makeTools = (root, { trackedOnly = false } = {}) => [
  betaTool({
    name: 'read_file',
    description: 'Read a file from the repository. Returns lines prefixed with their line number.',
    inputSchema: {
      type: 'object',
      properties: {
        path: str('Path relative to the repository root'),
        offset: { type: 'integer', description: 'First line to return, starting at 1' },
        limit: { type: 'integer', description: 'Maximum number of lines to return' },
      },
      required: ['path'],
      additionalProperties: false,
    },
    run: (input) => readFile(root, input, trackedOnly),
  }),
  betaTool({
    name: 'grep',
    description: 'Search file contents with an extended regular expression. Returns path:line:text matches.',
    inputSchema: {
      type: 'object',
      properties: {
        pattern: str('Extended regular expression'),
        path: str('File or directory to search, relative to the repository root'),
      },
      required: ['pattern'],
      additionalProperties: false,
    },
    run: (input) => grep(root, input, trackedOnly),
  }),
  betaTool({
    name: 'list_files',
    description: 'List repository files, optionally limited to a directory or a git pathspec such as "src/*.js".',
    inputSchema: {
      type: 'object',
      properties: { pattern: str('Directory or git pathspec, relative to the repository root') },
      additionalProperties: false,
    },
    run: (input) => listFiles(root, input, trackedOnly),
  }),
];
