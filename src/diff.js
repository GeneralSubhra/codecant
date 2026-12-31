import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const MAX_BYTES = 200 * 1024;
const MAX_FILES = 50;
const OVER_LIMIT = `over the ${MAX_FILES}-file limit`;
/** The most a full review takes: number of files, and bytes of file content in total. */
export const FULL_LIMITS = { files: 200, bytes: 1.5 * 1024 * 1024 };
const SOURCE =
  /\.(js|mjs|cjs|jsx|ts|mts|cts|tsx|vue|svelte|astro|py|pyi|rb|php|java|kt|kts|scala|groovy|clj|cljs|go|rs|zig|nim|c|h|cc|cpp|cxx|hh|hpp|hxx|m|mm|cs|fs|vb|swift|dart|lua|pl|pm|r|jl|ex|exs|erl|hs|ml|mli|sol|asm|sh|bash|zsh|ps1|psm1|bat|cmd|sql)$/i;
const GENERATED =
  /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|composer\.lock|Gemfile\.lock|Cargo\.lock|poetry\.lock|Pipfile\.lock|uv\.lock|pdm\.lock|flake\.lock|mix\.lock|Podfile\.lock|pubspec\.lock|packages\.lock\.json|go\.sum)$|\.(min\.js|min\.css|map|snap)$/;

// A repository's own config can name commands for git to run, and it may come from someone else.
// ponytail: git still runs the clean filters (filter.<name>.clean) a repository configures when it
// diffs, and has no switch for that. Only review repositories you trust.
const SETTINGS = [
  'core.quotePath=false',
  'diff.suppressBlankEmpty=false',
  'core.fsmonitor=false',
  // Leave the user's index alone. GIT_OPTIONAL_LOCKS below does not cover `git diff`, only the `git status` it runs in submodules.
  'diff.autoRefreshIndex=false',
].flatMap((setting) => ['-c', setting]);
const DIFF = ['diff', '--no-color', '--no-ext-diff', '--no-textconv', '--submodule=short', '--src-prefix=a/', '--dst-prefix=b/', '-M'];

export function git(cwd, ...args) {
  return execFileSync('git', [...SETTINGS, ...args], {
    cwd,
    // In a partial clone a missing object would be fetched: a network call, through a command the config can name.
    env: { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_OPTIONAL_LOCKS: '0' },
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
    timeout: 30_000,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

/**
 * True when `name`, a path git reported, really is at that place under `realRoot`.
 * Git for Windows walks into directory junctions as if they were ordinary
 * directories, so a reported path can lead to an ignored file, .git or outside.
 */
export function inPlace(realRoot, name) {
  // Windows and macOS file systems may store a name in another case or Unicode form than git does.
  const fold = (p) => (process.platform === 'linux' ? p : p.normalize().toLowerCase());
  const expected = path.resolve(realRoot, name);
  try {
    return fold(fs.realpathSync.native(expected)) === fold(expected);
  } catch {
    return false;
  }
}

/** Split a unified diff into reviewable files and skipped ones. `excluded` is a set of file names to skip. */
export function parseDiff(raw, excluded = new Set(), maxFiles = MAX_FILES) {
  const files = [];
  const skipped = [];
  // With --cached, git prints this line instead of a diff for a conflicted file.
  for (const [, name] of raw.matchAll(/(?<![^\n])\* Unmerged path ([^\n]+)/g)) skipped.push({ path: name, reason: 'unmerged' });
  // Split on \n only: /^/m also matches after a bare \r, which changed lines can contain.
  for (const section of raw.split(/(?<![^\n])(?=diff --git )/)) {
    if (!section.startsWith('diff --git ')) continue;
    const header = section.split('\n@@ ', 1)[0];
    const plus = header.match(/^\+\+\+ (.+)$/m)?.[1].replace(/\t$/, '');
    const name = (plus?.startsWith('b/') && plus.slice(2)) || header.match(/^diff --git a\/.+ b\/(.+)$/m)?.[1];
    const skip = (reason) => skipped.push({ path: name ?? header.split('\n', 1)[0], reason });
    if (!name) skip('unsupported file name');
    else if (excluded.has(name)) skip('excluded');
    else if (/^(index .*|(new|deleted) file mode) 160000$/m.test(header)) skip('submodule');
    else if (plus === '/dev/null' || /^deleted file mode/m.test(header)) skip('deleted');
    else if (/^(Binary files |GIT binary patch)/m.test(header)) skip('binary');
    else if (GENERATED.test(name)) skip('generated');
    else if (section.length > MAX_BYTES) skip('diff too large');
    else if (files.length >= maxFiles) skip(OVER_LIMIT);
    else files.push({ path: name, diff: section });
  }
  return { files, skipped };
}

/** The added and context lines in one file's diff, with their new-file line numbers. */
export function newLines(diff) {
  const lines = [];
  let next;
  for (const line of diff.split('\n')) {
    const hunk = line.match(/^@@ -\S+ \+(\d+)/);
    if (hunk) next = Number(hunk[1]);
    else if (next !== undefined && (line[0] === '+' || line[0] === ' ')) lines.push({ line: next++, added: line[0] === '+', text: line.slice(1) });
  }
  return lines;
}

/** Add untracked files to `files` as whole-file diffs, or to `skipped`. */
function addUntracked(root, files, skipped, excluded) {
  for (const name of git(root, 'ls-files', '--others', '--exclude-standard', '-z').split('\0').filter(Boolean)) {
    const skip = (reason) => skipped.push({ path: name, reason });
    if (excluded.has(name)) skip('excluded');
    else if (GENERATED.test(name)) skip('generated');
    else if (files.length >= MAX_FILES) skip(OVER_LIMIT);
    else if (!inPlace(root, path.dirname(name))) skip('reached through a link');
    else {
      const abs = path.join(root, name);
      let text;
      try {
        // lstat: a symlink could point at an ignored file or outside the repository.
        const stat = fs.lstatSync(abs);
        if (!stat.isFile() || stat.size > MAX_BYTES) {
          skip(stat.isFile() ? 'diff too large' : 'not a regular file');
          continue;
        }
        text = fs.readFileSync(abs, 'utf8');
      } catch {
        skip('unreadable');
        continue;
      }
      if (text.includes('\0')) {
        skip('binary');
        continue;
      }
      const lines = text.replace(/\n$/, '').split('\n');
      const diff = `diff --git a/${name} b/${name}\nnew file mode 100644\n--- /dev/null\n+++ b/${name}\n@@ -0,0 +1,${lines.length} @@\n${lines.map((l) => '+' + l).join('\n')}\n`;
      files.push({ path: name, diff });
    }
  }
}

/**
 * Names of the files that match any of the `--exclude` patterns, as git itself matches them.
 * A pathspec on `git diff` would be shorter, but it turns a rename out of an excluded directory into a new file.
 * `list` is the git command that lists the files to match.
 */
function excludedFiles(root, patterns, list = ['ls-files', '--cached', '--others', '--exclude-standard']) {
  // Without a pathspec git would list every file.
  if (!patterns.length) return new Set();
  const pathspecs = patterns.map((p) => `:(glob)${p}`);
  return new Set(git(root, ...list, '-z', '--', ...pathspecs).split('\0'));
}

const emptyTree = (root) => git(root, 'hash-object', '-t', 'tree', '--stdin').trim();

/** HEAD, or git's empty tree in a repository with no commits yet. */
function headOrEmptyTree(root) {
  try {
    return git(root, 'rev-parse', '--verify', '--quiet', 'HEAD').trim();
  } catch {
    return emptyTree(root);
  }
}

export const repoRoot = (cwd) => fs.realpathSync.native(git(cwd, 'rev-parse', '--show-toplevel').trim());

/** Size of the file that `diff` adds. */
const contentBytes = (diff) =>
  newLines(diff).reduce((sum, { text }) => sum + Buffer.byteLength(text) + 1, 0) - (diff.endsWith('\n\\ No newline at end of file\n') ? 1 : 0);

/** Every file at HEAD, as a diff that adds it, up to `limits`. */
function collectAll(root, exclude, limits) {
  const range = [emptyTree(root), headOrEmptyTree(root)];
  // Listed from the commit: the index can lack a file that HEAD has.
  const excluded = excludedFiles(root, exclude, ['diff', '--name-only', ...range]);
  const { files: found, skipped } = parseDiff(git(root, ...DIFF, ...range, '--'), excluded, Infinity);
  // ponytail: source code first, then path order, says nothing about which files matter, so in a repository over
  // the limits the same late paths are never reviewed. Rank by risk or recent change, or review in parts, to lift it.
  found.sort((a, b) => SOURCE.test(b.path) - SOURCE.test(a.path) || (a.path < b.path ? -1 : 1));
  let count = 0;
  let bytes = 0;
  for (const { diff } of found) {
    const size = contentBytes(diff);
    if (count >= limits.files || bytes + size > limits.bytes) break;
    count++;
    bytes += size;
  }
  skipped.push(...found.slice(count).map((f) => ({ path: f.path, reason: 'over the full-review limit' })));
  const byReason = {};
  for (const { reason } of skipped) byReason[reason] = (byReason[reason] ?? 0) + 1;
  return { root, files: found.slice(0, count), skipped, totals: { files: count, bytes, skipped: byReason } };
}

/**
 * Collect the changes to review.
 *   default: everything not yet committed (staged, unstaged, untracked)
 *   staged:  only what is staged
 *   base:    everything since the merge-base with that branch, plus uncommitted work
 *   base and committed: only what the commits since the merge-base changed
 *   full:    no changes but every file at HEAD, whatever the options above say. The result then also has
 *            `totals`: {files, bytes, skipped}, what is to be reviewed and the number of skipped files by reason
 * Files matching a pattern in `exclude` are skipped.
 */
export function collectChanges(cwd, { staged = false, base, committed = false, full = false, exclude = [], limits = FULL_LIMITS } = {}) {
  const root = repoRoot(cwd);
  if (full) return collectAll(root, exclude, limits);
  const excluded = excludedFiles(root, exclude);
  if (staged) {
    // ponytail: tools read the working tree, so line numbers can drift if a
    // staged file also has unstaged edits. Read from the index if that matters.
    return { root, ...parseDiff(git(root, ...DIFF, '--cached'), excluded) };
  }
  const from = base === undefined ? headOrEmptyTree(root) : git(root, 'merge-base', base, 'HEAD').trim();
  if (committed) return { root, ...parseDiff(git(root, ...DIFF, from, 'HEAD', '--'), excluded) };
  const parsed = parseDiff(git(root, ...DIFF, from), excluded);
  const skipped = parsed.skipped;
  // The directory, not the file: git shows a changed symlink as its target path and does not follow it.
  const files = parsed.files.filter((f) => {
    const ok = inPlace(root, path.dirname(f.path));
    if (!ok) skipped.push({ path: f.path, reason: 'reached through a link' });
    return ok;
  });
  addUntracked(root, files, skipped, excluded);
  return { root, files, skipped };
}
