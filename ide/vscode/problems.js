const fs = require('node:fs');
const path = require('node:path');

const MAX_MESSAGE = 4000;
const MAX_CODE = 100;
const MAX_PATH = 1000;
const MAX_LINE = 2 ** 31 - 1;

// The tool's levels, in its JSON and in its SARIF.
const SEVERITIES = new Map([
  ['critical', 'error'],
  ['major', 'warning'],
  ['minor', 'information'],
  ['error', 'error'],
  ['warning', 'warning'],
  ['note', 'information'],
]);

/** `text` without control characters except line breaks, and without those that change the direction of text. */
const clean = (text) => text.replace(/[\x00-\x09\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, (c) => (c === '\t' ? ' ' : ''));

function shorten(text, max) {
  const cleaned = clean(text.slice(0, max * 2));
  return cleaned.length > max || text.length > max * 2 ? `${cleaned.slice(0, max)}…` : cleaned;
}

// Windows drops a dot or space at the end, opens a device for some names, and takes `:` for a stream of a file: the editor would show another file.
const OTHER_FILE_ON_WINDOWS = /[. ]$|:|^(con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³]) *(\.|$)/i;

/** The parts of a path relative to the repository, or null for one that is not, that could leave it, or that the editor could take for another file. */
function safeParts(file) {
  if (typeof file !== 'string' || /[\x00-\x1f\x7f\\]/.test(file) || /^[a-z]:/i.test(file)) return null;
  const parts = file.split('/');
  if (process.platform === 'win32' && parts.some((part) => OTHER_FILE_ON_WINDOWS.test(part))) return null;
  return parts.some((part) => part === '' || part === '.' || part === '..') ? null : parts;
}

function problem(file, line, level, code, message) {
  return {
    // Null when it cannot be placed on a file. It is still a finding, and `path` is for showing it.
    parts: safeParts(file),
    path: typeof file === 'string' && file ? shorten(file.replace(/[\r\n]+/g, ' '), MAX_PATH) : '(no path)',
    line: Number.isInteger(line) ? Math.min(Math.max(line, 1), MAX_LINE) : 1,
    // An unknown level is still a finding.
    severity: SEVERITIES.get(level) ?? 'warning',
    code: shorten(String(code ?? ''), MAX_CODE),
    message: shorten(String(message ?? ''), MAX_MESSAGE),
  };
}

const list = (value) => (Array.isArray(value) ? value : []);

/** The JSON document of the tool or its scanners: {problems, skipped, errors}. Throws when it is not one. */
function parseReport(text) {
  const report = JSON.parse(text);
  if (!Array.isArray(report?.findings)) throw new Error('The output has no findings');
  const problems = report.findings.map((f) => problem(f?.file, f?.line, f?.severity, f?.rule ?? `openaunt/${f?.category}`, `${f?.title}\n\n${f?.body}`));
  const skipped = list(report.skipped).length + (Number.isInteger(report.skippedMore) ? report.skippedMore : 0);
  return { problems, skipped, errors: list(report.errors).map(String) };
}

function decoded(uri) {
  try {
    return typeof uri === 'string' ? decodeURIComponent(uri) : null;
  } catch {
    // To be shown only: with the slash it is no path in the repository.
    return `/${uri}`;
  }
}

/** The results of a SARIF 2.1.0 log: {problems}. Throws when it is not one. */
function parseSarif(text) {
  const log = JSON.parse(text);
  if (log?.version !== '2.1.0' || !Array.isArray(log.runs)) throw new Error('The file is not SARIF 2.1.0');
  const results = log.runs.flatMap((run) => list(run?.results));
  const problems = results.map((result) => {
    const place = list(result?.locations)[0]?.physicalLocation;
    return problem(decoded(place?.artifactLocation?.uri), place?.region?.startLine, result?.level, result?.ruleId, result?.message?.text);
  });
  return { problems };
}

/** Whether the absolute path `file` is `folder` or in it. */
function isInside(folder, file) {
  const relative = path.relative(folder, file);
  return relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

/** The root of the git repository that holds `folder`, or null. The tool's paths are relative to it. */
function repositoryOf(folder) {
  for (let here = folder; ; here = path.dirname(here)) {
    const git = path.join(here, '.git');
    // A file in a worktree and in a submodule.
    if (fs.existsSync(path.join(git, 'HEAD')) || fs.statSync(git, { throwIfNoEntry: false })?.isFile()) return here;
    if (path.dirname(here) === here) return null;
  }
}

/**
 * The absolute path of a problem's file, or null when it is not in the workspace folder or has no parts.
 * `real` is `folder` with links resolved. The result starts with `folder`, as the editor knows the file.
 */
function fileInFolder(repository, { folder, real }, parts) {
  if (!parts) return null;
  const file = path.join(repository, ...parts);
  return file !== real && isInside(real, file) ? path.join(folder, path.relative(real, file)) : null;
}

module.exports = { clean, parseReport, parseSarif, isInside, repositoryOf, fileInFolder };
