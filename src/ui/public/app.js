/*
The dashboard pages. The contract of the API is at the top of ../server.js.

Everything the API returns is untrusted text, so elements are only made with h() and svg(),
which never parse markup and make its hidden direction controls visible.
*/

const SEVERITIES = ['critical', 'major', 'minor'];
const CATEGORIES = ['bug', 'security', 'performance', 'quality'];
const KIND_NAMES = { review: 'AI review', secrets: 'Secrets scan' };
const MAX_GUIDANCE_BYTES = 32 * 1024;
const MAX_RUNS_LISTED = 1000;
const MAX_GITHUB_REPOS = 1000;
const MAX_COMMITS = 50;
const LANGUAGE_COLOURS = new Map(
  Object.entries({
    JavaScript: '#d9b71f',
    TypeScript: '#3178c6',
    Python: '#4b8bbe',
    Java: '#b07219',
    Kotlin: '#c2549d',
    Go: '#00a5c9',
    Rust: '#c9734a',
    C: '#7a7f85',
    'C++': '#d9527a',
    'C#': '#2f8f3a',
    Ruby: '#b3261e',
    PHP: '#6f7cb5',
    Swift: '#ee6a3a',
    Dart: '#0f9fa8',
    Scala: '#c22d40',
    Shell: '#6fb536',
    PowerShell: '#2b5f8f',
    Vue: '#3fae7f',
    HTML: '#dd5230',
    CSS: '#8557a8',
  }),
);

const $ = (id) => document.getElementById(id);

// Elements

/** Bidirectional control characters can make a text read as another one, so show them written out, such as \u{202E}. */
const visible = (text) => text.replace(/[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g, (c) => `\\u{${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}}`);

/** Set attributes, add a listener for each function in `props`, and append the children as text or nodes. */
function build(el, props, children) {
  for (const [name, value] of Object.entries(props ?? {})) {
    if (typeof value === 'function') el.addEventListener(name, value);
    else if (value === true) el.setAttribute(name, '');
    else if (value !== false && value !== null && value !== undefined) el.setAttribute(name, name === 'title' || name === 'aria-label' ? visible(value) : value);
  }
  el.append(...nodes(children));
  return el;
}
const nodes = (children) =>
  [children]
    .flat(Infinity)
    .filter((child) => child !== null && child !== undefined && child !== false)
    .map((child) => (typeof child === 'string' ? visible(child) : child));
const h = (tag, props, ...children) => build(document.createElement(tag), props, children);
const svg = (tag, props, ...children) => build(document.createElementNS('http://www.w3.org/2000/svg', tag), props, children);

/** A file path, or the name or path of a repository: its direction does not affect the text around it. */
const bdi = (text) => h('bdi', null, text);
const bdiList = (texts) => texts.map((text, i) => [i > 0 && ', ', bdi(text)]);
const icon = (name) => svg('svg', { class: 'icon', 'aria-hidden': 'true' }, svg('use', { href: `#i-${name}` }));
const hiddenText = (content) => h('span', { class: 'visually-hidden' }, content);
const field = (label, control, hint) => h('label', { class: 'field' }, h('span', null, label), control, hint && h('small', { class: 'muted' }, hint));

/** `options` is a list of [value, label]. A `value` that is not among them selects the first. */
function select(options, value, props) {
  const el = h('select', props, options.map(([key, label]) => h('option', { value: key }, label)));
  if (options.some(([key]) => key === value)) el.value = value;
  return el;
}
const labelledSelect = (label, ...rest) => h('label', { class: 'inline' }, h('span', { class: 'muted' }, label), select(...rest));

// Text

const number = (n) => n.toLocaleString();
const plural = (n, word) => `${number(n)} ${word}${n === 1 ? '' : 's'}`;
const capital = (text) => text.charAt(0).toUpperCase() + text.slice(1);
const formatSize = (kb) => (kb < 1024 ? `${number(kb)} KB` : `${(kb / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 })} MB`);

const relative = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
const UNITS = [['year', 31_536_000], ['month', 2_592_000], ['week', 604_800], ['day', 86_400], ['hour', 3600], ['minute', 60]];
function relativeTime(iso) {
  const seconds = (new Date(iso) - Date.now()) / 1000;
  const [unit, size] = UNITS.find(([, s]) => Math.abs(seconds) >= s) ?? ['second', 1];
  // Under a minute a count of seconds would be out of date at once.
  return size === 1 ? 'just now' : relative.format(Math.trunc(seconds / size), unit);
}
const fullTime = (iso) => h('time', { datetime: iso }, new Date(iso).toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }));
const time = (iso, none = '—') => (iso ? h('time', { datetime: iso, title: new Date(iso).toLocaleString() }, relativeTime(iso)) : none);

const MODES = { working: 'Uncommitted changes', staged: 'Staged changes', full: 'Whole repository' };
function modeText({ mode, base, target, number: pull, count }) {
  if (target === 'pull') return `Pull request #${pull} into ${base}`;
  if (target === 'full') return MODES.full;
  if (target === 'commits') return count === 1 ? 'Last commit' : `Last ${count} commits`;
  return mode === 'base' ? `Since ${base}` : MODES[mode];
}
const countsText = (counts) => SEVERITIES.map((s) => `${number(counts[s])} ${s}`).join(', ');
const badge = (kind, text = capital(kind)) => h('span', { class: `badge ${kind}` }, text);
const severityBadge = (severity) => badge(severity);
const riskBadge = (risk) => (risk ? badge(risk) : '—');
function statusBadge(run) {
  const errors = run.errorCount ?? run.errors.length;
  return run.status === 'done' && errors ? badge('incomplete') : badge(run.status);
}

// Talking to the server

const TOKEN = 'opencant-token';
const LOCAL_ONLY = 'opencant-local-only';
const SIGNED_OUT = 'github_signed_out';

class ApiError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/** Call the API. Resolves to the parsed answer, or to the Response itself with `raw`. */
async function api(path, { method = 'GET', body, signal, raw } = {}) {
  const headers = { 'X-OpenCAnt-Token': sessionStorage.getItem(TOKEN) ?? '' };
  const options = { method, headers, signal };
  if (method !== 'GET') {
    headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body ?? {});
  }
  let res;
  try {
    res = await fetch(path, options);
  } catch (err) {
    if (err.name === 'AbortError') throw err;
    throw new ApiError(0, 'The server does not answer. Check that opencant ui is still running.');
  }
  if (res.ok) return raw ? res : res.json();
  const { error, code } = await res.json().catch(() => ({}));
  if (res.status === 401) lock();
  // The sign-in page shows its own errors.
  if (code === SIGNED_OUT && $('signin').hidden && $('locked').hidden) {
    sessionStorage.removeItem(LOCAL_ONLY);
    setGithub({ ...github, status: 'signedOut' });
    showSignIn('Your GitHub session ended. Sign in again.');
  }
  throw new ApiError(res.status, error ?? `The server answered with status ${res.status}.`, code);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function announce(...content) {
  $('live').replaceChildren(...nodes(content));
}

const closeDialogs = () => document.querySelectorAll('dialog[open]').forEach((dialog) => dialog.close());

/** Remove the banners of `source`, which is whatever reported them. One that others reported too stays for those. */
function clearBanners(source) {
  for (const el of [...$('banners').children]) if (el.sources.delete(source) && !el.sources.size) el.remove();
}

function banner(source, content, { warn = false, link } = {}) {
  clearBanners(source);
  const message = h('span', null, content);
  const el = h(
    'div',
    { class: warn ? 'banner warn' : 'banner', role: 'alert' },
    h('p', null, message, link && [' ', link]),
    h('button', { class: 'icon-button', type: 'button', 'aria-label': 'Dismiss', click: () => el.remove() }, icon('close')),
  );
  // The new one replaces one with the same message, whose link can be out of date.
  const same = [...$('banners').children].find((other) => other.querySelector('p > span').textContent === message.textContent);
  el.sources = new Set(same?.sources).add(source);
  same?.remove();
  $('banners').append(el);
}

/** The link to the run that is in the way, when `err` says that there is one. */
async function activeRunLink(err) {
  if (err.status !== 409 || !/already active/.test(err.message)) return undefined;
  const { job } = await api('/api/state').catch(() => ({}));
  return job?.runId ? h('a', { href: runHref(job) }, 'Open the active run') : undefined;
}

/** Show a failed call of `source`, unless the page was left or the token screen or sign-in page says it all. */
async function fail(err, source) {
  if (err.name === 'AbortError' || err.status === 401 || err.code === SIGNED_OUT) return;
  if (!(err instanceof ApiError)) console.error(err);
  banner(source, err.message, { link: await activeRunLink(err) });
}

/** Fill `box` with what `render` makes of the fetched data, with loading and error states. A later call for the same box wins. */
async function load(ctx, box, get, render) {
  const turn = (box.turn = Symbol('turn'));
  const current = () => box.turn === turn && !ctx.signal.aborted;
  if (!box.hasChildNodes()) box.append(h('p', { class: 'state' }, 'Loading…'));
  box.setAttribute('aria-busy', 'true');
  try {
    const data = await get();
    if (!current()) return;
    box.replaceChildren(...nodes(render(data)));
    clearBanners(box);
  } catch (err) {
    if (!current()) return;
    fail(err, box);
    const retry = () => {
      box.replaceChildren();
      load(ctx, box, get, render);
    };
    box.replaceChildren(h('div', { class: 'state' }, h('p', null, 'This could not be loaded.'), h('button', { type: 'button', click: retry }, 'Try again')));
  } finally {
    if (current()) box.removeAttribute('aria-busy');
  }
}

/** Focus the element in `box` with this data-key, or else the box, which needs a tabindex. */
function focusKey(box, key) {
  const el = [...box.querySelectorAll('[data-key]')].find((other) => other.dataset.key === key && !other.disabled);
  (el ?? box).focus({ preventScroll: true });
}

/** load() for a box in use that is filled again: the focus and the sideways scroll stay where they are. */
async function reload(ctx, box, get, render) {
  let key;
  let left;
  await load(ctx, box, get, (data) => {
    if (box.contains(document.activeElement)) key = document.activeElement.dataset.key ?? '';
    left = box.querySelector('.scroll')?.scrollLeft;
    return render(data);
  });
  if (left) box.querySelector('.scroll')?.scrollTo({ left });
  if (key !== undefined && !box.contains(document.activeElement)) focusKey(box, key);
}

/** A new box that load() fills. */
function loaded(ctx, get, render, props) {
  const box = h('div', props);
  load(ctx, box, get, render);
  return box;
}

/** A click handler that keeps its button disabled until `run` settles and shows its error. */
const action = (run) => async ({ currentTarget: button }) => {
  button.disabled = true;
  try {
    await run();
    clearBanners(run);
  } catch (err) {
    await fail(err, run);
  } finally {
    button.disabled = false;
  }
};

const empty = (...children) => h('div', { class: 'state' }, children);

// Tables

function compare(a, b) {
  return typeof a === 'string' && typeof b === 'string' ? a.localeCompare(b) : a < b ? -1 : a > b ? 1 : 0;
}

/**
 * `columns` is a list of {label, cell(row), key?(row), class?, quiet?}. A column with `key` can be sorted.
 * `quiet` hides the label from view. With `href(row)`, a click anywhere in the row follows it, or calls `open(row)`;
 * one cell must hold a real link that does the same for the keyboard.
 */
function table(caption, columns, rows, { href, open = (row) => (location.hash = href(row)), linked = Boolean(href), className } = {}) {
  const lines = rows.map((row) => {
    const follow = (event) => {
      if (!event.target.closest('a, button') && !String(getSelection())) open(row);
    };
    const cells = columns.map((column) => h('td', { class: column.class }, column.cell(row)));
    return { row, tr: h('tr', linked && { class: 'linked', click: follow }, cells) };
  });
  const body = h('tbody', null, lines.map((line) => line.tr));
  const headers = columns.map((column) => {
    if (!column.key) return h('th', { scope: 'col', class: column.class }, column.quiet ? hiddenText(column.label) : column.label);
    const sort = () => {
      const down = th.getAttribute('aria-sort') === 'ascending';
      headers.forEach((other) => other.removeAttribute('aria-sort'));
      th.setAttribute('aria-sort', down ? 'descending' : 'ascending');
      const sorted = lines.toSorted((a, b) => compare(column.key(a.row), column.key(b.row)) * (down ? -1 : 1));
      body.append(...sorted.map((line) => line.tr));
    };
    const th = h('th', { scope: 'col', class: column.class }, h('button', { type: 'button', click: sort }, column.label));
    return th;
  });
  return h('table', { class: className }, h('caption', { class: 'visually-hidden' }, caption), h('thead', null, h('tr', null, headers)), body);
}

const inCard = (content) => h('div', { class: 'card scroll' }, content);

const runHref = ({ repoId, id, runId = id }) => `#/runs/${repoId}/${runId}`;

function runsTable(runs, { repo = true, kind = true } = {}) {
  const count = (severity) => ({ label: capital(severity), class: 'number', cell: (run) => number(run.counts[severity]) });
  const columns = [
    repo && { label: 'Repository', class: 'path', cell: (run) => bdi(run.repoName) },
    { label: 'When', class: 'name', cell: (run) => h('a', { href: runHref(run) }, time(run.startedAt)) },
    kind && { label: 'Kind', class: 'tight', cell: (run) => KIND_NAMES[run.kind] },
    { label: 'Mode', class: 'path', cell: (run) => modeText(run.options) },
    ...SEVERITIES.map(count),
    { label: 'Risk', cell: (run) => riskBadge(run.risk) },
    { label: 'Status', cell: statusBadge },
  ];
  return inCard(table('Runs, newest first', columns.filter(Boolean), runs, { href: runHref }));
}

// Findings

const place = ({ file, line }) => [bdi(file), `:${line}`];

/** The button that fetches and shows the code around a finding. */
function codeToggle(ctx, repoId, finding) {
  const box = h('div', { class: 'code', hidden: true });
  const show = async () => {
    box.replaceChildren(h('p', { class: 'muted' }, 'Loading…'));
    try {
      const file = await ctx.get(`/api/repos/${repoId}/file?${new URLSearchParams({ path: finding.file, line: finding.line })}`);
      box.replaceChildren(excerpt(file));
    } catch (err) {
      // Here and not in a banner: it is about this one file, which may be gone by now.
      if (err.name !== 'AbortError') box.replaceChildren(h('p', { class: 'error-text' }, err.message));
    }
  };
  const toggle = () => {
    box.hidden = !box.hidden;
    button.setAttribute('aria-expanded', String(!box.hidden));
    button.firstChild.data = box.hidden ? 'Show code' : 'Hide code';
    if (!box.hidden) show();
  };
  const button = h('button', { class: 'small', type: 'button', 'aria-expanded': 'false', click: toggle }, 'Show code', hiddenText([' at ', place(finding)]));
  return [button, box];
}

function excerpt({ path, start, lines, line }) {
  if (!lines.length) return h('p', { class: 'muted' }, `The file is now shorter than line ${line}.`);
  const rows = lines.map((text, i) => {
    const flagged = start + i === line;
    return h('span', { class: flagged && 'flagged' }, h('i', null, flagged && '> ', start + i), text, '\n');
  });
  return h(
    'div',
    null,
    h('pre', { tabindex: '0', 'aria-label': `${path}, line ${line} marked` }, rows),
    h('p', { class: 'muted' }, 'The file as it is now, which may differ from what was scanned.'),
  );
}

const findingText = (ctx, repoId, finding) => [h('div', { class: 'finding-body' }, finding.body), codeToggle(ctx, repoId, finding)];

function groupedFindings(ctx, repoId, findings) {
  return [...Map.groupBy(findings, (f) => f.file)].map(([file, group]) =>
    h(
      'section',
      { class: 'card file-group' },
      h('h2', null, bdi(file)),
      group.map((f) =>
        h(
          'article',
          { class: 'finding' },
          h('div', { class: 'meta' }, severityBadge(f.severity), h('span', { class: 'muted' }, capital(f.category)), h('span', { class: 'muted mono' }, place(f))),
          h('h3', { class: 'finding-title' }, f.title),
          findingText(ctx, repoId, f),
        ),
      ),
    ),
  );
}

function findingsTable(ctx, findings, incomplete) {
  const mark = (run) => run && [' ', h('a', { href: runHref(run), title: 'Part of the latest review failed, so its findings may be incomplete' }, badge('incomplete'))];
  const columns = [
    { label: 'Severity', key: (f) => SEVERITIES.indexOf(f.severity), cell: (f) => severityBadge(f.severity) },
    { label: 'Category', key: (f) => f.category, cell: (f) => capital(f.category) },
    { label: 'Finding', key: (f) => f.title, cell: (f) => [h('div', { class: 'finding-title' }, f.title), findingText(ctx, f.repoId, f)] },
    { label: 'Repository', key: (f) => f.repoName, class: 'path', cell: (f) => [h('a', { href: `#/repos/${f.repoId}/findings` }, bdi(f.repoName)), mark(incomplete.get(f.repoId))] },
    { label: 'Location', key: (f) => f.file, class: 'path mono', cell: place },
  ];
  return inCard(table('Findings', columns, findings, { className: 'findings-table' }));
}

/** The empty state of a list of current findings. It must not read as an all-clear when a review was `incomplete`. */
function noFindings(text, incomplete) {
  if (!incomplete.size) return empty(text);
  const links = [...incomplete.values()].map((run, i) => [i > 0 && ', ', h('a', { href: `#/repos/${run.repoId}/findings` }, bdi(run.repoName))]);
  return empty(h('p', null, 'No current findings, but part of the latest review failed, so problems may have been missed in: ', links, '.'));
}

/**
 * Findings with their filters: grouped by file for the repository `repoId`, or without it one table across repositories,
 * which marks those in `incomplete`.
 */
function findingsView(ctx, findings, { repoId, severity = '', none, incomplete = new Map() }) {
  if (!findings.length) return h('div', { class: 'card' }, noFindings(none, incomplete));
  const status = h('span', { class: 'muted', role: 'status' });
  const list = h('div');
  const update = () => {
    const [bySeverity, byCategory, byRepo] = filters.map((label) => label.lastChild.value);
    const shown = findings.filter((f) => (!bySeverity || f.severity === bySeverity) && (!byCategory || f.category === byCategory) && (!byRepo || f.repoId === byRepo));
    status.textContent = `${number(shown.length)} of ${number(findings.length)} shown`;
    if (!shown.length) list.replaceChildren(h('div', { class: 'card' }, empty('No finding matches these filters.')));
    else list.replaceChildren(...nodes(repoId ? groupedFindings(ctx, repoId, shown) : findingsTable(ctx, shown, incomplete)));
  };
  const all = (values) => [['', 'All'], ...values];
  const repos = new Map(findings.map((f) => [f.repoId, f.repoName]));
  const filters = [
    labelledSelect('Severity', all(SEVERITIES.map((s) => [s, capital(s)])), severity, { change: update }),
    labelledSelect('Category', all(CATEGORIES.map((c) => [c, capital(c)])), '', { change: update }),
    !repoId && labelledSelect('Repository', all([...repos]), '', { change: update }),
  ].filter(Boolean);
  update();
  return [h('div', { class: 'filters' }, filters, status), list];
}

// Runs

/**
 * The review that each repository's current findings come from, where part of it failed: a map from repository id to run summary.
 * ponytail: with more than 1,000 reviews in total the oldest are not seen, so a repository last reviewed that long ago gets no mark.
 */
async function incompleteReviews(ctx, repoId) {
  const { runs } = await ctx.get(`/api/runs?${new URLSearchParams({ kind: 'review', limit: MAX_RUNS_LISTED, ...(repoId && { repo: repoId }) })}`);
  const newest = new Map();
  for (const run of runs) if (run.status === 'done' && !newest.has(run.repoId)) newest.set(run.repoId, run);
  return new Map([...newest].filter(([, run]) => run.errorCount));
}

const errorList = (run) => h('ul', null, run.errors.map((error) => h('li', null, error)));

function runWarning(run) {
  if (run.status !== 'failed' && !run.errors.length) return null;
  const text = run.status === 'failed' ? 'This run failed, so problems may have been missed.' : 'Part of this run failed. Its findings may be incomplete.';
  return h('div', { class: 'warning' }, h('strong', null, text), run.errors.length > 0 && errorList(run));
}

const factList = (facts) => h('dl', { class: 'facts' }, facts.map(([name, value]) => h('div', null, h('dt', null, name), h('dd', null, value))));

function runFacts(run) {
  const { options } = run;
  const seconds = run.finishedAt && Math.round((new Date(run.finishedAt) - new Date(run.startedAt)) / 1000);
  const facts = [
    ['Status', statusBadge(run)],
    ['Risk', riskBadge(run.risk)],
    ['Findings', countsText(run.counts)],
    ['Changes', modeText(options)],
    ['Started', time(run.startedAt)],
    ['Duration', run.finishedAt ? plural(seconds, 'second') : '—'],
    run.kind === 'review' && ['Model', `${options.model}, ${options.effort} effort`],
    options.securityOnly && ['Scope', 'Security only'],
    options.exclude.length > 0 && ['Excluded', options.exclude.join(', ')],
  ];
  return h('div', { class: 'card pad' }, factList(facts.filter(Boolean)));
}

function runResult(ctx, run) {
  const none = run.status === 'failed' ? 'This run has no findings, because it failed.' : run.errors.length ? 'No findings in the part that was checked.' : 'This run found no problems.';
  return [
    runWarning(run),
    runFacts(run),
    h('h2', null, 'Findings'),
    findingsView(ctx, run.findings, { repoId: run.repoId, none }),
    run.skipped.length > 0 && [
      h('h2', null, `Skipped files (${number(run.skipped.length + (run.skippedMore ?? 0))})`),
      run.skippedMore && h('p', { class: 'muted' }, `The first ${number(run.skipped.length)} are listed.`),
      inCard(
        table('Skipped files', [{ label: 'File', class: 'path mono', cell: (s) => bdi(s.path) }, { label: 'Reason', class: 'path', cell: (s) => s.reason }], run.skipped),
      ),
    ],
    run.errors.length > 0 && [h('h2', null, `Errors (${number(run.errors.length)})`), h('div', { class: 'card pad' }, errorList(run))],
  ];
}

/** Show a run in `box`, with its progress until it ends. Then calls `finished`, also when that is after a failed poll and "Try again". */
function followRun(ctx, box, { repoId, runId }, finished) {
  const lines = h('ol', { class: 'progress', role: 'log', 'aria-label': 'Progress', tabindex: '0' });
  const get = async () => {
    for (;;) {
      const { run } = await ctx.get(`/api/runs/${repoId}/${runId}`);
      if (run.status !== 'running') return run;
      clearBanners(box);
      if (!lines.isConnected) {
        box.replaceChildren(h('div', { class: 'card pad' }, h('p', null, h('strong', null, `${KIND_NAMES[run.kind]} is running`)), lines));
        // Screen readers skip the lines of a busy box.
        box.removeAttribute('aria-busy');
      }
      const atEnd = lines.scrollTop + lines.clientHeight >= lines.scrollHeight - 4;
      lines.append(...run.progress.slice(lines.childElementCount).map((line) => h('li', null, line)));
      if (atEnd) lines.scrollTop = lines.scrollHeight;
      await sleep(1000);
    }
  };
  load(ctx, box, get, (run) => {
    finished?.();
    if (lines.isConnected) announce(`${KIND_NAMES[run.kind]} ${run.status === 'done' ? 'finished' : 'failed'}, ${plural(run.findings.length, 'finding')}.`);
    return runResult(ctx, run);
  });
}

/**
 * The button that scans every repository, and the line that shows how far it is. Also follows a scan that already runs.
 * `onGithub` is for the list of GitHub repositories, where most were never opened.
 */
function scanAll(ctx, refresh, onGithub = false) {
  const status = h('p', { class: 'job', hidden: true });
  const follow = async (total) => {
    try {
      for (;;) {
        const { job } = await ctx.get('/api/state');
        if (job?.type !== 'scan') break;
        total = job.total;
        button.disabled = true;
        status.hidden = false;
        status.textContent = `Scanning ${onGithub ? 'the repositories you have opened, ' : 'repository '}${Math.min(job.done + 1, total)} of ${total}${onGithub ? ',' : ''} for secrets…`;
        await sleep(1000);
      }
    } finally {
      status.hidden = true;
      button.disabled = false;
    }
    if (!total) return;
    // The scan was the last to add secrets runs, one for each repository.
    const { runs } = await ctx.get(`/api/runs?kind=secrets&limit=${Math.min(total, MAX_RUNS_LISTED)}`);
    const failed = runs.filter((run) => run.status === 'failed');
    announce('Scan finished.');
    clearBanners(status);
    if (failed.length) banner(status, ['The scan failed for ', bdiList(failed.map((run) => run.repoName)), '.'], { warn: true, link: h('a', { href: '#/history' }, 'Open the history') });
    refresh();
  };
  const start = async () => {
    const { total } = await api('/api/scan', { method: 'POST' });
    announce(onGithub ? 'Scan started for the repositories you have opened.' : 'Scan started.');
    await follow(total);
  };
  const title = onGithub
    ? 'Scan the repositories you have already opened, and your local folders, for secrets, without the model. Others are not downloaded.'
    : 'Scan the uncommitted changes of local folders and all files of opened GitHub repositories for secrets, without the model';
  const button = h('button', { type: 'button', title, click: action(start) }, 'Scan');
  follow(0).catch((err) => fail(err, start));
  return { button, status };
}

// Pages. Each gets {signal, get, args, query, page} and fills `page`; it adds its heading before it waits for anything.

/** Add the heading and toolbar. Returns a function that changes the heading, with an optional count. */
function heading(ctx, title, ...tools) {
  const h1 = h('h1', { tabindex: '-1' });
  const set = (content, count) => {
    h1.replaceChildren(...nodes(content));
    document.title = `${h1.textContent} - OpenCAnt`;
    if (count !== undefined) h1.append(h('span', { class: 'count' }, ` (${number(count)})`));
  };
  set(title);
  ctx.page.append(h('div', { class: 'page-head' }, h1, tools.length > 0 && h('div', { class: 'toolbar' }, tools)));
  return set;
}

// Without a GitHub sign-in this is the same page as #/repos.
const LOCAL_REPOS = '#/repos?view=local';
const noRepos = () => empty(h('p', null, 'There are no repositories yet.'), h('a', { href: LOCAL_REPOS }, 'Add one on the Repositories page'));

function overviewPage(ctx) {
  heading(ctx, 'Overview');
  const stat = (label, value, href) => h('a', { class: 'card stat', href }, h('span', { class: 'muted' }, label), h('strong', null, number(value)));
  const get = async () => {
    const data = await ctx.get('/api/overview');
    return { ...data, incomplete: data.topRepositories.length ? new Map() : await incompleteReviews(ctx) };
  };
  const render = (data) => [
    h(
      'div',
      { class: 'stats' },
      stat('Repositories', data.repositories, LOCAL_REPOS),
      SEVERITIES.map((s) => stat(`${capital(s)} findings`, data.findings[s], `#/hotlist?severity=${s}`)),
      stat('Secrets', data.secrets, '#/secrets'),
    ),
    h('h2', null, 'Newest runs'),
    data.recentRuns.length
      ? runsTable(data.recentRuns)
      : h('div', { class: 'card' }, data.repositories ? empty('Nothing has run yet. Open a repository to review its changes or scan them for secrets.') : noRepos()),
    h('h2', null, 'Repositories with the most findings'),
    data.topRepositories.length
      ? inCard(
          table(
            'Repositories with the most findings',
            [
              { label: 'Repository', class: 'name', cell: (r) => h('a', { href: `#/repos/${r.id}/findings` }, bdi(r.name)) },
              { label: 'Current findings', class: 'number', cell: (r) => number(r.findings) },
            ],
            data.topRepositories,
            { href: (r) => `#/repos/${r.id}/findings` },
          ),
        )
      : h('div', { class: 'card' }, noFindings('No repository has current findings.', data.incomplete)),
  ];
  ctx.page.append(loaded(ctx, get, render));
}

/** Hotlist and Secrets. */
function crossFindingsPage(ctx, title, { path, none, scan, reviews }) {
  const refresh = () => load(ctx, box, () => Promise.all([ctx.get(path), reviews && incompleteReviews(ctx)]), render);
  const render = ([{ findings }, incomplete]) => {
    setTitle(title, findings.length);
    return findingsView(ctx, findings, { severity: ctx.query.get('severity') ?? '', none, incomplete });
  };
  const box = h('div');
  const scanner = scan && scanAll(ctx, refresh);
  const setTitle = heading(ctx, title, ...(scanner ? [scanner.button] : []));
  ctx.page.append(...nodes([scanner?.status, box]));
  refresh();
}
const hotlistPage = (ctx) =>
  crossFindingsPage(ctx, 'Hotlist', {
    path: '/api/findings',
    none: 'No current findings. They come from the latest review and secrets scan of each repository.',
    reviews: true,
  });
const secretsPage = (ctx) =>
  crossFindingsPage(ctx, 'Secrets', {
    path: '/api/findings?secrets=true',
    none: 'No secrets in the current findings. Scan checks the uncommitted changes of local folders and all files of opened GitHub repositories, not their history.',
    scan: true,
  });

const REPO_ORDER = {
  updated: ['Last updated', (a, b) => compare(b.updatedAt ?? '', a.updatedAt ?? '')],
  name: ['Name', (a, b) => compare(a.name, b.name)],
  scan: ['Last scan', (a, b) => compare(b.lastScanAt ?? '', a.lastScanAt ?? '')],
  size: ['Size', (a, b) => b.sizeKb - a.sizeKb],
};

function language(name) {
  if (!name) return '—';
  const dot = h('span', { class: 'dot' });
  if (LANGUAGE_COLOURS.has(name)) dot.style.background = LANGUAGE_COLOURS.get(name);
  return [dot, name];
}

function reposTable(repos) {
  const href = (r) => `#/repos/${r.id}`;
  const columns = [
    { label: 'Repository', class: 'name', cell: (r) => [h('a', { href: href(r) }, bdi(r.name)), ' ', r.missing && badge('missing'), h('small', null, r.source === 'github' ? 'GitHub' : bdi(r.path))] },
    { label: 'Language', class: 'tight', cell: (r) => language(r.language) },
    { label: 'Size', class: 'tight', cell: (r) => formatSize(r.sizeKb) },
    { label: 'Last scan', class: 'tight', cell: (r) => time(r.lastScanAt, 'Never') },
    { label: 'Updated', class: 'tight', cell: (r) => time(r.updatedAt) },
    {
      label: 'Actions',
      quiet: true,
      class: 'end',
      cell: (r) => [
        h('a', { class: 'icon-button', href: `${href(r)}/rules`, title: 'Rules', 'aria-label': `Rules of ${r.name}` }, icon('gear')),
        h('a', { class: 'icon-button', href: href(r), title: 'Open', 'aria-label': `Open ${r.name}` }, icon('chevron')),
      ],
    },
  ];
  return table('Repositories', columns, repos, { href });
}

const githubBadges = (r) => ['private', 'fork', 'archived'].map((kind) => r[kind] && badge(kind));

/** `open(row)` registers a repository that has no `id` yet, so the address of its page is only known afterwards. */
function githubTable(repos, open) {
  const link = (r) => h('a', { href: r.id ? `#/repos/${r.id}` : '#/repos', click: (event) => (event.preventDefault(), open(r)) }, bdi(r.fullName));
  const columns = [
    { label: 'Repository', class: 'name', cell: (r) => [link(r), ' ', githubBadges(r)] },
    { label: 'Language', class: 'tight', cell: (r) => language(r.language) },
    { label: 'Size', class: 'tight', cell: (r) => formatSize(r.sizeKb) },
    { label: 'Last scan', class: 'tight', cell: (r) => time(r.lastScanAt, r.id ? 'Never' : '—') },
    { label: 'Updated', class: 'tight', cell: (r) => time(r.pushedAt) },
  ];
  return table('GitHub repositories', columns, repos, { linked: true, open });
}

/** A dialog with a button that calls `run`. It closes when that succeeds, and shows the error when it fails. */
function formDialog(title, button, content, run) {
  const error = h('p', { class: 'error-text', role: 'alert' });
  const submit = h('button', { class: 'primary', type: 'submit' }, button);
  const send = async (event) => {
    event.preventDefault();
    error.textContent = '';
    submit.disabled = true;
    try {
      const done = await run();
      dialog.close();
      done();
    } catch (err) {
      const link = await activeRunLink(err);
      error.replaceChildren(...nodes([err.message, link && [' ', link]]));
    } finally {
      submit.disabled = false;
    }
  };
  const dialog = h(
    'dialog',
    { 'aria-label': title },
    h(
      'form',
      { submit: send },
      h('h2', null, title),
      content,
      error,
      h('div', { class: 'actions' }, h('button', { type: 'button', click: () => dialog.close() }, 'Cancel'), submit),
    ),
  );
  const open = () => {
    error.textContent = '';
    dialog.showModal();
  };
  return { dialog, open };
}

/** The dialog that asks for a folder. */
function addDialog(added) {
  const input = h('input', { type: 'text', required: true, autocomplete: 'off', spellcheck: 'false' });
  const hint = 'The full path of a folder in a git repository. Its files stay where they are.';
  const { dialog, open } = formDialog('Add repository', 'Add repository', field('Folder on this computer', input, hint), async () => {
    // "Copy as path" in Windows Explorer puts quotes around it.
    const path = input.value.trim().replace(/^"(.*)"$/, '$1');
    const { repo } = await api('/api/repos', { method: 'POST', body: { path } });
    return () => {
      announce(bdi(repo.name), ' was added.');
      added();
    };
  });
  const openEmpty = () => {
    input.value = '';
    open();
  };
  return { dialog, open: openEmpty };
}

/** The links between the GitHub repositories and the local folders. */
function viewSwitch(onGithub) {
  const link = (label, href, current) => h('li', null, h('a', { href, 'aria-current': current && 'page' }, label));
  return h('nav', { class: 'segments', 'aria-label': 'Repositories from' }, h('ul', null, link('GitHub', '#/repos', onGithub), link('Local folders', LOCAL_REPOS, !onGithub)));
}

function reposPage(ctx) {
  const signedIn = github.status === 'signedIn';
  const onGithub = signedIn && ctx.query.get('view') !== 'local';
  let repos;
  const box = h('div');
  const list = h('div', { class: 'card scroll' });
  const search = h('input', { type: 'search', placeholder: 'Search by name', 'aria-label': 'Search repositories by name', input: () => repos && show() });
  const sort = select(Object.entries(REPO_ORDER).map(([key, [label]]) => [key, label]), 'updated', { 'aria-label': 'Sort repositories by', change: () => repos && show() });

  const show = () => {
    const text = search.value.trim().toLowerCase();
    const shown = repos.filter((r) => r.name.toLowerCase().includes(text)).sort(REPO_ORDER[sort.value][1]);
    setTitle('Repositories', repos.length);
    if (!repos.length && onGithub) list.replaceChildren(empty('GitHub lists no repositories for this login and access level.'));
    else if (!repos.length) {
      list.replaceChildren(empty(h('p', null, 'There are no repositories yet.'), h('p', null, 'Choose "Add repository" and enter the folder of a git repository on this computer.')));
    } else if (!shown.length) list.replaceChildren(empty('No repository has this in its name.'));
    else list.replaceChildren(onGithub ? githubTable(shown, open) : reposTable(shown));
    return [list, onGithub && repos.length >= MAX_GITHUB_REPOS && h('p', { class: 'muted' }, `GitHub lists only the first ${number(MAX_GITHUB_REPOS)} repositories here.`)];
  };
  const get = async () => {
    const registered = (await ctx.get('/api/repos')).repos;
    // Without a sign-in there is one list, so it has everything.
    if (!onGithub) return registered.filter((r) => !signedIn || r.source === 'local');
    const opened = new Map(registered.filter((r) => r.source === 'github').map((r) => [r.fullName.toLowerCase(), r]));
    const listed = (await ctx.get('/api/github/repos')).repos.map((r) => {
      const known = opened.get(r.fullName.toLowerCase());
      opened.delete(r.fullName.toLowerCase());
      // The names that the search and the sort use.
      return { ...r, name: r.fullName, updatedAt: r.pushedAt, id: known?.id, lastScanAt: known?.lastScanAt };
    });
    // Opened ones that GitHub does not list for this login, so that they can still be reached and removed.
    return [...listed, ...opened.values()];
  };
  const open = async (r) => {
    try {
      const { repo } = await api('/api/github/repos/open', { method: 'POST', body: { fullName: r.fullName } });
      if (!ctx.signal.aborted) location.hash = `#/repos/${repo.id}`;
    } catch (err) {
      fail(err, open);
    }
  };
  const refresh = () => load(ctx, box, get, (data) => ((repos = data), show()));

  const sync = async () => {
    if (onGithub) await ctx.get('/api/github/repos?refresh=true');
    const data = await api('/api/repos/sync', { method: 'POST' });
    if (ctx.signal.aborted) return;
    const failed = data.repos.filter((r) => data.failed.includes(r.id)).map((r) => r.name);
    clearBanners(list);
    if (failed.length) banner(list, ['Could not read ', bdiList(failed), '. The terminal has the details.'], { warn: true });
    else announce('Repositories are up to date.');
    await refresh();
  };
  const scanner = scanAll(ctx, refresh, onGithub);
  const add = !onGithub && addDialog(refresh);
  const setTitle = heading(
    ctx,
    'Repositories',
    search,
    sort,
    h('button', { type: 'button', title: onGithub ? 'Read the list from GitHub again' : 'Read language, size and last commit again', click: action(sync) }, 'Sync'),
    scanner.button,
    add && h('button', { class: 'primary', type: 'button', click: add.open }, 'Add repository'),
  );
  ctx.page.append(...nodes([signedIn && viewSwitch(onGithub), scanner.status, box, add && add.dialog]));
  refresh();
}

// One repository

/** The dialog that confirms the removal of a repository. */
function removeDialog(ctx, repo) {
  const onGithub = repo.source === 'github';
  const unsaved = h('p', { class: 'error-text' }, 'Your unsaved edits on this page will be lost.');
  const content = [
    h('p', { class: 'path' }, 'Remove ', h('strong', null, bdi(repo.name)), onGithub ? ' from the dashboard? Its downloaded copy is deleted from this computer. Nothing on GitHub changes, and its past runs stay on disk.' : ' from the dashboard? The folder and its past runs stay on disk.'),
    unsaved,
  ];
  const { dialog, open } = formDialog('Remove repository', 'Remove', content, async () => {
    await api(`/api/repos/${repo.id}`, { method: 'DELETE' });
    return () => {
      announce(bdi(repo.name), ' was removed from the dashboard.');
      if (ctx.signal.aborted) return;
      hasUnsaved = () => false;
      location.hash = onGithub ? '#/repos' : LOCAL_REPOS;
    };
  });
  const openChecked = () => {
    unsaved.hidden = !hasUnsaved();
    open();
  };
  return { dialog, open: openChecked };
}

/** The lines of a list of file patterns. */
const patterns = (text) => text.split('\n').map((line) => line.trim()).filter(Boolean);

/** The body that starts a run. `target` says what to check; the rest are the values of the form. */
function runBody(kind, target, { exclude, securityOnly, model, effort }) {
  const body = { kind, ...target, exclude: patterns(exclude) };
  if (kind === 'review') Object.assign(body, { securityOnly, model, effort });
  return body;
}

const radio = (name, value, label, checked, change) => h('label', { class: 'check' }, h('input', { type: 'radio', name, value, checked, change }), label);

/** What to check in a local repository: {fields, target(), note}. */
function localChanges() {
  const base = h('input', { type: 'text', spellcheck: 'false', autocomplete: 'off', placeholder: 'main' });
  const baseField = field('Branch or commit', base, 'Reviews everything since the changes left this branch, and uncommitted work.');
  let mode = 'working';
  const choice = (value, label) =>
    radio('mode', value, label, value === mode, () => {
      mode = value;
      baseField.hidden = mode !== 'base';
      base.required = !baseField.hidden;
    });
  baseField.hidden = true;
  return {
    fields: [h('fieldset', null, h('legend', null, 'Changes to check'), choice('working', 'Uncommitted changes'), choice('staged', 'Staged changes only'), choice('base', 'Everything since a branch')), baseField],
    target: () => ({ mode, ...(mode === 'base' && { base: base.value.trim() }) }),
    note: 'A review sends the changes to the Claude API, which costs money. A secrets scan stays on this computer; it uses only the changes and exclusions above.',
  };
}

// Full scans

/** The dialog that says what a full scan sends, with the numbers from the server when there are any. `started` is called after the start. */
function fullScanDialog(ctx, repo, started) {
  const onGithub = repo.source === 'github';
  const facts = h('div');
  const content = [
    h('p', null, 'Every tracked file of ', bdi(repo.name), ` at its latest commit is sent to the Claude API, which costs money.${onGithub ? '' : ' Uncommitted changes are not part of it.'} Secrets are looked for on this computer.`),
    facts,
  ];
  const { dialog, open } = formDialog('Start new scan', 'Start scan', content, async () => {
    await api(`/api/repos/${repo.id}/runs`, { method: 'POST', body: { kind: 'review', ...(onGithub ? { target: 'full' } : { mode: 'full' }) } });
    return () => {
      announce('Scan started.');
      started();
    };
  });
  const size = ({ files, bytes, lines, skipped }) => {
    const reasons = Object.entries(skipped);
    const left = reasons.reduce((sum, [, n]) => sum + n, 0);
    return [
      factList([
        ['Files', number(files)],
        ['Total size', formatSize(Math.ceil(bytes / 1024))],
        ['Lines', number(lines)],
        ['Skipped files', left ? `${number(left)}: ${reasons.map(([reason, n]) => `${number(n)} ${reason}`).join(', ')}` : 'None'],
      ]),
      onGithub && h('p', null, 'The copy on this computer is updated first, so these numbers can change.'),
    ];
  };
  const render = ([preview, config, { defaults, scanLimits: limits }]) => [
    preview.downloaded ? size(preview.totals) : h('p', null, 'This repository has not been downloaded yet. That happens first, so its size is not known yet.'),
    h('p', { class: 'muted' }, `A scan takes at most ${number(limits.files)} files and ${formatSize(limits.bytes / 1024)}, source code first. Files over that are skipped.`),
    h('h3', null, 'Review settings used'),
    factList([
      ['Findings', config.securityOnly ? 'Security only' : 'All categories'],
      ['Excluded', config.exclude.length ? bdiList(config.exclude) : 'None'],
      ['Model', config.model || defaults.model],
      ['Effort', capital(config.effort || defaults.effort)],
    ]),
  ];
  const openFresh = () => {
    facts.replaceChildren();
    load(ctx, facts, () => Promise.all([ctx.get(`/api/repos/${repo.id}/full-preview`), ctx.get(`/api/repos/${repo.id}/config`), ctx.get('/api/state')]), render);
    open();
  };
  return { dialog, open: openFresh };
}

const scanBranch = (scan) => (scan.branch ? bdi(scan.branch) : 'no branch');

/** The five numbers of a scan, or dashes. */
function scanStats(scan) {
  const facts = [
    ['Open issues', scan && scan.securityCount + scan.qualityCount],
    ['Security issues', scan?.securityCount],
    ['Quality issues', scan?.qualityCount],
    ['Files scanned', scan?.files],
    ['Lines scanned', scan?.lines],
  ];
  return h('dl', { class: 'card scan-stats' }, facts.map(([name, value]) => h('div', null, h('dt', null, name), h('dd', null, typeof value === 'number' ? number(value) : '—'))));
}

function scansTable(repoId, scans) {
  const href = (scan) => runHref({ repoId, ...scan });
  const withIcon = (name, content) => h('span', { class: 'with-icon' }, icon(name), content);
  const columns = [
    { label: 'Date', class: 'name', cell: (s) => [h('a', { href: href(s) }, fullTime(s.startedAt)), ' ', (s.status !== 'done' || s.errorCount > 0) && statusBadge(s)] },
    { label: 'Branch', class: 'path', cell: (s) => (s.branch ? withIcon('branch', bdi(s.branch)) : '—') },
    { label: 'Commit', cell: (s) => (s.commit ? withIcon('commit', h('code', null, s.commit.slice(0, 7))) : '—') },
    { label: 'Files', class: 'number', cell: (s) => (s.files === null ? '—' : number(s.files)) },
    { label: 'Include', class: 'tight', cell: () => 'All files' },
    { label: 'Exclude', class: 'path', cell: (s) => (s.exclude.length ? bdiList(s.exclude) : h('span', { class: 'muted' }, 'None')) },
    { label: 'Open', quiet: true, class: 'end', cell: () => h('span', { class: 'muted' }, icon('chevron')) },
  ];
  return inCard(table('All scans, newest first', columns, scans, { href }));
}

/** The start page of a repository: links to its views, and its full scans. `toolbar` gets the button that starts one. */
function repoHome(ctx, repo, toolbar) {
  const box = h('div');
  const refresh = () => load(ctx, box, get, render);
  const { dialog, open } = fullScanDialog(ctx, repo, refresh);
  const start = h('button', { class: 'primary', type: 'button', disabled: true, click: open }, 'Start new scan');
  toolbar.replaceChildren(start);
  const row = (label, views) =>
    h(
      'nav',
      { class: 'button-row', 'aria-label': `${label} this repository` },
      h('span', { 'aria-hidden': 'true' }, label),
      h('ul', null, views.map((view) => h('li', null, h('a', { class: 'button', href: `#/repos/${repo.id}/${view}` }, icon(REPO_VIEWS[view].icon), REPO_VIEWS[view].label)))),
    );
  const get = () => Promise.all([ctx.get(`/api/repos/${repo.id}/scans`), ctx.get('/api/state')]);
  const render = ([{ scans, latest }, { job }]) => {
    const running = scans.find((s) => s.status === 'running' && s.runId === job?.runId);
    start.disabled = Boolean(running) || repo.missing;
    const progress = running && h('div', { class: 'follow' });
    if (running) {
      followRun(ctx, progress, { repoId: repo.id, runId: running.runId }, () => {
        // The refreshed numbers replace it, and its findings are on its own page.
        progress.hidden = true;
        refresh();
      });
    }
    return [
      repo.missing && h('p', { class: 'warning' }, 'There is no repository at this path any more, so nothing can run here.'),
      h('div', { class: 'section-head' }, h('h2', null, 'Latest scan'), latest && h('span', { class: 'muted' }, fullTime(latest.startedAt), ' · ', scanBranch(latest))),
      latest?.errorCount > 0 && h('div', { class: 'warning' }, h('strong', null, 'Part of this scan failed, so problems may have been missed.'), ' ', h('a', { href: runHref({ repoId: repo.id, ...latest }) }, 'Open it to see its errors')),
      scanStats(latest),
      !latest && h('p', { class: 'muted' }, 'No scan has finished yet: a scan reviews every tracked file at the latest commit with the Claude API, and looks for secrets in them on this computer.'),
      progress,
      h('div', { class: 'section-head' }, h('h2', null, 'All scans'), h('span', { class: 'muted' }, plural(scans.length, 'scan'))),
      scans.length ? scansTable(repo.id, scans) : h('div', { class: 'card' }, empty('The scans you start are listed here.')),
    ];
  };
  refresh();
  const views = ['findings', repo.source === 'github' ? 'pulls' : 'changes', 'history', 'metrics', 'rules'];
  return [row('Configure', ['review-settings', 'analysis']), row('View', views), box, dialog];
}

function reviewTab(ctx, repo) {
  const render = ([{ defaults, efforts, job }, config]) => {
    const changes = localChanges();
    const exclude = h('textarea', { rows: '3', spellcheck: 'false', placeholder: 'gen/**' });
    exclude.value = config.exclude.join('\n');
    const securityOnly = h('input', { type: 'checkbox', checked: config.securityOnly });
    const model = h('input', { type: 'text', value: config.model || defaults.model, spellcheck: 'false', autocomplete: 'off' });
    const effort = select(efforts.map((e) => [e, capital(e)]), config.effort || defaults.effort);
    const result = h('div', { class: 'follow' });

    const setBusy = (busy) => buttons.forEach((button) => (button.disabled = busy || repo.missing));
    const follow = (runId) => {
      const run = { repoId: repo.id, runId };
      const box = h('div');
      setBusy(true);
      result.replaceChildren(h('p', null, h('a', { href: runHref(run) }, 'Open the page of this run')), box);
      followRun(ctx, box, run, () => setBusy(false));
    };
    const start = async (kind) => {
      if (!form.reportValidity()) return;
      setBusy(true);
      // An empty model is the default here, and not the one in the review settings.
      const values = { exclude: exclude.value, securityOnly: securityOnly.checked, model: model.value.trim() || defaults.model, effort: effort.value };
      try {
        const { runId } = await api(`/api/repos/${repo.id}/runs`, { method: 'POST', body: runBody(kind, changes.target(), values) });
        announce(`${KIND_NAMES[kind]} started.`);
        clearBanners(start);
        follow(runId);
      } catch (err) {
        await fail(err, start);
        setBusy(false);
      }
    };
    const buttons = [
      h('button', { class: 'primary', type: 'submit' }, 'Run review'),
      h('button', { type: 'button', click: () => start('secrets') }, 'Scan secrets'),
    ];
    const submit = (event) => {
      event.preventDefault();
      start('review');
    };
    const form = h(
      'form',
      { class: 'card pad', submit },
      repo.missing && h('p', { class: 'warning' }, 'There is no repository at this path any more, so nothing can run here.'),
      changes.fields,
      h('div', { class: 'columns' }, field('Exclude files', exclude, 'One pattern per line.'), h('div', null, field('Model', model), field('Effort', effort))),
      h('label', { class: 'check' }, securityOnly, 'Report security findings only'),
      h('div', { class: 'actions' }, buttons),
      h('p', { class: 'muted' }, changes.note),
    );
    setBusy(false);
    if (job?.runId && job.repoId === repo.id) follow(job.runId);
    return [form, result];
  };
  return loaded(ctx, () => Promise.all([ctx.get('/api/state'), ctx.get(`/api/repos/${repo.id}/config`)]), render);
}

// Pull requests

const PULL_STATUSES = { not_reviewed: 'Not reviewed', in_progress: 'In progress', completed: 'Completed', stale: 'Stale', failed: 'Failed' };
const BOARD_REFRESH_MS = 20_000;
const ACTIVE_RUN_MS = 2000;

/** The status that the server filters by. */
function pullStatus({ review }) {
  if (!review) return 'not_reviewed';
  if (review.status === 'running') return 'in_progress';
  if (review.status === 'failed') return 'failed';
  return review.stale ? 'stale' : 'completed';
}

/** What a completed review found: risk, counts, and whether part of it failed. */
const reviewResult = ({ risk, counts, errorCount }) => [risk && badge(risk, `${risk} risk`), errorCount > 0 && badge('incomplete'), h('small', null, countsText(counts))];

function pullStatusCell(pull) {
  const status = pullStatus(pull);
  const why = status === 'stale' && 'New commits arrived since this review';
  return [h('span', { title: why }, badge(status, PULL_STATUSES[status])), ['completed', 'stale'].includes(status) && [' ', reviewResult(pull.review)]];
}

const EVENT_NAMES = { review_started: 'Review started', review_completed: 'Review completed', review_failed: 'Review failed' };

function timelineList(repoId, events) {
  const item = (event, i) => {
    const { type, runId, at, headSha, error } = event;
    const last = events[i + 1]?.runId !== runId;
    return h(
      'li',
      { class: type },
      h('strong', null, EVENT_NAMES[type]),
      ' ',
      h('span', { class: 'muted' }, time(at, 'at an unknown time')),
      type === 'review_started' && h('p', null, 'Head commit ', headSha ? h('code', null, headSha.slice(0, 7)) : 'not recorded'),
      type === 'review_completed' && h('p', null, reviewResult(event)),
      type === 'review_failed' && h('p', { class: 'error-text' }, error ?? 'No reason was recorded.'),
      last && h('a', { href: runHref({ repoId, runId }), 'data-key': runId }, 'View detailed report'),
    );
  };
  return h('ol', { class: 'timeline' }, events.map(item));
}

/**
 * The open pull requests of the GitHub repositories in `repos`, with a filter by repository unless it is the one `repoId`.
 * `tools` are more buttons, disabled like "Review" while a run is active.
 */
function pullBoard(ctx, { repos, repoId, tools = [] }) {
  const total = h('span', { class: 'muted', role: 'status' });
  const box = h('div', { class: 'board', tabindex: '-1' });
  let page = 1;
  let active = null;
  let problemsShown = '';
  let refreshedAt = 0;
  let timer;
  let typing;

  const filter = () => {
    page = 1;
    refresh();
  };
  const typed = () => {
    clearTimeout(typing);
    typing = setTimeout(filter, 250);
  };
  const byRepo = !repoId && labelledSelect('Repository', [['', 'All repositories'], ...repos.map((r) => [r.id, r.name])], '', { change: filter });
  const byStatus = labelledSelect('Status', [['', 'All'], ...Object.entries(PULL_STATUSES)], '', { change: filter });
  const search = h('input', { type: 'search', placeholder: 'Search pull requests', 'aria-label': 'Search pull requests by title, number or author', input: typed });

  // Starting a review
  let chosen;
  const question = h('p');
  const confirmation = formDialog('Start a review', 'Start review', question, async () => {
    await api(`/api/repos/${chosen.repoId}/runs`, { method: 'POST', body: { kind: 'review', target: 'pull', number: chosen.number } });
    return () => {
      announce(`Review of #${chosen.number} started.`);
      refresh();
    };
  });
  const reviewButton = (pull, label = pull.review ? 'Review again' : 'Review') => {
    const ask = () => {
      chosen = pull;
      question.replaceChildren(...nodes([`Review #${pull.number} "`, bdi(pull.title), '" in ', bdi(pull.repoName), '? This uses the Claude API, which costs money.']));
      confirmation.open();
    };
    const why = active && 'Not available while a run is active';
    return h('button', { class: 'small', type: 'button', disabled: Boolean(active), title: why, 'data-key': `review-${pull.repoId}-${pull.number}`, click: ask }, label, hiddenText(` #${pull.number}`));
  };

  // One pull request
  let opened;
  const rowKey = (pull) => `open-${pull.repoId}-${pull.number}`;
  const events = h('div', { tabindex: '-1' });
  const details = h('div');
  const closeButton = h('button', { class: 'icon-button', type: 'button', 'aria-label': 'Close', click: () => drawer.close() }, icon('close'));
  // The row that opened it can have been replaced meanwhile.
  const drawer = h('dialog', { class: 'drawer', 'aria-labelledby': 'drawer-title', close: () => focusKey(box, rowKey(opened)) }, closeButton, details, h('h3', null, 'Review timeline'), events);
  const showTimeline = () => {
    const pull = opened;
    return reload(ctx, events, () => ctx.get(`/api/repos/${pull.repoId}/pulls/${pull.number}/timeline`), (data) =>
      data.events.length ? timelineList(pull.repoId, data.events) : empty(h('p', null, 'This pull request has not been reviewed yet'), reviewButton({ ...pull, review: null })),
    );
  };
  const open = (pull) => {
    opened = pull;
    const facts = [['Repository', bdi(pull.repoName)], ['Branches', branches(pull)], ['Author', pull.author ? bdi(pull.author) : '—']];
    details.replaceChildren(
      h('h2', { id: 'drawer-title', tabindex: '-1', autofocus: true }, bdi(pull.title), h('span', { class: 'muted' }, ` #${pull.number}`)),
      factList(facts),
      ...nodes(isOnGithub(pull.htmlUrl) && h('p', null, h('a', { href: pull.htmlUrl, target: '_blank', rel: 'noopener noreferrer' }, 'Open on GitHub'))),
    );
    events.replaceChildren();
    showTimeline();
    drawer.showModal();
  };

  const branches = (pull) => [bdi(pull.headRef), ' → ', bdi(pull.baseRef)];
  const columns = [
    {
      label: 'Pull request',
      class: 'name',
      cell: (p) => [
        h('button', { class: 'row-title', type: 'button', 'aria-haspopup': 'dialog', 'data-key': rowKey(p), click: () => open(p) }, bdi(p.title)),
        ' ',
        p.draft && badge('draft'),
        h('small', null, `#${p.number} in `, bdi(p.repoName)),
      ],
    },
    { label: 'Author', class: 'path', cell: (p) => (p.author ? bdi(p.author) : '—') },
    { label: 'Branches', class: 'path', cell: branches },
    { label: 'Status', class: 'pull-status', cell: pullStatusCell },
    { label: 'Last activity', class: 'tight', cell: (p) => time(p.updatedAt) },
    { label: 'Actions', quiet: true, class: 'end', cell: (p) => reviewButton(p) },
  ];

  function showProblems(problems) {
    // One that was dismissed must not come back with every refresh.
    const key = problems.map((p) => `${p.repoId} ${p.code}`).join();
    if (key === problemsShown) return;
    problemsShown = key;
    clearBanners(showProblems);
    if (!problems.length) return;
    const groups = [...Map.groupBy(problems, (p) => p.error)].map(([error, list], i) => [i > 0 && '; ', bdiList(list.map((p) => p.repoName)), ` (${error})`]);
    const link = problems.some((p) => p.code === SIGNED_OUT) && h('a', { href: '#/settings' }, 'Sign in from the settings');
    banner(showProblems, ['Could not read the pull requests of ', groups, '.'], { warn: true, link });
  }

  function pager(pages) {
    if (pages < 2) return null;
    const go = (label, to) => {
      const turn = () => {
        page = to;
        refresh();
      };
      return h('button', { type: 'button', disabled: to < 1 || to > pages, 'data-key': label, click: turn }, label);
    };
    return h('nav', { class: 'pager', 'aria-label': 'Pages' }, go('Previous', page - 1), `Page ${page} of ${pages}`, go('Next', page + 1));
  }

  const get = async () => {
    const query = new URLSearchParams({ page });
    for (const [name, value] of [['repo', repoId ?? byRepo.lastChild.value], ['status', byStatus.lastChild.value], ['search', search.value.trim()]]) if (value) query.set(name, value);
    // The job first: when it ends in between, the next look at it reads the board again.
    const { job } = await ctx.get('/api/state');
    return { job, filtered: query.has('status') || query.has('search'), ...(await ctx.get(`/api/pulls?${query}`)) };
  };
  const render = ({ job, filtered, pulls, problems, pages, ...data }) => {
    const ended = !job && active;
    const reviewed = ended && pulls.find((p) => p.review?.runId === active.runId);
    if (ended) announce(reviewed ? `Review of #${reviewed.number}: ${PULL_STATUSES[pullStatus(reviewed)]}.` : 'The active run ended.');
    active = job;
    page = data.page;
    refreshedAt = Date.now();
    tools.forEach((button) => (button.disabled = Boolean(job)));
    showProblems(problems);
    const count = plural(data.total, 'pull request');
    if (total.textContent !== count) total.textContent = count;
    const none = filtered ? 'No pull request matches the filters.' : problems.length ? 'No open pull requests in the repositories that could be read.' : 'There are no open pull requests.';
    return [
      job && h('p', { class: 'job' }, 'A run is active, so no other can be started. ', job.runId && h('a', { href: runHref(job), 'data-key': 'active' }, 'Open the active run')),
      pulls.length ? inCard(table('Open pull requests, last updated first', columns, pulls, { linked: true, open })) : h('div', { class: 'card' }, empty(none)),
      pager(pages),
    ];
  };

  const resting = () => ctx.signal.aborted || document.hidden || $('shell').hidden;
  const schedule = () => {
    clearTimeout(timer);
    if (!resting()) timer = setTimeout(tick, active ? ACTIVE_RUN_MS : BOARD_REFRESH_MS);
  };
  const tick = async () => {
    if (resting()) return;
    // Its button is in the table.
    if (confirmation.dialog.open) return schedule();
    if (active && Date.now() - refreshedAt < BOARD_REFRESH_MS) {
      const { job } = await ctx.get('/api/state').catch(() => ({ job: active }));
      if (job?.runId === active?.runId) return schedule();
    }
    refresh();
  };
  const refresh = async () => {
    clearTimeout(timer);
    await reload(ctx, box, get, render);
    if (drawer.open) await showTimeline();
    schedule();
  };
  document.addEventListener('visibilitychange', () => (resting() ? clearTimeout(timer) : refresh()), { signal: ctx.signal });
  ctx.signal.addEventListener('abort', () => [timer, typing].forEach(clearTimeout));
  refresh();
  return [h('div', { class: 'filters' }, byRepo, byStatus, search, total, tools.length > 0 && h('div', { class: 'toolbar' }, tools)), box, drawer, confirmation.dialog];
}

/** The board of one GitHub repository, with the runs that are not about a pull request. */
function repoPullsTab(ctx, repo) {
  const start = async (body) => {
    const { runId } = await api(`/api/repos/${repo.id}/runs`, { method: 'POST', body });
    return () => {
      announce(`${KIND_NAMES[body.kind]} started.`);
      if (!ctx.signal.aborted) location.hash = runHref({ repoId: repo.id, runId });
    };
  };
  const scan = async () => (await start({ kind: 'secrets' }))();
  const count = h('input', { type: 'number', min: '1', max: String(MAX_COMMITS), step: '1', value: '10', required: true });
  const content = [
    field('Number of commits', count, `From 1 to ${MAX_COMMITS}. Fewer are reviewed if the history is shorter.`),
    h('p', null, 'Review the last commits on ', bdi(repo.defaultBranch), ' with the review settings of this repository? This uses the Claude API, which costs money.'),
  ];
  const commits = formDialog('Review recent commits', 'Start review', content, () => start({ kind: 'review', target: 'commits', count: Number(count.value) }));
  const tools = [
    h('button', { type: 'button', click: commits.open }, 'Review recent commits'),
    h('button', { type: 'button', title: 'Check every file of the default branch, except the exclusions in the review settings, on this computer and without the model', click: action(scan) }, 'Scan secrets'),
  ];
  return [pullBoard(ctx, { repoId: repo.id, tools }), commits.dialog];
}

/**
 * A form for some of the review settings. `build(config, state)` returns its {content, values()}; the settings that it
 * does not have stay as they are.
 */
function configForm(ctx, repo, build) {
  const path = `/api/repos/${repo.id}/config`;
  const render = ([config, state]) => {
    const { content, values } = build(config, state);
    let saved = JSON.stringify(values());
    hasUnsaved = () => JSON.stringify(values()) !== saved;
    const { status, say } = statusLine();
    const save = async (event) => {
      event.preventDefault();
      const sent = values();
      submit.disabled = true;
      say('Saving…');
      try {
        await api(path, { method: 'PUT', body: { ...(await ctx.get(path)), ...sent } });
        saved = JSON.stringify(sent);
        say(JSON.stringify(values()) === saved ? 'Saved.' : 'Saved, without the edits made since.');
      } catch (err) {
        say(err.message, 'error-text');
      } finally {
        submit.disabled = false;
      }
    };
    const submit = h('button', { class: 'primary', type: 'submit' }, 'Save');
    return h('form', { class: 'card pad settings', submit: save, input: () => say('') }, content, h('div', { class: 'actions' }, submit, status));
  };
  return loaded(ctx, () => Promise.all([ctx.get(path), ctx.get('/api/state')]), render);
}
const group = (title, ...content) => h('fieldset', null, h('legend', null, title), content);

function reviewSettingsView(ctx, repo) {
  const onGithub = repo.source === 'github';
  const view = onGithub ? 'pulls' : 'changes';
  const build = (config, { defaults, efforts }) => {
    const securityOnly = h('input', { type: 'checkbox', role: 'switch', checked: config.securityOnly, 'aria-describedby': 'security-hint' });
    const model = h('input', { type: 'text', value: config.model, placeholder: defaults.model, spellcheck: 'false', autocomplete: 'off' });
    const effort = select([['', `Default (${capital(defaults.effort)})`], ...efforts.map((e) => [e, capital(e)])], config.effort);
    return {
      values: () => ({ securityOnly: securityOnly.checked, model: model.value.trim(), effort: effort.value }),
      content: [
        h('p', { class: 'muted' }, onGithub ? 'Every review and scan of this repository uses these settings.' : 'Scans use these settings. "Review changes" starts with them, and you can change them there for each run.'),
        group('Behaviour', h('label', { class: 'check' }, securityOnly, 'Security-only reviews'), h('small', { id: 'security-hint', class: 'muted' }, 'Report security findings and leave out all others.')),
        group('Model', field('Model', model, `Empty for the default, ${defaults.model}.`), field('Effort', effort, `The default is ${capital(defaults.effort)}.`)),
      ],
    };
  };
  return [h('p', null, h('a', { href: `#/repos/${repo.id}/${view}` }, onGithub ? 'Open the pull requests of this repository' : 'Review the changes in this folder')), configForm(ctx, repo, build)];
}

function analysisView(ctx, repo) {
  const build = (config) => {
    const exclude = h('textarea', { rows: '5', spellcheck: 'false', placeholder: 'gen/**' });
    exclude.value = config.exclude.join('\n');
    return {
      values: () => ({ exclude: patterns(exclude.value) }),
      content: group('Exclusions', field('Files to exclude', exclude, 'One pattern per line.'), h('p', { class: 'muted' }, 'Scans, reviews and secrets scans leave these files out.')),
    };
  };
  const limits = ({ scanLimits }) =>
    factList([
      ['Files in a scan', `At most ${number(scanLimits.files)}`],
      ['Total size of a scan', `At most ${formatSize(scanLimits.bytes / 1024)}`],
      ['Order', 'Source code first'],
      ['Always skipped', 'Binary files, lockfiles, generated files and files over about 200 KB'],
    ]);
  const removal = removeDialog(ctx, repo);
  return [
    configForm(ctx, repo, build),
    h('h2', null, 'Scan limits'),
    loaded(ctx, () => ctx.get('/api/state'), limits, { class: 'card pad' }),
    h(
      'section',
      { class: 'remove-section', 'aria-labelledby': 'remove-title' },
      h('h2', { id: 'remove-title' }, 'Remove repository'),
      h('p', { class: 'muted' }, 'Takes it out of the dashboard. The next step says what happens to its files.'),
      h('button', { type: 'button', click: removal.open }, 'Remove'),
    ),
    removal.dialog,
  ];
}

const findingsTab = (ctx, repo) =>
  loaded(
    ctx,
    () => Promise.all([ctx.get(`/api/findings?repo=${repo.id}`), incompleteReviews(ctx, repo.id)]),
    ([{ findings }, incomplete]) => {
      const run = incomplete.get(repo.id);
      return [
        run && h('div', { class: 'warning' }, h('strong', null, 'Part of the latest review failed, so these findings may be incomplete.'), ' ', h('a', { href: runHref(run) }, 'Open that run to see its errors')),
        findingsView(ctx, findings, { repoId: repo.id, none: 'No current findings. They come from the latest review and secrets scan of this repository.' }),
      ];
    },
  );

const historyTab = (ctx, repo) =>
  loaded(
    ctx,
    () => ctx.get(`/api/runs?repo=${repo.id}&limit=${MAX_RUNS_LISTED}`),
    ({ runs }) => (runs.length ? runsTable(runs, { repo: false }) : h('div', { class: 'card' }, empty('Nothing has run in this repository yet.'))),
  );

/** What the buttons on the page of a repository open, by the last part of the address. */
const REPO_VIEWS = {
  'review-settings': { label: 'AI code review', icon: 'reviews', view: reviewSettingsView },
  analysis: { label: 'Analysis configuration', icon: 'gear', view: analysisView },
  findings: { label: 'Findings', icon: 'hotlist', view: findingsTab },
  pulls: { label: 'Pull requests', icon: 'branch', view: repoPullsTab },
  changes: { label: 'Review changes', icon: 'commit', view: reviewTab },
  history: { label: 'History', icon: 'history', view: historyTab },
  metrics: { label: 'Metrics', icon: 'metrics', view: metricsView },
  rules: { label: 'Rules', icon: 'rules', view: guidanceView },
};
// Addresses from before the page had buttons.
const OLD_VIEWS = { scans: undefined, review: 'pulls', settings: 'review-settings' };

/** What is beside the name: where the repository is, and its state. */
const repoMeta = (repo) =>
  repo.source === 'github'
    ? [githubBadges(repo), isOnGithub(repo.htmlUrl) && [' ', h('a', { href: repo.htmlUrl, target: '_blank', rel: 'noopener noreferrer' }, 'Open on GitHub')]]
    : [h('span', { class: 'mono' }, bdi(repo.path)), ' on ', repo.branch ? bdi(repo.branch) : 'a detached HEAD', ' ', repo.missing && badge('missing')];

function repoPage(ctx) {
  const [id, part] = ctx.args;
  const wanted = part in OLD_VIEWS ? OLD_VIEWS[part] : part;
  const setTitle = heading(ctx, wanted ? REPO_VIEWS[wanted].label : 'Loading…');
  const head = ctx.page.querySelector('.page-head');
  const h1 = head.querySelector('h1');
  const crumb = (content, href) => h('li', null, h('a', { href }, content), icon('chevron'));
  const crumbs = h('ul', null, crumb('Repository', '#/repos'));
  // The heading is the last part.
  h1.before(h('nav', { 'aria-label': 'Breadcrumb' }, crumbs));
  head.classList.add('crumbs');
  const render = ({ repos }) => {
    const repo = repos.find((r) => r.id === id);
    if (!repo) {
      setTitle('Repository not found');
      return h('div', { class: 'card' }, empty(h('p', null, 'This repository is not in the list.'), h('a', { href: LOCAL_REPOS }, 'All repositories')));
    }
    const onGithub = repo.source === 'github';
    if (!onGithub) crumbs.replaceChildren(crumb('Repository', LOCAL_REPOS));
    // Each kind of repository has one of these two.
    const key = ['pulls', 'changes'].includes(wanted) ? (onGithub ? 'pulls' : 'changes') : wanted;
    if (!key) {
      setTitle(bdi(repo.name));
      const toolbar = h('div', { class: 'toolbar' });
      head.append(h('div', { class: 'repo-meta muted', title: !onGithub && repo.path }, repoMeta(repo)), toolbar);
      return repoHome(ctx, repo, toolbar);
    }
    const { label, view } = REPO_VIEWS[key];
    crumbs.append(crumb(bdi(repo.name), `#/repos/${id}`));
    setTitle(label);
    document.title = `${label} - ${visible(repo.name)} - OpenCAnt`;
    return [h('p', { class: 'back' }, h('a', { href: `#/repos/${id}` }, 'Back to repository')), view(ctx, repo)];
  };
  ctx.page.append(loaded(ctx, () => ctx.get('/api/repos'), render));
}

async function runPage(ctx) {
  const [repoId, runId] = ctx.args;
  const setTitle = heading(ctx, 'Run');
  const subtitle = h('p', { class: 'subtitle' }, h('a', { href: `#/repos/${repoId}/history` }, 'All runs of this repository'));
  const box = h('div');
  ctx.page.append(subtitle, box);
  followRun(ctx, box, { repoId, runId });
  try {
    const { runs } = await ctx.get(`/api/runs?repo=${repoId}&limit=${MAX_RUNS_LISTED}`);
    const run = runs.find((r) => r.id === runId);
    if (!run) return;
    setTitle([`${KIND_NAMES[run.kind]} of `, bdi(run.repoName)]);
    markNav(run.kind === 'review' ? 'reviews' : 'history');
  } catch {
    // Only the heading and the menu depend on this; followRun shows what is wrong.
  }
}

function reviewsPage(ctx) {
  const setTitle = heading(ctx, 'AI code review');
  const onRuns = ctx.args[0] === 'runs';
  const link = (label, href, current) => h('li', null, h('a', { href, 'aria-current': current && 'page' }, label));
  ctx.page.append(h('nav', { class: 'tabs', 'aria-label': 'AI code review' }, h('ul', null, link('Pull requests', '#/reviews', !onRuns), link('Runs', '#/reviews/runs', onRuns))));
  if (!onRuns) {
    const board = ({ repos }) => {
      const onGithub = repos.filter((r) => r.source === 'github');
      if (onGithub.length) return pullBoard(ctx, { repos: onGithub });
      return h('div', { class: 'card' }, empty(h('p', null, 'No GitHub repository has been opened yet. The pull requests of those you open are listed here.'), h('a', { href: '#/repos' }, 'Open one on the Repositories page')));
    };
    return ctx.page.append(loaded(ctx, () => ctx.get('/api/repos'), board));
  }
  const render = ({ runs }) => {
    setTitle('AI code review', runs.length);
    if (runs.length) return runsTable(runs, { kind: false });
    return h('div', { class: 'card' }, empty(h('p', null, 'No review has run yet.'), h('a', { href: LOCAL_REPOS }, 'Open a repository to review its changes')));
  };
  ctx.page.append(loaded(ctx, () => ctx.get(`/api/runs?kind=review&limit=${MAX_RUNS_LISTED}`), render));
}

const repoOptions = (repos) => repos.map((r) => [r.id, `${r.name} (${r.source === 'github' ? 'GitHub' : r.path})`]);

function historyPage(ctx) {
  const setTitle = heading(ctx, 'History');
  const render = ({ repos }) => {
    if (!repos.length) return h('div', { class: 'card' }, noRepos());
    const list = h('div');
    const refresh = () => {
      const [repo, kind] = filters.map((label) => label.lastChild.value);
      const query = new URLSearchParams({ limit: MAX_RUNS_LISTED, ...(repo && { repo }), ...(kind && { kind }) });
      load(ctx, list, () => ctx.get(`/api/runs?${query}`), ({ runs }) => {
        setTitle('History', runs.length);
        return runs.length ? runsTable(runs) : h('div', { class: 'card' }, empty(repo || kind ? 'No run matches these filters.' : 'Nothing has run yet.'));
      });
    };
    const filters = [
      labelledSelect('Repository', [['', 'All'], ...repoOptions(repos)], '', { change: refresh }),
      labelledSelect('Kind', [['', 'All'], ...Object.entries(KIND_NAMES)], '', { change: refresh }),
    ];
    refresh();
    return [h('div', { class: 'filters' }, filters), list];
  };
  ctx.page.append(loaded(ctx, () => ctx.get('/api/repos'), render));
}

/** Rules and Engineering metrics: a repository select, kept in the address, above that repository's view. */
function pickRepoPage(ctx, title, route, view) {
  heading(ctx, title);
  const render = ({ repos }) => {
    if (!repos.length) return h('div', { class: 'card' }, noRepos());
    const id = ctx.args[0] ?? (repos.length === 1 ? repos[0].id : '');
    const known = repos.find((r) => r.id === id);
    const change = ({ target }) => {
      if (mayLeave()) location.hash = `#/${route}/${target.value}`;
      else target.value = known ? id : '';
    };
    return [
      h('div', { class: 'filters' }, labelledSelect('Repository', [...(known ? [] : [['', 'Choose a repository']]), ...repoOptions(repos)], id, { change })),
      known ? view(ctx, known) : h('div', { class: 'card' }, empty('Choose a repository above.')),
    ];
  };
  ctx.page.append(loaded(ctx, () => ctx.get('/api/repos'), render));
}

// Rules

let hasUnsaved = () => false;

/** Ask before unsaved edits are lost. */
function mayLeave() {
  if (hasUnsaved() && !confirm('Your edits are not saved. Leave and lose them?')) return false;
  hasUnsaved = () => false;
  return true;
}

function guidanceView(ctx, repo) {
  return repo.source === 'github' ? guidanceText(ctx, repo.id) : guidanceEditor(ctx, repo.id);
}

/** The two files of a GitHub repository, to read only. */
function guidanceText(ctx, repoId) {
  const render = ({ note, ...guidance }) => {
    const file = (kind, label) => {
      const { text, exists, error, notUtf8 } = guidance[kind];
      const problem = notUtf8 ? 'This file exists, but it is not UTF-8 text, so it cannot be shown.' : error && `Reviews do not apply this file: ${error}`;
      const area = h('textarea', { rows: '14', readonly: true, spellcheck: 'false' });
      area.value = visible(text ?? '');
      return h('div', null, h('label', { class: 'field wide' }, h('span', null, label), area), problem ? h('p', { class: 'error-text' }, problem) : !exists && !note && h('p', { class: 'muted' }, 'The repository does not have this file.'));
    };
    return h(
      'div',
      { class: 'card pad' },
      h('p', null, 'These files are edited in the repository, not here: .opencant/rules.md and .opencant/learnings.md on the default branch. A review uses them as they are in the base it compares with.'),
      note && h('p', { class: 'muted' }, note),
      h('div', { class: 'columns' }, file('rules', 'Rules'), file('learnings', 'Learnings')),
    );
  };
  return loaded(ctx, () => ctx.get(`/api/repos/${repoId}/guidance`), render);
}

/** The line that says how saving went. */
function statusLine() {
  const status = h('span', { role: 'status' });
  const say = (text, className = 'muted') => {
    status.className = className;
    status.textContent = visible(text);
  };
  return { status, say };
}

function guidanceEditor(ctx, repoId) {
  const path = `/api/repos/${repoId}/guidance`;
  const box = h('div');
  const render = (guidance) => {
    const editor = (kind, label, hint) => {
      const { text, error, notUtf8 } = guidance[kind];
      // Its text is not shown here, so saving would replace all of it.
      const locked = notUtf8 ? 'This file exists, but it is not UTF-8 text, so it cannot be edited here.' : error && `Reviews do not apply this file, and it cannot be edited here: ${error}`;
      const area = h('textarea', { rows: '14', spellcheck: 'false', disabled: Boolean(locked), 'aria-describedby': `${kind}-hint` });
      area.value = text ?? '';
      let saved = area.value;
      // A textarea has only \n. Keep the line endings of the file.
      const fileText = () => (text?.includes('\r\n') ? area.value.replaceAll('\n', '\r\n') : area.value);
      const counter = h('span', { hidden: Boolean(locked) });
      const count = () => {
        const bytes = new TextEncoder().encode(fileText()).length;
        const over = bytes > MAX_GUIDANCE_BYTES;
        counter.textContent = `${number(bytes)} of ${number(MAX_GUIDANCE_BYTES)} bytes${over ? ', too large' : ''}`;
        counter.className = over ? 'over' : '';
        area.setCustomValidity(over ? 'This is over 32 KB. Shorten it to save.' : '');
      };
      area.addEventListener('input', () => {
        count();
        say('');
      });
      count();
      return {
        kind,
        locked,
        // The text of the file when this page last saw it.
        disk: text,
        fileText,
        value: () => area.value,
        changed: () => !locked && area.value !== saved,
        markSaved: (value) => (saved = value),
        el: h(
          'div',
          null,
          h('label', { class: 'field wide' }, h('span', null, label), area),
          h('div', { class: 'size' }, h('span', { id: `${kind}-hint` }, hint), counter),
          locked && h('p', { class: 'error-text' }, locked),
        ),
      };
    };
    const editors = [
      editor('rules', 'Rules', 'What a review must apply. Stored in .opencant/rules.md.'),
      editor('learnings', 'Learnings', 'Facts that explain away false findings. Stored in .opencant/learnings.md.'),
    ];
    const { status, say } = statusLine();
    const conflict = h('div', { role: 'alert' });
    const showConflict = (stale, now) => {
      const reload = () => {
        if (!confirm('Load both files from disk and lose your edits on this page?')) return;
        hasUnsaved = () => false;
        load(ctx, box, () => ctx.get(path), render);
      };
      const overwrite = () => {
        // The next save compares with the version the user was just told about.
        for (const e of stale) e.disk = now[e.kind].text;
        // Not the Save button: it is disabled while saving, which drops the focus.
        stale[0].el.querySelector('textarea').focus();
        form.requestSubmit();
      };
      // Its text cannot be shown, so nobody could tell what would be lost.
      const unreadable = stale.some((e) => now[e.kind].error || now[e.kind].notUtf8);
      const files = stale.map((e) => `${e.kind}.md`).join(' and ');
      conflict.replaceChildren(
        h(
          'div',
          { class: 'warning' },
          h('strong', null, `${files} changed on disk after this page loaded it. Nothing was saved.`),
          unreadable && ' It can no longer be edited here.',
          h('div', { class: 'actions' }, h('button', { type: 'button', click: reload }, 'Reload from disk'), !unreadable && h('button', { type: 'button', click: overwrite }, 'Overwrite')),
        ),
      );
    };
    const save = async (event) => {
      event.preventDefault();
      const changed = editors.filter((e) => e.changed());
      if (!changed.length) return say('There is nothing to save.');
      const sent = changed.map((e) => e.value());
      const body = Object.fromEntries(changed.map((e) => [e.kind, e.fileText()]));
      submit.disabled = true;
      conflict.replaceChildren();
      say('Saving…');
      try {
        // ponytail: a change between this check and the write is still overwritten. Closing that gap needs a version check in the server.
        const now = await ctx.get(path);
        // A file that cannot be used comes with no text, which can equal what was loaded.
        const stale = changed.filter((e) => now[e.kind].text !== e.disk || now[e.kind].error || now[e.kind].notUtf8);
        if (stale.length) {
          say('');
          return showConflict(stale, now);
        }
        const stored = await api(path, { method: 'PUT', body });
        changed.forEach((e, i) => {
          e.markSaved(sent[i]);
          e.disk = stored[e.kind].text;
        });
        say(editors.some((e) => e.changed()) ? 'Saved, without the edits made since.' : 'Saved.');
      } catch (err) {
        say(err.message, 'error-text');
      } finally {
        submit.disabled = false;
      }
    };
    const submit = h('button', { class: 'primary', type: 'submit' }, 'Save');
    hasUnsaved = () => editors.some((e) => e.changed());
    const form = h(
      'form',
      { class: 'card pad', submit: save },
      conflict,
      h('div', { class: 'columns' }, editors.map((e) => e.el)),
      editors.some((e) => !e.locked) && [h('p', { class: 'muted' }, 'Saving an empty text removes its file.'), h('div', { class: 'actions' }, submit, status)],
    );
    return form;
  };
  load(ctx, box, () => ctx.get(path), render);
  return box;
}

// Charts

/** Round steps for a value axis that covers `down` below zero and `up` above it, both as positive numbers. */
function axisTicks(up, down) {
  const rough = Math.max(up + down, 1) / 4;
  const power = 10 ** Math.floor(Math.log10(rough));
  const step = Math.max(1, [1, 2, 5, 10].map((m) => m * power).find((s) => s >= rough));
  const [top, bottom] = [Math.max(1, Math.ceil(up / step)), Math.ceil(down / step)];
  return Array.from({ length: top + bottom + 1 }, (_, i) => (i - bottom) * step);
}

/**
 * A bar chart. `points` is a list of {label, name}: a short text for the axis and the full one.
 * `series` is a list of {name, values, class?, below?}; one with `below` hangs under the zero line.
 */
function barChart(title, points, series) {
  // About 7 pixels for each character, and a gap.
  const labelWidth = 10 + 7 * Math.max(...points.map((point) => point.label.length));
  const [height, left, right, top, bottom] = [220, 52, labelWidth / 2, 10, 26];
  const most = (list) => Math.max(0, ...list.flatMap((s) => s.values));
  const ticks = axisTicks(most(series.filter((s) => !s.below)), most(series.filter((s) => s.below)));
  const [low, high] = [ticks[0], ticks.at(-1)];
  const y = (value) => top + ((high - value) / (high - low)) * (height - top - bottom);
  const plot = svg('svg', { 'aria-hidden': 'true' });
  // Drawn in real pixels, again for each new width, so that the text keeps its size.
  const draw = (width) => {
    const band = (width - left - right) / points.length;
    // Counted from the end, so the newest always has a label.
    const every = Math.ceil(labelWidth / band);
    const axis = ticks.map((tick) => [
      svg('line', { x1: left, x2: width - right, y1: y(tick), y2: y(tick), class: tick === 0 && 'zero' }),
      svg('text', { x: left - 8, y: y(tick) + 4, 'text-anchor': 'end' }, new Intl.NumberFormat(undefined, { notation: 'compact' }).format(tick)),
    ]);
    const bars = points.map((point, i) => {
      const x = left + i * band;
      const size = (value) => (value ? Math.max(1.5, y(0) - y(value)) : 0);
      return svg(
        'g',
        null,
        svg('title', null, `${point.name}: ${series.map((s) => `${number(s.values[i])} ${s.name.toLowerCase()}`).join(', ')}`),
        svg('rect', { class: 'hit', x, y: top, width: band, height: height - top - bottom }),
        series.map((s) => svg('rect', { class: `bar ${s.class ?? ''}`, x: x + band * 0.15, y: s.below ? y(0) : y(0) - size(s.values[i]), width: band * 0.7, height: size(s.values[i]) })),
        (points.length - 1 - i) % every === 0 && svg('text', { x: x + band / 2, y: height - 8, 'text-anchor': 'middle' }, point.label),
      );
    });
    plot.replaceChildren(...nodes([axis, bars]));
  };
  const box = h('div', null, plot);
  // The width is 0 while the page is hidden.
  new ResizeObserver(([{ contentRect }]) => contentRect.width > left + right && draw(contentRect.width)).observe(box);
  const legend = series.length > 1 && h('div', { class: 'legend' }, series.map((s) => h('span', null, h('i', { class: s.class }), `${s.name} (${s.below ? 'below' : 'above'} the line)`)));
  const values = table(title, [{ label: 'Period', cell: (i) => points[i].name }, ...series.map((s) => ({ label: s.name, cell: (i) => s.values[i] }))], [...points.keys()]);
  return h(
    'figure',
    { class: 'card chart' },
    h('figcaption', null, title, legend),
    box,
    h('div', { class: 'visually-hidden' }, values),
  );
}

const PERIODS = [['4', '4 weeks'], ['12', '12 weeks'], ['26', '26 weeks'], ['52', '52 weeks'], ['104', '104 weeks']];
const utcDate = (iso, options) => new Date(iso).toLocaleDateString(undefined, { timeZone: 'UTC', ...options });

function metricsView(ctx, { id: repoId, source, downloaded }) {
  if (source === 'github' && !downloaded) return h('div', { class: 'card' }, empty('This repository has not been downloaded yet. Run a review or a secrets scan first.'));
  const box = h('div');
  const render = ({ weeks, tags, topFiles }) => {
    const points = weeks.map((w) => ({
      label: utcDate(w.start, { month: 'short', day: 'numeric' }),
      name: `${w.week}, from ${utcDate(w.start, { year: 'numeric', month: 'short', day: 'numeric' })}`,
    }));
    const months = tags.map((t) => ({ label: utcDate(t.month, { month: 'short' }), name: utcDate(t.month, { year: 'numeric', month: 'long' }) }));
    const perWeek = (key) => weeks.map((w) => w[key]);
    return [
      weeks.every((w) => !w.commits) && h('p', { class: 'warning' }, 'There are no commits in this period.'),
      h(
        'div',
        { class: 'charts' },
        barChart('Commits per week', points, [{ name: 'Commits', values: perWeek('commits') }]),
        barChart('Active contributors per week', points, [{ name: 'Contributors', values: perWeek('authors') }]),
        barChart('Lines added and removed per week', points, [
          { name: 'Added', values: perWeek('added') },
          { name: 'Removed', values: perWeek('removed'), class: 'removed', below: true },
        ]),
        barChart('Releases (tags) per month, last 12 months', months, [{ name: 'Tags', values: tags.map((t) => t.count) }]),
      ),
      h('h2', null, 'Most-changed files'),
      topFiles.length
        ? inCard(
            table(
              'Most-changed files',
              [
                { label: 'File', class: 'path mono', cell: (f) => bdi(f.path) },
                ...['commits', 'added', 'removed'].map((key) => ({ label: capital(key), class: 'number', cell: (f) => number(f[key]) })),
              ],
              topFiles,
            ),
          )
        : h('div', { class: 'card' }, empty('No file changed in this period.')),
      h('p', { class: 'muted' }, 'From the history of the current branch, without merge commits in the line counts. Weeks start on Monday, in UTC.'),
    ];
  };
  const refresh = () => load(ctx, box, () => ctx.get(`/api/repos/${repoId}/metrics?weeks=${period.lastChild.value}`), render);
  const period = labelledSelect('Period', PERIODS, '12', { change: refresh });
  refresh();
  return [h('div', { class: 'filters' }, period), box];
}

const rulesPage = (ctx) => pickRepoPage(ctx, 'Rules', 'rules', guidanceView);
const metricsPage = (ctx) => pickRepoPage(ctx, 'Engineering metrics', 'metrics', metricsView);

// Reports and settings

function reportsPage(ctx) {
  heading(ctx, 'Reports');
  const render = ({ repos }) => {
    if (!repos.length) return h('div', { class: 'card' }, noRepos());
    const repo = select([['all', 'All repositories'], ...repoOptions(repos)], 'all');
    const format = select([['html', 'HTML'], ['md', 'Markdown']], 'html');
    const download = async () => {
      const res = await api(`/api/report?${new URLSearchParams({ repo: repo.value, format: format.value })}`, { raw: true });
      const name = res.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1] ?? `opencant-report.${format.value}`;
      const url = URL.createObjectURL(await res.blob());
      h('a', { href: url, download: name }).click();
      // The browser may still be reading it right after the click.
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
      announce(`${name} was downloaded.`);
    };
    return h('div', { class: 'card pad' },
      field('Repository', repo), field('Format', format),
      h('button', { class: 'primary', type: 'button', click: action(download) }, 'Download findings'));
  };
  ctx.page.append(loaded(ctx, () => ctx.get('/api/repos'), render));
}

function settingsPage(ctx) {
  heading(ctx, 'Settings');
  const signOut = async () => {
    setGithub(await api('/api/github', { method: 'DELETE' }));
    sessionStorage.removeItem(LOCAL_ONLY);
    announce('Signed out of GitHub.');
    showSignIn();
  };
  const signIn = () => {
    sessionStorage.removeItem(LOCAL_ONLY);
    showSignIn();
  };
  const connection = ({ status, login, access, source }) =>
    status === 'signedIn'
      ? [
          factList([['Login', bdi(login)], ['Access', ACCESS_NAMES[access] ?? 'Not reported by GitHub'], ['Signed in with', SOURCE_NAMES[source]]]),
          h('div', { class: 'actions' }, h('button', { type: 'button', click: action(signOut) }, 'Sign out')),
        ]
      : [h('p', null, 'Not signed in. The dashboard shows local folders and the GitHub repositories you have opened.'), h('button', { type: 'button', click: signIn }, 'Sign in')];
  const render = ([{ version, dataDir, defaults, hasApiKey }, now]) => {
    setGithub(now);
    const facts = [
      ['Version', version],
      ['Data directory', h('span', { class: 'mono' }, dataDir)],
      ['Default model', defaults.model],
      ['Default effort', capital(defaults.effort)],
      ['ANTHROPIC_API_KEY', hasApiKey ? 'Found in the environment' : 'Not set in the environment'],
    ];
    return h(
      'div',
      { class: 'card pad' },
      factList(facts),
      h('h2', null, 'GitHub'),
      connection(now),
      h('h2', null, 'Signing in to the Claude API'),
      h('p', null, 'A review needs either an API key in the environment or a sign-in with ', h('code', null, 'ant auth login'), '. This page can only see the key. Secrets scans work offline and need neither.'),
    );
  };
  ctx.page.append(loaded(ctx, () => Promise.all([ctx.get('/api/state'), ctx.get('/api/github')]), render));
}

// Signing in to GitHub

const ACCESS_NAMES = { public: 'Public repositories only', private: 'Public and private repositories' };
const SOURCE_NAMES = { redirect: 'The sign-in page of GitHub', device: 'A code entered on GitHub', gh: 'The gh command-line login', env: 'The token from the environment' };

// By the error code in the address that the server sends the browser back to.
const RETURN_ERRORS = new Map(
  Object.entries({
    denied: 'The sign-in was denied on GitHub.',
    state: 'This sign-in was already used or replaced by a newer one. Sign in again.',
    expired: 'The sign-in took longer than 10 minutes. Sign in again.',
    secret: 'GitHub refused the client secret. Check OPENCANT_GITHUB_CLIENT_SECRET, or sign in with a code instead.',
    unreachable: 'GitHub could not be reached to finish the sign-in. Try again.',
  }),
);

/** The last answer of GET /api/github; null before the first. */
let github = null;
/** The view the sign-in page shows now. A view stops what it is doing when this is no longer its own. */
let signInTurn = null;
let chosenAccess = 'public';

/** True for an address on the GitHub that the server uses. */
const isOnGithub = (url) => typeof url === 'string' && url.startsWith(`${github.webUrl ?? 'https://github.com'}/`);

function setGithub(now) {
  github = now;
  $('account').hidden = now.status !== 'signedIn';
  $('account').replaceChildren(...nodes(['GitHub: ', bdi(now.login ?? '')]));
}

function leaveSignIn() {
  signInTurn = null;
  $('signin').hidden = true;
}

/** Take the error of a redirect login out of the address. Returns its message, if there is one. */
function takeReturnError() {
  const [path, query] = location.hash.split('?');
  if (path !== '#/signin') return undefined;
  history.replaceState(null, '', '#/overview');
  const code = new URLSearchParams(query).get('error');
  return code === null ? undefined : (RETURN_ERRORS.get(code) ?? 'The sign-in with GitHub failed. Try again.');
}

/** Show the sign-in page in place of the app, or show its next view. `message` says what went wrong. */
function showSignIn(message) {
  closeDialogs();
  $('shell').hidden = true;
  $('signin').hidden = false;
  const turn = (signInTurn = Symbol('turn'));
  /** A handler that shows the error of `run` on this page. */
  const attempt = (run) => async (event) => {
    event.preventDefault();
    const buttons = [...$('signin').querySelectorAll('button:enabled')];
    buttons.forEach((button) => (button.disabled = true));
    try {
      await run();
      // Only matters when this page stays, as when the browser did not go to GitHub.
      buttons.forEach((button) => (button.disabled = false));
    } catch (err) {
      if (signInTurn === turn) showSignIn(err.message);
    }
  };
  const view = github.status === 'pending' ? pendingView : chooseView;
  const [title, ...content] = view(attempt, turn);
  const h1 = h('h1', { tabindex: '-1' }, title);
  $('signin-card').replaceChildren(...nodes([h1, message && h('p', { class: 'warning' }, message), content]));
  document.title = `${title} - OpenCAnt`;
  h1.focus();
  if (message) announce(message);
}

function chooseView(attempt) {
  const choice = (value, label, hint) => [
    h('label', { class: 'check' }, h('input', { type: 'radio', name: 'access', value, checked: value === chosenAccess, 'aria-describedby': hint && `${value}-hint`, change: () => (chosenAccess = value) }), label),
    hint && h('small', { id: `${value}-hint`, class: 'muted' }, hint),
  ];
  const signInByRedirect = async () => {
    const { authorizeUrl } = await api('/api/github/redirect', { method: 'POST', body: { access: chosenAccess } });
    if (!isOnGithub(authorizeUrl)) throw new Error('The server gave an address that is not on GitHub.');
    // In this tab, because its session holds the token of the dashboard.
    location.assign(authorizeUrl);
  };
  const signInWithCode = async () => {
    await api('/api/github/device', { method: 'POST', body: { access: chosenAccess } });
    setGithub(await api('/api/github'));
    if (github.status === 'signedIn') signedIn();
    else showSignIn(github.failure);
  };
  const signInWith = (source) => async () => {
    setGithub(await api(`/api/github/${source}`, { method: 'POST' }));
    signedIn();
  };
  const localOnly = () => {
    sessionStorage.setItem(LOCAL_ONLY, 'yes');
    enter();
  };
  const unavailable = github.clientIdConfigured === false;
  const byRedirect = github.redirectLoginAvailable;
  return [
    'Sign in with GitHub',
    h('p', null, 'Signing in lists your GitHub repositories in this dashboard, which runs on your computer.'),
    h(
      'form',
      { submit: attempt(byRedirect ? signInByRedirect : signInWithCode) },
      h(
        'fieldset',
        null,
        h('legend', null, 'Repositories to include'),
        choice('public', 'Public repositories only'),
        choice('private', 'Include private repositories', 'GitHub words this permission as full access to your private repositories. OpenCAnt only reads.'),
      ),
      unavailable && h('p', { class: 'muted' }, 'OPENCANT_GITHUB_CLIENT_ID is empty, so signing in on GitHub is not available.'),
      h(
        'div',
        { class: 'actions' },
        h('button', { class: 'primary', type: 'submit', disabled: unavailable }, 'Sign in with GitHub'),
        byRedirect && h('button', { type: 'button', disabled: unavailable, click: attempt(signInWithCode) }, 'Sign in with a code instead'),
        github.ghAvailable && h('button', { type: 'button', click: attempt(signInWith('gh')) }, 'Continue with the gh command-line login'),
        github.envTokenAvailable && h('button', { type: 'button', click: attempt(signInWith('env')) }, 'Use the GitHub token from the environment'),
      ),
    ),
    h('button', { class: 'link', type: 'button', click: localOnly }, 'Continue with local folders only'),
  ];
}

function pendingView(attempt, turn) {
  const { userCode, verificationUri, expiresAt } = github;
  const left = h('p', { class: 'muted' });
  const showLeft = () => {
    const minutes = Math.ceil((new Date(expiresAt) - Date.now()) / 60_000);
    left.textContent = `Waiting for GitHub. The code expires in ${minutes > 1 ? plural(minutes, 'minute') : 'less than a minute'}.`;
  };
  const status = h('p', { class: 'muted' });
  const say = (text) => {
    if (status.textContent === text) return;
    status.textContent = text;
    announce(text);
  };
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(userCode);
      say('The code was copied.');
    } catch {
      say('The browser did not allow copying. Select the code and copy it.');
    }
  };
  const cancel = async () => {
    setGithub(await api('/api/github', { method: 'DELETE' }));
    showSignIn();
    announce('The sign-in was cancelled.');
  };
  const watch = async () => {
    let trouble = false;
    for (;;) {
      await sleep(2000);
      if (signInTurn !== turn) return;
      let now;
      try {
        now = await api('/api/github');
      } catch (err) {
        if (signInTurn === turn) say(err.message);
        trouble = true;
        continue;
      }
      if (signInTurn !== turn) return;
      if (trouble) status.textContent = '';
      trouble = false;
      showLeft();
      if (now.status === 'pending' && now.userCode === userCode) continue;
      setGithub(now);
      if (now.status === 'signedIn') return signedIn();
      // Another tab can have cancelled this sign-in or started a new one.
      return showSignIn(now.status === 'signedOut' ? (now.failure ?? 'The sign-in was cancelled.') : undefined);
    }
  };
  showLeft();
  watch();
  const { host, pathname } = new URL(verificationUri);
  return [
    'Enter this code on GitHub',
    h('p', { class: 'user-code' }, userCode),
    h(
      'div',
      { class: 'actions' },
      h('button', { type: 'button', click: copy }, 'Copy'),
      h('a', { class: 'button', href: verificationUri, target: '_blank', rel: 'noopener noreferrer' }, `Open ${host}${pathname}`),
      h('button', { type: 'button', click: attempt(cancel) }, 'Cancel'),
    ),
    left,
    status,
  ];
}

/** Go on to the repositories after a sign-in. */
function signedIn() {
  sessionStorage.removeItem(LOCAL_ONLY);
  history.replaceState(null, '', '#/repos');
  enter();
  announce('Signed in to GitHub as ', bdi(github.login), '.');
}

// Routing

// [path after "#/", page]. The groups become ctx.args.
const ROUTES = [
  [/^overview$/, overviewPage],
  [/^hotlist$/, hotlistPage],
  [/^repos$/, reposPage],
  [/^repos\/([0-9a-f]+)(?:\/(review-settings|analysis|findings|pulls|changes|history|metrics|rules|scans|review|settings))?$/, repoPage],
  [/^reviews(?:\/(runs))?$/, reviewsPage],
  [/^secrets$/, secretsPage],
  [/^rules(?:\/([0-9a-f]+))?$/, rulesPage],
  [/^reports$/, reportsPage],
  [/^metrics(?:\/([0-9a-f]+))?$/, metricsPage],
  [/^history$/, historyPage],
  [/^runs\/([0-9a-f]+)\/([0-9TZa-f-]+)$/, runPage],
  [/^settings$/, settingsPage],
];

let shown = null;
let leave = new AbortController();

/** Move a token from the address to the session. True when there was one. */
function takeToken() {
  const token = location.hash.match(/^#token=([\w-]+)$/)?.[1];
  if (!token) return false;
  sessionStorage.setItem(TOKEN, token);
  history.replaceState(null, '', shown ?? '#/overview');
  return true;
}

/** Ask for the printed address. The page stays as it is behind this, so that unsaved edits survive. */
function lock() {
  sessionStorage.removeItem(TOKEN);
  closeDialogs();
  leaveSignIn();
  if (!$('locked').hidden) return;
  $('shell').hidden = true;
  $('locked').hidden = false;
  document.title = 'OpenCAnt';
  $('locked-title').focus();
  announce('Open the address that opencant ui printed in the terminal.');
}

function setMenu(open) {
  $('nav').classList.toggle('open', open);
  $('menu').setAttribute('aria-expanded', String(open));
}

/** Mark the menu link to `section` as the current one. */
function markNav(section) {
  for (const link of document.querySelectorAll('#nav a')) {
    if (link.hash === `#/${section}`) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
}

async function route() {
  const fresh = takeToken();
  if (!sessionStorage.getItem(TOKEN)) return lock();
  $('locked').hidden = true;
  // A new token means a new server, which is not signed in.
  if (fresh || !github) {
    try {
      setGithub(await api('/api/github'));
    } catch (err) {
      if (err.status === 401) return;
      setGithub({ status: 'signedOut' });
      return showSignIn(err.message);
    }
  }
  enter(fresh);
}

/** Show the page of the address, or the sign-in page before it. `fresh` renders the page again even if it is the one shown. */
function enter(fresh) {
  const arrived = !$('signin').hidden;
  if (github.status !== 'signedIn' && !sessionStorage.getItem(LOCAL_ONLY)) {
    const error = takeReturnError();
    if (fresh || !arrived || error) showSignIn(error ?? github.failure);
    return;
  }
  leaveSignIn();
  $('shell').hidden = false;
  if (!fresh && !arrived && location.hash === shown) return;
  if (!mayLeave()) {
    // ponytail: this puts the kept page after the refused one in the browser history, so Back then asks again.
    history.pushState(null, '', shown);
    return;
  }
  let [path, query] = location.hash.slice(2).split('?');
  let found = ROUTES.find(([pattern]) => pattern.test(path));
  if (!found) {
    history.replaceState(null, '', '#/overview');
    path = 'overview';
    found = ROUTES[0];
  }
  const first = shown === null;
  shown = location.hash;

  leave.abort();
  leave = new AbortController();
  const { signal } = leave;
  $('banners').replaceChildren();
  $('page').replaceChildren();
  setMenu(false);
  // A run page marks its own, once it knows the kind.
  markNav(path.split('/')[0]);
  found[1]({ signal, page: $('page'), args: path.match(found[0]).slice(1), query: new URLSearchParams(query), get: (url) => api(url, { signal }) });
  // The focused element is gone; go on from the heading.
  if (!first || arrived) $('page').querySelector('h1').focus();
}

const menuOpen = () => $('nav').classList.contains('open');
$('menu').addEventListener('click', () => setMenu(!menuOpen()));
$('nav').addEventListener('click', ({ target }) => {
  // Any other link changes the route, which closes the menu.
  if (!menuOpen() || target.closest('a')?.hash !== location.hash) return;
  setMenu(false);
  $('page').querySelector('h1').focus();
});
addEventListener('keydown', ({ key }) => {
  if (key !== 'Escape' || !menuOpen()) return;
  setMenu(false);
  $('menu').focus();
});
addEventListener('hashchange', route);
addEventListener('beforeunload', (event) => {
  if (hasUnsaved()) event.preventDefault();
});
route();
