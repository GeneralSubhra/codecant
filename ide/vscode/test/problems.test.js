const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { clean, fileInFolder, isInside, parseReport, parseSarif, repositoryOf } = require('../problems');

// Written by the tool itself, from a small repository.
const fixture = (name) => fs.readFileSync(path.join(__dirname, 'fixtures', name), 'utf8');
const finding = (more) => ({ file: 'a.py', line: 1, severity: 'major', category: 'bug', title: 'T', body: 'B', ...more });
const reportOf = (...findings) => parseReport(JSON.stringify({ findings, skipped: [], errors: [] }));
const sarifOf = (uri, more = {}) =>
  parseSarif(
    JSON.stringify({
      version: '2.1.0',
      runs: [{ results: [{ ruleId: 'r', level: 'error', message: { text: 'm' }, locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } }], ...more }] }],
    })
  );

test('reads the JSON of the scanners', () => {
  const { problems, errors } = parseReport(fixture('scanners.json'));
  assert.deepEqual(errors, []);
  assert.deepEqual(
    problems.map((p) => [p.parts.join('/'), p.line, p.severity, p.code]),
    [
      ['app/naïve dir/run it.py', 5, 'error', 'OC-PY-004'],
      ['ops/Dockerfile', 1, 'information', 'OC-IAC-DOCKER-002'],
      ['ops/Dockerfile', 2, 'information', 'OC-IAC-DOCKER-001'],
      ['ops/Dockerfile', 3, 'information', 'OC-IAC-DOCKER-004'],
      ['ops/deploy.py', 4, 'warning', problems[4].code],
    ]
  );
  assert.match(problems[0].message, /^Shell command built from a variable\n\nThis runs a command/);
  // The quoted line of code is not shown.
  assert.doesNotMatch(problems[0].message, /subprocess\.run/);
});

test('reads the SARIF of the tool, with the same places, severities and messages as the JSON', () => {
  const without = ({ problems }) => problems.map(({ code, ...rest }) => rest);
  assert.deepEqual(without(parseSarif(fixture('scanners.sarif'))), without(parseReport(fixture('scanners.json'))));
  const { problems } = parseSarif(fixture('secrets.sarif'));
  assert.deepEqual(problems.map((p) => [p.parts.join('/'), p.line, p.severity, p.code]), [['app/config.py', 2, 'error', 'opencant/security']]);
  assert.match(problems[0].message, /ghp_…\(40\)/);
});

test('maps severities, and keeps a finding with an unknown one', () => {
  const levels = (values) => values.map((severity) => reportOf(finding({ severity })).problems[0].severity);
  assert.deepEqual(levels(['critical', 'major', 'minor', 'constructor', undefined]), ['error', 'warning', 'information', 'warning', 'warning']);
  assert.deepEqual(['error', 'warning', 'note'].map((level) => sarifOf('a', { level }).problems[0].severity), ['error', 'warning', 'information']);
});

test('places nothing on paths that are not relative or that could leave the repository, but keeps the finding', () => {
  for (const file of ['../a', 'a/../../b', 'a/..', '/etc/passwd', '//server/share/a', 'C:/a', 'c:a', 'a\\..\\..\\b', '..\\a', 'a\0b', 'a\nb', './a', 'a//b', '', null, 5, {}]) {
    const { problems } = reportOf(finding({ file }));
    assert.deepEqual(problems.map(({ parts, message }) => [parts, message]), [[null, 'T\n\nB']], JSON.stringify(file));
  }
  for (const uri of ['%2e%2e/a', '..%2Fa', '%2Fetc/passwd', 'a%5C..%5Cb', 'C%3A/a', 'file:///etc/passwd', 'https://a.test/b', '%', undefined, 7]) {
    assert.deepEqual(sarifOf(uri).problems.map(({ parts, message }) => [parts, message]), [[null, 'm']], String(uri));
  }
  assert.deepEqual(sarifOf('a%20b/%C3%A9.py').problems[0].parts, ['a b', 'é.py']);
});

test('on Windows places nothing on a name that opens another file or a device', () => {
  const windows = process.platform === 'win32';
  for (const file of ['a.py ', 'a.py.', 'dir /a.py', 'nul', 'sub/CON.py', 'com1.txt', 'aux .py', 'a.py:stream']) {
    assert.deepEqual(reportOf(finding({ file })).problems[0].parts, windows ? null : file.split('/'), file);
  }
  for (const file of ['-rf', 'console.py', 'nullable.py', 'com10', '.env', ' a']) assert.deepEqual(reportOf(finding({ file })).problems[0].parts, [file], file);
});

test('makes a line number that the editor accepts', () => {
  const lines = [0, -3, 1.5, 'x', null, 1e300, 7].map((line) => reportOf(finding({ line })).problems[0].line);
  assert.deepEqual(lines, [1, 1, 1, 1, 1, 2 ** 31 - 1, 7]);
});

test('cleans and shortens text', () => {
  assert.equal(clean('a\x1b[31mb\u202ec\u2066d\r\n\te\x9b\u200f'), 'a[31mbcd\n e');
  const [{ message, code }] = reportOf(finding({ title: 'x'.repeat(5_000_000), rule: '\u202e'.repeat(3) + 'r'.repeat(1000) })).problems;
  assert.equal(message.length, 4001);
  assert.equal(code.length, 101);
  assert.doesNotMatch(code, /\u202e/);
});

test('refuses output that is not what the tool writes', () => {
  for (const name of ['scanners.json', 'secrets.json']) assert.throws(() => parseReport(fixture(name).slice(0, -20)));
  assert.throws(() => parseSarif(fixture('secrets.sarif').slice(0, 300)));
  for (const text of ['', 'null', '[]', '{}', '{"findings":{}}', 'Traceback']) assert.throws(() => parseReport(text), undefined, text);
  for (const text of ['', 'null', '{"version":"2.1.0"}', '{"version":"1.0.0","runs":[]}']) assert.throws(() => parseSarif(text), undefined, text);
  assert.deepEqual(reportOf(null, 3, 'x').problems.map(({ parts, path }) => [parts, path]), Array(3).fill([null, '(no path)']));
  assert.deepEqual(parseSarif('{"version":"2.1.0","runs":[null,{"results":[null]}]}').problems.map(({ parts }) => parts), [null]);
});

test('finds the repository of a folder, and keeps to the files in the folder', (t) => {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'opencant-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const app = path.join(root, 'app');
  fs.mkdirSync(path.join(root, '.git'));
  // Git passes over a .git folder that is not a repository.
  fs.mkdirSync(path.join(app, 'sub', '.git'), { recursive: true });
  fs.writeFileSync(path.join(root, '.git', 'HEAD'), 'ref: refs/heads/main\n');
  assert.equal(repositoryOf(path.join(app, 'sub')), root);

  const place = { folder: path.resolve(root, 'link'), real: app };
  assert.equal(fileInFolder(root, place, ['app', 'x', 'a.py']), path.join(place.folder, 'x', 'a.py'));
  assert.equal(fileInFolder(root, place, ['app', '..a.py']), path.join(place.folder, '..a.py'));
  for (const parts of [['other', 'a.py'], ['app2', 'a.py'], ['app']]) assert.equal(fileInFolder(root, place, parts), null, parts.join('/'));
  assert.ok(isInside(root, root));
  assert.ok(!isInside(app, root));
});
