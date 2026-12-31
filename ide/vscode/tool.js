const childProcess = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { isInside } = require('./problems');

const MAX_OUTPUT_BYTES = 20 * 1024 * 1024;
const windows = process.platform === 'win32';

// --full: every tracked file as it is on disk, not only changes.
const secretsArgs = (sarifFile) => ['--secrets-only', '--full', '--json', '--sarif', sarifFile];
const reviewArgs = (sarifFile) => ['--json', '--sarif', sarifFile];

// -I: Python takes no code from the working directory, from PYTHONPATH or from the packages of the user.
const SCANNERS = ['-I', '-m', 'opencant.scanners'];
const scannerListArgs = () => [...SCANNERS, '--help'];
const scannerArgs = (names, folder) => [...SCANNERS, '--json', '--offline', '--only', names.join(','), folder];

/** The scanners that the tool's help lists, and those it runs by default. Null when the help does not say. */
function parseScannerNames(help) {
  const list = '((?:[a-z0-9_-]+, )*[a-z0-9_-]+)';
  const match = help.replace(/\s+/g, ' ').match(new RegExp(`run only these scanners: ${list}\\. Without it: ${list}`));
  if (!match) return null;
  // sbom lists packages and never has findings.
  const [all, defaults] = [match[1], match[2]].map((names) => names.split(', ').filter((name) => name !== 'sbom'));
  return { all, defaults };
}

function isProgram(file) {
  try {
    // Not stat on Windows: it can fail for the aliases that the Microsoft Store installs.
    if (windows) return !fs.lstatSync(file).isDirectory();
    fs.accessSync(file, fs.constants.X_OK);
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
}

function realPath(file) {
  try {
    return fs.realpathSync.native(file);
  } catch {
    return file;
  }
}

const failure = (kind, detail) => Object.assign(new Error(detail), { kind });

// On Windows `\bin` is absolute too, but depends on the current drive.
const isFullPath = (file) => path.isAbsolute(file) && (!windows || path.parse(file).root.length >= 3);

const pathEntries = (searchPath) => searchPath.split(path.delimiter).map((entry) => entry.replace(/"/g, '')).filter(isFullPath);

/** Whether `file` is in one of `folders`, as it is written or with links resolved. */
function isIn(folders, file) {
  // The directory by itself too: the aliases that the Microsoft Store installs cannot be resolved.
  const files = [file, realPath(file), path.join(realPath(path.dirname(file)), path.basename(file))];
  return folders.flatMap((folder) => [folder, realPath(folder)]).some((folder) => files.some((one) => isInside(folder, one)));
}

/**
 * The absolute path of a program given as an absolute path or as a name to find on PATH.
 * Started by its bare name, it could come from the working directory: Windows looks there first.
 * Nothing in the folders `untrusted` is taken. Throws an error whose `kind` is missing, untrusted or name.
 */
function findProgram(name, untrusted, searchPath = process.env.PATH || '', pathExt = process.env.PATHEXT || '.COM;.EXE') {
  const refused = () => failure('untrusted', `Not run, because it is in an open folder or its repository: ${name}`);
  // Windows runs .cmd and .bat files through a shell.
  const extensions = !windows || /\.(exe|com)$/i.test(name) ? [''] : pathExt.toLowerCase().split(';').filter((extension) => ['.exe', '.com'].includes(extension));
  if (isFullPath(name) && extensions[0] === '') {
    if (!isProgram(name)) throw failure('missing', `Not found: ${name}`);
    if (isIn(untrusted, name)) throw refused();
    return name;
  }
  if (path.isAbsolute(name) || /[\\/]/.test(name)) throw failure('name', `Neither a name nor the absolute path of a program: ${name}`);
  let passedOver = false;
  for (const directory of pathEntries(searchPath)) {
    const found = extensions.map((extension) => path.join(directory, name + extension)).find(isProgram);
    if (!found) continue;
    if (isIn(untrusted, directory)) {
      passedOver = true;
      continue;
    }
    if (isIn(untrusted, found)) throw refused();
    return found;
  }
  throw passedOver ? refused() : failure('missing', `Not found on PATH: ${name}`);
}

/**
 * The environment for the tool: without what makes Python or pip load code from elsewhere, such as a PYTHONPATH with
 * the working directory in it, without what gives git another repository, configuration or program, and without the directories of PATH that findProgram does not take either.
 */
function childEnvironment(untrusted, source = process.env) {
  const environment = {};
  for (const [name, value] of Object.entries(source)) {
    const known = windows ? name.toUpperCase() : name;
    // VIRTUAL_ENV: the Windows launcher `py` runs the Python in it.
    if (/^(PYTHON|PIP_|GIT_|VIRTUAL_ENV$)/.test(known)) continue;
    environment[name] = known === 'PATH' ? pathEntries(value).filter((directory) => !isIn(untrusted, directory)).join(path.delimiter) : value;
  }
  return { ...environment, PYTHONSAFEPATH: '1', PYTHONNOUSERSITE: '1', NO_COLOR: '1' };
}

/** End a program that runTool started, and the programs it started. */
async function endTree(child) {
  if (!child.pid) return;
  if (!windows) {
    // It has a process group of its own.
    // ponytail: git, which the tool starts in another group, is not reached. That needs the tool to end it.
    try {
      process.kill(-child.pid, 'SIGKILL');
    } catch {}
    return;
  }
  // Once it has ended, Windows can give its id to another program.
  if (child.exitCode !== null) return;
  // While the program itself still runs: taskkill finds the others through it.
  const taskkill = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe');
  await new Promise((resolve) => childProcess.execFile(taskkill, ['/T', '/F', '/PID', String(child.pid)], { windowsHide: true, timeout: 10_000 }, resolve));
  child.kill('SIGKILL');
}

/**
 * Run a program without a shell: {code, stdout, stderr}.
 * Rejects with an error whose `kind` is cancelled, timeout, size, missing or failed.
 */
function runTool(program, args, { cwd, timeoutMs, untrusted, signal, onStderr = () => {}, maxBytes = MAX_OUTPUT_BYTES }) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(failure('cancelled', 'Cancelled before the program was started'));
    const child = childProcess.spawn(program, args, {
      cwd,
      env: childEnvironment(untrusted),
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
      shell: false,
      detached: !windows,
    });
    let stopped = false;
    const settle = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', cancel);
    };
    const stop = async (kind) => {
      if (stopped) return;
      stopped = true;
      settle();
      await endTree(child);
      child.stdout.destroy();
      child.stderr.destroy();
      reject(failure(kind, `The program did not run to its end (${kind})`));
    };
    const cancel = () => stop('cancelled');
    const timer = setTimeout(stop, timeoutMs, 'timeout');
    signal?.addEventListener('abort', cancel);

    const read = (stream, onText) => {
      let text = '';
      let bytes = 0;
      stream.setEncoding('utf8').on('data', (chunk) => {
        if (stopped) return;
        bytes += Buffer.byteLength(chunk);
        if (bytes > maxBytes) return void stop('size');
        text += chunk;
        onText(chunk);
      });
      return () => text;
    };
    const stdout = read(child.stdout, () => {});
    const stderr = read(child.stderr, onStderr);
    child.on('error', (err) => {
      if (stopped) return;
      settle();
      reject(failure(err.code === 'ENOENT' ? 'missing' : 'failed', `The program could not be started (${err.code})`));
    });
    child.on('close', (code, killedBy) => {
      if (stopped) return;
      settle();
      if (code === null) reject(failure('failed', `The program did not run to its end (${killedBy})`));
      else resolve({ code, stdout: stdout(), stderr: stderr() });
    });
  });
}

/** The text of a file the tool wrote, or null when it wrote none. */
function readOutput(file, maxBytes = MAX_OUTPUT_BYTES) {
  if (!fs.existsSync(file)) return null;
  if (fs.statSync(file).size > maxBytes) throw failure('size', 'The SARIF file is too large');
  return fs.readFileSync(file, 'utf8');
}

/** Whether the stderr of a failed run says that the tool is not there, or lacks an option used here. */
const isMissing = (stderr) => /No module named '?opencant|Unknown option|unrecognized arguments|Python was not found/.test(stderr);

module.exports = { secretsArgs, reviewArgs, scannerListArgs, scannerArgs, parseScannerNames, findProgram, childEnvironment, realPath, runTool, readOutput, isMissing };
