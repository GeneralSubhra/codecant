const fs = require('node:fs');
const path = require('node:path');
const vscode = require('vscode');
const problems = require('./problems');
const tool = require('./tool');

const CONFIRMED = 'reviewConfirmedFor';
const LIST_TIMEOUT_MS = 60_000;

const MISSING =
  'OpenCAnt was not found, or is too old for this extension. To install it, make a virtual environment outside your repositories and run "python -m pip install ." with its Python in a clone of the OpenCAnt repository. ' +
  'Then set opencant.toolPath, and opencant.pythonPath for the built-in scanners, to the programs in it, in your user settings.';
const FAILURES = {
  missing: MISSING,
  untrusted: 'Nothing was run: the program for OpenCAnt is in an open folder or its repository, and nothing from there is run. Install OpenCAnt outside it, and set opencant.toolPath and opencant.pythonPath in your user settings.',
  name: 'Nothing was run: opencant.toolPath and opencant.pythonPath must be a name to find on PATH, or an absolute path. On Windows the program must be an .exe or .com file.',
  timeout: 'OpenCAnt was ended because it took longer than opencant.timeoutSeconds.',
  size: 'OpenCAnt was ended or its result refused, because the output is too large.',
  format: 'The output of OpenCAnt could not be read. The installed version may not fit this extension.',
  failed: 'OpenCAnt could not finish. The OpenCAnt output channel shows why.',
};

function activate(context) {
  const output = vscode.window.createOutputChannel('OpenCAnt');
  const status = vscode.window.createStatusBarItem('opencant.counts', vscode.StatusBarAlignment.Left);
  status.name = 'OpenCAnt';
  status.command = 'workbench.actions.view.problems';
  // One for each kind of run, so that a run replaces only the problems of its own kind.
  const collections = Object.fromEntries(['secrets', 'scanners', 'review'].map((kind) => [kind, vscode.languages.createDiagnosticCollection(`opencant-${kind}`)]));
  let running = null;

  const log = (text) => output.appendLine(problems.clean(text));

  // No text of the tool goes into a notification: the editor turns links in it into something to click, commands included.
  async function show(method, message) {
    if ((await vscode.window[method](message, 'Show output')) === 'Show output') output.show(true);
  }

  function setting(name, type, fallback) {
    const value = vscode.workspace.getConfiguration('opencant').get(name);
    return typeof value === type && value !== '' ? value : fallback;
  }

  /** A setting that names a program: from the user settings only, whatever the editor makes of a value in a workspace. */
  function programSetting(name, fallback) {
    const value = vscode.workspace.getConfiguration('opencant').inspect(name)?.globalValue;
    return typeof value === 'string' && value !== '' ? value : fallback;
  }

  const openFolders = () => (vscode.workspace.workspaceFolders ?? []).filter(({ uri }) => uri.scheme === 'file').map(({ uri }) => uri.fsPath);

  /** Where no program may come from: every open folder, and the repositories they are in. */
  const untrustedFolders = () => openFolders().flatMap((folder) => [folder, problems.repositoryOf(tool.realPath(folder)) ?? folder]);

  /** One entry for each git repository, with the workspace folders in it: the tool always looks at a whole repository. */
  function repositories() {
    const found = new Map();
    for (const folder of openFolders()) {
      const place = { folder, real: tool.realPath(folder) };
      const root = problems.repositoryOf(place.real);
      if (root) found.set(root, [...(found.get(root) ?? []), place]);
      else log(`Not in a git repository, passed over: ${folder}`);
    }
    return found;
  }

  /** The extension's own folder, which is in no repository. */
  function storage() {
    fs.mkdirSync(context.globalStorageUri.fsPath, { recursive: true });
    return context.globalStorageUri.fsPath;
  }

  async function run(name, fallback, args, cwd, timeoutMs) {
    const untrusted = untrustedFolders();
    const program = tool.findProgram(programSetting(name, fallback), untrusted);
    log(`> ${[program, ...args].map((part) => JSON.stringify(part)).join(' ')}`);
    const result = await tool.runTool(program, args, {
      cwd,
      timeoutMs,
      untrusted,
      signal: running.signal,
      onStderr: (chunk) => output.append(problems.clean(chunk)),
    });
    log(`exit code ${result.code}`);
    return result;
  }

  const runTool = (...rest) => run('toolPath', 'opencant', ...rest);
  // Not in the repository: `python` can be a shim, of pyenv for example, that a file in the working directory tells which Python to run.
  const runPython = (args, timeoutMs) => run('pythonPath', 'python', args, storage(), timeoutMs);

  function failed(result) {
    throw Object.assign(new Error('failed'), { kind: tool.isMissing(result.stderr) ? 'missing' : 'failed' });
  }

  function parsed(parse, text) {
    try {
      return parse(text);
    } catch (err) {
      // The message of a SyntaxError quotes the text, which can hold a secret.
      throw Object.assign(new Error(err instanceof SyntaxError ? 'The output is not valid JSON' : err.message), { kind: 'format' });
    }
  }

  /** A run of `opencant`. The problems come from its SARIF file, which it leaves out when part of a review failed. */
  async function runWithSarif(argsFor, cwd, timeoutMs) {
    const directory = fs.mkdtempSync(path.join(storage(), 'run-'));
    try {
      const file = path.join(directory, 'result.sarif');
      const result = await runTool(argsFor(file), cwd, timeoutMs);
      if (!result.stdout.trim()) failed(result);
      const report = parsed(problems.parseReport, result.stdout);
      const sarif = tool.readOutput(file);
      return sarif === null ? report : { ...report, ...parsed(problems.parseSarif, sarif) };
    } finally {
      fs.rmSync(directory, { recursive: true, force: true, maxRetries: 5 });
    }
  }

  async function runScanners(names, folder, timeoutMs) {
    const result = await runPython(tool.scannerArgs(names, folder), timeoutMs);
    if (result.code !== 0) failed(result);
    return parsed(problems.parseReport, result.stdout);
  }

  function toDiagnostic({ line, severity, code, message }) {
    const levels = { error: vscode.DiagnosticSeverity.Error, warning: vscode.DiagnosticSeverity.Warning, information: vscode.DiagnosticSeverity.Information };
    // The tool names a line only. The editor cuts the range at the end of it.
    const diagnostic = new vscode.Diagnostic(new vscode.Range(line - 1, 0, line - 1, 10_000), message, levels[severity]);
    diagnostic.source = 'OpenCAnt';
    diagnostic.code = code;
    return diagnostic;
  }

  function report(err) {
    if (err.kind === 'cancelled') return log('Cancelled.');
    log(`Failed: ${err.message}`);
    show('showErrorMessage', FAILURES[err.kind] ?? FAILURES.failed);
  }

  /** Run `invoke` in every repository of the workspace and show what it finds as the problems of this kind. */
  async function scan(kind, title, found, invoke) {
    const timeoutMs = Math.min(Math.max(setting('timeoutSeconds', 'number', 1800), 1), 86_400) * 1000;
    const byFile = new Map();
    const counts = { error: 0, warning: 0, information: 0 };
    let done = 0;
    let incomplete = false;
    let failure = null;
    await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title, cancellable: true }, async (_progress, token) => {
      const { signal } = running;
      token.onCancellationRequested(() => running?.abort());
      for (const [repository, places] of found) {
        try {
          const result = await invoke(places[0].folder, timeoutMs);
          let unplaced = 0;
          for (const problem of result.problems) {
            let file = places.map((place) => problems.fileInFolder(repository, place, problem.parts)).find(Boolean);
            if (!file) {
              // On the folder instead: a repository must not be able to hide a finding with an odd file name.
              unplaced++;
              file = places[0].folder;
              problem.message = `Not on a file in the open folder: ${problem.path}, line ${problem.line}\n\n${problem.message}`;
            }
            if (!byFile.has(file)) byFile.set(file, []);
            byFile.get(file).push(toDiagnostic(problem));
            counts[problem.severity]++;
          }
          if (unplaced) log(`${unplaced} finding(s) could not be placed on a file in the open folder, and are shown on the folder itself`);
          if (result.skipped) log(`${result.skipped} file(s) were skipped`);
          for (const error of result.errors) log(`error: ${error}`);
          incomplete ||= result.errors.length > 0;
          done++;
        } catch (err) {
          if (signal.aborted) throw Object.assign(err, { kind: 'cancelled' });
          failure = err;
          report(err);
        }
      }
    });
    if (!done) return;
    collections[kind].clear();
    collections[kind].set([...byFile].map(([file, diagnostics]) => [vscode.Uri.file(file), diagnostics]));
    const total = counts.error + counts.warning + counts.information;
    const partly = incomplete || failure;
    status.text = `OpenCAnt $(error) ${counts.error} $(warning) ${counts.warning} $(info) ${counts.information}${partly ? ' (incomplete)' : ''}`;
    status.tooltip = `Last OpenCAnt run: ${title}. ${total} problem(s)${partly ? ', and part of the run failed' : ''}. Click to open the Problems panel.`;
    status.show();
    log(`${total} problem(s)`);
    if (incomplete) show('showWarningMessage', `OpenCAnt: part of the run failed. ${total} problem(s) found in the rest.`);
    else if (!failure) vscode.window.showInformationMessage(`OpenCAnt: ${total} problem(s) found.`);
  }

  async function scanSecrets(found) {
    await scan('secrets', 'OpenCAnt: scanning tracked files for secrets', found, (...where) => runWithSarif(tool.secretsArgs, ...where));
  }

  async function pickAndRunScanners(found) {
    const help = await runPython(tool.scannerListArgs(), LIST_TIMEOUT_MS);
    if (help.code !== 0) failed(help);
    const names = tool.parseScannerNames(help.stdout);
    if (!names) throw Object.assign(new Error('The help of the scanners has no list of them'), { kind: 'format' });
    const wanted = setting('defaultScanners', 'object', []);
    const selected = Array.isArray(wanted) && wanted.length ? wanted : names.defaults;
    const picked = await vscode.window.showQuickPick(
      names.all.map((label) => ({ label, picked: selected.includes(label) })),
      { canPickMany: true, title: 'OpenCAnt: the scanners to run', placeHolder: 'They run on this computer, without a network connection' }
    );
    if (!picked?.length) return;
    const chosen = picked.map(({ label }) => label);
    await scan('scanners', 'OpenCAnt: running the built-in scanners', found, (...where) => runScanners(chosen, ...where));
  }

  async function reviewChanges(found) {
    // By repository: a folder added to the workspace later has not been confirmed.
    const confirmed = context.workspaceState.get(CONFIRMED) ?? [];
    if ([...found.keys()].some((repository) => !confirmed.includes(repository))) {
      const question =
        'OpenCAnt will send the uncommitted changes of every open git repository, also those outside the folders you opened, to the Claude API, at the cost of your own API key. ' +
        'That includes untracked files and any secrets in them, the review rules, and any repository file the model chooses to read.';
      if ((await vscode.window.showWarningMessage(question, { modal: true }, 'Review')) !== 'Review') return;
      await context.workspaceState.update(CONFIRMED, [...new Set([...confirmed, ...found.keys()])]);
    }
    await scan('review', 'OpenCAnt: reviewing your uncommitted changes', found, (...where) => runWithSarif(tool.reviewArgs, ...where));
  }

  /** The handler of a command that runs the tool: one at a time, in the repositories of the workspace. */
  const exclusive = (action) => async () => {
    if (running) return void vscode.window.showInformationMessage('OpenCAnt is already running.');
    running = new AbortController();
    try {
      const found = repositories();
      if (!found.size) return void vscode.window.showErrorMessage('OpenCAnt needs an open folder that is in a git repository.');
      await action(found);
    } catch (err) {
      report(err);
    } finally {
      running = null;
    }
  };

  function clearProblems() {
    for (const collection of Object.values(collections)) collection.clear();
    status.hide();
  }

  async function openDashboard() {
    const message = 'To start the dashboard, run "opencant ui" in a terminal outside the repository and open the address it prints.';
    // Not into a terminal: a workspace can choose its shell, and other extensions press Enter in it.
    if ((await vscode.window.showInformationMessage(message, 'Copy command')) === 'Copy command') await vscode.env.clipboard.writeText('opencant ui');
  }

  context.subscriptions.push(
    output,
    status,
    ...Object.values(collections),
    { dispose: () => running?.abort() },
    vscode.commands.registerCommand('opencant.scanSecrets', exclusive(scanSecrets)),
    vscode.commands.registerCommand('opencant.runScanners', exclusive(pickAndRunScanners)),
    vscode.commands.registerCommand('opencant.reviewChanges', exclusive(reviewChanges)),
    vscode.commands.registerCommand('opencant.clearProblems', clearProblems),
    vscode.commands.registerCommand('opencant.openDashboard', openDashboard)
  );
}

module.exports = { activate };
