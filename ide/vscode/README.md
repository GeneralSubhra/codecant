# OpenAunt for Visual Studio Code

This extension runs the `openaunt` command-line tool on the open workspace and shows its findings in the Problems panel. It has no review logic of its own.

**It has not been run in an editor yet.** See [What has been verified](#what-has-been-verified).

## Requirements

- Visual Studio Code 1.90 or newer, and git.
- OpenAunt, installed with Python 3.11 or newer in an environment of its own, outside the repositories you open. The extension does not install or download it. Either of these, in a clone of the OpenAunt repository:
  - A virtual environment: `python -m venv <folder>`, then `python -m pip install .` with the Python in that folder.
  - pipx: `pipx install .`. Its environments are in the folder that `pipx environment --value PIPX_LOCAL_VENVS` prints.

  Then set `openaunt.toolPath` and `openaunt.pythonPath` to the `openaunt` and `python` in that environment (in `Scripts` on Windows, in `bin` elsewhere). An installation with `pip install --user` does not work: see [What the extension refuses to run](#what-the-extension-refuses-to-run).
- A workspace folder that is in a git repository.
- For "Review my uncommitted changes" only: access to the Claude API, set up as for the command line, with `ANTHROPIC_API_KEY` or `ant auth login`. The tool gets the environment of the editor. An editor started from the desktop may not have a variable that you set in a terminal.

## Try it from source

Open the folder `ide/vscode` in the editor and press F5. A second window opens with the extension in it. Open a git repository there and run a command from the command palette.

To install it instead, package it with `vsce`, the editor's packaging tool, which is not included here, and choose "Install from VSIX". The publisher name `openaunt` is a placeholder.

The tests need Node only: `node --test` in this folder.

## Commands

| Command | What it does |
| --- | --- |
| OpenAunt: Scan workspace for secrets | Looks for secrets in every file that git tracks, as it is on disk. No API key. **New files that you have not added to git are not scanned.** |
| OpenAunt: Scan workspace with the built-in scanners | Asks which scanners to run, then runs them. No API key. |
| OpenAunt: Review my uncommitted changes | Reviews them with the model, which costs money. Asks for confirmation the first time in each workspace, and again when it has a repository that you have not confirmed. |
| OpenAunt: Clear problems | Removes all problems of OpenAunt. |
| OpenAunt: Open the local dashboard | Shows the command that starts the dashboard, and can copy it. It starts nothing. |

Good to know:

- Save your files first: the tool reads them from disk.
- A run can be cancelled from its notification. That ends the tool and, on Windows, every program it started. On Linux and macOS a git process that the tool started can go on until it is done. Requests that a review has already sent still cost money.
- A new run replaces the problems of the previous run of the same command. A cancelled or failed run leaves them.
- The status bar shows the errors, warnings and notes of the last run. Click it to open the Problems panel.
- The tool's critical findings are shown as errors, major ones as warnings and minor ones as information.
- The tool always looks at a whole git repository. A finding outside your workspace folders, or in a file whose name the editor could not open safely, is shown on the workspace folder itself, with its path in the message. So the count is always the number of findings that the tool reported. With several folders open, each repository is run once.
- The output channel "OpenAunt" shows each command that was run and the tool's messages.
- The dependency scanner runs with `--offline`, so it reports licences but no known vulnerabilities.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `openaunt.toolPath` | `openaunt` | The tool: a name to find on PATH, or an absolute path. |
| `openaunt.pythonPath` | `python` | The Python that OpenAunt is installed in, also a name or an absolute path. The built-in scanners need it, because they are not part of the `openaunt` command yet. Set it if you use pipx or a virtual environment, or where Python is called `python3`. |
| `openaunt.timeoutSeconds` | `1800` | A longer run is ended. |
| `openaunt.defaultScanners` | `[]` | The scanners selected at first, such as `["sast", "iac"]`. Empty: the tool's own default. |

## What the extension refuses to run

A repository can hold programs and Python files, and it must not get them run because you scan it. So:

- The two paths are read from your user settings only. A value in a `.vscode/settings.json` or in a workspace file is ignored.
- The extension finds the program itself and starts it by its absolute path, never through a shell. A name is looked up on PATH only, without the entries that are empty, relative or in an open folder. It is never looked up in the working directory.
- A program in any open folder, or in the repository that an open folder is part of, is not run, even if your settings name it or a link outside leads to it. A message says so. If you keep a virtual environment with OpenAunt in the repository you work on, install OpenAunt elsewhere too.
- On Windows the program must be an `.exe` or `.com` file. A `.cmd` or `.bat` script would run through a shell.
- The tool gets the environment of the editor without the variables that start with `PYTHON`, `PIP_` or `GIT_`, without `VIRTUAL_ENV`, and without the entries of PATH named above, so git does not come from an open folder either. `PYTHONSAFEPATH` and `PYTHONNOUSERSITE` are set. Otherwise a `PYTHONPATH` with an empty entry would make Python run a `sitecustomize.py` of the repository.
- Variables of the system's program loader, such as `LD_PRELOAD`, are passed on: they belong to your own environment, and no repository can set them.
- The built-in scanners run with `python -I`, which also ignores packages installed with `pip install --user`.

One case is left. If `openaunt` on your PATH is a shim of a version manager such as pyenv or asdf, a file in the repository can choose which of your installed Python versions it uses. Set `openaunt.toolPath` to the real program to avoid that.

The extension is off until you trust the workspace, because the tool runs git, and the git configuration of a repository can make git run programs.

## What leaves your machine

The extension itself sends nothing and has no telemetry. The secrets scan and the built-in scanners, as the extension runs them, send nothing either.

"Review my uncommitted changes" makes the tool send code to the Claude API: the changes, including untracked files and any secrets in them, the review rules, and any repository file the model chooses to read. The README of OpenAunt describes this under "What leaves your machine". Scan for secrets first, and remember that this scan leaves out untracked files.

The extension writes only to its own storage folder in the editor: the result file of a run, which it then deletes, and that you confirmed the review.

## What has been verified

- Verified with Node on Windows, with a stand-in for the editor: the commands, the arguments, which programs are refused, reading the results, hostile output, timeouts and cancelling. The secrets scan and the built-in scanners were also run this way with the real tool, on two small repositories with planted programs and Python files, none of which ran.
- **Still not run in a real editor.** Also not verified: Linux and macOS, remote windows, and a review with the model.

Try first in a real editor:

1. Press F5 as described above. In the second window, open a trusted git repository. All five commands are in the command palette.
2. Scan for secrets. The problems open the right file and line, and the status bar opens the Problems panel.
3. Run the built-in scanners. The picker lists them with the defaults selected.
4. Cancel a running scan. The process and the git it started are gone from the task manager.
5. Open the dashboard command and choose "Copy command". `openaunt ui` is in the clipboard, and no terminal opened.
6. Set `openaunt.toolPath` in a workspace's `.vscode/settings.json`. The editor marks it as not allowed there, and it has no effect.
7. Open an untrusted folder. The extension is disabled.
8. Set `openaunt.toolPath` in the user settings to a name that does not exist. The message says how to install the tool.
9. Review a small change. The confirmation appears once, and the problems follow. Add a folder of another repository: the confirmation appears again.

## License

MIT
