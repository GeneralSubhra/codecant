<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/openaunt.png"><img src="docs/assets/openaunt.jpg" alt="OpenAunt" width="400"></picture></p>

<h1 align="center">OpenAunt</h1>

<p align="center"><em>Your coding aunt reviews your code and judges everything.</em></p>

<p align="center">
  <strong>Open-source AI code review and security scanning that runs on your own machine.</strong><br>
  Bugs, leaked secrets, vulnerable dependencies, risky code and SBOMs, in one tool.
</p>

<p align="center">
  <a href="https://github.com/GeneralSubhra/openaunt/actions/workflows/tests.yml"><img alt="Tests" src="https://github.com/GeneralSubhra/openaunt/actions/workflows/tests.yml/badge.svg?branch=main"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-0b6b5d"></a>
  <img alt="Python 3.11 or newer" src="https://img.shields.io/badge/python-3.11%2B-0b6b5d">
  <a href="CONTRIBUTING.md"><img alt="Contributions welcome" src="https://img.shields.io/badge/contributions-welcome-0b6b5d"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="#as-a-github-action">GitHub Action</a> ·
  <a href="#what-leaves-your-machine">Privacy</a> ·
  <a href="#limits">Limits</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

![The Overview page of the OpenAunt dashboard: the open findings, vulnerable packages, failed quality gate and most urgent problems of a demo project](docs/images/overview.png)

## Why OpenAunt

- **Useful without an API key.** Secrets, static analysis, vulnerable dependencies, licences, infrastructure files, cryptography, antipatterns, complexity, duplicates, dead code and missing documentation are checked by built-in scanners. No account is needed.
- **AI review when you want it.** A model reviews your changes, a pull request or the whole repository with your own key, and checks each finding a second time before you see it. It is Claude unless you [choose another provider](#choosing-the-ai-model).
- **Runs on your computer.** The built-in scanners read your code locally, and there is no telemetry. Only the AI features send code, to the provider of the model. [What leaves your machine](#what-leaves-your-machine) has the details.
- **One place for all findings.** A ranked hotlist, quality gates, reports, and SBOM and CBOM export across your repositories.
- **It does not change your code**, and it says what it [cannot do](#limits).

Try it in a minute, in any git repository and without a key:

```sh
pipx install git+https://github.com/GeneralSubhra/openaunt
openaunt --full --secrets-only   # look for secrets in the whole repository
openaunt ui                      # start the dashboard, then scan everything else
```

If it finds something useful, a star helps other people find the project.

<details>
<summary>A scan report</summary>

![The report of a full scan: the quality gates that failed, the totals, and a card for each kind of finding](docs/images/scan.png)

Both pictures show a small made-up project with planted problems.

</details>

## Install

Requires Python 3.11 or newer and git.

```sh
pipx install git+https://github.com/GeneralSubhra/openaunt
```

Or, in a clone of this repository, `python -m pip install .`

This puts `openaunt` on your PATH. `python -m openaunt` does the same. The only dependency is the `anthropic` package, which pip installs together with what that package needs.

The tool is written in Python. The earlier Node implementation in `src/` is being retired.

The parts that use the model need a sign-in to the Claude API, or the key of [another provider](#choosing-the-ai-model):

```sh
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

## Quick start

There are three ways to use it. An extension for Visual Studio Code, not yet run in a real editor, is described under [The editor extension](#the-editor-extension).

### On the command line

In a git repository:

```sh
openaunt --secrets-only                      # look for secrets in your uncommitted changes, without a key
openaunt                                     # review your uncommitted changes with the model
```

The other commands and options are under [The command line](#the-command-line).

### As a GitHub Action

Add your Anthropic API key to the repository as a secret named `ANTHROPIC_API_KEY`, then add this workflow, for example as `.github/workflows/openaunt.yml`. Replace each `<commit SHA>`: a tag or a branch can be moved to other code later, a commit cannot.

```yaml
name: OpenAunt
on:
  pull_request:
    types: [opened, synchronize, reopened]
permissions:
  contents: read
  pull-requests: write
concurrency:
  group: openaunt-${{ github.event.pull_request.number }}
  cancel-in-progress: true
jobs:
  review:
    runs-on: ubuntu-24.04
    steps:
      # The SHA: git ls-remote https://github.com/actions/checkout v4 'v4^{}' (the last line, if there are two)
      - uses: actions/checkout@<commit SHA>
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          fetch-depth: 0
          persist-credentials: false
      # The SHA: git ls-remote https://github.com/GeneralSubhra/openaunt main
      - uses: GeneralSubhra/openaunt@<commit SHA>
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
```

The tag `v1` is the earlier Node implementation. In the commit you choose, `action.yml` must run `python3`. The inputs and how it behaves are under [The GitHub Action](#the-github-action).

### As a local dashboard

```sh
openaunt ui                   # port 4319; another one with --port <n>, any free one with --port 0
```

This starts a server on your computer and prints an address like `http://127.0.0.1:4319/#token=...`. Open it in a browser. The part after `#` is the key to the dashboard and is new on every start, so do not share it. Add a folder under Repositories, open it and choose "Start new scan".

Signing in to GitHub is optional. It lists your GitHub repositories, so that you can scan them and review their pull requests. The dashboard only reads from GitHub. "Continue with local folders only" goes on without it.

The data is stored in `%APPDATA%\openaunt` on Windows and in `$XDG_CONFIG_HOME/openaunt` or `~/.config/openaunt` elsewhere. Set `OPENAUNT_HOME` to use another directory. The pages are described under [The dashboard](#the-dashboard).

## What it checks

- **AI review** (command line, Action, dashboard). The model reads changes or whole files, looks for bugs and for security, performance and quality problems, and checks each finding a second time. It is a model's reading of the code within the [limits](#limits) on files and size: it can miss things and be wrong.
- **Secrets** (command line, Action, dashboard). Finds thirteen kinds of keys and tokens by their form, without the model. It does not look for passwords in general and does not search the git history. See [Secrets](#secrets).
- **Static analysis** (dashboard). About 30 rules for risky code in Python, JavaScript and TypeScript, such as commands and SQL built from variables, unsafe deserialisation and certificate checks that are turned off. Each rule looks for a pattern within one file and does not follow data from file to file, so many findings are debatable.
- **Infrastructure files** (dashboard). Rules for Dockerfiles, Compose files, Kubernetes manifests, Terraform files and GitHub Actions workflows, such as privileged containers and ports open to the internet. It reads the files only. It does not connect to a cloud account or a cluster.
- **Dependencies and licences** (dashboard). Looks up the packages in `package-lock.json`, `poetry.lock`, `uv.lock`, `Pipfile.lock` and `requirements*.txt` (exact versions only, unless you switch on what follows) at OSV.dev for known vulnerabilities and malicious packages. Other lock files are not read. It rates each vulnerable package, and shows what brings it in where the lock file records that, see [Full scan](#full-scan). It lists copyleft and unknown licences, but only from `package-lock.json`, because the Python files record none. With "Resolve unpinned Python requirements", off by default, it also covers Python requirements without an exact version and the packages that these need in turn, as their newest matching releases of the day of the scan, and reads the licences of Python packages, unless a file in the repository names another package index.
- **Cryptography** (dashboard). An inventory of the algorithms, protocols, certificates and keys in Python, JavaScript and TypeScript code and in key files, rated by what to fix now and what to migrate later because of quantum computers. It knows common libraries only.
- **SBOM and CBOM** (dashboard). Exports the packages of a repository as CycloneDX 1.5 and its cryptography as CycloneDX 1.6. They hold what the two scanners above found, no more.
- **Antipatterns** (dashboard). 53 fixed rules for bad practices, 22 for Python and 31 for JavaScript and TypeScript, such as a bare `except`, a mutable default argument, an empty `catch` block or a conditional expression inside another. They are about quality, not security, and some name a place to look at and not a defect, such as `await` in a loop. Test files and `migrations/` folders are left out. An `openaunt: ignore` comment that names rule ids silences only those rules, an unknown id silences nothing and is listed among the skipped items, and `console.log` is reported only in browser code.
- **Complexity, duplicates, dead code, documentation** (dashboard). In Python, JavaScript and TypeScript: functions with a cognitive complexity over 15, and separately the others of more than 150 lines; unused imports, variables and private functions, and code that is never reached; and missing documentation, that is on Python functions, methods and classes of 8 lines or more, private and nested ones included, and on named JavaScript functions of 12 lines or more and exported classes. In these, HTML, YAML, CSS and some other languages: repeated blocks of 10 lines or more, with their lines counted once for each block and over all copies. All four leave out test files. Dead code can be a false match where names are used dynamically.
- **Coverage and quality gates** (dashboard). Reads the coverage report of your test tool, and passes or fails each full scan by conditions that you set. It does not run your tests, and a failed gate blocks nothing outside the dashboard.
- **AI security audit** (dashboard, "Pentest"). The model maps where input enters the application, traces attack paths from there and tries to refute each candidate. It only reads source code: nothing is run or attacked. It stops at a limit that you set, from 40 to 150 requests and 100 by default. An audit that did not get to everything is marked as partial. It can miss things and be wrong.
- **Passive web checks** (dashboard, "DAST"). At most six plain requests to a site whose ownership you have verified. They check TLS, headers, cookies, the front page and `security.txt`. They do not crawl or sign in, and never test whether a weakness can be exploited.
- **Domain discovery** (command line, `openaunt recon`; dashboard, "DAST"). Lists the public hosts of a domain, its DNS records, email authentication, providers and technologies, with the passive web check for up to 15 hosts. The dashboard requires a DNS record at the domain, see [DAST](#dast). The command requires only `--authorized`, your statement that you own the domain or may assess it, which is not verified.
- **Assessment reports** (dashboard). Combine the newest audits, scans and web checks, and a discovery if you choose one, in one report, with CWE and OWASP categories, a grade and the history of each finding. They say what the grade rests on and what was not examined. See [Assessment reports](#assessment-reports). The table for SOC 2 and ISO/IEC 27001 is indicative: it is made from the classes of the findings, tests no control and is not an audit opinion.
- **AI triage** (dashboard). The model labels the findings of static analysis, infrastructure files and dead code in the newest scan as real, a likely false positive or uncertain, and gives a reason. The label is only advice, see [AI triage](#ai-triage).

The scanners also run without the dashboard as `python -m openaunt.scanners <path>`. That command is temporary. By default it sends the names and versions of packages to OSV.dev; `--offline` turns that off.

A line with `openaunt:ignore` is left out of the findings of static analysis, infrastructure files, cryptography, dead code and documentation, and a repeated block if its first line has it. For antipatterns the marker has to be in a comment, on the line itself or alone on the line before, and rule ids after it, such as `openaunt:ignore OC-AP-PY-001`, limit it to these rules.

## What leaves your machine

Nothing, until you use one of these:

- **AI features**, to the provider of the model, which is the Claude API unless you [chose another one](#choosing-the-ai-model). A review sends the diff, or in a full review the content of the reviewed files, the rules and learnings files, and any repository file the model chooses to read. An audit sends the repository files that the model reads. Triage sends the rule, title, severity, file and line of the findings, and up to 30 lines of code before and after each one. Conversation state is not kept on the server between turns.
- **The dependency check**, to OSV.dev: the names and versions of the packages in the lock files, except those that the lock file says are not from the public npm registry or PyPI. It is a switch in the dashboard, on by default.
- **Resolving Python requirements**, to pypi.org, the public Python package index: the names and versions of the Python packages of the project and of all that these need in turn, one request per name and at most one per version. It is the switch "Resolve unpinned Python requirements" in the dashboard, off by default. Nothing is sent when a requirements file, a pip or uv configuration file, `pyproject.toml` or a lock file in the repository names another package index. An index that is set only elsewhere, such as in a Dockerfile, a CI configuration, `setup.cfg` or your own pip settings, is not seen. **Do not switch it on for a project that gets private packages that way: their names would go to the public index.**
- **GitHub**, from the dashboard when you sign in or open a GitHub repository, and from the Action, which posts its comments there. Your browser sends GitHub the text of a [pre-filled issue](#full-scan) when you continue to its page.
- **Web checks**, to the site you check. **Verifying its ownership** asks Cloudflare's DNS-over-HTTPS service for the host name and the domains above it, and the site for one file.
- **Domain discovery**, in the dashboard and with `openaunt recon`, to two public services: crt.sh gets the domain, and Cloudflare's DNS-over-HTTPS service gets the domain, the host names found and a few standard names under the domain, such as `www` and those of mail records. Up to 15 hosts of the domain get the requests of the web check.

pip downloads packages from your package index when you install OpenAunt, and the Action does so on every run. There is no telemetry.

About secrets and private files:

- Secrets of the kinds that the scan knows are redacted in the results that OpenAunt prints, posts or stores.
- **They are not removed from what a review or an audit sends to the model.** The secrets scan reports them, and the model still gets the files that hold them. Scan with `--secrets-only` first, which sends nothing. Triage never sends findings about secrets, and redacts the code it sends line by line. A secret without a recognisable name or form, or on the line below its name, can still be in that code.
- "Open print view" opens a report at an address with a random key. It works for 10 minutes for whoever has the address, on your computer.
- The GitHub token of the dashboard stays in the memory of the server. It is sent to GitHub only, and is never written to disk or given to the browser page.
- Gitignored files are never read. A file that is committed to git is not treated as ignored, even if it matches `.gitignore`.

The default model is `claude-sonnet-5-6`. `--model` changes it on the command line, and the Profile page in the dashboard. If a Claude model declines a request for safety reasons, the Claude API can answer it with a fallback model, except for Claude Haiku.

## Configuration

In a repository: the [rules and learnings](#rules-and-learnings) in `.openaunt/rules.md` and `.openaunt/learnings.md`. The command line has no other configuration file: everything else is an option, such as `--exclude`, or one of the variables below.

In the dashboard, for each repository: files to exclude, security findings only, whether a full scan includes the AI review, the OSV.dev lookup and the resolving of unpinned Python requirements, the coverage target and the quality gates. The command line does not use these.

Environment variables:

| Variable | Meaning |
| --- | --- |
| `ANTHROPIC_API_KEY` | the key for the Claude API; not needed after `ant auth login` |
| `OPENAUNT_PROVIDER`, `OPENAUNT_MODEL`, `OPENAUNT_BASE_URL` | the provider, the model and the address for the command line, see [Choosing the AI model](#choosing-the-ai-model) |
| `OPENAI_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, `AZURE_OPENAI_API_KEY`, `LITELLM_API_KEY`, `OPENAUNT_API_KEY` | the key of another provider, only when you choose it |
| `ANTHROPIC_LOG` | the log level of the `anthropic` package; `debug` is lowered to `info`, because request bodies hold your code |
| `OPENAUNT_HOME` | the data directory of the dashboard, instead of the one under `APPDATA` or `XDG_CONFIG_HOME` |
| `GH_TOKEN`, `GITHUB_TOKEN` | a GitHub token that the dashboard uses if you choose it on the sign-in page; with `--github`, `GITHUB_TOKEN` posts the comments |
| `OPENAUNT_GITHUB_CLIENT_ID` | the client ID of another OAuth app, with Device Flow enabled |
| `OPENAUNT_GITHUB_CLIENT_SECRET` | the client secret of that app; turns on the sign-in by redirect |
| `OPENAUNT_GITHUB_WEB_URL` | the address of GitHub Enterprise Server instead of `https://github.com` |
| `OPENAUNT_GITHUB_API_URL` | its API, such as `https://ghe.example.com/api/v3`, instead of `https://api.github.com` |
| `GITHUB_EVENT_PATH`, `GITHUB_REPOSITORY`, `GITHUB_API_URL` | set by GitHub Actions, read with `--github` only |

The `anthropic` package reads more variables that start with `ANTHROPIC_`, such as `ANTHROPIC_BASE_URL`. OpenAunt does not read a `.env` file.

## Choosing the AI model

The AI review, the audit and the triage use Claude unless you choose another provider: on the Profile page of the dashboard, for all repositories, or with options on the command line. The two do not share the choice.

**OpenAunt was built and checked with Claude models only. Nothing here was run against the real API of any other provider**: that part is written from their documentation and tested with local stand-ins. Other models also differ in how well they follow instructions and use tools, so expect more missed problems and more wrong findings from some. OpenAunt does not know what a model costs. Look up the prices at the provider.

| Provider | `--provider` | Key | You also give |
| --- | --- | --- | --- |
| Claude (Anthropic), the default | `anthropic` | `ANTHROPIC_API_KEY`, or `ant auth login` | |
| GPT (OpenAI) | `openai` | `OPENAI_API_KEY` | the model |
| Gemini (Google) | `gemini` | `GEMINI_API_KEY` | the model |
| OpenRouter | `openrouter` | `OPENROUTER_API_KEY` | the model |
| Azure AI Foundry | `azure` | `AZURE_OPENAI_API_KEY` | the address, such as `https://<resource>.openai.azure.com/openai/v1`, and the name of your deployment as the model |
| LiteLLM proxy | `litellm` | `LITELLM_API_KEY`, if the proxy asks for one | the address, such as `http://127.0.0.1:4000/v1`, and the model |
| Sarvam | `sarvam` | `OPENAUNT_API_KEY` | the model |
| Another OpenAI-compatible endpoint | `custom` | `OPENAUNT_API_KEY`, if it asks for one | the address and the model |

- **OpenAI and Azure.** OpenAunt speaks the chat-completions API. The newest models of OpenAI may need another API that it does not speak yet: they refuse the tools that the review and the audit need. Some others accept tools only with the reasoning effort `none`. Claude models on Azure do not work here either.
- **Gemini.** The terms of Google for unpaid use say that content is used to improve its products and that people may read it.
- **Sarvam.** Its settings come from an incomplete reading of its documentation and are unverified.

On the command line:

```sh
openaunt --provider openai --model <model-id>
openaunt --provider litellm --base-url http://127.0.0.1:4000/v1 --model <model-id>
```

`OPENAUNT_PROVIDER`, `OPENAUNT_MODEL` and `OPENAUNT_BASE_URL` stand in for the options. When `--provider` names another provider than `OPENAUNT_PROVIDER`, the other two variables do not count.

On the Profile page you choose from the models that the provider lists, or type the id of one that is not listed. There are two ways to give a key: the environment variable, set before the dashboard starts, or a key for the session, which stays in the memory of the dashboard and is lost when it stops. The dashboard never writes a key to disk and never shows it again. For Sarvam and for another endpoint you can name a different variable there.

"Test connection" sends one small request, which uses a few tokens of your account, and shows whether the model accepts tools and a JSON schema. A model that refuses tools cannot do the review or the audit. The triage works without them.

What is sent is the same for every provider, see [What leaves your machine](#what-leaves-your-machine). It goes to the address you configured and nowhere else: a redirect is not followed. The address has to start with `https://`, or with `http://` for a program on this computer. A proxy or a service such as OpenRouter then passes the code on by its own rules. Nothing in a repository can change the provider, the model or the address.

The GitHub Action still uses Claude only. The editor extension runs the command line, so the variables above count for it if the editor has them.

## The command line

Run it inside a git repository. `openaunt review` is the same as `openaunt`.

```sh
openaunt                      # everything not yet committed, including untracked files
openaunt --staged             # only what is staged
openaunt --base main          # everything since the merge-base with main, plus uncommitted work; not with --staged
openaunt --full               # every file of the last commit, not only changes; not with --staged, --base or --github
openaunt --exclude 'gen/**'   # do not review matching files; can be repeated
openaunt --security-only      # report only security findings
openaunt --secrets-only       # only the secrets scan: no model, API key or network; not with --github
openaunt --json               # one JSON document on stdout: {findings, skipped, errors}
openaunt --sarif ../out.sarif # also write the findings to a file as SARIF 2.1.0
openaunt --fail-on major      # exit 1 on major or critical findings (default: critical)
openaunt --effort high        # low, medium (default), high, xhigh or max; for other providers none, low, medium or high
openaunt --model <model-id>   # use another model of the provider
openaunt --provider <name>    # use another provider, with --model and for some --base-url: see Choosing the AI model
openaunt --help               # show the help

# Used by the Action: post the review to the pull request of the current GitHub Actions run.
# --comment-on: comment inline at this severity or above (default: major)
openaunt --base refs/remotes/origin/main --github --comment-on minor

# Store a coverage report in the dashboard. Without the options: this repository, its HEAD and its current branch.
openaunt coverage coverage.xml --repo ../app --commit <commit-id> --branch main

openaunt recon example.com --authorized  # discovery and front-page checks of a domain
openaunt ui --port 0                     # the dashboard, on any free port
```

`--full` reviews every file as it is in the last commit. Uncommitted changes and untracked files are not part of it. It sends the reviewed files to the provider of the model and costs accordingly: up to 200 files and 1.5 MB of content. Before the first request it prints how many files and how much content that is. In a repository over these limits, source code goes first, then the other text files, each in path order, and the rest is listed as skipped.

With `--secrets-only`, `--full` scans every tracked file for secrets without the model. It reads the files as they are on disk, including uncommitted edits. The two limits do not apply, but files over 1 MB are skipped. The first 500 skipped files are listed, and `--json` then gives the number of others as `skippedMore`.

Findings go to stdout. Progress, skipped files and errors go to stderr.

`openaunt recon <domain> --authorized` discovers hosts from public certificate-transparency and DNS data, checks email authentication, and assesses up to 15 discovered front pages using the existing passive web checks. `--authorized` confirms that you own the domain or may assess it. The JSON output includes the discovered hosts, records, providers and technologies, email-security grade, per-host findings, request evidence and errors. Only Cloudflare DNS-over-HTTPS, crt.sh and discovered hosts under the entered domain are contacted; unrelated names from those services are discarded. It always prints JSON. Look in its `errors`, because the exit code is 0 also when it found nothing or refused to start.

`--sarif` works in every mode and does not change the other output. The file is written only when no part of the review failed, even with no findings, so a failed run does not close alerts; a file already at that path is then left as it is. It does not cover files OpenAunt skipped, such as excluded files and those over the file or size limits. If it cannot be written, the exit code is 2, whatever was found. When running locally, write it outside the repository or to a gitignored path, otherwise the next run reviews it as a change.

`--exclude` takes a git `:(glob)` pathspec relative to the repository root: `*` does not match `/`, `**` matches any number of directories, matching is case-sensitive, and the plain name of a directory covers everything under it. A pattern with wildcards needs a trailing `/**` to cover a directory: `**/node_modules/**`, not `**/node_modules`. Excluded files are listed as skipped and do not count toward the file limit. The model can still read them as context.

To check for secrets before every commit, put this in `.git/hooks/pre-commit` and make it executable:

```sh
#!/bin/sh
openaunt --staged --secrets-only
```

## Secrets

Every review also scans the added lines for secrets, without the model. With `--full`, those are all lines of the reviewed files. Each one is reported as a critical security finding, even if the model part of the review fails. It finds AWS access key IDs, GitHub tokens, GitLab tokens, Slack tokens, Slack webhook URLs, Stripe live keys, Google API keys, Anthropic API keys, OpenAI API keys, npm tokens, SendGrid API keys, private keys and JSON Web Tokens.

The secret itself is never printed or posted, only its kind, its first four characters and its length, or a fixed text for a private key. If the model quotes a secret of one of these kinds in a finding, it is redacted there too. A private key quoted without its header line is not recognised as one. The hidden marker in a secret's comment and the `--json` output carry a short hash of the secret (`fingerprint` in the JSON).

To silence a false match, put `openaunt:allow-secret` on that line, or leave the file out with `--exclude`.

The scan does not look for passwords or random-looking strings in general, and it does not search git history. Skipped files and anything after the first 10,000 characters of a line are not scanned. A token joined directly to other letters, digits, `_` or `-` is not matched. Values that look like placeholders are ignored: those containing `example`, `your`, `placeholder` or `xxxx`, and Slack, Anthropic and OpenAI keys without a digit.

On a line that holds a secret, a security finding from the model is replaced by the secret finding.

## Rules and learnings

Two optional Markdown files steer every review:

- `.openaunt/rules.md`: what the reviewer must apply, such as project conventions and things to always flag.
- `.openaunt/learnings.md`: facts about the project that explain away findings, so the same false finding is not reported again.

They apply to all files. They can change what is reported, but not the output format or what the tools may read. With `--security-only`, a broken rule is reported only if the model labels it a security problem.

A file that is over 32 KB, starts with a UTF-16 byte order mark or contains NUL bytes is not applied and is listed as skipped. Local reviews read both files from the working tree, where the same goes for a gitignored file or one reached through a link.

With `--github`, OpenAunt reads both files from the base branch as it is when the review runs. A pull request that adds or edits them is reviewed under the base branch's version until it is merged. This does not cover the workflow file: a pull request from the same repository can still edit that.

## The dashboard

`openaunt ui` starts a local server for a dashboard over your repositories and prints the URL to open. It runs until you press Ctrl+C. It is made for one user: there are no accounts and no roles.

### DAST

Open **DAST**, add a site and optionally link a repository. Publish the displayed DNS TXT record or verification file and choose **Verify ownership**. Loopback sites are verified automatically. **Run passive check** examines the front page, HTTP and TLS configuration, headers, cookies and security.txt. It does not sign in or crawl application routes.

Open a check in the **Check history** of the site for request timings, checks that were not evaluated, remediation guidance and downloads as HTML, JSON or Excel. The report compares the selected check with earlier retained checks for that site. A previously reported rule must explicitly pass to count as fixed. A failed or skipped check leaves it unverified. Removing a site removes its checks. Separately saved combined reports remain in Reports.

**Discover hosts on a domain** lists the hosts of a domain, its DNS records, email authentication, providers and technologies. Up to 15 of the hosts get the same passive check of their front page. A discovery needs the DNS record at the domain itself: a verification file, or a record at a name below or above the domain, is not enough. The page shows the record to publish. A discovery takes up to 10 minutes and can be repeated after an hour, and the newest 20 are kept. No real discovery had been run when this was written, only simulated ones.

### Assessment reports

Under **Reports**, select one repository or site, all of them, or exclude either source. You can add a finished discovery that the dashboard ran. The JSON result of `openaunt recon` cannot be attached. What a discovery found counts as evidence like the rest: the web checks of its hosts, and weak or missing SPF, DKIM and DMARC records, are findings of the report. Findings in test code count here too. Download a report as HTML, JSON or Excel. The Excel workbook has the sheets Summary, Findings, History, Requests, Rules, Hosts, Email and Coverage. Open the HTML in a browser to print or save a PDF.

Each finding has a status, from this report and the earlier ones with the same name, scope label and selection:

- Open: it is in the newest results.
- Reopened: it was found again after it had been fixed.
- Fixed: the rule of a scanner, a web check or the email records was evaluated again and did not report it.
- Unverified: it is not in the newest results, but nothing shows that it is gone. Findings of the AI audit and the AI review never become fixed automatically, because a model that does not report something again proves nothing. They count as unverified until you set them aside, which means dismissing them or marking them as false positives.

The grade, from A to F, follows from the number and the severity of the findings that are open or unverified. Findings that you set aside are listed separately and do not count, nor do unverified ones that had been fixed before. There is no grade when no repository or site was examined: email records alone give none. Findings of web checks and of email records cannot be set aside.

Before the grade, the report says what it rests on: which repositories were audited or scanned, which sites were checked, and what was partial or failed. What was not examined is shown as that, not as zero findings. The report comes from reading code, public records and a few plain requests. Nothing in it was tested by attack, so it is no penetration test, and no finding is claimed to be exploitable.

### Engineering metrics

Select **Engineering metrics** and a repository. Insights shows Git trends. It counts commits by the same rules as Dev metrics, Leaderboard and Team analytics: non-merge commits reachable from HEAD, by UTC committer date, with one contributor for each email address after the repository's `.mailmap`. Bots (names ending in `[bot]`) are left out of the contributors and counted separately. Commits with a later date count at the end of the period. For a GitHub repository, the period ends when the dashboard last fetched its copy. A figure that the data cannot support is shown as "Not enough data" with the reason, not as 0: every figure from the history of a shallow clone, and rates and medians from too few deployments or reviews. Team means everyone contributing to that repository. The leaderboard sorts by commit count, which does not measure productivity. PR analytics is for GitHub repositories only: it shows the review and merge times of the 12 most recently updated pull requests, with at most 100 reviews of each.

**DORA metrics** accepts a JSON file containing production deployments. Supply a complete history for the reporting window. Rates cover the part of the window between the first and the last imported deployment, which must be at least 14 days with 3 deployments, and a median needs 3 samples. Imports replace the repository's previous data. The dashboard stores up to 4,000 deployments within a 1 MB request. CI clients can use the authenticated dashboard API with the same payload at `PUT /api/repos/{id}/delivery`. Read summaries with `GET /api/repos/{id}/delivery?days=28` and contributor activity with `GET /api/repos/{id}/activity?days=28`.

```json
{
  "deployments": [
    {
      "id": "release-101",
      "committedAt": "2026-12-29T08:00:00Z",
      "deployedAt": "2026-12-29T09:00:00Z",
      "failed": true,
      "restoredAt": "2026-12-29T09:30:00Z"
    }
  ]
}
```

Use unique deployment IDs and timestamps with time zones. Mark a production change that required remediation as failed. Frequency is deployments per week over the chosen rolling period. Change failure rate is the percentage marked failed. Median lead time uses one supplied commit per deployment. Median recovery time uses deployment to restoration for failed changes with a restoration timestamp. Missing optional timestamps reduce the sample counts.

### Pentest and cloud security

**Pentest** starts the AI security audit of a repository and shows the stored ones. Choose a repository, optionally the files whose entry points to examine, the exclusions and the limit of requests. "Preview cost" shows how much code the audit can read and the most requests it can send, but not a price. The report has the findings, each with its attack path, impact and fix, the entry points, the candidates that were refuted and what could not be determined.

**Cloud security** shows the findings about infrastructure files from the newest full scan of each repository. It does not look at a running cloud account.

### Dashboard pages

- Overview: what to do next, the most urgent findings, counts by severity and by kind, packages, quality gates, coverage, audits and web targets, and the newest runs. It says which repositories and checks the numbers do not cover.
- Hotlist: the open security findings of all repositories, audits and web checks, the most urgent first, with filters by kind, severity, repository, AI triage and environment. See [The Hotlist](#the-hotlist).
- Repositories: when signed in to GitHub, the list of your GitHub repositories, with your local folders in a second view. Click a GitHub repository to open it. Under local folders, add a repository. "Scan" at the top checks the uncommitted changes of your local folders and the files of the GitHub repositories you have opened for secrets. "Scan" beside a repository asks for a full scan of it, with the AI review switched off at first. Click a repository for its own page, described below.
- AI code review: the open pull requests of the GitHub repositories you have opened, and in a second tab the runs of all repositories in which the model gave an answer.
- History: every run, named by what it did. A full scan is a "Full scan with AI review" only if the model gave an answer, and otherwise a "Full scan".
- Code quality, Coverage: the test coverage of a repository over time, the files below its target and the lines that no test ran.
- Code quality, Quality gates: whether each scan passed the gates of its repository, and why not.
- Code quality, AI bug finding: the full scans with AI review, in all repositories.
- Code security, SBOM: the packages of all repositories, from the newest completed scan of each. Find a package or an advisory, see the advisories of a day and known malicious packages, and export the list of a repository as a CycloneDX file.
- Code security, CBOM: where the repositories use cryptography, what to fix now and what to migrate later. Test and example code is left out until you switch it on. The list of a repository can be downloaded as a CycloneDX file.
- Code security, Secrets: only the secrets among the current findings.
- Findings (`#/findings`, not in the menu): the current findings of all repositories, by kind, the most severe first.
- Reports: made on your computer from what is stored.
  - Issues fixed over time: what is new, back, fixed or no longer reported between the stored full scans of your repositories. What a scan could not examine again does not count as fixed.
  - Security dashboard: one repository in the newest scan of its tracked branch, with its newest audit and web checks.
  - Quality dashboard: complexity, duplicates, dead code, documentation and antipatterns of all repositories side by side.
  - Report catalogue: every document that you can download or print, such as the current findings as HTML or Markdown.
  - Security assessment: described above.
- IDE: how to try the [editor extension](#the-editor-extension), and a git hook that looks for secrets before each commit. The page installs nothing.
- Pentest, Cloud security, DAST, Engineering metrics: described above.
- Profile: the provider, the model and the key of the AI features, and a test of the connection. See [Choosing the AI model](#choosing-the-ai-model).
- Settings: the version, the data directory, the defaults and the GitHub connection, with a button to sign out or in.

Current findings are those of the latest completed full scan of the [tracked branch](#full-scan), and what later reviews and secrets scans of that branch added. Reviews of pull requests are on the board of pull requests only. Without a full scan they are those of the latest completed review and of a secrets scan after it. Findings that you dismissed or marked as false positives are not among them. The code shown with a finding is the file as it is now.

### The Hotlist

The order comes from a score that is OpenAunt's own, not a standard one. The details of a finding list every part of it with its points:

- The severity is the base. Smaller parts are added or taken away: the CVSS score of a dependency, an available fix, use only in development, a link to a site that you marked as production, a path that the AI audit found or confirmed, and the AI triage.
- A malicious package and an exposed secret come before any severity. A likely false positive with high confidence counts as one severity less, but stays in the list.

The score has no exploit-probability feed, no list of vulnerabilities known to be exploited and no reachability analysis. So it does not say how likely an attack is, whether attacks were seen elsewhere, or whether the code is reached.

### The page of a repository

It shows the latest scan, the list of all scans and the button "Start new scan". Other pages open from two rows of buttons:

- Configure: "AI code review" has the review settings (security findings only) and says which model is used. "Analysis configuration" has the files to exclude, the three switches for full scans described below, the limits of the AI review, and the button that removes the repository from the dashboard. "Quality gates" has the conditions described below.
- View: the findings, the pull requests of a GitHub repository or "Review changes" for a local folder, the history, the metrics and the rules. Rules are the two files described above: you can edit those of a local folder, and if a file changed on disk in the meantime, the page asks before it overwrites it. "Review changes" reviews uncommitted changes, staged changes or everything since a branch.

### Full scan

"Start new scan" checks the whole repository, not only changes: static analysis, secrets, infrastructure files, dependencies and their licences, cryptography, antipatterns, missing documentation, complex functions, duplicated and dead code. All of this runs on your computer. Three switches, preset in "Analysis configuration", say what may leave it:

- "Include the AI review" sends every tracked file as it is in the latest commit, without uncommitted changes, to the provider of the model you [chose](#choosing-the-ai-model), and costs accordingly. The model can read other files of the repository as well. It takes at most 200 files and 1.5 MB, source code first. Files over that, binary files, lockfiles, generated files and files over about 200 KB are skipped. The dialog shows the numbers and the review settings before anything is sent. Without this switch a scan needs no API key.
- "Check dependencies against OSV.dev" sends the names and versions of the packages in the lock files to OSV.dev. Without it no known vulnerabilities are found.
- "Resolve unpinned Python requirements", off by default, resolves the project's Python requirements without an exact version, and follows the requirements that those packages declare, to the newest matching releases of that day. It does so for CPython on 64-bit Linux, in the version that `requires-python` or `.python-version` declares, or else 3.13; the scan says which. The result is what a new installation there would most likely get, not what is deployed, and packages that a lock or compiled file pins keep that version. It takes the newest version that fits and does not go back to try older sets, as pip does, so some versions can differ from those that pip installs. Packages whose requirements exclude each other are listed under "Requirements conflicts". It sends the names and versions of all those packages to pypi.org, with at most 600 requests in a scan, and is skipped when a file in the repository names another package index; see [What leaves your machine](#what-leaves-your-machine) before you use it with private packages.

A scan can be of any branch, which you choose when you start it. For a GitHub repository it downloads or updates the copy of that branch first; copies of the five branches used last are kept beside the one of the default branch. In a local folder the branch that is checked out is scanned as it is on disk, with uncommitted changes. Any other branch is scanned from its committed files, which are exported to the data directory for as long as the scan runs. Your working tree, index, branches and `.git` are not touched.

One branch of each repository is the **tracked branch**: the default branch on GitHub, or the branch of the first scan of a local folder. Change it on the page of the repository. The current findings, the Overview, the Hotlist, the quality gates and the dashboards are about tracked branches only, and "Issues fixed over time" compares scans of one branch. Scans of other branches have their own reports. A finding that you dismissed is dismissed on every branch.

Under "File scope" you can name files to scan or to skip, with the same patterns as the exclusions. Such a scan is marked as partial, and changes no number outside its own report. When the newest scan of the branch was of the same commit, options and files, the dialog says so and links to it.

Click a scan in the list for its report: one card for each kind of finding, with the number of open ones. Each card opens a page with the findings, where you can search and sort them, see one with its code in a side panel, copy a link to it or a prompt for a coding assistant, and dismiss it or mark it as a false positive with a reason. That decision also holds in later scans, until you reopen the finding.

Findings of the secrets, static analysis and cryptography checks in test code are shown apart, as "in test code" on the card and in a tab of that name, and are in no number of open findings. That says where they are, not that they are false. Test code is what is in a folder `test`, `tests`, `__tests__`, `spec`, `fixtures`, `__fixtures__`, `__snapshots__` or `examples`, and files named `test_*.py`, `*_test.py`, `conftest.py`, `*.test.*` or `*.spec.*`. Scans from before this was added count all of them as open.

A real key can be in a test file. So a secret in test code still counts as open, with the label "In a test file", unless one of these says that it is made up:

- The line above it has the marker `openaunt:allow-secret`. On the line itself the marker leaves the secret out altogether.
- It is an example from published documentation.
- One of the words example, test, dummy, fake, sample, placeholder or xxxx is in it, or in the name that it is given to on that line, as a word of its own: `TEST_KEY` or `sk-proj-test-…`, but not `latest_key` or letters inside of random text.
- It only repeats itself: its random part is one block over and over, or at least half of it is one character in a row.
- It is the header of a private key with no key behind it: fewer than 40 Base64 characters before the footer, or before the end of the text in quotes or of the paragraph.
- It is a JSON Web Token whose header says `"alg": "none"`, or whose signature is empty or shorter than 43 characters, which is the length for HS256. The repetition above and the import below do not count for these tokens.
- The file imports a module of the repository that finds secrets, known by its name, such as `secretscan` or `secret_detector`.

"Code lines" in the report are the lines that are neither blank nor only a comment, without test, vendored and generated files and documents.

A vulnerable dependency has two severities. The pages about dependencies show that of the advisory, as critical, high, medium or low: from its CVSS 3.0 or 3.1 score, or else from its label. Without either there is none. Quality gates, and the counts in the lists of scans and repositories, use the three levels of the other scanners, critical, major and minor. There a package that is used only for development counts one level lower, and a malicious one is always critical.

A dependency is shown as direct or transitive, and a transitive one with the direct dependencies that it is "brought in by" and a path to it, as far as the files tell:

- `package-lock.json`, `poetry.lock`, `uv.lock`, and a `requirements*.txt` that pip-compile or uv wrote with `# via` comments: the relation and the path. A `poetry.lock` needs its `pyproject.toml` beside it, and a `package-lock.json` of version 1 its `package.json`.
- `Pipfile.lock`: only the relation, with the `Pipfile` beside it.
- Any other `requirements*.txt`: neither.

For a GitHub repository, "Open an issue on GitHub" fills in a new issue for a finding, except for a secret. It has the check, rule, weakness, file, line, severity, commit and the scanner's explanation, but no code. For a finding of the AI review it has only the check, file, line, severity and a fixed sentence, nothing that the model wrote. The dialog shows the text first. The dashboard sends nothing itself: your browser opens GitHub's page with the text in the address, and there is no issue until you submit it there.

### AI triage

"Triage with AI", in the report of the newest scan, lets the model judge the open findings of static analysis, infrastructure files and dead code by the code around them. Each gets a label, real, likely false positive or uncertain, with a reason and a confidence. Triage only labels. It never removes or changes a finding, and severities, counts and gates stay as they are until you decide. You can filter by the label or hide likely false positives, which is off at first. Only the order of the [Hotlist](#the-hotlist) takes the labels into account.

- What is sent: the findings and up to 30 lines of code before and after each, with secrets redacted line by line. The dialog shows how much before you start. Findings about secrets are never sent.
- The budget: 1 to 60 requests, 20 by default, the most severe findings first. Requests that are sent again after a failure count too. What is left over has no label.
- The limits: the model sees only that code, so what depends on another file should come back as uncertain. A secret without a recognisable name, or on the line below its name, may be sent. Triage has been tried with the real model only on two small samples with planted weaknesses, so its accuracy on real code is not known.

Findings whose code changed since the scan are left out. A new scan has no labels.

### Test coverage

The dashboard does not run your tests. It reads the coverage report that your test tool writes, as Cobertura XML or LCOV, of at most 20 MB. Choose "Upload report" on the Coverage page, or in a script or in CI on this computer:

```sh
openaunt coverage coverage.xml   # in the folder of the repository; or --repo <path>, --commit <id>, --branch <name>
```

The repository must be in the dashboard already, which need not be running. A report with a document type declaration is refused. Istanbul and gcovr write one into their XML, so upload their LCOV report instead. The newest 200 uploads of a repository are kept.

### Quality gates

A gate is a condition that describes failure, such as "more than 0 open findings of static analysis at or above critical" or "total coverage below 80%". The enabled gates of a repository are checked at the end of every full scan, and the scan fails when one of the conditions is true. Only open findings count, and those in test code only when "Also count findings in test code" is on for the condition, which it is not at first. When a scanner failed, its gate fails too. A gate about something that the scan did not look for, or about coverage without a report for the scanned commit, is not applicable.

At first, any open secret and any open critical finding of static analysis, infrastructure files, dependencies or the AI review fails a scan. Change this under "Quality gates" on the page of a repository. A stored result stays as it is: after dismissing findings, uploading a report or changing the gates, choose "Re-evaluate" in the report of a failed scan.

### GitHub repositories

Opening a repository only adds it to the dashboard. Its first run downloads a copy, with the full history of the default branch and all tags, into `clones` in the data directory. Every later run updates that copy first and discards anything changed in it. Repositories over 1 GB are refused.

- "Scan secrets" checks every tracked file on the default branch as it is now, not only changes. It skips binary files, lockfiles, generated files, files over 1 MB and the files excluded in the review settings, and does not search the history.
- Reviews are started from the pull requests, on the AI code review page or on the repository's "Pull requests" page. "Review" compares the pull request with its base branch. It asks first, because it costs money. Click a pull request to see when it was reviewed, with a link to each report.
- "Review recent commits", on the repository's "Pull requests" page, reviews the last 1 to 50 commits on the default branch.

Both kinds of review use the review settings and exclusions of the repository. For a local folder these settings fill in the review form, where you can change them for each run. The limits on files and size at the end of this document apply. The rules and learnings come from the base: the tip of the base branch, or the commit before the ones reviewed.

The status of a pull request:

- Not reviewed: no review of it is stored.
- In progress: a review is running.
- Completed: the latest review finished. The risk and the number of findings are beside it, and "Incomplete" when part of the review failed.
- Stale: the latest review finished, but new commits arrived since.
- Failed: the latest review failed. Click the pull request to see why.

The list has only repositories you have opened, with at most 100 open pull requests of each. GitHub is asked about each repository at most once a minute, or every five minutes when you are not signed in, so a change can take that long to appear.

The dashboard never writes to GitHub. Removing a repository deletes its copies, and its past runs stay.

Downloads use the token of your GitHub session. Without a session, only public repositories can be downloaded. The credentials that git has stored for you are not used. The token is not written to the copy. A `.netrc` file or an `http.extraHeader` in your own git configuration still applies, because git reads those itself.

### Signing in to GitHub

The dashboard opens on a GitHub sign-in page. There are two ways to sign in with an OAuth app:

- With a code: GitHub's device flow with the project's OAuth app, which needs no setup. The page shows a code, and you enter it on GitHub.
- By redirect: with `OPENAUNT_GITHUB_CLIENT_SECRET` set, "Sign in with GitHub" takes you to GitHub and back, with no code to type. You need the client secret of an OAuth App you control, whose callback address is `http://127.0.0.1:4319/`, and its client ID in `OPENAUNT_GITHUB_CLIENT_ID`. Set both in the environment before you start `openaunt ui`, and never commit the secret.

What you can choose to include:

- Public repositories only: asks for no permission beyond public information.
- Include private repositories: asks for the `repo` scope, because GitHub has no read-only one for private repositories. GitHub words this permission as full access to your private repositories. OpenAunt only reads.

If you gave the app the larger permission before, GitHub can grant it again. Settings shows what was granted. To take it back, remove the app in your GitHub settings under Applications.

The page can also use the login of the `gh` command-line tool, or `GH_TOKEN` or `GITHUB_TOKEN` from the environment. It does so only when you choose it. "Continue with local folders only" works without GitHub, for that browser tab.

The token is held in the server's memory only and never reaches the browser page. So you sign in again after a restart, or after about 8 hours. The dashboard only reads from GitHub: your login name, the list of your repositories, at most 1,000, and the content, pull requests and reviews of those you open.

For GitHub Enterprise Server set the client ID and both addresses, see [Configuration](#configuration). With only one of the two, the dashboard does not start, because a token for one host could go to the other. The addresses must be `https:`, except on `127.0.0.1` and `localhost`.

### Good to know

- A link to a page works in every tab of the same browser until the server restarts. After that, open the newly printed URL once.
- Network paths (`\\server\share`) cannot be added.
- About 50 runs are kept per repository, always including the newest completed review and the newest completed secrets scan. A pull request whose reviews are no longer kept shows as not reviewed.
- A hung review cannot be cancelled from the page. Restart `openaunt ui`, and it is marked failed.
- The data directory holds the list of repositories with their settings, their runs and inventories, the states of findings, coverage uploads, deployments, sites with their checks, discoveries, assessment reports and the copies of GitHub repositories. Nothing is written to your local repositories except the two rules files, when you save them.

### Security model

- The server listens only on this machine (127.0.0.1), over plain http.
- Its API needs the token in the printed URL, which is new on every start. Requests with another host name or from another website are refused.
- Anyone with that URL can, on this machine, read the files of the registered repositories, see the list of your GitHub repositories while you are signed in, and start reviews that cost API money.
- The token for GitHub is only in the memory of the server. The results are plain files in the data directory, not encrypted.
- Add only local repositories you trust: the dashboard runs git in every repository you add, and git runs the clean filters a repository configures. A repository's own git configuration can also point git at other locations, including network shares, when it is added.
- No code of a repository is run by the dashboard itself, apart from what its git configuration makes git run.
- Text from repositories, websites, GitHub and the model is untrusted, and the pages show it as text.

## The GitHub Action

Workflows that use the Action under the repository's old name must change their `uses:` line, because GitHub does not redirect Actions after a repository is renamed.

The workflow is under [Quick start](#as-a-github-action). It needs the two permissions shown there, and the Anthropic API key as a secret.

- It supports Linux runners (x86-64 and arm64) with Python 3.11, 3.12 or 3.13 as `python3`, such as `ubuntu-24.04`. `ubuntu-22.04` has an older one: run `actions/setup-python` before it there. On macOS and Windows runners it does not work.
- It runs OpenAunt from the commit you chose, without building it. On every run pip gets the `anthropic` package and what that needs from pypi.org into a new environment outside the repository, which is deleted afterwards. `action/requirements.lock` pins each package to one version and to the SHA-256 hashes of its files, so that the commit SHA fixes these as well.
- Nothing of the repository under review is imported or run, not even when the workflow has `PYTHONPATH`, `PIP_CONSTRAINT` or an entry of `PATH` that leads into it. This does not hold for a workflow that takes the Action from the repository under review, with `uses: ./`.
- Of the workflow's environment it uses only `PATH`, `HOME`, `LD_LIBRARY_PATH`, the usual proxy variables (such as `HTTPS_PROXY`) and certificate variables (such as `SSL_CERT_FILE`), `ANTHROPIC_BASE_URL`, and what GitHub sets. Set `ANTHROPIC_BASE_URL` to send the requests to the Claude API through a gateway of your own; it then receives the API key and the code. pip settings, such as a mirror, and other `ANTHROPIC_` variables have no effect.
- Findings at or above `comment-on` (default `major`) are posted inline on the changed lines. A later push does not repeat a comment already posted for the same file, line and category. A secret is matched by which secret it is as well, so a different secret on that line still gets its own comment.
- With a custom `github-token`, comments from earlier runs are not recognised, so every run posts again.
- One summary comment, updated on each push, holds the risk level, the findings not posted inline, skipped files and errors.
- The check fails when a finding is at or above `fail-on` (default `critical`). `model` and `effort` are also inputs.
- `exclude` takes `--exclude` patterns, one per line. `security-only: true` reports only security findings (default `false`).
- Only committed changes in the pull request are reviewed, and the model can read only files git tracks, not untracked files left by earlier steps. Pull requests from forks and from Dependabot are skipped, because GitHub does not give them secrets.
- To skip draft pull requests, add `if: github.event.pull_request.draft == false` to the `review` job and `ready_for_review` to the event `types`.
- `sarif-file` writes the findings to that path as SARIF, as `--sarif` does. The Action refuses to run if something already exists at that path, and it does not upload the file. Its output `sarif-written` is `true` when the file was written.

To show the findings in the repository's Security tab, add `security-events: write` to the workflow's `permissions`, set `sarif-file`, and upload the file in an extra step. Private repositories also need `actions: read` and GitHub's code security feature enabled.

```yaml
      - uses: GeneralSubhra/openaunt@<commit SHA>
        id: openaunt
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          sarif-file: ${{ runner.temp }}/openaunt.sarif
      # The SHA: git ls-remote https://github.com/github/codeql-action v4 'v4^{}' (the last line, if there are two)
      - uses: github/codeql-action/upload-sarif@<commit SHA>
        if: always() && steps.openaunt.outputs.sarif-written == 'true'
        with:
          sarif_file: ${{ runner.temp }}/openaunt.sarif
```

`always()` uploads the file even when the check fails, and the `sarif-written` part skips the step when no file was written, such as for a failed review or a pull request from a fork. Dismissing an alert there is handled by GitHub, not by OpenAunt.

To update the pinned packages, or after changing the dependencies in `pyproject.toml`, run `python action/lock.py` and commit `action/requirements.lock`. It takes the newest versions that `pyproject.toml` allows, asks only pypi.org and its file host, and prints what changed.

## The editor extension

`ide/vscode/` has an extension for Visual Studio Code. It runs the `openaunt` that you installed and shows the findings in the Problems panel: a secrets scan, the scanners without the OSV.dev lookup, and a review of your uncommitted changes with the model, which asks for confirmation the first time in each repository. It refuses to run a program that is located inside an opened folder or the repository around it, so that a repository cannot choose what runs.

It has not been run in a real editor yet, only in tests with a stand-in on Windows. It is not packaged or published. How to install and try it, and its limits, are in [`ide/vscode/README.md`](ide/vscode/README.md).

## How a review works

1. Plan: if there is more than one batch of files, the model reads the whole diff and lists possible cross-file problems. A `--full` review skips this when the files are over 200 KB in total.
2. Review: files are reviewed in batches of at most five files and 250 KB of diff, up to six batches at a time.
3. Verify: a second pass checks each finding against the code and drops the ones it cannot confirm.

The model has three read-only tools: read a file, search file contents, and list files. They only reach files in the repository that git tracks or would track.

## Exit codes

Of a review or a secrets scan:

| Code | Meaning |
| --- | --- |
| 0 | No finding at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on` |
| 2 | The review could not run, or part of it failed |

If part of the review failed and there is also a finding at or above `--fail-on`, the exit code is 1.

## Limits

- 50 files per review, or 200 files and 1.5 MB in total with `--full`, and 200 KB of diff per file. Anything over is listed as skipped.
- Deleted, binary and unreadable files, submodules, lockfiles and generated files (`.min.js`, `.min.css`, `.map`, `.snap`) are skipped and listed. So are conflicted files, but only with `--staged`.
- With `--staged`, the model's tools read the working tree, so line numbers can be off if a staged file also has unstaged edits. The same goes for `--full` and files with uncommitted edits.

What has not been verified, and what does not exist:

- Before the application got its present name, its tests ran on Linux, macOS and Windows with Python 3.12, and on Linux with Python 3.11. What came with the new name and since has been tested on Windows with Python 3.12 only: the choice of the provider, scans of any branch, indirect Python packages, the new quality rules, test code shown apart and the changes to the reports. Other versions of Python have not been verified. Apart from the tests, the dashboard has been used on Windows only.
- The GitHub Action in its Python form has only run under the earlier name, on small pull requests to this repository, on `ubuntu-24.04`. It has not run under the new name. `ubuntu-latest` has a newer Python than it accepts.
- No provider of models other than Claude has been tried, only stand-ins.
- The editor extension has not been run in a real editor.
- No real domain discovery has been run.
- Signing in to GitHub has been tested in the Python dashboard only with a stand-in for GitHub.
- Triage and the security audit have been run with the real model only outside the dashboard, on small samples with planted weaknesses. In the dashboard they have been tested with a stand-in for the model.
- The dashboard has not been tested in Firefox or Safari, or with a screen reader. How GitHub shows a pre-filled issue has not been tried.
- There is no active security testing: nothing sends attacks, guesses credentials or exploits a weakness.
- The dashboard is for one user on one computer.

## Development

```sh
python -m pip install -e .
python -m unittest discover -s tests
```

The tests need no API key. Where a test needs a provider of models or GitHub, it uses a local stand-in. The whole suite can take more than half an hour; `-p test_cvss.py` runs one file.

- `openaunt/cli.py`: the command line. `gitdiff.py` collects the changes, `review.py` runs the review, `tools.py` has what the model may read, `secretscan.py`, `sarif.py` and `github.py` the secrets scan, the SARIF output and the pull request comments.
- `openaunt/llm.py` and `chat.py`: the providers of models. `legacy.py`: the names from before the application was renamed, which still work.
- `openaunt/scanners/`: the scanners that work without the model.
- `openaunt/audit.py`, `triage.py`, `dast.py`, `recon.py`, `coverage.py`, `cvss.py`, `assessment.py`: the security audit, the triage, the web checks, the discovery, the coverage reports, the CVSS scores and the assessment reports.
- `openaunt/ui/`: the dashboard. `server.py` starts with a description of its API, and `public/` has the page.
- `action.yml` and `action/`: the GitHub Action and its pinned packages. `ide/vscode/`: the editor extension, with its own tests. `tests/`: the tests of the tool.

## Renamed from OpenCAnt

The tool was called OpenCAnt, its command and Python package `opencant`, and its repository `GeneralSubhra/codecant`. They are now OpenAunt, `openaunt` and `GeneralSubhra/openaunt`. Everything that the tool writes and shows has the new name, with one exception: the web check still calls itself `opencant-passive-check`. The rule ids of the scanners, such as `OC-AP-PY-001`, did not change.

This keeps working without any action. Where both names are there, the new one counts:

- The command `opencant` and `python -m opencant`, such as in git hooks.
- The environment variables that start with `OPENCANT_`. One under the new name counts also when it is empty.
- Your data. The first start of the dashboard copies the old data directory, `%APPDATA%\opencant` or `~/.config/opencant`, to the new one and says so. The old one stays as a backup, and what the old version still writes there is not taken over, so stop a dashboard of the old version first. If the copy fails, the old one is still used. With `OPENAUNT_HOME` or `OPENCANT_HOME` set, nothing is copied.
- The folder `.opencant/` in a repository, as long as there is no `.openaunt/`. The two are never mixed. When you save rules or learnings in the dashboard, it writes both files to `.openaunt/` and leaves the old folder as it is.
- The markers `opencant:allow-secret` and `opencant:ignore` in code.
- The comments of earlier runs on open pull requests: they are updated and not posted again.
- Verified sites. A DNS record at `_opencant-verify.<domain>` or a file at `/.well-known/opencant-verify.txt` still counts, also when it is looked for again after 30 days, and for a domain discovery. New sites are told the new names.
- Scripts that send the token of the dashboard as `X-OpenCAnt-Token`, what the browser remembers of the dashboard, and the `opencant.*` settings of the editor extension.

Three things you have to do yourself, if they apply to you:

1. Change `uses: GeneralSubhra/codecant@…` in your workflows to `GeneralSubhra/openaunt`. GitHub does not redirect it, so those workflows fail until then.
2. Rename `.opencant/` to `.openaunt/` and the markers in your code when it is convenient. A later version can drop the old names.
3. If a firewall lets the web check through by its name, allow `openaunt-passive-check` as well. A later version will use that name.

The rule ids in SARIF files now start with `openaunt/` instead of `opencant/`, so change filters that name them.

GitHub does not carry code-scanning alerts over that were uploaded under the old name of the tool: they are listed as those of another tool, and alerts that you dismissed there come back as new ones.

## License

[MIT](LICENSE)
