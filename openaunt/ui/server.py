"""
OpenAunt's local dashboard: a JSON API and the static files in public/.

Every /api/ request needs the header `X-OpenAunt-Token`, whose value is in the fragment of the
printed URL (`/#token=...`). An `Origin` header must name this server. POST, PUT and DELETE also need
`Content-Type: application/json` and a `Content-Length`; where no request body is listed, send none or `{}`.
Unknown body fields are a 400.
An error is `{error: "<message>"}`: 400 bad input, 401 token, 403 refused, 404 not found,
405 method, 408 too slow, 409 conflict, 411 no Content-Length, 413 too large, 414 and 431 address or headers
too large, 415 wrong type, 500 failure (details in the terminal), 505 HTTP version.
The /api/github paths add `code` for what went wrong with GitHub, and also answer 429 and 502. A check of a web site also answers 429, and 409 with the
code target_unverified. So does a discovery, with the code domain_unproven.
Any path can answer 409 with the code damaged_file and `file`, the name in the data directory of a file that cannot be read as what it should be. A GET
leaves it as it is. A request that writes the file puts the old one aside first. A list of many files goes on without a damaged one.
Dates are ISO 8601 in UTC, or null. git commands can make any request take a few seconds.
A connection carries one request. The server keeps 64 at a time and closes any more at once.

Repo     {id, source: "local"|"github", path, name, language|null, sizeKb, branch|null, updatedAt|null, lastScanAt|null, addedAt, missing}
         sizeKb is git's object store on disk; branch is null when HEAD is detached;
         missing is true when the path no longer holds the repository.
         With source "github" also {fullName, private, fork, archived, defaultBranch, htmlUrl, downloaded}. Then language,
         sizeKb and updatedAt (the last push) are what GitHub says, name is fullName, branch is defaultBranch, missing is
         false, and path is <dataDir>/clones/<id>: the dashboard's own copy, there when downloaded is true.
         Also trackedBranch|null, see "Branches".
Finding  {file, line, severity: "critical"|"major"|"minor", category: "bug"|"security"|"performance"|"quality",
         title, body, kind, key, fingerprint?, rule?, cwe?|null, snippet?}
         Only secrets have a fingerprint. Text in it can contain anything: never render it as HTML.
         kind is one of pentest (the security audit, see Audit; never in a scan or a gate), secrets, sast (static analysis), iac (infrastructure files), sca (vulnerable dependencies), licence,
         supplychain (where dependencies come from and what they run; off in scans from before it existed), crypto (weak cryptography), complexity, docstrings (missing documentation), deadcode, duplicates, ai (the model).
         key remembers the state of a finding from scan to scan; findings that are the same thing share it. sast, iac, supplychain and crypto have rule, cwe
         and snippet; docstrings, deadcode and duplicates have rule only. sca and licence also have {package, version, ecosystem,
         dev, direct: boolean|null}, sca {advisory, aliases, fixedVersions, malicious, published|null, exploit?: Exploit}, licence {licence|null, licenceClass}.
         Both can have Resolved.
         Exploit = {kev: {added, due|null, ransomware: boolean}|null, epss: 0 to 1|null, percentile: 0 to 1|null, asOf}: what the local copies of the CISA list of exploited vulnerabilities and of EPSS
         say, with days as dates. Without the field there was no such data at the time of the scan: that is unknown, not "not exploited".
         With kev and epss both null there is no data for this advisory: it has no CVE id, or neither list has it.
         sast can have confidence: "high"|"medium"|"low", which the page calls "Input traced", "Pattern or partly traced" and "Likely safe", and trace: [{file, line, what}], at most 10 steps of data from its source to the dangerous call. Findings of earlier scans have neither.
         sast, iac, supplychain and crypto also have digest, a hash of all that the finding is about, and supplychain can have subject, a hash of the whole command or of all packages it is about. No page shows them.
         triage, when present, is {verdict: "real"|"false_positive"|"uncertain", reason, confidence: "high"|"medium"|"low"}: what the model said about it in a
         triage of its scan, see Triage. It is a label: the state, the severity, every count and the gates are the same with and without it.
         secrets, sast and crypto findings have context: "test"|"source", where the file is by the rule that all scanners share: is_test_code() in openaunt/scanners/docstrings.py. A secret in
         test code can also have fixture: "allow-marker"|"documentation-example"|"placeholder"|"no-key-body"|"unsigned-token"|"scanner-test", why it is taken for a made-up one: see fixture_reason() in openaunt/secretscan.py.
         An open finding with context "test", and of the secrets only one with fixture, is "in test code": it is counted and listed apart, and in no number of open findings, no dashboard and not
         among the current findings. That says where it is and not that it is false. Findings of earlier scans have neither field and count as open.
Shown    a Finding with {state: "open"|"dismissed"|"false_positive"} and, when not open, {reason|null, note|null, stateAt}
         reason is one of fix_in_progress, accepted_risk, not_a_problem, inaccurate, other. note is plain text. The state of a finding of an audit counts
         only for the title that it had then. An open one with a note has the key of one that was set aside under another title.
Run      {id, repoId, kind: "review"|"secrets"|"audit", did, usedModel: boolean, options, startedAt, finishedAt|null, status: "running"|"done"|"failed",
         progress: [string], findings: [Finding], skipped: [{path, reason}], errors: [string],
         counts: {critical, major, minor}, risk: "High"|"Medium"|"Low"|null}
         did is what the run was: full (every scanner, without an answer of the model), full_ai (with the review by the model), review_changes, review_pull, review_commits,
         secrets or audit. usedModel is whether the model gave an answer, and while it runs whether it was asked for. See what_it_was() in scans.py.
         counts are on the scale of the quality gates for all kinds. tally has the same findings on the scale of each kind, as the pages show them: {packages: {malicious, critical,
         high, medium, low, none}, others: {critical, major, minor}}, packages for the findings about vulnerable packages. See shown_severity() in scans.py.
         options is {mode, base?, exclude} and, for a review, also {securityOnly, model, effort|null}.
         provider, when present, is {id, label, host}: where the requests to the model went. Runs of earlier versions, which knew only Claude, do not have it. A Triage has it too.
         For a GitHub repository mode is "full" for secrets, and a review has, instead of mode, {target: "pull", number, base}
         with the base branch, or {target: "commits", count}. A full scan is a run of every scanner on every tracked file, and of a review
         by the model: mode "full" in a local repository, {target: "full"} in a GitHub one. Its options also have {scanAiReview, scanOsvLookup, scanLocalAdvisories, scanResolveUnpinned}.
         The scanners read the files as they are, the model those of the newest commit.
         A full scan also has {kinds, errorsByKind: {<kind>: [string]}, skippedByKind: {<kind>: [{path, reason}]}, facts}. kinds are those it has
         an answer for: not one whose scanner failed. errors has all errors in one list. It is "failed" only when it has no kinds at all, so a
         "done" one can lack the review, as without an API key. Scans of earlier versions lack these four.
         summaries, when present, is what a scanner counted, by kind: {sca: {vulnerablePackages: {critical, high, medium, low, null}}} after a lookup.
         findings has at most 5,000 of a kind, the most severe ones. What two scanners see on one line is there once.
         The findings of a run, its counts and its risk are what it found then, whatever their state is now.
         headSha, when present, is the commit that the review of a pull request looked at.
         commit, branch|null and totals: Totals, when present, are what a full scan looked at. Other runs have the first two as well, except for the review of a pull request, and
         earlier versions stored them for full scans and audits only.
         workingTree is true for a run on the working tree of a local repository, and a full scan of it has uncommitted: boolean, whether there was anything that is not in the commit.
         options.branch is there when the run read a branch that is not checked out, or not the default one on GitHub. options.scope: {include: [pattern], exclude: [pattern]} is there
         for a partial scan: a full scan that read only these files. See "Branches".
         triage, when present, is the newest Triage of a full scan.
         skippedMore, when present, is how many skipped files are not in skipped, which has at most 500 of a "full" scan.
         A "done" run with errors is incomplete: part of the review failed. A "failed" run can still
         have findings (secrets, when the model could not be reached). risk is null when nothing was
         assessed. finishedAt is null while running, and when the server stopped during the run.
         advisorySources, when present, is what a full scan with scanLocalAdvisories looked up in: [{name, updated, asOf|null, ageDays}], of the ecosystems of its packages and of kev and epss, by the day of the scan.
         hasRelations is true for a full scan that stores which package needs which.
         An audit is a run too, with other options and more fields: see Audit.
Config   {securityOnly: boolean, exclude: [string], model, effort, scanAiReview: boolean, scanOsvLookup: boolean, scanLocalAdvisories: boolean, scanResolveUnpinned: boolean, coverageTarget: number}: the
         settings of a repository, false, [], "", "", true, true, false, false and 80 at first. "" means the default in /api/state. coverageTarget is a percentage
         from 0 to 100 with at most one decimal. With scanLocalAdvisories a scan with scanOsvLookup sends nothing for it and asks the database on this computer: see /api/advisories. The others are about full scans: whether the model reviews the code, which needs an API key and costs money, whether the names and versions of
         the packages in the lock files go to OSV.dev to look up known vulnerabilities, and whether unpinned Python requirements are resolved, and what those packages need is followed, to the
         newest matching releases of that day for a stated target environment. For that the names and versions of all these packages go to pypi.org, which also gives licences. It is skipped when
         the repository shows another package index. The result is what a new installation would most likely get, not what is deployed.
Totals   {files, bytes, lines, skipped: {<reason>: <number of files>}}: what a full scan sends to the model, and what it leaves out.
Scan     {runId, startedAt, finishedAt|null, status, branch|null, commit|null, files|null, lines|null, reviewed: null or {files, lines, skipped}, model|null, provider|null: those of the review, skippedCount|null, exclude, counts, tally: as in Run,
         securityCount, qualityCount, aiSecurity, aiQuality, risk|null, errorCount, gateStatus: "passed"|"failed"|"not_judged"|null, security: Score}: a full scan. The counts and the risk are about its findings that are open now.
         securityCount is the number of secrets, sast, iac, sca, licence, supplychain and crypto findings, and of the ai ones in the category security,
         qualityCount that of all others. aiSecurity and aiQuality are the ai ones of these two. gateStatus is that of its newest GateResult, null without one. files and lines are the text files that the scanners read,
         null in scans of earlier versions, and reviewed is what the model got, null when it did not review. skippedCount is what a review leaves out, also when there was none. The fields that can be null are so until the run ends, or when it failed early.
         Also workingTree: true and scope, as in a Run, when they apply.
Score    {score: 0 to 100|null, grade: "A" to "F"|null, items: [{reason, points}], missing: [{kind|null, why}]}: the security score of a full scan, from its findings about security that are open now,
         licences among them. The grade is by the table and the levels of the assessment reports, and each has a range: A 100, B 80 to 99, C 60 to 79, D 40 to 59, E 20 to 39, F 0 to 19. items
         are what took points away, and score is 100 without them, or notes with 0 points: about the AI review when it was not part of the scan, and about supply-chain checks in scans of earlier
         versions. "not checked: ..." is a part that the scan left out, also by exclude: with one the score is 99 at most, so never an A. One about generated files, or about what the format of a lock file never says, has no points and leaves the A, as has "N findings left out by an openaunt:ignore comment: ...", which is always there when there are any. Without the whole answer of every other check of security, or of an AI review that was part of the scan, score and grade are null, missing says why, and items
         are what was found so far. That of a repository is the one of its latestScan. See score.py.
Pull    {repoId, repoName, number, title, author|null, baseRef, headRef, draft, updatedAt|null, htmlUrl|null, headSha|null, review: null or
         {runId, status, startedAt, finishedAt|null, counts, risk|null, errorCount, headShaReviewed|null, stale: boolean|null}}
         review is the newest review run of the pull request. stale is true when the pull request has another newest commit
         than the one reviewed, and null when either is not known. Text from GitHub is untrusted, like findings.
Summary  a Run without findings, skipped, errors, progress and what else is long, plus {repoName, errorCount}
Job      {type: "run"|"scan"|"triage", startedAt, repoId|null, runId|null, done, total}
         What runs now; done and total count repositories. For a triage runId is the scan.

"Current findings" of a repository, without the ones that are dismissed or false positives: for each kind those of the newest "done" full scan
that has an answer for it: one that was made without the review by the model has none for ai, nor one without the lookup for sca. A newer review of changes or secrets run adds what it found, except that a secrets run of every file (mode "full")
takes the place of the secrets of the scan. Without a full scan they are those of the newest review, and of the newest secrets run
if that is newer. Where two report the same thing, it is there once, as the secret. Those of the newest "done" audit are added, whatever its age. When
it is partial, those of the audits before it are too, up to one that is complete, unless a newer one reports the same key.
Only runs of the tracked branch count for them, and neither a partial scan nor the review of a pull request does.
Everything that counts or lists findings below is about open ones, unless it is about a single run or asks for a state.

"Branches". Each repository has one tracked branch. The current findings, and with them the Overview, the Hotlist, the inventories, the gate results and the reports, are from
its runs only. At first it is the default branch on GitHub, and for a local repository that of its first full scan, or before that of its first audit, or what was checked out when it was
last looked at. The state of a finding counts on every branch, by its key. A run that does not say its branch, of an earlier version, was of the default branch, or counts for the first tracked one.
The branch that is checked out in a local repository is read as it is on disk. Any other is read from an export of its newest commit to <dataDir>/exports/<runId>, at most 50,000 files and 1 GB,
which is deleted when the run ends. Nothing in the repository or its .git is written. On GitHub the default branch has the copy, and any other one its own
in <dataDir>/branches/<id>/<hash of the name>, with its newest commit only. The five used last are kept. A partial scan always reads an export, which has only the files of its scope.

A list in pages takes ?page=<number, default 1>&search=<text>&sort=<name>, and answers with {page, pages, total} beside its rows. A page past the end
gives the last one. search ignores case. A "-" before the name of a sort reverses it. Sorting by severity puts the most severe first.

GET    /api/state                {version, dataDir, hasApiKey, job: Job|null, defaults: {model, effort}, efforts: [string],
                                 scanLimits: {files, bytes}, ai: Ai|null}: the most a full scan sends.
                                 hasApiKey is about the provider in ai: whether it has a key, or needs none. For Claude an `ant auth login` also works without it.
                                 ai is null when the stored choice cannot be used; GET /api/profile then says why. With ?repo=<id> it is that for this repository.
Ai       {provider, label, host, model, effort|null, tools: "yes"|"no"|"unknown"}: where the AI features send code, as chosen in the profile. defaults and efforts are those of Claude.
         A review or an audit is a 409 when tools is "no". Before a choice was saved the model and effort of a Config count, and after that they do not.
GET    /api/profile              {saved: boolean, problem|null, choice: Choice, test: Test|null, place|null, providers: [Provider]}. place is "<label> at <host>", and problem why the choice
                                 cannot be used.
Choice   {provider, model, effort, baseUrl, keyVariable}: each a text, and "" for what the provider decides.
Provider {id, label, address, needsAddress, ownAddress, example, keyVariable, ownVariable, keyNeeded, keyInEnvironment, keyInSession, listsModels, noList, modelLabel, defaultModel, suggestions: [string],
         efforts: [string], defaultEffort, note}. No answer ever has a key: keyInEnvironment and keyInSession are only whether there is one. ownVariable: the name can be chosen. ownAddress: there is an address, and another one can be given.
Test     {at, reached: boolean, tools, schema: "yes"|"no"|"unknown", format: "schema"|"json"|"text", error|null, inputTokens, outputTokens}: what the last test of this choice found. format is how
         answers in JSON are asked for from then on.
PUT    /api/profile              a Choice, in which all but provider and model can be left out: the answer of GET. Any change drops the test. 400 for an address that is neither https nor
                                 http on this computer, or that has a password, a query or a fragment.
POST   /api/profile/key          {provider, key}: {provider, keyInSession: true}. The key stays in the memory of the server until it stops, and counts before the one in the environment.
DELETE /api/profile/key          {provider}: {provider, keyInSession: false}
POST   /api/profile/models       {provider, baseUrl?, keyVariable?}: {models: [string]}, asked from the provider with its key, and kept for ten minutes. 409 without a key, 502 when it fails.
POST   /api/profile/test         sends one small request to the stored choice, which costs a few tokens: the answer of GET, with the test. 409 before a choice was saved.
GET    /api/advisories           ?used=true: {file, oldDays, ecosystems: [{name, bytes, records, updated|null, ageDays|null, used?: boolean}], exploitation: {bytes, updated|null, ageDays|null, asOf|null}, hosts: [string],
                                 job: UpdateJob|null}: the local advisory database. bytes is about how much a first download is, as measured in 2026. used: whether the newest scan of a repository has such packages.
                                 Nothing is sent for this.
UpdateJob {status: "running"|"done"|"failed", startedAt, finishedAt|null, ecosystems, bytes, progress: [string], errors: [string]}: the last update since the server started. bytes is what it got so far.
GET    /api/advisories/update    {job: UpdateJob|null}
POST   /api/advisories/update    {ecosystems: [name]}: 202 {job}. Downloads the advisories of these ecosystems, or what changed in them, and the data about exploitation. 409 while an update runs.
GET    /api/repos                {repos: [Repo]}, in the order they were added
                                 ?details=true adds to each {latestScan: Scan|null, scanState: "done"|"running"|"failed"|"never"}: the newest finished full scan, and how the
                                 newest one is, which can be another. This reads the runs of every repository.
POST   /api/repos                {path}: an absolute path in a git work tree; its root is registered.
                                 Network (\\\\server\\share) and device paths are a 400.
                                 201 {repo: Repo}; 409 if already registered
DELETE /api/repos/:id            {}; forgets the repository, the states of its findings, its lists of packages and cryptography, its gates and its
                                 coverage uploads; leaves it and its runs, with their gate results, on disk; 409 while it is being scanned.
                                 The copy of a GitHub repository is deleted; 409, and nothing happens, when path is not that copy.
PUT    /api/repos/:id            {trackedBranch}: {repo: Repo}. 404 unless there is such a branch or a scan of one
GET    /api/repos/:id/branches   ?search=&refresh=true|false (default): {branches: [{name, commit, default: boolean, tracked: boolean, scanned: boolean}], matching, total, readAt, trackedBranch|null,
                                 workingTree: null or {branch|null, commit|null}}: at most 500 of matching, those that the search is in, of total. default is for the default branch on
                                 GitHub, or the one that is checked out; scanned for one with a stored finished scan. The names are what git has: anything can be in them.
                                 GitHub is asked with git, and its answer kept for two minutes. With refresh it is asked again, but not within ten seconds: readAt says when it was.
                                 workingTree is null for a GitHub repository. commit is null before the first one.
GET    /api/repos/:id/scan-plan  ?branch=&include=&exclude=&scanAiReview=&scanOsvLookup=&scanLocalAdvisories=&scanResolveUnpinned=, include and exclude with one pattern on a line: what a full scan with these
                                 would do. {branch|null, commit|null, clean: boolean|null, files: null or {selected, total, commit|null}, same: null or {runId, at, errorCount}}.
                                 clean is whether a working tree has only what is in its commit. files is how many tracked files the scope and the exclusions of the Config leave,
                                 from the lists of git, without reading any file: null for a branch that is not downloaded, and of another commit than that of the branch when the copy is older.
                                 same is the newest finished scan of the branch, when that was of this commit with the same options, scope and exclusions, and without uncommitted changes.
POST   /api/repos/sync           reads language, size, branch and last commit again.
                                 {repos: [Repo], failed: [id]}; failed ones are neither missing nor readable by git.
                                 For GitHub repositories it asks GitHub and leaves the copies alone; failed when that fails.
POST   /api/repos/:id/runs       {kind, mode?: "working"|"staged"|"base", base?, exclude?: [string],
                                 securityOnly?: boolean, model?, effort?}
                                 exclude patterns are relative to the repository root, without "..";
                                 mode defaults to "working"; base is required with mode "base" and refused otherwise;
                                 securityOnly, model and effort are refused for kind "secrets".
                                 202 {runId}; 409 while a job is active. A review calls the model and costs money.
                                 A GitHub repository takes {kind: "secrets", mode?: "full", exclude?}, which scans every tracked
                                 file of the default branch, or {kind: "review", target: "pull", number, ...} or
                                 {kind: "review", target: "commits", count: 1 to 50, ...} with exclude, securityOnly, model and
                                 effort as above. "commits" are the last ones on the default branch, or all but the first
                                 if there are fewer. Rules and learnings come from the base. The run first
                                 downloads or updates the copy. Also answers with the GitHub codes below.
                                 {kind: "review", mode: "full"}, or {kind: "review", target: "full"} for a GitHub repository, is a full scan,
                                 and also takes scanAiReview, scanOsvLookup, scanLocalAdvisories and scanResolveUnpinned.
                                 It takes branch and scope?: {include?: [pattern], exclude?: [pattern]} too: only the files that match any of include, or all without one, and none of exclude, in addition
                                 to the exclusions. At most 50 patterns of 200 characters in each, which mean what the exclusions do. 400 when they select nothing. See partial scan in "Branches".
                                 A secrets run takes branch as well, in a local repository with mode "full", which is only for that. Without branch it is the default branch on
                                 GitHub, or what is checked out. 404 when there is no such branch now, 413 when the files are too many or too large to export.
                                 A review takes exclude, securityOnly, model and effort from the Config of the repository
                                 where the body does not have them, and a secrets run exclude.
GET    /api/repos/:id/full-preview
                                 {downloaded: true, branch|null, commit|null, totals: Totals, limits: {files, bytes}, aiReview, osvLookup, localAdvisories, resolveUnpinned, osvPackages,
                                 indexLookups: {unpinned, pinned, overLimit, osvMore}}:
                                 what a full scan with the exclusions of the Config would send, from what is on disk now. aiReview, osvLookup, localAdvisories and resolveUnpinned
                                 are the three settings of the Config; totals is what would go to the model, and osvPackages the number of packages
                                 whose name and version would go to OSV.dev, if they are on. indexLookups has the requests to pypi.org, if that is on: those for a name without
                                 a version and for a pinned package, and the packages over the limit, which are not asked about. osvMore is about how many more packages OSV.dev then
                                 gets, as these are only known after they are resolved. {downloaded: false, aiReview, osvLookup, localAdvisories, resolveUnpinned}
                                 for a GitHub repository without a copy, which this does not download.
                                 ?branch= is for another branch. It is {downloaded: false, branch, ...} without a copy of it, in a local repository with
                                 {commit, export: {files, bytes}} for its files, which are exported first.
GET    /api/repos/:id/scans      {scans: [Scan], latest: Scan|null, trackedBranch|null, branches: [{name|null, tracked: boolean, scans: number, newest: Scan|null}]}: the stored full scans of all
                                 branches, newest first, and the newest "done" one of the tracked branch, which is not partial. branches are those that have scans, the tracked one first, each
                                 with its newest one that is "done" and not partial.
GET    /api/repos/:id/scans/:runId/report
                                 {scan: {runId, status, branch|null, commit|null, startedAt, finishedAt|null, files|null, lines|null, codeLines|null,
                                   reviewed: null or {files, lines, skipped}, options, advisorySources: as in a Run or null, gateStatus: as in Scan, errors: {<kind>: [string]}, skipped: {<kind>: [{path, reason}]},
                                   triage: Triage|null},
                                 kinds: [{kind, status: "done"|"failed"|"off"|"running", open, bySeverity: {critical, major, minor}, falsePositives, dismissed, extra,
                                   testCode?: {critical, major, minor}|null}],
                                 totals: {security, quality}}. kinds has all, in the order above. files and lines are the text files
                                 that git tracks, reviewed what the model got, null when it did not review. status "off": it was not asked for. extra is {healthyPackages|null} for sca,
                                 null when that is not known; {packages|null} for licence, both counting package versions; {byRating: {fix-now, plan-migration,
                                 not-assessed, no-issue}|null, callSites|null} for crypto; and {} for the others. healthyPackages are those that OSV.dev was asked about and has no advisory for. sca also has
                                 uncheckedPackages, those that it was not asked about, such as from another registry, and crypto testCallSites, those of callSites in test code: only when there are any.
                                 testCode is there for secrets, sast and crypto: the open findings in test code, which open and bySeverity leave out, null when the scan does not say where its findings are. codeLines are the lines that are neither blank nor
                                 only a comment, of the files in the languages that the scanners read, without test code and what is vendored or generated. null in scans of earlier versions.
                                 Beside these summaries: {sca: null or {malicious, critical, high, medium, low, none}, duplicates: {blocks, lines}, resolution}. resolution: null unless the scan had scanResolveUnpinned and
                                 a list of packages, else {packages, on: [day], unresolved: [{reason, count, places: [{file, names|null}]}], isCut, followed}: the package versions that it resolved, and the requirements that it did not.
                                 followed is null or {on, targets: [{environment, basis}], named, indirect, conflicts, notApplicable, notFollowed: {<reason>: number}, isComplete}, about what the named packages need in turn. sca: the vulnerable package versions that the scanner counted, whatever their state is now, each once under its highest four-level severity, or under malicious; none has no such severity.
                                 It is null for a scan without a lookup or of an earlier version. duplicates: {blocks, lines, linesAllCopies, linesOneCopy}, the open blocks, the lines of
                                 all their copies but the first, those of all copies, and those of one copy of each block. complexity: {complex, long} and docstrings: {function, method, class}, the open ones of each
                                 sort. A long function is one that is reported for its length only. These two are missing for scans of earlier versions.
                                 And {vulnerable: {packages, advisories, byLevel: {malicious, critical, high, medium, low, none}}}, about what is open now. These two numbers mean the same in every
                                 answer: packages are package versions with at least one open advisory, each once whatever number of lock files and repositories has it, and byLevel under
                                 the highest. advisories are the open findings about them, so an advisory counts once for each lock file with the package.
                                 This and the next three are a 404 for a run that is no full scan.
GET    /api/repos/:id/scans/:runId/findings
                                 ?kind=&state=open (default)|false_positive|dismissed&group=none (default)|rule&rule=&search=&sort=&page=
                                 none: {findings: [Shown with rule], ...}, 100 on a page, by severity, file and line; sort: severity, file, title, rule.
                                 rule: {groups: [{kind, rule, title, cwe|null, severity, count, findings: [Shown]}], ...}, 50 on a page, by severity,
                                 then count; sort: severity, count, title, rule. findings has the first 100 of count: ask for ?rule= to get all.
                                 rule is that of the scanner, or what stands for one: the kind of secret, the advisory, the licence, complexity,
                                 or the category of an ai finding. search looks in rule, title and file.
                                 With &kind= the group can also be file or title: the same rows for each file, whose path is the title and whose rule is null, or for each title.
                                 &file=, &title= and &rule= give the findings of one group, &severity= and &owasp= those with this severity or category of weakness,
                                 &include= and &exclude=, each with one pattern on a line, those in some files: at most 50 patterns, which mean what the exclusions of a scan do.
                                 state=open leaves out the findings in test code, and state=test_code has the open ones there. state=aside is for both states that are not open, and with it &decision=dismissed|false_positive keeps those with one of them. The sorts lines and copies are for duplicates.
                                 &details=true adds affects: {findings: number, places: [{file, line}]} to each finding, all that have its key and so get a state together, with the first 20
                                 places, and to a group affects, the number for all its keys. An advisory of a package and a licence have it too, or null.
                                 It also adds to each finding {rule, why, place|null, fix|null, owasp|null, measures|null, confidenceWhy? (why the confidence is low)}: the parts of its body, that is the explanation, what is about this
                                 place only and what to do; the category of the weakness in the OWASP Top 10; and {name, complexity?, lines?} of a complex or undocumented function, or
                                 {lines, copies, places: [{file, line, end}]} of a duplicated block, with at most six places. A group gets those of why, fix and owasp that all its listed findings share.
                                 It also adds {matching, of: number, choices: {severity|state|triage|rule|owasp: [{value, title?, count}]}}: how many findings pass the filters, of how
                                 many of this kind and state, and the values that those have. With &kind= also funnel: {found, testCode, open, judged, notFalsePositive|null, severe}, whatever the filters: all
                                 findings of the kind, the open ones in test code, the other open ones, and of these the ones with a verdict of a triage, the open ones without the verdict false_positive (null when no
                                 finding of the kind has a verdict), and the critical and major ones of these, or without a verdict of the open ones.
                                 &relation=direct|transitive|unknown keeps the findings about packages with this relation, and choices has relation when some have one: see Relation.
                                 &triage=real|false_positive|uncertain|none keeps those with this verdict, none those without one. &hideFalsePositives=true leaves
                                 out those with the verdict false_positive, and adds {hidden: number}, how many of the findings asked for that were.
GET    /api/repos/:id/scans/:runId/triage/preview
                                 ?maxRequests=<1 to 60, default 20>: what a triage with this budget would send, without calling the model. {eligible, notEligible: [{kind, count,
                                 why}], untriaged: [{key, why}], requests, maxRequests, inputCharacters, decided, limits: {maxRequests: {minimum, maximum, default}}, model, ai: Ai, isNewest, commit|null}.
                                 The first six are of preview_triage() in openaunt/triage.py: untriaged are eligible findings that no request would have, and requests is
                                 without those sent again after a failure. decided counts findings that are not open, which are left out. commit is the one the
                                 files are at now: the model gets the code as it is now. isNewest is false for a scan that cannot be triaged, see below.
                                 One git command runs for each file with a finding, so this can take seconds. 409 when the files are not there.
POST   /api/repos/:id/scans/:runId/triage
                                 {maxRequests?}: 202 {jobId}. The model judges the open findings of the scan, the most severe first, by the code around each. It costs money. 409
                                 without a key for the chosen provider, or for Claude a saved sign-in, while a job is active, of any kind, and when this is not the newest "done" scan of its branch with this scope.
                                 The code is read from what the scan was of. When that is gone, here and in the preview, it is a 409 with the code copy_gone: another branch is checked out now, the copy of a
                                 branch on GitHub was deleted to make room, or the scan read an export.
                                 A verdict replaces an earlier one of the same finding; findings that this triage did not judge keep theirs. A new scan has none.
                                 A finding whose line is not what the scan found any more is not sent, nor one that is set aside before its batch.
GET    /api/repos/:id/scans/:runId/triage/:jobId
                                 {job: {id, state: "running"|"done"|"failed", batches: {done, total}, requests, maxRequests, triage: Triage|null}}. total is 0 until the first
                                 batch starts. triage is null while it runs. 404 for one that a later triage of the scan replaced.
Triage   {id, startedAt, finishedAt|null, status: "running"|"complete"|"partial"|"failed", model, batches: {done, total}, counts: {real, false_positive, uncertain}, untriaged:
         {count, reasons: [{why, count}]}, usage: {requests, maxRequests, inputTokens, outputTokens}, errors: [string]}: one triage, kept with its scan.
         counts are of the verdicts that it gave. complete: every eligible finding has one. failed: it gave none, or the server stopped.
         The report has the newest one that gave a verdict. A later one that runs, failed or gave none is then its lastAttempt: Triage + {reason|null}, and changes nothing else.
         In a Run it is the other way round: triage is the newest one, and then has the one before as earlier.
GET    /api/repos/:id/scans/:runId/packages
                                 ?tab=vulnerable (default)|conflicts|healthy|dismissed&search=&sort=&page=: {packages: [Package], lookedUp, ...}, 100 on a page.
                                 conflicts has those without an advisory of which requirements exclude the version. When no version satisfies them it is "", and nothing was looked up.
                                 vulnerable has an open advisory, dismissed only ones that are not open. lookedUp is false when nothing was asked of OSV.dev,
                                 which leaves all in healthy. search looks in name, version, licence, files and advisories;
                                 sort: name, ecosystem, file, severity, vulnerabilities. 404 when the scan could not read the lock files.
                                 &dev=true|false and &direct=true|false|unknown keep the packages with this value, &include= and &exclude= those with a lock file in these paths, as for
                                 the findings. &details=true adds {matching, of, choices} as there, the fields for it below, the filters &level=malicious|critical|high|medium|low|none
                                 and &fix=true|false, &relation= as for the findings, and the sorts level and advisories (by advisoryFindings).
GET    /api/repos/:id/scans/:runId/graph
                                 ?file=&package=<ecosystem>|<name>|<version>: {files: [{file, status, packages, vulnerable}], graph: Graph|null}. files are the lock files, those with the most
                                 vulnerable packages first, and graph is of the first one or of file. With package only the files that have it are there. status: "recorded", "not_recorded" (the lock file does
                                 not say which package needs which, or none needs another) or "older" (the scan is of a version that did not store it). 404 without a list of packages, or for another file. Without a file files is empty and graph null
         Graph   {file, status, packages, vulnerable, nodes: [{ecosystem, name, version, direct|null, dev, level|null, advisories, needs: [index]|null, needsMore?, notListed?}], moreNodes,
                 targets: [{node: index, paths: [{nodes: [index], leftOut}], morePaths}], moreTargets}. targets are the package or the vulnerable ones, at most 100, the most severe first, and paths the shortest ways to it from
                 a package that the project names itself, or that nothing in the file needs, at most 5. A path has at most 12 packages: leftOut is how many are missing in its middle.
                 needs is null when the file does not say it, and notListed is the number of needs that are not in the file. There are at most 10,000 nodes with 50,000 needs together: moreNodes packages
                 and needsMore needs are not in the answer.
GET    /api/repos/:id/scans/:runId/export
                                 ?format=json|sarif|html|cyclonedx|openvex: a file. json is as from openaunt scan --json, and each finding has its state. sarif and html have the open findings.
                                 cyclonedx is the SBOM with VEX. A false positive about an advisory is a decision there, as are those in .openaunt-vex.json of the repository as it is now. Every other
                                 vulnerability is in_triage, also a dismissed one. Each decision says which of the two it is from: in a property openaunt:decision-source, or in status_notes. When that file cannot be read because the files of the scan are gone, the document says so. 409 for a scan that is not "done", for VEX
                                 without a lookup of vulnerabilities or with a .openaunt-vex.json that is not valid, and for openvex without a vulnerability
GET    /api/repos/:id/scans/:runId/licences
                                 ?tab=attention (default)|healthy|dismissed&search=&sort=&page=: {licences: [Licence], ...}, 100 on a page.
                                 sort: name, ecosystem, file, licence, class, which is the default: copyleft, unknown, none, permissive. Python lock files record no licences: these have licence null, in healthy.
                                 &dev=, &direct=, &include=, &exclude= and &details=true as for the packages, which adds &relation= and the fields of Relation.
Relation {relation: "direct"|"transitive"|"unknown", relationBasis?, introducedBy?: [{name, version|null}], introducedByMore?, path?: [{name, version|null}], pathMore?}: how the project depends
         on a package. unknown is for lock files that do not say it. relationBasis says why it is direct where no lock file does: a requirements file that was written by hand. The other four come together, for a transitive
         one that is reached from known direct ones: some of these, and a chain from one to the package, where pathMore entries are left out before the last.
         Scans of earlier versions have none of it. Only the answers under /api/sbom then have a relation from the older direct, and none when that is null. See openaunt/scanners/dependencies.py.
Resolved {resolved?: {from, how, on, target, markerIgnored?}, conflicts?: [{file, why, requirements: [{requirement, by}], more}]}, of a Python package whose version is not in any file: from is the requirement as written, how says which release was taken, on is the day in UTC, and target the environment.
         conflicts are the requirements that exclude its version, for each file.
         markerIgnored is true when the requirement has a condition that was not evaluated. Only scans with scanResolveUnpinned have it, and licenceSource, which says what a licence from the
         package index was read from: expression, classifiers, text or classifiers+text. Package and Licence have both when they apply.
Package  {ecosystem, name, version, file, line, files (at most 20), fileCount, dev, direct|null, source, licence|null, licenceClass, severity|null, vulnerabilities:
         number, malicious, fixedVersion|null, advisories: [{id, aliases, severity, summary, fixed: [string], malicious, published|null, key, state, reason?, note?, stateAt?}]}
         With details=true each advisory also has exploit: Exploit|null.
         A version of a package, with the first lock file and line it is in. fixedVersion is a version that is at or above
         each fixed version of every advisory, null when one has none or when they cannot be compared. severity and vulnerabilities are about the open advisories, and in dismissed about all.
         vulnerabilities is the number of different advisories. With details=true also advisoryFindings, the number of findings about these in all lock files, the fields of Relation, level: "malicious"|"critical"|"high"|"medium"|"low"|null, about the same advisories, and fixAvailable, whether one of them names a fixed version above this one. Its
         advisories then have securitySeverity: one of the last four|null, securitySeverityBasis: "cvss"|"advisory-label"|"none"|null and cvss: {version, vector, score}|null. They are
         null in scans of earlier versions.
Licence  {ecosystem, name, version, file, line, files, fileCount, dev, direct|null, licence|null, licenceTruncated, licenceClass: "permissive"|"copyleft"|"unknown",
         why|null, key|null, state: "open"|"dismissed"|"false_positive"|null, reason?, note?, stateAt?}. state is null when the licence is no finding.
PUT    /api/repos/:id/findings/state
                                 {keys: [string] (1 to 500), state: "open"|"dismissed"|"false_positive", reason?, note? (at most 500 characters), titles?: {<key>: <title>},
                                 group?: {runId, kind, rule?, file?, title?}, count?: number}
                                 {updated: number}. open clears the state, and takes no reason, no note and no titles. The states are kept until the repository is removed.
                                 titles are those of the findings that the user looked at, for any of keys: the state of a finding of an audit counts for this title. For a key
                                 without one it is the title in the newest audit that has the key.
                                 group says which findings of a scan the keys are of: a 400, and nothing changes, when these do not have all of them. It needs count, the number of findings that
                                 the user confirmed: a 409, and nothing changes, when another number would change now. A key can be that of several findings, see affects.
GET    /api/repos/:id/config     Config
PUT    /api/repos/:id/config     a Config, checked like the options of a run. It replaces the whole one: a field left out gets its first
                                 value again. The gates are kept with it but have their own endpoints, and stay as they are. Answers like GET. It is kept in the data directory until the repository is removed.
GET    /api/repos/:id/pulls      {pulls: [{number, title, author|null, baseRef, headRef, draft, updatedAt|null}]}: the open pull requests
                                 on GitHub, at most 100, newest first; 400 for a local repository
GET    /api/repos/:id/pulls/:number/timeline
                                 {events: [Event]}, oldest first, from the review runs of the pull request that are still stored:
                                 {type: "review_started", runId, at, headSha|null, options}, and once the run has ended
                                 {type: "review_completed", runId, at, counts, risk|null, errorCount} or
                                 {type: "review_failed", runId, at|null, error|null}, with the first error;
                                 at is null when the server stopped during the run. 400 for a local repository.
GET    /api/pulls                ?repo=<id>&status=<status>&search=<text>&page=<number, default 1>: {pulls: [Pull], page, pages, total, problems}
                                 the open pull requests of the registered GitHub repositories, last updated first, 25 on a page;
                                 a page past the end gives the last one. GitHub is asked once a minute for each repository, or every
                                 five minutes without a sign-in, for at most 100. search looks in title, number and author. status is one of
                                 not_reviewed, in_progress (running), completed (done), stale (done, and stale is true), failed.
                                 problems is [{repoId, repoName, error, code?}]: repositories that could not be read, with a GitHub code
                                 below, such as github_signed_out for a private one without a sign-in, or github_deferred: at most 20 repositories
                                 are asked about in 15 seconds, and later requests ask about the others.
POST   /api/scan                 a secrets run on the uncommitted changes of every local repository that is not missing,
                                 and on all files of every registered GitHub repository, which downloads or updates its copy.
                                 Uses the exclusions of each Config.
                                 202 {total}; 400 if there is none; 409 while a job is active. Poll /api/state.
GET    /api/runs                 ?repo=<id>&kind=review|secrets|audit&did=<as in Run>&usedModel=true|false&limit=<1 to 1000, default 50>: {runs: [Summary]}, newest first
GET    /api/runs/:repoId/:runId  {run: Run}; while it is running, progress grows and findings are empty
GET    /api/findings             ?repo=<id>&severity=<severity>&category=<category>&secrets=true|false&triage=real|false_positive|uncertain|none
                                 {findings: [Finding + {repoId, repoName, branch|null, runId}], total}: current findings, with the tracked branch and the run that found them, by severity, repository, file, line,
                                 the first 1,000 of total. Also kinds: [{value, count}], the numbers of each kind without &kind=, which keeps one. The findings of the model are two:
                                 ai-security and ai-quality. testCode is the number of those in test code that pass the same filters, which are in no other number, and &testCode=true lists these instead.
GET    /api/hotlist             ?kind=&level=critical|high|medium|low&severity=malicious|critical|high|major|medium|low|minor|none&repo=<id>|none&triage=<as for the findings>&environment=production|non_production|unknown|none&search=&id=&page=
                                 {items: [Hot], ..., matching, of, choices, repositories}, 50 on a page: the current findings about security of all repositories and those of the newest
                                 finished check of each web site, in one order. Not licences, nor findings of the review about anything else.
                                 total is that of the rows in the pages, at most 5,000, matching that of all findings that pass the filters, and of that of all without filters.
                                 choices is {kind|level|severity|repo|triage|environment: [{value, title?, count}]}, whatever the filters. search looks in title, repository and file, and id is that of one row.
                                 repositories is {registered, scanned, unscanned: [Where], notCompleted: [Where + {kinds}], notLookedUp: [Where]}, Where = {repoId, repoName, runId|null}:
                                 those without a finished full scan, those whose newest one has no answer for some of these kinds, and those whose packages were not looked up.
Hot      {id, rank, score, factors: [{name, value, reason}], level, severity, kind, environment, repoId|null, repoName|null, source, finding}
         score is the sum of the values, see FACTORS and priority() in inventory.py. rank counts from 1, in the list without filters. level is that of the advisory of a package, else critical, high
         or low for a finding that is critical, major or minor. kind is that of the finding, or web. environment is that of the web targets linked to the repository, production if one is.
         finding is as with details=true in a scan, with affects about the current findings of its repository. One of a web site has neither key nor affects, and the origin as its file.
         level is for the score only. severity is what pages show, on the scale of the kind: critical, major or minor, and for a package malicious, critical, high, medium, low or none.
         That of a package also has fixesAll: {version|null, advisories}: the fixedVersion of the package for all its open advisories, and how many different ones these are.
         source is {type: "scan"|"run"|"audit"|"target", runId, commit|null, at|null, older?: true}: what found it, older when the newest full scan has no answer for its kind, and for a target also {targetId}, with the id of the check as runId.
GET    /api/overview             {repositories: number, findings: {critical, major, minor}, secrets: number,
                                 recentRuns: [Summary] (10), topRepositories: [{id, name, findings: number}] (5, none with 0)}
                                 ?details=true adds details, all about what is current. A number of findings is null when nothing has looked for them:
                                 {repositories: {registered, scanned, never, failed, running, incomplete}: those with a finished full scan, those by how their newest scan is, and those whose newest finished
                                 one has no answer for some kinds, security: {open|null, byLevel, bySeverity, kinds: [Kind]}: the rows of the Hotlist by their level and severity, quality: {open|null, kinds: [Kind]}, licences: Kind,
                                 packages: null or {malicious, critical, high, medium, low, none}: package versions with open advisories, each once under the highest,
                                 vulnerable: null or {packages, advisories, byLevel, repositories: [Where + {packages, advisories}]}: all together, and each repository that has any.
                                 Here and in Kind the runId is that of the scan with the findings, null for another run, and from is its date when a newer scan has no answer for the kind,
                                 gates: {passed, failed, not_judged, none, failedIn: [Where + {commit|null, startedAt}]}: of the newest finished scans, coverage: [{repoId, repoName, percent, target, at}],
                                 audits: the newest of each repository, as in /api/audits, targets: {registered, verified, unverified, checked, withFindings}, setAside: {dismissed,
                                 falsePositives, places: [Where + {type: "scan"|"audit", count}]}: in the newest finished scan and the audits that count, top: [Hot] (5), with plain findings,
                                 next: [{step, count, id|null}] (5), trend: [Where + {scans: [{runId, startedAt, finishedAt, securityCount, qualityCount, aiSecurity, aiQuality, errorCount}]}]: the last 10 finished scans, oldest first,
                                 of each repository with at least 3, newestScans: [Where + {trackedBranch|null, commit|null, finishedAt|null, workingTree?}]: of every repository}. Kind ={kind, open|null, done, failed, off, repositories: [Where + {count}]}: done, failed and off count the
                                 repositories by whether their newest finished scan has an answer. For pentest and web done counts repositories with an audit and checked targets.
                                 step is add_repository, scan_repositories, repeat_scans, review_critical, review_gates, verify_targets or check_targets. id is the repository, finding or
                                 target when it is only one.
GET    /api/repos/:id/file       ?path=<path in the repository>&line=<number>: {path, start, lines: [string], line}
                                 8 lines before and after; start is the number of the first one. Secrets are redacted.
                                 lines is empty when the file is now shorter than that.
                                 This, guidance and metrics read the copy of a GitHub repository; 409 before its download.
                                 &run=<id of a run> reads the file from what that run was of, never from another branch. When that is not there any more, a local repository gives the file of
                                 the commit of the run, and says so with {commit}; for GitHub it is a 409 with the code copy_gone.
GET    /api/repos/:id/guidance   {rules: Text, learnings: Text}, Text = {text, exists, error?}
                                 error says why a review does not apply the file (text is then empty).
                                 A file that is not UTF-8 text is {exists: true, text: null, notUtf8: true}.
                                 Before a GitHub repository is downloaded both are {text: "", exists: false}, with a note beside them.
PUT    /api/repos/:id/guidance   {rules?, learnings?}: each at most 32 KB of UTF-8; "" removes the file. Answers like GET.
                                 409, and nothing is written, when a named file is not UTF-8 text now, and always for a GitHub
                                 repository: its rules are edited in the repository.
GET    /api/repos/:id/metrics    ?weeks=<1 to 104, default 12>, from the history of HEAD, in UTC:
                                 {weeks: [{week: "2026-W53", start: "2026-12-28", commits, authors, added, removed}],
                                 tags: [{month: "2026-12", count}] (12), topFiles: [{path, commits, added, removed}] (10), fileCount, start, end, firstCommit: <day>|null} + History
                                 weeks and tags run from oldest to newest and include empty ones. fileCount is the number of files that topFiles is from.
                                 History = {history, as_of|null, rules: [string], bots: {accounts, commits}, future_dated: number}, here and in activity.
                                 history is {complete: true}, or for a shallow repository {complete: false, reason: "shallow", commits: number}, with the
                                 commits that are here. Then all numbers, lists, bots and future_dated are null, for every period. as_of is when the copy of a GitHub
                                 repository was last fetched, and the period ends then; null for a local one. rules says what is counted.
                                 409 or 504 with the code history_failed when git cannot read the history or takes too long.
GET    /api/repos/:id/activity   ?days=<1 to 365, default 28>: {start, end, commits, active, people: [{id, name, days: {<day>: commits}, commits, active, last,
                                 rank}]} + History: days are YYYY-MM-DD in UTC, active is a number of days, people with as many commits share a rank
GET    /api/repos/:id/review-metrics
                                 {pulls: [{number, title, author|null, status, reviewers: number, firstHours|null, cycleHours|null}], reviewers: [{login, reviews, pulls, changes}],
                                 medianFirst|null, reviewed, medianCycle|null, merged, figures: {medianFirst, medianCycle: Figure}, listed, partial, partialReason|null,
                                 rules, start|null, sampledAt}: from GitHub, about the 12 most recently updated pull requests, kept for five minutes. listed is how many
                                 there are; with partial, pulls has fewer, because the rate limit was reached. 400 for a local repository.
                                 Figure = {source, samples, reason|null, rule|null}. reason says why the number of that name is null.
GET    /api/repos/:id/delivery   ?days=<1 to 365, default 28>: {start, end, span: {first|null, last|null, count, importedAt|null}, deployments|null, failures|null,
                                 weekly|null, failurePercent|null, leadHours|null, leadSamples, recoveryHours|null, recoverySamples, stored, figures: {weekly,
                                 failurePercent, leadHours, recoveryHours: Figure}}, from the deployments that were imported. Without one in the period, or with
                                 too few of them, the numbers are null.
PUT    /api/repos/:id/delivery   ?days= as above, {deployments: [{id, deployedAt, failed, committedAt?, restoredAt?}]}: at most 4,000, in place of those stored
                                 before. Answers like GET.
GET    /api/report               ?repo=<id|all, default all>&format=<html|md, default html>: current findings as a file
                                 download, those in test code in a part of their own, with the numbers of the cards of the scan for each kind. A link cannot send the token: fetch it and save the blob.
GET    /api/reports/fixed        ?repo=<id, default all>&from=<day, default 89 days before to>&to=<day, default today>&kind=&severity=&search=&sort=&page=: what the stored finished
                                 full scans of each repository say when they are compared, oldest first. {from, to, kept, minimum, repositories: [{repoId, repoName, scans, since|null,
                                 limited, branches, status: "ok"|"not_enough_history", series: [Step]|null, totals: Changes|null, byKind: [{kind} + Changes]|null, bySeverity:
                                 [{severity} + Changes]|null}], overall: {series: [Step + {repoId, repoName}], totals, byKind, bySeverity}, fixed: {findings: [{repoId, repoName,
                                 key, title, kind, severity, file, line, last: {runId, at}, gone: {runId, at}, returned: boolean}], page, pages, total, choices: {kind|severity: [{value, count}]}}}.
                                 Also current: {scanners, ai}, the findings that are open now, each place by itself as on the Overview, of the scanners and of the model.
                                 Only scans of one branch are compared: the tracked one, or with &repo= that of &branch=, for which current has nulls when it is another. It is the branch of each of
                                 repositories, whose branches is the number of those with finished scans. Partial scans are left out.
                                 Changes is {starting, switchedOn, byOption, new, reappeared, fixed, noLongerReported, setAside, rerated, reclassified, net, open, unconfirmed}, all about keys. fixed: an earlier scan reported it, this one has
                                 an answer for its kind and read every file that it is about, and does not. A finding of the model is noLongerReported instead. starting are those that no earlier scan had
                                 an answer about, and switchedOn those of which the reason is an option that was off in all of them: byOption has their numbers for scanOsvLookup, scanResolveUnpinned
                                 and scanAiReview. setAside are those that the user decided about before this scan started. net = new + reappeared - fixed - noLongerReported - setAside.
                                 A package with another version and the same advisory in the same file is the same finding. rerated is by how many more a severity has because it changed, 0 in all.
                                 open is what is open after the last scan up to `to`, and unconfirmed those of them that this scan could not examine again. Both are null before the first, and in an
                                 overall Step of all repositories. open = that of the Step before + starting + switchedOn + net + rerated + reclassified. reclassified is by how many more
                                 are open because a scan says otherwise whether they are in test code, below 0 when more moved there: such a finding is not fixed. Step is {runId, at, notAnswered: [kind]} + Changes.
                                 scans and since say what was read, limited that older scans may have been deleted, as only the newest `kept` runs stay. Fewer than `minimum` scans are
                                 not_enough_history. kind, severity and search are only about the list of fixed, 50 on a page, newest first; sort: gone, title, file, severity, repository.
GET    /api/reports/quality      the open findings of the quality checks in the newest finished full scan of each repository: {kinds: [{kind, open|null, lines|null, answered, notAnswered, partial, by:
                                 "file"|"rule", top: [Place + {name, title|null, count}], places}], repositories: [Place + {scannedAt|null, open|null, kinds: null or {<kind>: {answered,
                                 partial, open|null, lines|null}}}], repositoryCount, scanned, covered, limits: {places, repositories}}. covered are those of scanned with an answer for any kind. kind is complexity, duplicates, deadcode, docstrings or antipattern.
                                 The numbers are of all findings and repositories; top has the first `limits.places` of `places`, and repositories the first `limits.repositories`
                                 of repositoryCount, those with the most findings first. answered and notAnswered count scans; open is null without an answer. partial: a scan that says it left
                                 something out. lines, for duplicates only, are as in the report of a scan. name is a path or a rule, by what `by` says.
POST   /api/print-views          {report: "assessment"|"findings", id: <that of an assessment, or of a repository, or all>}: 201 {address}, the path of the HTML of that report as a page to
                                 print. It works for 10 minutes, for whoever has it. The newest 10 are kept, in memory only.
GET    /print/<key>              such a page. A new tab cannot send X-OpenAunt-Token, so the random key stands in for it. It runs no script and can load nothing. In an assessment, #owasp and
                                 #compliance are the counts of the OWASP Top 10 and the table of controls.

Coverage and quality gates. A day is YYYY-MM-DD in UTC, and from and to include theirs.
Upload   {id, at, commit, branch|null, source: "api"|"command", format: "cobertura"|"lcov", files: number, lines, covered, uncovered, percent, change|null,
         notable: boolean, leftOut: {files, lines}}: a coverage report that was uploaded about a commit. Lines are those that the report has. Percentages have one decimal and
         are rounded down. change is that of percent, in points, from the upload before it, whatever its commit and branch; notable is true from 1 point
         on, up or down. leftOut has what was over the limits of 20,000 files and 2,000,000 lines, and is in none of the numbers.
Gate     {id, gate, enabled: boolean, operator, threshold, severity|null, testCode?: boolean, confidence?, licenceClass?}: a condition that describes FAILURE. gate is
         a kind of finding   operator "more_than": fails when more than threshold (a whole number, 0 to 4,999) open findings have this severity or a higher one
                             testCode is for secrets, sast and crypto only, false when left out: whether the open findings in test code count too
                             confidence is for sast only, high, medium or low, as in a Finding: only findings of at least this confidence count. All do when it is left out
         coverage            operator "below": fails when the percentage is below threshold (0 to 100, at most one decimal); severity is null
         coverage_change     operator "drops_more_than": fails when it fell by more than threshold points; threshold and severity as for coverage
         or a security policy, which no repository has at first. Findings in test code never count for these:
         known_exploited     operator "more_than": fails with more than threshold open vulnerabilities that CISA lists as exploited; severity is null
         epss                operator "at_or_above": fails when EPSS gives an open vulnerability a probability of threshold percent (0 to 100, at most one decimal) or more; severity is null
         fix_available       operator "more_than": fails with more than threshold open vulnerabilities of this severity or a higher one that a version above the one in use fixes
         open_days           operator "open_longer_than": fails when a security finding of this severity or a higher one has been open for more than threshold (0 to 3,650) days, by the
                             stored scans of the branch: from the first one after which it was open without a break
         licence_class       operator "more_than": fails with more than threshold open findings about packages whose licence has the licenceClass copyleft, unknown or none; severity is null
GateResult {id, runId, at, commit|null, branch|null, status: "passed"|"failed"|"not_judged", gates: [{id, gate, status: "passed"|"failed"|"not_applicable", value: number|null,
         threshold, message}]}: what the enabled gates said about a full scan. It is failed when one of them is, else passed when one of them is, and not_judged when none could be judged or the sca gate could not.
         value is a number of findings, a percentage, a change in points, or for open_days the age of the oldest finding in days. message is a sentence, which can quote the error of a scanner: plain text.
         A gate whose scanner reported an error is failed. not_applicable: the scan was not asked to look for this kind, there is no upload for its commit, or
         no upload before that to compare with, or a policy cannot be judged: for sca, known_exploited, epss and fix_available the look-up of vulnerabilities was not complete, or more findings were found than are stored; for these and licence_class
         a dependency file was not read whole, has no lock file or is excluded; the findings have no Exploit, no EPSS value or no confidence, their fixed versions cannot
         be compared, no file records some licences, or the scans that would say how old they are were deleted. One that is broken by what is known is failed all the same. Every full scan that ends as "done" gets a result, if a gate is enabled. It says how things were
         then: a finding whose state changes, an upload or other gates do not change it. The newest 20 of a scan are kept, as long as the scan is.
POST   /api/repos/:id/coverage   {commit, branch?, report}: the text of a Cobertura XML or LCOV report of at most 20 MB; this body alone can have 28 MB. commit is an id in the
                                 repository, in full or its first 4 or more digits. 201 {upload: Upload, warning: string|null}, a warning when git tracks none of
                                 the files. 400 with the reason when the report cannot be used, such as for an entity declaration. Of document type declarations only the
                                 plain one of a Cobertura report is taken, and the file that it names is never read.
                                 The newest 200 uploads are kept. 409 for a GitHub repository before its download.
GET    /api/repos/:id/coverage   ?from=<day, default 89 days before to>&to=<day, default today>: {target, latest: Upload|null, filesBelowTarget: number|null, from, to,
                                 series: [{at, commit, branch|null, percent}]}. latest, whatever its day, and filesBelowTarget are about the newest upload, and series, oldest
                                 first and with at most 200, about those in the range.
GET    /api/repos/:id/coverage/uploads
                                 ?page=: {uploads: [Upload], ...}, newest first, 50 on a page
GET    /api/repos/:id/coverage/uploads/:uploadId/files
                                 ?below=<percentage>&search=<part of the path>&sort=&page=: {upload: Upload, files: [{path, lines, covered, percent, uncovered: [[start, end]],
                                 tracked: boolean}], ...}, 200 on a page, by path; sort: path, percent, lines, covered, uncovered (the number of lines). uncovered has the first
                                 2,000 ranges. tracked is whether git tracks it now, so that /file can show it; false for all when the repository cannot be read.
DELETE /api/repos/:id/coverage/uploads/:uploadId
                                 {}. The upload after it is then compared with the one before it.
GET    /api/repos/:id/gates      {gates: [Gate], defaults: boolean}. defaults is true until gates are stored: then these are any open secret, any open critical finding of sast,
                                 iac, sca, supplychain and ai, and one gate for each other kind, for coverage (below the coverageTarget) and for coverage_change, which are not enabled.
PUT    /api/repos/:id/gates      {gates: [Gate]}, at most 30: replaces the list. id is any text of letters, digits, "-" and "_", 64 at most, once in the list. enabled is true, severity
                                 minor and operator the only one there is when left out. Answers like GET.
POST   /api/repos/:id/gates/evaluate
                                 {runId}: evaluates a "done" full scan again, with the gates, states and uploads of now. 201 {result: GateResult}; 409 when no
                                 gate is enabled or the scan is not "done", or is partial
GET    /api/gates/results        ?repo=<id>&status=passed|failed|not_judged&gate=<gate>&from=<day>&to=<day>&search=<start of a commit id>&page=:
                                 {results: [GateResult + {repoId, repoName, counts: {passed, failed, notApplicable}}], ...}, newest first, 50 on a page.
                                 gate keeps those in which such a gate was enabled, also if it was not applicable. &newest=true keeps the newest one of the newest finished full scan
                                 of each repository, as the Overview counts them. Only results of scans of the tracked branch are there, unless &allBranches=true.

The software and the cryptography of all repositories, from the newest completed full scan of each. Place = {repoId, repoName, runId, scannedAt}.
A repository that was removed and added again has none until its next scan.
GET    /api/sbom/summary         {components, versions, vulnerable, advisories (these two as packages and advisories in the report of a scan, null when no scan has an answer of OSV.dev), notLookedUp: string|null (why they are null), lookedUp: number (scans with an answer), ecosystems: [{ecosystem, components}], repositories: {scanned, registered, oldestScanAt|null, newestScanAt|null}}
                                 A component is a package whatever its version. Beside a severity here there is level, the highest of the levels of a Package, and the sort severity goes by it.
GET    /api/sbom/components      ?search=&sort=&page=: {components: [{ecosystem, name, versions (at most 20), versionCount, licences (at most 20), licenceCount, severity|null, vulnerabilities, malicious,
                                 repositories: number}], ...}, 100 on a page, by name; sort: name, ecosystem, severity, repositories, versions
                                 Also relations: those that it has in the lock files, of direct, transitive and unknown. &relation= keeps the components with this one among them.
                                 And standings, of all its licences: permissive, copyleft, unknown and none, which is for no licence; &licenceClass= keeps those with this one. &vulnerable=true|false goes by its open advisories. resolvedVersions is the number of
                                 versions with Resolved. of is the number of components without any filter, and choices has {<filter>: [{value, count}]}, here and for one repository.
                                 Beside each licences there is licenceClasses, also in the next answer: the class of each one, permissive, copyleft or unknown, in the same order.
GET    /api/sbom/components/:ecosystem/:name
                                 The name percent-encoded or not. {ecosystem, name, licences, licenceCount, versionCount, versions: [{version, licences, licenceCount, repositories: number,
                                 vulnerabilities: [{id, aliases, severity, summary, fixed, malicious, published|null}]}], repositories: [Place +
                                 {uses, manifests: [{file, line, version, dev, direct|null} + Relation + Resolved]}]}; at most 100 versions and manifests
GET    /api/sbom/repos           ?search=&sort=&page=: {repositories: [Place + {packageVersions, components, ecosystems, versionsByEcosystem: {<ecosystem>: number}, vulnerable, advisories, notLookedUp as in the summary}], ...}: all
                                 repositories. runId, scannedAt and the numbers are null without a scan, and versionsByEcosystem is empty. sort: name, scannedAt, packageVersions, components, vulnerable
GET    /api/sbom/repos/:id       ?relation=&licenceClass=&search=&sort=&page=: {repository: one of those rows, packages: [Package, as with details=true], ...}; sort: name, ecosystem, file, severity, licence
GET    /api/sbom/search          ?package=<text>&match=contains (default)|exact&version=<exact> or ?advisory=<id or alias>, and &sort=&page=:
                                 {matches: [Place + {ecosystem, name, version, file, line, dev, direct|null, licence|null, licenceClass, advisories: [id] (at most 20), advisoryCount (with package only)} + Relation + Resolved], repositories: number, ...}, 100 on a page;
                                 sort: name, ecosystem, file, repository. From stored scans only.
GET    /api/sbom/malware         ?search=&sort=&page=: {advisories: [{id, aliases, severity, summary, published|null, malicious, repositories: [Place + {components:
                                 [{ecosystem, name, version, file}] (at most 20), componentCount}]}], ...}, 50 on a page: advisories about malicious packages; sort: severity, id, published
GET    /api/sbom/advisories      ?date=YYYY-MM-DD&search=&sort=&page=: the same for those that OSV.dev published on that day in UTC and a stored scan found
GET    /api/sbom/export          ?repo=<id>: a CycloneDX 1.5 document as a download. 404 without a scan
GET    /api/cbom/summary         ?production=true (default)|false: {callSites, algorithms, byRating: [{rating, callSites, share (0 to 1)}], quantumVulnerableAlgorithms, shortKeyAlgorithms, outdatedAlgorithms,
                                 repositories: as for the SBOM}. production leaves out call sites in test and example code, here and below.
                                 rating is fix-now, plan-migration, not-assessed or no-issue. Every public-key algorithm is quantum-vulnerable, whatever its rating.
                                 Those with a key that is too short today are counted again as shortKey. Outdated are the others that are rated fix-now or plan-migration, here and in the assets.
GET    /api/cbom/assets          ?rating=&kind=&quantum=true|false&repo=&production=&search=&sort=&page=: {assets: [{algorithm, kind, rating, reason, quantumVulnerable: boolean, shortKey: boolean, outdated: boolean, byRating: {<rating>: number}, callSites, repositories:
                                 number}], ...}, 100 on a page: one for each algorithm and kind of use, with the worst rating that it has and the reason for that.
                                 quantum keeps those whose quantumVulnerable is this. kind: hash, mac, kdf, signature, key-exchange, random, cipher, protocol, key, certificate; sort: algorithm, kind, rating, callSites, repositories
GET    /api/cbom/assets/:algorithm
                                 ?kind=&production=: {algorithm, rows: as in assets, callSites, shown, repositories: [Place + {files: [{file,
                                 callSites: [{line, snippet, kind, detail|null, mode|null, keyBits|null, library, rating, why, test, finding|null}]}]}]}, with the first 500 call sites.
                                 finding is the key of the finding that reports this use in the scan
GET    /api/cbom/repos           ?production=&search=&sort=&page=: {repositories: [Place + {fixNow, planMigration, callSites}], ...}: all, with null as above;
                                 sort: name, scannedAt, fixNow, planMigration, callSites
GET    /api/cbom/export          ?repo=<id>: a CycloneDX 1.6 document as a download. 404 without a scan

"Cloud security": the iac findings of all repositories, from the newest completed full scan of each.
Iac      {open: number, bySeverity: {critical, major, minor}, byType: {container, compose, kubernetes, terraform, ci, other}}: numbers of open findings. A type
         is a kind of file: container images (Dockerfile), Docker Compose, Kubernetes manifests, Terraform and CI workflows. Each is always there.
GET    /api/cloud/summary        Iac + {repositories: {withFindings, scanned, registered, oldestScanAt|null, newestScanAt|null}, topRules: [{rule, title, severity, count, type}],
                                 ruleCount, not_checked: [Place + {reason}], never_scanned: number}: topRules has the five of ruleCount with the most open findings. withFindings
                                 counts repositories with an open one. All of it, scanned too, is about the repositories whose files were checked. not_checked has those
                                 whose newest scan failed to do so. Iac is null when no repository was checked. Without findings, there are none only if it is empty and never_scanned is 0.
GET    /api/cloud/findings       ?repo=<id>&type=<type>&severity=&state=open (default)|false_positive|dismissed&group=none (default)|rule&rule=&search=&sort=&page=:
                                 {findings} or {groups} as for the findings of a scan, with its sorts, pages, triage and hideFalsePositives, and each finding also has Place and type.
GET    /api/cloud/repos          ?search=&sort=&page=: {repositories: [Place + Iac + {checked: boolean, reason|null}], ...}, 100 on a page: all repositories, with null for all but the
                                 first two without a scan. checked is false when the scanner of these files failed in that scan: then there is a reason, and Iac is null; sort: name, scannedAt, open

The security audit: the model reads the code of a repository, maps where input from outside comes in, traces attacks from there and verifies each. It only
reads: nothing is run or attacked. It calls the model and costs money, and only POST /api/repos/:id/audits starts one.
Audit    a Run of kind "audit" with options {maxCalls, focus: [string], model, effort, exclude}, branch|null, commit|null, surface|null, usage|null, and findings of kind pentest.
         surface is {entryPoints: [{kind, method, name, file, line, authentication: Check, authorisation: Check}], trustBoundaries: [{name, outside, inside}],
         authentication: {mechanism, session}, sensitiveData: [{kind: "secret"|"personal", what, file, line}], outboundCalls: [{system, purpose, file, line}],
         frameworks: [string], undetermined: [string]}, Check = {enforced: "yes"|"no"|"unknown", where}. The kind of an entry point is http, rpc, graphql, command,
         message, job, parser, webhook or other. surface is null until the audit ends, and when there was nothing to map or that failed.
         usage is {requests, calls, maxCalls, inputTokens, outputTokens, candidates, verified, dropped}: calls are those to the API, of at most maxCalls,
         and dropped the candidates that verification did not confirm.
         A pentest finding also has {entry: {kind, name, file, line}, path: [{file, line, note}], preconditions, scenario, impact, fix, cwe|null, confidence: "confirmed"|"likely"}.
         Its key is made from the repository, its file, its cwe and the name of its entry point, and the title when several have all of these in common.
         All of these texts are from the model: plain text.
         "done" with errors is incomplete, for example at the limit of calls or when the sign-in was rejected on the way. "failed": it examined nothing.
         auditStatus: "complete"|"partial"|"failed" and coverage|null are the status and the coverage that run_audit() of openaunt/audit.py gives, see there.
         Audits of earlier versions lack both: they are partial, and what they covered is not known.
GET    /api/repos/:id/audits/preview
                                 ?focus=&exclude=, each with one pattern on a line: {downloaded: true, branch|null, commit|null, totals: Totals, limits: {files, bytes,
                                 maxCalls: {minimum, maximum, default}}, ai: Ai, model, effort, exclude, focus}: what an audit with these would read, from what is on disk now. Without
                                 exclude it is that of the Config; with an empty one nothing is excluded. The focus does not change the totals. 400 as for the start of an audit.
                                 Without totals, branch and commit, and with downloaded false, for a GitHub repository without a copy, which this does not download.
POST   /api/repos/:id/audits     {maxCalls?: 40 to 150, default 100, focus?: [path], model?, effort?, exclude?: [string]}: 202 {runId}; 409 while a job is active, of any kind.
                                 With focus only entry points in these files and directories are examined. The last three come from the Config when left out.
                                 400 for options that the audit refuses, such as a focus without any tracked file. 409 too without a key for the chosen provider, or for Claude a saved sign-in.
                                 For a GitHub repository it first downloads or updates the copy, and also answers with the GitHub codes below. Its focus is checked
                                 against the files only then, so the run fails with the reason in errors.
                                 branch?, here and in the preview, is the branch to audit. Without it that is the tracked one. Files of another branch than the one that is checked out are read
                                 and answered about as for a full scan and its preview, and the focus is then checked when the audit runs.
GET    /api/audits             ?repo=<id>&tracked=true (only those of the tracked branch)&page=: {audits: [{repoId, repoName, runId, startedAt, finishedAt|null, branch|null, commit|null, status, counts, entryPoints: number|null,
                                 calls|null, maxCalls, errorCount, auditStatus: "complete"|"partial"|"failed"|null, coverage}], ...}, newest first, 50 on a page. counts are of the
                                 findings that are open now. auditStatus is null while it runs. coverage is null or {groups_examined, groups_total, files_read, files_in_scope,
                                 requests_sent, request_cap, refuted}, all numbers: files_read is at most 5,000. The Audit has all of it.
GET    /api/repos/:id/audits/:runId
                                 {audit: Audit}, with findings as Shown and the counts of the open ones; while it runs, progress grows. /api/runs/:repoId/:runId has it without states.

Passive checks of a web site: at most six plain requests for its front page and security.txt, without trying anything on it.
They belong to targets: sites whose ownership was verified. There is no other way to check one.
Target   {id, origin, scheme, host, port, environment: "production"|"non_production"|"unknown", label|null, createdAt, verification: {verified, method: "dns"|"file"|"loopback"|null,
         at|null, reason|null, name?}, repoId|null, repoName|null, newestCheck: Row|null}. name, with the method dns, is that of the record that was found; proofs of
         earlier versions lack it. The repository is null too when it was removed. at is when the proof was last looked for,
         and null before the first time. reason is a sentence, for one that failed. localhost, 127.0.0.1 and [::1] are the user's own machine, and verified from the start.
         The answers about one target also have publish: null for these, else {dns: {type: "TXT", names: [string], value}|null, file: {url, path, content}}: the owner publishes
         one of the two, the record under any one of the names. The host is the first, and the domains above it follow. dns is null for an IP address and a name without a dot.
Row      {id, targetId, origin, startedAt, finishedAt|null, status, counts, frontStatus|null}
WebCheck {id, targetId, startedAt, finishedAt|null, status: "running"|"done"|"failed", target, requests, findings, passed: [{rule, title}], notChecked: [{rule, title, reason}],
         errors: [string], counts: {critical, major, minor}, redirected_to?}
         target is {origin, scheme, host, port, tls: null or {protocol, cipher, subject, issuer, not_before, not_after, verified, reason}, front_status: number|null,
         evaluated_on: "front"|"fallback"|null, fallback_status?}. fallback: the front page was not served, and the headers are those of the site's not-found page when
         fallback_status is 404, else of its /.well-known/security.txt. Checks of earlier versions lack fallback_status.
         requests are [{method, address, status|null, headers, bytes, truncated, seconds, error|null}], with headers [{name, value|null} or {name: "set-cookie", cookie,
         attributes: [string]}]. Values of cookies and of headers that can hold secrets are never kept.
         findings are [{file: the origin, line: 1, severity, category: "security", title, body, rule}]. They have no key and no state, and are in no other list.
         redirected_to, when present, is the origin of another host that the front page redirects to. That one was not checked. What a site sends is untrusted: plain text.
         "failed": the site gave no answer at all, or the server stopped. A "done" one can have errors.
GET    /api/web-targets          ?page=: {targets: [Target], ...}, in the order they were added, 50 on a page
POST   /api/web-targets          {url, environment, repoId?, label? (at most 100 characters)}: 201 {target: Target}. Only the origin of url is used and kept. 400 for an address that cannot be
                                 checked, also for a reserved or internal name other than localhost, 409 when its origin is a target already. Nothing is requested.
                                 A site under a domain that a Discovery can be made of gets the record value of that domain, so that its record proves this site too.
GET    /api/web-targets/:id      {target: Target}
PUT    /api/web-targets/:id      {environment?, repoId?|null, label?|null}: changes these and leaves the others. Answers like GET.
DELETE /api/web-targets/:id      {}; deletes its checks too. 409 while one runs, or a discovery that it proves.
POST   /api/web-targets/:id/verify
                                 looks for the proof and answers like GET, also when it is not there: see verification. The names go to the DNS-over-HTTPS service
                                 of Cloudflare, and the site gets one request for the file unless the record is there. A target whose proof is gone is unverified again.
                                 409 while the proof of this target is looked for already. 429 within 10 seconds of the end of the last time, with the seconds to wait in the message.
                                 503 when the target was verified before and this search could not be completed: no proof was found, and a DNS lookup failed or ran out of time, or the
                                 site gave no clear answer about the file, such as none, a redirect or an error of the server. The earlier proof is kept, with its date.
                                 A target that was not verified gets the usual answer then, with the reason. Nothing is asked for an internal or reserved name, which is unverified.
POST   /api/web-targets/:id/checks
                                 202 {id}. 409 with the code target_unverified for a target that is not verified. A proof older than 30 days is looked for again first,
                                 which takes a few seconds and can answer 409, 429 and 503 like verify. No check starts then: a 503 keeps the old proof, which is
                                 too old to start one, so the next start looks for it again. 409 while another check or a discovery runs. 429 {error, retryAfter: seconds} within 10 seconds of the end of the last check of this host.
GET    /api/web-targets/:id/checks
                                 ?page=: {checks: [Row], ...}, newest first, 50 on a page. The newest 200 of all targets are kept.
GET    /api/web-checks/:id       {check: WebCheck}, also while it runs
GET    /api/web-checks/:id/report ?format=json|html|xlsx: this check compared with previous checks of the same target
DELETE /api/web-checks/:id       {}; 409 while it runs
Discovery {id, domain, targetId, startedAt, finishedAt|null, status: "running"|"done"|"failed", progress: [string], errors: [string], result|null, summary|null, checks|null}: the
         hosts, DNS records and mail settings of a domain from public records, and a passive check of up to 15 of its hosts. result and summary are what discover() and
         summarise_recon() of openaunt/recon.py return, see there. checks is {<host>: {counts, passed, notChecked}}, as in a WebCheck, for the hosts whose web_check in the result
         is not null. These three are null until it is "done". errors of a "done" one are those of its result. All of it comes from other services and from the hosts: plain text.
         It needs proof of control of the domain, not only of a site: a target that is verified by a DNS record found at _openaunt-verify.<domain> itself. A record of a
         domain above or below it, a file and a loopback address do not count.
GET    /api/discoveries/domains  {domains: [{domain, targetId, origin, recent: boolean}], waiting: [{domain, targetId, origin, method|null, foundAt|null, record: {type, name, value}}],
                                 services: {certificateLog, dns}, limits: {checkedHosts, seconds}}. domains can be discovered, each with the target that has the newest proof.
                                 recent is false for a proof older than 30 days, which is looked for again first. waiting are the targets that would prove another domain, the
                                 widest that they can, with the record to publish; method and foundAt are how they are verified now. services are the hosts that are asked.
POST   /api/discoveries          {domain}: 202 {id}. 409 with the code domain_unproven, and the record to publish in the message, for a domain without that proof. An old proof is looked
                                 for again as for a check, with the same answers. 409 while a check of a site or another discovery runs. 429 {error, retryAfter: seconds}
                                 within an hour of the end of the last discovery of this domain, also of a failed one.
GET    /api/discoveries          {discoveries: [Discovery without progress, errors, result and checks, but with errorCount]}, newest first. The newest 20 are kept.
GET    /api/discoveries/:id      {discovery: Discovery}, also while it runs: then progress grows
DELETE /api/discoveries/:id      {}; 409 while it runs
GET    /api/assessments          {assessments: [{id, name, generated, summary}]}, newest first
POST   /api/assessments          {name, scope, repoId?, targetId?, discoveryId?}: omit a filter for all, null for none, or supply one id. Combine the newest completed audit and scan of each repository and the newest completed web check of each
                                 origin, and name a newer audit or check that failed; stores a history-aware report. Findings that are not open are set aside in it. 201 {id, name, generated, summary}
                                 discoveryId?: the id of a "done" Discovery, whose result is then in the report; 400 for any other. It is stored with the report. The web checks of
                                 its hosts and its email records count like the other inputs: their requests are listed, and what they found is in the register.
                                 400 with a discovery that is not null: its results must come from a run stored by the dashboard, not from the request.
GET    /api/assessments/:id      ?format=html|json|xlsx, default html: download the stored assessment report

GitHub. The connection is in the server's memory only. No answer ever has the access token,
the refresh token, the device code or the client secret (OPENAUNT_GITHUB_CLIENT_SECRET, read at the start).
Github   {status: "signedOut"|"pending"|"signedIn", ghAvailable, envTokenAvailable, clientIdConfigured} and, where they apply,
         redirectLoginAvailable: true             a client secret is configured; absent without one
         webUrl                                   the web address of GitHub, when it is not https://github.com
         login, source: "redirect"|"device"|"gh"|"env"  signedIn
         access: "public"|"private"               signedIn, as granted, absent when GitHub does not say; pending, as asked for
         userCode, verificationUri, expiresAt     pending: the code to enter at that address, which is on the GitHub host
         failure: "<sentence>"                    signedOut: why the last device sign-in ended
GitHubRepo {fullName, owner, name, private, fork, archived, language|null, sizeKb, pushedAt|null, defaultBranch, htmlUrl}
         Text from GitHub is untrusted, like findings.
Codes    409 github_signed_out (not signed in, or GitHub rejected the token; never a 401, which is about X-OpenAunt-Token),
         409 github_cancelled, github_no_client_id, github_no_client_secret, github_gh_missing, github_gh_failed, github_no_env_token,
         404 github_not_found, 429 github_rate_limited, 502 github_unreachable, 502 github_failed (an answer that cannot be used)

GET    /api/github               Github. Poll it while pending; the server asks GitHub by itself.
POST   /api/github/redirect      {access: "public"|"private"}: {authorizeUrl}, the page of GitHub to go to in the same tab.
                                 It holds a random state that works once, for 10 minutes; the status stays signedOut meanwhile.
POST   /api/github/device        {access: "public"|"private"}: {userCode, verificationUri, expiresAt}
POST   /api/github/gh            signs in with the token of the gh command-line tool. Github
POST   /api/github/env           signs in with GH_TOKEN or GITHUB_TOKEN. Github
                                 Each of the four ends the sign-in or connection there was.
DELETE /api/github               signs out, or cancels a pending sign-in. Github
GET    /api/github/repos         ?refresh=true|false (default): {repos: [GitHubRepo]}, at most 1,000, kept for five minutes
POST   /api/github/repos/open    {fullName: "owner/name"}: registers a GitHub repository, also a public one of someone else, and
                                 downloads nothing. 201 {repo: Repo}, or 200 {repo: Repo} if it is registered already, without
                                 asking GitHub. Without a sign-in only public ones can be opened; others are github_signed_out.

GET    /github/callback          ?code=&state=: where GitHub sends the browser back to. A navigation has no X-OpenAunt-Token,
                                 so the state stands in for it: without the pending one, nothing changes. Always a 302, to
                                 /#/repos when signed in, else to /#/signin?error=<code>, with nothing from the query in it:
                                 denied, state (wrong, used or none pending), expired, secret (GitHub refused the client
                                 secret), unreachable, failed
"""

import contextlib
import errno
import io
import itertools
import math
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta
from email import errors
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import TCPServer
from typing import Any, NamedTuple
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from .. import __version__, advisories, dast, legacy, recon
from ..assessment import build_assessment, render_html
from ..audit import DEFAULT_CALLS, MAX_CALLS, MAX_TITLE, MIN_CALLS, AuditStage, _audited_names, _check_focus, _check_options, _in_focus, run_audit
from ..audit import _text as clean_text
from ..gitdiff import FULL_LIMITS, JS_SPACE, GitError, collect_changes, git, long_path, new_lines
from ..github import risk_level
from ..llm import NO_TOOLS, OWN_VARIABLE, PROVIDERS, BadCredentials, Connection, LlmError, check_key, connect, list_models, probe
from ..review import CATEGORIES, DEFAULT_EFFORT, DEFAULT_MODEL, EFFORTS,SEVERITIES, Stage, anthropic_stage, by_severity, describe, is_auth_error, review_changes, scan_repository, secret_findings, to_json, well_formed
from ..review import _collation_key as collation_key
from ..scanners.crypto import PRIMITIVES, RATINGS, to_cbom
from ..scanners.dependencies import RELATIONS, PackageIndex
from ..scanners.run import KINDS as FINDING_KINDS
from ..scanners.run import Transport, excluded_files, identified, is_security, packages_to_look_up, scan_everything, with_context
from ..scanners.sast import _snippet
from ..scanners.sbom import to_cyclonedx
from ..triage import BUDGET, DEFAULT_REQUESTS, MAX_REQUESTS, MIN_REQUESTS, NOT_SIGNED_IN, VERDICTS, _Code, _left, _plan, _why_not, apply_verdicts, preview_triage, triage_findings
from . import analytics, coverage, exports, gates, inventory, ownership, scans, trends
from .clone import GONE, assert_exportable, branch_copy_path, check_out, commit_size, copy_path, exported, in_units, note_use, open_branch_copy, open_copy, pull_ref, remote_branch, remove_copy, remove_exports, update_branch_copy, update_copy
from .github import Github, is_full_name, same_text, stop_programs
from .repo import MAX_REF, HttpError, commit_of, committed_excerpt, excerpt, get_guidance, git_info, has_copy, is_branch_name, is_clean, is_missing, is_network_path, local_branches, metrics, open_repo, put_guidance, root_of, selected_files
from .report import html_report, markdown_report
from .workbook import MIME as XLSX, workbook
from ..vex import read_statements
from .graph import dependency_graph
from .move import settle_data_dir
from .score import security_score, unknown_by_exclude
from .store import MAX_RUNS, PARTS, DamagedFile, Store, _whole, data_dir_in_use, is_partial, is_scan, iso_date, new_run_id, now_ms, parse_json, patiently, repo_id

DEFAULT_PORT = 4319
MAX_BODY = 1024 * 1024
# Of the upload of a coverage report. As JSON it is longer than the report.
MAX_REPORT_BODY = 28 * 1024 * 1024
KINDS = ["review", "secrets"]
# Those that a stored run can have. An audit has an endpoint of its own to start it.
RUN_KINDS = [*KINDS, "audit"]
# From the end of a check of a web site to the next one of the same host, so that nobody can use the dashboard to load a site with requests.
WEB_CHECK_PAUSE = 10
# The same between two discoveries of one domain, which also ask public services.
DISCOVERY_PAUSE = 60 * 60
ENVIRONMENTS = ["production", "non_production", "unknown"]
MAX_LABEL = 100
# After this the proof that a site belongs to the user is looked for again, before the next check.
VERIFIED_DAYS = 30
MODES = ["working", "staged", "base"]
TARGETS = ["pull", "commits", "full"]
MAX_SKIPPED = 500
# Of GET /api/findings, the most severe first.
MAX_LISTED = 1000
# Of the Hotlist on the Overview, and the finished scans of a repository in its trend there.
TOP_ITEMS = 5
TREND_SCANS = 10
STATES = ["open", "dismissed", "false_positive"]
# In a list of findings, for both of those that are not open.
SET_ASIDE = "aside"
# There, for the open ones that are counted apart: see in_test_code() in scans.py.
TEST_CODE = "test_code"
# Of the model about a finding. "none" is for one that it did not judge.
TRIAGE_FILTERS = [*VERDICTS, "none"]
CODE_CHANGED = "the code changed since the scan"
# Why a finding is not open. The page has the words.
REASONS = ["fix_in_progress", "accepted_risk", "not_a_problem", "inaccurate", "other"]
# Rows on a page.
GROUPS_ON_PAGE = 50
ROWS_ON_PAGE = 100
FILES_ON_PAGE = 200
MAX_KEYS = 500
MAX_NOTE = 500
# Of paths, in a filter of a list.
MAX_PATTERNS = 50
MAX_PATTERN = 500
# Of one pattern in the file scope of a scan, of which each list has at most MAX_PATTERNS.
MAX_SCOPE_PATTERN = 200
NOTHING_SELECTED = "the file scope selects no tracked file of this branch, so there is nothing to scan"
# Of a repository in one answer.
MAX_BRANCHES = 500
# The settings of a scan, on top of those that every review has, with what they are at first.
SCAN_SETTINGS = {"scanAiReview": True, "scanOsvLookup": True, "scanLocalAdvisories": False, "scanResolveUnpinned": False}
# About how many bytes the first download of an ecosystem is, as the server of OSV.dev said on 2026-12-31, and that of the two lists about exploitation.
DOWNLOAD_BYTES = {"npm": 226_000_000, "PyPI": 39_000_000, "crates.io": 4_000_000, "Go": 13_000_000, "Maven": 11_000_000, "Packagist": 12_000_000}
EXPLOITATION_BYTES = 5_000_000
EXPORTS = {"json": "json", "sarif": "sarif", "html": "html", "cyclonedx": "vex.cdx.json", "openvex": "openvex.json"}
COVERAGE_TARGET = 80
# The choice of the AI model before the user made one.
NO_CHOICE = {"provider": "anthropic", "model": DEFAULT_MODEL, "effort": DEFAULT_EFFORT, "baseUrl": "", "keyVariable": "", "test": None}
# How long the models that a provider listed are not asked for again, and how many lists are kept.
MODELS_SECONDS = 10 * 60
MAX_MODEL_LISTS = 20
# Of the coverage that is shown at first.
COVERAGE_DAYS = 90
PULL_STATUSES = ["not_reviewed", "in_progress", "completed", "failed", "stale"]
PULLS_ON_PAGE = 25
MAX_COMMITS = 50
MAX_NUMBER = 999_999_999
HTML = "text/html; charset=utf-8"
JSON = "application/json; charset=utf-8"
CONTENT_SECURITY_POLICY = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
# Of a report as a page: it has its styles in it, and runs nothing.
PRINT_POLICY = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; sandbox"
PRINT_PATH = "/print/"
PRINT_SECONDS = 10 * 60
MAX_PRINT_VIEWS = 10
# The parts of an assessment that a link can go to, by the markup before which the report has no name for them.
PRINT_PARTS = {"owasp": (b"<caption>", b"Findings by OWASP Top 10 category"), "compliance": (b"<h3>", b"Compliance mapping")}

# The only files served, by request path. No part of a URL is ever used as a file name.
STATIC = {
    "/": ("index.html", HTML),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/logo.png": ("logo.png", "image/png"),
}

# Where GitHub sends the browser back to after a redirect login.
CALLBACK = "/github/callback"

MAX_CONNECTIONS = 64
# For a whole request to arrive, and for its answer to be taken.
REQUEST_SECONDS = 30
# For input that is thrown away after an answer.
DRAIN_SECONDS = 2


class Response(NamedTuple):
    status: int
    type: str | None
    content: bytes
    headers: dict = {}


def _json(status: int, value: Any) -> Response:
    return Response(status, JSON, to_json(value).encode())


def _log(err: BaseException) -> None:
    line = describe(err)
    if isinstance(err, OSError) and isinstance(err.filename, str):
        # describe() adds the prefix for long paths, and takes a part of it off. The files of the store have it already.
        plain = re.sub(r"\A\\\\\?\\(UNC\\)?", lambda match: "\\\\" if match[1] else "", err.filename)
        line = line.replace(long_path(err.filename).removeprefix("\\\\?\\"), plain)
    print(line, file=sys.stderr, flush=True)


def _one_of(name: str, value: Any, allowed: list[str]) -> str:
    if value not in allowed:
        raise HttpError(400, f"{name} must be one of {', '.join(allowed)}")
    return value


def _text_option(name: str, value: Any) -> str:
    if not isinstance(value, str) or not value.strip(JS_SPACE) or re.search("[\x00-\x1f\x7f]", value):
        raise HttpError(400, f"{name} must be non-empty text on one line")
    return value


def _integer(name: str, value: str, low: int, high: int) -> int:
    if not re.fullmatch("[0-9]{1,9}", value) or not low <= int(value) <= high:
        raise HttpError(400, f"{name} must be a number from {low} to {high}")
    return int(value)


def _only_fields(body: dict, allowed: list[str]) -> None:
    for key in body:
        if key not in allowed:
            raise HttpError(400, f'unknown or unsuitable field "{key}"')


def _is_absolute(p: str) -> bool:
    # Not os.path.isabs: whether `\x` is absolute on Windows depends on the version of Python.
    return bool(re.match(r"[\\/]|[A-Za-z]:[\\/]", p)) if os.name == "nt" else p.startswith("/")


def _check_exclude(exclude: Any, name: str = "exclude") -> None:
    if not isinstance(exclude, list):
        raise HttpError(400, f"{name} must be a list of patterns")
    # git gets these after `--` and with a `:(glob)` prefix, so a leading dash is harmless.
    for pattern in exclude:
        _text_option(name, pattern)
        if re.match(r"[\\/]|[A-Za-z]:", pattern) or ".." in re.split(r"[\\/]", pattern):
            raise HttpError(400, f'{name} patterns must be relative to the repository root, without ".."')


def _review_options(body: dict) -> dict:
    security_only = body.get("securityOnly", False)
    if not isinstance(security_only, bool):
        raise HttpError(400, "securityOnly must be true or false")
    return {
        "securityOnly": security_only,
        "model": _text_option("model", body.get("model", DEFAULT_MODEL)),
        "effort": _one_of("effort", body.get("effort", DEFAULT_EFFORT), EFFORTS),
    }


def _scan_options(body: dict) -> dict:
    options = {name: body.get(name, usual) for name, usual in SCAN_SETTINGS.items()}
    for name, value in options.items():
        if not isinstance(value, bool):
            raise HttpError(400, f"{name} must be true or false")
    return options


def _scope_option(body: dict) -> dict:
    """{scope: {include, exclude}} of a full scan that is to read only some files, or {}. The patterns mean what the exclusions mean."""
    given = body.get("scope", {})
    if not isinstance(given, dict):
        raise HttpError(400, "scope must be an object")
    for key in given:
        if key not in ("include", "exclude"):
            raise HttpError(400, f'unknown field "{key}" in scope')
    scope = {}
    for name in ("include", "exclude"):
        patterns = given.get(name, [])
        _check_exclude(patterns, f"scope {name}")
        if len(patterns) > MAX_PATTERNS:
            raise HttpError(400, f"scope {name} must have at most {MAX_PATTERNS} patterns")
        if any(len(pattern) > MAX_SCOPE_PATTERN for pattern in patterns):
            raise HttpError(400, f"a pattern in scope {name} is longer than {MAX_SCOPE_PATTERN} characters")
        scope[name] = list(dict.fromkeys(patterns))
    return {"scope": scope} if any(scope.values()) else {}


def _select(root: str, options: dict, commit: str | None = None) -> tuple[set[str], int]:
    """selected_files() for the scope and the exclusions in the options of a scan."""
    scope = options.get("scope", {"include": [], "exclude": []})
    try:
        return selected_files(root, scope["include"], [*options["exclude"], *scope["exclude"]], commit)
    except GitError as err:
        if err.status is None:
            raise
        raise HttpError(400, "git does not accept one of the patterns, or could not list the files of this branch") from None


def _branch_option(body: dict) -> str | None:
    """The branch that a request names, None without one."""
    if "branch" not in body:
        return None
    if not is_branch_name(body["branch"]):
        raise HttpError(400, "branch must be a name that git allows for a branch")
    return body["branch"]


def _no_branch(name: str) -> HttpError:
    return HttpError(404, f'there is no branch "{clean_text(name, MAX_REF)}" in this repository any more; read the list of branches again')


def _index_lookups(root: str, excluded: set[str], packages: int) -> dict:
    """What a scan would ask the package index with scanResolveUnpinned, and how many packages OSV.dev would then get beyond the `packages` without it.

    This sends nothing: in place of the network there is a function that only notes the requests.
    """
    paths = []

    def note(scheme: str, host: str, port: int, path: str, timeout: float) -> dast.Response:
        paths.append(path)
        return dast.Response(status=404)

    index = PackageIndex(note, excluded)
    pinned_too = len(packages_to_look_up(root, excluded, index))
    # /pypi/<name>/json, and /pypi/<name>/<version>/json for a pinned one.
    unpinned = sum(path.count("/") == 3 for path in paths)
    return {"unpinned": unpinned, "pinned": len(paths) - unpinned, "overLimit": len(index.answers) - index.requests,"osvMore": pinned_too - packages + unpinned}


def _review_config(body: dict) -> dict:
    """The settings, checked like the options of a run. An empty model or effort stands for the default."""
    _only_fields(body, ["securityOnly", "exclude", "model", "effort", *SCAN_SETTINGS, "coverageTarget"])
    config = {"securityOnly": False, "exclude": [], "model": "", "effort": "", **_scan_options(body), "coverageTarget": COVERAGE_TARGET, **body}
    gates.percent_number("coverageTarget", config["coverageTarget"])
    _check_exclude(config["exclude"])
    _review_options({key: value for key, value in config.items() if value != "" or key not in ("model", "effort")})
    return config


def _config_of(repo: dict) -> dict:
    """The settings of a repository, without its gates, which are stored with them."""
    return _review_config({key: value for key, value in repo.get("config", {}).items() if key != "gates"})


def _with_config(repo: dict, body: dict) -> dict:
    """The body that starts a run, with the settings of the repository for what it leaves out."""
    config = _config_of(repo)
    if body["kind"] == "secrets":
        return {"exclude": config["exclude"], **body}
    full = "full" in (body.get("mode"), body.get("target"))
    return {**{key: value for key, value in config.items() if value != "" and (full or key not in SCAN_SETTINGS)}, **body}


def _run_options(root: str, body: dict) -> dict:
    """The options of a run, checked the way the CLI checks its flags."""
    # A secrets scan of every file is one of a branch.
    mode = _one_of("mode", body.get("mode", "working"), [*MODES, "full"] if body["kind"] == "review" or "branch" in body else MODES)
    options = {"mode": mode, "exclude": body.get("exclude", [])}
    _check_exclude(options["exclude"])
    if mode == "base":
        options["base"] = _text_option("base", body.get("base"))
        if not commit_of(root, options["base"]):
            raise HttpError(400, "base is not a branch or commit in this repository")
    elif "base" in body:
        raise HttpError(400, 'base needs mode "base"')
    if body["kind"] == "secrets":
        return options
    return {**options, **_review_options(body), **({**_scan_options(body), **_scope_option(body)} if mode == "full" else {})}


def _github_run_options(body: dict) -> dict:
    """The same for a GitHub repository. A pull request still needs its base branch."""
    exclude = body.get("exclude", [])
    _check_exclude(exclude)
    if body["kind"] == "secrets":
        return {"mode": _one_of("mode", body.get("mode", "full"), ["full"]), "exclude": exclude}
    options = {"target": _one_of("target", body.get("target"), TARGETS)}
    if options["target"] != "full":
        name, most = ("number", MAX_NUMBER) if options["target"] == "pull" else ("count", MAX_COMMITS)
        value = body.get(name)
        # JSON has one kind of number: 5.0 is 5.
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value % 1 != 0:
            raise HttpError(400, f"{name} must be a whole number")
        if not 1 <= value <= most:
            raise HttpError(400, f"{name} must be a number from 1 to {most}")
        options[name] = int(value)
    return {**options, "exclude": exclude, **_review_options(body), **({**_scan_options(body), **_scope_option(body)} if options["target"] == "full" else {})}


def _audit_options(repo: dict, body: dict) -> dict:
    """The options of an audit, with the settings of the repository for what `body` leaves out."""
    _only_fields(body, ["maxCalls", "focus", "model", "effort", "exclude"])
    config = {key: value for key, value in _config_of(repo).items() if key in ("model", "effort", "exclude") and value != ""}
    given = {"maxCalls": DEFAULT_CALLS,"focus": [], "model": DEFAULT_MODEL, "effort": DEFAULT_EFFORT, **config, **body}
    calls = given["maxCalls"]
    if isinstance(calls, bool) or not isinstance(calls, (int, float)) or calls % 1 != 0 or not MIN_CALLS <= calls <= MAX_CALLS:
        raise HttpError(400, f"maxCalls must be a whole number from {MIN_CALLS} to {MAX_CALLS}")
    _text_option("model", given["model"])
    _one_of("effort", given["effort"], EFFORTS)
    for name in ("focus", "exclude"):
        if not isinstance(given[name], list):
            raise HttpError(400, f"{name} must be a list")
        for pattern in given[name]:
            _text_option(name, pattern)
    given["maxCalls"] = int(calls)
    try:
        _check_options(_for_audit(given))
    except ValueError as err:
        raise HttpError(400, str(err)) from None
    return given


def _for_audit(options: dict) -> dict:
    """The stored options of an audit as run_audit() takes them."""
    return {"max_calls": options["maxCalls"], **{key: options[key] for key in ("focus", "model", "effort", "exclude")}}


def _check_audit(root: str, options: dict) -> None:
    """Refuse what run_audit() refuses before its first request, with its own words."""
    try:
        checked = _check_options(_for_audit(options))
        _check_focus(checked["focus"], _audited_names(root, checked["exclude"]))
    except ValueError as err:
        raise HttpError(400, str(err)) from None


def _has_credentials(connection: Connection) -> bool:
    """Whether there is a key for the provider, or for Claude a saved sign-in."""
    try:
        return connection.has_credentials()
    except Exception as err:
        if not is_auth_error(err):
            raise
        # A saved sign-in that cannot be read.
        _log(err)
        return False


def _asks_model(kind: str, options: dict) -> bool:
    return kind == "audit" or (kind == "review" and options.get("scanAiReview", True))


def _provider_of(connection: Connection) -> dict:
    """What is kept with a run about where its requests went."""
    return {"id": connection.provider.id, "label": connection.provider.label, "host": connection.host}


def _newest(runs: Iterable[dict]) -> list[dict]:
    """Of runs or checks with the newest first: the newest that is done, and before it the newest one when that failed."""
    found = []
    for run in runs:
        if run["status"] == "done":
            return [*found, run]
        if run["status"] == "failed" and not found:
            found.append(run)
    return found


def _as_input(repo: dict, run: dict, states: dict) -> dict:
    """An audit or a scan as build_assessment() takes it, with what the user said about its findings."""
    result = {**run, "findings": scans.with_states(run["findings"], states)}
    return {"repositoryId": repo["id"], "repository": repo["name"], "branch": run.get("branch"), "commit": run.get("commit"), "time": run.get("finishedAt") or run["startedAt"], "result": result}


def _audit_status(result: dict, focus: list[str]) -> str:
    """An audit that examined nothing is failed: as "done" it would replace the current findings with none."""
    if "status" in result:
        return "failed" if result["status"] == "failed" else "done"
    entries = (result["surface"] or {}).get("entryPoints", [])
    unexamined = result["surface"] is None or (entries and not _in_focus(entries, focus))
    # What describe() says. The audit has it here instead of raising when there were findings before the sign-in was rejected.
    signed_out = any(error.startswith("Not signed in to ") for error in result["errors"])
    return "failed" if signed_out or (result["errors"] and unexamined) else "done"


def _run_fields(repo: dict, body: dict) -> list[str]:
    """The fields a request for a run may have."""
    review = ["securityOnly", "model", "effort"] if body["kind"] == "review" else []
    scan = [*SCAN_SETTINGS, "scope", "branch"]
    if repo.get("source") != "github":
        return ["kind", "mode", "base", "exclude", *review, *([] if body.get("mode") != "full" else scan if review else ["branch"])]
    if body["kind"] == "secrets":
        return ["kind", "mode", "exclude", "branch"]
    target = body.get("target")
    extra = scan if target == "full" else ["count" if target == "commits" else "number"]
    return ["kind", "target", *extra, "exclude", *review]


def _github_fields(info: dict) -> dict:
    """The registry fields that come from GitHub."""
    same = ("private", "fork", "archived", "defaultBranch", "htmlUrl", "language", "sizeKb")
    return {**{key: info[key] for key in same}, "branch": info["defaultBranch"], "updatedAt": info["pushedAt"]}


def _is_full_scan(run: dict) -> bool:
    return run["kind"] == "review" and "full" in (run["options"].get("mode"), run["options"].get("target"))


def _to_audit(run: dict, states: dict) -> dict:
    """An audit as its page shows it: its findings with their states, and the counts of the open ones."""
    # Those that failed early have no more than any run.
    return {"branch": None, "commit": None, "surface": None, "usage": None, **run, "findings": scans.with_states(run["findings"], states), "counts": scans.count_by_severity(_open_findings(run, states))}


def _coverage_row(audit: dict) -> dict | None:
    """The numbers of the coverage of an audit, without its lists. None for one of an earlier version, or that did not end."""
    coverage = audit.get("coverage")
    if not coverage:
        return None
    same = ("groups_examined", "groups_total", "files_in_scope", "requests_sent", "request_cap")
    # The list of those refuted has at most 100, and `dropped` counts all.
    return {**{key: coverage[key] for key in same}, "files_read": len(coverage["files_read"]), "refuted": audit["usage"]["dropped"]}


def _audit_row(repo: dict, run: dict, states: dict) -> dict:
    audit = _to_audit(run, states)
    surface, usage = audit["surface"], audit["usage"]
    return {
        "repoId": repo["id"],
        "repoName": repo["name"],
        "runId": run["id"],
        **{key: audit[key] for key in ("startedAt", "finishedAt", "branch", "commit", "status", "counts")},
        "entryPoints": surface and len(surface["entryPoints"]),
        "calls": usage and usage["calls"],
        "model": run["options"].get("model"),
        "provider": run.get("provider"),
        "maxCalls": run["options"]["maxCalls"],
        "errorCount": len(run["errors"]),
        "auditStatus": run.get("auditStatus") or {"done": "partial", "failed": "failed"}.get(run["status"]),
        "coverage": _coverage_row(audit),
    }


def _assert_verified(target: dict) -> None:
    if not target["verification"]["verified"]:
        why = f" ({target['verification']['reason']})" if target["verification"]["reason"] else ""
        raise HttpError(409, f"the ownership of this site is not verified{why}: publish the DNS record or the file that the target names, then verify it", "target_unverified")


def _is_recent(verification: dict, host: str) -> bool:
    """Whether the proof of ownership need not be looked for again."""
    now = now_ms()
    return host in ownership.LOOPBACK or iso_date(now - VERIFIED_DAYS * 86_400_000) <= verification["at"] <= iso_date(now)


def _record_names(target: dict) -> list[str]:
    """Where to publish a DNS record that proves the ownership of a target: at its host and the domains above it, the host first."""
    return (ownership.to_publish(target)["dns"] or {}).get("names", [])


def _to_discover(name: str) -> str | None:
    """The domain that a record with this name proves, or None when no discovery can be made of it."""
    with contextlib.suppress(ValueError):
        label, _, domain = name.partition(".")
        return recon._domain(domain if label in ownership.TXT_NAMES else name)
    return None


def _proven_domain(target: dict) -> str | None:
    """The domain whose own DNS record proved the ownership of this target. Only this one can be discovered, no other above or below it."""
    found = target["verification"]
    # Proofs of earlier versions do not say where the record was.
    proven = found["verified"] and found.get("method") == "dns" and found.get("name") in ownership.record_names(target)
    return _to_discover(found["name"]) if proven else None


def _proofs(targets: list[dict]) -> dict[str, dict]:
    """The target with the newest proof of each domain that can be discovered."""
    proven = [(domain, target) for target in targets if (domain := _proven_domain(target))]
    return dict(sorted(proven, key=lambda pair: pair[1]["verification"]["at"]))


def _unproven(domain: str, targets: list[dict]) -> HttpError:
    """The refusal of a discovery, with the record that would allow it."""
    name = f"{ownership.TXT_NAME}.{domain}"
    # A record at the host itself is found before one at a domain above it.
    able = sorted((target for target in targets if name in _record_names(target)), key=lambda target: target["host"].rstrip(".") != domain)
    advice = f"Add a site of {domain} as a target first"
    if able:
        target = able[0]
        advice = f"Publish the TXT record {name} with the value {ownership.to_publish(target)['dns']['value']}, then verify {target['origin']} again"
        found = target["verification"].get("name")
        if found and found != name:
            advice += f". Remove its record at {found}, which is found first"
    return HttpError(409, f"a discovery lists every host of a domain, so a DNS record at the domain itself is required, and no verified site has one at {name}. {advice}", "domain_unproven")


def _seconds_left(ended: str, pause: int) -> int:
    """How much of a pause since a stored date is left. At most all of it, also when the clock was changed."""
    passed = now_ms() / 1000 - datetime.fromisoformat(ended).timestamp()
    return math.ceil(min(pause, pause - passed))


def _web_check_row(check: dict) -> dict:
    same = ("id", "targetId", "startedAt", "finishedAt", "status", "counts")
    return {**{key: check[key] for key in same}, "origin": check["target"].get("origin"), "frontStatus": check["target"].get("front_status")}


def _redirected_to(result: dict) -> str | None:
    """The origin of another host that the front page redirects to. The check names such an address but does not follow it."""
    for request in result["requests"]:
        shown = next((header["value"] for header in request["headers"] if header["name"] == "location"), "")
        # Only the redirects of the front page are reported in this way, not those of the other requests.
        if shown and any(error.startswith(f"The redirect to {shown} was not followed: ") for error in result["errors"]):
            with contextlib.suppress(ValueError):
                parts = dast._parse(urljoin(request["address"], shown))
                host = dast._host(parts)
                # A very long address is cut.
                if host != result["target"]["host"] and "…" not in parts.netloc:
                    return dast._origin(parts.scheme, host, parts.port or dast.PORTS[parts.scheme])
    return None


def _head(root: str) -> str | None:
    # Fails before the first commit.
    with contextlib.suppress(Exception):
        return git(root, "rev-parse", "--verify", "--quiet", "HEAD").strip(JS_SPACE)
    return None


def _first_commit(root: str) -> str | None:
    """The day in UTC of the oldest commit without a parent, None before there is one."""
    # Fails before the first commit.
    with contextlib.suppress(Exception):
        times = git(root, "log", "--max-parents=0", "--format=%ct", "HEAD", "--").split()
        return iso_date(min(map(int, times)) * 1000)[:10]
    return None


def _collect_full(root: str, exclude: list[str]) -> tuple[dict, dict]:
    """Every file at HEAD as changes, and what a full scan records about them."""
    changes = collect_changes(root, full=True, exclude=exclude)
    return changes, {"commit": _head(root), "totals": {**changes["totals"], "lines": sum(len(new_lines(f["diff"])) for f in changes["files"])}}


def _skipped_count(totals: dict) -> int:
    return sum(totals["skipped"].values())


def _open_findings(run: dict, states: dict) -> list[dict]:
    return [f for f in run["findings"] if not scans.state_of(f, states)]


def _split_changed(root: str, run: dict, findings: list[dict]) -> tuple[list[dict], list[dict]]:
    """The findings whose code is still what the scan found, and the others, as untriaged. Those that no triage judges or can read are among the first."""
    code = _Code(root, findings)
    scanned = datetime.fromisoformat(run["finishedAt"] or run["startedAt"]).timestamp()
    same, changed = [], []
    for finding in findings:
        if _why_not(finding["kind"]) or code.problem(finding):
            same.append(finding)
        elif finding.get("snippet"):
            # As the module shows the line, where a credential that the scanner took out stays out.
            is_same = code._line(finding["file"], finding["line"]).strip() == _snippet(finding["snippet"]).strip()
            (same if is_same else changed).append(finding)
        else:
            # ponytail: the scanner of dead code stores no line, so any later change of the file counts. A stored line would tell.
            is_same = os.path.getmtime(long_path(os.path.join(root, finding["file"]))) <= scanned
            (same if is_same else changed).append(finding)
    return same, _left(changed, CODE_CHANGED)


def _with_places(root: str, result: dict) -> dict:
    """The result of a secrets run, whose findings say whether they are in test code, as those of a full scan do."""
    return {**result, "findings": with_context(root, identified(result["findings"], "secrets"))}


def _to_scan(run: dict, states: dict, gate_status: str | None) -> dict:
    totals = run.get("totals")
    size = (run.get("facts") or {}).get("size") or {}
    findings = [f for f in _open_findings(run, states) if not scans.in_test_code(f)]
    security = sum(map(is_security, findings))
    return {
        "runId": run["id"],
        "startedAt": run["startedAt"],
        "finishedAt": run["finishedAt"],
        "status": run["status"],
        "branch": run.get("branch"),
        "commit": run.get("commit"),
        "files": size.get("files"),
        "lines": size.get("lines"),
        "reviewed": scans.reviewed_size(run),
        # Of the review, when the model gave an answer.
        "model": run["options"].get("model") if scans.used_model(run) else None,
        "provider": run.get("provider") if scans.used_model(run) else None,
        "skippedCount": totals and _skipped_count(totals),
        "exclude": run["options"]["exclude"],
        "counts": scans.count_by_severity(findings),
        "tally": scans.tally(findings),
        "securityCount": security,
        "qualityCount": len(findings) - security,
        # Of these two those of the model, which not every scan has.
        "aiSecurity": sum(_kind_filter(f) == "ai-security" for f in findings),
        "aiQuality": sum(_kind_filter(f) == "ai-quality" for f in findings),
        "risk": run["risk"] and risk_level(findings),
        "errorCount": len(run["errors"]),
        "gateStatus": gate_status,
        "security": security_score(run, findings),
        **scans.place_of(run),
    }


def _scan_state(finished: list[dict], attempt: dict | None) -> str:
    """How the newest full scan of a repository is: done, running, failed or never."""
    return attempt["status"] if attempt else "done" if finished else "never"


def _answers(run: dict) -> dict[str, str]:
    """For each kind what a finished scan says about it: done, failed, or off when the user left it out or it is newer than the scan. Scans of earlier versions have no answer for most."""
    said = {kind: scans._status(run, kind) for kind in FINDING_KINDS}
    return {kind: "failed" if status == "off" and kind not in ("ai", "sca", "supplychain") else status for kind, status in said.items()}


def _place(repo: dict, run: dict | None) -> dict:
    return {"repoId": repo["id"], "repoName": repo["name"], "runId": run and run["id"]}


def _current_branch(root: str) -> str | None:
    return git(root, "branch", "--show-current").strip(JS_SPACE) or None


def _reviews_pull(run: dict, number: int) -> bool:
    return run["kind"] == "review" and run["options"].get("target") == "pull" and run["options"]["number"] == number


def _to_review(run: dict, current: str | None) -> dict:
    reviewed = run.get("headSha")
    same = ("status", "startedAt", "finishedAt", "counts", "risk", "errorCount")
    return {"runId": run["id"], **{key: run[key] for key in same}, "headShaReviewed": reviewed, "stale": reviewed != current if reviewed and current else None}


def _pull_status(review: dict | None) -> str:
    """The status of a pull request on the board, from its `review`. The page derives it in the same way."""
    if not review:
        return "not_reviewed"
    if review["status"] != "done":
        return "in_progress" if review["status"] == "running" else "failed"
    return "stale" if review["stale"] else "completed"


def _what_counts(options: dict, provider: dict | None) -> dict:
    """Of the options of a full scan those that its result depends on, to compare two scans of one commit. Those of the review only when there is one."""
    review = {**{name: options.get(name) or None for name in ("securityOnly", "model", "effort")}, "provider": provider} if options.get("scanAiReview") else {}
    scope = options.get("scope") or {}
    return {**{name: options.get(name) for name in SCAN_SETTINGS}, "scanLocalAdvisories": bool(options.get("scanLocalAdvisories")), "exclude": sorted(set(options["exclude"])), "scope": {name: sorted(patterns) for name, patterns in scope.items()}, **review}


def _with_missing(repo: dict) -> dict:
    shown = {"source": "local", **{key: value for key, value in repo.items() if key not in ("config", "unnamedBranch")}, "missing": is_missing(repo)}
    return {**shown, "downloaded": has_copy(repo["path"])} if shown["source"] == "github" else shown


def _severity_order(row: dict) -> int:
    """For sorting. The rows without a severity come last."""
    return SEVERITIES.index(row["severity"]) if row["severity"] else len(SEVERITIES)


def _level_order(row: dict) -> int:
    """The same by the level of the advisories. Only a row without an advisory has no severity either."""
    return scans.LEVELS.index(row["level"]) if row["severity"] else len(scans.LEVELS)


def _standing_order(row: dict) -> int:
    return scans.STANDINGS.index(scans.licence_standing(row))


def _kind_filter(finding: dict) -> str:
    """The kind of a finding, where those of the model are two: about security, which the Hotlist ranks, and about anything else."""
    return finding["kind"] if finding["kind"] != "ai" else "ai-security" if is_security(finding) else "ai-quality"


def _listed(name: str, rows: list[dict], query: dict, size: int, text: Callable[[dict], str], sorts: dict[str, Callable[[dict], Any]]) -> dict:
    """A page of `rows`, which are in their default order: those whose `text` has the search in it, by one of `sorts`, which a "-" before it reverses."""
    wanted = _integer("page", query.get("page", "1"), 1, MAX_NUMBER)
    sought = query.get("search", "").strip(JS_SPACE).lower()
    found = [row for row in rows if sought in text(row).lower()] if sought else rows
    if "sort" in query:
        sort = _one_of("sort", query["sort"], [*sorts, *(f"-{key}" for key in sorts)])
        found = sorted(found, key=sorts[sort.removeprefix("-")], reverse=sort.startswith("-"))
    pages = max(1, -(-len(found) // size))
    page = min(wanted, pages)
    return {name: found[(page - 1) * size : page * size], "page": page, "pages": pages, "total": len(found)}


def _day(name: str, text: str) -> str:
    # The function also takes other forms, such as 2026-W53-1.
    with contextlib.suppress(ValueError):
        if date.fromisoformat(text).isoformat() == text:
            return text
    raise HttpError(400, f"{name} must be a day such as 2026-12-31")


def _days(query: dict, first: str, last: str) -> tuple[str, str]:
    """from and to, with these where they are missing."""
    days = _day("from", query.get("from", first)), _day("to", query.get("to", last))
    if days[0] > days[1]:
        raise HttpError(400, "from must not be after to")
    return days


def _recent_days(query: dict) -> tuple[str, str]:
    """The same, by default the COVERAGE_DAYS that end with today or with to."""
    last = _day("to", query.get("to", iso_date(now_ms())[:10]))
    try:
        first = (date.fromisoformat(last) - timedelta(days=COVERAGE_DAYS - 1)).isoformat()
    except OverflowError:
        first = last
    return _days(query, first, last)


def _is_true(query: dict, name: str, default: str) -> bool:
    return _one_of(name, query.get(name, default), ["true", "false"]) == "true"


def _download(kind: str, repo_name: str, extension: str, day: str) -> dict:
    """The headers for a file to save. What a repository is called can be anything."""
    # Two for a character that is two in UTF-16, as in JavaScript.
    name = re.sub("[^A-Za-z0-9_.-]", lambda match: "__" if match[0] > "\uffff" else "_", repo_name)
    return {"Content-Disposition": f'attachment; filename="openaunt-{kind}-{name}-{day}.{extension}"'}


def _excel(report: dict, kind: str, name: str) -> Response:
    try:
        data = workbook(report)
    except ValueError as err:
        raise HttpError(400, str(err)) from None
    return Response(200, XLSX, data, _download(kind, name, "xlsx", report["meta"]["generated"][:10]))


def _is_same(a: dict, b: dict) -> bool:
    return all(a[key] == b[key] for key in ("file", "line", "title")) or ("fingerprint" in a and a["fingerprint"] == b.get("fingerprint"))


def _error_code(err: Exception) -> str:
    """The code Node gives for a file system error. For Windows these two are both EACCES in Python."""
    return {5: "EPERM", 32: "EBUSY"}.get(getattr(err, "winerror", None)) or errno.errorcode.get(getattr(err, "errno", None), "unknown error")


CRYPTO_KINDS = [*PRIMITIVES, "protocol", "key", "certificate"]
# For the lists of packages and of repositories.
PACKAGE_SORTS = {"name": lambda row: (collation_key(row["name"]), row["version"]), "ecosystem": lambda row: row["ecosystem"], "file": lambda row: (collation_key(row["file"]), row["line"])}
REPOSITORY_SORTS = {"name": lambda row: collation_key(row["repoName"]), "scannedAt": lambda row: row["scannedAt"] or ""}


def _package_text(row: dict) -> str:
    return "\n".join([row["name"], row["version"], row["licence"] or "", *row["files"], *(name for v in row.get("advisories", []) for name in (v["id"], *v["aliases"]))])


def _path_filter(query: dict) -> Callable[[str], bool]:
    """Whether a path is one that `include` and `exclude` ask for, each with one pattern on a line."""
    found = {}
    for name in ("include", "exclude"):
        found[name] = [line.strip(JS_SPACE) for line in query.get(name, "").split("\n") if line.strip(JS_SPACE)]
        if len(found[name]) > MAX_PATTERNS or any(len(pattern) > MAX_PATTERN for pattern in found[name]):
            raise HttpError(400, f"{name} must have at most {MAX_PATTERNS} patterns of {MAX_PATTERN} characters")
        _check_exclude(found[name], name)
    return scans.path_filter(**found)


def _flag(value: bool | None) -> str:
    return "unknown" if value is None else "true" if value else "false"


PACKAGE_FILTERS = {"dev": lambda row: _flag(row["dev"]), "direct": lambda row: _flag(row["direct"])}
FILTER_VALUES = {"dev": ["true", "false"], "direct": ["true", "false", "unknown"], "fix": ["true", "false"], "level": [level or "none" for level in scans.LEVELS], "relation": list(RELATIONS), "licenceClass": list(scans.STANDINGS), "vulnerable": ["true", "false"]}
# Of GET /api/findings.
FINDING_FILTERS = [*(kind for kind in FINDING_KINDS if kind != "ai"), "ai-security", "ai-quality", "pentest"]


def _chosen(rows: list[dict], query: dict, filters: dict[str, Callable[[dict], list[str]]]) -> tuple[list[dict], dict]:
    """The rows that the filters of the query leave, and the numbers for a page with these filters. Each of `filters` gives the values that a row has."""
    wanted = {name: _one_of(name, query[name], FILTER_VALUES[name]) for name in filters if name in query}
    shown = [row for row in rows if all(value in filters[name](row) for name, value in wanted.items())]
    counts = {name: Counter(value for row in rows for value in values_of(row)) for name, values_of in filters.items()}
    return shown, {"of": len(rows), "choices": {name: [{"value": value, "count": count[value]} for value in FILTER_VALUES[name] if count[value]] for name, count in counts.items()}}


def _chosen_packages(rows: list[dict], components: list[dict], query: dict, filters: dict[str, Callable[[dict], str]]) -> tuple[list[dict], dict]:
    """The rows that the filters of the query leave, and with `details` the numbers for a page with these filters."""
    if unsuitable := [name for name in FILTER_VALUES if name in query and name not in filters]:
        raise HttpError(400, f"{unsuitable[0]} is a filter of packages with details=true")
    wanted = {name: _one_of(name, query[name], FILTER_VALUES[name]) for name in filters if name in query}
    in_paths = _path_filter(query)
    # Of a package that is in many files the row names only some.
    places = {(c["ecosystem"], c["name"], c["version"]) for c in components if in_paths(c["file"])}
    shown = [row for row in rows if all(filters[name](row) == value for name, value in wanted.items()) and (row["ecosystem"], row["name"], row["version"]) in places]
    if not _is_true(query, "details", "false"):
        return shown, {}
    sought = query.get("search", "").strip(JS_SPACE).lower()
    matching = sum(sought in _package_text(row).lower() for row in shown)
    counts = {name: Counter(map(value_of, rows)) for name, value_of in filters.items()}
    return shown, {"matching": matching, "of": len(rows), "choices": {name: [{"value": value, "count": count[value]} for value in FILTER_VALUES[name] if count[value]] for name, count in counts.items()}}


class _Counted:
    """A response that tells how many bytes were read from it."""

    def __init__(self, response: Any, count: Callable[[int], None]):
        self._response, self._count, self.headers = response, count, response.headers

    def __enter__(self) -> "_Counted":
        return self

    def __exit__(self, *reason: Any) -> None:
        self._response.close()

    def _counted(self, data: bytes) -> bytes:
        self._count(len(data))
        return data

    def read1(self, size: int) -> bytes:
        return self._counted(self._response.read1(size))

    def readline(self, size: int) -> bytes:
        return self._counted(self._response.readline(size))


class Dashboard:
    """What the endpoints do. In tests `make_stage` and `audit_stage` replace the model, `osv` the way to OSV.dev, `web` that to web sites,
    `txt` the lookup of TXT records, and `triage_transport`, one of httpx, the way to the model for a triage.

    Requests and the active job run in threads of their own. The locks here guard what they share, `store.lock` its files, and
    Github its connection. They are taken in this order: `_changing`, one of `_guidance_locks`, then `_lock` or `store.lock`, never both of these.
    `_web_lock` is never held together with another one.
    """

    def __init__(self, directory: str, github: Github, make_stage: Callable[..., Stage] = anthropic_stage, osv: Transport | None = None, audit_stage: AuditStage | None = None, web: dast.Transport | None = None, txt: ownership.Txt | None = None, triage_transport: Any = None):
        self.use(directory)
        self.github = github
        # Where GitHub sends the browser back to. Set once the port is known.
        self.callback = ""
        self._make_stage = make_stage
        self._osv = osv
        self._audit_stage = audit_stage
        self._web = web
        self._txt = txt
        self._triage_transport = triage_transport
        # What runs now, or None: a Job, with the run itself as `run`. A run there is replaced, never changed, except that its progress grows.
        # That of a triage has the scan as `run`, and {id, batches: {done, total}, requests} as `triage`.
        self._job = None
        # Guards `_job` itself. Every state request waits for it, so it is never held during work on the disk, in git or on the network.
        self._lock = threading.Lock()
        # Held from the check that nothing runs, or not in this repository, to what depends on it: a start, the next repository
        # of a scan, a removal. That includes work on the disk, so no request that only reads takes it.
        self._changing = threading.Lock()
        # Guard the guidance files of a repository, by its id: on Windows they cannot be replaced while another request reads them.
        self._guidance_locks = {}
        # The check of a web site or the discovery that runs now as it was at its start, or None, and when the last check of each host ended, by the
        # monotonic clock. A discovery checks hosts too, so there is one of both at a time. Its progress grows.
        self._web_check = None
        self._web_ended = {}
        # When the last discovery of each domain ended, as a date. The stored ones say it too, until they are deleted.
        self._discovered = {}
        # Guards these three. Never held during work on the disk or on the network.
        self._web_lock = threading.Lock()
        # The reports to print, by the key in their address: (when it ends by the monotonic clock, content). Guarded by `_lock`.
        self._prints = {}
        # The keys that the user gave for this session, by the id of the provider. Nowhere else, and never in an answer. Guarded by `_lock`.
        self._keys = {}
        # The update of the local advisory database that runs now or was the last one, or None. Replaced, never changed, except for its bytes and progress. Guarded by `_lock`.
        self._update = None
        # The models that a provider listed, by its id, address and key: (when they are asked for again, ids). Guarded by `_lock`.
        self._models = {}

    def use(self, directory: str) -> None:
        """Work on the data in `directory`. Before the first request only."""
        self.directory = directory
        self.store = Store(directory)

    def _connect(self, profile: dict) -> Connection:
        """The connection for a choice as it is stored, with the key of this session or the environment."""
        with self._lock:
            key = self._keys.get(profile["provider"]) if isinstance(profile["provider"], str) else None
        test = profile.get("test") or {}
        try:
            return connect(profile["provider"], profile["model"], profile["effort"], profile["baseUrl"], profile["keyVariable"], key, **{name: test[name] for name in ("tools", "schema", "format") if name in test})
        except ValueError as err:
            raise HttpError(400, str(err)) from None

    def _connection(self, repo: dict | None = None) -> Connection:
        """What the AI features use now. A damaged choice raises: code must not go to another provider than the one that was chosen.

        Until there is a choice it is Claude, with the model of the settings of `repo`, which had one of its own in earlier versions.
        """
        profile = self.store.profile()
        config = _config_of(repo) if repo and not profile else {"model": "", "effort": ""}
        return self._connect(profile or {**NO_CHOICE, "model": config["model"] or DEFAULT_MODEL, "effort": config["effort"]})

    def _with_choice(self, repo: dict) -> dict:
        """The repository, in its settings the model and the effort of the choice, if there is one."""
        profile = self.store.profile()
        return {**repo, "config": {**repo.get("config", {}), "model": profile["model"], "effort": profile["effort"] if profile["provider"] == "anthropic" else ""}} if profile else repo

    def _show_connection(self, connection: Connection) -> dict:
        return {"provider": connection.provider.id, "label": connection.provider.label, "host": connection.host, "model": connection.model, "effort": connection.effort or None, "tools": connection.tools}

    def _find_repo(self, id: str) -> dict:
        for repo in self.store.list_repos():
            if repo["id"] == id:
                return repo
        raise HttpError(404, "no such repository")

    def _find_github_repo(self, id: str) -> dict:
        repo = self._find_repo(id)
        if repo.get("source") != "github":
            raise HttpError(400, "only a GitHub repository has pull requests here")
        return repo

    def _root_to_read(self, repo: dict) -> str:
        return open_copy(self.directory, repo) if repo.get("source") == "github" else open_repo(repo)

    # Branches

    def _first_branch(self, repo: dict) -> tuple[bool, str | None]:
        """Whether a local repository has a stored full scan, and the branch of the first one that has any."""
        # ponytail: reads all runs. Only for a repository whose scans are all from before the tracked branch was stored, or that has none.
        found = [run["branch"] for run in self.store.runs(repo["id"]) if _is_full_scan(run) and "branch" in run]
        return bool(found), next((branch for branch in reversed(found) if branch), None)

    def _audited_first(self, repo: dict) -> str | None:
        """The branch of the oldest audit that has any, for a repository without a scan."""
        return next((run["branch"] for run in reversed(list(self.store.audits(repo["id"]))) if run.get("branch")), None)

    def _tracked(self, repo: dict) -> str | None:
        """The one branch whose runs the current findings are from. None for a repository that was only scanned with a detached HEAD."""
        if "trackedBranch" in repo:
            return repo["trackedBranch"]
        if repo.get("source") == "github":
            return repo.get("defaultBranch")
        scanned, branch = self._first_branch(repo)
        return branch if scanned else self._audited_first(repo) or repo.get("branch")

    def _branch_of(self, repo: dict, run: dict, tracked: str | None) -> str | None:
        """The branch that a run was of. Earlier versions stored it for full scans and audits only."""
        if "branch" in run:
            return run["branch"]
        return repo.get("defaultBranch") if repo.get("source") == "github" else repo.get("unnamedBranch", tracked)

    def _counts(self, repo: dict) -> Callable[[dict], bool]:
        """Whether a run is one that the current findings can be from: about the tracked branch, and all of it. A pull request is about another branch."""
        tracked = self._tracked(repo)
        return lambda run: not is_partial(run) and run["options"].get("target") != "pull" and self._branch_of(repo, run, tracked) == tracked

    def _show(self, repo: dict) -> dict:
        return {**_with_missing(repo), "trackedBranch": self._tracked(repo)}

    def _choose_branch(self, repo: dict, branch: str | None, default: str | None = None) -> tuple[dict, dict]:
        """What a run on `branch` has in its options, and what it stores about its place. The options name a branch only when that has files of its own.

        Without `branch` it is the `default` one on GitHub, and what is checked out in a local repository.
        """
        if repo.get("source") == "github":
            if branch in (None, default):
                return {}, {"branch": default}
            commit = self.github.branches(self.directory, repo["fullName"], refresh=True)[0].get(branch)
        else:
            root = open_repo(repo)
            current = _current_branch(root)
            if branch in (None, current):
                return {}, {"branch": current, "workingTree": True}
            commit = local_branches(root).get(branch)
        if not commit:
            raise _no_branch(branch)
        return {"branch": branch}, {"branch": branch, "commit": commit}

    def _root_of_run(self, repo: dict, run: dict) -> str:
        """The files that a run was of, and never those of another branch. They can be newer than the run. Raises with the code copy_gone when they are not there."""
        if "branch" not in run:
            return self._root_to_read(repo)
        branch, shown = run["options"].get("branch"), clean_text(run["branch"] or "a detached HEAD", MAX_REF)
        if repo.get("source") == "github":
            if branch is not None:
                return open_branch_copy(self.directory, repo, branch)
            if run["branch"] != repo["defaultBranch"]:
                raise HttpError(409, f"this was the default branch, {shown}, and the copy has another one now; start a new scan of {shown}", GONE)
            return open_copy(self.directory, repo)
        if branch is not None:
            raise HttpError(409, f"this scan read an export of the committed files of {shown}, which was deleted when it ended; check out that branch and start a new scan of it", GONE)
        root = open_repo(repo)
        # The branch of a scan of an earlier version can have been renamed since.
        if _current_branch(root) != run["branch"] and ("workingTree" in run or run["branch"] in local_branches(root)):
            raise HttpError(409, f"this scan was of the working tree on {shown}, and another branch is checked out now; check out {shown} again or start a new scan", GONE)
        return root

    @contextlib.contextmanager
    def _files_of(self, run: dict, source: str, commit: str | None, working: bool, is_export: bool) -> Iterator[str]:
        """The directory whose files a run reads: `source`, or for as long as it runs an export of a commit or of the files that its scope selects."""
        options = run["options"]
        scoped = bool(options.get("scope"))
        if not scoped and not is_export:
            yield source
            return
        names = (_select(source, options, commit)[0] if commit else set()) if scoped else None
        current = _select(source, options)[0] if scoped and working else None
        if scoped and not (names if current is None else current):
            raise HttpError(409, NOTHING_SELECTED)
        run["progress"].append("Exporting the files that this scan reads…")
        with exported(self.github, self.directory, run["id"], source, commit, names, current) as root:
            yield root

    def branches(self, ids: tuple, query: dict, body: dict) -> dict:
        repo = self._find_repo(ids[0])
        refresh = _is_true(query, "refresh", "false")
        sought = query.get("search", "").strip(JS_SPACE).lower()
        tree = None
        if repo.get("source") == "github":
            listed, read_at = self.github.branches(self.directory, repo["fullName"], refresh)
            first = repo["defaultBranch"]
        else:
            root, read_at = open_repo(repo), iso_date(now_ms())
            listed, first = local_branches(root), _current_branch(root)
            tree = {"branch": first, "commit": _head(root)}
        tracked = self._tracked(repo)
        scanned = {self._branch_of(repo, run, tracked) for run in self.store.runs(repo["id"]) if run["status"] == "done" and _is_full_scan(run)}
        # A name that git itself would refuse cannot be asked for.
        named = {name: commit for name, commit in listed.items() if is_branch_name(name)}
        found = sorted((name for name in named if sought in name.lower()), key=lambda name: (name != first, name != tracked, name not in scanned, collation_key(name), name))
        rows = [{"name": name, "commit": named[name], "default": name == first, "tracked": name == tracked, "scanned": name in scanned} for name in found[:MAX_BRANCHES]]
        return {"branches": rows, "matching": len(found), "total": len(listed), "readAt": read_at, "trackedBranch": tracked, "workingTree": tree}

    def track_branch(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, ["trackedBranch"])
        branch = _branch_option({"branch": body.get("trackedBranch")})
        repo = self._find_repo(ids[0])
        tracked = self._tracked(repo)
        if not any(self._branch_of(repo, run, tracked) == branch for run in self.store.runs(repo["id"]) if _is_full_scan(run)):
            known = self.github.branches(self.directory, repo["fullName"])[0] if repo.get("source") == "github" else local_branches(open_repo(repo))
            if branch not in known:
                raise _no_branch(branch)
        with self.store.lock:
            repo = self._find_repo(repo["id"])
            # The runs that do not say their branch stay with the one that they counted for.
            self.store.update_repo(repo["id"], {"trackedBranch": branch, "unnamedBranch": repo.get("unnamedBranch", tracked)})
        return {"repo": self._show(self._find_repo(repo["id"]))}

    def scan_plan(self, ids: tuple, query: dict, body: dict) -> dict:
        repo = self._find_repo(ids[0])
        github = repo.get("source") == "github"
        branch = _branch_option(query)
        given = {name: _is_true(query, name, "") for name in SCAN_SETTINGS if name in query}
        scope = {name: [line for line in query.get(name, "").split("\n") if line] for name in ("include", "exclude")}
        asked = _with_config(self._with_choice(repo), {"kind": "review", "target" if github else "mode": "full", **given, "scope": scope})
        clean, read = None, None
        if github:
            options, name = _github_run_options(asked), branch or repo["defaultBranch"]
            commit = self.github.branches(self.directory, repo["fullName"])[0].get(name)
            if not commit:
                raise _no_branch(name)
            root = repo["path"] if name == repo["defaultBranch"] else branch_copy_path(self.directory, repo, name)
            if has_copy(root):
                root = self._root_to_read(repo) if name == repo["defaultBranch"] else open_branch_copy(self.directory, repo, name)
                read = _head(root)
        else:
            root = open_repo(repo)
            options, name = _run_options(root, asked), _current_branch(root)
            if branch in (None, name):
                commit = read = _head(root)
                clean = is_clean(root)
            else:
                name, commit = branch, local_branches(root).get(branch)
                if not commit:
                    raise _no_branch(branch)
                read = commit
        files = None
        # Without a commit there can still be files that are not committed yet.
        if read or not github:
            selected, total = _select(root, options, None if github or clean is not None else commit)
            files = {"selected": len(selected), "total": total, "commit": read}
        return {"branch": name, "commit": commit, "clean": clean, "files": files, "same": self._same_scan(repo, name, commit, options) if commit and clean is not False else None}

    def _same_scan(self, repo: dict, branch: str | None, commit: str, options: dict) -> dict | None:
        """The newest finished scan of a branch when it was of this commit, with options that give the same result and the same files."""
        tracked = self._tracked(repo)
        run = next((run for run in self.store.runs(repo["id"]) if run["status"] == "done" and is_scan(run) and self._branch_of(repo, run, tracked) == branch), None)
        if not run or run.get("commit") != commit:
            return None
        # One of a working tree must say that there was nothing else in it.
        if repo.get("source") != "github" and "branch" not in run["options"] and run.get("uncommitted") is not False:
            return None
        provider = None
        if options["scanAiReview"]:
            connection = self._connection(repo)
            provider = _provider_of(connection)
            options = options if connection.provider.id == "anthropic" else {**options, "effort": connection.effort or None}
        if _what_counts(options, provider) != _what_counts(run["options"], run.get("provider")):
            return None
        return {"runId": run["id"], "at": run["finishedAt"], "errorCount": len(run["errors"])}

    def _last_scan_at(self, id: str) -> str | None:
        return next((run["finishedAt"] for run in self.store.runs(id) if run.get("finishedAt")), None)

    def _repos_of(self, query: dict) -> list[dict]:
        return self.store.list_repos() if "repo" not in query else [self._find_repo(query["repo"])]

    def _current_findings(self, repo: dict) -> list[dict]:
        """See "Current findings" at the top."""
        return [{key: value for key, value in f.items() if key != "source"} for f in self._sourced_findings(repo)]

    def _sourced_findings(self, repo: dict) -> list[dict]:
        """The current findings, each with the run that it is from as `source`. Those in test code are not among them."""
        return self._split_findings(repo)[0]

    def _split_findings(self, repo: dict) -> tuple[list[dict], list[dict]]:
        """The current findings, and those that would be if they were not in test code."""

        def found_in(run: dict, kinds: set[str] | None = None) -> list[dict]:
            source = {"type": "audit" if run["kind"] == "audit" else "scan" if is_scan(run) else "run", "runId": run["id"], "commit": run.get("commit"), "at": run["finishedAt"]}
            if has_scan and run["kind"] != "audit":
                # The newest full scan did not look for them.
                source["older"] = True
            return [{**f, "source": source} for f in run["findings"] if kinds is None or f["kind"] in kinds]

        # The findings of the newest review of changes and of the newest secrets run, the newer of the two first, and those of the scans.
        newest, scanned = {}, []
        has_scan = False
        missing = set(FINDING_KINDS)
        counts = self._counts(repo)
        # ponytail: a repository that was never scanned has all its runs read. Keep an index if that gets slow.
        for run in self.store.runs(repo["id"]):
            if run["status"] != "done" or run["kind"] == "audit" or not counts(run):
                continue
            kind = "secrets" if run["kind"] == "secrets" else "ai"
            if is_scan(run):
                # A kind that was turned off is among the kinds of the run, but that is no answer.
                answered = {kind for kind in missing & set(run["kinds"]) if scans._status(run, kind) == "done"}
                scanned += found_in(run, answered)
                has_scan = True
                missing -= answered
                if not missing:
                    break
            elif kind in missing and run["kind"] not in newest:
                newest[run["kind"]] = found_in(run, missing)
                if kind == "secrets" and run["options"].get("mode") == "full":
                    # It looked at every file, as a scan does. The others look at changes only, so they add to what a scan found.
                    missing.discard(kind)
        # Without a scan a review is all there is, so secrets that were found before it are not current any more.
        secrets_found = [] if not has_scan and next(iter(newest), None) == "review" else newest.get("secrets", [])
        known = [*secrets_found, *(f for f in scanned if f["kind"] == "secrets")]
        reviewed = [f for f in newest.get("review", []) if not any(_is_same(s, f) for s in known)]
        # By key, so that a secret that is also in another file since is still there in the first one.
        newer = {f["key"] for f in [*secrets_found, *reviewed]}
        states = self.store.states(repo["id"])
        audited = [f for run in self._standing_audits(repo) for f in found_in(run)]
        found =[f for f in [*secrets_found, *reviewed, *(f for f in scanned if f["key"] not in newer), *audited] if not scans.state_of(f, states)]
        ordered = sorted([{**f, "note": scans.OTHER_TITLE} if f["key"] in states else f for f in found], key=by_severity)
        return [f for f in ordered if not scans.in_test_code(f)], list(filter(scans.in_test_code, ordered))

    def _full_scans(self, repo: dict, states: dict, most: int = 1) -> tuple[dict | None, dict | None, list[dict]]:
        """The newest finished full scan of the tracked branch, a newer one that runs or failed, and the Scan of each of the newest `most` finished ones, the newest first."""
        newest = attempt = None
        rows, counts = [], self._counts(repo)
        for run in self.store.runs(repo["id"]):
            if not _is_full_scan(run) or not counts(run):
                continue
            if run["status"] == "done":
                newest = newest or run
                rows.append(_to_scan(run, states, self._gate_status(run)))
                if len(rows) == most:
                    break
            elif not newest:
                attempt = attempt or run
        return newest, attempt, rows

    def _hotlist(self, repos: list[dict], found: dict[str, list[dict]]) -> list[dict]:
        """All rows of the Hotlist, in its order. `found` has the _sourced_findings() of each repository by its id."""
        names = {repo["id"]: repo["name"] for repo in repos}
        targets, checks = self.store.web_targets(), self.store.web_checks()
        linked: dict[str, set[str]] = {}
        for target in targets:
            linked.setdefault(target["repoId"], set()).add(target["environment"])
        rows = []
        for id, name in names.items():
            environment = next((e for e in inventory.HOT_ENVIRONMENTS if e in linked.get(id, ())), "none")
            for f in filter(inventory.is_hot, scans.with_fixes(scans.with_affects(found[id]))):
                rows.append({"finding": {key: value for key, value in f.items() if key != "source"}, "environment": environment, "repoId": id, "repoName": name, "source": f["source"]})
        for target in targets:
            check = next((check for check in checks if check["targetId"] == target["id"] and check["status"] == "done"), None)
            repo = target["repoId"] if target["repoId"] in names else None
            for f in check["findings"] if check else ():
                source = {"type": "target", "targetId": target["id"], "runId": check["id"], "commit": None, "at": check["finishedAt"]}
                rows.append({"finding": {**f, "kind": "web"}, "environment": target["environment"], "repoId": repo, "repoName": names.get(repo), "source": source})
        return inventory.ranked(rows)

    def _tracked_audits(self, repo: dict) -> Iterator[dict]:
        """The audits of the tracked branch, the newest first."""
        return filter(self._counts(repo), self.store.audits(repo["id"]))

    def _standing_audits(self, repo: dict) -> list[dict]:
        """The audits that the current findings come from, the newest first: up to one that is complete, each without what a newer one reports too."""
        standing, newer = [], set()
        for run in self._tracked_audits(repo):
            if run["status"] != "done":
                continue
            # Also by the keys of now, because those of earlier versions had the title in them.
            keys = [{f["key"], now["key"]} for f, now in zip(run["findings"], scans.audit_findings(repo["id"], run["findings"]))]
            standing.append({**run, "findings": [f for f, both in zip(run["findings"], keys) if not both & newer]})
            newer = newer.union(*keys)
            if run.get("auditStatus") == "complete":
                break
        return standing

    # ponytail: reads the runs of every repository on each call. Keep an index if that gets slow.
    def _summaries(self, repos: list[dict], kind: str | None, limit: int | None = None, did: str | None = None, used: bool | None = None) -> list[dict]:
        left_out = ("findings", "skipped", "skippedMore", "skippedByKind", "errors", "errorsByKind", "facts", "summaries", "kinds", "progress", "surface", "coverage", "triage")
        summaries = [
            {**{key: value for key, value in run.items() if key not in left_out}, **what, "tally": scans.tally(run["findings"]), "repoName": repo["name"], "errorCount": len(run["errors"])}
            for repo in repos
            for run in self.store.runs(repo["id"])
            if kind is None or run["kind"] == kind
            for what in [scans.what_it_was(run)]
            if did in (None, what["did"]) and used in (None, what["usedModel"])
        ]
        return sorted(summaries, key=lambda run: run["id"], reverse=True)[:limit]

    # Runs

    def _create_run(self, repo: dict, kind: str, options: dict, head_sha: str | None = None, connection: Connection | None = None, place: dict = {}) -> dict:
        """`head_sha` is the newest commit of the pull request that a review looks at, and `connection` where its requests go, if it asks a model.

        `place` is what is known about the branch at the start, as _choose_branch() gives it.
        """
        run = {
            "id": new_run_id(),
            "repoId": repo["id"],
            "kind": kind,
            "options": options,
            **({"provider": _provider_of(connection)} if connection else {}),
            **({"headSha": head_sha} if head_sha else {}),
            **place,
            "startedAt": iso_date(now_ms()),
            "finishedAt": None,
            "status": "running",
            "progress": [],
            "findings": [],
            "skipped": [],
            "errors": [],
            "counts": scans.count_by_severity([]),
            "risk": None,
        }
        self.store.save_run(run)
        return run

    def _save_or_keep(self, run: dict, errors: list[str]) -> None:
        """Save a run, or keep it in memory and add to `errors`, a list in it, that this failed."""
        try:
            patiently(lambda: self.store.save_run(run))
        except Exception as err:
            _log(err)
            # The message names the data directory, so only the code.
            errors.append(f"The result could not be saved ({_error_code(err)}) and is lost when the server stops.")
            self.store.keep_run(run)

    def _save_finished(self, run: dict) -> None:
        self._save_or_keep(run, run["errors"])
        try:
            self.store.update_repo(run["repoId"], {"lastScanAt": run["finishedAt"]})
        except Exception as err:
            _log(err)

    def _scan(self, root: str, run: dict, review: Callable[[dict], dict]) -> dict:
        """The work of a full scan: every scanner, on the files of `root`. `review` is given the changes of a full review."""
        options, say = run["options"], run["progress"].append
        problem, changes = None, {"skipped": []}
        try:
            changes, facts = _collect_full(root, options["exclude"])
            # Now, so that the run has them also when something fails. An export of some files has a commit of its own, which is not the one of the run.
            run.update(totals=facts["totals"])
            totals = facts["totals"]
            if options["scanAiReview"]:
                say(f"Full review: {totals['files']} file(s), {in_units(totals['bytes'], 1024)} KB, to send to {run['provider']['label']} at {run['provider']['host']}, model {options['model']}; {_skipped_count(totals)} file(s) skipped")
        except Exception as err:
            # Such as for a hostile .gitmodules. The other scanners need no more than the names of the files.
            problem = err

        def review_all() -> dict:
            if problem:
                raise problem
            return review(changes)

        local = None
        if options["scanOsvLookup"] and options["scanLocalAdvisories"]:
            try:
                local = advisories.Local()
            except sqlite3.Error as err:
                _log(err)
                raise HttpError(409, f"the local advisory database cannot be read; delete {advisories.DATABASE} in the data directory and update it again on the Settings page") from None
        result = scan_everything(
            root,
            exclude=options["exclude"],
            lookup=options["scanOsvLookup"],
            # Nothing is sent, so names that may be private can be looked up as well.
            lookup_unverified=bool(local),
            transport=local or self._osv,
            resolve_unpinned=options["scanResolveUnpinned"],
            review=review_all if options["scanAiReview"] else None,
            on_progress=say,
            on_error=_log,
        )
        for part in PARTS:
            value = result.pop(part)
            if value is not None:
                patiently(lambda: self.store.save_part(run, part, value))
        # Those of the review as they are, because the page shows them alone for a run that is one.
        errors = [error if kind == "ai" else f"{kind}: {error}" for kind, lines in result["errorsByKind"].items() for error in lines]
        used = {}
        if local:
            if local.old:
                say(f"The local advisory data is old: {', '.join(local.old)}. Update it on the Settings page.")
            used = {"advisorySources": [{"name": name, "updated": f"{row['updated']}Z", "asOf": row["asOf"], "ageDays": row["ageDays"]} for name, row in local.sources.items() if name in {*local.used, "kev", "epss"}]}
        return {**result, **used, "hasRelations": True, "errors": errors, "skipped": changes["skipped"]}

    def _audit(self, root: str, run: dict, connection: Connection) -> dict:
        """The work of an audit by the model, which reads the files of `root`."""
        given = {} if self._audit_stage else {"client": connection.open()}
        result = run_audit(root, self._audit_stage, _for_audit(run["options"]), run["progress"].append, **given)
        findings, status = scans.audit_findings(run["repoId"], result["findings"]), _audit_status(result, run["options"]["focus"])
        if status == "done":
            self._carry_states(run["repoId"], findings)
        # The status of the run says whether it is over, so that of the audit has a field of its own.
        return {**result, "findings": findings, "status": status, "auditStatus": result.get("status", "partial"), "coverage": result.get("coverage")}

    def _carry_states(self, repo: str, findings: list[dict]) -> None:
        """Give these findings the states under the keys of earlier versions, which had the title in them. For another title it is only a note."""
        titles = {f["key"]: f["title"] for f in findings}
        try:
            with self.store.lock:
                states = self.store.states(repo)
                for run in self.store.audits(repo) if states else ():
                    for old, new in zip(run["findings"], scans.audit_findings(repo, run["findings"])):
                        if old["key"] != new["key"] and old["key"] in states and new["key"] in titles:
                            if new["key"] not in states:
                                state = states[new["key"]] = states[old["key"]]
                                self.store.set_states(repo, [new["key"]], state, {new["key"]: old["title"]})
                            if scans.same_title(old["title"], titles[new["key"]]):
                                # It would come back here after the user opened the finding again.
                                del states[old["key"]]
                                self.store.set_states(repo, [old["key"]], None)
        except OSError as err:
            # The audit was paid for. Without this, its findings are only open again.
            _log(err)

    def _run_on_copy(self, repo: dict, run: dict, info: dict | None, review: Callable[..., dict], connection: Connection | None) -> dict:
        """The work of a run in a GitHub repository, on its copy. `info` is what GitHub says about it, read here if not given.

        `review` is given the changes and what review_changes() needs to know about them.
        """
        options, say, github = run["options"], run["progress"].append, self.github
        target, number, base = options.get("target"), options.get("number"), options.get("base")
        root = copy_path(self.directory, repo)
        info = info or github.repo(repo["fullName"])
        self.store.update_repo(repo["id"], _github_fields(info))
        branch = options.get("branch")
        if branch is None:
            update_copy(github, root, info, base, number, say)
        else:
            root = update_branch_copy(github, self.directory, repo, info, branch, say)
        if target != "pull":
            run.update(branch=branch or info["defaultBranch"], commit=_head(root))
        if run["kind"] == "audit":
            # Not at the start: only now are the files there, or up to date.
            _check_audit(root, options)
            return self._audit(root, run, connection)
        if run["kind"] == "secrets":
            say("Scanning every file for secrets…")
            return _with_places(root, {**scan_repository(root, options["exclude"]), "errors": []})
        if target == "full":
            with self._files_of(run, root, run["commit"], False, False) as place:
                # An export has the rules beside its files, and only these.
                start = {"base": "HEAD", "committed": True} if place == root else {}
                return self._scan(place, run, lambda changes: review(changes, **start))
        if target == "pull":
            # There can be a newer commit than when the run started. The board must not go on with the list from before it.
            run["headSha"] = git(root, "rev-parse", pull_ref(number)).strip(JS_SPACE)
            github.forget_pulls(repo["fullName"])
            start = remote_branch(base)
        else:
            # Along the first parents, as ~ counts.
            older = int(git(root, "rev-list", "--first-parent", "--count", f"--max-count={options['count'] + 1}", "HEAD")) - 1
            if not older:
                raise HttpError(409, "the default branch has only one commit, so there is nothing to compare it with")
            say(f"Reviewing the last {'commit' if older == 1 else f'{older} commits'} on {info['defaultBranch']}")
            start = f"HEAD~{older}"
        try:
            if target == "pull":
                check_out(github, root, pull_ref(number))
            return review(collect_changes(root, base=start, committed=True, exclude=options["exclude"]), base=start, committed=True)
        finally:
            if target == "pull":
                # A failure here must not lose the review. The next run checks out the default branch again.
                try:
                    check_out(github, root, remote_branch(info["defaultBranch"]))
                except Exception as err:
                    _log(err)

    def _check(self, repo: dict, run: dict, info: dict | None, connection: Connection | None) -> dict:
        """Do what the options of `run` say. Returns its findings, errors, skipped files and status."""
        options = run["options"]
        reviewed = threading.Event()

        def make_stage(**stage_options: Any) -> Stage:
            stage = self._make_stage(**stage_options, client=connection.open())

            def noticed(prompt: str, schema: dict) -> dict:
                answer = stage(prompt, schema)
                if "findings" in answer:
                    reviewed.set()
                return answer

            return noticed

        def review(changes: dict, **start: Any) -> dict:
            result = review_changes(
                changes,
                **start,
                exclude=options["exclude"],
                security_only=options["securityOnly"],
                model=options["model"],
                effort=options["effort"],
                on_progress=run["progress"].append,
                make_stage=make_stage,
            )
            return {**result, "skipped": changes["skipped"]}

        if repo.get("source") == "github":
            result = self._run_on_copy(repo, run, info, review, connection)
        else:
            root = open_repo(repo)
            is_whole = run["kind"] == "audit" or options["mode"] == "full"
            if "branch" not in options:
                # Again, because another one can be checked out since the start.
                run.update(branch=_current_branch(root), commit=_head(root), workingTree=True)
                self.store.update_repo(repo["id"], {"branch": clean_text(run["branch"] or "", MAX_REF) or None})
                if _is_full_scan(run):
                    run["uncommitted"] = not is_clean(root)
            if is_whole:
                with self._files_of(run, root, run["commit"], run.get("workingTree", False), "branch" in options) as place:
                    if run["kind"] == "audit":
                        _check_audit(place, options)
                        result = self._audit(place, run, connection)
                    elif run["kind"] == "secrets":
                        result = _with_places(place, {**scan_repository(place, options["exclude"]), "errors": []})
                    else:
                        result = self._scan(place, run, review)
            else:
                changes = collect_changes(root, staged=options["mode"] == "staged", base=options.get("base"), exclude=options["exclude"])
                if run["kind"] == "secrets":
                    result = _with_places(root, {"findings": secret_findings(changes["files"]), "errors": [], "skipped": changes["skipped"]})
                else:
                    result = review(changes, base=options.get("base"))
        skipped = result["skipped"]
        if (_is_full_scan(run) or run["kind"] == "audit") and len(skipped) > MAX_SKIPPED:
            result = {**result, "skipped": skipped[:MAX_SKIPPED], "skippedMore": len(skipped) - MAX_SKIPPED}
        if run["kind"] == "audit":
            return result
        # Whatever was asked for: there may have been nothing to review, or no answer.
        result = {**result, "usedModel": reviewed.is_set()}
        if _is_full_scan(run):
            # One without the model, or without any other scanner, still has what the others found.
            return {**result, "status": "done" if result["kinds"] else "failed"}
        # If no batch was reviewed, as when offline, "done" would replace the current findings with none.
        return {**result, "findings": identified(result["findings"]), "status": "failed" if result["errors"] and not reviewed.is_set() else "done"}

    def _perform_run(self, repo: dict, active: dict, info: dict | None = None, connection: Connection | None = None) -> None:
        """Do the work of a run and store the result. Handles its own errors."""
        # What it adds is shown at the end, apart from the progress.
        run = dict(active)
        try:
            result = self._check(repo, run, info, connection)
        except Exception as err:
            _log(err)
            # git's own message can name paths outside the repository.
            message = str(err) if isinstance(err, HttpError) else describe(err) if is_auth_error(err) else "The run failed; the terminal has the details."
            result = {"status": "failed", "errors": [message]}
        # A copy: after an authentication error, batches that still run go on reporting.
        run = {**run, **result, "progress": list(run["progress"])}
        run.update(scans.what_it_was(run))
        run["counts"], run["tally"] = scans.count_by_severity(run["findings"]), scans.tally(run["findings"])
        if run["status"] == "done" or run["findings"]:
            run["risk"] = risk_level(run["findings"])
        run["finishedAt"] = iso_date(now_ms())
        # The gates are about a whole branch.
        if run["status"] == "done" and _is_full_scan(run) and not is_partial(run):
            try:
                # Before the run is saved, so that a page never sees a completed scan without it.
                self._evaluate(run)
            except Exception as err:
                _log(err)
                run["errors"].append("The quality gates could not be evaluated; the terminal has the details.")
        self._save_finished(run)
        # Only now: a page that polls must not see the run finished before it is saved.
        with self._lock:
            self._job["run"] = run

    def _start_job(self, job: dict, work: Callable[[], None]) -> None:
        """Do `work` in a thread, as the active job. The caller holds `_changing` and has checked that there is none."""

        def perform() -> None:
            try:
                work()
            except Exception as err:
                _log(err)
            finally:
                with self._lock:
                    self._job = None

        with self._lock:
            threading.Thread(target=perform, daemon=True).start()
            self._job = job

    def _assert_idle(self) -> None:
        with self._lock:
            if self._job:
                raise HttpError(409, "a run is already active")

    def _start_run(self, repo: dict, kind: str, options: dict, info: dict | None = None, head_sha: str | None = None, place: dict = {}) -> str:
        with self._changing:
            self._assert_idle()
            # It may have been removed meanwhile.
            repo = self._find_repo(repo["id"])
            if repo.get("source") != "github" and "trackedBranch" not in repo and _is_full_scan({"kind": kind, "options": options}):
                scanned, first = self._first_branch(repo)
                if tracked := first if scanned else place["branch"]:
                    # Before the runs that say so are deleted.
                    self.store.update_repo(repo["id"], {"trackedBranch": tracked})
            connection = None
            if _asks_model(kind, options):
                # As it is now: a change of the choice does not reach a run that has started.
                connection = self._connection(repo)
                if connection.tools == "no":
                    more = " Or switch off the AI review for this scan." if "scanAiReview" in options else ""
                    raise HttpError(409, f"The test of {connection.model} from {connection.provider.label} found this: {NO_TOOLS} on the Profile page.{more}")
                if connection.provider.id != "anthropic":
                    options = {**options, "effort": connection.effort or None}
            run = self._create_run(repo, kind, options, head_sha, connection, place)
            job = {"type": "run", "startedAt": run["startedAt"], "run": run, "done": 0, "total": 1}
            self._start_job(job, lambda: self._perform_run(repo, run, info, connection))
        return run["id"]

    def _start_github_run(self, repo: dict, body: dict) -> str:
        """Start a run in a GitHub repository once GitHub has answered, so that its errors go to the browser and leave no run."""
        options = _github_run_options(body)
        self._assert_idle()
        copy_path(self.directory, repo)
        info = self.github.repo(repo["fullName"])
        head_sha, place = None, {}
        if options.get("target") == "pull":
            pull = self.github.pull(repo["fullName"], options["number"])
            options["base"], head_sha = pull["base"], pull["headSha"]
        else:
            chosen, place = self._choose_branch(repo, _branch_option(body), info["defaultBranch"])
            options |= chosen
        return self._start_run(repo, body["kind"], options, info, head_sha, place)

    def _scan_all(self, ids: list[str]) -> None:
        for id in ids:
            run = None
            with self._changing:
                # It may have been removed since the scan started.
                repo = next((r for r in self.store.list_repos() if r["id"] == id), None)
                if repo:
                    mode = "full" if repo.get("source") == "github" else "working"
                    run = self._create_run(repo, "secrets", {"mode": mode, "exclude": _config_of(repo)["exclude"]})
                    with self._lock:
                        self._job["run"] = run
            if run:
                self._perform_run(repo, run)
            with self._lock:
                self._job["done"] += 1

    # Endpoints. Each gets the ids in the path, the query and the body, and returns the JSON to send, `(status, JSON)` or a Response.

    def state(self, ids: tuple, query: dict, body: dict) -> dict:
        with self._lock:
            job = self._job and dict(self._job)
        if job:
            run = job.pop("run") or {}
            job = {"type": job["type"], "startedAt": job["startedAt"], "repoId": run.get("repoId"), "runId": run.get("id"), "done": job["done"], "total": job["total"]}
        repo = self._find_repo(query["repo"]) if "repo" in query else None
        connection = None
        # Every page needs this answer, so a choice that cannot be used is no error here.
        with contextlib.suppress(DamagedFile, HttpError):
            connection = self._connection(repo)
        return {
            "version": __version__,
            "dataDir": self.directory,
            "hasApiKey": connection is not None and self._has_key(connection),
            "job": job,
            "ai": connection and self._show_connection(connection),
            "defaults": {"model": DEFAULT_MODEL, "effort": DEFAULT_EFFORT},
            "efforts": EFFORTS,
            "scanLimits": FULL_LIMITS,
        }

    # The choice of the AI model

    def _has_key(self, connection: Connection) -> bool:
        """Without loading the SDK, so not about a saved sign-in."""
        return bool(connection.key or os.environ.get(connection.variable)) or not connection.provider.needs_key

    def profile(self, ids: tuple, query: dict, body: dict) -> dict:
        problem, choice, connection = None, None, None
        try:
            choice = self.store.profile()
            connection = self._connect(choice or NO_CHOICE)
        except (DamagedFile, HttpError) as err:
            problem = f"{err}. AI features do not start until this is solved." + (" Saving a new choice replaces the file." if isinstance(err, DamagedFile) else "")
        shown = choice or NO_CHOICE
        with self._lock:
            sessions = set(self._keys)
        variables = {**{id: provider.variable for id, provider in PROVIDERS.items()}, shown["provider"]: shown["keyVariable"] or PROVIDERS[shown["provider"]].variable}
        return {
            "saved": choice is not None,
            "problem": problem,
            "choice": {key: shown[key] for key in ("provider", "model", "effort", "baseUrl", "keyVariable")},
            "test": shown["test"],
            "place": connection and connection.place,
            "providers": [
                {
                    "id": provider.id,
                    "label": provider.label,
                    # Of Claude it is the SDK that knows it, so this is the host.
                    "address": connect(id).host if id == "anthropic" else provider.address,
                    "needsAddress": id != "anthropic" and not provider.address,
                    "ownAddress": id == "ollama",
                    "example": provider.example,
                    "keyVariable": variables[id],
                    "ownVariable": provider.variable == OWN_VARIABLE,
                    "keyNeeded": provider.needs_key,
                    "keyInEnvironment": bool(legacy.variable(variables[id])),
                    "keyInSession": id in sessions,
                    "listsModels": provider.lists_models,
                    "noList": provider.no_list,
                    "modelLabel": provider.model_label,
                    "defaultModel": provider.default_model,
                    "suggestions": provider.suggestions,
                    "efforts": provider.efforts,
                    "defaultEffort": DEFAULT_EFFORT if id == "anthropic" else "",
                    "note": provider.note,
                }
                for id, provider in PROVIDERS.items()
            ],
        }

    # The local advisory database

    def advisory_status(self, ids: tuple, query: dict, body: dict) -> dict:
        used = {"used": set()} if _is_true(query, "used", "false") else {}
        for stock in self._stocks("components")[0] if used else ():
            used["used"] |= {component["ecosystem"] for component in stock.items}
        try:
            known = advisories.status()
        except sqlite3.Error as err:
            _log(err)
            raise HttpError(409, f"the local advisory database cannot be read; delete {advisories.DATABASE} in the data directory and update it again") from None
        sources = {source["name"]: source for source in known["sources"]}

        def about(source: dict) -> dict:
            return {"updated": source.get("updated"), "ageDays": source.get("ageDays")}

        ecosystems = [{"name": name, "bytes": size, "records": sources.get(name, {}).get("records", 0), **about(sources.get(name, {})), **({"used": name in used["used"]} if used else {})} for name, size in DOWNLOAD_BYTES.items()]
        # The older of the two.
        listed = [sources.get(name, {}) for name in ("kev", "epss")]
        oldest = min(listed, key=lambda source: source.get("updated") or "")
        exploitation = {"bytes": EXPLOITATION_BYTES, **about(oldest), "asOf": oldest.get("asOf")}
        hosts = [urlsplit(url).hostname for url in (advisories.OSV_BUCKET, advisories.KEV_URL, advisories.EPSS_URL)]
        return {"file": known["file"], "oldDays": advisories.OLD_DAYS, "ecosystems": ecosystems, "exploitation": exploitation, "hosts": hosts, **self.advisory_update(ids, {}, {})}

    def advisory_update(self, ids: tuple, query: dict, body: dict) -> dict:
        with self._lock:
            return {"job": self._update and {**self._update, "progress": list(self._update["progress"])}}

    def update_advisories(self, ids: tuple, query: dict, body: dict) -> tuple:
        _only_fields(body, ["ecosystems"])
        wanted = body.get("ecosystems")
        if not isinstance(wanted, list) or any(name not in advisories.ECOSYSTEMS for name in wanted):
            raise HttpError(400, f"ecosystems must be a list of {', '.join(advisories.ECOSYSTEMS)}")
        job = {"status": "running", "startedAt": iso_date(now_ms()), "finishedAt": None, "ecosystems": [name for name in advisories.ECOSYSTEMS if name in wanted], "bytes": 0, "progress": [], "errors": []}
        with self._lock:
            if self._update and self._update["status"] == "running":
                raise HttpError(409, "an update of the local advisory database is already running")
            self._update = job

        def count(size: int) -> None:
            with self._lock:
                job["bytes"] += size

        def work() -> None:
            try:
                failed = advisories.update(job["ecosystems"], job["progress"].append, lambda url: _Counted(advisories._open(url), count))
            except Exception as err:
                _log(err)
                failed = ["The update failed; the terminal has the details."]
            with self._lock:
                self._update = {**job, "status": "failed" if failed else "done", "finishedAt": iso_date(now_ms()), "errors": failed}

        # ponytail: it cannot be cancelled, like every other job here. A stop of the server ends it, and the earlier data stays.
        threading.Thread(target=work, daemon=True).start()
        return 202, self.advisory_update(ids, {}, {})

    def save_profile(self, ids: tuple, query: dict, body: dict) -> dict:
        fields = ["provider", "model", "effort", "baseUrl", "keyVariable"]
        _only_fields(body, fields)
        given = {**dict.fromkeys(fields, ""), **body, "test": None}
        for name in fields:
            if not isinstance(given[name], str):
                raise HttpError(400, f"{name} must be text")
        try:
            # Without the environment: a variable that has no key in it is a problem of the connection, not of the choice.
            checked = connect(given["provider"], given["model"], given["effort"], given["baseUrl"], given["keyVariable"], env={})
        except ValueError as err:
            raise HttpError(400, str(err)) from None
        given |= {"model": checked.model, "effort": checked.effort, "baseUrl": checked.address if given["baseUrl"].strip() else ""}
        with self.store.lock:
            before = self.store.profile(for_change=True)
            if before and all(before[name] == given[name] for name in fields):
                # What a test found is about exactly this choice.
                given["test"] = before["test"]
            self.store.save_profile(given)
        return self.profile(ids, query, {})

    def _key_owner(self, body: dict) -> str:
        return _one_of("provider", body.get("provider"), list(PROVIDERS))

    def give_key(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, ["provider", "key"])
        id = self._key_owner(body)
        try:
            key = check_key(body.get("key"))
        except ValueError as err:
            raise HttpError(400, str(err)) from None
        with self._lock:
            self._keys[id] = key
        return {"provider": id, "keyInSession": True}

    def forget_key(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, ["provider"])
        id = self._key_owner(body)
        with self._lock:
            self._keys.pop(id, None)
            self._models = {asked: listed for asked, listed in self._models.items() if asked[0] != id}
        return {"provider": id, "keyInSession": False}

    def models(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, ["provider", "baseUrl", "keyVariable"])
        # The list does not depend on a model.
        connection = self._connect({"provider": self._key_owner(body), "model": "any", "effort": "", "baseUrl": body.get("baseUrl", ""), "keyVariable": body.get("keyVariable", "")})
        asked = (connection.provider.id, connection.address, connection.key)
        now = time.monotonic()
        with self._lock:
            until, listed = self._models.get(asked, (0, None))
        if listed is None or until <= now:
            try:
                listed = list_models(connection)
            except LlmError as err:
                raise HttpError(409 if isinstance(err, BadCredentials) else 502, str(err)) from None
            with self._lock:
                kept = [item for item in self._models.items() if item[1][0] > now][1 - MAX_MODEL_LISTS :]
                self._models = {**dict(kept), asked: (now + MODELS_SECONDS, listed)}
        return {"models": listed}

    def test_profile(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, [])
        profile = self.store.profile()
        if not profile:
            raise HttpError(409, "save the choice first, so that it is clear what is tested")
        test = {"at": iso_date(now_ms()), **probe(self._connect(profile))}
        with self.store.lock:
            # The user can have changed it meanwhile. Then this is about something else.
            if self.store.profile() != profile:
                raise HttpError(409, "the choice was changed during the test; test it again")
            self.store.save_profile({**profile, "test": test})
        return self.profile(ids, query, {})

    def repos(self, ids: tuple, query: dict, body: dict) -> dict:
        repos = [self._show(repo) for repo in self.store.list_repos()]
        if _is_true(query, "details", "false"):
            for repo in repos:
                _, attempt, rows = self._full_scans(repo, self.store.states(repo["id"]))
                repo |= {"latestScan": rows[0] if rows else None, "scanState": _scan_state(rows, attempt)}
        return {"repos": repos}

    def add_repo(self, ids: tuple, query: dict, body: dict) -> tuple:
        _only_fields(body, ["path"])
        path = _text_option("path", body.get("path"))
        # Before anything looks the path up: opening a network path can send the user's Windows credentials to that server.
        if is_network_path(path):
            raise HttpError(400, "network and device paths are not supported; use a local path")
        if not _is_absolute(path):
            raise HttpError(400, "path must be an absolute path")
        if not os.path.isdir(long_path(path)):
            raise HttpError(400, "there is no directory at this path")
        root = root_of(path)
        if not root:
            raise HttpError(400, "this path is not in a git work tree, or git refuses to open it; run git status there to see why")
        if is_network_path(root):
            raise HttpError(400, "the repository's work tree is on a network path and cannot be added")
        id = repo_id(root)
        info = git_info(root)
        last_scan = self._last_scan_at(id)
        with self.store.lock:
            repos = self.store.list_repos(for_change=True)
            if any(r["id"] == id for r in repos):
                raise HttpError(409, "this repository is already registered")
            repo = {"id": id, "source": "local", "path": root, "name": os.path.basename(root) or root, **info, "lastScanAt": last_scan, "addedAt": iso_date(now_ms())}
            self.store.save_repos([*repos, repo])
        return 201, {"repo": self._show(repo)}

    def sync(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, [])
        failed = []
        for repo in self.store.list_repos():
            if is_missing(repo):
                continue
            try:
                if repo.get("source") == "github":
                    self.store.update_repo(repo["id"], _github_fields(self.github.repo(repo["fullName"])))
                    continue
                # ponytail: stored, so it stays missing until the repository is removed and added again.
                offline = is_network_path(root_of(repo["path"]) or "")
                self.store.update_repo(repo["id"], {"missing": True} if offline else git_info(open_repo(repo)))
            except Exception as err:
                _log(err)
                failed.append(repo["id"])
        return {**self.repos((), {}, {}), "failed": failed}

    def remove_repo(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, [])
        # Held to the end, so that no run starts in it meanwhile.
        with self._changing:
            repo = self._find_repo(ids[0])
            with self._lock:
                active = self._job and self._job["run"]
            if active and active["repoId"] == repo["id"]:
                raise HttpError(409, "a run is active in this repository")
            if repo.get("source") == "github":
                remove_copy(self.directory, repo)
            with self.store.lock:
                self.store.save_repos([r for r in self.store.list_repos() if r["id"] != repo["id"]])
                self.store.forget(repo["id"])
        return {}

    def start_run(self, ids: tuple, query: dict, body: dict) -> tuple:
        repo = self._find_repo(ids[0])
        kind = _one_of("kind", body.get("kind"), KINDS)
        _only_fields(body, _run_fields(repo, body))
        full = _with_config(repo if kind == "secrets" else self._with_choice(repo), body)
        if repo.get("source") == "github":
            return 202, {"runId": self._start_github_run(repo, full)}
        root = open_repo(repo)
        options = _run_options(root, full)
        chosen, place = self._choose_branch(repo, _branch_option(full))
        names = _select(root, options, place.get("commit"))[0] if options.get("scope") else None
        if names is not None and not names:
            raise HttpError(400, NOTHING_SELECTED)
        if chosen:
            assert_exportable(*commit_size(root, place["commit"], names).values())
        return 202, {"runId": self._start_run(repo, kind, {**options, **chosen}, place=place)}

    def config(self, ids: tuple, query: dict, body: dict) -> dict:
        return _config_of(self._find_repo(ids[0]))

    def save_config(self, ids: tuple, query: dict, body: dict) -> dict:
        self._find_repo(ids[0])
        config = _review_config(body)
        # Held for both, so that gates saved in between are not lost.
        with self.store.lock:
            repo = self._find_repo(ids[0])
            kept = {key: value for key, value in repo.get("config", {}).items() if key == "gates"}
            self.store.update_repo(repo["id"], {"config": {**config, **kept}})
        return config

    def full_preview(self, ids: tuple, query: dict, body: dict) -> dict:
        repo = self._find_repo(ids[0])
        config = _config_of(repo)
        settings = {"aiReview": config["scanAiReview"], "osvLookup": config["scanOsvLookup"], "localAdvisories": config["scanLocalAdvisories"], "resolveUnpinned": config["scanResolveUnpinned"]}
        root, about = self._to_preview(repo, _branch_option(query))
        if not root:
            return {"downloaded": False, **about, **settings}
        _, facts = _collect_full(root, config["exclude"])
        excluded = excluded_files(root, config["exclude"])
        packages = len(packages_to_look_up(root, excluded))
        lookups = {"osvPackages": packages, "indexLookups": _index_lookups(root, excluded, packages)}
        return {"downloaded": True, **about, **facts, "limits": FULL_LIMITS, **settings, **lookups}

    def _to_preview(self, repo: dict, branch: str | None) -> tuple[str | None, dict]:
        """The files of a branch that are on this computer now, or None, and what else is known. A preview writes nothing, so it makes no export."""
        if repo.get("source") == "github":
            if branch in (None, repo["defaultBranch"]):
                return (self._root_to_read(repo), {"branch": repo["defaultBranch"]}) if has_copy(repo["path"]) else (None, {})
            root = branch_copy_path(self.directory, repo, branch)
            return open_branch_copy(self.directory, repo, branch) if has_copy(root) else None, {"branch": branch}
        root = open_repo(repo)
        current = _current_branch(root)
        if branch in (None, current):
            return root, {"branch": current}
        commit = local_branches(root).get(branch)
        if not commit:
            raise _no_branch(branch)
        return None, {"branch": branch, "commit": commit, "export": commit_size(root, commit)}

    def scans(self, ids: tuple, query: dict, body: dict) -> dict:
        repo = self._find_repo(ids[0])
        states, counts, tracked = self.store.states(repo["id"]), self._counts(repo), self._tracked(repo)
        listed, latest, branches = [], None, {}
        for run in self.store.runs(repo["id"]):
            if not _is_full_scan(run):
                continue
            row = _to_scan(run, states, self._gate_status(run))
            listed.append(row)
            name = self._branch_of(repo, run, tracked)
            branch = branches.setdefault(name, {"name": name, "tracked": name == tracked, "scans": 0, "newest": None})
            branch["scans"] += 1
            if run["status"] == "done" and not is_partial(run):
                branch["newest"] = branch["newest"] or row
                latest = latest or (row if counts(run) else None)
        return {"scans": listed, "latest": latest, "trackedBranch": tracked, "branches": sorted(branches.values(), key=lambda branch: not branch["tracked"])}

    # One scan

    def _find_scan(self, ids: tuple) -> tuple[dict, dict]:
        """The scan and the states of the findings of its repository."""
        repo = self._find_repo(ids[0])
        run = self.store.read_run(repo["id"], ids[1])
        if not run or not _is_full_scan(run):
            raise HttpError(404, "no such scan")
        return run, self.store.states(repo["id"])

    def _components(self, run: dict) -> list[dict]:
        components = self.store.read_part(run["repoId"], run["id"], "components")
        if components is None:
            raise HttpError(404, "this scan has no list of packages")
        return components

    def scan_report(self, ids: tuple, query: dict, body: dict) -> dict:
        run, states = self._find_scan(ids)
        report = scans.report(run, states)
        components = self.store.read_part(run["repoId"], run["id"], "components") if run["options"].get("scanResolveUnpinned") else None
        summaries = {**report["summaries"], "resolution": None if components is None else scans.resolution(run, components)}
        return {**report, "scan": {**report["scan"], "gateStatus": self._gate_status(run)}, "summaries": summaries}

    def scan_graph(self, ids: tuple, query: dict, body: dict) -> dict:
        run, states = self._find_scan(ids)
        components = self._components(run)
        wanted = tuple(query["package"].split("|")) if "package" in query else None
        if wanted and len(wanted) != 3:
            raise HttpError(400, "package must be <ecosystem>|<name>|<version>")
        graphs = dependency_graph(components, scans.package_rows(components, states, "vulnerable", run["findings"]), bool(run.get("hasRelations")), wanted)
        chosen = next((graph for graph in graphs if graph["file"] == query.get("file", graph["file"])), None)
        if not chosen and graphs:
            raise HttpError(404, "this scan has no such lock file")
        files = [{name: g[name] for name in ("file", "status", "packages", "vulnerable")} for g in graphs]
        return {"files": files, "graph": chosen}

    def scan_export(self, ids: tuple, query: dict, body: dict) -> Response:
        wanted = _one_of("format", query.get("format", ""), list(EXPORTS))
        run, states = self._find_scan(ids)
        repo = self._find_repo(ids[0])
        if run["status"] != "done":
            raise HttpError(409, "only a finished scan can be downloaded")

        def part(name: str) -> list[dict] | None:
            return self.store.read_part(repo["id"], run["id"], name)

        headers = _download("vex" if "vex" in EXPORTS[wanted] else "scan", repo["name"], EXPORTS[wanted], run["finishedAt"][:10])
        if wanted == "html":
            return Response(200, HTML, well_formed(exports.as_html(run, states, repo["name"])).encode(), headers)
        if wanted == "json":
            document = exports.as_json(run, states, part("components"), part("assets"))
        elif wanted == "sarif":
            document = exports.as_sarif(run, states)
        elif scans._status(run, "sca") != "done":
            raise HttpError(409, "this scan has no answer about known vulnerabilities, so there is nothing to make a statement about; start a new scan that looks them up")
        else:
            statements, problem = [], None
            try:
                statements = read_statements(self._root_of_run(repo, run))
            except (HttpError, GitError, OSError):
                problem = "The decisions in .openaunt-vex.json are not included, because the files that the scan read are not there any more, or another branch is checked out."
            except ValueError as err:
                raise HttpError(409, str(err)) from None
            try:
                document = exports.as_vex(run, states, self._components(run), repo["name"], iso_date(now_ms()), statements, problem, openvex=wanted == "openvex")
            except ValueError as err:
                raise HttpError(409, str(err)) from None
        return Response(200, JSON, to_json(document, 2).encode(), headers)

    def scan_findings(self, ids: tuple, query: dict, body: dict) -> dict:
        kind = _one_of("kind", query["kind"], list(FINDING_KINDS)) if "kind" in query else None
        state = _one_of("state", query.get("state", "open"), [*STATES, SET_ASIDE, TEST_CODE])
        # A file can have findings of every kind, and so can a title.
        group = _one_of("group", query.get("group", "none"), ["rule", "file", "title", "none"] if kind else ["rule", "none"])
        run, states = self._find_scan(ids)

        def is_wanted(f: dict) -> bool:
            if f["state"] == "open":
                return state == (TEST_CODE if scans.in_test_code(f) else "open")
            return state in (f["state"], SET_ASIDE)

        found = [f for f in scans.with_states(run["findings"], states) if kind in (None, f["kind"])]
        details = _is_true(query, "details", "false")
        steps = {"funnel": scans.funnel(found)} if kind and details else {}
        # Before anything is left out: a decision is also about those that the page does not show.
        found = scans.with_affects(found) if details else found
        return {**self._shown_findings(list(filter(is_wanted, found)), group, query), **steps}

    def _shown_findings(self, findings: list[dict], group: str, query: dict) -> dict:
        """A page of findings that have a state, or of groups of them by what `group` says."""
        verdict = _one_of("triage", query["triage"], TRIAGE_FILTERS) if "triage" in query else None
        severity = _one_of("severity", query["severity"], SEVERITIES) if "severity" in query else None
        decision = _one_of("decision", query["decision"], STATES[1:]) if "decision" in query else None
        relation = _one_of("relation", query["relation"], list(RELATIONS)) if "relation" in query else None
        hide = _is_true(query, "hideFalsePositives", "false")
        details = _is_true(query, "details", "false")
        in_paths = _path_filter(query)
        sought = query.get("search", "").strip(JS_SPACE).lower()
        # Before they are grouped, so that a group has only the findings that were searched for.
        found = [
            f
            for f in findings
            if scans.is_in(f, query)
            and verdict in (None, scans.verdict_of(f))
            and severity in (None, f["severity"])
            and decision in (None, f["state"])
            and relation in (None, f.get("relation"))
            and query.get("owasp") in (None, scans.category_of(f))
            and in_paths(f["file"])
            and sought in f"{scans.rule_of(f)}\n{f['title']}\n{f['file']}".lower()
        ]
        shown = [f for f in found if scans.verdict_of(f) != "false_positive"] if hide else found
        more = {"hidden": len(found) - len(shown)} if hide else {}
        if details:
            more |= {"matching": len(shown), "of": len(findings), "choices": scans.choices(findings)}
        rest = {key: value for key, value in query.items() if key != "search"}
        sorts = {"severity": _severity_order, "title": lambda row: collation_key(row["title"])}
        if group == "none":

            def by_file(f: dict) -> tuple:
                return collation_key(f["file"]), f["line"]

            def by_measure(name: str) -> Callable[[dict], int]:
                return lambda f: (scans.measures_of(f) or {}).get(name, 0)

            ordered = [{**f, "rule": scans.rule_of(f)} for f in sorted(shown, key=by_severity)]
            sorts |= {"file": by_file, "rule": lambda f: f["rule"], "lines": by_measure("lines"), "copies": by_measure("copies")}
            answer = _listed("findings", ordered, rest, ROWS_ON_PAGE, str, sorts)
        else:
            answer = _listed("groups", scans.grouped(shown, group), rest, GROUPS_ON_PAGE, str, {**sorts, "count": lambda g: g["count"], "rule": lambda g: g["rule"] or ""})
        if details:
            answer |= {"findings": list(map(scans.with_details, answer["findings"]))} if group == "none" else {"groups": list(map(scans.group_with_details, answer["groups"]))}
        return {**answer, **more}

    # Triage of a scan by the model

    def triage_preview(self, ids: tuple, query: dict, body: dict) -> dict:
        cap = _integer("maxRequests", query.get("maxRequests", str(DEFAULT_REQUESTS)), MIN_REQUESTS, MAX_REQUESTS)
        run, states = self._find_scan(ids)
        repo = self._find_repo(ids[0])
        connection = self._connection(repo)
        root = self._root_of_run(repo, run)
        findings = _open_findings(run, states)
        same, changed = _split_changed(root, run, findings)
        preview = preview_triage(root, same, cap)
        # The rules for cryptography are patterns, so the reason of the module does not fit them.
        left_out = [{**item, "why": "the triage does not judge this kind"} if item["kind"] == "crypto" else item for item in preview["notEligible"]]
        return {
            **preview,
            "notEligible": left_out,
            "eligible": preview["eligible"] + len(changed),
            "untriaged": [*changed, *preview["untriaged"]],
            "decided": len(run["findings"]) - len(findings),
            "limits": {"maxRequests": {"minimum": MIN_REQUESTS, "maximum": MAX_REQUESTS, "default": DEFAULT_REQUESTS}},
            "model": connection.model,
            "ai": self._show_connection(connection),
            "isNewest":self._is_newest_scan(run),
            "commit": _head(root),
        }

    def _is_newest_scan(self, run: dict) -> bool:
        """Whether this is the newest finished scan of its branch and of the same files."""
        place = run.get("branch"), run["options"].get("scope")
        newest = next((other for other in self.store.runs(run["repoId"]) if other["status"] == "done" and _is_full_scan(other) and (other.get("branch"), other["options"].get("scope")) == place), None)
        return newest is not None and newest["id"] == run["id"]

    def start_triage(self, ids: tuple, query: dict, body: dict) -> tuple:
        _only_fields(body, ["maxRequests"])
        cap = body.get("maxRequests", DEFAULT_REQUESTS)
        if isinstance(cap, bool) or not isinstance(cap, (int, float)) or cap % 1 != 0 or not MIN_REQUESTS <= cap <= MAX_REQUESTS:
            raise HttpError(400, f"maxRequests must be a whole number from {MIN_REQUESTS} to {MAX_REQUESTS}")
        self._find_scan(ids)
        connection = self._connection(self._find_repo(ids[0]))
        if not _has_credentials(connection):
            raise HttpError(409, f"a triage needs a key for {connection.place}: {connection.how_to_sign_in}")
        with self._changing:
            self._assert_idle()
            # They may have changed meanwhile.
            run, states = self._find_scan(ids)
            repo = self._find_repo(ids[0])
            if not self._is_newest_scan(run):
                raise HttpError(409, "only the newest completed scan of a branch can be triaged: the code has moved since this one, so the verdicts would be about other code")
            root = self._root_of_run(repo, run)
            if repo.get("source") == "github" and "branch" in run["options"]:
                note_use(root)
            triage = {
                "id": new_run_id(),
                "startedAt": iso_date(now_ms()),
                "finishedAt": None,
                "status": "running",
                "model": connection.model,
                "provider": _provider_of(connection),
                "batches": {"done": 0, "total": 0},
                "counts": dict.fromkeys(VERDICTS, 0),
                "untriaged": {"count": 0, "reasons": []},
                "usage": {"requests": 0, "maxRequests": int(cap), "inputTokens": 0, "outputTokens": 0},
                "errors": [],
            }
            # What an earlier one said stays until this one gives a verdict.
            before = run.get("triage") or {}
            earlier = before.get("earlier") or (before if any(before.get("counts", {}).values()) else None)
            run = {**run, "triage": {**triage, **({"earlier": earlier} if earlier else {})}}
            self.store.save_run(run)
            live = {"id": triage["id"], "batches": triage["batches"], "requests": 0}
            job = {"type": "triage", "startedAt": triage["startedAt"], "run": run, "triage": live, "done": 0, "total": 1}
            try:
                self._start_job(job, lambda: self._perform_triage(root, run, _open_findings(run, states), live, connection))
            except Exception:
                errors = ["The triage could not be started; the terminal has the details."]
                self._save_or_keep({**run, "triage": {**run["triage"], "status": "failed", "finishedAt": iso_date(now_ms()), "errors": errors}}, errors)
                raise
        return 202, {"jobId": triage["id"]}

    def _judge(self, root: str, run: dict, findings: list[dict], client: Any, live: dict) -> dict:
        """triage_findings() in one call for each batch, so that what the user decides and changes meanwhile counts from the next one on. The cap is for all of them."""
        model, usage = run["triage"]["model"], dict(run["triage"]["usage"])
        same, untriaged = _split_changed(root, run, findings)
        batches, left = _plan(root, same, usage["maxRequests"])
        untriaged += left
        verdicts, errors, stopped = {}, [], None
        for number, (batch, _) in enumerate(batches):
            live["batches"] = {"done": number, "total": len(batches)}
            states = self.store.states(run["repoId"])
            batch, changed = _split_changed(root, run, [f for f in batch if not scans.state_of(f, states)])
            untriaged += changed
            if not stopped and usage["requests"] >= usage["maxRequests"]:
                stopped = BUDGET
            if stopped or not batch:
                untriaged += _left(batch, stopped)
                continue
            result = triage_findings(root, batch, client, model, usage["maxRequests"] - usage["requests"])
            verdicts |= result["verdicts"]
            untriaged += result["untriaged"]
            errors += result["errors"]
            usage |= {key: usage[key] + result["usage"][key] for key in ("requests", "inputTokens", "outputTokens")}
            if any(item["why"] == NOT_SIGNED_IN for item in result["untriaged"]):
                stopped = NOT_SIGNED_IN
        live["batches"] = {"done": len(batches), "total": len(batches)}
        # As the module says it.
        status = "complete" if not untriaged else "failed" if not verdicts and errors else "partial"
        return {"verdicts": verdicts, "untriaged": untriaged, "errors": errors, "usage": usage, "status": status}

    def _perform_triage(self, root: str, run: dict, findings: list[dict], live: dict, connection: Connection) -> None:
        """Let the model judge `findings` and store the verdicts with the scan. Shows how far it is in `live`. Handles its own errors."""
        triage = run["triage"]

        def count() -> None:
            live["requests"] += 1

        try:
            with connection.open(count, self._triage_transport) as client:
                result = self._judge(root, run, findings, client, live)
        except Exception as err:
            _log(err)
            message = describe(err) if is_auth_error(err) else "The triage failed; the terminal has the details."
            result = {"verdicts": {}, "untriaged": [], "errors": [message], "usage": {**triage["usage"], "requests": live["requests"]}, "status": "failed"}
        whys = Counter(item["why"] for item in result["untriaged"])
        triage = {
            **triage,
            "finishedAt": iso_date(now_ms()),
            "status": result["status"],
            "batches": live["batches"],
            "counts": {**triage["counts"], **Counter(item["verdict"] for item in result["verdicts"].values())},
            "untriaged": {"count": whys.total(), "reasons": [{"why": why, "count": number} for why, number in whys.most_common()]},
            "usage": result["usage"],
            "errors": result["errors"],
        }
        if result["verdicts"]:
            triage.pop("earlier", None)
        # ponytail: a new scan starts without verdicts. Carrying them over by the key of a finding, where its code is unchanged, is the upgrade.
        run = {**run, "findings": apply_verdicts(run["findings"], result["verdicts"]), "triage": triage}
        self._save_or_keep(run, triage["errors"])
        with self._lock:
            self._job["run"] = run

    def triage_job(self, ids: tuple, query: dict, body: dict) -> dict:
        # Before the file is read, so that a triage which ends in between is not shown as running.
        with self._lock:
            live = (self._job or {}).get("triage")
        run, _ = self._find_scan(ids)
        triage = run.get("triage")
        if not triage or triage["id"] != ids[2]:
            raise HttpError(404, "no such triage; a scan keeps its newest one only")
        shown = live if live and live["id"] == triage["id"] and triage["status"] == "running" else {"batches": triage["batches"], "requests": triage["usage"]["requests"]}
        state = {"running": "running", "failed": "failed"}.get(triage["status"], "done")
        return {
            "job": {
                "id": triage["id"],
                "state": state,
                "batches": shown["batches"],
                "requests": shown["requests"],
                "maxRequests": triage["usage"]["maxRequests"],
                "triage": None if state == "running" else {key: value for key, value in triage.items() if key != "earlier"},
            }
        }

    def scan_packages(self, ids: tuple, query: dict, body: dict) -> dict:
        tab = _one_of("tab", query.get("tab", "vulnerable"), ["vulnerable", "conflicts", "healthy", "dismissed"])
        run, states = self._find_scan(ids)
        components = self._components(run)
        details = _is_true(query, "details", "false")
        rows = scans.package_rows(components, states, tab, run["findings"] if details else None)
        if tab not in ("healthy", "conflicts"):
            rows.sort(key=lambda row: (_severity_order(row), -row["vulnerabilities"], collation_key(row["name"])))
        filters, sorts = PACKAGE_FILTERS, {"severity": _severity_order, "vulnerabilities": lambda row: row["vulnerabilities"]}
        if details:
            sorts["advisories"] = lambda row: row["advisoryFindings"]
            filters = {**filters, "relation": lambda row: row.get("relation"), "level": lambda row: row["level"] or "none", "fix": lambda row: _flag(row["fixAvailable"])}
            sorts["level"] = lambda row: scans.LEVELS.index(row["level"])
        shown, more = _chosen_packages(rows, components, query, filters)
        return {**_listed("packages", shown, query, ROWS_ON_PAGE, _package_text, {**PACKAGE_SORTS, **sorts}), **more, "lookedUp": bool(run["options"].get("scanOsvLookup"))}

    def scan_licences(self, ids: tuple, query: dict, body: dict) -> dict:
        tab = _one_of("tab", query.get("tab", "attention"), ["attention", "healthy", "dismissed"])
        run, states = self._find_scan(ids)
        components = self._components(run)
        details = _is_true(query, "details", "false")
        findings = scans.with_affects(run["findings"]) if details else run["findings"]
        rows = sorted(scans.licence_rows(components, findings, states, tab, details), key=_standing_order)
        filters = {**PACKAGE_FILTERS, "relation": lambda row: row.get("relation")} if details else PACKAGE_FILTERS
        shown, more = _chosen_packages(rows, components, query, filters)
        sorts = {"licence": lambda row: collation_key(row["licence"] or ""), "class": _standing_order}
        return {**_listed("licences", shown, query, ROWS_ON_PAGE, _package_text, {**PACKAGE_SORTS, **sorts}), **more}

    # Coverage

    def add_coverage(self, ids: tuple, query: dict, body: dict) -> tuple:
        repo = self._find_repo(ids[0])
        _only_fields(body, ["commit", "branch", "report"])
        if not isinstance(body.get("report"), str):
            raise HttpError(400, "report must be the text of a coverage report")
        root = self._root_to_read(repo)
        upload, warning = coverage.take_report(self.store, repo, root, well_formed(body["report"]).encode(), body.get("commit"), body.get("branch"), "api")
        return 201, {"upload": upload, "warning": warning}

    def coverage(self, ids: tuple, query: dict, body: dict) -> dict:
        repo = self._find_repo(ids[0])
        first, last = _recent_days(query)
        with self.store.lock:
            uploads = self.store.coverages(repo["id"])
            # ponytail: reads every file of the newest upload to count those below the target, which can change. Store the counts by percentage if that gets slow.
            newest = self.store.read_coverage(repo["id"], uploads[-1]["id"]) if uploads else None
        return coverage.summary(uploads, newest["files"] if newest else [], _config_of(repo)["coverageTarget"], first, last)

    def coverage_uploads(self, ids: tuple, query: dict, body: dict) -> dict:
        rows = coverage.rows(self.store.coverages(self._find_repo(ids[0])["id"]))
        return _listed("uploads", rows, {"page": query.get("page", "1")}, GROUPS_ON_PAGE, str, {})

    def coverage_files(self, ids: tuple, query: dict, body: dict) -> dict:
        repo = self._find_repo(ids[0])
        below = None
        if "below" in query:
            if not re.fullmatch(r"[0-9]{1,3}(\.[0-9])?", query["below"]):
                raise HttpError(400, "below must be a number from 0 to 100 with at most one decimal")
            below = gates.percent_number("below", float(query["below"]))
        with self.store.lock:
            found = self.store.read_coverage(repo["id"], ids[1])
            row = next((row for row in coverage.rows(self.store.coverages(repo["id"])) if row["id"] == ids[1]), None)
        if not found or not row:
            raise HttpError(404, "no such coverage upload")
        files = [file for file in found["files"] if below is None or file["percent"] < below]
        sorts = {"path": lambda f: collation_key(f["path"]), **{name: lambda f, name=name: f[name] for name in ("percent", "lines", "covered")}, "uncovered": lambda f: f["lines"] - f["covered"]}
        shown = _listed("files", files, query, FILES_ON_PAGE, lambda f: f["path"], sorts)
        tracked = set()
        # What was uploaded can be shown without the repository.
        with contextlib.suppress(HttpError, GitError):
            tracked = set(git(self._root_to_read(repo), "ls-files", "-z").split("\0"))
        return {**shown, "files": [{**file, "tracked": file["path"] in tracked} for file in shown["files"]], "upload": row}

    def remove_coverage(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, [])
        if not patiently(lambda: self.store.remove_coverage(self._find_repo(ids[0])["id"], ids[1])):
            raise HttpError(404, "no such coverage upload")
        return {}

    # Quality gates

    def _gates_of(self, repo: dict) -> tuple[list[dict], bool]:
        """The gates, and whether they are those that a repository has at first."""
        stored = repo.get("config", {}).get("gates")
        return (gates.default_gates(_config_of(repo)["coverageTarget"]), True) if stored is None else (gates.check_gates(stored), False)

    def _gate_status(self, run: dict) -> str | None:
        results = self.store.gate_results(run["repoId"], run["id"])
        return results[-1]["status"] if results else None

    # ponytail: reads all stored scans of the branch, but only when a gate is about the age of findings. Store the time with the findings if that gets slow.
    def _age_of_findings(self, repo: dict, run: dict, states: dict) -> dict:
        """The history that gates.evaluate() takes, from the scans of the branch of this one up to it. It may not be stored yet."""
        since, run_ids = {}, self.store._run_ids(repo["id"])
        earlier = self._finished_scans(repo, [id for id in run_ids if id < run["id"]], self._branch_of(repo, run, self._tracked(repo)), set())
        steps, _ = trends.history(itertools.chain(earlier, [run]), states, since)
        return {"since": since, "now": iso_date(now_ms()), "cut": steps[0]["at"] if len(run_ids) >= MAX_RUNS else None}

    def _evaluate(self, run: dict) -> dict | None:
        """Evaluate the gates for a completed scan and store the result. None when no gate is enabled."""
        # Held to the end: the repository or the scan could be removed in between.
        with self.store.lock:
            repo = self._find_repo(run["repoId"])
            states, listed = self.store.states(repo["id"]), self._gates_of(repo)[0]
            history = self._age_of_findings(repo, run, states) if any(gate["enabled"] and gate["gate"] == "open_days" for gate in listed) else None
            # A new run still has them itself.
            components = run.get("components") or self.store.read_part(repo["id"], run["id"], "components") or []
            found = gates.evaluate(listed, scans.report(run, states), self.store.coverages(repo["id"]), scans.with_states(run["findings"], states), history, components, unknown_by_exclude(run))
            if not found:
                return None
            result = {"id": new_run_id(), "runId": run["id"], "at": iso_date(now_ms()), "commit": run.get("commit"), "branch": run.get("branch"), **found}
            patiently(lambda: self.store.add_gate_result(repo["id"], run["id"], result))
        return result

    def gates(self, ids: tuple, query: dict, body: dict) -> dict:
        listed, defaults = self._gates_of(self._find_repo(ids[0]))
        return {"gates": listed, "defaults": defaults}

    def save_gates(self, ids: tuple, query: dict, body: dict) -> dict:
        self._find_repo(ids[0])
        _only_fields(body, ["gates"])
        checked = gates.check_gates(body.get("gates"))
        # Held for both, so that settings saved in between are not lost.
        with self.store.lock:
            repo = self._find_repo(ids[0])
            self.store.update_repo(repo["id"], {"config": {**repo.get("config", {}), "gates": checked}})
        return {"gates": checked, "defaults": False}

    def evaluate_gates(self, ids: tuple, query: dict, body: dict) -> tuple:
        _only_fields(body, ["runId"])
        run_id = _text_option("runId", body.get("runId"))
        with self.store.lock:
            run, _ = self._find_scan((ids[0], run_id))
            if run["status"] != "done":
                raise HttpError(409, "only a completed scan can be evaluated")
            if is_partial(run):
                raise HttpError(409, "this scan read only a part of the files, and the gates are about a whole branch")
            result = self._evaluate(run)
        if not result:
            raise HttpError(409, "no quality gate of this repository is enabled")
        return 201, {"result": result}

    def gate_results(self, ids: tuple, query: dict, body: dict) -> dict:
        status = _one_of("status", query["status"], ["passed", "failed", "not_judged"]) if "status" in query else None
        gate = _one_of("gate", query["gate"], [*gates.GATES, *gates.POLICIES]) if "gate" in query else None
        first, last = _days(query, "0001-01-01", "9999-12-31")
        commit = query.get("search", "").strip(JS_SPACE).lower()
        newest, everywhere = _is_true(query, "newest", "false"), _is_true(query, "allBranches", "false")
        rows = []
        for repo in self._repos_of(query):
            results = self.store.all_gate_results(repo["id"])
            if results and not everywhere:
                counted = {run["id"] for run in filter(self._counts(repo), self.store.runs(repo["id"]))}
                results = [result for result in results if result["runId"] in counted]
            if newest:
                run, _, _ = self._full_scans(repo, {})
                results = sorted((r for r in results if run and r["runId"] == run["id"]), key=lambda r: r["id"])[-1:]
            for result in results:
                said = [line["status"] for line in result["gates"]]
                if (
                    status in (None, result["status"])
                    and (gate is None or any(line["gate"] == gate for line in result["gates"]))
                    and first <= result["at"][:10] <= last
                    and (result["commit"] or "").startswith(commit)
                ):
                    counts = {"passed": said.count("passed"), "failed": said.count("failed"), "notApplicable": said.count("not_applicable")}
                    rows.append({**result, "repoId": repo["id"], "repoName": repo["name"], "counts": counts})
        # The ids sort by time.
        rows.sort(key=lambda row: row["id"], reverse=True)
        return _listed("results", rows, {"page": query.get("page", "1")}, GROUPS_ON_PAGE, str, {})

    # The inventories

    def _stock(self, repo: dict, part: str) -> inventory.Stock | None:
        run = self.store.newest_scan(repo["id"], self._counts(repo))
        items =run and self.store.read_part(repo["id"], run["id"], part)
        if items and part == "components":
            items = scans.with_levels(items, run["findings"])
        # None too for a repository that was removed and added again: its runs are kept, but not their parts.
        return None if items is None else inventory.Stock(repo, run, items, self.store.states(repo["id"]))

    def _stocks(self, part: str) -> tuple[list[inventory.Stock], int]:
        """The newest list of each repository that has one, and the number of repositories."""
        repos = self.store.list_repos()
        return [stock for stock in (self._stock(repo, part) for repo in repos) if stock], len(repos)

    def _export(self, query: dict, kind: str, part: str, build: Callable[..., dict]) -> Response:
        stock = self._stock(self._find_repo(query.get("repo", "")), part)
        if not stock:
            raise HttpError(404, "this repository has no completed scan with this list")
        finished = stock.run["finishedAt"]
        document = build(stock.items, stock.repo["name"], stock.run.get("commit"), timestamp=finished)
        return Response(200, JSON, to_json(document, 2).encode(), _download(kind, stock.repo["name"], "cdx.json", finished[:10]))

    def sbom_summary(self, ids: tuple, query: dict, body: dict) -> dict:
        return inventory.sbom_summary(*self._stocks("components"))

    def sbom_components(self, ids: tuple, query: dict, body: dict) -> dict:
        sorts = {"name": lambda row: collation_key(row["name"]), "ecosystem": lambda row: row["ecosystem"], "severity": _level_order, "repositories": lambda row: row["repositories"], "versions": lambda row: row["versionCount"]}
        rows, more = _chosen(inventory.component_rows(self._stocks("components")[0]), query, {"relation": lambda row: row["relations"], "licenceClass": lambda row: row["standings"], "vulnerable": lambda row: [_flag(row["vulnerabilities"] > 0)]})
        return {**_listed("components", rows, query, ROWS_ON_PAGE, lambda row: f"{row['ecosystem']}\n{row['name']}\n{' '.join(row['licences'])}", sorts), **more}

    def sbom_component(self, ids: tuple, query: dict, body: dict) -> dict:
        found = inventory.component_detail(self._stocks("components")[0], *map(unquote, ids))
        if not found:
            raise HttpError(404, "no scanned repository has this component")
        return found

    def sbom_repos(self, ids: tuple, query: dict, body: dict) -> dict:
        rows = [inventory.repository_row(repo, self._stock(repo, "components")) for repo in self.store.list_repos()]
        numbers = {name: lambda row, name=name: row[name] or 0 for name in ("packageVersions", "components", "vulnerable")}
        return _listed("repositories", rows, query, ROWS_ON_PAGE, lambda row: row["repoName"], {**REPOSITORY_SORTS, **numbers})

    def sbom_repo(self, ids: tuple, query: dict, body: dict) -> dict:
        repo = self._find_repo(ids[0])
        stock = self._stock(repo, "components")
        rows = scans.package_rows(stock.items, stock.states, findings=stock.run["findings"], older=True) if stock else []
        rows, more = _chosen(rows, query, {"relation": lambda row: [row["relation"]] if "relation" in row else [], "licenceClass": lambda row: [scans.licence_standing(row)]})
        sorts = {"severity": _level_order, "licence": lambda row: collation_key(row["licence"] or "")}
        return {"repository": inventory.repository_row(repo, stock), **_listed("packages", rows, query, ROWS_ON_PAGE, _package_text, {**PACKAGE_SORTS, **sorts}), **more}

    def sbom_search(self, ids: tuple, query: dict, body: dict) -> dict:
        if ("package" in query) == ("advisory" in query):
            raise HttpError(400, "give either package or advisory")
        if "advisory" in query:
            if "version" in query or "match" in query:
                raise HttpError(400, "version and match need package")
            wanted = _text_option("advisory", query["advisory"]).strip(JS_SPACE)
            rows = inventory.advisory_search(self._stocks("components")[0], wanted)
        else:
            name = _text_option("package", query["package"]).strip(JS_SPACE)
            exact = _one_of("match", query.get("match", "contains"), ["contains", "exact"]) == "exact"
            version = _text_option("version", query["version"]).strip(JS_SPACE) if "version" in query else None
            rows = inventory.package_search(self._stocks("components")[0], name, exact, version)
        rest = {key: value for key, value in query.items() if key != "search"}
        shown = _listed("matches", rows, rest, ROWS_ON_PAGE, str, {**PACKAGE_SORTS, "repository": lambda row: collation_key(row["repoName"])})
        return {**shown, "repositories": len({row["repoId"] for row in rows})}

    def _advisories(self, query: dict, **which: Any) -> dict:
        rows = sorted(inventory.advisory_rows(self._stocks("components")[0], **which), key=lambda row: (_level_order(row), row["id"]))
        return _listed("advisories", rows, query, GROUPS_ON_PAGE, lambda row: "\n".join([row["id"], *row["aliases"], row["summary"], *(c["name"] for r in row["repositories"] for c in r["components"])]), {"severity": _level_order, "id": lambda row: row["id"], "published": lambda row: row["published"] or ""})

    def sbom_malware(self, ids: tuple, query: dict, body: dict) -> dict:
        return self._advisories(query, malicious=True)

    def sbom_advisories(self, ids: tuple, query: dict, body: dict) -> dict:
        return self._advisories(query, day=_day("date", query.get("date", "")))

    def sbom_export(self, ids: tuple, query: dict, body: dict) -> Response:
        return self._export(query, "sbom", "components", to_cyclonedx)

    def cbom_summary(self, ids: tuple, query: dict, body: dict) -> dict:
        stocks, registered = self._stocks("assets")
        return inventory.cbom_summary(stocks, _is_true(query, "production", "true"), registered)

    def cbom_assets(self, ids: tuple, query: dict, body: dict) -> dict:
        production = _is_true(query, "production", "true")
        rating = _one_of("rating", query["rating"], list(RATINGS)) if "rating" in query else None
        kind = _one_of("kind", query["kind"], CRYPTO_KINDS) if "kind" in query else None
        stocks = [stock for stock in [self._stock(self._find_repo(query["repo"]), "assets")] if stock] if "repo" in query else self._stocks("assets")[0]
        rows = inventory.algorithm_rows(inventory.call_sites(stocks, production, rating, kind))
        if "quantum" in query:
            quantum = _is_true(query, "quantum", "true")
            rows = [row for row in rows if row["quantumVulnerable"] == quantum]
        sorts = {"algorithm": lambda row: collation_key(row["algorithm"]), "kind": lambda row: row["kind"], "rating": lambda row: RATINGS.index(row["rating"]), "callSites": lambda row: row["callSites"], "repositories": lambda row: row["repositories"]}
        return _listed("assets", rows, query, ROWS_ON_PAGE, lambda row: f"{row['algorithm']}\n{row['kind']}\n{row['reason']}", sorts)

    def cbom_asset(self, ids: tuple, query: dict, body: dict) -> dict:
        kind = _one_of("kind", query["kind"], CRYPTO_KINDS) if "kind" in query else None
        sites = inventory.call_sites(self._stocks("assets")[0], _is_true(query, "production", "true"), kind=kind)
        found = inventory.algorithm_detail(sites, unquote(ids[0]))
        if not found:
            raise HttpError(404, "no scanned repository uses this algorithm")
        return found

    def cbom_repos(self, ids: tuple, query: dict, body: dict) -> dict:
        production = _is_true(query, "production", "true")
        rows = [inventory.crypto_repository_row(repo, self._stock(repo, "assets"), production) for repo in self.store.list_repos()]
        numbers = {name: lambda row, name=name: row[name] or 0 for name in ("fixNow", "planMigration", "callSites")}
        return _listed("repositories", rows, query, ROWS_ON_PAGE, lambda row: row["repoName"], {**REPOSITORY_SORTS, **numbers})

    def cbom_export(self, ids: tuple, query: dict, body: dict) -> Response:
        return self._export(query, "cbom", "assets", to_cbom)

    # Infrastructure

    def _iac_stock(self, repo: dict) -> inventory.Stock | None:
        run = self.store.newest_scan(repo["id"], self._counts(repo))
        return inventory.Stock(repo, run, [f for f in run["findings"] if f["kind"] == "iac"], self.store.states(repo["id"])) if run else None

    def cloud_summary(self, ids: tuple, query: dict, body: dict) -> dict:
        repos = self.store.list_repos()
        return inventory.iac_summary([stock for stock in map(self._iac_stock, repos) if stock], len(repos))

    def cloud_findings(self, ids: tuple, query: dict, body: dict) -> dict:
        type = _one_of("type", query["type"], list(inventory.IAC_TYPE_NAMES)) if "type" in query else None
        severity = _one_of("severity", query["severity"], SEVERITIES) if "severity" in query else None
        state = _one_of("state", query.get("state", "open"), STATES)
        group = _one_of("group", query.get("group", "none"), ["rule", "none"])
        found = inventory.iac_findings([stock for stock in map(self._iac_stock, self._repos_of(query)) if stock])
        return self._shown_findings([f for f in found if f["state"] == state and type in (None, f["type"]) and severity in (None, f["severity"])], group, query)

    def cloud_repos(self, ids: tuple, query: dict, body: dict) -> dict:
        rows = [inventory.iac_repository_row(repo, self._iac_stock(repo)) for repo in self.store.list_repos()]
        return _listed("repositories", rows, query, ROWS_ON_PAGE, lambda row: row["repoName"], {**REPOSITORY_SORTS, "open": lambda row: row["open"] or 0})

    # Security audits

    def audit_preview(self, ids: tuple, query: dict, body: dict) -> dict:
        repo = self._find_repo(ids[0])
        options = _audit_options(self._with_choice(repo), {name: [line for line in query[name].split("\n") if line.strip(JS_SPACE)] for name in ("focus", "exclude") if name in query})
        settings = {"ai": self._show_connection(self._connection(repo)),"limits": {**FULL_LIMITS, "maxCalls": {"minimum": MIN_CALLS, "maximum": MAX_CALLS, "default": DEFAULT_CALLS}}, **{key: options[key] for key in ("model", "effort", "exclude", "focus")}}
        root, about = self._to_preview(repo, self._audited_branch(repo, _branch_option(query)))
        if not root:
            return {"downloaded": False, **about, **settings}
        _check_audit(root, options)
        _, facts = _collect_full(root, options["exclude"])
        return {"downloaded": True, **about, **facts, **settings}

    def _audited_branch(self, repo: dict, asked: str | None) -> str | None:
        """The branch of an audit: the tracked one unless another is asked for. None in a local repository that has none yet, for what is checked out."""
        if asked is None and repo.get("source") != "github" and "trackedBranch" not in repo and not self._first_branch(repo)[1]:
            return None
        return asked or self._tracked(repo)

    def start_audit(self, ids: tuple, query: dict, body: dict) -> tuple:
        repo = self._find_repo(ids[0])
        branch = self._audited_branch(repo, _branch_option(body))
        options = _audit_options(self._with_choice(repo), {key: value for key, value in body.items() if key != "branch"})
        connection = self._connection(repo)
        if self._audit_stage is None and not _has_credentials(connection):
            raise HttpError(409, f"an audit needs a key for {connection.place}: {connection.how_to_sign_in}")
        info = None
        if repo.get("source") == "github":
            # As for other runs, its errors go to the browser and leave no run.
            self._assert_idle()
            copy_path(self.directory, repo)
            info = self.github.repo(repo["fullName"])
        chosen, place = self._choose_branch(repo, branch, info and info["defaultBranch"])
        if place.get("workingTree"):
            _check_audit(open_repo(repo), options)
        elif not info:
            assert_exportable(*commit_size(open_repo(repo), place["commit"]).values())
        return 202, {"runId": self._start_run(repo, "audit", {**options, **chosen}, info, place=place)}

    def audits(self, ids: tuple, query: dict, body: dict) -> dict:
        rows, tracked_only = [], _is_true(query, "tracked", "false")
        for repo in self._repos_of(query):
            states = self.store.states(repo["id"])
            listed = self._tracked_audits(repo) if tracked_only else self.store.audits(repo["id"])
            rows += [_audit_row(repo, run, states) for run in listed]
        rows.sort(key=lambda row: row["runId"], reverse=True)
        return _listed("audits", rows, {"page": query.get("page", "1")}, GROUPS_ON_PAGE, str, {})

    def audit(self, ids: tuple, query: dict, body: dict) -> dict:
        run = self.run(ids, {}, {})["run"]
        if run["kind"] != "audit":
            raise HttpError(404, "no such audit")
        return {"audit": _to_audit(run, self.store.states(ids[0]))}

    # Checks of web sites

    def _find_web_target(self, id: str) -> dict:
        target = self.store.read_web_target(id)
        if not target:
            raise HttpError(404, "no such target")
        return target

    def _show_target(self, target: dict, repos: list[dict], checks: list[dict]) -> dict:
        """Without the token, which only the answer about one target has, in what to publish."""
        repo = next((repo for repo in repos if repo["id"] == target["repoId"]), None)
        newest = next((check for check in checks if check["targetId"] == target["id"]), None)
        shown = {key: target[key] for key in ("id", "origin", "scheme", "host", "port", "environment", "label", "createdAt", "verification")}
        # None too when the repository was removed since.
        return {**shown, "repoId": repo and repo["id"], "repoName": repo and repo["name"], "newestCheck": newest and _web_check_row(newest)}

    def _one_target(self, target: dict) -> dict:
        shown = self._show_target(target, self.store.list_repos(), self.store.web_checks())
        return {"target": {**shown, "publish": None if target["host"] in ownership.LOOPBACK else ownership.to_publish(target)}}

    def _target_fields(self, body: dict) -> dict:
        """The fields in `body` that can be changed later, checked."""
        fields = {}
        if "environment" in body:
            fields["environment"] = _one_of("environment", body["environment"], ENVIRONMENTS)
        if "repoId" in body:
            if body["repoId"] is not None and not any(repo["id"] == body["repoId"] for repo in self.store.list_repos()):
                raise HttpError(400, "repoId must be the id of a registered repository")
            fields["repoId"] = body["repoId"]
        if "label" in body:
            if body["label"] is not None and len(_text_option("label", body["label"])) > MAX_LABEL:
                raise HttpError(400, f"label must be text of at most {MAX_LABEL} characters")
            fields["label"] = body["label"]
        return fields

    def add_web_target(self, ids: tuple, query: dict, body: dict) -> tuple:
        _only_fields(body, ["url", "environment", "repoId", "label"])
        try:
            # The rules of check_site(), whose messages do not repeat the address.
            parts = dast._parse(body.get("url"))
            host = dast._host(parts)
        except ValueError as err:
            raise HttpError(400, str(err)) from None
        loopback = host in ownership.LOOPBACK
        if not loopback and recon._is_internal(host):
            raise HttpError(400, "the name is reserved or internal, and only public sites and this computer (localhost) are supported")
        fields = self._target_fields({"environment": None, **body})
        port = parts.port or dast.PORTS[parts.scheme]
        now = iso_date(now_ms())
        # A site under a domain whose record is there already needs no record of its own, so it gets the same value to look for.
        above = [proof for domain, proof in _proofs(self.store.web_targets()).items() if recon._under(host.rstrip("."), domain)]
        target = {
            "id": new_run_id(),
            "origin": dast._origin(parts.scheme, host, port),
            "scheme": parts.scheme,
            "host": host,
            "port": port,
            "repoId": None,
            "label": None,
            **fields,
            "createdAt": now,
            "token": above[-1]["token"] if above else secrets.token_hex(16),
            "verification": {"verified": loopback, "method": "loopback" if loopback else None, "at": now if loopback else None, "reason": None},
        }
        with self.store.lock:
            if any(known["origin"] == target["origin"] for known in self.store.web_targets()):
                raise HttpError(409, "this site is already a target")
            self.store.save_web_target(target)
        return 201, self._one_target(target)

    def web_targets(self, ids: tuple, query: dict, body: dict) -> dict:
        repos, checks = self.store.list_repos(), self.store.web_checks()
        rows = [self._show_target(target, repos, checks) for target in self.store.web_targets()]
        return _listed("targets", rows, {"page": query.get("page", "1")}, GROUPS_ON_PAGE, str, {})

    def web_target(self, ids: tuple, query: dict, body: dict) -> dict:
        return self._one_target(self._find_web_target(ids[0]))

    def save_web_target(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, ["environment", "repoId", "label"])
        fields = self._target_fields(body)
        # Held for both, so that a verification that ends in between is not lost.
        with self.store.lock:
            target = {**self._find_web_target(ids[0]), **fields}
            patiently(lambda: self.store.save_web_target(target))
        return self._one_target(target)

    def remove_web_target(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, [])
        self._find_web_target(ids[0])
        with self._web_lock:
            if self._web_check and self._web_check["targetId"] == ids[0]:
                raise HttpError(409, "a check of this target, or a discovery that it proves, is running")
        # A check that starts now finds no target when it is saved, and ends.
        patiently(lambda: self.store.remove_web_target(ids[0]))
        return {}

    def _verify_target(self, target: dict) -> dict:
        """Look for the proof of ownership and store the result. Returns the target as it is then."""
        asked = []

        def txt(name: str) -> list[str]:
            asked.append(name)
            return (self._txt or ownership.look_up_txt)(name)

        found = ownership.verify(target, txt, self._web)
        if found["method"] == "dns":
            # The search ends at the name that has the record.
            found["name"] = asked[-1]
        with self.store.lock:
            # It may have been changed or removed meanwhile.
            target = {**self._find_web_target(target["id"]), "verification": {**found, "at": iso_date(now_ms())}}
            patiently(lambda: self.store.save_web_target(target))
        return target

    def verify_web_target(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, [])
        return self._one_target(self._verify_target(self._find_web_target(ids[0])))

    def start_web_check(self, ids: tuple, query: dict, body: dict) -> tuple | Response:
        _only_fields(body, [])
        target = self._find_web_target(ids[0])
        _assert_verified(target)
        check = {
            "id": new_run_id(),
            "targetId": target["id"],
            "startedAt": iso_date(now_ms()),
            "finishedAt": None,
            "status": "running",
            "target": {**{key: target[key] for key in ("origin", "scheme", "host", "port")}, "tls": None, "front_status": None, "evaluated_on": None},
            "requests": [],
            "findings": [],
            "passed": [],
            "notChecked": [],
            "errors": [],
            "counts": scans.count_by_severity([]),
        }
        # With a dot at the end it is the same host.
        name = target["host"].rstrip(".")
        with self._web_lock:
            self._assert_web_idle()
            now = time.monotonic()
            self._web_ended = {known: ended for known, ended in self._web_ended.items() if now - ended < WEB_CHECK_PAUSE}
            if name in self._web_ended:
                seconds = math.ceil(self._web_ended[name] + WEB_CHECK_PAUSE - now)
                return _json(429, {"error": f"this site was checked a moment ago; wait {seconds} second(s)", "retryAfter": seconds})
            self._web_check = check

        def save() -> None:
            # Another request can have changed it. Without a target the check is not saved.
            _assert_verified(self._find_web_target(target["id"]))
            self.store.save_web_check(check)

        def fail(error: str) -> None:
            self._save_web_job({**check, "status": "failed", "finishedAt": iso_date(now_ms()), "errors": [error]}, self.store.save_web_check, self.store.keep_web_check)

        self._start_web_job(target, save, lambda: self._perform_web_check(check, name), fail)
        return 202, {"id": check["id"]}

    def _assert_web_idle(self) -> None:
        """Call it with `_web_lock`."""
        if self._web_check:
            raise HttpError(409, "a check of a web site or a discovery is already running")

    def _start_web_job(self, target: dict, save: Callable[[], None], perform: Callable[[], None], fail: Callable[[str], None]) -> None:
        """Start the thread of what is in `_web_check`, which the ownership of `target` allows. `save` refuses it when that is gone.

        `fail` stores it as failed with an error, for when it was saved and no thread can start.
        """
        try:
            if not _is_recent(target["verification"], target["host"]):
                self._verify_target(target)
            with self.store.lock:
                save()
            try:
                threading.Thread(target=perform, daemon=True).start()
            except Exception:
                fail("It could not be started; the terminal has the details.")
                raise
        except BaseException:
            with self._web_lock:
                self._web_check = None
            raise

    def _save_web_job(self, job: dict, save: Callable[[dict], None], keep: Callable[[dict], None]) -> None:
        """Store a finished check or discovery, or keep it in memory with an error that says so."""
        try:
            patiently(lambda: save(job))
        except Exception as err:
            _log(err)
            job["errors"] = [*job["errors"], f"The result could not be saved ({_error_code(err)}) and is lost when the server stops."]
            keep(job)

    def _perform_web_check(self, check: dict, name: str) -> None:
        """Do the check and store the result. Handles its own errors."""
        try:
            try:
                # Confirmed, because the ownership of the target was verified.
                result = dast.check_site(check["target"]["origin"], True, self._web)
                summary = dast.summarise_site(result)
                elsewhere = _redirected_to(result)
                answered = result["target"]["tls"] or any(request["status"] for request in result["requests"])
                check = {
                    **check,
                    "status": "done" if answered else "failed",
                    "target": {key: value for key, value in result["target"].items() if key != "not_checked"},
                    **{key: result[key] for key in ("requests", "findings", "errors")},
                    "passed": summary["passed"],
                    "notChecked": summary["not_checked"],
                    "counts": summary["counts"],
                    **({"redirected_to": elsewhere} if elsewhere else {}),
                }
            except Exception as err:
                _log(err)
                check = {**check, "status": "failed", "errors": ["The check failed; the terminal has the details."]}
            check["finishedAt"] = iso_date(now_ms())
            self._save_web_job(check, self.store.save_web_check, self.store.keep_web_check)
        finally:
            with self._web_lock:
                self._web_ended[name] = time.monotonic()
                self._web_check = None

    # ponytail: the list reads the files of all checks, of which there are few. Keep an index if the cap grows.
    def web_checks(self, ids: tuple, query: dict, body: dict) -> dict:
        id = self._find_web_target(ids[0])["id"]
        rows = [_web_check_row(check) for check in self.store.web_checks() if check["targetId"] == id]
        return _listed("checks", rows, {"page": query.get("page", "1")}, GROUPS_ON_PAGE, str, {})

    def _find_web_check(self, id: str) -> dict:
        check = self.store.read_web_check(id)
        if not check:
            raise HttpError(404, "no such check")
        return check

    def web_check(self, ids: tuple, query: dict, body: dict) -> dict:
        return {"check": self._find_web_check(ids[0])}

    def web_history_report(self, ids: tuple, query: dict, body: dict) -> Response:
        fmt = _one_of("format", query.get("format", "json"), ["json", "html", "xlsx"])
        with self.store.lock:
            selected = self._find_web_check(ids[0])
            target = self._find_web_target(selected["targetId"])
            checks = [c for c in reversed(self.store.web_checks())
                      if c["targetId"] == target["id"] and c["id"] <= selected["id"]]
        if selected["status"] == "running":
            raise HttpError(409, "The check is still running")
        earlier = []
        for check in checks:
            if check["status"] == "running":
                continue
            when = check.get("finishedAt") or check["startedAt"]
            # Only a recorded pass can close an earlier finding.
            passed = {item["rule"] for item in check.get("passed", [])} if check["status"] == "done" else set()
            evaluated = passed | {item["rule"] for item in check["findings"]}
            missing = [{"rule": rule.rule} for rule in dast.CHECKS if rule.rule not in evaluated]
            result = {**check, "notChecked": [*missing, *check.get("notChecked", [])]}
            report = build_assessment(target["origin"], "Passive web checks for this origin",
                                      web_checks=[{"time": when, "result": result}], earlier=earlier, generated=when)
            earlier.append({"time": when, "register": report["register"]})
        if fmt == "json":
            return _json(200, report)
        if fmt == "xlsx":
            return _excel(report, "web", target["host"])
        headers = _download("web", target["host"], "html", when[:10])
        return Response(200, HTML, well_formed(render_html(report)).encode(), headers)

    def remove_web_check(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, [])
        self._find_web_check(ids[0])
        with self._web_lock:
            if self._web_check and self._web_check["id"] == ids[0]:
                raise HttpError(409, "this check is still running")
        patiently(lambda: self.store.remove_web_check(ids[0]))
        return {}

    # Discoveries

    def discovery_domains(self, ids: tuple, query: dict, body: dict) -> dict:
        targets = self.store.web_targets()
        proofs = _proofs(targets)
        waiting = []
        for target in targets:
            # The last name is that of the widest domain.
            name = (_record_names(target) or [""])[-1]
            domain = _to_discover(name)
            if domain and domain not in proofs:
                found = target["verification"]
                record = {"type": "TXT", "name": name, "value": ownership.to_publish(target)["dns"]["value"]}
                waiting.append({"domain": domain, "targetId": target["id"], "origin": target["origin"], "method": found["method"], "foundAt": found.get("name"), "record": record})
        return {
            "domains": [{"domain": domain, "targetId": t["id"], "origin": t["origin"], "recent": _is_recent(t["verification"], t["host"])} for domain, t in sorted(proofs.items())],
            "waiting": waiting,
            "services": {"certificateLog": urlsplit(recon.CERTIFICATE_LOG).hostname, "dns": urlsplit(recon.DNS_SERVICE).hostname},
            "limits": {"checkedHosts": recon.MAX_CHECKED_HOSTS, "seconds": recon.DEADLINE},
        }

    def start_discovery(self, ids: tuple, query: dict, body: dict) -> tuple | Response:
        _only_fields(body, ["domain"])
        try:
            domain = recon._domain(body.get("domain"))
        except ValueError as err:
            raise HttpError(400, str(err)) from None
        targets = self.store.web_targets()
        target = _proofs(targets).get(domain)
        if not target:
            raise _unproven(domain, targets)
        discovery = {
            "id": new_run_id(),
            "domain": domain,
            "targetId": target["id"],
            "startedAt": iso_date(now_ms()),
            "finishedAt": None,
            "status": "running",
            "progress": [],
            "result": None,
            "summary": None,
            "checks": None,
            "errors": [],
        }
        ends = [known["finishedAt"] or known["startedAt"] for known in self.store.discoveries() if known["domain"] == domain]
        with self._web_lock:
            self._assert_web_idle()
            ends += [self._discovered[domain]] if domain in self._discovered else []
            seconds = _seconds_left(max(ends), DISCOVERY_PAUSE) if ends else 0
            if seconds > 0:
                return _json(429, {"error": f"there was a discovery of this domain less than an hour ago; wait {seconds} second(s)", "retryAfter": seconds})
            self._web_check = discovery

        def save() -> None:
            # A proof that was looked for again can be gone, or at another name.
            known = self.store.web_targets()
            proof = _proofs([t for t in known if t["id"] == target["id"]]).get(domain)
            if not proof or not _is_recent(proof["verification"], proof["host"]):
                raise _unproven(domain, known)
            self.store.save_discovery(discovery)

        def fail(error: str) -> None:
            self._save_web_job({**discovery, "status": "failed", "finishedAt": iso_date(now_ms()), "errors": [error]}, self.store.save_discovery, self.store.keep_discovery)

        self._start_web_job(target, save, lambda: self._perform_discovery(discovery), fail)
        return 202, {"id": discovery["id"]}

    def _discovery_ways(self) -> dict:
        """What stands in for the network in a discovery. With one of the two replaced, nothing of it reaches a real service."""
        if not self._web and not self._txt:
            return {}

        def no_way(*args: Any) -> dast.Response:
            raise OSError("there is no way to web sites here")

        transport = self._web or no_way

        def resolve(name: str, kind: str, timeout: float) -> dict:
            if kind != "TXT":
                return recon._dns_over(transport)(name, kind, timeout)
            quoted = ['"' + re.sub(r'(["\\])', r"\\\1", value) + '"' for value in self._txt(name)]
            return {"Status": 0, "Answer": [{"name": name, "type": recon.RECORD_TYPES["TXT"], "TTL": 0, "data": data} for data in quoted]}

        return {"transport": transport, **({"resolver": resolve} if self._txt else {})}

    def _perform_discovery(self, discovery: dict) -> None:
        """Do the discovery and store the result. Handles its own errors."""
        checked = []
        try:
            try:
                # Confirmed, because the record at this domain proves that the user controls it.
                result = recon.discover(discovery["domain"], confirmed=True, on_progress=discovery["progress"].append, **self._discovery_ways())
                checked = [host for host in result["hosts"] if host["web_check"]]
                checks = {}
                for host in checked:
                    summary = dast.summarise_site(host["web_check"])
                    checks[host["name"]] = {"counts": summary["counts"], "passed": summary["passed"], "notChecked": summary["not_checked"]}
                discovery = {**discovery, "status": "done", "result": result, "summary": recon.summarise_recon(result), "checks": checks, "errors": list(result["errors"])}
            except Exception as err:
                _log(err)
                discovery = {**discovery, "status": "failed", "errors": ["The discovery failed; the terminal has the details."]}
            discovery["finishedAt"] = iso_date(now_ms())
            self._save_web_job(discovery, self.store.save_discovery, self.store.keep_discovery)
        finally:
            with self._web_lock:
                now = time.monotonic()
                self._web_ended.update({host["name"]: now for host in checked})
                self._discovered[discovery["domain"]] = iso_date(now_ms())
                self._web_check = None

    def _find_discovery(self, id: str) -> dict:
        with self._web_lock:
            active = self._web_check
            if active and active["id"] == id and "domain" in active:
                # Its file has no progress yet.
                return {**active, "progress": list(active["progress"])}
        discovery = self.store.read_discovery(id)
        if not discovery:
            raise HttpError(404, "no such discovery")
        return discovery

    # ponytail: reads the whole files, of which there are few. Keep an index if the cap grows.
    def discoveries(self, ids: tuple, query: dict, body: dict) -> dict:
        same = ("id", "domain", "targetId", "startedAt", "finishedAt", "status", "summary")
        return {"discoveries": [{**{key: discovery[key] for key in same}, "errorCount": len(discovery["errors"])} for discovery in self.store.discoveries()]}

    def discovery(self, ids: tuple, query: dict, body: dict) -> dict:
        return {"discovery": self._find_discovery(ids[0])}

    def remove_discovery(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, [])
        self._find_discovery(ids[0])
        with self._web_lock:
            if self._web_check and self._web_check["id"] == ids[0]:
                raise HttpError(409, "this discovery is still running")
        patiently(lambda: self.store.remove_discovery(ids[0]))
        return {}

    def pulls(self, ids: tuple, query: dict, body: dict) -> dict:
        pulls = self.github.pulls(self._find_github_repo(ids[0])["fullName"])
        return {"pulls": [{key: value for key, value in pull.items() if key not in ("htmlUrl", "headSha")} for pull in pulls]}

    def timeline(self, ids: tuple, query: dict, body: dict) -> dict:
        repo, number = self._find_github_repo(ids[0]), _integer("number", ids[1], 1, MAX_NUMBER)
        events = []
        for run in reversed([run for run in self.store.runs(repo["id"]) if _reviews_pull(run, number)]):
            events.append({"type": "review_started", "runId": run["id"], "at": run["startedAt"], "headSha": run.get("headSha"), "options": run["options"]})
            ended = {"runId": run["id"], "at": run["finishedAt"]}
            if run["status"] == "done":
                events.append({"type": "review_completed", **ended, "counts": run["counts"], "risk": run["risk"], "errorCount": len(run["errors"])})
            if run["status"] == "failed":
                events.append({"type": "review_failed", **ended, "error": next(iter(run["errors"]), None)})
        return {"events": events}

    def _recent_pulls(self, repo: dict) -> tuple[list[dict], dict | None]:
        """The pull requests of a repository for the board, and what went wrong."""
        try:
            return self.github.recent_pulls(repo["fullName"]), None
        except HttpError as err:
            return [], {"error": str(err), **({"code": err.code} if err.code else {})}
        except Exception as err:
            _log(err)
            return [], {"error": "this failed; the terminal has the details"}

    def pull_board(self, ids: tuple, query: dict, body: dict) -> dict:
        status = _one_of("status", query["status"], PULL_STATUSES) if "status" in query else None
        wanted = _integer("page", query.get("page", "1"), 1, MAX_NUMBER)
        repos = [self._find_github_repo(query["repo"])] if "repo" in query else [r for r in self.store.list_repos() if r.get("source") == "github"]
        text = query.get("search", "").strip(JS_SPACE).lower()
        shown, problems = [], []
        # Those that were asked about longest ago first, because not all may be in one refresh.
        in_turn = sorted(repos, key=lambda repo: self.github.pulls_asked_at(repo["fullName"]))
        with ThreadPoolExecutor(16) as executor:
            lists = dict(zip((repo["id"] for repo in in_turn), executor.map(self._recent_pulls, in_turn)))
        for repo in repos:
            pulls, problem = lists[repo["id"]]
            place = {"repoId": repo["id"], "repoName": repo["name"]}
            if problem:
                problems.append({**place, **problem})
            runs = self._summaries([repo], "review") if pulls else []
            for pull in pulls:
                run = next((run for run in runs if _reviews_pull(run, pull["number"])), None)
                review = _to_review(run, pull["headSha"]) if run else None
                searched = (str(pull["title"]), f"#{pull['number']}", pull["author"] or "")
                if status in (None, _pull_status(review)) and any(text in part.lower() for part in searched):
                    shown.append({**place, **pull, "review": review})
        # As text: GitHub gives all dates in one form.
        shown.sort(key=lambda pull: pull["updatedAt"] or "", reverse=True)
        pages = max(1, -(-len(shown) // PULLS_ON_PAGE))
        page = min(wanted, pages)
        return {"pulls": shown[(page - 1) * PULLS_ON_PAGE : page * PULLS_ON_PAGE], "page": page, "pages": pages, "total": len(shown), "problems": problems}

    def scan(self, ids: tuple, query: dict, body: dict) -> tuple:
        _only_fields(body, [])
        with self._changing:
            self._assert_idle()
            found = [repo["id"] for repo in self.store.list_repos() if not is_missing(repo)]
            if not found:
                raise HttpError(400, "there is no repository to scan")
            job = {"type": "scan", "startedAt": iso_date(now_ms()), "run": None, "done": 0, "total": len(found)}
            self._start_job(job, lambda: self._scan_all(found))
        return 202, {"total": len(found)}

    def runs(self, ids: tuple, query: dict, body: dict) -> dict:
        kind = _one_of("kind", query["kind"], RUN_KINDS) if "kind" in query else None
        limit = _integer("limit", query.get("limit", "50"), 1, 1000)
        did = _one_of("did", query["did"], list(scans.RUN_NAMES)) if "did" in query else None
        used = _is_true(query, "usedModel", "") if "usedModel" in query else None
        return {"runs": self._summaries(self._repos_of(query), kind, limit, did, used)}

    def run(self, ids: tuple, query: dict, body: dict) -> dict:
        repo, id = ids
        self._find_repo(repo)
        run = None
        with self._lock:
            active = self._job and self._job["run"]
            if active and (active["repoId"], active["id"]) == (repo, id):
                # The file of the active run has no progress yet.
                run = {**active, "progress": list(active["progress"])}
        run = run or self.store.read_run(repo, id)
        if not run:
            raise HttpError(404, "no such run")
        return {"run": {**run, **scans.what_it_was(run), "tally": scans.tally(run["findings"])}}

    def findings(self, ids: tuple, query: dict, body: dict) -> dict:
        for name, allowed in {"severity": SEVERITIES, "category": CATEGORIES, "secrets": ["true", "false"], "triage": TRIAGE_FILTERS}.items():
            if name in query:
                _one_of(name, query[name], allowed)
        found = []
        for repo in self._repos_of(query):
            place = {"repoId": repo["id"], "repoName": repo["name"], "branch": self._tracked(repo)}
            found += [{**{key: value for key, value in f.items() if key != "source"}, **place, "runId": f["source"]["runId"]} for part in self._split_findings(repo) for f in part]
        passing = [
            f
            for f in found
            if query.get("severity") in (None, f["severity"])
            and query.get("category") in (None, f["category"])
            and query.get("triage") in (None, scans.verdict_of(f))
            and ("secrets" not in query or ("fingerprint" in f) == (query["secrets"] == "true"))
        ]
        kind = _one_of("kind", query["kind"], FINDING_FILTERS) if "kind" in query else None
        in_tests = _is_true(query, "testCode", "false")
        wanted = [f for f in passing if scans.in_test_code(f) == in_tests]
        test_code = sum(scans.in_test_code(f) and kind in (None, _kind_filter(f)) for f in passing)
        # A kind with findings in one of the two parts only is there for both, with 0.
        counts, present = Counter(map(_kind_filter, wanted)), set(map(_kind_filter, passing))
        ordered = sorted((f for f in wanted if kind in (None, _kind_filter(f))), key=lambda f: (SEVERITIES.index(f["severity"]), collation_key(f["repoName"]), f["repoId"], by_severity(f)))
        return {"findings": ordered[:MAX_LISTED], "total": len(ordered), "testCode": test_code, "kinds": [{"value": value, "count": counts[value]} for value in FINDING_FILTERS if value in present]}

    def hotlist(self, ids: tuple, query: dict, body: dict) -> dict:
        allowed = {"kind": inventory.HOT_KINDS, "level": list(inventory.SEVERITY_POINTS), "severity": scans.SHOWN_SEVERITIES, "triage": TRIAGE_FILTERS, "environment": inventory.HOT_ENVIRONMENTS}
        for name, values in allowed.items():
            if name in query:
                _one_of(name, query[name], values)
        if query.get("repo", "none") != "none":
            self._find_repo(query["repo"])
        repos = self.store.list_repos()
        rows = self._hotlist(repos, {repo["id"]: self._sourced_findings(repo) for repo in repos})
        sought = query.get("search", "").strip(JS_SPACE).lower()
        found = [
            row
            for row in rows
            if all(query.get(name) in (None, value_of(row)) for name, value_of in inventory.HOT_FILTERS.items())
            and query.get("id") in (None, row["id"])
            and sought in f"{row['finding']['title']}\n{row['repoName'] or ''}\n{row['finding']['file']}".lower()
        ]
        answer = _listed("items", found[: inventory.MAX_RANKED], {"page": query.get("page", "1")}, GROUPS_ON_PAGE, str, {})
        items = [{**row, "finding": scans.with_details({**row["finding"], "state": "open"})} for row in answer["items"]]
        unscanned, not_completed, not_looked_up = [], [], []
        for repo in repos:
            # The states are only for numbers that are not used here.
            run, _, _ = self._full_scans(repo, {})
            if not run:
                unscanned.append(_place(repo, None))
                continue
            status = _answers(run)
            if failed := [kind for kind in inventory.HOT_KINDS if status.get(kind) == "failed"]:
                not_completed.append({**_place(repo, run), "kinds": failed})
            if status["sca"] == "off":
                not_looked_up.append(_place(repo, run))
        represented = {"registered": len(repos), "scanned": len(repos) - len(unscanned), "unscanned": unscanned, "notCompleted": not_completed, "notLookedUp": not_looked_up}
        return {**answer, "items": items, "matching": len(found), "of": len(rows), "choices": inventory.hot_choices(rows), "repositories": represented}

    def _assert_confirmed(self, id: str, keys: set[str], state: str, group: Any, count: Any) -> None:
        """Refuse keys that are not of the group whose findings the user was shown, and when not as many findings would change as the user confirmed."""
        if not isinstance(group, dict):
            raise HttpError(400, "group must be an object")
        _only_fields(group, ["runId", "kind", "rule", "file", "title"])
        names = {name: group[name] for name in ("rule", "file", "title") if name in group}
        if not all(isinstance(value, str) for value in (group.get("runId"), *names.values())):
            raise HttpError(400, "group must have the runId and the kind, and can have as text a rule, a file and a title")
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise HttpError(400, "with a group, count must be the number of findings that change")
        kind = _one_of("kind", group.get("kind"), list(FINDING_KINDS))
        run, states = self._find_scan((id, group["runId"]))
        found = {f["key"] for f in run["findings"] if f["kind"] == kind and scans.is_in(f, names)}
        if keys - found:
            raise HttpError(400, f"{len(keys)} findings were named, but only {len(keys & found)} of them are in this group, which has {len(found)}")
        # Several findings can have one key.
        changing = sum(f["key"] in keys and (not scans.state_of(f, states)) == (state != "open") for f in run["findings"])
        if changing != count:
            raise HttpError(409, f"you confirmed {count} finding(s), but {changing} would change now, so nothing was changed; look at the list again")

    def set_states(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, ["keys", "state", "reason", "note", "titles", "group", "count"])
        keys = body.get("keys")
        if not isinstance(keys, list) or not keys or not all(isinstance(key, str) and re.fullmatch("[0-9a-f]{16}", key) for key in keys):
            raise HttpError(400, "keys must be a list of the keys of findings")
        if len(keys) > MAX_KEYS:
            raise HttpError(400, f"at most {MAX_KEYS} keys at a time")
        state = _one_of("state", body.get("state"), STATES)
        if "count" in body and "group" not in body:
            raise HttpError(400, "count needs the group that it is about")
        if state == "open" and len(body.keys() - {"group", "count"}) > 2:
            raise HttpError(400, "an open finding has no reason, no note and no titles")
        given = body.get("titles", {})
        if not isinstance(given, dict) or not given.keys() <= set(keys) or not all(isinstance(title, str) for title in given.values()):
            raise HttpError(400, "titles must have a text for some of the keys, and no other keys")
        reason, note = body.get("reason"), body.get("note")
        if reason is not None:
            _one_of("reason", reason, REASONS)
        if note is not None and (not isinstance(note, str) or len(note) > MAX_NOTE):
            raise HttpError(400, f"note must be text of at most {MAX_NOTE} characters")
        value = None if state == "open" else {"state": state, "reason": reason, "note": note or None, "at": iso_date(now_ms())}
        # Held for both, so that a removal in between does not get states back.
        with self.store.lock:
            repo = self._find_repo(ids[0])
            if "group" in body:
                self._assert_confirmed(ids[0], set(keys), state, body["group"], body.get("count"))
            titles, seen = {}, set()
            for run in self.store.audits(repo["id"]) if value else ():
                found = {f["key"]: f["title"] for f in run["findings"] if f["key"] in keys}
                titles = {**found, **titles}
                seen.update(found.items())
            # One that an audit has stays as it is: cleaned again it could differ, and the state would not count for its finding.
            titles |= {key: title if (key, title) in seen else clean_text(title, MAX_TITLE) for key, title in given.items()}
            patiently(lambda: self.store.set_states(repo["id"], keys, value, titles))
        return {"updated": len(set(keys))}

    def overview(self, ids: tuple, query: dict, body: dict) -> dict:
        repos = self.store.list_repos()
        per_repo = [(repo, self._current_findings(repo)) for repo in repos]
        everything = [f for _, findings in per_repo for f in findings]
        top = [{"id": repo["id"], "name": repo["name"], "findings": len(findings)} for repo, findings in per_repo if findings]
        return {
            "repositories": len(repos),
            "findings": scans.count_by_severity(everything),
            "secrets": sum("fingerprint" in f for f in everything),
            "recentRuns": self._summaries(repos, None, 10),
            "topRepositories": sorted(top, key=lambda r: -r["findings"])[:5],
            **({"details": self._overview_details(repos)} if _is_true(query, "details", "false") else {}),
        }

    def _found_place(self, repo: dict, found: list[dict]) -> dict:
        """Where these current findings of a repository are from: its scan, with the date as `from` when it is not the newest one. The runId is None when they are of another run."""
        source = next((f["source"] for f in found if f["source"]["type"] == "scan"), None)
        return {**_place(repo, None), "runId": source and source["runId"], **({"from": source["at"]} if source and source.get("older") else {})}

    def _vulnerable_places(self, repos: list[dict], packages: list[dict]) -> dict:
        """The two numbers of scans.vulnerable() for all repositories, and for each that has any. A package in several repositories is one in all of them."""
        total = scans.vulnerable(packages)
        by_repo = [(repo, [f for f in packages if f["repoId"] == repo["id"]]) for repo in repos]
        places = [{**self._found_place(repo, found), **scans.vulnerable(found)} for repo, found in by_repo]
        return {**total, "repositories": sorted(({key: value for key, value in place.items() if key != "byLevel"} for place in places if place["advisories"]), key=lambda place: -place["advisories"])}

    # ponytail: reads up to TREND_SCANS scans and all targets and audits of every repository on each call. Keep an index if that gets slow.
    def _overview_details(self, repos: list[dict]) -> dict:
        found = {repo["id"]: self._sourced_findings(repo) for repo in repos}
        hot = self._hotlist(repos, found)
        current = [{**f, "repoId": id} for id, findings in found.items() for f in findings]
        by_state = {"done": [], "running": [], "failed": [], "never": []}
        answers: dict[str, Counter] = {kind: Counter() for kind in inventory.HOT_KINDS + FINDING_KINDS}
        incomplete, gate_places, coverage_rows, audits, trend = [], {"passed": [], "failed": [], "not_judged": [], "none": []}, [], [], []
        aside, aside_places, newest_scans = Counter(), [], {}
        for repo in repos:
            id = repo["id"]
            states = self.store.states(id)
            newest, attempt, rows = self._full_scans(repo, states, TREND_SCANS)
            by_state[_scan_state(rows, attempt)].append(id)
            newest_scans[id] = newest
            if newest:
                said = _answers(newest)
                for kind, status in said.items():
                    answers[kind][status] += 1
                if "failed" in said.values():
                    incomplete.append(id)
                gate_places[rows[0]["gateStatus"] or "none"].append({**_place(repo, newest), "commit": newest.get("commit"), "startedAt": newest["startedAt"]})
                if len(rows) >= inventory.MIN_TREND:
                    trend.append({**_place(repo, newest), "scans": [{key: row[key] for key in ("runId", "startedAt", "finishedAt", "securityCount", "qualityCount", "aiSecurity", "aiQuality", "errorCount")} for row in reversed(rows)]})
            standing = self._standing_audits(repo)
            if standing:
                answers["pentest"]["done"] += 1
            for kind, runs in {"scan": [newest] if newest else [], "audit": standing}.items():
                counts = Counter(f["state"] for run in runs for f in scans.with_states(run["findings"], states) if f["state"] != "open")
                aside += counts
                if counts:
                    aside_places.append({**_place(repo, runs[0]), "type": kind, "count": counts.total()})
            if uploads := self.store.coverages(id):
                coverage_rows.append({"repoId": id, "repoName": repo["name"], "percent": uploads[-1]["percent"], "at": uploads[-1]["at"], "target": _config_of(repo)["coverageTarget"]})
            if audit := next(self._tracked_audits(repo), None):
                audits.append(_audit_row(repo, audit, states))
        targets, checks = self.store.web_targets(), self.store.web_checks()
        checked = {check["targetId"] for check in checks if check["status"] == "done"}
        answers["web"]["done"] = sum(target["id"] in checked for target in targets)
        unverified = [target["id"] for target in targets if not target["verification"]["verified"]]

        def numbers(kind: str, rows: list[dict]) -> dict:
            """Null for how many are open when nothing has looked for this kind. The rows have repoId and source."""
            by_repo = [(repo, [row for row in rows if row["repoId"] == repo["id"]]) for repo in repos]
            places = [{**self._found_place(repo, mine), "count": len(mine)} for repo, mine in by_repo if mine]
            is_known = bool(rows or answers[kind]["done"])
            return {"kind": kind, "open": len(rows) if is_known else None, **{key: answers[kind][key] for key in ("done", "failed", "off")}, "repositories": sorted(places, key=lambda p: -p["count"])}

        security = [numbers(kind, [row for row in hot if row["kind"] == kind]) for kind in inventory.HOT_KINDS]
        others = [kind for kind in FINDING_KINDS if kind not in inventory.HOT_KINDS or kind == "ai"]
        quality = {kind: numbers(kind, [f for f in current if f["kind"] == kind and (kind != "ai" or not is_security(f))]) for kind in others}
        packages = [f for f in current if f["kind"] == "sca"]
        steps = {
            "add_repository": [] if repos else [""],
            "scan_repositories": by_state["never"],
            "repeat_scans": [*by_state["failed"], *(id for id in incomplete if id in by_state["done"])],
            "review_critical": [row["id"] for row in hot if row["severity"] in ("malicious", "critical")],
            "review_gates": [place["repoId"] for place in gate_places["failed"]],
            "verify_targets": unverified,
            "check_targets": [target["id"] for target in targets if target["id"] not in checked and target["verification"]["verified"]],
        }
        return {
            "repositories": {"registered": len(repos), "scanned": sum(bool(run) for run in newest_scans.values()), "never": len(by_state["never"]), "failed": len(by_state["failed"]), "running": len(by_state["running"]), "incomplete": len(incomplete)},
            "security": {"open": sum(row["open"] or 0 for row in security) if any(row["open"] is not None for row in security) else None, "byLevel": {level: sum(row["level"] == level for row in hot) for level in inventory.SEVERITY_POINTS}, "bySeverity": {word: sum(row["severity"] == word for row in hot) for word in scans.SHOWN_SEVERITIES}, "kinds": security},
            "licences": quality.pop("licence"),
            "quality": {"open": sum(row["open"] or 0 for row in quality.values()) if any(row["open"] is not None for row in quality.values()) else None, "kinds": list(quality.values())},
            "packages": inventory.package_levels(packages) if packages or answers["sca"]["done"] else None,
            "vulnerable": self._vulnerable_places(repos, packages) if packages or answers["sca"]["done"] else None,
            "gates": {**{status: len(places) for status, places in gate_places.items()}, "failedIn": gate_places["failed"]},
            "coverage": coverage_rows,
            "audits": sorted(audits, key=lambda row: row["runId"], reverse=True),
            "targets": {"registered": len(targets), "verified": len(targets) - len(unverified), "unverified": len(unverified), "checked": answers["web"]["done"], "withFindings": len({row["source"]["targetId"] for row in hot if row["kind"] == "web"})},
            "setAside": {"dismissed": aside["dismissed"], "falsePositives": aside["false_positive"], "places": aside_places},
            "top": hot[:TOP_ITEMS],
            "next": inventory.next_steps(steps),
            "trend": trend,
            "newestScans": [{**_place(repo, run), "trackedBranch": self._tracked(repo), "commit": run and run.get("commit"), "finishedAt": run and run["finishedAt"], **(scans.place_of(run) if run else {})} for repo in repos for run in [newest_scans[repo["id"]]]],
        }

    def file(self, ids: tuple, query: dict, body: dict) -> dict:
        repo = self._find_repo(ids[0])
        name = _text_option("path", query.get("path"))
        # The model can give line 0.
        line = _integer("line", query.get("line", "1"), 0, 999_999_999)
        if "run" not in query:
            return excerpt(self._root_to_read(repo), name, line)
        run = self.store.read_run(repo["id"], query["run"])
        if not run:
            raise HttpError(404, "no such run")
        try:
            root = self._root_of_run(repo, run)
        except HttpError as err:
            # The commit is still in a local repository.
            if err.code != GONE or repo.get("source") == "github" or not run.get("commit"):
                raise
            return committed_excerpt(open_repo(repo), run["commit"], name, line)
        return excerpt(root, name, line)

    def _guidance_lock(self, repo: dict) -> threading.Lock:
        return self._guidance_locks.setdefault(repo["id"], threading.Lock())

    def guidance(self, ids: tuple, query: dict, body: dict) -> dict:
        repo = self._find_repo(ids[0])
        if repo.get("source") == "github" and not has_copy(repo["path"]):
            none = {"text": "", "exists": False}
            return {"rules": none, "learnings": none, "note": "This repository has not been downloaded yet. Its first review or secrets scan downloads it."}
        root = self._root_to_read(repo)
        with self._guidance_lock(repo):
            return get_guidance(root)

    def save_guidance(self, ids: tuple, query: dict, body: dict) -> dict:
        repo = self._find_repo(ids[0])
        if repo.get("source") == "github":
            raise HttpError(409, "the rules and learnings of a GitHub repository are edited in the repository")
        root = open_repo(repo)
        with self._guidance_lock(repo):
            put_guidance(root, body)
            return get_guidance(root)

    def review_metrics(self, ids, query, body):
        repo = self._find_github_repo(ids[0])
        return analytics.review_metrics(self.github.review_sample(repo["fullName"]))

    def activity(self, ids, query, body):
        days = _integer("days", query.get("days", "28"), 1, 365)
        return analytics.activity(self._root_to_read(self._find_repo(ids[0])), days)

    def delivery(self, ids, query, body):
        repo = self._find_repo(ids[0])
        days = _integer("days", query.get("days", "28"), 1, 365)
        with self.store.lock:
            events, imported_at = self.store.deployments(repo["id"]), self.store.imported_at(repo["id"])
        return analytics.delivery(events, days, imported_at)

    def save_delivery(self, ids, query, body):
        _only_fields(body, ["deployments"])
        events = body.get("deployments")
        # Also checks them.
        result = analytics.delivery(events, _integer("days", query.get("days", "28"), 1, 365))
        with self.store.lock:
            repo = self._find_repo(ids[0])
            self.store.deployments(repo["id"], events)
            result["span"]["importedAt"] = self.store.imported_at(repo["id"])
        return result

    def metrics(self, ids: tuple, query: dict, body: dict) -> dict:
        weeks = _integer("weeks", query.get("weeks", "12"), 1, 104)
        root = self._root_to_read(self._find_repo(ids[0]))
        found = metrics(root, weeks)
        return {**found, "firstCommit": _first_commit(root) if found["history"]["complete"] else None}

    def report(self, ids: tuple, query: dict, body: dict) -> Response:
        id = query.get("repo", "all")
        format = _one_of("format", query.get("format", "html"), ["html", "md"])
        repos = self.store.list_repos() if id == "all" else [self._find_repo(id)]
        sections = [{"repo": repo, "findings": findings, "testCode": in_tests} for repo in repos for findings, in_tests in [self._split_findings(repo)]]
        now = iso_date(now_ms())
        headers = _download("report", "all" if id == "all" else repos[0]["name"], format, now[:10])
        type, text = (HTML, html_report(sections, now)) if format == "html" else ("text/markdown; charset=utf-8", markdown_report(sections, now))
        return Response(200, type, well_formed(text).encode(), headers)

    def _finished_scans(self, repo: dict, run_ids: list[str], branch: str | None, seen: set[str | None]) -> Iterable[dict]:
        """Those of one branch, the oldest first. All branches that have any are added to `seen`."""
        tracked = self._tracked(repo)
        for run_id in reversed(run_ids):
            run = _whole(self.store.read_run, repo["id"], run_id)
            # A file that a partial scan left out is not a fixed finding.
            if run and run["status"] == "done" and is_scan(run) and not is_partial(run):
                name = self._branch_of(repo, run, tracked)
                seen.add(name)
                if name == branch:
                    yield run

    # ponytail: reads all stored scans of the repositories on each call. Keep what trends.history() remembers of a scan if that gets slow.
    def fixed_report(self, ids: tuple, query: dict, body: dict) -> dict:
        first, last = _recent_days(query)
        kind = _one_of("kind", query["kind"], list(FINDING_KINDS)) if "kind" in query else None
        severity = _one_of("severity", query["severity"], list(scans.SHOWN_SEVERITIES)) if "severity" in query else None

        asked = _branch_option(query)
        if asked is not None and "repo" not in query:
            raise HttpError(400, "branch needs the repository that it is in")

        repos, is_tracked = [], True
        for repo in self._repos_of(query):
            with self.store.lock:
                run_ids = self.store._run_ids(repo["id"])
            branch, seen = asked or self._tracked(repo), set()
            is_tracked = is_tracked and branch == self._tracked(repo)
            repos.append({"repoId": repo["id"], "repoName": repo["name"], "branch": branch, "seen": seen, "runs": self._finished_scans(repo, run_ids, branch, seen), "stored": len(run_ids), "states": self.store.states(repo["id"])})
        found = trends.over_time(repos, first, last, MAX_RUNS)
        choices = {name: [{"value": value, "count": count} for value, count in Counter(f[name] for f in found["fixed"]).most_common()] for name in ("kind", "severity")}
        rows = [f for f in found["fixed"] if kind in (None, f["kind"]) and severity in (None, f["severity"])]
        sorts = {
            "gone": lambda f: (f["gone"]["at"], f["gone"]["runId"]),
            "title": lambda f: collation_key(f["title"]),
            "file": lambda f: (collation_key(f["file"]), f["line"]),
            "severity": lambda f: scans.SHOWN_SEVERITIES.index(f["severity"]),
            "repository": lambda f: collation_key(f["repoName"]),
        }
        listed = _listed("findings", rows, query, trends.FIXED_ON_PAGE, lambda f: f"{f['title']}\n{f['file']}\n{f['repoName']}", sorts)
        # As the Overview counts them: now, and each place by itself.
        current = Counter("ai" if f["kind"] == "ai" else "scanners" for repo in self._repos_of(query) for f in self._current_findings(repo) if f["kind"] != "pentest")
        return {"from": first, "to": last, "kept": MAX_RUNS, "minimum": trends.MIN_SCANS, "current": {name: current[name] if is_tracked else None for name in ("scanners", "ai")}, **found, "fixed": {**listed, "choices": choices}}

    def quality_report(self, ids: tuple, query: dict, body: dict) -> dict:
        return trends.quality([{"repoId": repo["id"], "repoName": repo["name"], "run": self.store.newest_scan(repo["id"], self._counts(repo)), "states": self.store.states(repo["id"])} for repo in self.store.list_repos()])

    def create_print_view(self, ids: tuple, query: dict, body: dict) -> tuple:
        _only_fields(body, ["report", "id"])
        report = _one_of("report", body.get("report"), ["assessment", "findings"])
        id = _text_option("id", body.get("id"))
        if report == "assessment":
            content = self.assessment_download((id,), {}, {}).content
            for name, (tag, title) in PRINT_PARTS.items():
                # Text from elsewhere has no tags of its own there.
                content = content.replace(tag + title, tag[:-1] + f' id="{name}">'.encode() + title, 1)
        else:
            content = self.report((), {"repo": id}, {}).content
        key = secrets.token_urlsafe(32)
        with self._lock:
            now = time.monotonic()
            current = [item for item in self._prints.items() if item[1][0] > now]
            self._prints = dict([*current, (key, (now + PRINT_SECONDS, content))][-MAX_PRINT_VIEWS:])
        return 201, {"address": PRINT_PATH + key}

    def print_view(self, key: str) -> Response:
        with self._lock:
            ends, content = self._prints.get(key, (0, b""))
        if ends <= time.monotonic():
            raise HttpError(404, "this page to print is gone; open it again from the reports")
        return Response(200, HTML, content, {"Content-Security-Policy": PRINT_POLICY})

    def assessments(self, ids: tuple, query: dict, body: dict) -> dict:
        rows = []
        for item in self.store.assessments():
            report = item["report"]
            meta = report["meta"]
            sources = list(dict.fromkeys(source["name"] for source in meta.get("inputs", [])))
            rows.append({"id": item["id"], "name": meta["name"], "generated": meta["generated"],
                         "scope": meta["scope"], "sources": sources, "summary": report["summary"]})
        return {"assessments": rows}

    def create_assessment(self, ids: tuple, query: dict, body: dict) -> tuple:
        _only_fields(body, ["name", "scope", "discovery", "discoveryId", "repoId", "targetId"])
        name = _text_option("name", body.get("name")).strip()
        scope = _text_option("scope", body.get("scope")).strip()
        if len(name) > 200 or len(scope) > 2000:
            raise HttpError(400, "Use up to 200 characters for the name and 2000 for the scope")
        if body.get("discovery") is not None:
            raise HttpError(400, "Discovery results must come from a discovery run stored by the dashboard, which does not exist yet for results that are sent with the request. Send the id of a finished one as discoveryId.")
        discovery_id, discovery = body.get("discoveryId"), None
        if discovery_id is not None:
            stored = self.store.read_discovery(discovery_id) if isinstance(discovery_id, str) else None
            if not stored or stored["status"] != "done":
                raise HttpError(400, "discoveryId must be the id of a stored discovery that is finished and did not fail")
            discovery = {**stored["result"], "time": stored["finishedAt"]}

        selection = {key: body[key] for key in ("repoId", "targetId") if key in body}
        repos = self.store.list_repos()
        for key, items in (("repoId", repos), ("targetId", self.store.web_targets())):
            if body.get(key) is not None and not any(item["id"] == body[key] for item in items):
                raise HttpError(400, f"Unknown {key}")
        audits, scan_runs = [], []
        for repo in repos:
            if "repoId" in body and body["repoId"] != repo["id"]:
                continue
            states = self.store.states(repo["id"])
            failed = [run for run in _newest(self._tracked_audits(repo)) if run["status"] == "failed"]
            audits += [_as_input(repo, run, states) for run in [*failed, *self._standing_audits(repo)]]
            latest_scan = self.store.newest_scan(repo["id"], self._counts(repo))
            if latest_scan:
                scan_runs.append(_as_input(repo, latest_scan, states))
        by_origin = {}
        for check in self.store.web_checks():
            if "targetId" in body and body["targetId"] != check["targetId"]:
                continue
            if origin := check["target"].get("origin"):
                by_origin.setdefault(origin, []).append(check)
        web_checks = [
            {"time": check.get("finishedAt") or check["startedAt"], "result": check, "failed": check["status"] == "failed"}
            for checks in by_origin.values() for check in _newest(checks)
        ]
        # The other checks only show in the histories of the findings.
        history_checks = [
            {"time": check.get("finishedAt") or check["startedAt"], "result": check}
            for checks in by_origin.values() for check in checks if check["status"] == "done"
        ]
        earlier = [
            {"time": item["report"]["meta"]["generated"], "register": item["report"]["register"]}
            for item in reversed(self.store.assessments())
            if item["report"]["meta"]["name"] == name and item["report"]["meta"]["scope"] == scope
            and item.get("selection") == selection
        ]
        generated = iso_date(now_ms())
        if not (audits or scan_runs or web_checks or discovery):
            raise HttpError(400, "Complete an audit, a scan or a web check first")
        states = [{"repositoryId": repo["id"], "repository": repo["name"], "states": self.store.states(repo["id"])} for repo in repos]
        # A stored discovery is always one that the dashboard ran itself.
        report = build_assessment(name, scope, audits, web_checks, discovery, earlier, scans=scan_runs, states=states, own_discovery=discovery is not None, history_checks=history_checks, generated=generated)
        item = {"id": new_run_id(), "report": report, "selection": selection, "discoveryId": discovery_id}
        patiently(lambda: self.store.save_assessment(item))
        return 201, {"id": item["id"], "name": report["meta"]["name"], "generated": generated, "summary": report["summary"]}

    def assessment_download(self, ids: tuple, query: dict, body: dict) -> Response:
        item = self.store.read_assessment(ids[0])
        if item is None:
            raise HttpError(404, "no such assessment")
        report = item["report"]
        extension = _one_of("format", query.get("format", "html"), ["html", "json", "xlsx"])
        if extension == "xlsx":
            return _excel(report, "assessment", report["meta"]["name"])
        if extension == "html":
            content_type, text = HTML, render_html(report)
        else:
            content_type, text = JSON, to_json(report)
        headers = _download("assessment", report["meta"]["name"], extension, report["meta"]["generated"][:10])
        return Response(200, content_type, well_formed(text).encode(), headers)

    # GitHub

    def github_status(self, ids: tuple, query: dict, body: dict) -> dict:
        return self.github.status()

    def github_redirect(self, ids: tuple, query: dict, body: dict) -> dict:
        return self.github.start_redirect(_access(body), self.callback)

    def github_device(self, ids: tuple, query: dict, body: dict) -> dict:
        return self.github.start_device(_access(body))

    def github_gh(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, [])
        return self.github.sign_in_with_gh()

    def github_env(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, [])
        return self.github.sign_in_with_env()

    def github_sign_out(self, ids: tuple, query: dict, body: dict) -> dict:
        _only_fields(body, [])
        self.github.sign_out()
        return self.github.status()

    def github_repos(self, ids: tuple, query: dict, body: dict) -> dict:
        return self.github.repos(_one_of("refresh", query.get("refresh", "false"), ["true", "false"]) == "true")

    def open_github_repo(self, ids: tuple, query: dict, body: dict) -> tuple:
        _only_fields(body, ["fullName"])
        full_name = body.get("fullName")
        if not is_full_name(full_name):
            raise HttpError(400, 'fullName must be owner/name, with letters, digits, "-", "_" and "." only')

        def registered(id: str, for_change: bool = False) -> dict | None:
            return next((repo for repo in self.store.list_repos(for_change) if repo["id"] == id), None)

        repo = None
        # A damaged registry has none. It is put aside when this one is saved.
        with contextlib.suppress(DamagedFile):
            repo = registered(repo_id(f"github:{full_name.lower()}"))
        if repo:
            return 200, {"repo": self._show(repo)}
        info = self.github.repo(full_name)
        id = repo_id(f"github:{info['fullName'].lower()}")
        last_scan = self._last_scan_at(id)
        with self.store.lock:
            # Another request can have been faster.
            repo = registered(id, for_change=True)
            if repo:
                return 200, {"repo": self._show(repo)}
            names = {"name": info["fullName"], "fullName": info["fullName"]}
            repo = {"id": id, "source": "github", "path": os.path.join(self.directory, "clones", id), **names, **_github_fields(info), "lastScanAt": last_scan, "addedAt": iso_date(now_ms())}
            self.store.save_repos([*self.store.list_repos(), repo])
        return 201, {"repo": self._show(repo)}


def _access(body: dict) -> str:
    _only_fields(body, ["access"])
    return _one_of("access", body.get("access"), ["public", "private"])


# (method, path, endpoint)
ROUTES = [
    ("GET", "/api/state", Dashboard.state),
    ("GET", "/api/profile", Dashboard.profile),
    ("PUT", "/api/profile", Dashboard.save_profile),
    ("POST", "/api/profile/key", Dashboard.give_key),
    ("DELETE", "/api/profile/key", Dashboard.forget_key),
    ("POST", "/api/profile/models", Dashboard.models),
    ("POST", "/api/profile/test", Dashboard.test_profile),
    ("GET", "/api/advisories", Dashboard.advisory_status),
    ("GET", "/api/advisories/update", Dashboard.advisory_update),
    ("POST", "/api/advisories/update", Dashboard.update_advisories),
    ("GET", "/api/repos", Dashboard.repos),
    ("POST", "/api/repos", Dashboard.add_repo),
    ("POST", "/api/repos/sync", Dashboard.sync),
    ("DELETE", "/api/repos/([0-9a-f]+)", Dashboard.remove_repo),
    ("PUT", "/api/repos/([0-9a-f]+)", Dashboard.track_branch),
    ("GET", "/api/repos/([0-9a-f]+)/branches", Dashboard.branches),
    ("GET", "/api/repos/([0-9a-f]+)/scan-plan", Dashboard.scan_plan),
    ("POST", "/api/repos/([0-9a-f]+)/runs", Dashboard.start_run),
    ("GET", "/api/repos/([0-9a-f]+)/config", Dashboard.config),
    ("PUT", "/api/repos/([0-9a-f]+)/config", Dashboard.save_config),
    ("GET", "/api/repos/([0-9a-f]+)/full-preview", Dashboard.full_preview),
    ("GET", "/api/repos/([0-9a-f]+)/scans", Dashboard.scans),
    ("GET", "/api/repos/([0-9a-f]+)/scans/([0-9TZa-f-]+)/report", Dashboard.scan_report),
    ("GET", "/api/repos/([0-9a-f]+)/scans/([0-9TZa-f-]+)/findings", Dashboard.scan_findings),
    ("GET", "/api/repos/([0-9a-f]+)/scans/([0-9TZa-f-]+)/triage/preview", Dashboard.triage_preview),
    ("POST", "/api/repos/([0-9a-f]+)/scans/([0-9TZa-f-]+)/triage", Dashboard.start_triage),
    ("GET", "/api/repos/([0-9a-f]+)/scans/([0-9TZa-f-]+)/triage/([0-9TZa-f-]+)", Dashboard.triage_job),
    ("GET", "/api/repos/([0-9a-f]+)/scans/([0-9TZa-f-]+)/packages", Dashboard.scan_packages),
    ("GET", "/api/repos/([0-9a-f]+)/scans/([0-9TZa-f-]+)/licences", Dashboard.scan_licences),
    ("GET", "/api/repos/([0-9a-f]+)/scans/([0-9TZa-f-]+)/graph", Dashboard.scan_graph),
    ("GET", "/api/repos/([0-9a-f]+)/scans/([0-9TZa-f-]+)/export", Dashboard.scan_export),
    ("POST", "/api/repos/([0-9a-f]+)/coverage", Dashboard.add_coverage),
    ("GET", "/api/repos/([0-9a-f]+)/coverage", Dashboard.coverage),
    ("GET", "/api/repos/([0-9a-f]+)/coverage/uploads", Dashboard.coverage_uploads),
    ("GET", "/api/repos/([0-9a-f]+)/coverage/uploads/([0-9TZa-f-]+)/files", Dashboard.coverage_files),
    ("DELETE", "/api/repos/([0-9a-f]+)/coverage/uploads/([0-9TZa-f-]+)", Dashboard.remove_coverage),
    ("GET", "/api/repos/([0-9a-f]+)/gates", Dashboard.gates),
    ("PUT", "/api/repos/([0-9a-f]+)/gates", Dashboard.save_gates),
    ("POST", "/api/repos/([0-9a-f]+)/gates/evaluate", Dashboard.evaluate_gates),
    ("GET", "/api/gates/results", Dashboard.gate_results),
    ("GET", "/api/sbom/summary", Dashboard.sbom_summary),
    ("GET", "/api/sbom/components", Dashboard.sbom_components),
    ("GET", "/api/sbom/components/([^/]+)/(.+)", Dashboard.sbom_component),
    ("GET", "/api/sbom/repos", Dashboard.sbom_repos),
    ("GET", "/api/sbom/repos/([0-9a-f]+)", Dashboard.sbom_repo),
    ("GET", "/api/sbom/search", Dashboard.sbom_search),
    ("GET", "/api/sbom/malware", Dashboard.sbom_malware),
    ("GET", "/api/sbom/advisories", Dashboard.sbom_advisories),
    ("GET", "/api/sbom/export", Dashboard.sbom_export),
    ("GET", "/api/cbom/summary", Dashboard.cbom_summary),
    ("GET", "/api/cbom/assets", Dashboard.cbom_assets),
    ("GET", "/api/cbom/assets/(.+)", Dashboard.cbom_asset),
    ("GET", "/api/cbom/repos", Dashboard.cbom_repos),
    ("GET", "/api/cbom/export", Dashboard.cbom_export),
    ("GET", "/api/cloud/summary", Dashboard.cloud_summary),
    ("GET", "/api/cloud/findings", Dashboard.cloud_findings),
    ("GET", "/api/cloud/repos", Dashboard.cloud_repos),
    ("GET", "/api/repos/([0-9a-f]+)/audits/preview", Dashboard.audit_preview),
    ("POST", "/api/repos/([0-9a-f]+)/audits", Dashboard.start_audit),
    ("GET", "/api/repos/([0-9a-f]+)/audits/([0-9TZa-f-]+)", Dashboard.audit),
    ("GET", "/api/audits", Dashboard.audits),
    ("GET", "/api/web-targets", Dashboard.web_targets),
    ("POST", "/api/web-targets", Dashboard.add_web_target),
    ("GET", "/api/web-targets/([0-9TZa-f-]+)", Dashboard.web_target),
    ("PUT", "/api/web-targets/([0-9TZa-f-]+)", Dashboard.save_web_target),
    ("DELETE", "/api/web-targets/([0-9TZa-f-]+)", Dashboard.remove_web_target),
    ("POST", "/api/web-targets/([0-9TZa-f-]+)/verify", Dashboard.verify_web_target),
    ("POST", "/api/web-targets/([0-9TZa-f-]+)/checks", Dashboard.start_web_check),
    ("GET", "/api/web-targets/([0-9TZa-f-]+)/checks", Dashboard.web_checks),
    ("GET", "/api/web-checks/([0-9TZa-f-]+)", Dashboard.web_check),
    ("GET", "/api/web-checks/([0-9TZa-f-]+)/report", Dashboard.web_history_report),
    ("DELETE", "/api/web-checks/([0-9TZa-f-]+)", Dashboard.remove_web_check),
    ("GET", "/api/discoveries", Dashboard.discoveries),
    ("POST", "/api/discoveries", Dashboard.start_discovery),
    ("GET", "/api/discoveries/domains", Dashboard.discovery_domains),
    ("GET", "/api/discoveries/([0-9TZa-f-]+)", Dashboard.discovery),
    ("DELETE", "/api/discoveries/([0-9TZa-f-]+)", Dashboard.remove_discovery),
    ("GET", "/api/repos/([0-9a-f]+)/pulls", Dashboard.pulls),
    ("GET", "/api/repos/([0-9a-f]+)/pulls/([^/]+)/timeline", Dashboard.timeline),
    ("GET", "/api/pulls", Dashboard.pull_board),
    ("POST", "/api/scan", Dashboard.scan),
    ("GET", "/api/runs", Dashboard.runs),
    ("GET", "/api/runs/([0-9a-f]+)/([0-9TZa-f-]+)", Dashboard.run),
    ("GET", "/api/findings", Dashboard.findings),
    ("GET", "/api/hotlist", Dashboard.hotlist),
    ("PUT", "/api/repos/([0-9a-f]+)/findings/state", Dashboard.set_states),
    ("GET", "/api/overview", Dashboard.overview),
    ("GET", "/api/repos/([0-9a-f]+)/file", Dashboard.file),
    ("GET", "/api/repos/([0-9a-f]+)/guidance", Dashboard.guidance),
    ("PUT", "/api/repos/([0-9a-f]+)/guidance", Dashboard.save_guidance),
    ("GET", "/api/repos/([0-9a-f]+)/metrics", Dashboard.metrics),
    ("GET", "/api/repos/([0-9a-f]+)/activity", Dashboard.activity),
    ("GET", "/api/repos/([0-9a-f]+)/review-metrics", Dashboard.review_metrics),
    ("GET", "/api/repos/([0-9a-f]+)/delivery", Dashboard.delivery),
    ("PUT", "/api/repos/([0-9a-f]+)/delivery", Dashboard.save_delivery),
    ("GET", "/api/report", Dashboard.report),
    ("GET", "/api/reports/fixed", Dashboard.fixed_report),
    ("GET", "/api/reports/quality", Dashboard.quality_report),
    ("POST", "/api/print-views", Dashboard.create_print_view),
    ("GET", "/api/assessments", Dashboard.assessments),
    ("POST", "/api/assessments", Dashboard.create_assessment),
    ("GET", "/api/assessments/([0-9TZa-f-]+)", Dashboard.assessment_download),
    ("GET", "/api/github", Dashboard.github_status),
    ("POST", "/api/github/redirect", Dashboard.github_redirect),
    ("POST", "/api/github/device", Dashboard.github_device),
    ("POST", "/api/github/gh", Dashboard.github_gh),
    ("POST", "/api/github/env", Dashboard.github_env),
    ("DELETE", "/api/github", Dashboard.github_sign_out),
    ("POST", "/api/github/repos/open", Dashboard.open_github_repo),
    ("GET", "/api/github/repos", Dashboard.github_repos),
]


class _RequestStream(io.RawIOBase):
    """Reads a socket for at most `seconds` in total. A timeout of the socket itself starts again with each byte."""

    def __init__(self, connection: socket.socket, seconds: float):
        self._connection = connection
        self._deadline = time.monotonic() + seconds

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        self._connection.settimeout(left)
        return self._connection.recv_into(buffer)


def _parse_query(text: str) -> dict:
    """The first value of each name."""
    query = {}
    for name, value in parse_qsl(text, keep_blank_values=True):
        query.setdefault(name, value)
    return query


# What the library notes about the missing body of a multipart type, for which it takes every request.
BODY_DEFECTS = (errors.NoBoundaryInMultipartDefect, errors.StartBoundaryNotFoundDefect, errors.CloseBoundaryNotFoundDefect, errors.MultipartInvariantViolationDefect, errors.InvalidMultipartContentTransferEncodingDefect)


class _Handler(BaseHTTPRequestHandler):
    """Answers one request for each connection: the default protocol, HTTP/1.0, has no other."""

    server: "DashboardServer"
    # Without it Windows can hold the body of an answer back for a moment.
    disable_nagle_algorithm = True

    def setup(self) -> None:
        super().setup()
        self.rfile.close()
        self.rfile = io.BufferedReader(_RequestStream(self.connection, REQUEST_SECONDS))

    def log_message(self, format: str, *args: Any) -> None:
        """Nothing is logged for a request."""

    def parse_request(self) -> bool:
        try:
            return super().parse_request()
        except OSError:
            # Closed, or too slow.
            raise
        except Exception:
            # The library reads headers with its e-mail parser, which also decodes a parameter of a multipart type and can fail at that.
            self.send_error(400)
            return False

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """What the base class calls for a request it refuses itself. Its own page and `message` quote the request."""
        if code == HTTPStatus.NOT_IMPLEMENTED:
            # A method without a do_ function, such as HEAD or OPTIONS. The request was read, and the checks before the method come first.
            self._answer()
        else:
            self._send(_json(code, {"error": HTTPStatus(code).phrase}))

    def _send(self, response: Response) -> None:
        # What reading the request left of its time does not count here.
        self.connection.settimeout(REQUEST_SECONDS)
        # For HTTP/0.9, also its guess for a malformed request, the base class leaves out the status line and the headers.
        self.request_version = self.protocol_version
        # Not send_response(), which adds a header with the versions of the server and of Python.
        self.send_response_only(response.status)
        headers = {
            **({"Content-Type": response.type} if response.type else {}),
            "Content-Length": str(len(response.content)),
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cache-Control": "no-store",
            **({"Content-Security-Policy": CONTENT_SECURITY_POLICY} if response.type == HTML else {}),
            **response.headers,
        }
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(response.content)

    def _header(self, name: str) -> str:
        return (self.headers.get(name) or "").strip(" \t")

    def _static(self, pathname: str) -> Response:
        if pathname not in STATIC:
            raise HttpError(404, "not found")
        if self.command != "GET":
            raise HttpError(405, "method not allowed")
        name, type = STATIC[pathname]
        try:
            content = Path(__file__).with_name("public").joinpath(name).read_bytes()
        except OSError:
            raise HttpError(404, "not found") from None
        return Response(200, type, content)

    def _return_from_github(self, search: str) -> Response:
        """A navigation has no token: the state in the query stands in for it. Nothing of the query is sent back."""
        if self.command != "GET":
            raise HttpError(405, "method not allowed")
        error = self.server.dashboard.github.finish_redirect(_parse_query(search))
        return Response(302, None, b"", {"Location": f"/#/signin?error={error}" if error else "/#/repos"})

    def _read_body(self, limit: int) -> dict:
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get_all("Transfer-Encoding") or not lengths:
            raise HttpError(411, "the request needs a Content-Length, and cannot be chunked")
        length = lengths[0].strip(" \t")
        if len(lengths) > 1 or not re.fullmatch("[0-9]+", length):
            raise HttpError(400, "the Content-Length is not a number")
        if len(length) > 20 or int(length) > limit:
            raise HttpError(413, f"the request body is over {limit // 1024 // 1024} MB")
        try:
            content = self.rfile.read(int(length))
        except TimeoutError:
            raise HttpError(408, "the request took too long to arrive") from None
        if len(content) < int(length):
            raise HttpError(400, "the request body is incomplete")
        body = {}
        if content:
            try:
                body = parse_json(content.decode("utf-8", "replace"))
            except ValueError:
                # Answered below.
                body = None
        if not isinstance(body, dict):
            raise HttpError(400, "the request body must be a JSON object")
        return body

    def _respond(self) -> Response:
        # A line that is no header ends them for the parser, so what follows it would go unseen.
        if any(not isinstance(defect, BODY_DEFECTS) for defect in self.headers.defects):
            raise HttpError(400, "malformed request headers")
        # DNS rebinding: a hostile page can point its own name at 127.0.0.1, but the browser still sends that name.
        host = self._header("Host")
        if host not in self.server.hosts:
            raise HttpError(403, "wrong Host header")
        # Not self.path, in which the base class shortens slashes at the start.
        pathname, _, search = self.requestline.split()[1].partition("?")
        if pathname == CALLBACK:
            return self._return_from_github(search)
        if pathname.startswith(PRINT_PATH) and self.command == "GET":
            return self.server.dashboard.print_view(pathname.removeprefix(PRINT_PATH))
        if not pathname.startswith("/api/"):
            return self._static(pathname)
        if "Origin" in self.headers and self._header("Origin") != f"http://{host}":
            raise HttpError(403, "wrong Origin header")
        if not any([same_text(self._header(name), self.server.token) for name in ("X-OpenAunt-Token", legacy.TOKEN_HEADER)]):
            raise HttpError(401, "missing or wrong token; open the URL that openaunt ui printed")

        matching = [(method, match, endpoint) for method, pattern, endpoint in ROUTES if (match := re.fullmatch(pattern, pathname))]
        if not matching:
            raise HttpError(404, "not found")
        found = [(match, endpoint) for method, match, endpoint in matching if method == self.command]
        if not found:
            raise HttpError(405, "method not allowed")
        [(match, endpoint)] = found
        body = {}
        if self.command != "GET":
            if not re.match(r"application/json[ \t]*(;|\Z)", self._header("Content-Type"), re.I):
                raise HttpError(415, "Content-Type must be application/json")
            body = self._read_body(MAX_REPORT_BODY if endpoint is Dashboard.add_coverage else MAX_BODY)
        result = endpoint(self.server.dashboard, match.groups(), _parse_query(search), body)
        if isinstance(result, Response):
            return result
        return _json(*result) if isinstance(result, tuple) else _json(200, result)

    def _answer(self) -> None:
        try:
            response = self._respond()
        except HttpError as err:
            response = _json(err.status, {"error": str(err), **({"code": err.code} if err.code else {})})
        except DamagedFile as err:
            response = _json(409, {"error": str(err), "code": "damaged_file", "file": err.name})
        except GitError as err:
            # Not a fault here: it refuses, for instance, a repository whose .gitmodules names a command. Its message can hold paths.
            _log(err)
            response = _json(409, {"error": "git cannot read this repository, for example because of its .gitmodules file or damage; the terminal has the details"})
        except Exception as err:
            _log(err)
            response = _json(500, {"error": "this failed; the terminal has the details"})
        self._send(response)

    do_GET = do_POST = do_PUT = do_DELETE = _answer


class DashboardServer(ThreadingHTTPServer):
    """The dashboard on 127.0.0.1, listening. Call serve_forever() to answer. `url` carries the token."""

    daemon_threads = True
    # On Windows this would let another process listen on the same port. Elsewhere it only allows a quick restart.
    allow_reuse_address = os.name != "nt"
    allow_reuse_port = False
    # A page sends several requests at once, each on its own connection.
    request_queue_size = 128

    def __init__(self, port: int, dashboard: Dashboard):
        self.dashboard = dashboard
        self._connections = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(("127.0.0.1", port), _Handler)
        self.port = self.server_address[1]
        self.hosts = [f"127.0.0.1:{self.port}", f"localhost:{self.port}"]
        self.token = secrets.token_hex(32)
        self.url = f"http://127.0.0.1:{self.port}/#token={self.token}"
        dashboard.callback = f"http://127.0.0.1:{self.port}{CALLBACK}"

    def server_bind(self) -> None:
        # Not that of HTTPServer, which looks the name of the address up.
        TCPServer.server_bind(self)

    def server_close(self) -> None:
        self.dashboard.github.sign_out()
        super().server_close()

    def process_request(self, request: socket.socket, client_address: Any) -> None:
        # Each connection has a thread of its own.
        if not self._connections.acquire(blocking=False):
            return self.close_request(request)
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connections.release()
            raise

    def process_request_thread(self, request: socket.socket, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connections.release()

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A browser that left a page closes connections, which is no error here. The base class prints a traceback."""
        err = sys.exc_info()[1]
        if not isinstance(err, OSError):
            _log(err)

    def shutdown_request(self, request: socket.socket) -> None:
        # Closing with unread input resets the connection, and the client could lose the answer. So take what still comes, for a moment.
        with contextlib.suppress(OSError):
            request.shutdown(socket.SHUT_WR)
            rest = _RequestStream(request, DRAIN_SECONDS)
            buffer = bytearray(1 << 16)
            while rest.readinto(buffer):
                pass
        self.close_request(request)


def start_server(port: int, make_stage: Callable[..., Stage] = anthropic_stage, github: Github | None = None, osv: Transport | None = None, audit_stage: AuditStage | None = None, web: dast.Transport | None = None, txt: ownership.Txt | None = None, triage_transport: Any = None) -> DashboardServer:
    """Listen on 127.0.0.1. `port` 0 picks a free one. In tests `github` is one that does not reach GitHub; for the others see Dashboard."""
    github = github or Github()
    directory = data_dir_in_use()
    if not os.path.isdir(Path(directory).anchor):
        raise RuntimeError(f"the data directory {directory} is on a drive that does not exist; set OPENAUNT_HOME to another place")
    dashboard = Dashboard(directory, github, make_stage, osv, audit_stage, web, txt, triage_transport)
    try:
        server = DashboardServer(port, dashboard)
    except OSError as err:
        if err.errno == errno.EADDRINUSE:
            raise RuntimeError(f"port {port} is already in use; choose another with --port, or --port 0 for any free one") from None
        raise
    # After listening: if another server holds the port, its active run must stay as it is, and what it still writes must not be missing in a copy.
    try:
        directory = settle_data_dir()
        if directory != dashboard.directory:
            dashboard.use(directory)
        for problem in dashboard.store.fail_interrupted():
            _log(problem)
        try:
            remove_exports(directory)
        except (OSError, HttpError) as err:
            _log(err)
    except BaseException:
        server.server_close()
        raise
    return server


USAGE = f"""Usage: python -m openaunt.ui [--port <n>]

Start the local dashboard (default port {DEFAULT_PORT}, 0 picks a free one)."""


def _parse_port(args: list[str]) -> int | None:
    """The port, or None for --help. With the rules and messages of Node's util.parseArgs."""
    port, show_help = str(DEFAULT_PORT), False
    rest = list(args)
    while rest:
        arg = rest.pop(0)
        name, equals, value = arg.partition("=")
        if arg == "--" and not rest:
            break
        if arg == "--" or arg == "-" or not arg.startswith("-"):
            raise ValueError(f"Unexpected argument '{rest[0] if arg == '--' else arg}'. This command does not take positional arguments")
        if name == "--help":
            if equals:
                raise ValueError("Option '--help' does not take an argument")
            show_help = True
        elif name == "--port":
            if not equals:
                if not rest:
                    raise ValueError("Option '--port <value>' argument missing")
                value = rest.pop(0)
                if len(value) > 1 and value.startswith("-"):
                    raise ValueError("Option '--port' argument is ambiguous.")
            port = value
        else:
            raise ValueError(f"Unknown option '{name if arg.startswith('--') else arg[:2]}'")
    if show_help:
        return None
    # Browsers leave port 80 out of the Host header, which the server checks, so no privileged ports.
    if not re.fullmatch("0*[0-9]{1,5}", port) or int(port) > 65535 or 0 < int(port) < 1024:
        raise ValueError("--port must be 0 or a number from 1024 to 65535")
    return int(port)


def main(args: list[str]) -> int:
    """Serve the dashboard until interrupted. Returns the exit code."""
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", newline="\n", line_buffering=True)
    try:
        port = _parse_port(args)
        if port is None:
            print(USAGE)
            return 0
        server = start_server(port)
    except Exception as err:
        _log(err)
        return 2
    print(f"OpenAunt dashboard: {server.url}\nThis link gives access to your registered repositories, so do not share it. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
    # Not while a file is being written.
    with server.dashboard.store.lock:
        stop_programs()
        # At once: Python would wait for the batches of a review that still run.
        os._exit(0)
