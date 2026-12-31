import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import datetime, timedelta
from typing import Any

from ..gitdiff import long_path, read_text
from ..legacy import DATA_DIRECTORY, variable
from ..llm import FORMATS, connect
from ..review import to_json, well_formed
from ..scanners.run import identified

MAX_RUNS = 50
REPO_ID = re.compile("[0-9a-f]+")
RUN_ID = re.compile("[0-9]{8}T[0-9]{9}Z-[0-9a-f]{8}")
# What a scan found that is no finding, each a list in a file beside that of the run: the components of the SBOM, and the cryptography.
PARTS = ("components", "assets")
# Of one repository.
MAX_UPLOADS = 200
# Of all sites together.
MAX_WEB_CHECKS = 200
# Of all domains together.
MAX_DISCOVERIES = 20
MAX_ASSESSMENTS = 100
# Of one scan, which can be evaluated again.
MAX_RESULTS = 20
SAVE_ATTEMPTS = 5
SAVE_DELAY = 0.2
EPOCH = datetime(1970, 1, 1)


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def iso_date(ms: int) -> str:
    """The date in ISO 8601 in UTC, as JavaScript's toISOString() writes it. Raises OverflowError outside the years 1 to 9999."""
    return (EPOCH + timedelta(milliseconds=ms)).isoformat(timespec="milliseconds") + "Z"


def data_dir(env: Mapping[str, str] = os.environ) -> str:
    """The per-user directory for the registry and the runs."""
    home = os.path.expanduser("~")
    if chosen := variable("OPENAUNT_HOME", env):
        return os.path.abspath(chosen)
    if sys.platform == "win32":
        return os.path.join(env.get("APPDATA") or os.path.join(home, "AppData", "Roaming"), "openaunt")
    return os.path.join(env.get("XDG_CONFIG_HOME") or os.path.join(home, ".config"), "openaunt")


def data_dir_in_use(env: Mapping[str, str] = os.environ) -> str:
    """The one in use: that with the old name as long as there is no new one, which the start of the dashboard makes. See move.py."""
    new = data_dir(env)
    old = os.path.join(os.path.dirname(new), DATA_DIRECTORY)
    return old if not variable("OPENAUNT_HOME", env) and not os.path.lexists(new) and os.path.isdir(old) else new


def write_atomic(file: str, text: str, mode: int = 0o666) -> None:
    """Write a temporary file next to `file`, then rename it into place, so a crash cannot leave half a file."""
    temp = f"{file}.{secrets.token_hex(4)}.tmp"
    try:
        with open(temp, "xb", opener=lambda name, flags: os.open(name, flags, mode)) as f:
            f.write(well_formed(text).encode())
        os.replace(temp, file)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.remove(temp)
        raise


def patiently(write: Callable[[], None]) -> None:
    """Call `write`, and again for a moment while it fails.

    On Windows a file cannot be replaced while a program such as a virus scanner, or another thread here, holds it open.
    """
    for _ in range(SAVE_ATTEMPTS - 1):
        try:
            return write()
        except OSError:
            time.sleep(SAVE_DELAY)
    return write()


def make_private(directory: str) -> None:
    """Create `directory` and those above it for the owner only. os.makedirs gives the mode to the last one only."""
    if os.path.isdir(directory):
        return
    above = os.path.dirname(directory)
    # A drive is its own parent. When it is gone, mkdir below says so.
    if above != directory:
        make_private(above)
    with contextlib.suppress(FileExistsError):
        # On Windows some Python versions turn 0o700 into access rules that can lock the user out after a start as administrator.
        os.mkdir(directory, 0o777 if os.name == "nt" else 0o700)


def _no_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")


def parse_json(text: str) -> Any:
    """The value of a JSON text. Raises ValueError for anything else, also for what only Python accepts or cannot nest."""
    try:
        return json.loads(text, parse_constant=_no_constant)
    except RecursionError:
        raise ValueError("nested too deeply") from None


class DamagedFile(OSError):
    """A data file that cannot be used. `name` is that in the data directory. Nothing on disk was changed."""

    def __init__(self, name: str):
        super().__init__(f"this data file is damaged: {name}")
        self.name = name


def _whole(read: Callable[..., Any], *args: Any) -> Any:
    """What `read` gives for one of many files, None when it is damaged: a list goes on without it."""
    try:
        return read(*args)
    except DamagedFile:
        return None


def _entries(directory: str) -> list[os.DirEntry]:
    try:
        with os.scandir(directory) as entries:
            return list(entries)
    except FileNotFoundError:
        return []


def _is_entry(value: Any) -> bool:
    return isinstance(value, dict) and all(isinstance(value.get(key), str) for key in ("id", "path", "name")) and bool(REPO_ID.fullmatch(value["id"]))


def _is_state(value: Any) -> bool:
    return isinstance(value, dict) and value.get("state") in ("dismissed", "false_positive")


def _is_upload(value: Any) -> bool:
    numbers = isinstance(value, dict) and all(isinstance(value.get(key), (int, float)) for key in ("percent", "lines", "covered", "files"))
    return numbers and all(isinstance(value.get(key), str) for key in ("id", "at", "commit"))


def _is_result(value: Any) -> bool:
    return isinstance(value, dict) and value.get("status") in ("passed", "failed", "not_judged") and isinstance(value.get("at"), str) and isinstance(value.get("gates"), list)


def _is_web_check(value: Any) -> bool:
    texts = isinstance(value, dict) and all(isinstance(value.get(key), str) for key in ("id", "targetId", "startedAt", "status"))
    return texts and all(isinstance(value.get(key), dict) for key in ("target", "counts")) and isinstance(value.get("errors"), list)


def _is_discovery(value: Any) -> bool:
    texts = isinstance(value, dict) and all(isinstance(value.get(key), str) for key in ("id", "domain", "startedAt", "status"))
    lists = texts and all(isinstance(value.get(key), list) for key in ("progress", "errors")) and {"finishedAt", "targetId"} <= value.keys()
    return lists and (value["status"] != "done" or all(isinstance(value.get(key), dict) for key in ("result", "summary", "checks")))


def _is_assessment(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and isinstance(value.get("id"), str)
        and isinstance(value.get("report"), dict)
        and isinstance(value["report"].get("meta"), dict)
        and isinstance(value["report"].get("register"), list)
        and isinstance(value["report"].get("summary"), dict)
    )


def _is_web_target(value: Any) -> bool:
    texts = isinstance(value, dict) and all(isinstance(value.get(key), str) for key in ("id", "origin", "scheme", "host", "token", "environment", "createdAt"))
    known = texts and isinstance(value.get("port"), int) and {"repoId", "label"} <= value.keys() and isinstance(value.get("verification"), dict)
    # One that is verified says when.
    return known and value["verification"].get("verified") in (True, False) and (not value["verification"]["verified"] or isinstance(value["verification"].get("at"), str))


def _is_profile(value: Any) -> bool:
    """Whether it could have been saved here: its address decides where code and a key go."""
    if not isinstance(value, dict) or not {"provider", "model", "effort", "baseUrl", "keyVariable", "test"} <= value.keys():
        return False
    test = value["test"]
    tested = test is None or (isinstance(test, dict) and test.get("format") in FORMATS and {"tools", "schema"} <= test.keys())
    try:
        connect(value["provider"], value["model"], value["effort"], value["baseUrl"], value["keyVariable"], env={})
    except ValueError:
        return False
    return tested


def is_scan(run: dict) -> bool:
    """Whether this is a run of every scanner. The full reviews of earlier versions have no kinds."""
    return bool(run.get("kinds"))


def is_partial(run: dict) -> bool:
    """Whether a full scan read only the files that its scope selects. What it does not have says nothing about the repository."""
    return bool(run["options"].get("scope"))


def repo_id(root: str) -> str:
    return hashlib.sha256(well_formed(root).encode()).hexdigest()[:16]


def new_run_id() -> str:
    """Sorts by start time, because the time comes first."""
    return f"{re.sub('[-:.]', '', iso_date(now_ms()))}-{secrets.token_hex(4)}"


class Store:
    """The registry, the runs, the states of findings, the coverage and the checks of web sites under `directory`:

    repos.json                    the registry
    profile.json                  {provider, model, effort, baseUrl, keyVariable, test}: the choice of the AI model, without any key
    runs/<repo>/<run>.json        a run with its findings, or an audit with its findings and its map of the entry points
    runs/<repo>/<run>.<part>.json for each of PARTS of a scan
    runs/<repo>/<run>.gates.json  what the quality gates said about a scan, each time that they were evaluated, oldest first
    coverage/<repo>/<upload>.json {upload, files}: an upload and its files
    coverage/<repo>/index.json    the uploads without their files
    coverage/<repo>/deployments.json  the production deployments that the user imported last
    web-targets/<target>.json     a web site, with the token and the result of the verification of its ownership
    web-checks/<check>.json       a check of a target
    discoveries/<discovery>.json  a discovery of the hosts of a domain, with its result
    states/<repo>.json            {<key of a finding>: {state, reason, note, at, title of one of an audit}}, for those that are not open

    ponytail: every call reads the disk, with no cache and no lock between processes. Two servers
    on one data directory can lose each other's changes. Add a lock file if people run several.
    The coverage command is another process too, but it only adds an upload, which cannot get lost: see coverages().
    """

    def __init__(self, directory: str):
        self._directory = long_path(directory)
        self._repos_file = os.path.join(self._directory, "repos.json")
        # Finished runs whose file could not be written, by repository and id. They are served from here until the server stops.
        self._unsaved = {}
        # The same for checks of web sites, by id.
        self._unsaved_checks = {}
        self._unsaved_discoveries = {}
        # The kind of each run that was read, which never changes. It saves reading all runs of a repository to find its audits.
        self._kinds = {}
        # Held for each read and write of a file here, and for the four above: on Windows a file cannot be replaced while
        # another thread reads it. Whoever reads the registry to change it holds it for both.
        self.lock = threading.RLock()

    def _run_dir(self, repo: str) -> str:
        return os.path.join(self._directory, "runs", repo)

    def _run_file(self, repo: str, id: str) -> str:
        return os.path.join(self._run_dir(repo), f"{id}.json")

    def _part_file(self, repo: str, id: str, part: str) -> str:
        return os.path.join(self._run_dir(repo), f"{id}.{part}.json")

    def _states_file(self, repo: str) -> str:
        return os.path.join(self._directory, "states", f"{repo}.json")

    def _gates_file(self, repo: str, id: str) -> str:
        return os.path.join(self._run_dir(repo), f"{id}.gates.json")

    def _coverage_file(self, repo: str, name: str) -> str:
        return os.path.join(self._directory, "coverage", repo, f"{name}.json")

    def _save(self, file: str, value: Any, indent: int | None = 2) -> None:
        # Findings describe private code, so on shared machines only the owner may read them.
        make_private(os.path.dirname(file))
        write_atomic(file, to_json(value, indent), 0o600)

    def _read(self, file: str, is_valid: Callable[[Any], bool], for_change: bool = False) -> Any:
        """The parsed file, or None when it is missing. A damaged one raises DamagedFile, or is renamed aside `for_change`: when it is written next."""
        try:
            text = read_text(file)
        except FileNotFoundError:
            # Any other error must not pass for an empty file, which the next write would make true.
            return None
        with contextlib.suppress(ValueError):
            value = parse_json(text)
            if is_valid(value):
                return value
        if not for_change:
            raise DamagedFile(os.path.relpath(file, self._directory).replace(os.sep, "/"))
        os.replace(file, f"{file}.corrupt-{now_ms()}")
        return None

    def list_repos(self, for_change: bool = False) -> list[dict]:
        """Without the entries that cannot be used. `for_change` when save_repos() follows, as in _read()."""
        with self.lock:
            entries = self._read(self._repos_file, lambda value: isinstance(value, list), for_change) or []
            return [entry for entry in entries if _is_entry(entry)]

    def save_repos(self, repos: list[dict]) -> None:
        with self.lock:
            unusable = [entry for entry in self._read(self._repos_file, lambda value: isinstance(value, list), True) or [] if not _is_entry(entry)]
            if unusable:
                # Only those are put aside.
                self._save(f"{self._repos_file}.corrupt-{now_ms()}", unusable)
            self._save(self._repos_file, repos)

    def update_repo(self, id: str, fields: dict) -> None:
        with self.lock:
            self.save_repos([{**r, **fields} if r["id"] == id else r for r in self.list_repos()])

    def profile(self, for_change: bool = False) -> dict | None:
        """The choice of the AI model, None before the first one."""
        with self.lock:
            return self._read(os.path.join(self._directory, "profile.json"), _is_profile, for_change)

    def save_profile(self, profile: dict) -> None:
        with self.lock:
            self._save(os.path.join(self._directory, "profile.json"), profile)

    def _run_ids(self, repo: str) -> list[str]:
        """Run ids of one repository, newest first."""
        names = [entry.name for entry in _entries(self._run_dir(repo)) if entry.is_file(follow_symlinks=False)]
        return sorted((name[: -len(".json")] for name in names if name.endswith(".json") and RUN_ID.fullmatch(name[: -len(".json")])), reverse=True)

    def read_run(self, repo: str, id: str) -> dict | None:
        """`repo` must be a registered id. `id` can be any text."""

        def is_run(value: Any) -> bool:
            # Its repoId says where it is saved again.
            named = isinstance(value, dict) and value.get("id") == id and value.get("repoId") == repo
            texts = named and all(isinstance(value.get(key), str) for key in ("status", "kind"))
            return texts and all(isinstance(value.get(key), list) for key in ("findings", "skipped", "errors", "progress"))

        with self.lock:
            if (repo, id) in self._unsaved:
                return self._unsaved[repo, id]
            run = self._read(self._run_file(repo, id), is_run) if RUN_ID.fullmatch(id) else None
            if run:
                self._kinds[repo, id] = run["kind"]
        if run and any(isinstance(f, dict) and "key" not in f for f in run["findings"]):
            # From before findings had a kind and a key.
            run["findings"] = identified(run["findings"], "secrets" if run["kind"] == "secrets" else "ai")
        return run

    def runs(self, repo: str) -> Iterator[dict]:
        """The runs of one repository, newest first, each read only when asked for."""
        with self.lock:
            ids = self._run_ids(repo)
        for id in ids:
            run = _whole(self.read_run, repo, id)
            if run:
                yield run

    def _prune(self, repo: str) -> None:
        """Delete the runs past the cap, except the newest completed one of each kind and the newest completed scan, of each branch.

        ponytail: so a repository with scans of more branches than the cap keeps more runs. Delete the oldest branches too if that gets large.
        The current findings come from those, and the inventories from the parts of that scan. When the newest completed audit is
        partial, the findings of those before it are current too, up to one that is complete.
        """
        old = self._run_ids(repo)[MAX_RUNS:]
        if not old:
            return
        newest, audits, readable = {}, {}, set()
        for run in self.runs(repo):
            readable.add(run["id"])
            if run["status"] != "done" or is_partial(run):
                continue
            branch = run.get("branch")
            standing = audits.setdefault(branch, [])
            if run["kind"] != "audit":
                newest.setdefault((branch, "scan" if is_scan(run) else run["kind"]), run["id"])
            elif not standing or standing[-1][1] == "partial":
                standing.append((run["id"], run.get("auditStatus")))
        needed = {*newest.values(), *(id for standing in audits.values() for id, _ in standing)}
        for id in old:
            if id in needed or id not in readable:
                continue
            # When another program holds it open: the run just saved is safe, and the next save tries again.
            with contextlib.suppress(OSError):
                # Before the run: without it nothing would lead to them.
                self._remove_parts(repo, id)
                with contextlib.suppress(FileNotFoundError):
                    os.remove(self._gates_file(repo, id))
                os.remove(self._run_file(repo, id))
                self._unsaved.pop((repo, id), None)

    def _remove_parts(self, repo: str, id: str) -> None:
        for part in PARTS:
            with contextlib.suppress(FileNotFoundError):
                os.remove(self._part_file(repo, id, part))

    def save_part(self, run: dict, part: str, value: list[dict]) -> None:
        """Save one of PARTS of a scan. Before the scan is saved as done, so that a completed one has them."""
        with self.lock:
            self._save(self._part_file(run["repoId"], run["id"], part), value, None)

    def read_part(self, repo: str, id: str, part: str) -> list[dict] | None:
        """None when the scan has none, as when that scanner failed. `id` is that of a run that was read."""
        with self.lock:
            return self._read(self._part_file(repo, id, part), lambda value: isinstance(value, list))

    def newest_scan(self, repo: str, counts: Callable[[dict], bool] = lambda run: True) -> dict | None:
        """The newest completed run of every scanner on all files, of those that count."""
        return next((run for run in self.runs(repo) if run["status"] == "done" and is_scan(run) and not is_partial(run) and counts(run)), None)

    def audits(self, repo: str) -> Iterator[dict]:
        """The security audits of one repository, newest first."""
        with self.lock:
            ids = [id for id in self._run_ids(repo) if self._kinds.get((repo, id), "audit") == "audit"]
        for id in ids:
            run = _whole(self.read_run, repo, id)
            if run and run["kind"] == "audit":
                yield run

    def states(self, repo: str, for_change: bool = False) -> dict[str, dict]:
        """The states of the findings that are not open, by key."""
        with self.lock:
            found = self._read(self._states_file(repo), lambda value: isinstance(value, dict), for_change) or {}
        return {key: state for key, state in found.items() if _is_state(state)}

    def set_states(self, repo: str, keys: list[str], state: dict | None, titles: Mapping[str, str] = {}) -> None:
        """Give the findings with these keys a state, or with None make them open again. `titles` are those that the state is about, by key."""
        with self.lock:
            states = {**self.states(repo, True), **{key: {**state, "title": titles[key]} if state and key in titles else state for key in keys}}
            self._save(self._states_file(repo), {key: value for key, value in states.items() if value})

    def forget(self, repo: str) -> None:
        """Delete what is kept about a repository apart from its runs: the states of findings, the parts of scans and the coverage."""
        with self.lock:
            with contextlib.suppress(FileNotFoundError):
                os.remove(self._states_file(repo))
            for id in self._run_ids(repo):
                self._remove_parts(repo, id)
            directory = os.path.dirname(self._coverage_file(repo, "index"))
            if os.path.isdir(directory):
                patiently(lambda: shutil.rmtree(directory))

    def save_run(self, run: dict) -> None:
        with self.lock:
            self._save(self._run_file(run["repoId"], run["id"]), run)
            # A scan is saved again when it is triaged, and is then newer than what was kept.
            self._unsaved.pop((run["repoId"], run["id"]), None)
            self._prune(run["repoId"])

    def keep_run(self, run: dict) -> None:
        """Keep a finished run in memory. Its file, written when it started, still says it is running."""
        with self.lock:
            self._unsaved[run["repoId"], run["id"]] = run

    def fail_interrupted(self) -> list[OSError]:
        """Mark the runs, the triages of scans, the checks of web sites and the discoveries that a stopped server left behind.

        Returns an error for each file that could not be read or saved. Such a file stays as it is, and keeps no server from starting.
        """

        def fail_check(id: str) -> None:
            check = self.read_web_check(id)
            if check and check["status"] == "running":
                self.save_web_check({**check, "status": "failed", "errors": [*check["errors"], "The server stopped during this check."]})

        def fail_discovery(id: str) -> None:
            discovery = self.read_discovery(id)
            if discovery and discovery["status"] == "running":
                self.save_discovery({**discovery, "status": "failed", "errors": [*discovery["errors"], "The server stopped during this discovery."]})

        def fail_run(repo: str, id: str) -> None:
            run = self.read_run(repo, id)
            if run and run["status"] == "running":
                self.save_run({**run, "status": "failed", "errors": [*run["errors"], "The server stopped during this run."]})
            elif run and (triage := run.get("triage")) and triage["status"] == "running":
                self.save_run({**run, "triage": {**triage, "status": "failed", "errors": [*triage["errors"], "The server stopped during this triage."]}})

        places = [entry.name for entry in _entries(os.path.join(self._directory, "runs")) if entry.is_dir(follow_symlinks=False) and REPO_ID.fullmatch(entry.name)]
        steps = [
            # Only to say which are damaged.
            *(("web-targets", self.read_web_target, (id,)) for id in self._ids_beside(self._web_target_file(""))),
            *(("web-checks", fail_check, (id,)) for id in self._web_check_ids()),
            *(("discoveries", fail_discovery, (id,)) for id in self._ids_beside(self._discovery_file(""))),
            *(("runs", fail_run, (repo, id)) for repo in places for id in self._run_ids(repo)),
        ]
        problems = []
        for place, recover, names in steps:
            try:
                recover(*names)
            except OSError as err:
                problems.append(err)
            except Exception:
                # It is JSON, but with something else in it than is expected there.
                problems.append(DamagedFile(f"{'/'.join((place, *names))}.json"))
        return problems

    # Web sites and their checks

    def _web_target_file(self, id: str) -> str:
        return os.path.join(self._directory, "web-targets", f"{id}.json")

    def _web_check_file(self, id: str) -> str:
        return os.path.join(self._directory, "web-checks", f"{id}.json")

    def _ids_beside(self, file: str) -> list[str]:
        """The ids of the files in the directory of `file`, oldest first."""
        names = [entry.name.removesuffix(".json") for entry in _entries(os.path.dirname(file)) if entry.name.endswith(".json")]
        return sorted(filter(RUN_ID.fullmatch, names))

    def _web_check_ids(self) -> list[str]:
        """Newest first."""
        return self._ids_beside(self._web_check_file(""))[::-1]

    def read_web_target(self, id: str) -> dict | None:
        """`id` can be any text."""
        with self.lock:
            return self._read(self._web_target_file(id), lambda value: _is_web_target(value) and value["id"] == id) if RUN_ID.fullmatch(id) else None

    def web_targets(self) -> list[dict]:
        """In the order they were added."""
        with self.lock:
            return [target for id in self._ids_beside(self._web_target_file("")) if (target := _whole(self.read_web_target, id))]

    def save_web_target(self, target: dict) -> None:
        with self.lock:
            self._save(self._web_target_file(target["id"]), target)

    def remove_web_target(self, id: str) -> None:
        """Delete a target and its checks. The target last: when a check cannot be deleted, the next attempt still finds them."""
        with self.lock:
            for check in self.web_checks():
                if check["targetId"] == id:
                    self.remove_web_check(check["id"])
            with contextlib.suppress(FileNotFoundError):
                os.remove(self._web_target_file(id))

    def read_web_check(self, id: str) -> dict | None:
        """`id` can be any text."""
        with self.lock:
            if id in self._unsaved_checks:
                return self._unsaved_checks[id]
            return self._read(self._web_check_file(id), lambda value: _is_web_check(value) and value["id"] == id) if RUN_ID.fullmatch(id) else None

    def web_checks(self) -> list[dict]:
        """All of them, newest first."""
        with self.lock:
            return [check for id in self._web_check_ids() if (check := _whole(self.read_web_check, id))]

    def save_web_check(self, check: dict) -> None:
        """Save it, unless its target was removed, and delete the oldest past the cap."""
        with self.lock:
            # A damaged one was not removed.
            with contextlib.suppress(DamagedFile):
                if not self.read_web_target(check["targetId"]):
                    return
            self._save(self._web_check_file(check["id"]), check)
            for old in self._web_check_ids()[MAX_WEB_CHECKS:]:
                # When another program holds it open, the next check tries again. A damaged one stays, here and wherever old files are deleted.
                with contextlib.suppress(OSError):
                    if self.read_web_check(old):
                        self.remove_web_check(old)

    def keep_web_check(self, check: dict) -> None:
        """Keep a finished check in memory. Its file still says it is running."""
        with self.lock:
            self._unsaved_checks[check["id"]] = check

    def remove_web_check(self, id: str) -> None:
        """`id` is that of a check that was read."""
        with self.lock:
            with contextlib.suppress(FileNotFoundError):
                os.remove(self._web_check_file(id))
            self._unsaved_checks.pop(id, None)

    # Discoveries of the hosts of a domain

    def _discovery_file(self, id: str) -> str:
        return os.path.join(self._directory, "discoveries", f"{id}.json")

    def read_discovery(self, id: str) -> dict | None:
        """`id` can be any text."""
        with self.lock:
            if id in self._unsaved_discoveries:
                return self._unsaved_discoveries[id]
            return self._read(self._discovery_file(id), lambda value: _is_discovery(value) and value["id"] == id) if RUN_ID.fullmatch(id) else None

    def discoveries(self) -> list[dict]:
        """All of them, newest first."""
        with self.lock:
            return [discovery for id in self._ids_beside(self._discovery_file(""))[::-1] if (discovery := _whole(self.read_discovery, id))]

    def save_discovery(self, discovery: dict) -> None:
        """Save it, and delete the oldest past the cap."""
        with self.lock:
            self._save(self._discovery_file(discovery["id"]), discovery)
            for old in self._ids_beside(self._discovery_file(""))[:-MAX_DISCOVERIES]:
                # When another program holds it open, the next discovery tries again.
                with contextlib.suppress(OSError):
                    if self.read_discovery(old):
                        self.remove_discovery(old)

    def keep_discovery(self, discovery: dict) -> None:
        """Keep a finished discovery in memory. Its file still says it is running."""
        with self.lock:
            self._unsaved_discoveries[discovery["id"]] = discovery

    def remove_discovery(self, id: str) -> None:
        """`id` is that of a discovery that was read."""
        with self.lock:
            with contextlib.suppress(FileNotFoundError):
                os.remove(self._discovery_file(id))
            self._unsaved_discoveries.pop(id, None)

    # Security assessment reports

    def _assessment_file(self, id: str) -> str:
        return os.path.join(self._directory, "assessments", f"{id}.json")

    def _assessment_ids(self) -> list[str]:
        names = [entry.name.removesuffix(".json") for entry in _entries(os.path.dirname(self._assessment_file(""))) if entry.name.endswith(".json")]
        return sorted(filter(RUN_ID.fullmatch, names), reverse=True)

    def read_assessment(self, id: str) -> dict | None:
        with self.lock:
            if not RUN_ID.fullmatch(id):
                return None
            value = self._read(self._assessment_file(id), lambda item: _is_assessment(item) and item["id"] == id)
            return value

    def assessments(self) -> list[dict]:
        with self.lock:
            return [item for id in self._assessment_ids() if (item := _whole(self.read_assessment, id))]

    def save_assessment(self, item: dict) -> None:
        with self.lock:
            self._save(self._assessment_file(item["id"]), item)
            for old in self._assessment_ids()[MAX_ASSESSMENTS:]:
                with contextlib.suppress(OSError):
                    if self.read_assessment(old):
                        os.remove(self._assessment_file(old))

    # Gates

    def gate_results(self, repo: str, id: str, for_change: bool = False) -> list[dict]:
        """What the gates said about a scan, oldest first. `id` is that of a run."""
        with self.lock:
            found = self._read(self._gates_file(repo, id), lambda value: isinstance(value, list), for_change) or []
        return [result for result in found if _is_result(result)]

    def all_gate_results(self, repo: str) -> list[dict]:
        """Those of every stored scan of a repository."""
        with self.lock:
            return [result for id in self._run_ids(repo) for result in _whole(self.gate_results, repo, id) or []]

    def add_gate_result(self, repo: str, id: str, result: dict) -> None:
        """The oldest of too many is dropped."""
        with self.lock:
            others = [r for r in self.gate_results(repo, id, True) if r["id"] != result["id"]]
            self._save(self._gates_file(repo, id), [*others, result][-MAX_RESULTS:])

    # Coverage

    def deployments(self, repo: str, events: list | None = None) -> list:
        # This directory is removed with the repository. Only run IDs are coverage uploads.
        file = self._coverage_file(repo, "deployments")
        with self.lock:
            stored = self._read(file, lambda value: isinstance(value, list), events is not None)
            if events is not None:
                self._save(file, events)
                return events
            return stored or []

    def imported_at(self, repo: str) -> str | None:
        """When the deployments were last imported: each import writes their file anew."""
        with self.lock, contextlib.suppress(FileNotFoundError):
            return iso_date(int(os.stat(self._coverage_file(repo, "deployments")).st_mtime * 1000))
        return None

    def coverages(self, repo: str) -> list[dict]:
        """The coverage uploads of a repository without their files, oldest first.

        The files of the uploads say which there are, and the index only saves reading them. So one that another process
        added at the same moment is still found when the index was written without it.
        """
        with self.lock:
            names = [entry.name.removesuffix(".json") for entry in _entries(os.path.dirname(self._coverage_file(repo, "index"))) if entry.name.endswith(".json")]
            # A damaged index is no loss either.
            index = _whole(self._read, self._coverage_file(repo, "index"), lambda value: isinstance(value, list)) or []
            known = {upload["id"]: upload for upload in index if _is_upload(upload)}
            found = [known.get(id) or (_whole(self.read_coverage, repo, id) or {}).get("upload") for id in sorted(names) if RUN_ID.fullmatch(id)]
        return [upload for upload in found if upload]

    def read_coverage(self, repo: str, id: str) -> dict | None:
        """{upload, files} of one upload. `id` can be any text."""

        def is_whole(value: Any) -> bool:
            return isinstance(value, dict) and _is_upload(value.get("upload")) and value["upload"]["id"] == id and isinstance(value.get("files"), list)

        if not RUN_ID.fullmatch(id):
            return None
        with self.lock:
            return self._read(self._coverage_file(repo, id), is_whole)

    def add_coverage(self, repo: str, upload: dict, files: list[dict]) -> None:
        """Store an upload, and delete the oldest past the cap."""
        with self.lock:
            uploads = [*(u for u in self.coverages(repo) if u["id"] != upload["id"]), upload]
            self._save(self._coverage_file(repo, upload["id"]), {"upload": upload, "files": files}, None)
            for old in uploads[:-MAX_UPLOADS]:
                # When another program holds it open, the next upload tries again.
                with contextlib.suppress(OSError):
                    if self.read_coverage(repo, old["id"]):
                        os.remove(self._coverage_file(repo, old["id"]))
            self._save(self._coverage_file(repo, "index"), uploads[-MAX_UPLOADS:])

    def remove_coverage(self, repo: str, id: str) -> bool:
        """False when there is no such upload. The index can still have it: without its file it does not count."""
        with self.lock:
            if not RUN_ID.fullmatch(id):
                return False
            try:
                os.remove(self._coverage_file(repo, id))
            except FileNotFoundError:
                return False
            return True
