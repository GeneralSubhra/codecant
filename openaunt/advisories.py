"""Known vulnerabilities, kept on this computer: the advisories of OSV.dev, the CISA list of exploited ones (KEV) and the
estimated probability that one will be exploited (EPSS).

update() downloads whole public files, so nobody learns which packages a project uses. Local then answers in place of OSV.dev,
and with_exploits() adds what is known about exploitation to the findings. All downloaded data is untrusted.
"""

import contextlib
import gzip
import io
import json
import os
import re
import sqlite3
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from typing import Any

from .scanners import MEGABYTE
from .scanners.dependencies import ADVISORY_ID, ADVISORY_URL, EXTRA_LOCKS, MAX_VERSION, NPM_FILES, QUERY_URL, Source, _describe, _NoRedirect, _parser, _pypi_name, _version_key

ECOSYSTEMS = ("npm", "PyPI", "crates.io", "Go", "Maven", "Packagist")
# Those of `openaunt image`. Their advisories are about source packages, and about each release on its own, as in Debian:12.
DISTRIBUTIONS = ("Debian", "Ubuntu", "Alpine")
OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
# Where the address above redirects to, the only redirect that is followed.
EPSS_FILE = re.compile(r"https://epss\.empiricalsecurity\.com/epss_scores-[0-9]{4}-[0-9]{2}-[0-9]{2}\.csv\.gz")

DATABASE = "advisories.sqlite"
# Days after which the data counts as old.
OLD_DAYS = 7

# The largest files in 2026: that of npm had 226 MB, with 235,000 records of up to 1.1 MB, 400 MB in all, and that of Ubuntu 1,027 MB,
# with 84,000 records of up to 6 MB, 10.8 GB in all.
MAX_ZIP_BYTES = 4096 * MEGABYTE
MAX_ENTRIES = 1_000_000
# Of the list of files in a zip, which zipfile reads into memory at once. An entry takes some 100 bytes.
MAX_DIRECTORY_BYTES = 64 * MEGABYTE
# A full update with more unreadable records than one in UNREAD_SHARE, and than MIN_UNREAD, fails: the format has changed, or the file is damaged.
MIN_UNREAD = 5
UNREAD_SHARE = 1000
MAX_RECORD_BYTES = 16 * MEGABYTE
MAX_UNPACKED_BYTES = 32 * 1024 * MEGABYTE
MAX_FEED_BYTES = 64 * MEGABYTE
MAX_SCORES = 2_000_000
MAX_LINE = 200
MAX_TEXT = 2000
# Of one wait for the network, of one file, and of one record.
TIMEOUT = 30
FILE_SECONDS = 1800
RECORD_SECONDS = 60
CHUNK = 256 * 1024
# So many changed records are fetched one by one, but not more than one for each BYTES_A_RECORD of the zip, which is faster then.
MIN_CHANGED = 100
MAX_CHANGED = 2000
BYTES_A_RECORD = 20_000
MAX_IN_FLIGHT = 8
# How far before the newest known record the changes are read again, as the zip is not written in one moment.
OVERLAP = timedelta(days=1)

# For the questions of one scan. An answer takes 0.1 seconds for the package with the most advisories, and a lock file can name very many versions of it.
SCAN_SECONDS = 120

TIME = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z"
CHANGE = re.compile(rf"({TIME}),({ADVISORY_ID.pattern})\r?\n?")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
SCORE_DATE = re.compile(r"#.*\bscore_date:([0-9]{4}-[0-9]{2}-[0-9]{2})T.*\s*")
SEMVER = re.compile(r"v?([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]*)?")
NUMBERS = re.compile(r"v?([0-9]+(?:\.[0-9]+)*+)(.*)", re.DOTALL)
# What follows the numbers of a branch in Composer, as in 2.x-dev and 1.0.x-dev.
BRANCH = re.compile(r"\.[x*](?![0-9a-z])", re.IGNORECASE)
# What can follow the numbers of a version in Maven, in Composer and in the longer forms of PyPI, from the earliest to the latest.
STAGE = re.compile(r"(?:[.-]?(alpha|a|beta|b|milestone|m|rc|cr|final|ga|release|patch|pl|p)[.-]?([0-9]*))?", re.IGNORECASE)
STAGES = {"alpha": 0, "a": 0, "beta": 1, "b": 1, "milestone": 2, "m": 2, "rc": 3, "cr": 3, None: 4, "final": 4, "ga": 4, "release": 4, "patch": 5, "pl": 5, "p": 5}
# Those whose own order of versions is that of SemVer.
SEMVER_ECOSYSTEMS = ("npm", "crates.io", "Go")
# Epoch, upstream version and revision, as in deb-version(7). Without a revision it is as if that were 0.
DEBIAN_VERSION = re.compile(r"(?:([0-9]+):|(?!.*:))([A-Za-z0-9.+~:-]+?)(?:-([A-Za-z0-9.+~]+))?")
# Numbers, a letter, suffixes with a number, a commit and a revision, as in 1.2.3b_rc1_p2~1a2b3c-r4.
ALPINE_SUFFIXES = ("alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg", "p")
ALPINE_VERSION = re.compile(rf"[0-9]+(?:\.[0-9]+)*[a-z]?(?:_(?:{'|'.join(ALPINE_SUFFIXES)})[0-9]*)*(?:~[0-9a-f]+)?(?:-r[0-9]+)?")
ALPINE_PART = re.compile(r"(?P<first>^[0-9]+)|\.(?P<number>[0-9]+)|(?P<letter>(?<=[0-9])[a-z])|_(?P<suffix>[a-z]+)|(?P<count>(?<=[a-z])[0-9]+)|~(?P<commit>[0-9a-f]+)|-r(?P<revision>[0-9]+)")
# When the parts of two versions differ in their kind, the later kind here is the lower version.
ALPINE_KINDS = ("first", "number", "letter", "suffix", "count", "commit", "revision", "end")

# `modified` is as in _time(). A withdrawn record has no `data`, and is kept so that it is not fetched again.
# The records in `unread` are missing in `records`, or older there than at OSV. Each update asks for them again.
# A name stays in `packages` when a record no longer has it. Local reads the record itself, so that changes nothing.
SCHEMA = """
CREATE TABLE IF NOT EXISTS sources (name TEXT PRIMARY KEY, updated TEXT NOT NULL, size INTEGER, as_of TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS records (ecosystem TEXT, id TEXT, modified TEXT NOT NULL, data BLOB, PRIMARY KEY (ecosystem, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS packages (ecosystem TEXT, name TEXT, id TEXT, PRIMARY KEY (ecosystem, name, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS unread (ecosystem TEXT, id TEXT, PRIMARY KEY (ecosystem, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, added TEXT NOT NULL, due TEXT, ransomware INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, epss REAL NOT NULL, percentile REAL NOT NULL) WITHOUT ROWID;
"""

# Opens an address: a response with `headers`, read1() and readline(), to be used in a with statement.
Open = Callable[[str], Any]
Say = Callable[[str], None]
# The id, the time of the change, the packed record and the names of its packages.
Row = tuple[str, str, bytes | None, set[str]]


# The database


def database_file() -> str:
    # Imported here: store.py imports the scanners, which import this file.
    from .ui.store import data_dir_in_use

    return os.path.join(data_dir_in_use(), DATABASE)


def _connect(file: str) -> contextlib.closing:
    # Transactions are begun by hand.
    return contextlib.closing(sqlite3.connect(file, timeout=TIMEOUT, isolation_level=None))


@contextlib.contextmanager
def _transaction(db: sqlite3.Connection) -> Iterator[None]:
    """All of what is done in it, or nothing, also when the process is killed."""
    db.execute("BEGIN IMMEDIATE")
    with db:
        yield


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None, microsecond=0)


def _finish(db: sqlite3.Connection, name: str, size: int | None = None, as_of: str | None = None, unread: Iterable[str] = ()) -> None:
    db.execute("DELETE FROM unread WHERE ecosystem = ?", (name,))
    db.executemany("INSERT OR IGNORE INTO unread VALUES (?, ?)", [(name, advisory_id) for advisory_id in unread])
    db.execute("INSERT OR REPLACE INTO sources VALUES (?, ?, ?, ?)", (name, _now().isoformat(), size, as_of))


def _sources(db: sqlite3.Connection) -> dict[str, dict]:
    rows = db.execute("SELECT name, updated, size, as_of FROM sources").fetchall()
    # A database that was not updated since then does not have the table.
    has_unread = db.execute("SELECT 1 FROM sqlite_master WHERE name = 'unread'").fetchone()
    unread = dict(db.execute("SELECT ecosystem, count(*) FROM unread GROUP BY ecosystem")) if has_unread else {}
    return {name: {"updated": updated, "size": size, "asOf": as_of, "unread": unread.get(name, 0), "ageDays": max(0, (_now() - datetime.fromisoformat(updated)).days)} for name, updated, size, as_of in rows}


def status() -> dict:
    """What the database has and how old it is. The age counts from the last update that worked, also when it brought nothing new."""
    file = database_file()
    if not os.path.isfile(file):
        return {"file": file, "sources": []}
    with _connect(file) as db:
        count = dict(db.execute("SELECT ecosystem, count(*) FROM records WHERE data IS NOT NULL GROUP BY ecosystem"))
        count |= {name: db.execute(f"SELECT count(*) FROM {name}").fetchone()[0] for name in ("kev", "epss")}
        rows = [{"name": name, "records": count.get(name, 0), "unread": row["unread"], "updated": f"{row['updated']}Z", "ageDays": row["ageDays"], "asOf": row["asOf"]} for name, row in _sources(db).items()]
    return {"file": file, "sources": rows}


def ecosystems_of(root: str) -> list[str]:
    """Those of the lock files that git tracks in a repository."""
    from .gitdiff import git

    names = [name for name in git(root, "ls-files", "-z").split("\0") if _parser(name)]
    bases = {name.rpartition("/")[2] for name in names}
    used = {EXTRA_LOCKS.get(base) or ("npm" if base in NPM_FILES else "PyPI") for base in bases}
    return [name for name in ECOSYSTEMS if name in used]


# Downloads


def _open(url: str) -> Any:
    """All HTTP goes through here. A redirect raises an HTTPError."""
    if not url.startswith(OSV_BUCKET) and url not in (KEV_URL, EPSS_URL) and not EPSS_FILE.fullmatch(url):
        raise ValueError("not an address of advisory data")
    request = urllib.request.Request(url, headers={"User-Agent": "openaunt"})
    return urllib.request.build_opener(_NoRedirect).open(request, timeout=TIMEOUT)


def _download(open_url: Open, url: str, into: Any, limit: int, seconds: float, on_size: Callable[[int], None] = lambda size: None) -> int:
    """Write the file at an address to `into`, and give its size."""
    end, size = time.monotonic() + seconds, 0
    with open_url(url) as response:
        expected = int(response.headers.get("Content-Length") or 0)
        on_size(expected)
        while expected <= limit and (chunk := response.read1(CHUNK)):
            size += len(chunk)
            if size > limit:
                break
            if time.monotonic() > end:
                raise TimeoutError(f"the download took more than {seconds} seconds")
            into.write(chunk)
    if max(size, expected) > limit:
        raise ValueError(f"the file is over {limit // MEGABYTE} MB")
    # http.client does not say so when a connection ends early.
    if expected and size != expected:
        raise OSError("the download is incomplete")
    into.seek(0)
    return size


def _time(text: str) -> str:
    """An RFC 3339 time so that a later one is a greater text, and so that one is always written the same."""
    if not re.fullmatch(TIME, text):
        raise ValueError("a time is malformed")
    whole, _, fraction = text[:-1].partition(".")
    return f"{whole}.{fraction}".rstrip("0") if fraction.strip("0") else whole


def _texts(values: Any) -> list[str]:
    if not all(isinstance(value, str) for value in values or []):
        raise TypeError
    return list(values or [])


def _affected(entry: dict) -> dict:
    ranges = [
        {"type": str(span.get("type")), "events": [{kind: bound for kind, bound in zip(event, _texts(event.values()))} for event in span["events"]]}
        for span in entry.get("ranges") or []
        # That one is about commits.
        if span.get("type") != "GIT"
    ]
    severity = [{"type": str(s.get("type")), "score": str(s.get("score"))} for s in entry.get("severity") or []]
    package = {"ecosystem": entry["package"]["ecosystem"], "name": entry["package"]["name"]}
    # For a distribution these are all known versions in the ranges, which is most of what the file of Ubuntu has.
    versions = [] if ranges and package["ecosystem"].partition(":")[0] in DISTRIBUTIONS else _texts(entry.get("versions"))
    # What Debian says of a problem, such as "unimportant".
    urgency = (entry.get("ecosystem_specific") or {}).get("urgency")
    return {"package": package, "ranges": ranges, "versions": versions, **({"severity": severity} if severity else {}), **({"ecosystem_specific": {"urgency": str(urgency)}} if urgency else {})}


def _row(data: bytes, ecosystem: str) -> Row | None:
    """What _advisory() in dependencies.py, image.py and the matching read of a record. None when it is malformed."""
    try:
        record = json.loads(data)
        if not ADVISORY_ID.fullmatch(record["id"]):
            return None
        # An ecosystem can have a registry behind a colon, as in Packagist:https://packages.drupal.org/8. OSV.dev finds these without it as well.
        affected = [_affected(a) for a in record.get("affected") or [] if str((a.get("package") or {}).get("ecosystem")).partition(":")[0] == ecosystem]
        names = {_name(ecosystem, *_texts([a["package"]["name"]])) for a in affected}
        # SQLite takes no lone surrogates.
        "".join(names).encode()
        kept = {
            "id": record["id"],
            "published": record.get("published"),
            "aliases": _texts(record.get("aliases")),
            **({"upstream": _texts(record["upstream"])} if record.get("upstream") else {}),
            # As in _advisory(), which needs no more of the details.
            "summary": (record.get("summary") or (record.get("details") or "").strip().split("\n")[0])[:MAX_TEXT],
            "severity": [{"type": str(s.get("type")), "score": str(s.get("score"))} for s in record.get("severity") or []],
            "database_specific": {"severity": str((record.get("database_specific") or {}).get("severity") or "")},
            "affected": affected,
        }
        is_kept = names and not record.get("withdrawn")
        return record["id"], _time(record["modified"]), zlib.compress(json.dumps(kept, separators=(",", ":")).encode()) if is_kept else None, names if is_kept else set()
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None


def _name(ecosystem: str, name: str) -> str:
    """One form for all spellings that the registry takes for the same package."""
    if ecosystem == "PyPI":
        return _pypi_name(name)
    if ecosystem == "crates.io":
        return name.lower().replace("_", "-")
    return name.lower() if ecosystem == "Packagist" else name


def _store(db: sqlite3.Connection, ecosystem: str, row: Row) -> None:
    advisory_id, modified, data, names = row
    db.execute("INSERT OR REPLACE INTO records VALUES (?, ?, ?, ?)", (ecosystem, advisory_id, modified, data))
    db.executemany("INSERT OR IGNORE INTO packages VALUES (?, ?, ?)", [(ecosystem, name, advisory_id) for name in names])


def _records(file: Any) -> Iterator[tuple[str, bytes]]:
    """The files in a zip by the id in their names, none of which is written to disk. The sizes that the zip gives are not trusted."""
    total = 0
    # What ZipFile() itself uses, so that both read the same end record, also that of a zip with more than 65,535 files.
    end = zipfile._EndRecData(file)
    if end and end[zipfile._ECD_SIZE] > MAX_DIRECTORY_BYTES:
        raise ValueError(f"the list of files in the zip is over {MAX_DIRECTORY_BYTES // MEGABYTE} MB")
    with zipfile.ZipFile(file) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ENTRIES:
            raise ValueError(f"the zip has more than {MAX_ENTRIES} files")
        for entry in entries:
            with archive.open(entry) as f:
                data = f.read(MAX_RECORD_BYTES + 1)
            total += len(data)
            if total > MAX_UNPACKED_BYTES:
                raise ValueError("the zip unpacks to more than the limit")
            # One that is too large cannot be read.
            yield entry.filename.removesuffix(".json"), data if len(data) <= MAX_RECORD_BYTES else b""


def _update_all(db: sqlite3.Connection, ecosystem: str, open_url: Open, say: Say) -> None:
    # Beside the database, because the folder for temporary files can be in memory. It has no name or is deleted when closed.
    with tempfile.TemporaryFile(dir=os.path.dirname(database_file())) as file:
        size = _download(open_url, f"{OSV_BUCKET}{ecosystem}/all.zip", file, MAX_ZIP_BYTES, FILE_SECONDS, lambda size: say(f"{ecosystem}: downloading all advisories, {size / 1_000_000:.1f} MB…"))
        stored, unread = 0, set()
        with _transaction(db):
            for table in ("records", "packages"):
                db.execute(f"DELETE FROM {table} WHERE ecosystem = ?", (ecosystem,))
            for advisory_id, data in _records(file):
                if row := _row(data, ecosystem):
                    _store(db, ecosystem, row)
                    stored += 1
                else:
                    unread.add(advisory_id)
            if not stored:
                raise ValueError("the zip has no advisory")
            if _is_too_many(len(unread), stored + len(unread)):
                raise ValueError(f"{len(unread)} of {stored + len(unread)} advisories could not be read")
            _keep_earlier(db, ecosystem, unread)
            _finish(db, ecosystem, size, unread=unread)
    say(f"{ecosystem}: full download, {stored} records{_unread(len(unread))}")


def _keep_earlier(db: sqlite3.Connection, ecosystem: str, unread: set[str]) -> None:
    """Take over what was known of these before this transaction, which another connection still sees."""
    with _connect(database_file()) as before:
        for advisory_id in unread:
            for modified, data in before.execute("SELECT modified, data FROM records WHERE ecosystem = ? AND id = ?", (ecosystem, advisory_id)):
                names = {name for name, in before.execute("SELECT name FROM packages WHERE ecosystem = ? AND id = ?", (ecosystem, advisory_id))}
                _store(db, ecosystem, (advisory_id, modified, data, names))


def _is_too_many(unread: int, records: int) -> bool:
    return unread > max(MIN_UNREAD, records // UNREAD_SHARE)


def _unread(count: int) -> str:
    return f", and {count} that could not be read" if count else ""


def _changed(db: sqlite3.Connection, ecosystem: str, source: dict, open_url: Open) -> dict[str, str | None] | None:
    """The time of each record that is not known as it is now, by id. None when these are too many to fetch one by one.

    Among them are those that could not be read before, until the list no longer has them. None is the time of one that was not looked for to the end.
    """
    newest = db.execute("SELECT max(modified) FROM records WHERE ecosystem = ?", (ecosystem,)).fetchone()[0]
    # The earlier one, so that neither a wrong clock here nor a record from the future hides a change.
    start = (datetime.fromisoformat(min(newest, source["updated"])[:19]) - OVERLAP).isoformat()
    limit = min(MAX_CHANGED, max(MIN_CHANGED, source["size"] // BYTES_A_RECORD))
    changed: dict[str, str | None] = {}
    # A name that is no id is only counted, until the next full download.
    unread = {advisory_id for advisory_id, in db.execute("SELECT id FROM unread WHERE ecosystem = ?", (ecosystem,))}
    missing = {advisory_id for advisory_id in unread if ADVISORY_ID.fullmatch(advisory_id)}
    again: dict[str, str | None] = {}
    size, is_recent = 0, True
    end = time.monotonic() + FILE_SECONDS
    with open_url(f"{OSV_BUCKET}{ecosystem}/modified_id.csv") as response:
        # Newest first, so most of the file is not even read, unless a record that could not be read is not found.
        for _ in range(MAX_ENTRIES):
            line = response.readline(MAX_LINE).decode("ascii")
            size += len(line)
            is_over = not line or time.monotonic() > end
            if not is_recent and (is_over or not missing):
                if not line and size == int(response.headers.get("Content-Length") or 0):
                    # OSV has removed these.
                    unread -= missing
                break
            # A list that ends before anything known is not complete.
            if is_over or len(changed) > limit:
                return None
            match = CHANGE.fullmatch(line)
            if not match:
                raise ValueError("the list of changes is malformed")
            modified, advisory_id = _time(match[1]), match[2]
            if advisory_id in missing:
                missing.remove(advisory_id)
                again[advisory_id] = modified
            is_recent = is_recent and modified >= start
            if not is_recent:
                continue
            known = db.execute("SELECT modified FROM records WHERE ecosystem = ? AND id = ?", (ecosystem, advisory_id)).fetchone()
            if known != (modified,):
                changed.setdefault(advisory_id, modified)
        else:
            if is_recent:
                return None
    return dict.fromkeys(unread) | again | changed


def _fetch_record(open_url: Open, ecosystem: str, advisory_id: str) -> Row | Exception | None:
    """None when there is no such record or it is malformed, and the error when the server refuses it or it is too large."""
    if not ADVISORY_ID.fullmatch(advisory_id):
        return None
    url = f"{OSV_BUCKET}{ecosystem}/{advisory_id}.json"
    data = io.BytesIO()
    try:
        _download(open_url, url, data, MAX_RECORD_BYTES, RECORD_SECONDS)
    except OSError as err:
        if getattr(err, "code", None) == 404:
            return None
        # Once more, as one of many requests can fail by chance.
        data = io.BytesIO()
        try:
            _download(open_url, url, data, MAX_RECORD_BYTES, RECORD_SECONDS)
        except urllib.error.HTTPError as again:
            return again
    except ValueError as err:
        return err
    row = _row(data.getvalue(), ecosystem)
    return row if row and row[0] == advisory_id else None


def _update_changed(db: sqlite3.Connection, ecosystem: str, source: dict, changed: dict[str, str | None], open_url: Open, say: Say) -> None:
    # ponytail: a record that OSV deletes without withdrawing it stays until the next full download. Comparing all ids of the list would tell.
    with ThreadPoolExecutor(MAX_IN_FLIGHT) as pool:
        rows = list(pool.map(lambda advisory_id: _fetch_record(open_url, ecosystem, advisory_id), changed))
    refused = [row for row in rows if isinstance(row, Exception)]
    if _is_too_many(len(refused), db.execute("SELECT count(*) FROM records WHERE ecosystem = ?", (ecosystem,)).fetchone()[0]):
        raise refused[0]
    # A cache can still have a record as it was before the change.
    unread = [advisory_id for (advisory_id, modified), row in zip(changed.items(), rows) if not isinstance(row, tuple) or row[1] < (modified or "")]
    with _transaction(db):
        for row in rows:
            if isinstance(row, tuple):
                _store(db, ecosystem, row)
        _finish(db, ecosystem, source["size"], unread=unread)
    say(f"{ecosystem}: incremental update, {len(rows) - len(unread)} changed records{_unread(len(unread))}")


def _update_ecosystem(db: sqlite3.Connection, ecosystem: str, open_url: Open, say: Say) -> None:
    source = _sources(db).get(ecosystem)
    changed = _changed(db, ecosystem, source, open_url) if source else None
    if changed is None:
        _update_all(db, ecosystem, open_url, say)
    else:
        _update_changed(db, ecosystem, source, changed, open_url, say)


def _day(text: Any) -> str:
    return date.fromisoformat(text[:10]).isoformat()


def _update_kev(db: sqlite3.Connection, open_url: Open, say: Say) -> None:
    data = io.BytesIO()
    _download(open_url, KEV_URL, data, MAX_FEED_BYTES, FILE_SECONDS)
    catalog = json.loads(data.getvalue())
    rows = [(v["cveID"], _day(v["dateAdded"]), _day(v["dueDate"]) if v.get("dueDate") else None, v.get("knownRansomwareCampaignUse") == "Known") for v in catalog["vulnerabilities"]]
    if not rows or not all(CVE.fullmatch(cve) for cve, *_ in rows):
        raise ValueError("the list of exploited vulnerabilities is malformed")
    as_of = _day(catalog["dateReleased"])
    with _transaction(db):
        db.execute("DELETE FROM kev")
        db.executemany("INSERT OR REPLACE INTO kev VALUES (?, ?, ?, ?)", rows)
        _finish(db, "kev", as_of=as_of)
    say(f"kev: {len(rows)} known exploited vulnerabilities, as of {as_of}")


def _epss_address(open_url: Open) -> str:
    try:
        with open_url(EPSS_URL):
            return EPSS_URL
    except urllib.error.HTTPError as err:
        with err:
            target = urllib.parse.urljoin(EPSS_URL, err.headers.get("Location") or "")
        if err.code not in (301, 302, 303, 307, 308) or not EPSS_FILE.fullmatch(target):
            raise
        return target


def _scores(lines: Any) -> Iterator[tuple[str, float, float]]:
    for _ in range(MAX_SCORES):
        line = lines.readline(MAX_LINE)
        if not line:
            return
        cve, *numbers = line.decode("ascii").strip().split(",")
        epss, percentile = map(float, numbers)
        if not CVE.fullmatch(cve) or not (0 <= epss <= 1 and 0 <= percentile <= 1):
            raise ValueError("a score is malformed")
        yield cve, epss, percentile
    raise ValueError(f"there are more than {MAX_SCORES} scores")


def _update_epss(db: sqlite3.Connection, open_url: Open, say: Say) -> None:
    with tempfile.TemporaryFile(dir=os.path.dirname(database_file())) as file:
        _download(open_url, _epss_address(open_url), file, MAX_FEED_BYTES, FILE_SECONDS)
        with gzip.open(file) as lines:
            head = SCORE_DATE.fullmatch(lines.readline(MAX_LINE).decode("ascii"))
            if not head or lines.readline(MAX_LINE).strip() != b"cve,epss,percentile":
                raise ValueError("the file of scores has another form")
            with _transaction(db):
                db.execute("DELETE FROM epss")
                count = db.executemany("INSERT OR REPLACE INTO epss VALUES (?, ?, ?)", _scores(lines)).rowcount
                if count < 1:
                    raise ValueError("the file has no scores")
                _finish(db, "epss", as_of=_day(head[1]))
    say(f"epss: {count} exploitation probabilities, as of {head[1]}")


def update(ecosystems: Iterable[str], say: Say = lambda line: None, open_url: Open = _open) -> list[str]:
    """Bring the advisories of these ecosystems and the data about exploitation up to date. Gives what failed, of which the earlier data stays."""
    from .ui.store import make_private

    file = database_file()
    make_private(os.path.dirname(file))
    errors = []
    with _connect(file) as db:
        # Scans can read the earlier state during an update, and go on with it when the update stops in the middle.
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript(SCHEMA)
        steps = {name: lambda name=name: _update_ecosystem(db, name, open_url, say) for name in ecosystems}
        for name, work in {**steps, "kev": lambda: _update_kev(db, open_url, say), "epss": lambda: _update_epss(db, open_url, say)}.items():
            try:
                work()
            except Exception as err:
                errors.append(f"{name} was not updated: {_describe(err)}")
    return errors


# Versions


def _sign(one: Any, other: Any) -> int:
    return (one > other) - (one < other)


def _semver_key(version: str) -> tuple | None:
    match = SEMVER.fullmatch(version)
    if not match:
        return None
    # A number is before a text, and a version with such a part before the one without.
    early = tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in match[4].split(".")) if match[4] else ()
    return tuple(int(part or 0) for part in match.groups()[:3]), not early, early


def _stage(rest: str) -> tuple[int, int] | None:
    match = STAGE.fullmatch(rest)
    return (STAGES[match[1] and match[1].lower()], int(match[2] or 0)) if match else None


def _debian_key(text: str) -> tuple:
    """Of an upstream version or a revision: texts and numbers in turn. In a text a ~ is before its end, and letters are before other characters."""
    parts = re.findall(r"([^0-9]*)([0-9]*)", text)
    return tuple(((*(-1 if c == "~" else ord(c) + 256 * (not c.isalpha()) for c in letters), 0), int(digits or 0)) for letters, digits in parts)


def _compare_debian(one: str, other: str) -> int | None:
    matches = DEBIAN_VERSION.fullmatch(one), DEBIAN_VERSION.fullmatch(other)
    if None in matches:
        return None
    return _sign(*((int(match[1] or 0), _debian_key(match[2]), _debian_key(match[3] or "0")) for match in matches))


def _alpine_parts(version: str) -> list[tuple[str, str]]:
    """The kind and the text of each part. A few advisories have a version such as 1.9.5p2-r0, of which the end is not valid."""
    valid = ALPINE_VERSION.match(version)
    text = valid[0] if valid else ""
    return [*((part.lastgroup, part[part.lastgroup]) for part in ALPINE_PART.finditer(text)), ("end" if text == version else "invalid", "")]


def _compare_alpine(one: str, other: str) -> int | None:
    """By the order of apk-tools 3."""
    for (kind, text), (other_kind, other_text) in zip(_alpine_parts(one), _alpine_parts(other)):
        if "invalid" in (kind, other_kind):
            return None
        if kind != other_kind:
            for side, name, value in ((-1, kind, text), (1, other_kind, other_text)):
                if name == "suffix" and ALPINE_SUFFIXES.index(value) <= ALPINE_SUFFIXES.index("rc"):
                    return side
            return _sign(ALPINE_KINDS.index(other_kind), ALPINE_KINDS.index(kind))
        if text == other_text:
            continue
        if kind == "suffix":
            return _sign(ALPINE_SUFFIXES.index(text), ALPINE_SUFFIXES.index(other_text))
        # After the first number, one with a leading zero is compared as text.
        is_text = kind in ("letter", "commit") or (kind == "number" and "0" in (text[0], other_text[0]))
        if place := _sign(text, other_text) if is_text else _sign(int(text), int(other_text)):
            return place
    return 0


def _numbers(match: re.Match) -> list[int]:
    """Those of a match of NUMBERS. A zero at the end changes nothing."""
    parts = [int(part) for part in match[1].split(".")]
    while parts and not parts[-1]:
        parts.pop()
    return parts


def compare(order: str, one: str, other: str) -> int | None:
    """Below 0 when version `one` is before `other`, 0 when they are the same. None when that is not clear. `order` is an ecosystem or SEMVER."""
    if one == other:
        return 0
    if "0" in (one, other):
        # In an advisory it is before every version, also before 0.0.0-alpha.
        return 1 if other == "0" else -1
    if max(len(one), len(other)) > MAX_VERSION:
        return None
    distribution = order.partition(":")[0]
    if distribution in DISTRIBUTIONS:
        return (_compare_alpine if distribution == "Alpine" else _compare_debian)(one, other)
    if order == "SEMVER" or order in SEMVER_ECOSYSTEMS:
        keys = _semver_key(one), _semver_key(other)
        return None if None in keys else _sign(*keys)
    # PyPI, Maven and Packagist agree on this much: the first number that differs decides, whatever comes behind the numbers.
    # ponytail: with equal numbers, only the usual names of stages are compared, not others such as -jre. The rules of Maven and Composer would replace the None.
    matches = NUMBERS.fullmatch(one), NUMBERS.fullmatch(other)
    # The number before a ! is an epoch.
    if None in matches or any(match[2].startswith("!") for match in matches):
        return None
    if branches := [match[1].count(".") + 1 for match in matches if BRANCH.match(match[2])]:
        # The tip of the branch can be after every release of it, so only the numbers in its name decide.
        first, second = ([*map(int, match[1].split(".")), *[0] * min(branches)][: min(branches)] for match in matches)
        return _sign(first, second) or None
    numbers = [_numbers(match) for match in matches]
    if numbers[0] != numbers[1]:
        return _sign(*numbers)
    if matches[0][2] == matches[1][2]:
        return 0
    # Without the local part, as 1.0+cu118 has the code of 1.0.
    keys = (_version_key(one), _version_key(other)) if order == "PyPI" else (None, None)
    if None in keys:
        keys = _stage(matches[0][2]), _stage(matches[1][2])
    return None if None in keys else _sign(*keys)


def _in_range(order: str, version: str, events: list[dict[str, str]]) -> bool | None:
    """Whether the last event up to this version introduces the problem. None when that is not clear."""
    if not any("introduced" in event for event in events):
        return None
    passed = []
    for kind, bound in (item for event in events for item in event.items()):
        if kind not in ("introduced", "fixed", "last_affected"):
            return None
        place = compare(order, version, bound)
        if place is None:
            return None
        if place > 0 or (place == 0 and kind != "last_affected"):
            passed.append((kind, bound))
    last = None
    # Of two at the same version the end counts: one affected version can be both introduced and last_affected.
    for kind, bound in sorted(passed, key=lambda event: event[0] == "introduced"):
        place = 1 if last is None else compare(order, bound, last[1])
        if place is None:
            return None
        if place > 0:
            last = kind, bound
    return last is not None and last[0] == "introduced"


def _is_listed(order: str, version: str, listed: str) -> bool | None:
    """Whether both are the same version. None when it cannot be told."""
    place = compare(order, version, listed)
    if place is not None:
        return place == 0
    if order == "Packagist" and version.lower().startswith("dev-"):
        # A branch, of which nobody can tell what it has.
        return None
    # When not even their numbers are the same, it does not matter that nobody can tell which is later.
    matches = NUMBERS.fullmatch(version), NUMBERS.fullmatch(listed)
    return False if None in matches or (_numbers(matches[0]) != _numbers(matches[1]) and not any(BRANCH.match(match[2]) for match in matches)) else None


def is_affected(record: dict, ecosystem: str, name: str, version: str) -> bool | None:
    """Whether an advisory is about this version of a package. None when it cannot be told."""
    answers = []
    has_releases = ecosystem.partition(":")[0] in DISTRIBUTIONS
    for affected in record["affected"]:
        if _name(ecosystem, affected["package"]["name"]) != _name(ecosystem, name) or (has_releases and affected["package"]["ecosystem"] != ecosystem):
            continue
        in_list = {_is_listed(ecosystem, version, listed) for listed in affected["versions"]}
        answers.append(True if True in in_list else None if None in in_list else False)
        answers += [_in_range("SEMVER" if span["type"] == "SEMVER" else ecosystem, version, span["events"]) for span in affected["ranges"]]
        if not affected["ranges"] and not affected["versions"]:
            # Such as one that names only commits.
            answers.append(None)
    return True if True in answers else None if None in answers else False


# Scans


class Local:
    """Answers in place of OSV.dev, from the database. Sends nothing. What it cannot answer is in `errors` and `skipped` after the scan."""

    # As many packages as an SBOM lists, and details that take some seconds in all: there is no service to spare here.
    source = Source("the local advisory database", batches=50, lookups=10_000)

    def __init__(self) -> None:
        self.file = database_file()
        self.sources: dict[str, dict] = {}
        if os.path.isfile(self.file):
            with _connect(self.file) as db:
                self.sources = _sources(db)
        self.used: set[str] = set()
        # The packages of which the ecosystem is not in the database.
        self.missing: set[tuple[str, str, str]] = set()
        # The advisories of which it is not clear whether they are about a package.
        self.unjudged: dict[tuple[str, str, str], list[str]] = {}
        # When the time for questions is over, and the packages for which it was not enough.
        self.end: float | None = None
        self.late: set[tuple[str, str, str]] = set()

    def __call__(self, url: str, body: bytes | None = None) -> bytes:
        if url != QUERY_URL:
            return self._record(url.removeprefix(ADVISORY_URL))
        keys = [(q["package"]["ecosystem"], q["package"]["name"], q["version"]) for q in json.loads(body)["queries"]]
        # The database has all releases of a distribution as one ecosystem.
        self.used |= {ecosystem.partition(":")[0] for ecosystem, *_ in keys}
        self.missing |= {key for key in keys if key[0].partition(":")[0] not in self.sources}
        if self.missing.issuperset(keys):
            return json.dumps({"results": [{} for _ in keys]}).encode()
        with _connect(self.file) as db:
            return json.dumps({"results": [{"vulns": [{"id": advisory_id} for advisory_id in self._affecting(db, key)]} for key in keys]}).encode()

    def _affecting(self, db: sqlite3.Connection, key: tuple[str, str, str]) -> list[str]:
        self.end = self.end or time.monotonic() + SCAN_SECONDS
        ecosystem = key[0].partition(":")[0]
        if time.monotonic() > self.end:
            if ecosystem in self.sources:
                self.late.add(key)
            return []
        rows = db.execute("SELECT id, data FROM packages JOIN records USING (ecosystem, id) WHERE ecosystem = ? AND name = ? AND data IS NOT NULL ORDER BY id", (ecosystem, _name(*key[:2])))
        answers = {advisory_id: is_affected(json.loads(zlib.decompress(data)), *key) for advisory_id, data in rows}
        if unclear := [advisory_id for advisory_id, answer in answers.items() if answer is None]:
            self.unjudged[key] = unclear
        return [advisory_id for advisory_id, answer in answers.items() if answer]

    def _record(self, advisory_id: str) -> bytes:
        with _connect(self.file) as db:
            # With the ecosystems, as the key starts with them.
            rows = db.execute("SELECT data FROM records WHERE id = ? AND data IS NOT NULL AND ecosystem IN (SELECT name FROM sources)", (advisory_id,)).fetchall()
        records = [json.loads(zlib.decompress(data)) for data, in rows]
        # Each ecosystem has its own part of one that is about several.
        return json.dumps({**records[0], "affected": [affected for record in records for affected in record["affected"]]}).encode()

    @property
    def errors(self) -> list[str]:
        missing = [ecosystem.partition(":")[0] for ecosystem, *_ in self.missing]
        late = [f"{len(self.late)} package version(s) were not checked, because the limit for the local advisory database is {SCAN_SECONDS} seconds"] if self.late else []
        return late + [
            f"The local advisory database has no data for {name}, so {missing.count(name)} package version(s) were not checked. Run: openaunt advisories update --ecosystem {name}"
            for name in ECOSYSTEMS + DISTRIBUTIONS
            if name in missing
        ]

    @property
    def skipped(self) -> list[dict]:
        unread = [
            {"path": "advisories", "reason": f"{row['unread']} advisories for {name} could not be read as they are now in the last update, so a vulnerability can be missing. Each 'openaunt advisories update' tries again"}
            for name, row in self.sources.items()
            if row["unread"] and name in self.used
        ]
        return unread + [
            {"path": "advisories", "reason": f"{ecosystem} package {name} {version} could not be judged for {', '.join(ids[:5])}{f' and {len(ids) - 5} more' if len(ids) > 5 else ''}: the affected versions cannot be compared with it"}
            for (ecosystem, name, version), ids in sorted(self.unjudged.items())
        ]

    @property
    def old(self) -> list[str]:
        """What the scan used that is older than OLD_DAYS."""
        return [f"{name} ({row['ageDays']} days)" for name, row in self.sources.items() if row["ageDays"] >= OLD_DAYS and name in {*self.used, "kev", "epss"}]


def with_exploits(findings: list[dict]) -> list[dict]:
    """The findings, those about vulnerable packages with `exploit`: what KEV and EPSS say about their CVE ids. Without both lists they stay as they are."""
    if not any(f["kind"] == "sca" for f in findings) or not os.path.isfile(file := database_file()):
        return findings
    with _connect(file) as db:
        sources = _sources(db)
        if not {"kev", "epss"} <= sources.keys():
            return findings
        as_of = min(sources["kev"]["asOf"], sources["epss"]["asOf"])
        return [{**f, "exploit": {**_exploit(db, [f.get("advisory"), *f.get("aliases", []), *f.get("upstream", [])]), "asOf": as_of}} if f["kind"] == "sca" else f for f in findings]


def _exploit(db: sqlite3.Connection, ids: list[str | None]) -> dict:
    kev, scores = [], [(None, None)]
    for cve in ids:
        kev += db.execute("SELECT added, due, ransomware FROM kev WHERE cve = ?", (cve,))
        scores += db.execute("SELECT epss, percentile FROM epss WHERE cve = ?", (cve,))
    # Of several the one that ransomware uses, and then the one that was known first.
    added, due, ransomware = min(kev, key=lambda row: (not row[2], row[0]), default=(None, None, None))
    epss, percentile = max(scores, key=lambda score: -1 if score[0] is None else score[0])
    return {"kev": {"added": added, "due": due, "ransomware": bool(ransomware)} if kev else None, "epss": epss, "percentile": percentile}
