"""A software bill of materials, from the lock files of a repository."""

import json
import re
import tomllib
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import quote, urlsplit

from .. import __version__
from ..secretscan import redact_secrets
from . import tracked_texts
from .complexity import ParserError
from .dependencies import COPYLEFT, INDEX_OPTION, MAX_LOCK_BYTES, LockReader, Package, PackageIndex, _distinct, _fetch, _Graph, _graph, _groups, _is_npm, _is_permissive, _is_public_source, _is_pypi, _logical_lines, _look_up, _parse, _parser, _preference, _pypi_name, _read_manifests, _related, _relation_fields, _vulnerability, not_judged, resolve_with_index
from .docstrings import VENDORED, Budget, limited
from .sast import TOO_MUCH_WORK, TooManySteps, visible

MAX_TEXT = 200
MAX_SUMMARY = 1000
# Of the aliases and the fixed versions of one advisory.
MAX_LISTED = 50
# Of a repository, for the memory they take.
MAX_COMPONENTS = 50_000
MAX_URL = 1000
# By the key of a source in uv.lock, or its type in poetry.lock.
SOURCES = {"git": "git", **dict.fromkeys(["path", "directory", "editable", "virtual", "file"], "file")}
# Without anything that can be a user name or a password, which ends in an @.
HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?")
URL_PATH = re.compile(r"(?:/(?:@|%40)?(?:[\w.~+-]|%2[Ff])*+)*+", re.ASCII)
# The parts of a path that can be a token, as some registries have.
LONG_PART = re.compile(r"[A-Za-z0-9]{12,}+")
COMMIT = re.compile(r"[0-9a-f]{7,64}")
# The older field "direct" by the relation of a package. None, because it always meant that the files do not tell.
DIRECT = {"direct": True, "transitive": False, "unknown": None}


def shown(text: str, limit: int) -> str:
    """`text` from the repository or the network with visible markers for its control characters, in at most `limit` characters."""
    text = visible(text[: limit + 1])
    return text if len(text) <= limit else text[: limit - 1] + "…"


# Where a package comes from


def _is_token_like(part: str) -> bool:
    return not part.isdigit() and (not part.isalpha() or (len(part) >= 20 and not part.islower()))


def _address(url: Any) -> str | None:
    """`url` without user name, password, query and fragment. None when it has no host, or when its path can hold a secret."""
    try:
        parts = urlsplit(url if isinstance(url, str) and len(url) <= MAX_URL else "")
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return None
    if not parts.scheme or not HOST.fullmatch(host) or not URL_PATH.fullmatch(parts.path) or any(map(_is_token_like, LONG_PART.findall(parts.path))):
        return None
    address = f"{parts.scheme}://{host}{f':{port}' if port else ''}{parts.path}"
    return address if redact_secrets(address) == address else None


def _qualifier(name: str, address: str | None) -> str | None:
    """https://github.com/package-url/purl-spec has this list of names."""
    return address and f"{name}={quote(address, safe=':/')}"


def _git_qualifier(url: Any, commit: Any) -> str | None:
    address = _address(url)
    if not address:
        return None
    at = f"@{commit}" if isinstance(commit, str) and COMMIT.fullmatch(commit) else ""
    return _qualifier("vcs_url", ("" if address.startswith("git+") else "git+") + address + at)


def _fragment(url: Any) -> str:
    return url.rpartition("#")[2] if isinstance(url, str) else ""


# What the parsers of dependencies.py leave out. Each function gives where the packages that are not from the public
# registry come from, as [name, version, source, qualifier of the package URL].


def _npm_source(name: str, url: Any) -> tuple[str, str | None]:
    text = url if isinstance(url, str) else ""
    if text.startswith(("git+", "git:", "github:")):
        return "git", _git_qualifier(text, _fragment(text))
    if text.startswith("file:"):
        return "file", None
    address = _address(text)
    # As in https://npm.example.com/a/-/a-1.0.0.tgz.
    registry, found, _ = (address or "").partition(f"/{name}/-/")
    return "other", _qualifier("repository_url", registry) if found else _qualifier("download_url", address)


def _npm_sources(text: str, budget: Budget) -> Iterator[list]:
    lock = json.loads(text)
    if "packages" not in lock:
        yield from _npm_tree_sources(lock.get("dependencies", {}), budget)
        return
    for path, entry in lock["packages"].items():
        budget.spend()
        if isinstance(entry, dict) and not _is_npm(entry.get("resolved")):
            name = entry.get("name") or path.rpartition("node_modules/")[2]
            yield [name, entry.get("version"), *_npm_source(name, entry["resolved"])]


def _npm_tree_sources(tree: dict, budget: Budget) -> Iterator[list]:
    trees = [tree]
    while trees:
        for name, entry in trees.pop().items():
            budget.spend()
            if not _is_npm(entry.get("resolved")):
                yield [name, entry.get("version"), *_npm_source(name, entry["resolved"])]
            if "dependencies" in entry:
                trees.append(entry["dependencies"])


def _toml_source(source: dict) -> tuple[str, str | None]:
    kind = source.get("type") or next((key for key in source if key in SOURCES), "")
    if kind == "git":
        # uv puts the commit after a #, and poetry in a field.
        url = source.get("url") or source.get("git")
        return "git", _git_qualifier(url, source.get("resolved_reference") or _fragment(url))
    if "registry" in source or kind == "legacy":
        return "other", _qualifier("repository_url", _address(source.get("registry") or source.get("url")))
    return SOURCES.get(kind, "other"), None if kind in SOURCES else _qualifier("download_url", _address(source.get("url")))


@limited
def _toml_sources(text: str) -> tuple[None, list]:
    budget, sources = Budget(), []
    for entry in tomllib.loads(text.replace("\r\n", "\n")).get("package", []):
        budget.spend()
        source = entry.get("source", {})
        if not _is_public_source(source):
            sources.append([_pypi_name(entry["name"]), entry.get("version"), *_toml_source(source)])
    return None, sources


def _pipfile_sources(text: str, budget: Budget) -> Iterator[list]:
    lock = json.loads(text)
    indexes = {source.get("name"): source.get("url") for source in lock.get("_meta", {}).get("sources", [])}
    # An entry without an index comes from the first one.
    first = next(iter(indexes.values()), None)
    for section in ("default", "develop"):
        for name, entry in lock.get(section, {}).items():
            budget.spend()
            if "git" in entry:
                source = "git", _git_qualifier(entry["git"], entry.get("ref"))
            elif entry.keys() & {"path", "file"}:
                source = "file", None
            else:
                url = indexes.get(entry["index"]) if "index" in entry else first
                if _is_pypi(url):
                    continue
                source = "other", _qualifier("repository_url", _address(url))
            yield [_pypi_name(name), (entry.get("version") or "").removeprefix("=="), *source]


def _requirement_sources(text: str, packages: list[Package], budget: Budget) -> Iterator[list]:
    # The last one counts for the whole file.
    index = None
    for _, line in _logical_lines(text):
        budget.spend()
        option = INDEX_OPTION.match(line)
        index = option[1] if option else index
    qualifier = _qualifier("repository_url", _address(index))
    yield from ([package.name, package.version, "other", qualifier] for package in packages)


# What is known about the sources of the packages of a file, by name and version.
Sources = dict[tuple[str, str], tuple[str, str | None]]


def _sources(file: str, text: str, packages: list[Package], parser: LockReader) -> Sources:
    name = file.rpartition("/")[2]
    elsewhere = [package for package in packages if not package.public]
    budget = Budget()
    try:
        if name == "package-lock.json":
            found = _npm_sources(text, budget)
        elif name == "Pipfile.lock":
            found = _pipfile_sources(text, budget) if elsewhere else []
        elif name.endswith(".lock"):
            reason, found = parser.once("sources", file, lambda: parser.run(_toml_sources, text))
            if reason:
                raise TooManySteps
        else:
            found = _requirement_sources(text, elsewhere, budget) if elsewhere else []
        sources: Sources = {}
        for name, version, source, qualifier in found:
            sources.setdefault((name, version), (source, qualifier))
        return sources
    except TooManySteps:
        raise
    except Exception:
        # The parser of dependencies.py made sense of the packages, so only this is unknown.
        return {}


# Components


def _purl(package: Package, qualifier: str | None) -> str | None:
    """https://github.com/package-url/purl-spec. None for a package of unknown origin: without a qualifier it would be that of the public registry."""
    if not package.public and not qualifier:
        return None
    kind = "npm" if package.ecosystem == "npm" else "pypi"
    return f"pkg:{kind}/{quote(package.name, safe='/')}@{quote(package.version, safe='')}".removesuffix("@") + ("" if package.public else f"?{qualifier}")


def _licence_class(licence: str | None) -> str:
    permissive = _is_permissive(licence) if licence else None
    if permissive:
        return "permissive"
    return "copyleft" if permissive is False and COPYLEFT.search(licence) else "unknown"


def _component(file: str, package: Package, sources: Sources) -> dict:
    licence = (package.licence or "").strip() or None
    # A private registry counts as "other", because its packages are not the public ones of the same name.
    source, qualifier = ("registry", None) if package.public else sources.get((package.name, package.version), ("other", None))
    return {
        "name": package.name,
        "version": package.version,
        "ecosystem": package.ecosystem,
        "purl": _purl(package, qualifier),
        "licence": licence and shown(licence, MAX_TEXT),
        "licenceClass": _licence_class(licence),
        **({"licenceSource": package.licence_source} if package.licence_source else {}),
        "dev": package.dev,
        **_relation_fields(package),
        "direct": DIRECT[package.relation],
        "source": source,
        "file": file,
        "line": package.line,
        "vulnerabilities": [],
    }


def _read_locks(root: str, parser: LockReader, skipped: list[dict]) -> Iterator[tuple[str, list[Package], Sources, _Graph]]:
    """Each lock file with its packages, their sources and how they depend on each other."""
    room = MAX_COMPONENTS
    for file, reason, text in tracked_texts(root, lambda name: _parser(name) is not None, MAX_LOCK_BYTES):
        # Not those that are generated, as in the other scanners: every lock file is.
        reason = "vendored" if VENDORED.search(file) else reason
        notes = [reason] if reason else []
        if not reason:
            try:
                entries, notes = _parse(file, text, parser)
                packages = _distinct(entries)
                if len(packages) > room:
                    notes = [*notes, f"{len(packages) - room} more packages are not listed, because the limit is {MAX_COMPONENTS}"]
                    packages = packages[:room]
                yield file, packages, _sources(file, text, packages, parser), _graph(file, text, entries, parser)
                room -= len(packages)
            except TooManySteps:
                notes = [TOO_MUCH_WORK]
            except ParserError as err:
                notes = [str(err)]
            except Exception:
                notes = ["malformed"]
        skipped += [{"path": file, "reason": note} for note in notes]


def _vulnerabilities(file: str, package: Package, found: dict, advisories: dict) -> list[dict]:
    ids = found.get(package.key, []) if package.public else []
    result = []
    for group in _groups(ids, advisories):
        names = sorted(group, key=_preference)
        known = [advisories[name] for name in names if name in advisories]
        finding = _vulnerability(file, package, group, bool((group & set(ids)) - advisories.keys()), advisories)
        fixed = dict.fromkeys(version for advisory in known for version in advisory.fixed.get((package.ecosystem, package.name), []))
        result.append(
            {
                "id": names[0],
                "aliases": names[1 : MAX_LISTED + 1],
                "severity": finding["severity"],
                "summary": shown(next((advisory.summary for advisory in known if advisory.summary), ""), MAX_SUMMARY),
                "fixed": [shown(version, MAX_TEXT) for version in list(fixed)[:MAX_LISTED]],
                "malicious": any(name.startswith("MAL-") for name in names),
            }
        )
    return sorted(result, key=lambda vulnerability: _preference(vulnerability["id"]))


def build_sbom(root: str, offline: bool = True, transport: Callable[[str, bytes | None], bytes] | None = None, index: PackageIndex | None = None, reader: LockReader | None = None) -> dict:
    """The packages in the lock files of a repository. With an `index`, also those of the requirements that it resolves, as in dependencies.py.
    The functions of one scan share a `reader`.

    Unless `offline`, sends the names and versions of those from the public registries to OSV.dev, through `transport`
    when there is one, and adds their known vulnerabilities.
    """
    skipped: list[dict] = []
    errors: list[str] = []
    pairs: list[tuple[Package, dict]] = []
    with reader or LockReader() as parser:
        locks = list(_read_locks(root, parser, skipped))
        graphs = {file: graph for file, _, _, graph in locks}
        skipped += _read_manifests(root, graphs, parser)
        files = {file: _related(packages, graph) for file, packages, _, graph in locks}
        skipped += [{"path": file, "reason": graph.problem} for file, graph in graphs.items() if graph.problem]
        if index:
            files, skipped = resolve_with_index(root, files, graphs, skipped, index, parser)
        else:
            skipped += not_judged(files, graphs)
    origins = {file: sources for file, _, sources, _ in locks}
    for file, packages in files.items():
        pairs += [(package, _component(file, package, origins.get(file, {}))) for package in packages]

    keys = sorted({package.key for package, _ in pairs if package.public and package.version})
    if offline:
        skipped.append({"path": "OSV.dev", "reason": "offline, so known vulnerabilities were not looked up"})
    elif keys:
        found, advisories, left_out, errors = _look_up(keys, transport or _fetch)
        skipped += [{"path": "OSV.dev", "reason": reason} for reason in left_out]
        for package, component in pairs:
            component["vulnerabilities"] = _vulnerabilities(component["file"], package, found, advisories)
    components = sorted((component for _, component in pairs), key=lambda c: (c["file"], c["line"], c["name"], c["version"], c["source"]))
    return {"components": components, "skipped": skipped, "errors": errors}


def summarise_sbom(components: list[dict]) -> dict:
    """The numbers for a page. A package version counts once for each lock file it is in."""
    direct = Counter(component["direct"] for component in components)
    vulnerabilities = [component["vulnerabilities"] for component in components]
    return {
        "total": len(components),
        "direct": direct[True],
        "transitive": direct[False],
        "directUnknown": direct[None],
        "byEcosystem": dict(sorted(Counter(component["ecosystem"] for component in components).items())),
        "byLicenceClass": {name: sum(component["licenceClass"] == name for component in components) for name in ("permissive", "copyleft", "unknown")},
        "dev": sum(component["dev"] for component in components),
        "vulnerable": sum(bool(found) for found in vulnerabilities),
        "malicious": sum(any(vulnerability["malicious"] for vulnerability in found) for found in vulnerabilities),
    }


# CycloneDX

CYCLONEDX_SEVERITY = {"critical": "critical", "major": "high", "minor": "medium"}
SEVERITIES = list(CYCLONEDX_SEVERITY)
OSV_PAGE = "https://osv.dev/vulnerability/"


def bom(spec_version: str, name: str, version: str | None, serial_number: str | None, timestamp: str | None, components: list[dict]) -> dict:
    """The parts that every CycloneDX document of OpenAunt has."""
    return {
        "$schema": f"http://cyclonedx.org/schema/bom-{spec_version}.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": serial_number or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            **({"timestamp": timestamp} if timestamp else {}),
            "tools": {"components": [{"type": "application", "name": "OpenAunt", "version": __version__}]},
            "component": {"type": "application", "name": shown(name, MAX_TEXT), **({"version": shown(version, MAX_TEXT)} if version else {})},
        },
        "components": components,
    }


def _reference(component: dict) -> str:
    return component["purl"] or f"{component['ecosystem']}:{component['name']}@{component['version']}:{component['source']}"


def _cyclonedx_component(reference: str, same: list[dict]) -> dict:
    """Of the components with this reference, which are in several lock files. It is optional only when all of them say so."""
    component = same[0]
    names = sorted({c["licence"] for c in same if c["licence"]})
    # Anything else is not an SPDX expression, and the schema has another place for it, as it has for more than one.
    is_expression = len(names) == 1 and _is_permissive(names[0]) is not None and names[0].upper() != "UNLICENSED"
    licences = [{"expression": name} if is_expression else {"license": {"name": name}} for name in names]
    resolved = component.get("resolved") if all("resolved" in c for c in same) else None
    properties = [{"name": f"openaunt:resolved:{key}", "value": str(value)} for key, value in (resolved or {}).items()]
    if conflict := next((c["conflict"] for c in same if "conflict" in c), None):
        more = f", and {conflict['more']} more" if conflict["more"] else ""
        properties.append({"name": "openaunt:conflict", "value": f"{conflict['why']}: " + ", ".join(f"{r['requirement']} ({r['by']})" for r in conflict["requirements"]) + more})
    return {
        "type": "library",
        "bom-ref": reference,
        "name": component["name"],
        # Without one when the requirements for it conflict.
        **({"version": component["version"]} if component["version"] else {}),
        **({"purl": component["purl"]} if component["purl"] else {}),
        "scope": "optional" if all(c["dev"] for c in same) else "required",
        **({"licenses": licences} if licences else {}),
        # That no lock file has this version, and what does not agree with it.
        **({"properties": properties} if properties else {}),
    }


def _all_vulnerabilities(same: list[dict]) -> list[dict]:
    """Each vulnerability of these components once, as severe as in the one where it is worst."""
    found: dict[str, dict] = {}
    for vulnerability in (vulnerability for component in same for vulnerability in component["vulnerabilities"]):
        known = found.setdefault(vulnerability["id"], vulnerability)
        if SEVERITIES.index(vulnerability["severity"]) < SEVERITIES.index(known["severity"]):
            found[vulnerability["id"]] = vulnerability
    return list(found.values())


def _cyclonedx_vulnerability(reference: str, vulnerability: dict) -> dict:
    references = [{"id": alias, "source": {"name": "OSV", "url": OSV_PAGE + alias}} for alias in vulnerability["aliases"]]
    return {
        "id": vulnerability["id"],
        "source": {"name": "OSV", "url": OSV_PAGE + vulnerability["id"]},
        **({"references": references} if references else {}),
        "ratings": [{"source": {"name": "OpenAunt"}, "severity": CYCLONEDX_SEVERITY[vulnerability["severity"]], "method": "other"}],
        "description": vulnerability["summary"],
        **({"recommendation": f"Fixed in {', '.join(vulnerability['fixed'])}."} if vulnerability["fixed"] else {}),
        "affects": [{"ref": reference}],
    }


def to_cyclonedx(components: list[dict], name: str, version: str | None = None, *, serial_number: str | None = None, timestamp: str | None = None) -> dict:
    """A CycloneDX 1.5 document about the repository `name`. `serial_number` has the form urn:uuid:..., and is random by default."""
    # References have to be unique, and a package can be in several lock files.
    distinct: dict[str, list[dict]] = {}
    for component in components:
        distinct.setdefault(_reference(component), []).append(component)
    ordered = sorted(distinct.items())
    document = bom("1.5", name, version, serial_number, timestamp, [_cyclonedx_component(reference, same) for reference, same in ordered])
    vulnerabilities = [_cyclonedx_vulnerability(reference, vulnerability) for reference, same in ordered for vulnerability in _all_vulnerabilities(same)]
    return {**document, **({"vulnerabilities": vulnerabilities} if vulnerabilities else {})}
