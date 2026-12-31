"""Additional dependency readers. All run inside LockReader's time-limited parser process."""

import json
import re
import tomllib
from io import StringIO

from .dependencies import MAX_GRAPH_PACKAGES, Package, _checked, _is_at, _package


def _finish(rows: list[Package | None], notes: list[str]) -> tuple[list[Package], list[str]]:
    packages, skipped = _checked(rows)
    return packages, notes + skipped


def cargo(text: str):
    entries = tomllib.loads(text)["package"]
    lines = iter(i for i, line in enumerate(StringIO(text), 1) if line.strip().startswith("[[package]]"))
    rows = []
    for entry in entries:
        line = next(lines, 1)
        if len(rows) >= MAX_GRAPH_PACKAGES:
            return _finish(rows, ["Cargo package limit reached"])
        # Cargo omits source for workspace and path packages, including the project itself.
        if "source" not in entry:
            continue
        public = entry["source"] in ("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/")
        rows.append(_package("crates.io", entry.get("name"), entry.get("version"), line, public=public))
    return _finish(rows, [])


def go_mod(text: str):
    """Read declared requirements only. go.sum also contains old and unused versions."""
    block = None
    requirements, replacements = [], set()
    for number, raw in enumerate(StringIO(text), 1):
        code, _, comment = raw.partition("//")
        words = code.split()
        if not words:
            continue
        if words == [")"]:
            block = None
            continue
        kind = block or words.pop(0)
        if words == ["("]:
            block = kind
            continue
        if len(requirements) + len(replacements) >= MAX_GRAPH_PACKAGES:
            raise ValueError("too many module directives")
        if kind == "replace":
            if "=>" not in words:
                raise ValueError("invalid replacement")
            old = words[:words.index("=>")]
            replacements.add((old[0].strip('"'), old[1] if len(old) > 1 else None))
        elif kind == "require":
            if len(words) != 2 or not words[1].startswith("v"):
                raise ValueError("invalid module requirement")
            requirements.append((words[0].strip('"'), words[1], number, comment.strip().split()[:1] == ["indirect"]))
    if block:
        raise ValueError("unterminated directive")
    rows = []
    for name, version, line, indirect in requirements:
        if (name, None) in replacements or (name, version) in replacements:
            continue
        rows.append(_package("Go", name, version[1:], line, public=False, unverified=True,
                             relation="transitive" if indirect else "direct"))
    omitted = len(requirements) - len(rows)
    return _finish(rows, [f"{omitted} replaced module(s) omitted"] if omitted else [])


def gradle(text: str):
    rows = []
    for number, raw in enumerate(StringIO(text), 1):
        line = raw.strip()
        if not line or line.startswith(("#", "empty=")):
            continue
        if len(rows) >= MAX_GRAPH_PACKAGES:
            return _finish(rows, ["Gradle package limit reached"])
        coordinate, sep, _ = line.partition("=")
        name, _, version = coordinate.rpartition(":")
        rows.append(_package("Maven", name, version, number, public=False, unverified=True) if sep else None)
    return _finish(rows, [])


def composer(text: str):
    entries = json.loads(text)
    lines = {}
    for number, line in enumerate(StringIO(text), 1):
        for match in re.finditer(r'"name"\s*:\s*"([a-z0-9_.-]+/[a-z0-9_.-]+)"', line):
            lines.setdefault(match[1], number)
    rows = []
    for group in ("packages", "packages-dev"):
        for entry in entries.get(group, []):
            if len(rows) >= MAX_GRAPH_PACKAGES:
                return _finish(rows, ["Composer package limit reached"])
            name = entry.get("name", "")
            version = entry.get("version", "").removeprefix("v")
            dist = entry.get("dist", {})
            # A GitHub archive is common on Packagist but does not prove registry origin.
            url = dist.get("url", "")
            candidate = bool(url) and dist.get("type") in ("zip", "tar") and _is_at(url, "api.github.com", "codeload.github.com", "repo.packagist.org")
            licences = entry.get("license", [])
            licence = " OR ".join(licences) if isinstance(licences, list) else licences
            rows.append(_package("Packagist", name, version, lines.get(name, 1), dev=group == "packages-dev",
                                 public=False, unverified=candidate, has_licences=True, licence=licence if isinstance(licence, str) else None))
    return _finish(rows, [])


def _yaml(text: str):
    """Only scalar strings, sequences and mappings. Reject aliases and duplicate keys."""
    import yaml

    class Loader(yaml.BaseLoader):
        count = depth = 0

        def compose_node(self, parent, index):
            self.count += 1
            self.depth += 1
            if self.count > 500_000 or self.depth > 50 or self.check_event(yaml.AliasEvent):
                raise ValueError("unsupported YAML structure")
            node = super().compose_node(parent, index)
            self.depth -= 1
            return node

        def construct_mapping(self, node, deep=False):
            result = super().construct_mapping(node, deep)
            if len(result) != len(node.value):
                raise ValueError("duplicate keys")
            return result

    loader = Loader(text)
    try:
        node = loader.get_single_node()
        data = loader.construct_document(node)
        lines = {key.value: key.start_mark.line + 1 for key, _ in node.value}
        if "packages" in data:
            packages = next(value for key, value in node.value if key.value == "packages")
            lines = {key.value: key.start_mark.line + 1 for key, _ in packages.value}
        return data, lines
    finally:
        loader.dispose()


def pnpm(text: str):
    data, lines = _yaml(text)
    if data.get("lockfileVersion", "").split(".")[0] not in ("6", "9"):
        return [], ["unsupported pnpm lockfile version, expected 6 or 9"]
    rows = []
    for key, entry in data.get("packages", {}).items():
        if len(rows) >= MAX_GRAPH_PACKAGES:
            return _finish(rows, ["pnpm package limit reached"])
        name, _, version = key.removeprefix("/").partition("(")[0].rpartition("@")
        source = entry.get("resolution", {})
        url = source.get("tarball") or source.get("registry")
        external = any(k in source for k in ("type", "directory", "repo", "commit"))
        public = not external and bool(url) and _is_at(url, "registry.npmjs.org")
        unknown = not external and not url and bool(source.get("integrity"))
        rows.append(_package("npm", name, version, lines[key], public=public, unverified=unknown, dev=entry.get("dev") == "true"))
    return _finish(rows, [])


def yarn_modern(text: str):
    data, lines = _yaml(text)
    if "__metadata" not in data or len(data) == 1:
        return [], ["unsupported or empty Yarn lockfile"]
    rows, skipped = [], 0
    for key, entry in data.items():
        if key == "__metadata":
            continue
        if len(rows) >= MAX_GRAPH_PACKAGES:
            return _finish(rows, ["Yarn package limit reached"])
        target = entry.get("resolution", "")
        name, sep, version = target.partition("@npm:")
        if not sep or version != entry.get("version"):
            skipped += 1
            continue
        rows.append(_package("npm", name, version, lines[key], public=False, unverified=True))
    return _finish(rows, [f"{skipped} workspace or nonstandard Yarn entries omitted"] if skipped else [])


PARSERS = {"Cargo.lock": cargo, "go.mod": go_mod, "composer.lock": composer,
           "gradle.lockfile": gradle, "pnpm-lock.yaml": pnpm}
