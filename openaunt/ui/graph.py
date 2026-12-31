"""Which package needs which, for each lock file of one scan: the way from what a project names itself to a vulnerable package. Without reading or writing anything."""

from collections import deque

from ..scanners.sbom import _reference
from .scans import LEVELS

# Of the packages that are shown at first, and of the ways to each of them. How many more there are is counted.
MAX_TARGETS = 100
MAX_PATHS = 5
# Of the packages in one way: it is cut in the middle. So the ways to one package are never more than the page draws.
MAX_LENGTH = 12
# Of one answer, whatever a lock file says.
MAX_NODES = 10_000
MAX_NEEDS = 50_000
RECORDED, NOT_RECORDED, OLDER = "recorded", "not_recorded", "older"

Package = tuple[str, str, str]


def _paths(target: int, nodes: list[dict], needed_by: list[list[int]]) -> tuple[list[dict], int]:
    """The shortest way to a package from each one that the project names itself, or that nothing in the file needs: the shortest MAX_PATHS, and how many more.
    Of a long one the middle is left out."""
    # The next one on the way to the target.
    after: dict[int, int | None] = {target: None}
    waiting, starts = deque([target]), []
    while waiting:
        number = waiting.popleft()
        if nodes[number]["direct"] or not needed_by[number]:
            starts.append(number)
            # What needs a package that the project names itself is of no use for its version. The target can be both.
            if number != target:
                continue
        for parent in needed_by[number]:
            if parent not in after:
                after[parent] = number
                waiting.append(parent)
    paths = []
    # In a circle that nothing leads into there is no start.
    for start in starts[:MAX_PATHS] or [target]:
        path, number = [], start
        while number is not None:
            path.append(number)
            number = after[number]
        left_out = max(0, len(path) - MAX_LENGTH)
        paths.append({"nodes": path[: MAX_LENGTH // 2] + path[-(MAX_LENGTH // 2) :] if left_out else path, "leftOut": left_out})
    return paths, max(0, len(starts) - MAX_PATHS)


def _limited(nodes: list[dict], targets: list[dict], needed_by: list[list[int]]) -> tuple[list[dict], list[dict], int]:
    """The nodes and the targets of an answer of a limited size, and how many packages it does not have. Those on a way to a target are always there, and then those where a way starts."""
    order = range(len(nodes))
    if len(nodes) > MAX_NODES:
        on_way = {i for target in targets for path in target["paths"] for i in path["nodes"]}
        order = sorted(order, key=lambda i: (i not in on_way, not nodes[i]["direct"] and bool(needed_by[i])))[:MAX_NODES]
    numbers = {i: number for number, i in enumerate(order)}
    room, shown = MAX_NEEDS, []
    for i in order:
        needs = nodes[i]["needs"]
        kept = [numbers[need] for need in needs or () if need in numbers][:room]
        room -= len(kept)
        more = len(needs or ()) - len(kept)
        shown.append({**nodes[i], "needs": needs and kept, **({"needsMore": more} if more else {})})
    moved = [{**target, "node": numbers[target["node"]], "paths": [{**path, "nodes": [numbers[i] for i in path["nodes"]]} for path in target["paths"]]} for target in targets]
    return shown, moved, len(nodes) - len(shown)


def _of_file(file: str, components: list[dict], rows: dict[Package, dict], wanted: Package | None, is_older: bool) -> dict:
    components = list({_reference(c): c for c in components}.values())
    names = [(c["ecosystem"], c["name"], c["version"]) for c in components]
    about = {"file": file, "packages": len(components), "vulnerable": sum(rows.get(name, {}).get("vulnerabilities", 0) > 0 for name in names)}
    if not any("dependsOn" in c for c in components):
        return {**about, "status": OLDER if is_older else NOT_RECORDED, "nodes": [], "moreNodes": 0, "targets": [], "moreTargets": 0}
    numbers = {_reference(c): i for i, c in enumerate(components)}
    nodes, needed_by = [], [[] for _ in components]
    for i, c in enumerate(components):
        needs = [numbers[reference] for reference in c["dependsOn"] if reference in numbers] if "dependsOn" in c else None
        for need in needs or ():
            needed_by[need].append(i)
        row = rows.get(names[i], {})
        nodes.append({
            **{key: c[key] for key in ("ecosystem", "name", "version", "direct", "dev")},
            "level": row.get("level"),
            "advisories": row.get("vulnerabilities", 0),
            # None when the file does not say it. That is not the same as none.
            "needs": needs,
            **({"notListed": c["dependsOnMissing"]} if c.get("dependsOnMissing") else {}),
        })
    if wanted:
        targets = [i for i, name in enumerate(names) if name == wanted]
    else:
        targets = sorted((i for i, node in enumerate(nodes) if node["advisories"]), key=lambda i: (LEVELS.index(nodes[i]["level"]), names[i]))
    shown = []
    for target in targets[:MAX_TARGETS]:
        paths, more = _paths(target, nodes, needed_by)
        shown.append({"node": target, "paths": paths, "morePaths": more})
    nodes, shown, more_nodes = _limited(nodes, shown, needed_by)
    return {**about, "status": RECORDED, "nodes": nodes, "moreNodes": more_nodes, "targets": shown, "moreTargets": len(targets) - len(shown)}


def dependency_graph(components: list[dict], rows: list[dict], has_relations: bool, wanted: Package | None = None) -> list[dict]:
    """One graph for each lock file, those with the most vulnerable packages first. `rows` are the vulnerable packages, as package_rows() gives them, and `has_relations` is
    whether the scan is of a version that stores what a package needs. With `wanted` the targets are that package, and only files that have it are there."""
    files: dict[str, list[dict]] = {}
    for component in components:
        files.setdefault(component["file"], []).append(component)
    known = {(row["ecosystem"], row["name"], row["version"]): row for row in rows}
    is_older = not has_relations and not any("dependsOn" in c for c in components)
    graphs = [_of_file(file, mine, known, wanted, is_older) for file, mine in files.items() if not wanted or any((c["ecosystem"], c["name"], c["version"]) == wanted for c in mine)]
    return sorted(graphs, key=lambda graph: (-graph["vulnerable"], graph["status"] != RECORDED, graph["file"]))
