"""Which package needs which: the ways to the vulnerable ones."""

import json
import unittest
from operator import itemgetter

from openaunt.ui.graph import MAX_LENGTH, MAX_NEEDS, MAX_NODES, MAX_PATHS, MAX_TARGETS, dependency_graph
from openaunt.ui.scans import package_rows
from test_ui_scans import OFF, ScanTestCase

PATH_NODES = itemgetter("nodes")


def component(name, *needs, direct=False, file="package-lock.json", **more):
    return {"ecosystem": "npm", "name": name, "version": "1", "purl": f"pkg:npm/{name}@1", "source": "registry", "file": file, "line": 1, "direct": direct, "dev": False, "vulnerabilities": [], "dependsOn": [f"pkg:npm/{n}@1" for n in needs], **more}


def vulnerable(name, level="high"):
    return {"ecosystem": "npm", "name": name, "version": "1", "level": level, "vulnerabilities": 2}


class GraphTest(unittest.TestCase):
    def ways(self, components, *names, **more):
        [graph] = dependency_graph(components, [vulnerable(name) for name in names], True, **more)
        return [([[graph["nodes"][i]["name"] for i in path] for path in map(PATH_NODES, target["paths"])], target["morePaths"]) for target in graph["targets"]]

    def test_the_shortest_way_from_each_direct_package(self):
        found = [component("a", "b", "x", direct=True), component("b", "x"), component("c", "b", direct=True), component("x", "d"), component("d")]
        self.assertEqual(self.ways(found, "x"), [([["a", "x"], ["c", "b", "x"]], 0)])
        # One that is direct has itself as a way, and those that need it as well.
        self.assertEqual(self.ways([component("a", "b", direct=True), component("b", direct=True)], "b"), [([["b"], ["a", "b"]], 0)])
        # Without the direct ones it starts where nothing leads to.
        self.assertEqual(self.ways([component("a", "b", direct=None), component("b", direct=None)], "b"), [([["a", "b"]], 0)])

    def test_circles_end(self):
        self.assertEqual(self.ways([component("a", "b"), component("b", "a")], "a"), [([["a"]], 0)])
        self.assertEqual(self.ways([component("r", "a", direct=True), component("a", "b"), component("b", "a")], "b"), [([["r", "a", "b"]], 0)])

    def test_limits_say_what_is_left_out(self):
        many = [component(f"d{i}", "x", direct=True) for i in range(MAX_PATHS + 3)] + [component("x")]
        [(paths, more)] = self.ways(many, "x")
        self.assertEqual((len(paths), more), (MAX_PATHS, 3))
        names = [f"p{i}" for i in range(MAX_TARGETS + 2)]
        [graph] = dependency_graph([component(name, "p0") for name in names], [vulnerable(name, "low" if name != "p7" else "critical") for name in names], True)
        self.assertEqual((len(graph["targets"]), graph["moreTargets"], graph["nodes"][graph["targets"][0]["node"]]["name"]), (MAX_TARGETS, 2, "p7"))

    def test_a_long_chain_is_cut_in_the_middle(self):
        chain = [component(f"n{i}", *([f"n{i + 1}"] if i < 29 else []), direct=i == 0) for i in range(30)]
        [graph] = dependency_graph(chain, [vulnerable("n29")], True)
        [path] = graph["targets"][0]["paths"]
        half = MAX_LENGTH // 2
        self.assertEqual(([graph["nodes"][i]["name"] for i in path["nodes"]], path["leftOut"]), ([f"n{i}" for i in (*range(half), *range(30 - half, 30))], 30 - MAX_LENGTH))

    def test_the_answer_has_a_limit(self):
        size = MAX_NODES + 3_000
        chain = [component(f"n{i}", *([f"n{i + 1}"] if i < size - 1 else []), direct=i == 0) for i in range(size)]
        [graph] = dependency_graph(chain, [vulnerable(f"n{size - 1 - i}") for i in range(100)], True)
        self.assertEqual((graph["packages"], len(graph["nodes"]), graph["moreNodes"], len(graph["targets"])), (size, MAX_NODES, 3_000, 100))
        self.assertLess(len(json.dumps(graph)), 5_000_000)
        # The ways to the vulnerable ones are always there, and a need that is not says so.
        first = graph["targets"][0]["paths"][0]
        self.assertEqual((graph["nodes"][first["nodes"][0]]["name"], graph["nodes"][first["nodes"][-1]]["advisories"]), ("n0", 2))
        self.assertTrue(all(i < MAX_NODES for node in graph["nodes"] for i in node["needs"]))
        self.assertEqual(sum(node.get("needsMore", 0) for node in graph["nodes"]) + sum(len(node["needs"]) for node in graph["nodes"]), sum(len(chain[int(node["name"][1:])]["dependsOn"]) for node in graph["nodes"]))
        names = [f"m{i}" for i in range(400)]
        [graph] = dependency_graph([component(name, *names) for name in names], [], True)
        self.assertEqual(sum(len(node["needs"]) for node in graph["nodes"]), MAX_NEEDS)

    def test_the_vulnerable_ones_of_each_file_are_counted(self):
        silent = [{key: value for key, value in component(name, file="yarn.lock").items() if key != "dependsOn"} for name in ("x", "y")]
        graphs = dependency_graph([component("x"), component("a", "x"), *silent], [vulnerable("x"), vulnerable("y")], True)
        self.assertEqual([(g["file"], g["vulnerable"], g["status"]) for g in graphs], [("yarn.lock", 2, "not_recorded"), ("package-lock.json", 1, "recorded")])

    def test_what_a_file_does_not_say_is_not_made_up(self):
        silent = component("s", file="yarn.lock")
        del silent["dependsOn"]
        half = component("h")
        del half["dependsOn"]
        graphs = dependency_graph([component("a", "gone", dependsOnMissing=1), half, silent], [], True)
        self.assertEqual([(g["file"], g["status"], len(g["nodes"])) for g in graphs], [("package-lock.json", "recorded", 2), ("yarn.lock", "not_recorded", 0)])
        self.assertEqual([(n["needs"], n.get("notListed")) for n in graphs[0]["nodes"]], [([], 1), (None, None)])
        self.assertEqual([g["status"] for g in dependency_graph([silent], [], False)], ["older"])
        self.assertEqual(package_rows([], {}), [])


class EndpointTest(ScanTestCase):
    def test_the_graph_of_a_scan(self):
        entry = {"version": "1.0.0", "license": "MIT"}
        lock = {"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "*"}}, "node_modules/a": {**entry, "dependencies": {"b": "*"}}, "node_modules/b": entry}}
        d = self.dashboard()
        repo = d.add(self.temp_repo({"package-lock.json": json.dumps(lock), "yarn.lock": '# yarn lockfile v1\n\nc@*:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/c/-/c-1.0.0.tgz"\n'}))
        run = d.run(repo, OFF)
        url = f"/repos/{repo['id']}/scans/{run['id']}/graph"
        answer = d.get(url)
        self.assertEqual([(f["file"], f["status"], f["packages"], f["vulnerable"]) for f in answer["files"]], [("package-lock.json", "recorded", 2, 0), ("yarn.lock", "not_recorded", 1, 0)])
        self.assertEqual([(n["name"], n["direct"], n["needs"]) for n in answer["graph"]["nodes"]], [("a", True, [1]), ("b", False, [])])
        one = d.get(f"{url}?package=npm%7Cb%7C1.0.0")
        self.assertEqual(([f["file"] for f in one["files"]], one["graph"]["targets"]), (["package-lock.json"], [{"node": 1, "paths": [{"nodes": [0, 1], "leftOut": 0}], "morePaths": 0}]))
        self.assertEqual(d.get(f"{url}?file=yarn.lock")["graph"]["status"], "not_recorded")
        self.assert_refused(d, url, "package=b")
        self.assertEqual(d.get(f"{url}?package=npm%7Cz%7C1"), {"files": [], "graph": None})
        self.assert_refused(d, url, "file=x", status=404)


if __name__ == "__main__":
    unittest.main()
