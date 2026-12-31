import unittest

from openaunt.scanners.crypto import scan_crypto
from openaunt.ui.inventory import Stock, advisory_rows, algorithm_rows, cbom_summary, component_detail, component_rows, iac_repository_row, iac_summary, is_quantum_vulnerable, package_search
from test_gitdiff import temp_repo

DATE = "2026-12-31T00:00:00.000Z"


def stock(id, items, kinds=("iac",), errors=None):
    return Stock({"id": id, "name": f"octo/{id}"}, {"id": f"run-{id}", "finishedAt": DATE, "kinds": list(kinds), "errorsByKind": errors or {}}, items, {})


def problem(id):
    return {"key": id, "kind": "iac", "rule": "OC-IAC-DOCKER-001", "title": "t", "severity": "major", "category": "security", "file": "Dockerfile", "line": 1, "body": "b"}


def component(i, licence="MIT", vulnerabilities=()):
    return {"ecosystem": "npm", "name": f"p{i:02}", "version": "1", "file": "package-lock.json", "line": 1, "dev": False, "direct": True, "licence": licence, "licenceClass": "unknown", "vulnerabilities": list(vulnerabilities)}


def vulnerability(id="GHSA-1"):
    return {"id": id, "aliases": [], "severity": "major", "summary": "s", "published": None, "malicious": True, "fixed": []}


def asset(algorithm, rating, kind="hash"):
    return {"algorithm": algorithm, "kind": kind, "rating": rating, "why": "w", "test": False}


class InfrastructureTest(unittest.TestCase):
    def test_a_repository_whose_scanner_failed_is_not_checked(self):
        failed = stock("b", [], ["sast"], {"iac": ["OSError: a\u202eb"]})
        summary = iac_summary([stock("a", []), failed, stock("c", [], ["sast"])], 4)
        self.assertEqual((summary["repositories"]["scanned"], summary["repositories"]["registered"]), (1, 4))
        self.assertEqual(summary["never_scanned"], 1)
        self.assertEqual([(row["repoId"], row["reason"]) for row in summary["not_checked"]], [("b", "The scanner reported an error: OSError: a b"), ("c", "The scan has no answer from this scanner.")])
        row = iac_repository_row(failed.repo, failed)
        self.assertEqual((row["checked"], row["open"], row["bySeverity"], row["byType"], row["reason"]), (False, None, None, None, summary["not_checked"][0]["reason"]))

    def test_there_are_no_totals_when_nothing_was_checked(self):
        for stocks in ([], [stock("a", [], ["sast"])]):
            summary = iac_summary(stocks, 1)
            self.assertEqual([summary[key] for key in ("open", "bySeverity", "byType")], [None] * 3)

    def test_only_checked_repositories_are_in_the_totals(self):
        summary = iac_summary([stock("a", [problem("1")]), stock("b", [problem("2")], ["sast"])], 2)
        self.assertEqual((summary["open"], summary["repositories"]["withFindings"], summary["topRules"][0]["count"]), (1, 1, 1))
        whole = iac_summary([stock("a", [problem("1")])], 1)
        self.assertEqual((whole["not_checked"], whole["never_scanned"], iac_repository_row({}, stock("a", []))["reason"]), ([], 0, None))


class CapTest(unittest.TestCase):
    def test_the_true_number_is_beside_a_list_that_is_cut(self):
        [row] = advisory_rows([stock("a", [component(i, vulnerabilities=[vulnerability()]) for i in range(30)])], malicious=True)
        self.assertEqual((len(row["repositories"][0]["components"]), row["repositories"][0]["componentCount"]), (20, 30))
        # The same component twice is one.
        [row] = advisory_rows([stock("a", [component(1, vulnerabilities=[vulnerability()])] * 2)])
        self.assertEqual(row["repositories"][0]["componentCount"], 1)

        stocks = [stock("a", [component(1, f"L{i:03}") for i in range(130)])]
        self.assertEqual((len(component_rows(stocks)[0]["licences"]), component_rows(stocks)[0]["licenceCount"]), (20, 130))
        detail = component_detail(stocks, "npm", "p01")
        self.assertEqual((len(detail["licences"]), detail["licenceCount"], detail["versions"][0]["licenceCount"]), (100, 130, 130))
        [found] = package_search([stock("a", [component(1, vulnerabilities=[vulnerability(f"GHSA-{i}") for i in range(25)])])], "p01", True, None)
        self.assertEqual((len(found["advisories"]), found["advisoryCount"]), (20, 25))
        rules = [{**problem(str(i)), "rule": f"R{i}"} for i in range(7)]
        summary = iac_summary([stock("a", rules)], 1)
        self.assertEqual((len(summary["topRules"]), summary["ruleCount"]), (5, 7))


class QuantumTest(unittest.TestCase):
    def test_only_public_key_algorithms_are_breakable_by_a_quantum_computer(self):
        assets = [asset("RSA", "plan-migration", "key"), asset("ECDH", "plan-migration", "key-exchange"), asset("AES", "plan-migration", "cipher"), asset("SHA-224", "plan-migration"), asset("SHA-1", "plan-migration", "mac"), asset("SHA-256", "no-issue")]
        stocks = [stock("a", assets)]
        summary = cbom_summary(stocks, True, 1)
        self.assertEqual(summary["quantumVulnerableAlgorithms"], 2)
        self.assertEqual(summary["outdatedAlgorithms"], 3)
        self.assertEqual({row["algorithm"]: row["quantumVulnerable"] for row in algorithm_rows([(stocks[0], a) for a in assets])}, {"RSA": True, "ECDH": True, "AES": False, "SHA-224": False, "SHA-1": False, "SHA-256": False})

    def test_a_public_key_algorithm_counts_whatever_its_rating(self):
        root = temp_repo(self, {"a.py": "from cryptography.hazmat.primitives.asymmetric import dsa, rsa\nrsa.generate_private_key(65537, 1024)\nrsa.generate_private_key(65537, 4096)\ndsa.generate_private_key(2048)\n"})
        assets = [{**a, "test": False} for a in scan_crypto(root)["assets"]]
        summary = cbom_summary([stock("a", assets)], True, 1)
        self.assertEqual((summary["quantumVulnerableAlgorithms"], summary["algorithms"]), (2, 2))
        self.assertEqual((summary["shortKeyAlgorithms"], summary["outdatedAlgorithms"]), (1, 0))
        self.assertEqual({row["algorithm"]: (row["quantumVulnerable"], row["shortKey"]) for row in algorithm_rows([(stock("a", []), a) for a in assets])}, {"RSA": (True, True), "DSA": (True, False)})
        for name, expected in {"Ed25519": True, "X448": True, "RSA-SHA1": True, "ElGamal": True, "ml-dsa": False, "SLH-DSA": False, "ChaCha20-Poly1305": False, "unknown": False}.items():
            self.assertEqual(is_quantum_vulnerable(name), expected, name)


if __name__ == "__main__":
    unittest.main()
