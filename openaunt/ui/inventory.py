"""The software (SBOM), the cryptography (CBOM) and the infrastructure of all repositories, from the newest completed scan of each. Without reading or writing anything."""

from collections import Counter
from collections.abc import Iterable, Iterator
from typing import NamedTuple

from ..review import _collation_key as collation_key
from ..scanners.complexity import clean
from ..scanners.crypto import AUTHENTICATED, KEY_BITS, MODES, NAME_PARTS, RATINGS, STRENGTHS, UNKNOWN, VERDICTS
from ..scanners.dependencies import RELATIONS
from ..triage import VERDICTS as VERDICTS_OF_TRIAGE
from .scans import LEVELS, MAX_IN_ROW, SHOWN_SEVERITIES, STANDINGS, _status, advisories, count_by_severity, epss_text, grouped, level_of, licence_standing, package_levels, relation_of, resolved_of, rule_of, shared_fix, shown_severity, verdict_of, vulnerable, with_states, worst

# ponytail: every request reads the stored lists of all repositories again. Keep them in memory if that gets slow.

# Of the lists in the answer about one component or algorithm.
MAX_VERSIONS = 100
MAX_CALL_SITES = 500
TOP_RULES = 5
MAX_REASON = 300
# In the names of algorithms. Those with a number in theirs, such as Ed25519, are in STRENGTHS.
PUBLIC_KEY_WORDS = {"rsa", "rsassa", "pss", "oaep", "dsa", "dh", "ec", "ecc", "ecdh", "ecdsa", "eddsa", "ecies", "elgamal"}
# Those that only the number behind the word tells from others: SM3 is a hash and SM4 a cipher.
PUBLIC_KEY_PAIRS = {("sm", "2"), ("ed", "25519"), ("ed", "448"), ("x", "25519"), ("x", "448")}
POST_QUANTUM_WORDS = {"ml", "slh"}
# What a finding in an infrastructure file is about, by the start of its rule.
IAC_TYPES = {
    "OC-IAC-DOCKER-": "container",
    "OC-IAC-COMPOSE-": "compose",
    "OC-IAC-K8S-": "kubernetes",
    "OC-IAC-TF-": "terraform",
    "OC-IAC-GHA-": "ci",
}
IAC_TYPE_NAMES = (*IAC_TYPES.values(), "other")


class Stock(NamedTuple):
    """What the newest scan of a repository found of one part: its components, its cryptography, or its findings in infrastructure files."""

    repo: dict
    run: dict
    items: list[dict]
    states: dict

    @property
    def place(self) -> dict:
        return {"repoId": self.repo["id"], "repoName": self.repo["name"], "runId": self.run["id"], "scannedAt": self.run["finishedAt"]}


def _open(stock: Stock, component: dict) -> list[dict]:
    return [v for v in advisories(component, stock.states) if v["state"] == "open"]


def _by_id(vulnerabilities: Iterable[dict]) -> dict[str, dict]:
    """Each advisory once, as the scan that has the highest level for it: those of earlier versions have none."""
    return {v["id"]: v for v in sorted(vulnerabilities, key=lambda v: -LEVELS.index(level_of(v)))}


def _highest_level(vulnerabilities: Iterable[dict]) -> str | None:
    return min(map(level_of, vulnerabilities), key=LEVELS.index, default=None)


def covered(stocks: list[Stock], registered: int) -> dict:
    """How much of what is registered the answer is about."""
    times = [stock.run["finishedAt"] for stock in stocks]
    return {"scanned": len(stocks), "registered": registered, "oldestScanAt": min(times, default=None), "newestScanAt": max(times, default=None)}


# SBOM


def _by_component(stocks: list[Stock]) -> dict[tuple[str, str], list[tuple[Stock, dict]]]:
    found: dict[tuple[str, str], list[tuple[Stock, dict]]] = {}
    for stock in stocks:
        for component in stock.items:
            found.setdefault((component["ecosystem"], component["name"]), []).append((stock, component))
    return found


def _vulnerable(stocks: list[Stock]) -> dict:
    """The packages and advisories of these scans, counted from the findings as on every other page. An advisory can be about a package that is not among the components."""
    return vulnerable([f for stock in stocks for f in with_states(stock.run["findings"], stock.states) if f["state"] == "open"])


def _known_vulnerable(stocks: list[Stock]) -> dict:
    """The two numbers, from the scans that have an answer of OSV.dev. Without any they are None, and notLookedUp says why."""
    asked = [stock for stock in stocks if _status(stock.run, "sca") == "done"]
    if asked:
        found = _vulnerable(asked)
        return {"vulnerable": found["packages"], "advisories": found["advisories"], "notLookedUp": None}
    if len(stocks) == 1:
        reason = "advisories were not looked up in this scan" if _status(stocks[0].run, "sca") == "off" else "the lookup of advisories failed in this scan"
    else:
        reason = "advisories were not looked up in any of the newest scans" if stocks else "no repository has a completed scan"
    return {"vulnerable": None, "advisories": None, "notLookedUp": reason}


def sbom_summary(stocks: list[Stock], registered: int) -> dict:
    components = _by_component(stocks)
    ecosystems = Counter(ecosystem for ecosystem, _ in components)
    return {
        "components": len(components),
        "versions": len({(c["ecosystem"], c["name"], c["version"]) for stock in stocks for c in stock.items}),
        **_known_vulnerable(stocks),
        "lookedUp": sum(_status(stock.run, "sca") == "done" for stock in stocks),
        "ecosystems": [{"ecosystem": name, "components": count} for name, count in sorted(ecosystems.items())],
        "repositories": covered(stocks, registered),
    }


def _names(values: Iterable[str | None]) -> list[str]:
    return sorted({value for value in values if value})


def _classes(names: list[str], uses: list[tuple[Stock, dict]]) -> list[str]:
    """The class of each licence in `names`. It depends on the text of the licence only."""
    known = {c["licence"]: c["licenceClass"] for _, c in uses}
    return [known[name] for name in names]


def component_rows(stocks: list[Stock]) -> list[dict]:
    rows = []
    for (ecosystem, name), uses in sorted(_by_component(stocks).items(), key=lambda item: (item[0][1], item[0][0])):
        versions, licences = _names(c["version"] for _, c in uses), _names(c["licence"] for _, c in uses)
        found = _by_id(v for stock, c in uses for v in _open(stock, c))
        rows.append(
            {
                "ecosystem": ecosystem,
                "name": name,
                "versions": versions[:MAX_IN_ROW],
                "versionCount": len(versions),
                "licences": licences[:MAX_IN_ROW],
                "licenceCount": len(licences),
                "licenceClasses": _classes(licences[:MAX_IN_ROW], uses),
                "severity": worst(v["severity"] for v in found.values()),
                "level": _highest_level(found.values()),
                "vulnerabilities": len(found),
                "malicious": any(v["malicious"] for v in found.values()),
                "repositories": len({stock.repo["id"] for stock, _ in uses}),
                # It can be direct in one lock file and transitive in another.
                "relations": _relations(c for _, c in uses),
                # Of all licences, also those that `licences` leaves out.
                "standings": [standing for standing in STANDINGS if standing in {licence_standing(c) for _, c in uses}],
                # Those that no file has itself, as in resolved_of().
                "resolvedVersions": len({c["version"] for _, c in uses if "resolved" in c} - {c["version"] for _, c in uses if "resolved" not in c}),
            }
        )
    return rows


def _relations(components: Iterable[dict]) -> list[str]:
    found = {relation_of([c], older=True).get("relation") for c in components}
    return [relation for relation in RELATIONS if relation in found]


def component_detail(stocks: list[Stock], ecosystem: str, name: str) -> dict | None:
    uses = _by_component(stocks).get((ecosystem, name))
    if not uses:
        return None
    versions: dict[str, list[tuple[Stock, dict]]] = {}
    repositories: dict[str, list[tuple[Stock, dict]]] = {}
    for stock, c in uses:
        versions.setdefault(c["version"], []).append((stock, c))
        repositories.setdefault(stock.repo["id"], []).append((stock, c))
    licences = _names(c["licence"] for _, c in uses)
    of_version = {version: _names(c["licence"] for _, c in found) for version, found in versions.items()}
    return {
        "ecosystem": ecosystem,
        "name": name,
        "licences": licences[:MAX_VERSIONS],
        "licenceCount": len(licences),
        "licenceClasses": _classes(licences[:MAX_VERSIONS], uses),
        "versionCount": len(versions),
        "versions": [
            {
                "version": version,
                "licences": of_version[version][:MAX_IN_ROW],
                "licenceCount": len(of_version[version]),
                "licenceClasses": _classes(of_version[version][:MAX_IN_ROW], found),
                "repositories": len({stock.repo["id"] for stock, _ in found}),
                # Open in at least one of the repositories. The state is that of a repository, so it is not here.
                "vulnerabilities": [
                    {**{key: v[key] for key in ("id", "aliases", "severity", "summary", "fixed", "malicious", "published")}, "level": level_of(v)}
                    for v in _by_id(v for stock, c in found for v in _open(stock, c)).values()
                ],
            }
            for version, found in sorted(versions.items())[:MAX_VERSIONS]
        ],
        "repositories": [
            {
                **found[0][0].place,
                "uses": len(found),
                "manifests": [{**{key: c[key] for key in ("file", "line", "version", "dev", "direct")}, **relation_of([c], older=True), **resolved_of([c])} for _, c in found[:MAX_VERSIONS]],
            }
            for found in repositories.values()
        ],
    }


def repository_row(repo: dict, stock: Stock | None) -> dict:
    """The numbers are None for a repository that has no completed scan yet."""
    if not stock:
        return {"repoId": repo["id"], "repoName": repo["name"], "runId": None, "scannedAt": None, "packageVersions": None, "components": None, "ecosystems": [], "versionsByEcosystem": {}, "vulnerable": None, "advisories": None, "notLookedUp": None}
    versions = {(c["ecosystem"], c["name"], c["version"]) for c in stock.items}
    return {
        **stock.place,
        "packageVersions": len(versions),
        "components": len({key[:2] for key in versions}),
        "ecosystems": sorted({key[0] for key in versions}),
        "versionsByEcosystem": dict(sorted(Counter(key[0] for key in versions).items())),
        **_known_vulnerable([stock]),
    }


def _uses(stocks: list[Stock]) -> Iterator[tuple[Stock, dict, dict]]:
    """Each component of each repository as a row."""
    for stock in stocks:
        for c in stock.items:
            yield stock, c, {**stock.place, **{key: c[key] for key in ("ecosystem", "name", "version", "file", "line", "dev", "direct", "licence", "licenceClass")}, **relation_of([c], older=True), **resolved_of([c])}


def package_search(stocks: list[Stock], name: str, exact: bool, version: str | None) -> list[dict]:
    wanted = name.lower()
    return [
        {**row, "advisories": [v["id"] for v in found[:MAX_IN_ROW]], "advisoryCount": len(found)}
        for stock, c, row in _uses(stocks)
        if (wanted == c["name"].lower() if exact else wanted in c["name"].lower()) and version in (None, c["version"])
        for found in [_open(stock, c)]
    ]


def advisory_search(stocks: list[Stock], advisory: str) -> list[dict]:
    wanted = advisory.lower()
    rows = []
    for stock, c, row in _uses(stocks):
        ids = [v["id"] for v in _open(stock, c) if wanted in (name.lower() for name in (v["id"], *v["aliases"]))]
        if ids:
            rows.append({**row, "advisories": ids})
    return rows


def advisory_rows(stocks: list[Stock], malicious: bool = False, day: str | None = None) -> list[dict]:
    """The open advisories, each with the repositories and the components it affects: those about malicious packages, or those of one day."""
    found: dict[str, dict] = {}
    for stock, c, _ in _uses(stocks):
        for v in _open(stock, c):
            if (malicious and not v["malicious"]) or (day and (v.get("published") or "")[:10] != day):
                continue
            row = found.setdefault(v["id"], {**{key: v[key] for key in ("id", "aliases", "severity", "summary", "published", "malicious")}, "level": None, "repositories": {}})
            row["level"] = min(row["level"], level_of(v), key=LEVELS.index)
            place = row["repositories"].setdefault(stock.repo["id"], {**stock.place, "components": {}})
            component = {key: c[key] for key in ("ecosystem", "name", "version", "file")}
            # As the keys of a dictionary, because a list would be searched for each of them.
            place["components"][tuple(component.values())] = component
    return [
        {**row, "repositories": [{**place, "components": list(place["components"].values())[:MAX_IN_ROW], "componentCount": len(place["components"])} for place in row["repositories"].values()]}
        for row in found.values()
    ]


# CBOM


def call_sites(stocks: list[Stock], production: bool, rating: str | None = None, kind: str | None = None) -> list[tuple[Stock, dict]]:
    """Each place that uses cryptography. With `production`, not those in test and example code."""
    return [(stock, a) for stock in stocks for a in stock.items if not (production and a["test"]) and rating in (None, a["rating"]) and kind in (None, a["kind"])]


def is_quantum_vulnerable(algorithm: str) -> bool:
    """Whether a large quantum computer could break it: every public-key algorithm, whatever its key size, apart from those made against that."""
    parts = NAME_PARTS.findall(algorithm.lower())
    words, pairs = set(parts), set(zip(parts, parts[1:]))
    # GOST is the name of a signature (34.10, by its years), a hash (34.11) and ciphers.
    is_gost = "gost" in words and (words & {"2001", "2012", "3410"} or ("34", "10") in pairs) and not (words & {"md", "3411"} or ("34", "11") in pairs)
    is_public_key = words & PUBLIC_KEY_WORDS or pairs & PUBLIC_KEY_PAIRS or is_gost
    return STRENGTHS.get(algorithm) == "quantum" or bool(is_public_key and not words & POST_QUANTUM_WORDS)


def _is_short_key(asset: dict) -> bool:
    """Whether its key is too small to resist an attack today. What a scan stored says so only in words."""
    return asset["why"] == VERDICTS["small-key"][1].format(algorithm=asset["algorithm"])


def _is_outdated(asset: dict) -> bool:
    """Whether it has to be replaced for another reason than quantum computers and short keys, which are counted by themselves: a broken or outdated hash, cipher, mode or setting."""
    return asset["rating"] in ("fix-now", "plan-migration") and not is_quantum_vulnerable(asset["algorithm"])


def cbom_summary(stocks: list[Stock], production: bool, registered: int) -> dict:
    sites = [asset for _, asset in call_sites(stocks, production)]
    ratings = Counter(asset["rating"] for asset in sites)
    return {
        "callSites": len(sites),
        "algorithms": len({asset["algorithm"] for asset in sites}),
        "byRating": [{"rating": rating, "callSites": ratings[rating], "share": round(ratings[rating] / len(sites), 4) if sites else 0} for rating in RATINGS],
        "quantumVulnerableAlgorithms": len({asset["algorithm"] for asset in sites if is_quantum_vulnerable(asset["algorithm"])}),
        # These are weak today, and are among those above too.
        "shortKeyAlgorithms": len({asset["algorithm"] for asset in sites if _is_short_key(asset)}),
        "outdatedAlgorithms": len({asset["algorithm"] for asset in sites if _is_outdated(asset)}),
        "repositories": covered(stocks, registered),
    }


def algorithm_rows(sites: list[tuple[Stock, dict]]) -> list[dict]:
    """One for each algorithm and kind of use, with the worst rating that a use of it has, and the reason for that one."""
    found: dict[tuple[str, str], list[tuple[Stock, dict]]] = {}
    for stock, asset in sites:
        found.setdefault((asset["algorithm"], asset["kind"]), []).append((stock, asset))
    rows = []
    for (algorithm, kind), uses in found.items():
        shown = min((asset for _, asset in uses), key=lambda asset: RATINGS.index(asset["rating"]))
        ratings = Counter(asset["rating"] for _, asset in uses)
        rows.append(
            {
                "algorithm": algorithm,
                "kind": kind,
                "rating": shown["rating"],
                "reason": shown["why"],
                "quantumVulnerable": is_quantum_vulnerable(algorithm),
                "shortKey": any(_is_short_key(asset) for _, asset in uses),
                "outdated": any(_is_outdated(asset) for _, asset in uses),
                "byRating": {rating: ratings[rating] for rating in RATINGS},
                "callSites": len(uses),
                "repositories": len({stock.repo["id"] for stock, _ in uses}),
            }
        )
    return sorted(rows, key=lambda r: (RATINGS.index(r["rating"]), -r["callSites"], r["algorithm"], r["kind"]))


def _technical(asset: dict) -> dict:
    """The mode of a cipher and the size of a key. What a scan stored says so only in words, and these are None when it does not."""
    detail = asset["detail"] or ""
    mode, bits = detail.partition(",")[0], KEY_BITS.search(detail)
    return {"mode": mode if asset["kind"] == "cipher" and (mode in MODES or mode in AUTHENTICATED) else None, "keyBits": int(bits[1]) if bits else None}


def _finding_about(asset: dict, findings: list[dict]) -> str | None:
    """The key of the finding that reports this use, out of those on its line. Their text starts with the reason, and their title ends with the algorithm."""
    about = "" if asset["algorithm"] == UNKNOWN else f": {asset['algorithm']}"
    return next((f["key"] for f in findings if f["body"].startswith(asset["why"]) and f["title"].endswith(about)), None)


def algorithm_detail(sites: list[tuple[Stock, dict]], algorithm: str) -> dict | None:
    """The uses of one algorithm by repository and file, the first MAX_CALL_SITES of them. Those that a scan reported have the key of that finding."""
    uses = [(stock, asset) for stock, asset in sites if asset["algorithm"] == algorithm]
    if not uses:
        return None
    repositories: dict[str, dict] = {}
    # The findings about cryptography of each repository, by file and line.
    reported: dict[str, dict[tuple, list[dict]]] = {}
    for stock, asset in uses[:MAX_CALL_SITES]:
        repository = repositories.setdefault(stock.repo["id"], {**stock.place, "files": {}})
        if stock.repo["id"] not in reported:
            places = reported[stock.repo["id"]] = {}
            for f in stock.run["findings"]:
                if f["kind"] == "crypto":
                    places.setdefault((f["file"], f["line"]), []).append(f)
        site = {key: asset[key] for key in ("line", "snippet", "kind", "detail", "library", "rating", "why", "test")}
        site |= {**_technical(asset), "finding": _finding_about(asset, reported[stock.repo["id"]].get((asset["file"], asset["line"]), []))}
        repository["files"].setdefault(asset["file"], []).append(site)
    return {
        "algorithm": algorithm,
        "rows": algorithm_rows(uses),
        "callSites": len(uses),
        "shown": min(len(uses), MAX_CALL_SITES),
        "repositories": [{**r, "files": [{"file": file, "callSites": found} for file, found in r["files"].items()]} for r in repositories.values()],
    }


def crypto_repository_row(repo: dict, stock: Stock | None, production: bool) -> dict:
    if not stock:
        return {"repoId": repo["id"], "repoName": repo["name"], "runId": None, "scannedAt": None, "fixNow": None, "planMigration": None, "callSites": None}
    ratings = Counter(asset["rating"] for _, asset in call_sites([stock], production))
    return {**stock.place, "fixNow": ratings["fix-now"], "planMigration": ratings["plan-migration"], "callSites": ratings.total()}


# The Hotlist

# Of the findings that match, those that a list can show. All are scored, so these are the most urgent ones.
MAX_RANKED = 5000
# Two factors come before any severity: a malicious package and a secret. A package that is known to be exploited comes next: it is above every finding of the
# next higher severity that is not, and below those two. All others are modifiers, which decide between findings of one severity.
# Their weights must keep this: the sum of all modifiers can never move a finding across a severity upward. So those that raise a finding of any kind, together with
# those that lower another one, come to less than the 100 between two severities. Only a verdict of a likely false positive with high
# confidence moves a finding across, downward and by one severity: it is then among the findings of the next one, and still above those of the one after that.
SEVERITY_POINTS = {"critical": 400, "high": 300, "medium": 200, "low": 100}
# The three severities of the scanners on that scale, as in the assessment reports.
LEVEL_OF = {"critical": "critical", "major": "high", "minor": "low"}
# What the priority of a finding is the sum of, besides its severity: {<factor>: (points, name, reason)}. The weights are a choice of OpenAunt. They
# are about facts that it has: nothing here says whether the code is reached. Without local data about exploitation the factors for it are left out, which means unknown.
FACTORS = {
    "malicious": (700, "Malicious package", "The package itself is reported as malicious, which comes before any severity."),
    "secret": (700, "Exposed credential", "Whoever can read the code can use it until it is revoked, which comes before any severity."),
    "exploited": (200, "Known to be exploited", "CISA has it in its list of exploited vulnerabilities since {added}, as of {date}. That puts it above all findings of the next severity that are not in it."),
    "ransomware": (10, "Used in ransomware", "The same list says that ransomware campaigns have used it."),
    "epss-high": (20, "Exploitation is likely", "EPSS gives a probability of {percent} that it is exploited within 30 days, as of {date}. These are the points from 50% on."),
    "epss-raised": (12, "Exploitation is possible", "EPSS gives a probability of {percent} that it is exploited within 30 days, as of {date}. These are the points from 10% on."),
    "epss-some": (5, "Some chance of exploitation", "EPSS gives a probability of {percent} that it is exploited within 30 days, as of {date}. These are the points from 1% on."),
    "epss-low": (0, "Exploitation is unlikely", "EPSS gives a probability of {percent} that it is exploited within 30 days, as of {date}. Below 1% there are no points."),
    "audit-confirmed": (25, "Confirmed by the AI audit", "The audit followed the path from an entry point to this place and rated it confirmed."),
    "audit-likely": (10,"Path found by the AI audit", "The audit followed the path from an entry point to this place and rated it likely."),
    # For each point of the score.
    "cvss": (1, "CVSS score", "The advisory scores {score} of 10, rounded here. It decides between packages of one severity."),
    "production-repository": (20, "Used in production", "A web target in production is linked to this repository."),
    "production-target": (20, "On a production site", "It was found on a web target in production."),
    "live-secret": (10, "Format of a live credential", "This kind of credential has another format for tests. Whether it still works was not checked."),
    "triage-real": (15, "AI triage: real", "The model judged it to be real, with high confidence."),
    "triage-false-positive": (-10, "AI triage: likely false positive", "The model judged it to be a false positive, without high confidence."),
    "triage-surely-false": (-100, "AI triage: likely false positive, high confidence", "The model judged it to be a false positive, which counts as one severity less. That can be wrong, so it stays in the list."),
    "confidence-high": (5, "Input traced", "Data from a request was followed to this call, and no check on the way was recognised. Checks in your own helper functions can be missed, so read the steps."),
    "confidence-low": (-10, "Likely safe", "The scanner found only harmless values that get to this place."),
    "development": (-10, "Development only", "The package is used only for development."),
    "direct": (3, "Direct dependency", "The project asks for this package itself, so its own code is more likely to use it."),
    "transitive": (-3, "Transitive dependency", "Only another package needs this one, so the project is less likely to use the vulnerable part."),
    "fix": (5, "Fix available", "The advisory names a fixed version above the one in use, so there is a quick way to act on it."),
}
# The factors for EPSS and the probability from which on each counts, the highest first.
EPSS_BANDS = {"epss-high": 0.5, "epss-raised": 0.1, "epss-some": 0.01, "epss-low": 0}
# The rules for secrets whose pattern takes the live format only.
LIVE_SECRETS = ("stripe-live-key",)
# Of the web targets that are linked to a repository, the first of these that one has. "none" is for no target.
HOT_ENVIRONMENTS = ("production", "non_production", "unknown", "none")
# Those of a scan, of an audit and of the checks of web sites. Of `ai` only findings about security. The rules for cryptography report only what is rated fix-now.
HOT_KINDS = ("secrets", "sca", "sast", "iac", "supplychain", "crypto", "ai", "pentest", "web")


def is_hot(finding: dict) -> bool:
    return finding["kind"] in HOT_KINDS and (finding["kind"] != "ai" or finding["category"] == "security")


def hot_level(finding: dict) -> str:
    """One of SEVERITY_POINTS: that of the advisory of a package, or else that of the scanner."""
    return finding.get("securitySeverity") or LEVEL_OF[finding["severity"]]


def _is_surely_false(finding: dict) -> bool:
    triage = finding.get("triage") or {}
    return (triage.get("verdict"), triage.get("confidence")) == ("false_positive", "high")


def priority(finding: dict, environment: str) -> tuple[int, list[dict]]:
    """The score of an open finding, and the factors [{name, value, reason}] that it is the sum of. `environment` is one of HOT_ENVIRONMENTS."""
    kind, level, triage, cvss = finding["kind"], hot_level(finding), finding.get("triage") or {}, finding.get("cvss") if finding["kind"] == "sca" else None
    exploit = (finding.get("exploit") or {}) if kind == "sca" else {}
    kev, epss = exploit.get("kev"), exploit.get("epss")
    band = next(name for name, least in EPSS_BANDS.items() if epss >= least) if epss is not None else None
    # In the words of the kind. The points are a scale of their own.
    severity = f"{(finding['severity'] if kind != 'sca' else level).capitalize()} severity"
    if finding.get("securitySeverity"):
        basis = f"From the {'CVSS score' if cvss else 'label'} of the advisory."
    elif kind == "sca":
        severity, basis = "No severity data", f"The advisory has no severity, so the one for quality gates counts here, which is {finding['severity']}."
    else:
        basis = f"The check rates it {finding['severity']}."
    applies = {
        "malicious": finding.get("malicious"),
        "exploited": kev,
        "ransomware": kev and kev["ransomware"],
        **{name: name == band for name in EPSS_BANDS},
        "confidence-high": kind == "sast" and finding.get("confidence") == "high",
        "confidence-low": kind == "sast" and finding.get("confidence") == "low",
        "direct": kind == "sca" and finding.get("relation") == "direct",
        "transitive": kind == "sca" and finding.get("relation") == "transitive",
        "audit-confirmed": kind == "pentest" and finding.get("confidence") == "confirmed",
        "audit-likely": kind == "pentest" and finding.get("confidence") == "likely",
        "cvss": bool(cvss and round(cvss["score"])),
        "production-repository": environment == "production" and kind != "web",
        "production-target": environment == "production" and kind == "web",
        "secret": kind == "secrets",
        "live-secret": kind == "secrets" and rule_of(finding) in LIVE_SECRETS,
        "triage-real": (triage.get("verdict"), triage.get("confidence")) == ("real", "high"),
        "triage-false-positive": triage.get("verdict") == "false_positive" and triage.get("confidence") != "high",
        "triage-surely-false": _is_surely_false(finding),
        "development": kind == "sca" and (finding.get("devOnly") or finding.get("dev")),
        "fix": kind == "sca" and shared_fix(finding.get("version"), [finding.get("fixedVersions") or []]) is not None,
    }
    facts = {"score": cvss and cvss["score"], "added": kev and kev["added"], "date": exploit.get("asOf"), "percent": epss_text(epss) if band else None}
    factors = [{"name": severity, "value": SEVERITY_POINTS[level], "reason": basis}]
    for factor, (points, name, reason) in FACTORS.items():
        if applies[factor]:
            factors.append({"name": name, "value": points * round(cvss["score"]) if factor == "cvss" else points, "reason": reason.format(**facts)})
    return sum(factor["value"] for factor in factors), factors


def ranked(rows: list[dict]) -> list[dict]:
    """The rows {finding, environment, repoId, repoName, ...} of the Hotlist with their score, the highest first. Of those with one score, one that was lowered by a severity is last, then the most severe is first, then it goes by repository and file."""
    scored, seen = [], Counter()
    for row in rows:
        finding = row["finding"]
        score, factors = priority(finding, row["environment"])
        # Findings can share a key, and those of a web site have none.
        name = f"{row['repoId']}-{finding['key']}" if "key" in finding else f"{row['source']['targetId']}-{finding['rule']}"
        seen[name] += 1
        scored.append({"id": f"{name}-{seen[name]}" if seen[name] > 1 else name, "score": score, "factors": factors, "level": hot_level(finding), "severity": shown_severity(finding), "kind": finding["kind"], **row})
    levels = list(SEVERITY_POINTS)
    scored.sort(key=lambda r: (-r["score"], _is_surely_false(r["finding"]), levels.index(r["level"]), collation_key(r["repoName"] or ""), r["repoId"] or "", collation_key(r["finding"]["file"]), r["finding"]["line"], r["finding"]["title"]))
    return [{"rank": rank, **row} for rank, row in enumerate(scored, 1)]


# The filters of the Hotlist, and what a row has for each.
HOT_FILTERS = {
    "kind": lambda row: row["kind"],
    "level": lambda row: row["level"],
    "severity": lambda row: row["severity"],
    "repo": lambda row: row["repoId"] or "none",
    "triage": lambda row: verdict_of(row["finding"]),
    "environment": lambda row: row["environment"],
}


def hot_choices(rows: list[dict]) -> dict:
    """For each filter the values that the rows have and how many have them: {name: [{value, title?, count}]}. The title is the name of a repository."""
    names = {row["repoId"]: row["repoName"] for row in rows if row["repoId"]}
    order = {"kind": HOT_KINDS, "level": list(SEVERITY_POINTS), "severity": SHOWN_SEVERITIES, "repo": [*sorted(names, key=lambda id: collation_key(names[id])), "none"], "triage": [*VERDICTS_OF_TRIAGE, "none"], "environment": HOT_ENVIRONMENTS}
    found = {name: Counter(map(value_of, rows)) for name, value_of in HOT_FILTERS.items()}
    return {name: [{"value": value, **({"title": names.get(value, "No repository")} if name == "repo" else {}), "count": found[name][value]} for value in order[name] if found[name][value]] for name in HOT_FILTERS}


# The Overview

# Without this many finished scans a line says nothing about where it goes.
MIN_TREND = 3
MAX_STEPS = 5


def next_steps(found: dict[str, list[str]]) -> list[dict]:
    """The first MAX_STEPS of `found`, {<step>: [id of what it is about]}, that there is something to do for: [{step, count, id|null}]. The id is there when it is only one."""
    steps = [{"step": step, "count": len(ids), "id": ids[0] if len(ids) == 1 else None} for step, ids in found.items() if ids]
    return steps[:MAX_STEPS]


# Infrastructure


def iac_type(rule: str | None) -> str:
    return next((name for start, name in IAC_TYPES.items() if (rule or "").startswith(start)), "other")


def iac_findings(stocks: list[Stock]) -> list[dict]:
    """The findings in infrastructure files with their state, their type and the place they are in."""
    return [{**f, **stock.place, "type": iac_type(f.get("rule"))} for stock in stocks for f in with_states(stock.items, stock.states)]


# When nothing was checked.
NO_NUMBERS = {"open": None, "bySeverity": None, "byType": None}


def _iac_numbers(still_open: list[dict]) -> dict:
    types = Counter(f["type"] for f in still_open)
    return {"open": len(still_open), "bySeverity": count_by_severity(still_open), "byType": {name: types[name] for name in IAC_TYPE_NAMES}}


def _why_not_checked(stock: Stock) -> str | None:
    """Why the newest scan says nothing about these files, None when their scanner completed."""
    if "iac" in stock.run["kinds"]:
        return None
    errors = (stock.run.get("errorsByKind") or {}).get("iac")
    return f"The scanner reported an error: {clean(errors[0], MAX_REASON)}" if errors else "The scan has no answer from this scanner."


def iac_summary(stocks: list[Stock], registered: int) -> dict:
    """Only about the repositories whose files were checked. That there are no findings can be said when `not_checked` is empty and `never_scanned` is 0."""
    checked = [stock for stock in stocks if not _why_not_checked(stock)]
    still_open = [f for f in iac_findings(checked) if f["state"] == "open"]
    # The most severe first where two have as many.
    rules = sorted(grouped(still_open), key=lambda g: -g["count"])
    return {
        **(_iac_numbers(still_open) if checked else NO_NUMBERS),
        "repositories": {"withFindings": len({f["repoId"] for f in still_open}), **covered(checked, registered)},
        "topRules": [{**{key: g[key] for key in ("rule", "title", "severity", "count")}, "type": iac_type(g["rule"])} for g in rules[:TOP_RULES]],
        "ruleCount": len(rules),
        "not_checked": [{**stock.place, "reason": reason} for stock in stocks if (reason := _why_not_checked(stock))],
        "never_scanned": registered - len(stocks),
    }


def iac_repository_row(repo: dict, stock: Stock | None) -> dict:
    """`checked` is False when the scanner of these files failed in that scan. Then there are no numbers, but a `reason`."""
    if not stock:
        return {"repoId": repo["id"], "repoName": repo["name"], "runId": None, "scannedAt": None, "checked": None, **NO_NUMBERS, "reason": None}
    reason = _why_not_checked(stock)
    numbers = NO_NUMBERS if reason else _iac_numbers([f for f in iac_findings([stock]) if f["state"] == "open"])
    return {**stock.place, "checked": not reason, **numbers, "reason": reason}
