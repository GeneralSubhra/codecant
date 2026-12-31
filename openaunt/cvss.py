"""Base scores of the Common Vulnerability Scoring System, version 3.1, by the formulas of its specification (section 7.1)."""

from typing import Any

PREFIX = "CVSS:3.1"
# The values of each base metric with their weights (section 7.4).
METRICS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 6.42, "C": 7.52},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
# Privileges weigh less when the weakness reaches beyond its own component.
PRIVILEGES_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
# The lowest score of each rating (section 5).
RATINGS = ((9.0, "Critical"), (7.0, "High"), (4.0, "Medium"), (0.1, "Low"), (0.0, "None"))


def parse_vector(text: Any) -> dict[str, str] | None:
    """The value of each base metric, or None unless `text` has the prefix and exactly the eight base metrics, in any order."""
    if not isinstance(text, str):
        return None
    prefix, *parts = text.split("/")
    pairs = [part.partition(":") for part in parts]
    vector = {name: value for name, _, value in pairs}
    if prefix != PREFIX or len(pairs) != len(METRICS) or vector.keys() != METRICS.keys():
        return None
    return vector if all(value in METRICS[name] for name, value in vector.items()) else None


def _round_up(value: float) -> float:
    """To one decimal, never down. In whole numbers, as appendix A of the specification does, so that 4.000000001 stays 4.0."""
    whole = round(value * 100_000)
    return whole / 100_000 if whole % 10_000 == 0 else (whole // 10_000 + 1) / 10


def base_score(vector: dict[str, str]) -> float:
    """The base score, from 0.0 to 10.0, of what parse_vector() returned."""
    weight = {name: METRICS[name][value] for name, value in vector.items()}
    changed = vector["S"] == "C"
    if changed:
        weight["PR"] = PRIVILEGES_CHANGED[vector["PR"]]
    base = 1 - (1 - weight["C"]) * (1 - weight["I"]) * (1 - weight["A"])
    impact = weight["S"] * (base - 0.029) - 3.25 * (base - 0.02) ** 15 if changed else weight["S"] * base
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * weight["AV"] * weight["AC"] * weight["PR"] * weight["UI"]
    return _round_up(min((1.08 if changed else 1) * (impact + exploitability), 10))


def rating(score: float) -> str:
    """None, Low, Medium, High or Critical, by the bands of the specification."""
    return next(name for lowest, name in RATINGS if score >= lowest)
