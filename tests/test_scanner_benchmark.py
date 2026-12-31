"""Reproducible local benchmark. No real tokens, repositories or network calls."""

import json
import random
import string
import time
import unittest

from openaunt.secretscan import find_secrets, redact_for_model
from test_secretscan import SAMPLES


def corpus():
    for rule, samples in SAMPLES.items():
        for sample in samples:
            yield f'const credential = "{sample}"', rule, sample
    randomizer = random.Random(4319)
    for i in range(128):
        alphabet = string.ascii_letters + string.digits if i % 2 else "0123456789abcdef"
        value = "".join(randomizer.choices(alphabet, k=64))
        name = ("API_KEY", "clientSecret", "db_password", "SERVICE_TOKEN")[i % 4]
        yield f'{name} = "{value}"', "high-entropy", value
        yield f'checksum = "{value}"', None, None
        yield f'{name} = process.env.CREDENTIAL_{i}', None, None
        yield f'{name} = "{"a1" * (12 + i % 50)}"', None, None
        yield f'// {name} = "{value}" # openaunt:allow-secret', None, value


def measure():
    counts = dict(positive=0, negative=0, missed=0, falseAlerts=0, wrongRule=0, leaks=0)
    start = time.perf_counter()
    for line, expected, secret in corpus():
        found = find_secrets(line)
        counts["positive" if expected else "negative"] += 1
        if expected and not found:
            counts["missed"] += 1
        elif not expected and found:
            counts["falseAlerts"] += 1
        elif expected and [item["rule"] for item in found] != [expected]:
            counts["wrongRule"] += 1
        if secret and (secret in redact_for_model(line) or secret in json.dumps(found)):
            counts["leaks"] += 1
    return {**counts, "seconds": round(time.perf_counter() - start, 3)}


class SecretBenchmark(unittest.TestCase):
    def test_synthetic_corpus(self):
        result = measure()
        for metric in ("missed", "falseAlerts", "wrongRule", "leaks"):
            self.assertEqual(result[metric], 0, result)


if __name__ == "__main__":
    print(json.dumps(measure(), indent=2))
