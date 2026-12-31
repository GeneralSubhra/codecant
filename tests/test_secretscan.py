import json
import time
import unittest

from opencant.secretscan import SECRET_RULES, find_secrets, redact_secrets


# Fake secrets are joined at runtime so that no secret-shaped string sits in this file.
def a(n):
    return "a" * n


def a1(n):
    return "a1" * (n // 2)


GITHUB = "gh" + "p_" + a(36)
AWS = "AK" + "IA" + "A1" * 8


def rules(line):
    return [f["rule"] for f in find_secrets(line)]


SAMPLES = {
    "aws-access-key-id": [AWS, "AS" + "IA" + "B2" * 8],
    "github-token": [*("gh" + k + "_" + a(36) for k in "pousr"), "github" + "_pat_" + a(22)],
    "gitlab-token": ["gl" + "pat-" + a(20)],
    "slack-token": ["xo" + "x" + k + "-" + a1(10) for k in "baprs"],
    "slack-webhook": ["https://hooks." + "slack.com/services/" + "T000/B000/" + a(24)],
    "stripe-live-key": ["sk" + "_live_" + a(20), "rk" + "_live_" + a(20)],
    "google-api-key": ["AI" + "za" + a(35)],
    "anthropic-api-key": ["sk" + "-ant-" + a1(20)],
    "openai-api-key": ["sk" + "-" + k + "-" + a1(20) for k in ("proj", "svcacct", "admin")],
    "npm-token": ["np" + "m_" + a(36)],
    "sendgrid-api-key": ["SG" + "." + a(22) + "." + a(43)],
    "private-key": ["-----BEGIN " + k + "PRIVATE" + " KEY-----" for k in ("", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED ")],
}
SAMPLES["private-key"].append("-----BEGIN PGP " + "PRIVATE" + " KEY BLOCK-----")


class SecretScanTest(unittest.TestCase):
    def test_find_secrets_matches_every_rule(self):
        self.assertEqual(list(SAMPLES), [r["id"] for r in SECRET_RULES])
        for rule, samples in SAMPLES.items():
            for secret in samples:
                self.assertEqual(rules(f'key = "{secret}";'), [rule])

    def test_find_secrets_ignores_look_alikes(self):
        for line in ["x" + GITHUB, "my_" + AWS, AWS + "Z", "gh" + "p_" + a(35), "AI" + "za" + a(34), "np" + "m_" + a(35), "const total = items.length;"]:
            self.assertEqual(find_secrets(line), [], line)

    def test_find_secrets_ignores_a_fixed_length_key_that_is_one_character_too_long(self):
        for line in ["AI" + "za" + a(36), "np" + "m_" + a(37)]:
            self.assertEqual(find_secrets(line), [], line)

    def test_find_secrets_ignores_placeholders(self):
        for placeholder in [
            "xo" + "xb-your-bot-token",
            "sk" + "-ant-api03-your-key-goes-here",
            "AK" + "IA" + "IOSFODNN7" + "EXAMPLE",
            ".sk" + "-admin-dashboard-sidebar-container",
            "gl" + "pat-" + "x" * 20,
        ]:
            self.assertEqual(find_secrets(f"key = {placeholder};"), [], placeholder)

    def test_find_secrets_does_not_look_past_character_10_000(self):
        self.assertEqual(rules(" " * 9_900 + GITHUB), ["github-token"])
        self.assertEqual(rules(" " * 10_000 + GITHUB), [])
        # An emoji counts as two, as in JavaScript.
        self.assertEqual(rules("\U0001f600" * 4_950 + " " + GITHUB), ["github-token"])
        self.assertEqual(rules("\U0001f600" * 5_000 + " " + GITHUB), [])

    def test_find_secrets_honors_the_allow_marker(self):
        self.assertEqual(find_secrets(f"{GITHUB} // opencant:allow-secret"), [])

    def test_find_secrets_redacts_in_order_of_position_the_same_way_every_call(self):
        line = f"{GITHUB} {AWS}"
        expected = [
            {"rule": "github-token", "name": "GitHub token", "redacted": "ghp_…(40)", "fingerprint": "github-token:ba94fef9"},
            {"rule": "aws-access-key-id", "name": "AWS access key ID", "redacted": "AKIA…(20)", "fingerprint": "aws-access-key-id:869d6b1b"},
        ]
        self.assertEqual(find_secrets(line), expected)
        self.assertEqual(find_secrets(line), expected)
        self.assertNotIn(GITHUB[4:], json.dumps(find_secrets(line)))
        self.assertEqual(find_secrets(SAMPLES["private-key"][1])[0]["redacted"], "-----BEGIN … PRIVATE KEY-----")

    def test_redact_secrets_redacts_every_kind_of_secret_inside_other_text(self):
        for secret in sum(SAMPLES.values(), []):
            for text in [f"key {secret}.", f"_{secret}_ and **{secret}**"]:
                self.assertNotIn(secret, redact_secrets(text))
        self.assertEqual(redact_secrets(f"a {GITHUB} b\n{AWS}"), "a ghp_…(40) b\nAKIA…(20)")
        self.assertEqual(redact_secrets("nothing to hide"), "nothing to hide")

    def test_redact_secrets_redacts_a_whole_private_key_however_it_is_laid_out(self):
        redacted = "-----BEGIN … PRIVATE KEY-----"
        lines = ["MIIEvQIBADAN", "c2VjcmV0"]
        for header in SAMPLES["private-key"]:
            footer = header.replace("BEGIN", "END")
            for newline in ["\n", "\r\n", "\\n", " ", ""]:
                key = newline.join([header, *lines, footer])
                self.assertEqual(redact_secrets(f"before {key} between {key} after"), f"before {redacted} between {redacted} after")
                self.assertEqual(redact_secrets(f"before {newline.join([header, *lines])}"), f"before {redacted}")

    def test_redact_secrets_redacts_a_private_key_glued_to_a_token(self):
        header = SAMPLES["private-key"][0]
        for rule in ["gitlab-token", "slack-token", "anthropic-api-key", "openai-api-key"]:
            secret = SAMPLES[rule][0]
            out = redact_secrets(f"{secret}{header}\nMIIEvQIBADAN\n{header.replace('BEGIN', 'END')} after")
            self.assertNotIn("MIIEvQIBADAN", out)
            self.assertNotIn(secret, out)
            self.assertTrue(out.endswith(" after"), out)

    def test_redact_secrets_is_fast_on_a_long_private_key_with_no_footer(self):
        header = SAMPLES["private-key"][0]
        for body in [a(1_000_000), "-----END " * 110_000, header * 37_000]:
            start = time.perf_counter()
            self.assertEqual(redact_secrets(header + body), "-----BEGIN … PRIVATE KEY-----")
            self.assertLess(time.perf_counter() - start, 1)

    def test_find_secrets_is_fast_on_a_huge_line(self):
        start = time.perf_counter()
        self.assertEqual(find_secrets(a(200_000)), [])
        self.assertLess(time.perf_counter() - start, 0.5)


if __name__ == "__main__":
    unittest.main()
