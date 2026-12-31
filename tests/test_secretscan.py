import base64
import json
import time
import unittest

from openaunt.secretscan import SECRET_RULES, find_secrets, redact_for_model, redact_secrets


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
    "pypi-token": ["pypi-" + "AgEI" + a1(120)],
    "huggingface-token": ["hf" + "_" + a1(34)],
    "digitalocean-token": ["do" + kind + "_v1_" + a1(64) for kind in "por"],
    "shopify-token": ["shp" + kind + "_" + a1(32) for kind in ("at", "ca", "pa", "ss")],
    "slack-app-token": ["xapp-" + "1-A12345-123456-" + a1(64)],
    "discord-webhook": ["https://discord.com/api/webhooks/" + "1" * 18 + "/" + a1(68)],
    "private-key": ["-----BEGIN " + k + "PRIVATE" + " KEY-----" for k in ("", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED ")],
}
SAMPLES["private-key"].append("-----BEGIN PGP " + "PRIVATE" + " KEY BLOCK-----")


def part(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def jwt(header='{"alg":"HS256","typ":"JWT"}', payload='{"sub":"4711"}', signature="q7Zp2LkW9sXv4TnB8hRc3JdF6gMy1QaE5uKo0iVx_-w"):
    return f"{part(header)}.{part(payload)}.{signature}"


SAMPLES["json-web-token"] = [
    jwt(), jwt('{ "typ" : "JWT", "alg" : "RS256" }', signature="x9" * 171), jwt('{\n"alg":"ES256"}'), jwt('{\r\n\t"alg":"EdDSA"}'), jwt('{"alg":"none"}', signature=""),
]  # fmt: skip


class JsonWebTokenTest(unittest.TestCase):
    def test_it_is_found_by_its_header_and_never_shown(self):
        for before, after in [('t = "', '"'), ("Authorization: Bearer ", ""), ("(", ")"), ("https://a.example/?token=", "&b=1")]:
            [found] = find_secrets(before + jwt() + after)
            self.assertEqual((found["rule"], found["name"], found["redacted"]), ("json-web-token", "JSON Web Token", f"eyJh…({len(jwt())})"))
            self.assertRegex(found["fingerprint"], r"\Ajson-web-token:[0-9a-f]{8}\Z")
        self.assertNotIn(jwt(), redact_secrets(f"a **{jwt()}** b _{jwt()}_"))

    def test_look_alikes_are_not_tokens(self):
        for value in [
            "1.2.3", "1.25.0-beta.1", "module.sub_module.function_name", "eyJ.eyJ.abc",
            # An object without the member, one with another type of it, no object, no JSON, and no text.
            jwt('{"typ":"JWT","kid":"a"}'), jwt('{"alg":256,"typ":"JWT"}'), jwt('{"a":[{"alg":"HS256"}]}'), jwt('["alg","HS256","JWT"]'), jwt('{"alg":"HS256","typ"'), "eyJ" + "hbGciOi" * 5 + ".e30." + "a" * 43,
            # A blob, two parts, no payload, and the five parts of an encrypted one.
            part('{"alg":"HS256","typ":"JWT"}'), ".".join(jwt().split(".")[:2]), jwt(payload=""), jwt() + ".abc.def", "x" + jwt(), "_" + jwt(),
            # Over the limit of a header.
            jwt('{"alg":"HS256","x5c":"' + "a" * 5000 + '"}'),
        ]:  # fmt: skip
            self.assertEqual(rules(f't = "{value}"'), [], value[:80])

    def test_long_hostile_text_takes_no_time(self):
        header = part('{"alg":"HS256","typ":"JWT"}')
        for text in [f"_{header}" * 25_000, f"{header}." * 25_000, f"_{header}_." * 25_000, "eyJ" * 330_000, f"{header}." + "a" * 1_000_000 + "-", part('{"a":' + "[" * 700) + ".a.b "]:
            start = time.perf_counter()
            find_secrets(text)
            redact_secrets(text)
            self.assertLess(time.perf_counter() - start, 2, text[:60])


class SecretScanTest(unittest.TestCase):
    def test_entropy_precision_and_redaction_corpus(self):
        values = ["w3Pr7Kp9bVm2XhR4At6YdN8qLs5FuJ1C", "07a315d6cdb28190f58aed2c146b739f"]
        for value in values:
            for pattern in ['API_KEY="{}"', "service_token: {}", '"clientSecret": "{}"', "DB_PASSWORD='{}'"]:
                line = pattern.format(value)
                self.assertEqual(rules(line), ["high-entropy"])
                self.assertNotIn(value, json.dumps(find_secrets(line)))
                self.assertNotIn(value, redact_secrets(line))
                self.assertEqual(rules(line + " # openaunt:allow-secret"), [])
                self.assertNotIn(value, redact_for_model(line + " # openaunt:allow-secret"))
        for line in ["checksum=" + values[1], "request_id=" + values[0], "api_key=" + "a1" * 25,
                     "token=process.env.ACCESS_TOKEN", "password=short123", "secret=" + "0123456789abcdef" * 3]:
            self.assertEqual(rules(line), [], line)
        self.assertEqual(rules("token=ghp_" + values[0] + "A123"), ["github-token"])

    def test_outbound_masking_preserves_lines_and_ignores_suppression(self):
        lines = ['+DB_PASSWORD="private value"', '{"clientSecret": "private value"}', "Authorization: Bearer private_token",
                 "db = 'postgres://user:private@localhost/app'", "api_key=private", GITHUB + " # openaunt:allow-secret", "safe()"]
        masked = redact_for_model("\n".join(lines))
        self.assertNotIn("private", masked)
        self.assertNotIn(GITHUB, masked)
        self.assertIn("@localhost/app", masked)
        self.assertEqual(masked.splitlines()[-1], "safe()")
        self.assertEqual(len(masked.splitlines()), len(lines))

    def test_find_secrets_matches_every_rule(self):
        self.assertEqual(list(SAMPLES), [r["id"] for r in SECRET_RULES])
        for rule, samples in SAMPLES.items():
            for secret in samples:
                self.assertEqual(rules(f'key = "{secret}";'), [rule])

    def test_registry_and_cloud_token_boundaries(self):
        for token in ["hf_" + a(33), "hf_" + a(35), "dop_v1_" + "z" * 64, "pypi-AgEI" + a(49)]:
            self.assertEqual(rules(token), [])
        for rule in ("pypi-token", "huggingface-token", "digitalocean-token"):
            token = SAMPLES[rule][0]
            self.assertEqual(rules("prefix_" + token), [])
            self.assertEqual(rules(token + " # openaunt:allow-secret"), [])
            self.assertNotIn(token[5:], json.dumps(find_secrets(token)))

    def test_a_token_behind_an_escape_in_source_code(self):
        for rule, samples in SAMPLES.items():
            for secret, escape in ((secret, escape) for secret in samples for escape in ("\\n", "\\r\\n", "\\t")):
                line = f'x = "a{escape}{secret}{escape}b"'
                self.assertEqual(rules(line), [rule], line)
                self.assertNotIn(secret, redact_secrets(line))
        # Other letters behind a backslash, and the letter without one, are part of a name.
        for before in ("\\d", "\\w", "/n", "n", "\\n_", "\\nx"):
            self.assertEqual(rules(before + GITHUB), [], before)

    def test_outbound_masking_of_text_in_text(self):
        for line in [
            r'x = "{\"password\": \"private value\"}"', r"x = '{\'api_key\': \'private value\'}'", r'x = "a\npassword=private"', r'x = "{\"client_secret\":\"private \\\" private\", \"b\": 1}"',
            r'x = "\tDB_PASSWORD = \"private"', r'x = "password: \"private value',
        ]:
            self.assertNotIn("private", redact_for_model(line), line)
        self.assertIn(r', \"user\": \"kept\"}"; kept()', redact_for_model(r'x = "{\"password\": \"private\", \"user\": \"kept\"}"; kept()'))

    def test_masking_of_escapes_takes_linear_time(self):
        for text in [r"\n" * 300_000, r"\ngh" * 200_000, r'\"' * 300_000, r'password\": \"' * 60_000, r'password=\"' + "\\" * 500_000, r"\npassword" * 60_000]:
            start = time.perf_counter()
            find_secrets(text)
            redact_for_model(text)
            self.assertLess(time.perf_counter() - start, 3, text[:20])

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
        self.assertEqual(find_secrets(f"{GITHUB} // openaunt:allow-secret"), [])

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
