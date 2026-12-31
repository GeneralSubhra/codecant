import ast
import unittest
from pathlib import Path

from openaunt import cvss
from openaunt.cvss import base_score, parse_vector, rating

# Worked out from the formulas, in decimals and without the module. Each comment has
# 1 - (1 - C)(1 - I)(1 - A), then the impact, which is 6.42 times that when the scope is unchanged and
# 7.52(x - 0.029) - 3.25(x - 0.02)^15 when it is changed, plus the exploitability 8.22 AV AC PR UI. The sum is rounded up.
SCORES = [
    # 0.9148: 5.873 + 3.887 = 9.760
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
    # 0.9148: 6.048 + 3.887 times 1.08 = 10.000, at most 10
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Critical"),
    # 0.5600: 3.595 + 3.887 = 7.482
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "High"),
    # 0.8064: 5.177 + 3.887 = 9.064
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1, "Critical"),
    # 0.8490: 5.451 + 3.887 = 9.338
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L", 9.4, "Critical"),
    # 0.9148: 5.873 + 2.835 = 8.708
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, "High"),
    # 0.5600: 3.595 + 2.835 = 6.430
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, "Medium"),
    # 0.9148: 5.873 + 1.235 = 7.108
    ("AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2, "High"),
    # 0.9148: 6.048 + 2.286 times 1.08 = 9.001
    ("AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 9.1, "Critical"),
    # 0.3916: 2.727 + 2.835 times 1.08 = 6.007
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Medium"),
    # 0.3916: 2.727 + 2.268 times 1.08 = 5.395
    ("AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, "Medium"),
    # 0.5600: 3.595 + 2.835 = 6.430
    ("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", 6.5, "Medium"),
    # 0.9148: 5.873 + 2.835 = 8.708
    ("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8, "High"),
    # 0.9148: 5.873 + 2.221 = 8.094
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1, "High"),
    # 0.5600: 3.595 + 2.221 = 5.816
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9, "Medium"),
    # 0.2200: 1.412 + 1.620 = 3.033
    ("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1, "Low"),
    # 0.9148: 5.873 + 1.835 = 7.708
    ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "High"),
    # 0.9148: 6.048 + 2.012 times 1.08 = 8.705
    ("AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 8.8, "High"),
    # 0.5600: 3.595 + 1.048 = 4.644
    ("AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N", 4.7, "Medium"),
    # 0.9148: 5.873 + 0.523 = 6.396
    ("AV:P/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.4, "Medium"),
    # 0.9148: 5.873 + 2.835 = 8.708
    ("AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.8, "High"),
    # 0.2200: 1.412 + 1.620 = 3.033
    ("AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.1, "Low"),
    # 0.5254: 3.373 + 3.887 = 7.260
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L", 7.3, "High"),
    # 0.2200: 1.436 + 3.887 times 1.08 = 5.749
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", 5.8, "Medium"),
    # 0.0000: 0.000 + 3.887 = 0.000, no impact
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "None"),
    # 0.0000: -0.218 + 3.887 times 1.08 = 0.000, no impact
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N", 0.0, "None"),
    # 0.2200: 1.412 + 0.166 = 1.578
    ("AV:P/AC:H/PR:H/UI:N/S:U/C:L/I:N/A:N", 1.6, "Low"),
    # 0.5254: 3.373 + 0.515 = 3.888
    ("AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L", 3.9, "Low"),
    # 0.2200: 1.436 + 2.221 times 1.08 = 3.950
    ("AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:N/A:N", 4.0, "Medium"),
    # 0.6568: 4.717 + 1.668 times 1.08 = 6.896
    ("AV:N/AC:L/PR:H/UI:R/S:C/C:H/I:L/A:N", 6.9, "Medium"),
    # 0.7323: 4.701 + 2.221 = 6.923
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:L", 7.0, "High"),
    # 0.8490: 5.971 + 2.268 times 1.08 = 8.899
    ("AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:L", 8.9, "High"),
    # 0.9148: 6.048 + 2.268 times 1.08 = 8.981
    ("AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H", 9.0, "Critical"),
    # 0.7323: 5.269 + 3.887 times 1.08 = 9.888
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:L", 9.9, "Critical"),
]


class CvssTest(unittest.TestCase):
    def test_scores_and_ratings(self):
        for vector, score, band in SCORES:
            with self.subTest(vector):
                self.assertEqual(base_score(parse_vector(f"CVSS:3.1/{vector}")), score)
                self.assertEqual(rating(score), band)

    def test_the_bands_begin_and_end_where_the_specification_says(self):
        for score, band in [(0.0, "None"), (0.1, "Low"), (3.9, "Low"), (4.0, "Medium"), (6.9, "Medium"), (7.0, "High"), (8.9, "High"), (9.0, "Critical"), (10.0, "Critical")]:
            self.assertEqual(rating(score), band)
        self.assertLessEqual({0.0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0}, {score for _, score, _ in SCORES})

    def test_rounding_up_ignores_the_noise_of_floating_point(self):
        self.assertEqual([cvss._round_up(value) for value in (4.0, 4.000000001, 4.00001, 4.02, 4.1, 0.1 + 0.2)], [4.0, 4.0, 4.1, 4.1, 4.1, 0.3])

    def test_the_metrics_can_be_in_any_order(self):
        parts = SCORES[0][0].split("/")
        self.assertEqual(parse_vector("/".join(["CVSS:3.1", *reversed(parts)])), parse_vector("/".join(["CVSS:3.1", *parts])))

    def test_anything_else_is_not_a_vector(self):
        good = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        self.assertIsNotNone(parse_vector(good))
        bad = [
            None, 7.5, [good], "", "CVSS:3.1", good[9:], good.replace("3.1", "3.0"), good.replace("CVSS", "cvss"), good.replace("/A:H", ""), good.replace("/A:H", "/C:H"), good + "/C:H", good + "/E:P",
            good + "/", good + "\n", " " + good, good.replace("AV:N", "AV:X"), good.replace("AV:N", "AV:n"), good.replace("AV:N", "AV"), good.replace("AV:N", "AV:N:N"), good.replace("AV:N", "AV: N"), good.replace("S:U", "S:H"),
        ]  # fmt: skip
        for text in bad:
            with self.subTest(text):
                self.assertIsNone(parse_vector(text))

    def test_the_module_is_python_3_11(self):
        ast.parse(Path(cvss.__file__).read_text("utf-8"), feature_version=(3, 11))


if __name__ == "__main__":
    unittest.main()
