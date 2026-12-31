import re
import runpy
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).parent.parent
ACTION = (ROOT / "action.yml").read_text("utf-8")

# What a workflow that uses the action relies on: whether the input is required, and its default.
INPUTS = {
    "anthropic-api-key": (True, None),
    "github-token": (False, "${{ github.token }}"),
    "model": (False, "claude-sonnet-5-6"),
    "effort": (False, "medium"),
    "fail-on": (False, "critical"),
    "comment-on": (False, "major"),
    "exclude": (False, "''"),
    "security-only": (False, "'false'"),
    "sarif-file": (False, "''"),
}
OUTPUTS = {"sarif-written": "${{ steps.review.outputs.sarif-written }}"}


def section(name):
    """The entries of a top-level key, each with its fields. Knows only the YAML that action.yml uses."""
    text = re.search(rf"^{name}:\n((?:  .*\n)+)", ACTION, re.M)[1]
    entries = re.findall(r"^  ([\w-]+):\n((?:    .*\n)+)", text, re.M)
    return {key: dict(re.findall(r"^    ([\w-]+): (.*)$", fields, re.M)) for key, fields in entries}


def run_scripts():
    """The text of each `run`, in order: what follows it on its line, and all lines that are indented deeper."""
    scripts = []
    column = None
    for line in ACTION.splitlines():
        start = re.match(r"([ -]*)run:(.*)", line)
        if start:
            column = len(start[1])
            scripts.append(start[2])
        elif column is not None and (not line.strip() or len(line) - len(line.lstrip()) > column):
            scripts[-1] += "\n" + line
        else:
            column = None
    return scripts


def commands(script):
    """The lines of a script that are not comments or messages, with continued lines joined."""
    return [line for line in script.replace("\\\n", " ").splitlines() if not re.match(r"\s*(echo|#)", line)]


def lock_entries():
    """The options of each requirement in the lock file."""
    text = (ROOT / "action" / "requirements.lock").read_text("utf-8").replace("\\\n", " ")
    return {line.split()[0]: line.split()[1:] for line in text.splitlines() if line.strip() and not line.startswith("#")}


class ActionTest(unittest.TestCase):
    def test_inputs_and_outputs_are_those_that_workflows_use(self):
        inputs = {name: (fields.get("required") == "true", fields.get("default")) for name, fields in section("inputs").items()}
        self.assertEqual(inputs, INPUTS)
        self.assertEqual({name: fields["value"] for name, fields in section("outputs").items()}, OUTPUTS)

    def test_no_script_holds_an_expression(self):
        self.assertEqual(len(run_scripts()), 2)
        for script in run_scripts():
            self.assertNotIn("${{", script)

    def test_every_input_reaches_the_review_in_the_environment(self):
        install, review = run_scripts()
        variables = dict(re.findall(r"^        ([A-Z_]+): \$\{\{ inputs\.([\w-]+) \}\}$", ACTION, re.M))
        self.assertEqual(sorted(variables.values()), sorted(INPUTS))
        for name in variables.keys() - {"ANTHROPIC_API_KEY", "GITHUB_TOKEN"}:
            self.assertRegex(review, rf"\$\{{?{name}\b")
        # The tool reads these two itself. On a command line or in the output others could see them.
        export = "  export ANTHROPIC_API_KEY ANTHROPIC_BASE_URL GITHUB_TOKEN GITHUB_EVENT_PATH GITHUB_REPOSITORY GITHUB_API_URL\n"
        self.assertRegex(review, re.escape(export) + r' *exec "\$\{clean\[@\]\}" venv/bin/python -I ')
        for script in (install, review.replace(export, "")):
            self.assertNotRegex(script, r"ANTHROPIC_API_KEY|GITHUB_TOKEN|set -\w*x|xtrace")
        self.assertNotRegex(ACTION[ACTION.index("steps:") : ACTION.index("id: review")], r"inputs\.|secrets\.|github\.token")

    def test_uses_no_other_action(self):
        self.assertNotRegex(ACTION, r"(?m)^[ -]*uses:")

    def test_python_never_starts_without_isolated_mode(self):
        lines = [line for script in run_scripts() for line in commands(script)]
        flags = re.findall(r'\bpython3?"? (\S+)', "\n".join(lines))
        self.assertEqual(flags, ["-I"] * 5)
        pip = [line for line in lines if re.search(r"\bpip\b", line)]
        self.assertEqual(len(pip), 2)
        for line in pip:
            self.assertIn("venv/bin/python -I -m pip --isolated ", line)

    def test_each_step_cleans_the_environment_before_it_starts_a_program(self):
        # No start file, function or option from the environment, and no library.
        self.assertEqual(re.findall(r"(?m)^ *shell: (.*)$", ACTION), ["/bin/bash --noprofile --norc -p -eo pipefail {0}"] * 2)
        for name in ["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"]:
            self.assertEqual(re.findall(rf"(?m)^        {name}: (.*)$", ACTION), ["''"] * 2)
        end = "# End of the same text.\n"
        (install, rest), (review, _) = (script.split(end) for script in run_scripts())
        self.assertEqual(install, review)
        kept = re.findall(r"(?m)^ +(\w+(?: \| \w+)*)\) ;;$", install)
        self.assertEqual(
            {name.upper() for names in kept for name in names.split(" | ")},
            {"PATH", "HOME", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"},
        )
        steps = ["for name in $(compgen -e)", '*) export -n "$name"', 'PATH=$(only_outside "$PATH")', "clean=(env)", "< <(env -0)"]
        places = [install.index(step) for step in steps]
        self.assertEqual(places, sorted(places))
        self.assertLess(rest.index('cd "$directory"'), rest.index("python3 -I"))
        for script in run_scripts():
            for line in commands(script):
                if re.search(r"\bpython3? -", line):
                    self.assertRegex(line, r'"\$\{clean\[@\]\}" (venv/bin/)?python3? -I ')

    def test_installs_only_what_the_lock_file_names(self):
        installs = [line for script in run_scripts() for line in commands(script) if re.search(r"\bpip\b.* install\b", line)]
        self.assertEqual(len(installs), 1)
        arguments = installs[0].partition(" install ")[2].split()
        expected = ["--quiet", "--no-cache-dir", "--require-hashes", "--only-binary", ":all:", "--no-deps", "-r", '"$GITHUB_ACTION_PATH/action/requirements.lock"']
        self.assertEqual(arguments, expected)

    def test_the_tool_is_imported_from_the_action_only(self):
        _, review = run_scripts()
        self.assertEqual(
            re.findall(r"launcher='(.*)'", review),
            ["import os, sys; sys.path.append(sys.argv.pop(1)); from openaunt.cli import main; os.chdir(sys.argv.pop(1)); sys.exit(main())"],
        )
        self.assertIn('venv/bin/python -I -B -c "$launcher" "$GITHUB_ACTION_PATH" "$repository" ', review)
        self.assertLess(review.index('cd "$DIRECTORY"'), review.index('"$launcher"'))

    def test_the_environment_is_deleted(self):
        install, review = run_scripts()
        self.assertIn("""trap '[ "$?" -eq 0 ] || rm -rf -- "$directory"' EXIT""", install)
        self.assertIn("""trap 'rm -rf -- "$DIRECTORY"' EXIT""", review)

    def test_the_lock_file_pins_and_hashes_every_package(self):
        entries = lock_entries()
        for requirement, options in entries.items():
            self.assertRegex(requirement, r"^[a-z0-9-]+==\d+(\.\d+)*(\.post\d+)?$")
            self.assertTrue(options, requirement)
            for option in options:
                self.assertRegex(option, r"^--hash=sha256:[0-9a-f]{64}$")
        versions = dict(requirement.split("==") for requirement in entries)
        self.assertEqual(len(versions), len(entries))
        dependencies = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["dependencies"]
        number = lambda version: tuple(map(int, version.split(".")))
        for dependency in dependencies:
            name, low, high = re.fullmatch(r"([a-z0-9-]+)>=([\d.]+),<([\d.]+)", dependency.lower()).groups()
            self.assertLessEqual(number(low), number(versions[name]))
            self.assertLess(number(versions[name]), number(high))

    def test_the_lock_takes_the_wheels_of_supported_runners(self):
        runs_on = runpy.run_path(str(ROOT / "action" / "lock.py"))["runs_on"]
        for wheel, expected in {
            "a-1-py3-none-any.whl": True,
            "a-1-py2.py3-none-any.whl": True,
            "a-1-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl": True,
            "a-1-1-cp39-abi3-manylinux_2_28_x86_64.whl": True,
            "a-1-py3-none-manylinux2014_x86_64.whl": True,
            "a-1-cp313-abi3-manylinux_2_28_x86_64.whl": False,
            "a-1-cp311-cp311-manylinux2014_x86_64.whl": False,
            "a-1-cp313-cp313t-manylinux2014_x86_64.whl": False,
            "a-1-cp312-cp312-manylinux2014_aarch64.whl": False,
            "a-1-cp312-cp312-musllinux_1_1_x86_64.whl": False,
            "a-1-cp312-cp312-win_amd64.whl": False,
            "a-1-py2-none-any.whl": False,
        }.items():
            self.assertEqual(runs_on(wheel, 12, "x86_64", "manylinux"), expected, wheel)

    def test_checks_the_python_version_before_it_installs(self):
        install, _ = run_scripts()
        self.assertLess(install.index("(3, 11) <= sys.version_info[:2] <= (3, 13)"), install.index("-m venv"))
        self.assertIn("needs Python 3.11, 3.12 or 3.13", install)
        self.assertIn("actions/setup-python", install)

    def test_refuses_an_existing_sarif_file_and_reports_only_its_own(self):
        _, review = run_scripts()
        refusal = '[ -n "$SARIF_FILE" ] && { [ -e "$SARIF_FILE" ] || [ -L "$SARIF_FILE" ]; }'
        self.assertLess(review.index(refusal), review.index('"$launcher"'))
        self.assertLess(review.index('"$launcher"'), review.index('echo "sarif-written=true" >> "$GITHUB_OUTPUT"'))
        self.assertIn('--base "refs/remotes/origin/$BASE_REF" --github', review)


class TestWorkflowTest(unittest.TestCase):
    def test_every_test_file_is_in_exactly_one_part(self):
        parts = re.search(r"^ +tests: \[(.*)\]$", (ROOT / ".github/workflows/tests.yml").read_text("utf-8"), re.M)[1]
        found = [file.name for pattern in re.findall("'([^']+)'", parts) for file in (ROOT / "tests").glob(pattern)]
        self.assertEqual(sorted(found), sorted(file.name for file in (ROOT / "tests").glob("test*.py")))
