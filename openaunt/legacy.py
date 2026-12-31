"""The names from before this tool was renamed from OpenCAnt to OpenAunt.

Nothing new gets one of them, apart from the one at the end. They are still read, because they are in places that only the user can change.
To drop one, remove it here and where it is used. The old command and module are the package opencant/ and its script in pyproject.toml.
The page and the editor extension cannot import this: see LEGACY_KEYS in ui/public/app.js and LEGACY_SECTION in ide/vscode/extension.js.
"""

import os
from collections.abc import Mapping

VARIABLES = "OPENAUNT_"
# In the .env files, shells and services of users.
OLD_VARIABLES = "OPENCANT_"
# The directory of the user with the registry, the runs and the decisions. ui/move.py copies it.
DATA_DIRECTORY = "opencant"
# The rules and learnings that are committed to repositories.
GUIDANCE_DIR = ".opencant"
# In comments in the code of users, with `:allow-secret` or `:ignore` after it. Without these, all that was silenced would be reported again.
MARKER = "opencant"
# In the comments on open pull requests, which would be posted a second time.
SUMMARY_MARKER = "<!-- opencant-summary -->"
FINDING_MARKER = "<!-- opencant:"
# In scripts that call the API of the dashboard.
TOKEN_HEADER = "X-OpenCAnt-Token"
# Published by the owners of sites, in the DNS and on the site, and named in the stored verifications.
TXT_NAME = "_opencant-verify"
PROOF_FILE = "/.well-known/opencant-verify.txt"
PROOF_PREFIX = "opencant-verify="
# In .git of the dashboard's copies of repositories: when they were fetched and used.
FETCHED = "opencant-fetched"

# This one is still written.
# The user agent of the passive web check. A user's firewall lets exactly this name through, so it changes only when that rule has been updated.
WEB_CHECK_AGENT = "opencant-passive-check"


def variable_names(name: str) -> tuple[str, ...]:
    """The new and the old name of an environment variable of this tool, given either. Any other name stays alone."""
    for prefix in (VARIABLES, OLD_VARIABLES):
        if name.startswith(prefix):
            rest = name.removeprefix(prefix)
            return VARIABLES + rest, OLD_VARIABLES + rest
    return (name,)


def variable(name: str, env: Mapping[str, str] | None = None) -> str | None:
    """The value under the new name, or under the old one when the new one is absent. An empty value is not absent."""
    env = os.environ if env is None else env
    return next((env[known] for known in variable_names(name) if known in env), None)
