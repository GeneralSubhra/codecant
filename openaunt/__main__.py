import os
import sys

# `python -m` puts the working directory first on the module path. That is the repository under
# review, and its json.py or anthropic.py must not be imported.
sys.path[:] = [p for p in sys.path if os.path.abspath(p) != os.getcwd()]

from .cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
