import os
import sys

# As in ../__main__.py: `python -m` puts the working directory first on the module path, and its files must not be imported.
sys.path[:] = [p for p in sys.path if os.path.abspath(p) != os.getcwd()]

from .server import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
