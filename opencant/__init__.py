"""The earlier name of openaunt, for hooks and workflows that still call it: `python -m opencant` runs openaunt."""

# With its path every module of openaunt is found under this name too, also the ones that `python -m` runs.
from openaunt import __path__, __version__  # noqa: F401
