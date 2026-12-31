# Contributing

Bug reports, false positives, new rules and documentation fixes are all welcome.

## Good places to start

- **A false positive or a missed problem.** Open an issue with the smallest piece of code that shows it. These reports improve the scanners the most.
- **A new rule.** Most rules are in `opencant/scanners/`, in `sast.py`, `iac.py` and `antipatterns.py`. The other scanners have a file each there. Each rule needs a test with code that it reports and similar code that it leaves alone.
- **Trying it where it has not been tried.** [Limits](README.md#limits) lists what has not been verified yet.

## Set up

You need Python 3.11 or newer and git.

```sh
git clone https://github.com/GeneralSubhra/codecant
cd codecant
python -m pip install -e .
python -m unittest discover -s tests
```

The tests need no API key. The whole suite takes several minutes. To run one file: `python -m unittest discover -s tests -p test_cvss.py`.

## Pull requests

- Keep a pull request to one change, and say what it fixes and how you checked it.
- Add or change a test when the behaviour changes.
- Do not add a dependency without asking in an issue first. `anthropic` is the only one.
- Never put real keys or private code in an issue, a test or a screenshot.

Security problems in OpenCAnt itself go through [SECURITY.md](SECURITY.md), not a public issue.
