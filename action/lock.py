"""Write requirements.lock, from which action.yml installs what OpenCAnt needs: python action/lock.py

Takes the newest versions that pyproject.toml allows. The hashes are those that pypi.org states for the wheels
of a Linux runner. Needs Python 3.11 or newer with pip, on any system.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOCK = HERE / "requirements.lock"
# What action.yml accepts: CPython 3.x on Linux, glibc or musl.
MINORS = [11, 12, 13]
MACHINES = ["x86_64", "aarch64"]
PLATFORMS = ["manylinux", "musllinux"]
SYSTEM = {"sys_platform": "linux", "platform_system": "Linux", "os_name": "posix"}

# Runs in the throwaway environment, where pip brings a parser for requirements. What pip installed there is right
# for this computer. A runner can need other packages, so this follows the metadata with the markers of each runner.
NEEDED = """
import importlib.metadata, json, sys
from pip._vendor.packaging.requirements import Requirement
from pip._vendor.packaging.specifiers import SpecifierSet
from pip._vendor.packaging.utils import canonicalize_name

top, runners = json.load(sys.stdin)
versions, missing = {}, set()
for runner in runners:
    todo, seen = [Requirement(line) for line in top], set()
    while todo:
        requirement = todo.pop()
        name = canonicalize_name(requirement.name)
        try:
            package = importlib.metadata.distribution(name)
        except importlib.metadata.PackageNotFoundError:
            package = None
        if not package or not requirement.specifier.contains(package.version, prereleases=True):
            requirement.marker = None
            missing.add(str(requirement))
            continue
        if not SpecifierSet(package.metadata["Requires-Python"] or "").contains(runner["python_full_version"]):
            sys.exit(f"{name} {package.version} does not support Python {runner['python_version']}")
        versions[name] = package.version
        for extra in {"", *requirement.extras} - {e for n, e in seen if n == name}:
            seen.add((name, extra))
            children = map(Requirement, package.requires or [])
            todo += [r for r in children if not r.marker or r.marker.evaluate({**runner, "extra": extra})]
json.dump([versions, sorted(missing)], sys.stdout)
"""


def runners() -> list[dict]:
    """The marker variables of each supported runner. packaging adds those that are not here from this computer."""
    python = {"implementation_name": "cpython", "platform_python_implementation": "CPython"}
    return [
        {**SYSTEM, **python, "platform_machine": machine, "python_version": f"3.{minor}", "python_full_version": f"3.{minor}.0", "implementation_version": f"3.{minor}.0"}
        for minor in MINORS
        for machine in MACHINES
    ]


def resolve(top: list[str]) -> dict[str, str]:
    """The version of each package that `top` needs on any of the runners."""
    # Without the settings of this computer, as in action.yml.
    env = {name: value for name, value in os.environ.items() if not name.upper().startswith(("PYTHON", "PIP_"))}
    env["PIP_CONFIG_FILE"] = os.devnull
    with tempfile.TemporaryDirectory() as directory:
        subprocess.run([sys.executable, "-I", "-m", "venv", "venv"], cwd=directory, env=env, check=True)
        python = Path(directory, "venv", "Scripts/python.exe" if os.name == "nt" else "bin/python")
        wanted = list(top)
        while True:
            install = ["-m", "pip", "--isolated", "install", "--quiet", "--disable-pip-version-check", "--only-binary", ":all:"]
            subprocess.run([python, "-I", *install, *wanted], cwd=directory, env=env, check=True)
            answer = subprocess.run([python, "-I", "-c", NEEDED], cwd=directory, env=env, check=True, input=json.dumps([top, runners()]), stdout=subprocess.PIPE, text=True)
            versions, missing = json.loads(answer.stdout)
            if not missing:
                return versions
            if set(missing) <= set(wanted):
                sys.exit(f"cannot be installed together: {', '.join(wanted)}")
            wanted += missing


def runs_on(wheel: str, minor: int, machine: str, platform: str) -> bool:
    """Whether CPython 3.`minor` on such a runner can use the wheel with this file name."""
    pythons, abis, platforms = (tags.split(".") for tags in wheel.removesuffix(".whl").split("-")[-3:])
    if platforms != ["any"] and not any(re.fullmatch(rf"({platform}\w*|linux)_{machine}", p) for p in platforms):
        return False
    if f"cp3{minor}" in abis:
        return f"cp3{minor}" in pythons
    if "abi3" in abis:
        return any(re.fullmatch(r"cp3\d+", p) and int(p[3:]) <= minor for p in pythons)
    return "none" in abis and any(p in ("py3", f"cp3{minor}") or (re.fullmatch(r"py3\d+", p) and int(p[3:]) <= minor) for p in pythons)


def hashes(name: str, version: str) -> list[str]:
    """The SHA-256 of each wheel that a runner can use. Ends the program when there is a runner without one."""
    with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=60) as answer:
        files = {f["filename"]: f["digests"]["sha256"] for f in json.load(answer)["urls"] if f["packagetype"] == "bdist_wheel"}
    found = set()
    for minor in MINORS:
        for machine in MACHINES:
            for platform in PLATFORMS:
                usable = {digest for wheel, digest in files.items() if runs_on(wheel, minor, machine, platform)}
                if not usable:
                    sys.exit(f"{name} {version} has no wheel for Python 3.{minor} on {platform} {machine}")
                found |= usable
    return sorted(found)


def parse(text: str) -> dict[str, list[str]]:
    """The hashes of each `name==version`."""
    entries = {}
    for line in text.replace("\\\n", " ").splitlines():
        if line.strip() and not line.startswith("#"):
            requirement, *options = line.split()
            entries[requirement] = [option.removeprefix("--hash=sha256:") for option in options]
    return entries


def main() -> None:
    top = tomllib.loads((HERE.parent / "pyproject.toml").read_text("utf-8"))["project"]["dependencies"]
    old = parse(LOCK.read_text("utf-8")) if LOCK.exists() else {}
    new = {f"{name}=={version}": hashes(name, version) for name, version in sorted(resolve(top).items())}
    lines = [f"# Written by action/lock.py for {', '.join(top)}. Do not edit."]
    for requirement, digests in new.items():
        lines.append(" \\\n".join([requirement, *(f"    --hash=sha256:{digest}" for digest in digests)]))
    LOCK.write_text("\n".join(lines) + "\n", "utf-8", newline="\n")
    for requirement in sorted(old.keys() | new.keys()):
        if requirement not in new:
            print(f"- {requirement}")
        elif requirement not in old:
            print(f"+ {requirement} ({len(new[requirement])} hashes)")
        elif old[requirement] != new[requirement]:
            print(f"~ {requirement}: other files, now {len(new[requirement])} hashes")
    if old == new:
        print("no changes")


if __name__ == "__main__":
    main()
