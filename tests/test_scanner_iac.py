import json
import random
import tracemalloc
import unittest
import unittest.mock

from test_gitdiff import temp_repo, write
from test_scanner_sast import SECRETS, run_limited, time_limit, worst_cases

from openaunt.scanners import iac, sast
from openaunt.scanners.iac import RULES, scan_iac

MEGABYTE = 1024 * 1024
# Put together here, so that a scan of this repository does not find it.
TOKEN = "ghp" + "_" + "a1B2" * 9

USER = "\nUSER app\n"
DEPLOYMENT = "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
CONTAINER = DEPLOYMENT + "      containers:\n      - name: a\n        image: a:1\n        securityContext:\n"
SECRET = "apiVersion: v1\nkind: Secret\n"
STEPS = "    steps:\n"
WORKFLOW = "on: push\njobs:\n  a:\n" + STEPS
TARGET = "on:\n  pull_request_target:\n    types: [opened]\npermissions:\n  contents: read\njobs:\n  a:\n" + STEPS
GROUP = 'resource "aws_security_group" "a" {{\n  ingress {{\n    from_port = {}\n    to_port = {}\n    protocol = "tcp"\n    cidr_blocks = ["{}"]\n  }}\n}}\n'

# By kind of file and rule: its severity, files that break it with the line, and files that do not.
DOCKER = {
    "001": ("minor", [("FROM a:1", 1), ("FROM a:1\nUSER app\nUSER root", 3), ("FROM a:1\nUSER 0:0", 2), ("FROM a:1 AS b\nUSER app\nFROM a:1\nCOPY --from=b . .", 3)], ["FROM a:1" + USER, "FROM a:1\nUSER root\nRUN b\nUSER app", "FROM a:1 AS b\nUSER app\nFROM b", "FROM gcr.io/distroless/static:nonroot", "FROM a:1\nRUN <<EOF\nUSER root\nEOF" + USER, "FROM a:1\nRUN echo $((1<<b)) $((1 <<b)) $((1<<20))" + USER, "FROM $A\nRUN b", "# FROM a"]),
    "002": ("minor", [("FROM a" + USER, 1), ("FROM --platform=linux/amd64 localhost:5000/a:latest AS b" + USER, 1)], ["FROM a:1" + USER, "FROM a@sha256:" + "0" * 64 + USER, "ARG B=a\nFROM $B" + USER, "FROM scratch" + USER, "FROM a:1 AS b\nFROM b" + USER, "FROM ${B}" + USER]),
    "003": ("minor", [("FROM a:1\nADD https://a.b/c /c" + USER, 2)], ["FROM a:1\nADD c /c" + USER, "FROM a:1\nADD --checksum=sha256:00 https://a.b/c /c" + USER, "FROM a:1\n# ADD https://a.b/c /c" + USER]),
    "004": ("minor", [("FROM a:1\nRUN curl -fsSL https://a.b/c | sh" + USER, 2), ("FROM a:1\nRUN b && \\\n  # why\n  wget -qO- https://a.b/c \\\n  | sudo -E bash -" + USER, 5)], ["FROM a:1\nRUN curl https://a.b/c | shasum" + USER, "FROM a:1\nRUN curl https://a.b/c -o c; cat c | sh" + USER, "FROM a:1\n# RUN curl a | sh" + USER]),
    "005": ("major", [("FROM a:1\nENV DB_PASSWORD=hunter2" + USER, 2), ("FROM a:1\nARG API_KEY='a1b2c3'" + USER, 2), ("FROM a:1\nENV A=1 \\\n  AUTH_TOKEN=a1b2c3" + USER, 3), ("FROM a:1\nENV SECRET a1b2c3" + USER, 2)], ["FROM a:1\nARG API_KEY" + USER, "FROM a:1\nENV API_KEY=$KEY" + USER, "FROM a:1\nENV API_KEY=" + USER, "FROM a:1\nENV API_KEY=changeme" + USER, "FROM a:1\nENV GPG_KEY=a1b2 KEY_ID=a1b2 PUBLIC_KEY=a1 NJS_KEY=" + "A035C8C19219BA821ECEA86B64E628F8D684696D" + USER, "FROM a:1\nENV KEYBOARD=us PASSWORD_FILE=a TOKEN_TTL=5 NEXT_PUBLIC_KEY=a1" + USER]),
    "006": ("major", [("FROM a:1\nRUN curl -sLk https://a.b/c -o c" + USER, 2), ("FROM a:1\nRUN wget --no-check-certificate https://a.b/c" + USER, 2), ("FROM a:1\nRUN curl --insecure a" + USER, 2)], ["FROM a:1\nRUN curl -sL https://a.b/c-k -o c" + USER, "FROM a:1\nRUN curl a && tar -k b" + USER]),
    "007": ("minor", [("FROM a:1\nRUN chmod -R 777 /a" + USER, 2), ("FROM a:1\nCOPY --chmod=0777 a /a" + USER, 2)], ["FROM a:1\nRUN chmod 755 /a" + USER, "FROM a:1\nRUN chmod 1777 /tmp" + USER]),
}  # fmt: skip
COMPOSE = {
    "001": ("major", [("services:\n  a:\n    image: a:1\n    privileged: true # why", 4), ("services:\n  a:\n    privileged: Yes", 3)], ["services:\n  a:\n    privileged: false", "services:\n  a:\n    # privileged: true\n    image: a:1", "services:\n  a:\n    command: |\n      privileged: true"]),
    "002": ("minor", [("services:\n  a:\n    network_mode: 'host'", 3)], ["services:\n  a:\n    network_mode: bridge"]),
    "003": ("major", [("services:\n  a:\n    volumes:\n    - /var/run/docker.sock:/var/run/docker.sock:ro", 4), ("services:\n  a:\n    volumes:\n      - type: bind\n        source: /run/docker.sock", 5)], ["services:\n  a:\n    volumes:\n      - ./docker:/docker"]),
    "004": ("major", [("services:\n  db:\n    image: postgres:16\n    ports:\n      - \"5432:5432\"", 5), ("services:\n  redis:\n    build: .\n    ports: ['0.0.0.0:6379:6379']", 4), ("services:\n  a:\n    image: mongo:7\n    ports:\n      - target: 27017\n        published: 27017", 5)], ["services:\n  db:\n    image: postgres:16\n    ports:\n      - 127.0.0.1:5432:5432", "services:\n  db:\n    image: postgres:16\n    expose: [5432]", "services:\n  a:\n    image: mongo:7\n    ports:\n      - target: 27017\n        host_ip: 127.0.0.1", "services:\n  db:\n    image: postgres:16\n    ports:\n      - ${HOST}:5432:5432"]),
    "005": ("minor", [("services:\n  a:\n    ports:\n      - ${PORT:-80}:80", 4), ("services:\n  a:\n    ports:\n    - 80:80/udp", 4), ("services:\n  a:\n    ports:\n    - 127.0.0.1:80:80\n    - 81:81", 5)], ["services:\n  a:\n    ports:\n      - 127.0.0.1:80:80", "services:\n  a:\n    ports:\n      - 127.0.0.1:80:80\n      - 127.0.0.1:81:81"]),
    "006": ("major", [("services:\n  a:\n    environment:\n      DB_PASSWORD: hunter2", 4), ("services:\n  a:\n    environment:\n      - API_KEY=a1b2c3", 4)], ["services:\n  a:\n    environment:\n      DB_PASSWORD: ${DB_PASSWORD:-a1}\n      API_KEY:\n      TOKEN_URL: a1\n      SECRET_FILE: /run/a", "services:\n  a:\n    environment:\n      - API_KEY", "services:\n  a:\n    environment:\n      # API_KEY: a1b2c3\n      A: b"]),
    "007": ("minor", [("services:\n  a:\n    image: a", 3), ("services:\r\n  a:\r\n    image: \"b/a:latest\"\r\n", 3)], ["services:\n  a:\n    image: a:1", "services:\n  a:\n    image: a\n    build: .", "services:\n  a:\n    image: ${A}", "image: a"]),
}  # fmt: skip
KUBERNETES = {
    "001": ("major", [(CONTAINER + "          privileged: true", 10), (CONTAINER.removesuffix("\n") + " {privileged: true}", 9)], [CONTAINER + "          privileged: false", "a: 1\nprivileged: true", "apiVersion: a/v1\nkind: CustomResourceDefinition\nprivileged: true"]),
    "002": ("major", [(DEPLOYMENT + "      hostNetwork: true", 6), (DEPLOYMENT + "      hostPID: true", 6), (DEPLOYMENT + "      hostIPC: TRUE", 6)], [DEPLOYMENT + "      hostNetwork: false", DEPLOYMENT + "      # hostNetwork: true"]),
    "003": ("major", [(CONTAINER + "          allowPrivilegeEscalation: true", 10)], [CONTAINER + "          allowPrivilegeEscalation: false"]),
    "004": ("minor", [(DEPLOYMENT + "      containers:\n        - image: a:1", 7), (DEPLOYMENT + "      containers: []\n      initContainers:\n        - image: a:1", 8)], [DEPLOYMENT + "      securityContext:\n        runAsNonRoot: true\n      containers:\n        - image: a:1", CONTAINER + "          runAsNonRoot: true", DEPLOYMENT + "      containers:\n        - name: a"]),
    "005": ("major", [(CONTAINER + "          runAsUser: 0", 10), (CONTAINER + "          runAsNonRoot: False", 10), (CONTAINER + "          runAsNonRoot: off", 10)], [CONTAINER + "          runAsUser: 1000"]),
    "006": ("major", [(DEPLOYMENT + "      volumes:\n      - name: a\n        hostPath:\n          path: /a", 8)], [DEPLOYMENT + "      volumes:\n      - name: a\n        emptyDir: {}"]),
    "007": ("minor", [(CONTAINER.replace("a:1", "a"), 8), (CONTAINER.replace("a:1", "b/a:latest"), 8)], [CONTAINER.replace("a:1", "{{ .Values.image }}"), CONTAINER.replace("a:1", "b:5000/a:1")]),
    "008": ("major", [(SECRET + "data:\n  a: aHVudGVyMg==", 4), ("---\n" + SECRET + "stringData:\n  a: |\n    hunter 2\n", 5)], [SECRET + "data:\n  a: \"\"", SECRET + "stringData:\n  a: ${A}", "apiVersion: v1\nkind: ConfigMap\ndata:\n  a: b", SECRET + "metadata:\n  name: a"]),
    "009": ("minor", [("apiVersion: v1\nkind: Service\nspec:\n  type: LoadBalancer", 4), ("apiVersion: v1\nkind: Service\nspec:\n  type: NodePort", 4)], ["apiVersion: v1\nkind: Service\nspec:\n  type: ClusterIP", "apiVersion: v1\nkind: A\nspec:\n  type: NodePort"]),
}  # fmt: skip
TERRAFORM = {
    "001": (
        "major",
        [(GROUP.format(22, 22, "0.0.0.0/0"), 6), (GROUP.format(3000, 4000, "::/0"), 6), (GROUP.format(0, 0, "0.0.0.0/0"), 6), ('resource "aws_security_group_rule" "a" {\n  type = "ingress"\n  protocol = "-1"\n  cidr_blocks = [\n    "0.0.0.0/0",\n  ]\n}', 4), ('resource "aws_vpc_security_group_ingress_rule" "a" {\n  from_port = 22\n  to_port = 22\n  cidr_ipv4 = "0.0.0.0/0"\n}', 4), ('resource "aws_security_group" "a" {\n  ingress = [{ from_port = 22, to_port = 22,\n    cidr_blocks = ["0.0.0.0/0"] }]\n}', 3)],
        [GROUP.format(22, 22, "10.0.0.0/8"), GROUP.format(22, 22, "0.0.0.0/0").replace("ingress", "egress"), 'resource "aws_security_group_rule" "a" {\n  type = "egress"\n  protocol = "-1"\n  cidr_blocks = ["0.0.0.0/0"]\n}', "/* " + GROUP.format(22, 22, "0.0.0.0/0") + "*/"],
    ),
    "002": ("minor", [(GROUP.format(443, 443, "0.0.0.0/0"), 6), (GROUP.format("var.a", "var.a", "0.0.0.0/0"), 6)], [GROUP.format(443, 443, "10.0.0.0/8")]),
    "003": ("major", [('resource "a" "b" {\n  acl = "public-read"\n}', 2), ('resource "a" "b" {\n  block_public_acls = false # why\n}', 2)], ['resource "a" "b" {\n  acl = "private"\n  block_public_acls = true\n}', '# acl = "public-read"', 'a = "acl = public-read"']),
    "004": ("major", [('resource "a" "b" {\n  c { encrypted = false }\n}', 2), ('resource "a" "b" {\n  storage_encrypted = false\n}', 2)], ['resource "a" "b" {\n  encrypted = true\n  storage_encrypted = var.a\n}']),
    "005": ("major", [('resource "aws_db_instance" "a" {\n  publicly_accessible = true\n}', 2)], ['resource "aws_db_instance" "a" {\n  publicly_accessible = false\n}', 'resource "a" "b" {\n  publicly_accessible = true\n}']),
    "006": (
        "critical",
        [('resource "a" "b" {\n  password = "hunter2"\n}', 2), ('provider "aws" {\n  secret_key = "a1b2c3"\n}', 2), ('variable "db_password" {\n  type = string\n  default = "password"\n}', 3), ('a = <<EOT\n}\nEOT\nresource "a" "b" {\n  access_key = "a1b2c3"\n}', 5)],
        ['resource "a" "b" {\n  password = var.password\n  secret_key = "${var.a}"\n  access_key = ""\n  api_key = "your-key"\n}', 'variable "password" {\n  type = string\n}', 'variable "a" {\n  default = "a1b2c3"\n}', 'b {\n  key = "a/terraform.tfstate"\n  secret = "app-secret"\n}', 'a = <<EOT\npassword = "hunter2"\nEOT\n'],
    ),
    "007": (
        "major",
        [('data "a" "b" {\n  statement {\n    actions = ["*"]\n    resources = ["*"]\n  }\n}', 3), ('resource "a" "b" {\n  policy = jsonencode({\n    Statement = [{\n      Effect = "Allow"\n      Action = "s3:*"\n      Resource = "*"\n    }]\n  })\n}', 5)],
        ['data "a" "b" {\n  statement {\n    actions = ["s3:Get*"]\n    resources = ["*"]\n  }\n}', 'data "a" "b" {\n  statement {\n    actions = ["s3:*"]\n    resources = ["arn:aws:s3:::a"]\n  }\n}', 'data "a" "b" {\n  statement {\n    effect = "Deny"\n    actions = ["*"]\n    resources = ["*"]\n  }\n}', 'data "a" "b" {\n  statement {\n    actions = ["kms:*"]\n    resources = ["*"]\n    principals { type = "AWS" }\n  }\n}'],
    ),
}  # fmt: skip
HEAD = "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
SCRIPT = WORKFLOW + "      - uses: actions/github-script@v7\n        with:\n          script: |\n"
ACTIONS = {
    "001": ("critical", [(TARGET + HEAD, 11), (TARGET.replace("\n  pull_request_target:\n    types: [opened]", " [push, pull_request_target]") + HEAD, 9)], [WORKFLOW + HEAD, TARGET + "      - uses: actions/checkout@v4", TARGET + HEAD.replace("head", "base")]),
    "002": ("major", [(WORKFLOW + "      - run: echo ${{ github.event.issue.title }}", 5), (WORKFLOW + "      - name: a\n        run: |\n          a\n          echo \"${{github.head_ref}}\"", 8)], [WORKFLOW + "      - run: echo ${{ github.event.issue.number }} ${{ github.sha }}", WORKFLOW + "      - env:\n          A: ${{ github.event.issue.title }}\n        run: echo \"$A\"", WORKFLOW + "      # - run: echo ${{ github.event.issue.title }}\n      - run: a"]),
    "003": ("major", [("permissions: write-all\n" + WORKFLOW, 1), (TARGET.replace("permissions:\n  contents: read\n", ""), 2)], [WORKFLOW, TARGET, "permissions: read-all\n" + WORKFLOW]),
    "004": ("minor", [(WORKFLOW + "      - uses: a/b@v1", 5), (WORKFLOW + "      - uses: a/b/c@main # v1", 5)], [WORKFLOW + "      - uses: a/b@" + "0a" * 20 + " # v1", WORKFLOW + "      - uses: actions/checkout@v4\n      - uses: github/codeql-action/init@v3\n      - uses: ./a\n      - uses: docker://a:1"]),
    "005": ("major", [(SCRIPT + "            console.log('${{ github.event.issue.title }}')", 8), (SCRIPT + "            const msg = '${{ github['event'].comment.body }}'", 8)], [SCRIPT + "            console.log(context.payload.issue.title)", SCRIPT + "            console.log(process.env.TITLE)", SCRIPT.replace("actions/github-script", "./local") + "            ${{ github.event.issue.title }}"]),
}  # fmt: skip


def check(function, source):
    return [(f["line"], f["rule"], f["severity"]) for f in iac.build_findings("a", source.split("\n"), function(source), RULES)]


class RulesTest(unittest.TestCase):
    def test_workflow_index_access(self):
        self.assertEqual(check(iac._workflow, TARGET + HEAD.replace(".head.sha", "['head']['sha']")), [(11, "OC-IAC-GHA-001", "critical")])
        self.assertEqual(check(iac._workflow, WORKFLOW + "      - run: echo ${{ github.event['issue'].title }}"), [(5, "OC-IAC-GHA-002", "major")])

    def test_every_rule(self):
        groups = {"DOCKER": (iac._dockerfile, DOCKER), "COMPOSE": (iac._compose, COMPOSE), "K8S": (iac._kubernetes, KUBERNETES), "TF": (iac._terraform, TERRAFORM), "GHA": (iac._workflow, ACTIONS)}
        self.assertEqual([f"OC-IAC-{group}-{number}" for group, (_, cases) in groups.items() for number in cases], list(RULES))
        for group, (function, cases) in groups.items():
            for number, (severity, bad, good) in cases.items():
                for source, line in bad:
                    with self.subTest(group, number=number, bad=source):
                        self.assertEqual(check(function, source), [(line, f"OC-IAC-{group}-{number}", severity)])
                for source in good:
                    with self.subTest(group, number=number, good=source):
                        self.assertEqual(check(function, source), [])

    def test_texts_are_complete(self):
        for rule in RULES.values():
            self.assertTrue(rule.cwe is None or rule.cwe.startswith("CWE-"))
            self.assertTrue(2 <= rule.body.count(". ") + 1 <= 4 and rule.body.endswith("."), rule.body)

    def test_yaml(self):
        [_, document] = iac._yaml("---\n# a: 1\n'a b': &x \"c # d\" # e\nlist:\n- f: [1, 'g, h']\n  i: {j: k}\n-\n  l: m\n- n\n- - o\ntext: |2\n  p: q\n\n  - r\nplain: s\n  t\n".split("\n"))
        [quoted, items, text, plain] = document.children
        self.assertEqual((quoted.key, quoted.value, quoted.line), ("a b", "c # d", 3))
        [first, second, third, fourth] = items.children
        self.assertEqual([child.value for child in first.get("f").children], ["1", "g, h"])
        self.assertEqual(first.get("i").value_of("j"), "k")
        self.assertEqual((second.value_of("l"), third.value, fourth.children[0].value), ("m", "n", "o"))
        self.assertEqual((text.children, [number for number, _ in text.text]), ([], [12, 13, 14]))
        self.assertEqual((plain.value, plain.text[0]), ("s", (16, "t")))


    def test_actions_are_listed_once(self):
        source = WORKFLOW + "      - uses: a/b@v1\n      - uses: c/d@v2 # openaunt:ignore\n      - uses: e/f@v3\n" + "      - uses: g/h@v4\n" * 30
        left_out = []
        [finding] = iac.build_findings("a", source.split("\n"), iac._workflow(source), RULES, skipped=left_out)
        self.assertEqual(left_out, [{"path": "a", "reason": "1 finding(s) suppressed by an ignore comment"}])
        self.assertEqual(finding["line"], 5)
        self.assertIn(" Used here: a/b@v1 (line 5), e/f@v3 (line 7), g/h@v4 (line 8), ", finding["body"])
        self.assertTrue(finding["body"].endswith(" and 12 more."))
        [hit] = iac._workflow(WORKFLOW + f"      - uses: a/{TOKEN}\u202e@v1")
        self.assertNotIn(TOKEN, hit.detail)
        self.assertIn("<U+202E>", hit.detail)

    def test_variable_files(self):
        for source, line in [('a = 1\ndb_password = "hunter2"', 2), ('{\n  "a": 1,\n  "db_password": "hunter2"\n}', 3), ('a = {\n  api_key = "a1b2c3"\n}', 2)]:
            self.assertEqual(check(iac._variables, source), [(line, "OC-IAC-TF-006", "critical")])
        self.assertEqual(check(iac._variables, 'db_password = ""\nregion = "a1b2c3"\npassword = "changeme"'), [])


class ScanTest(unittest.TestCase):
    def test_a_finding(self):
        result = scan_iac(temp_repo(self, {"a/Dockerfile": "FROM a:1\nUSER app\nRUN  chmod 777 a\n"}))
        rule = RULES["OC-IAC-DOCKER-007"]
        finding = {"file": "a/Dockerfile", "line": 3, "severity": "minor", "category": "security", "title": rule.title, "body": rule.body, "rule": "OC-IAC-DOCKER-007", "cwe": "CWE-732", "snippet": "RUN  chmod 777 a"}
        self.assertEqual(result, {"findings": [finding], "skipped": [], "errors": []})

    def test_files_are_chosen_by_name(self):
        docker, compose = "FROM a:1\n", "services:\n  a:\n    image: a\n"
        manifest = CONTAINER + "          privileged: true\n"
        found = {"Dockerfile": docker, "b/Dockerfile.dev": docker, "c.dockerfile": docker, "docker-compose.dev.yml": compose, "compose.yaml": compose, "k/a.yaml": manifest, "a.tf": GROUP.format(1, 1, "::/0"), "a.tfvars": 'api_key = "a1b2c3"', "b.auto.tfvars.json": '{"api_key": "a1b2c3"}', ".github/workflows/a.yml": "permissions: write-all\n"}
        others = {"Dockerfile.dockerignore": docker, "d/Dockerfile/a.txt": docker, "a.yaml": compose, "x/.github/workflows/a.yml": "permissions: write-all\n", "a.txt": manifest, "pnpm-lock.yaml": manifest}
        root = temp_repo(self, found | others | {".gitignore": "ignored.tf\n"})
        write(root, {"ignored.tf": found["a.tf"], "untracked.tf": found["a.tf"]})
        result = scan_iac(root)
        self.assertEqual([f["file"] for f in result["findings"]], sorted(found))
        self.assertEqual(result["skipped"], [])
        self.assertEqual(scan_iac(root), result)

    def test_order_and_the_ignore_marker(self):
        result = scan_iac(temp_repo(self, {"Dockerfile": "FROM a # openaunt:ignore\nFROM b\nRUN curl -k a | sh; chmod 777 b\nRUN chmod 777 a # openaunt:ignore\n"}))
        self.assertEqual([(f["line"], f["rule"][-3:]) for f in result["findings"]], [(2, "001"), (2, "002"), (3, "004"), (3, "006"), (3, "007")])
        self.assertEqual(result["skipped"], [{"path": "Dockerfile", "reason": "2 finding(s) suppressed by an ignore comment"}])
        # Also when no action is left to report.
        result = scan_iac(temp_repo(self, {".github/workflows/a.yml": WORKFLOW + "      - uses: c/d@v2 # openaunt:ignore\n"}))
        self.assertEqual((result["findings"], result["skipped"]), ([], [{"path": ".github/workflows/a.yml", "reason": "1 finding(s) suppressed by an ignore comment"}]))

    def test_no_secret_is_shown(self):
        files = {
            "Dockerfile": f"FROM a:1\nUSER b\nENV A=1 DB_PASSWORD=hunter2 API_KEY='hunter2'\nRUN curl -k -H {TOKEN} a\n",
            "compose.yml": "services:\n  a:\n    image: a:1\n    environment: {DB_PASSWORD: hunter2, API_KEY: hunter2}\n",
            "a.yaml": SECRET + "data: {data: hunter2}\nstringData:\n  b: hunter2\n",
            "a.tf": 'provider "a" { password = "hunter2" }\nb { acl = "public-read", secret_key = "hunter2", api_key = "hunter2" }\n',
        }
        findings = scan_iac(temp_repo(self, files))["findings"]
        self.assertEqual(len(findings), 8)
        text = json.dumps(findings, ensure_ascii=False)
        self.assertNotIn("hunter2", text)
        self.assertNotIn(TOKEN, text)
        self.assertIn("ENV A=1 DB_PASSWORD=[redacted] API_KEY='[redacted]'", text)

    def test_no_password_is_shown_by_another_rule(self):
        for secret in SECRETS[:3]:
            files = {
                "Dockerfile": f"FROM a:1\nUSER b\nENV DATABASE_URL=postgres://app:{secret}@db/x SECRET_KEY={secret}\nRUN curl -k -u admin:{secret} https://x\nRUN curl https://bob:{secret}@x/i.sh | sh\nADD https://bob:{secret}@x/y /y\nRUN wget --no-check-certificate --password={secret} a\nENV DB_PASSWORD {secret}\n",
                "compose.yml": f'services:\n  e:\n    environment: {{DATABASE_URL: "postgres://a:{secret}@d/x", DB_PASSWORD: "{secret}"}}\n  g: {{image: redis, command: "redis-server --requirepass {secret}"}}\n',
                "a.yaml": SECRET + f"data: {{password: {secret}, z: {secret}}}\nstringData:\n  a: x {secret}\n  {secret}!: b\n",
                "b.yaml": DEPLOYMENT + f'      containers:\n      - {{name: a, image: redis, args: "--requirepass {secret}"}}\n',
                "a.tf": f'resource "aws_db_instance" "b" {{\n connection = "Server=x;Pwd={secret}", publicly_accessible = true\n url = "postgres://a:{secret}@d/x", master_password = "{secret}"\n}}\nvariable "db_password" {{ default = "{secret}" }}\n',
                ".github/workflows/a.yml": WORKFLOW + f'    - run: curl -u bot:{secret} https://x -d "${{{{ github.event.issue.title }}}}"\n',
            }
            result = scan_iac(temp_repo(self, files))
            self.assertEqual(({f["file"] for f in result["findings"]}, result["skipped"]), (set(files), []))
            self.assertGreaterEqual(len(result["findings"]), 14)
            self.assertNotIn(secret, json.dumps(result, ensure_ascii=False))

    def test_snippets_are_clean(self):
        [finding] = scan_iac(temp_repo(self, {"Dockerfile": "FROM a:1\nUSER b\nRUN chmod 777 a # \u202e\x1b[31m\n"}))["findings"]
        self.assertEqual(finding["snippet"], "RUN chmod 777 a # <U+202E><U+001B>[31m")

    def test_files_that_cannot_be_scanned_are_skipped(self):
        files = {"a.tf": "a = 1\n" * 200_000, "b.tf": "a\0", "c.tf": "# DO NOT EDIT\n", "d.tf": "a = [" + "1, " * 3000 + "]", "e.tf": b'b "\xff" {\r\n\tacl = "public-read"\r\n'}
        result = scan_iac(temp_repo(self, files))
        self.assertEqual([(s["path"], s["reason"]) for s in result["skipped"]], [("a.tf", "over 1 MB"), ("b.tf", "binary"), ("c.tf", "generated"), ("d.tf", "generated")])
        self.assertEqual([(f["file"], f["line"]) for f in result["findings"]], [("e.tf", 2)])


FUNCTIONS = [function for _, function in iac.KINDS]
# _variables reads a file in the same way as _terraform.
SLOW_FUNCTIONS = [function for function in FUNCTIONS if function is not iac._variables]


def scan_random_input():
    words = """FROM RUN ENV ARG USER ADD root curl | sh -k chmod 777 <<EOF EOF \\ # A=1 PASSWORD=a1 https://a : - -- --- ... { } [ ] ( ) , ' " | > |2 & * ! ${ ${{ }} github.head_ref a b: services: ports:
        environment: image: volumes: privileged: true apiVersion: kind: Secret data: containers: on: run: uses: a/b@c with: ref: permissions: resource ingress = cidr_blocks 0.0.0.0/0 Action "*" /* */ // password""".split()
    words += ["\n", "\n", "\n  ", "\n    ", " ", "\t", "\r\n", "\0", "é", "\u2028", "\ud800"]
    groups = (DOCKER, COMPOSE, KUBERNETES, TERRAFORM, ACTIONS)
    valid = [source for cases in groups for _, bad, _ in cases.values() for source, _ in bad]
    chance = random.Random(1)
    for i in range(8000):
        source = chance.choice(["", " "]).join(chance.choices(words, k=chance.randrange(60)))
        if i % 2:
            source = chance.choice(valid)
            for _ in range(chance.randrange(1, 4)):
                at = chance.randrange(len(source) + 1)
                source = source[:at] + chance.choice(["", *words]) + source[at + chance.randrange(9) :]
        for function in FUNCTIONS:
            for finding in iac.build_findings("a", source.split("\n"), function(source), RULES):
                assert 1 <= finding["line"] <= source.count("\n") + 1, source


def scan_large_input():
    units = [
        "'", '"', "`", "{", "}", "[", "(", "/", "\\", "#", " #", "- ", "a: ", "a:", " '", " \"", ' "\\"', "''", "{a: ", "[a, ", "${", "${{", "<<a ", "<<EOF\n", "a\\\n", "/*", "a={", "a=[{", "\"a\" ",
        "curl ", "curl -", "curl |", "curl -k", "chmod -a ", "ENV A", "ENV KEY=a ", "RUN chmod 777 a\n", "- a: b\n", " a:\n", "ingress{", "password=\"a\",", "key", "a.", "\n", "\t", "/*\n*/",
    ]  # fmt: skip
    prefixes = ["", "RUN ", "ENV ", "services:\n a:\n  ports: ", "on: a\nrun: ", 'a "', "a = "]
    sources = ["".join(" " * i + "a:\n" for i in range(1400)), "".join(" " * i + "- a:\n" for i in range(1400)), "a {\n" * 200_000 + "}\n" * 200_000]
    for unit in units:
        # The full size once, which is enough to see that the time is not quadratic.
        sources += [prefix + unit * ((MEGABYTE // 16 if prefix else MEGABYTE) // len(unit)) for prefix in prefixes]
    for source in sources:
        for function in SLOW_FUNCTIONS:
            with time_limit((function.__name__, source[:40])):
                iac.build_findings("a", source.split("\n"), function(source), RULES)


def match_long_text():
    worst_cases(iac)


def scan_long_values():
    """One long value together with many short parts."""
    half = MEGABYTE // 4
    for source in [
        'x = ["' + "a" * half + '",' + "{}," * (half // 3) + "]",
        "x = [" + "a" * half + "," + "{b=1}," * (half // 6) + "]",
        "services:\n a:\n  image: " + "a" * half + "\n" + "  ports: [1]\n" * (half // 13),
        "services:\n " + "a" * half + ":\n" + "  ports: [1]\n" * (half // 13),
        "FROM a:1\nENV " + "a" * half + "=1 " + "KEY=a1 " * (half // 7),
        "FROM " + "a" * half + "\n" + "RUN chmod 777 a\n" * (half // 16),
        SECRET + "data:\n" + "  a: b\n" * (half // 7) + "  c: " + "a" * half,
        'resource "' + "a" * half + '" "b" {\n' + "publicly_accessible = true\n" * (half // 27) + "}",
        "on: push\njobs:\n  a:\n    steps:\n" + "      - uses: a/b@v1\n" * (half // 21) + "      - run: " + "${{ a }}" * (half // 8),
    ]:
        tracemalloc.start()
        for function in SLOW_FUNCTIONS:
            with time_limit((function.__name__, source[:40])):
                iac.build_findings("a", source.split("\n"), function(source), RULES)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        assert peak < 350 * MEGABYTE, (source[:40], peak)


STEPS = {
    ("_dockerfile", "FROM a:1\n" * 9): 19, ("_dockerfile", "RUN a \\\n" * 9): 38, ("_dockerfile", "RUN <<A <<B <<C\n" + "a\n" * 9): 45, ("_dockerfile", "ENV " + "A=1 " * 9): 20, ("_dockerfile", "RUN " + "chmod 777 a;" * 9): 11,
    ("_compose", "a: 1\n" * 9): 28, ("_compose", "services:\n" + " a:\n" * 9): 31, ("_compose", "services:\n a:\n  ports: [" + "1, " * 9 + "]"): 29, ("_compose", "services:\n a:\n  ports:\n" + "  - 1\n" * 9): 38,
    ("_compose", "services:\n a:\n  environment:\n" + "   A: 1\n" * 9): 38, ("_compose", 'a: "b" ' * 9): 12, ("_compose", "- " * 9): 10,
    ("_kubernetes", SECRET + "data:\n" + " a: b\n" * 9): 41, ("_kubernetes", DEPLOYMENT + "      containers:\n" + "      - a: b\n" * 9): 113, ("_kubernetes", SECRET + "data:\n a: |\n" + "  \n" * 9): 35,
    ("_workflow", "on: a\nrun: |\n" + " a\n" * 9): 30, ("_workflow", "run: " + "${{ a }}" * 9): 15, ("_workflow", "uses: a/b@c\n" * 9): 38,
    ("_terraform", "a = 1\n" * 9): 36, ("_terraform", "a {}\n" * 9): 54, ("_terraform", "a = [" + "{}," * 9 + "]"): 50, ("_terraform", "ingress {\n" + "a = 1\n" * 9 + "}"): 69, ("_variables", "a = 1\n" * 9): 28,
}  # fmt: skip


class LimitTest(unittest.TestCase):
    def test_every_loop_counts_its_steps(self):
        # The exact number, so that a loop that no longer counts is noticed.
        for (name, source), steps in STEPS.items():
            with self.subTest(name, source=source[:40]):
                self.assertEqual(self.steps(getattr(iac, name), source), steps)

    def test_nesting_on_one_line_is_limited(self):
        [document] = iac._yaml(["- " * 200 + "a"])
        self.assertEqual(len(list(document.walk())), 1 + iac.MAX_NESTING)

    def steps(self, function, text):
        with unittest.mock.patch.object(iac._steps, "left", MEGABYTE):
            list(function(text))
            return MEGABYTE - iac._steps.left

    def test_a_file_over_the_limit_is_skipped(self):
        root = temp_repo(self, {"a.tf": "a = 1\n" * 2000 + 'acl = "public-read"\n', "b.tf": 'acl = "public-read"\n'})
        with unittest.mock.patch.object(iac, "MAX_STEPS", 1000):
            result = scan_iac(root)
        self.assertEqual(result["skipped"], [{"path": "a.tf", "reason": "too much work to scan"}])
        self.assertEqual([f["file"] for f in result["findings"]], ["b.tf"])
        self.assertEqual(iac._steps.left, float("inf"))

    def test_a_file_that_needs_too_much_memory_does_not_lose_the_others(self):
        root = temp_repo(self, {"a.tf": "fail = 1", "b.tf": 'acl = "public-read"\n'})
        read = iac._Hcl.read
        for error in (MemoryError, RecursionError):

            def failing(hcl, text, error=error):
                if "fail" in text:
                    raise error
                return read(hcl, text)

            with unittest.mock.patch.object(iac._Hcl, "read", failing):
                result = scan_iac(root)
            self.assertEqual(([f["file"] for f in result["findings"]], result["skipped"]), (["b.tf"], [{"path": "a.tf", "reason": "needs too much memory to scan"}]))

    def test_findings_are_limited(self):
        root = temp_repo(self, {"a.tf": 'acl = "public-read"\n' * 52, "b.tf": 'acl = "public-read"\n' * 2})
        with unittest.mock.patch.object(sast, "MAX_FINDINGS", 51):
            result = scan_iac(root)
        self.assertEqual(len(result["findings"]), 51)
        self.assertEqual([s["reason"].split(" not")[0] for s in result["skipped"]], ["2 more OC-IAC-TF-003 finding(s)", "1 more OC-IAC-TF-003 finding(s)"])

    def test_a_list_does_not_repeat_its_start(self):
        source = 'x = ["' + "a" * 400 + '",' + "{}," * 1000 + "]"
        nodes = [node for node in iac._Hcl().read(source).children if not node.value.startswith("[")]
        self.assertEqual((len(nodes), {node.value for node in nodes}), (1000, {""}))
        [block] = iac._Hcl().read('resource "' + "a" * MEGABYTE + '" {}').children
        self.assertLessEqual(len(block.value), 512)


class HostileInputTest(unittest.TestCase):
    def test_every_regular_expression_is_linear(self):
        run_limited("test_scanner_iac", "match_long_text")

    def test_long_values_take_limited_time_and_memory(self):
        run_limited("test_scanner_iac", "scan_long_values")

    def test_random_input_never_raises(self):
        run_limited("test_scanner_iac", "scan_random_input")

    def test_large_input_takes_a_limited_time(self):
        run_limited("test_scanner_iac", "scan_large_input")


if __name__ == "__main__":
    unittest.main()
