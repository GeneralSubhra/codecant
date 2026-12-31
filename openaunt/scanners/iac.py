"""Checks of Dockerfiles, Compose files, Kubernetes manifests, Terraform files and GitHub Actions workflows."""

import math
import re
import threading
from bisect import bisect_right
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import TypeVar

from ..gitdiff import GENERATED
from ..secretscan import PLACEHOLDER
from . import tracked_texts
from .complexity import _is_generated
from .sast import CLEAR_CREDENTIAL, IGNORED, MAX_VALUE, OUT_OF_MEMORY, TOO_MUCH_WORK, Hit, Rule, TooManySteps, add_findings, build_findings, is_credential_name, is_credential_value, is_name_like, redact_line, visible

# ponytail: heuristics on lines and indentation, because the standard library has no YAML or HCL parser. Anchors, flow
# syntax, several documents in a file and templated files can be misread. The upgrade path is a YAML parser dependency.

T = TypeVar("T")
# How many steps the checks of one file may take: lines, matches and nodes. Ordinary files of 1 MB need far fewer.
MAX_STEPS = 10_000_000


class _Steps(threading.local):
    # What is left for the file that this thread is reading. Only scan_iac sets it.
    left: float = math.inf


_steps = _Steps()


def _counted(items: Iterable[T]) -> Iterator[T]:
    """The items, each of which counts as a step. Every loop over something as long as the file goes through here."""
    for item in items:
        _steps.left -= 1
        if _steps.left < 0:
            raise TooManySteps
        yield item


RULES = {
    "OC-IAC-DOCKER-001": Rule("minor", "CWE-250", "Container runs as root", "The last stage of this image has no USER instruction that switches to another user. A flaw in the program then gives root rights inside the container, and makes breaking out of it easier. Create a user and switch to it with USER."),
    "OC-IAC-DOCKER-002": Rule("minor", None, "Base image without a fixed version", "The base image has no tag, or the tag latest. The same Dockerfile then gives a different image from one day to the next, with changes nobody looked at. Name a version, or better a digest."),
    "OC-IAC-DOCKER-003": Rule("minor", "CWE-494", "Remote file added without a check", "ADD downloads this file at build time, and nothing checks what arrives. Whoever controls the address decides what goes into the image. Pass --checksum, or check a known hash in a RUN step."),
    "OC-IAC-DOCKER-004": Rule("minor", "CWE-494", "Downloaded script run at once", "This passes a download straight to a shell. Whoever controls the address, now or later, runs commands in the image. Download a fixed version, check its hash and then run it."),
    "OC-IAC-DOCKER-005": Rule("major", "CWE-798", "Credential in the image", "This writes a password or key into the image. Everyone who can pull the image or read the repository can read it, even if a later step removes it. Pass it when the container starts, or use a build secret."),
    "OC-IAC-DOCKER-006": Rule("major", "CWE-295", "Download without a certificate check", "This download accepts any certificate. Anyone on the network path can replace what goes into the image. Remove the option, and install the certificate of a private authority if there is one."),
    "OC-IAC-DOCKER-007": Rule("minor", "CWE-732", "Files that everyone can change", "The mode 777 lets every user in the container change these files. A process with few rights can then replace a program that another one runs. Give the owner the rights it needs with chown and a narrower mode."),
    "OC-IAC-COMPOSE-001": Rule("major", "CWE-250", "Privileged container", "A privileged container has nearly all rights of the host. A flaw in the program inside is then a flaw of the whole machine. Remove the option and add only the capabilities or devices that are needed."),
    "OC-IAC-COMPOSE-002": Rule("minor", "CWE-668", "Container shares the host network", "With this network mode every port the program opens is open on the host, and it can reach services that listen only locally. Use a network of its own and publish the ports that are needed."),
    "OC-IAC-COMPOSE-003": Rule("major", "CWE-250", "Container controls Docker", "The Docker socket is mounted into this container. Whoever controls the container can start others with full access to the host, and mounting it read-only does not prevent that. Leave it out, or put a proxy in between that allows only certain requests."),
    "OC-IAC-COMPOSE-004": Rule("major", "CWE-1327", "Database reachable from every network", "This publishes the port of a database or admin tool on all network interfaces of the host, and Docker does so past many firewalls. Other services in the file can reach it without that. Remove the port, or publish it on 127.0.0.1."),
    "OC-IAC-COMPOSE-005": Rule("minor", "CWE-1327", "Port published on every interface", "This port is published on all network interfaces of the host. That is right for a public service, but more than local development needs. Put 127.0.0.1: in front of it to keep it local."),
    "OC-IAC-COMPOSE-006": Rule("major", "CWE-798", "Credential in a Compose file", "A password or key is written in this file. Everyone who can read the repository or its history has it. Refer to a variable from an ignored .env file, or use a secret."),
    "OC-IAC-COMPOSE-007": Rule("minor", None, "Image without a fixed version", "The image has no tag, or the tag latest. The same file then starts different software from one day to the next. Name a version, or better a digest."),
    "OC-IAC-K8S-001": Rule("major", "CWE-250", "Privileged container", "A privileged container has nearly all rights of the node it runs on. A flaw in the program inside is then a flaw of the whole node. Remove the setting and add only the capabilities that are needed."),
    "OC-IAC-K8S-002": Rule("major", "CWE-668", "Pod shares a namespace of the node", "This pod shares the network, process or IPC namespace of the node. The program inside can then see or reach things of the node and of other pods. Remove the setting unless the pod manages the node."),
    "OC-IAC-K8S-003": Rule("major", "CWE-250", "Container may gain more rights", "This allows a process in the container to get more rights than it started with, for example through a setuid program. Set allowPrivilegeEscalation to false."),
    "OC-IAC-K8S-004": Rule("minor", "CWE-250", "Container without a security context", "The container sets no securityContext, so the permissive defaults apply: it may run as root and gain more rights. Set at least runAsNonRoot: true and allowPrivilegeEscalation: false."),
    "OC-IAC-K8S-005": Rule("major", "CWE-250", "Container runs as root", "This setting runs the container as root, or allows that. A flaw in the program then gives root rights inside the container, and makes breaking out of it easier. Set runAsNonRoot to true and use another user."),
    "OC-IAC-K8S-006": Rule("major", "CWE-668", "Directory of the node mounted", "A hostPath volume gives the pod access to files of the node. Depending on the path it can read secrets of other pods or take over the node. Use a persistent volume, or an emptyDir for temporary files."),
    "OC-IAC-K8S-007": Rule("minor", None, "Image without a fixed version", "The image has no tag, or the tag latest. A restarted pod can then run different software than the others. Name a version, or better a digest."),
    "OC-IAC-K8S-008": Rule("major", "CWE-798", "Secret stored in the repository", "This manifest contains the value of a Secret. Base64 is no encryption, so everyone who can read the repository or its history has it. Keep the value in a secret store, or commit only an encrypted form."),
    "OC-IAC-K8S-009": Rule("minor", None, "Service open to the outside", "A service of this type can be reached from outside the cluster. That is right for a public entry point, but not for an internal service. Use ClusterIP with an ingress, or limit the source addresses."),
    "OC-IAC-TF-001": Rule("major", "CWE-284", "Remote access open to the internet", "This rule lets every address on the internet reach SSH, remote desktop or all ports. Such ports are scanned and attacked all the time. Allow only known addresses, or go through a VPN or session service."),
    "OC-IAC-TF-002": Rule("minor", "CWE-284", "Port open to the internet", "This rule lets every address on the internet connect. That is right for a public web server, but not for an internal service. Limit the addresses if not everyone needs access."),
    "OC-IAC-TF-003": Rule("major", "CWE-732", "Storage open to the public", "This setting makes a storage bucket public, or allows someone to make it so. Data in it can then be read by everyone. Use a private ACL, block public access, and share files through signed links or a CDN."),
    "OC-IAC-TF-004": Rule("major", "CWE-311", "Encryption of stored data turned off", "This turns off encryption for a disk, a database or its backups. Someone with a copy of the storage can read the data. Set it to true, which costs next to nothing with the managed keys of the provider."),
    "OC-IAC-TF-005": Rule("major", "CWE-284", "Database with a public address", "This database gets an address on the internet, and only its firewall rules and password stand in between. Set publicly_accessible to false and connect from inside the network."),
    "OC-IAC-TF-006": Rule("critical", "CWE-798", "Credential in a Terraform file", "A password or key is written in this file. Everyone who can read the repository or its history has it. Use a variable without a default value, or read it from a secret store, and replace the one that was committed."),
    "OC-IAC-TF-007": Rule("major", "CWE-732", "Policy allows everything", "This policy allows all actions of a service, or all there are, on every resource. Whoever gets hold of the role can do far more than its task needs. List the actions and resources that are needed."),
    "OC-IAC-GHA-001": Rule("critical", "CWE-829", "Code of a pull request runs with the repository's rights", "This workflow runs on pull_request_target, with a token that can write and access to secrets, and checks out the code of the pull request. Anyone who opens a pull request can then run code with those rights. Use pull_request, or do not check out or run that code here."),
    "OC-IAC-GHA-002": Rule("major", "CWE-78", "Text from outside put into a script", "This expression is replaced in the script before the shell reads it, and its text is written by whoever opens the issue or pull request. A title with shell syntax in it runs as a command. Put it in an environment variable and use that, in quotes, in the script."),
    "OC-IAC-GHA-003": Rule("major", "CWE-250", "Workflow with more rights than it needs", "The token of this workflow has write access to everything, or its rights are not set although it runs on pull_request_target. A flaw in one step can then change the repository. Add a permissions block that lists only what is needed."),
    "OC-IAC-GHA-004": Rule("minor", "CWE-829", "Action that can change", "This workflow refers to actions by a tag or branch, which their owners can move to other code. That code then runs with the token and secrets of this workflow. Refer to a full commit hash and keep the version in a comment."),
    "OC-IAC-GHA-005": Rule("major", "CWE-94", "Untrusted text inserted into GitHub Actions JavaScript", "GitHub substitutes event text before github-script runs. A contributor could change the JavaScript that runs with the workflow token. Read the value from context.payload or pass it through env and read process.env instead."),
}


# A PGP key or its fingerprint, which is public.
FINGERPRINT = re.compile(r"(?:0x)?(?:[0-9A-F]{16}|[0-9A-F]{40})")


def _is_credential(name: str, value: str) -> bool:
    return is_credential_name(name) and is_credential_value(value) and not FINGERPRINT.fullmatch(value[:MAX_VALUE])


def _unpinned(image: str) -> bool:
    """True for an image with no tag or with the tag latest. False when a variable decides."""
    image = image[:MAX_VALUE]
    if not image or re.search(r"[$@{]", image):
        return False
    name, _, tag = image.rpartition("/")[2].partition(":")
    return tag in ("", "latest")


# Dockerfile

FROM = re.compile(r"(?:--\S+\s+)*+(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)
# Not the shift operator in `$((1<<20))`.
HEREDOC = re.compile(r"(?<!\S)(?:[0-9]?<<-?[\"']?([A-Za-z_]\w*+))")
ARITHMETIC = re.compile(r"\$\(\([^)]{0,200}+\)\)")
ASSIGNMENT = re.compile(r"""(?<![\w.-])([\w.-]++)=("(?:[^"\\]|\\.)*+"|'[^']*+'|(?:[^\s\\]|\\.)*+)""")
# Each repeat is limited, so these take linear time.
REMOTE = re.compile(r"(?:^|\s)[\"\[]{0,5}https?://")
OPEN_MODE = re.compile(r"--chmod=0?777\b")
RUN_CHECKS = [
    ("OC-IAC-DOCKER-004", re.compile(r"\b(?:curl|wget)\b[^|;]{1,500}\|\s{0,50}(?:sudo\s{1,50}(?:-\S{1,50}\s{1,50}){0,5})?(?:/\S{1,50}/)?(?:ba|z|da|a|k)?sh(?=[\s;|&)\"']|\Z)")),
    ("OC-IAC-DOCKER-006", re.compile(r"--no-check-certificate\b|\bcurl\b[^|;&]{0,500}?\s(?:--insecure|-[a-zA-Z]{0,20}k[a-zA-Z]{0,20})(?=\s|\Z)")),
    ("OC-IAC-DOCKER-007", re.compile(r"\bchmod\s{1,50}(?:-\S{1,50}\s{1,50}){0,5}0?777\b")),
]


@dataclass(slots=True)
class _Instruction:
    word: str
    line: int
    # With a line break where the file has one.
    text: str

    def lines(self, pattern: re.Pattern) -> Iterator[tuple[int, re.Match]]:
        """The matches, each with the line it ends on."""
        newlines = [match.start() for match in _counted(re.finditer("\n", self.text))]
        for match in _counted(pattern.finditer(self.text)):
            yield self.line + bisect_right(newlines, match.end() - 1), match


def _instructions(lines: list[str]) -> list[_Instruction]:
    instructions = []
    rows = _counted(enumerate(lines, 1))
    for number, line in rows:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        word, _, line = line.replace("\t", " ").partition(" ")
        parts = [line.removesuffix("\\")]
        continued = line.endswith("\\")
        while continued and (row := next(rows, None)):
            line = row[1].strip()
            # A comment or an empty line does not end an instruction.
            is_empty = not line or line.startswith("#")
            continued = is_empty or line.endswith("\\")
            parts.append("" if is_empty else line.removesuffix("\\"))
        if word.upper() in ("RUN", "COPY", "ADD"):
            for end in _counted(HEREDOC.findall(ARITHMETIC.sub("", "\n".join(parts)))):
                for _, line in rows:
                    parts.append(line)
                    if line.strip() == end:
                        break
        instructions.append(_Instruction(word.upper(), number, "\n".join(parts)))
    return instructions


def _dockerfile(text: str) -> Iterator[Hit]:
    # The user of each stage by its name, where None stands for the default of the base image.
    users: dict[str, str | None] = {}
    stage, start, user, user_line = "", 0, None, 0
    for instruction in _counted(_instructions(text.split("\n"))):
        body = instruction.text.strip()
        if instruction.word == "FROM":
            match = FROM.match(body[:MAX_VALUE])
            if not match:
                continue
            image, stage = match[1].lower(), (match[2] or "").lower()
            user, start = users.get(image), instruction.line
            user_line = start
            if image not in users and image != "scratch" and _unpinned(image):
                yield Hit(start, "OC-IAC-DOCKER-002")
            if "nonroot" in image or "$" in image:
                user = "unknown"
            users[stage] = user
        elif instruction.word == "USER":
            user, user_line = body, instruction.line
            users[stage] = user
        elif instruction.word == "ADD" and REMOTE.search(body) and "--checksum=" not in body:
            yield Hit(instruction.line, "OC-IAC-DOCKER-003")
        elif instruction.word in ("ENV", "ARG"):
            yield from _image_credentials(instruction)
        elif instruction.word == "RUN":
            for rule, pattern in RUN_CHECKS:
                yield from (Hit(line, rule) for line, _ in instruction.lines(pattern))
        if instruction.word in ("COPY", "ADD") and OPEN_MODE.search(body):
            yield Hit(instruction.line, "OC-IAC-DOCKER-007")
    if start and (user is None or user.partition(":")[0] in ("root", "0")):
        yield Hit(user_line, "OC-IAC-DOCKER-001")


def _image_credentials(instruction: _Instruction) -> Iterator[Hit]:
    first, _, rest = instruction.text.strip().partition(" ")
    if instruction.word == "ENV" and "=" not in first:
        # `ENV NAME value`
        pairs = [(instruction.line, first, rest)]
    else:
        pairs = [(line, match[1], match[2]) for line, match in instruction.lines(ASSIGNMENT)]
    for line, name, value in _counted(pairs):
        if _is_credential(name, value.strip().strip("\"'")):
            yield Hit(line, "OC-IAC-DOCKER-005", credential=name)


# YAML


@dataclass(slots=True)
class _Node:
    """A key or list item of a YAML file, or an attribute or block of a Terraform file."""

    line: int
    key: str = ""
    value: str = ""
    children: list["_Node"] = field(default_factory=list)
    # The lines of a value that goes on below, with their numbers.
    text: list[tuple[int, str]] = field(default_factory=list)

    def get(self, *keys: str) -> "_Node | None":
        return next((child for child in _counted(self.children) if child.key in keys), None)

    def value_of(self, *keys: str) -> str:
        child = self.get(*keys)
        return child.value if child else ""

    def walk(self) -> Iterator["_Node"]:
        nodes = [self]
        while nodes:
            node = nodes.pop()
            yield from _counted([node])
            nodes += reversed(node.children)


# The key of a list item.
ITEM = "-"
KEY = re.compile(r"""("[^"]*+"|'[^']*+'|[^\s"'\[{#](?:[^:]|:(?!\s|\Z))*+)\s*+:(?=\s|\Z)""")
QUOTED_OR_COMMENT = re.compile(r"""(?<![^\s\[{,:])(?:"(?:[^"\\]|\\.)*+"|'(?:[^']|'')*+')|(?<!\S)\#""")
BLOCK_TEXT = re.compile(r"[|>][-+0-9]{0,2}\Z")
PROPERTIES = re.compile(r"(?:[&!]\S*+\s*+)++")
FLOW_ENTRY = re.compile(r"""(?:"[^"]*+"|'[^']*+'|[^,"'])++""")
BRACKET = re.compile(r"[\[\]{}]")
MAX_NESTING = 50


def _without_comment(line: str) -> str:
    for match in _counted(QUOTED_OR_COMMENT.finditer(line)):
        if match[0] == "#":
            return line[: match.start()]
    return line


def _unquoted(value: str) -> str:
    return value[1:-1] if len(value) > 1 and value[0] in "\"'" and value[-1] == value[0] else value


def _entry(line: int, text: str) -> _Node | None:
    """The node of `key: value`, if the text is that."""
    match = KEY.match(text)
    return _node(line, _unquoted(match[1].strip()), text[match.end() :]) if match else None


def _node(line: int, key: str, value: str) -> _Node:
    value = value.strip()
    properties = PROPERTIES.match(value[:MAX_VALUE])
    if properties:
        value = value[properties.end() :]
    node = _Node(line, key, _unquoted(value))
    # One level of flow syntax.
    if value[:1] + value[-1:] in ("[]", "{}") and not BRACKET.search(value, 1, len(value) - 1):
        entries = [entry.strip() for entry in _counted(FLOW_ENTRY.findall(value[1:-1]))]
        children = [_entry(line, entry) if value[0] == "{" else _Node(line, ITEM, _unquoted(entry)) for entry in entries if entry]
        node.children = [child for child in children if child]
    return node


def _yaml(lines: list[str]) -> list[_Node]:
    """The documents of a file."""
    documents = [_Node(1)]
    # The open nodes with their indentation.
    stack = [(-1, documents[0])]
    in_text = False
    for number, line in _counted(enumerate(lines, 1)):
        content = line.strip()
        indent = len(line) - len(line.lstrip())
        if not content or (in_text and indent > stack[-1][0]):
            stack[-1][1].text.append((number, line))
            continue
        in_text = False
        if line.startswith(("---", "...")):
            documents.append(_Node(number))
            stack = [(-1, documents[-1])]
            continue
        content = _without_comment(content).rstrip()
        # Several items can start on one line: `- - a`.
        for _ in _counted(range(MAX_NESTING)):
            is_item = content == ITEM or content.startswith("- ")
            node = _Node(number, ITEM) if is_item else _entry(number, content)
            if not node:
                break
            while stack[-1][0] > indent or (stack[-1][0] == indent and not (is_item and stack[-1][1].key != ITEM)):
                stack.pop()
            stack[-1][1].children.append(node)
            stack.append((indent, node))
            rest = content[1:].lstrip()
            if not is_item or not rest:
                break
            indent += len(content) - len(rest)
            content = rest
            if not content.startswith("- ") and not KEY.match(content):
                scalar = _node(number, ITEM, content)
                node.value, node.children = scalar.value, scalar.children
                break
        if not node:
            stack[-1][1].text.append((number, content))
        in_text = bool(BLOCK_TEXT.match(stack[-1][1].value[:MAX_VALUE]))
    return documents


# Compose

DATABASE = re.compile("postgres|mysql|mariadb|mongo|redis|elasticsearch|rabbitmq|memcached|adminer|phpmyadmin", re.IGNORECASE)
VARIABLE = re.compile(r"\$\{[^}]{0,200}+\}|\$\w++")
YES = {"true", "yes", "on"}
NO = {"false", "no", "off"}
ALL_INTERFACES = {"0.0.0.0", "[::]", "::", "*"}


def _boolean(value: str) -> str:
    """`true` or `false` for each way YAML has to write it, and any other value as it is."""
    lower = value[:MAX_VALUE].lower()
    return "true" if lower in YES else "false" if lower in NO else value


def _interface(port: _Node) -> str:
    """The address a port is published on, or an empty string for all of them."""
    if port.get("target", "published"):
        address = port.value_of("host_ip")
    elif port.value.startswith("["):
        address = port.value.partition("]")[0] + "]"
    else:
        parts = VARIABLE.sub("variable", port.value[:MAX_VALUE]).split(":")
        address = parts[0] if len(parts) > 2 else ""
    return "" if address in ALL_INTERFACES else address


def _compose(text: str) -> Iterator[Hit]:
    for document in _yaml(text.split("\n")):
        services = document.get("services")
        for service in _counted(services.children) if services else []:
            yield from _service(service)


def _service(service: _Node) -> Iterator[Hit]:
    image = service.get("image")
    is_database = bool(DATABASE.search(f"{service.key[:MAX_VALUE]} {image.value[:MAX_VALUE] if image else ''}"))
    for child in _counted(service.children):
        if child.key == "privileged" and _boolean(child.value) == "true":
            yield Hit(child.line, "OC-IAC-COMPOSE-001")
        elif child.key == "network_mode" and child.value == "host":
            yield Hit(child.line, "OC-IAC-COMPOSE-002")
        elif child.key == "volumes":
            yield from (Hit(node.line, "OC-IAC-COMPOSE-003") for node in child.walk() if "docker.sock" in node.value)
        elif child.key == "ports":
            for port in _counted(child.children):
                if (port.value or port.children) and not _interface(port):
                    yield Hit(port.line, "OC-IAC-COMPOSE-004" if is_database else "OC-IAC-COMPOSE-005")
        elif child.key == "environment":
            for node in _counted(child.children):
                name, value = node.key, node.value
                if name == ITEM:
                    name, _, value = value.partition("=")
                if _is_credential(name, value):
                    yield Hit(node.line, "OC-IAC-COMPOSE-006", credential=name)
    # With `build` it is the name to give to the image.
    if image and not service.get("build") and _unpinned(image.value):
        yield Hit(image.line, "OC-IAC-COMPOSE-007")


# Kubernetes

MANIFEST_SETTINGS = {
    ("privileged", "true"): "OC-IAC-K8S-001",
    ("hostNetwork", "true"): "OC-IAC-K8S-002",
    ("hostPID", "true"): "OC-IAC-K8S-002",
    ("hostIPC", "true"): "OC-IAC-K8S-002",
    ("allowPrivilegeEscalation", "true"): "OC-IAC-K8S-003",
    ("runAsUser", "0"): "OC-IAC-K8S-005",
    ("runAsNonRoot", "false"): "OC-IAC-K8S-005",
}


def _kubernetes(text: str) -> Iterator[Hit]:
    for document in _yaml(text.split("\n")):
        kind = document.value_of("kind")
        if not kind or not document.get("apiVersion") or kind == "CustomResourceDefinition":
            continue
        if kind == "Secret":
            yield from _secret_values(document)
            continue
        for node in document.walk():
            rule = MANIFEST_SETTINGS.get((node.key, _boolean(node.value)))
            if rule:
                yield Hit(node.line, rule)
            elif node.key == "hostPath" and (node.children or node.value):
                yield Hit(node.line, "OC-IAC-K8S-006")
            elif node.key == "type" and node.value in ("LoadBalancer", "NodePort") and kind == "Service":
                yield Hit(node.line, "OC-IAC-K8S-009")
            elif node.get("containers"):
                yield from _pod(node)


SECRET_KEY = re.compile(r"[\w.-]++")
# A placeholder, or a value that a template fills in.
NO_SECRET = re.compile(rf"{PLACEHOLDER.pattern}|change.?me|^<|\$\{{?\w|\{{\{{", re.IGNORECASE)


def _secret_values(document: _Node) -> Iterator[Hit]:
    for section in _counted(document.children):
        if section.key in ("data", "stringData"):
            for node in _counted(section.children):
                if any(line.strip() for _, line in _counted(node.text)) or (node.value and not NO_SECRET.search(node.value[:MAX_VALUE])):
                    # What cannot be a key may be a value in the wrong place. A line break is in no line, so nothing of it is shown.
                    yield Hit(node.line, "OC-IAC-K8S-008", credential=node.key if SECRET_KEY.fullmatch(node.key) else "\n")


def _pod(pod: _Node) -> Iterator[Hit]:
    context = pod.get("securityContext")
    for key in ("containers", "initContainers"):
        containers = pod.get(key)
        for container in _counted(containers.children) if containers else []:
            image = container.get("image")
            if image and _unpinned(image.value):
                yield Hit(image.line, "OC-IAC-K8S-007")
            # Without an image it is a patch of a container that is defined elsewhere. The settings of the pod hold for its containers.
            if image and not container.get("securityContext") and not (context and context.children):
                yield Hit(container.line, "OC-IAC-K8S-004")


# GitHub Actions

PULL_REQUEST_CODE = re.compile(r"github\.event\.pull_request\.head\.(?:ref|sha)|github\.head_ref|refs/pull/")
EXPRESSION = re.compile(r"\$\{\{([^{}]{0,500})\}\}")
INDEX_KEY = re.compile(r"\[\s*'([a-z_][a-z0-9_]*)'\s*\]")
OUTSIDE_TEXT = re.compile(
    r"github\.event\.(?:issue|pull_request|discussion)\.(?:title|body)\b|github\.event\.(?:comment|review|review_comment)\.body\b|github\.event\.pull_request\.head\.(?:ref|label)\b"
    r"|github\.event\.(?:head_commit|commits\S{0,20})\.(?:message|author\.(?:name|email))\b|github\.event\.workflow_run\.head_branch\b|github\.head_ref\b"
)
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


# How many actions the text of a finding names.
MAX_LISTED = 20


def _listed(uses: list[_Node]) -> str:
    names = [f"{visible(redact_line(node.value[:100]))} (line {node.line})" for node in uses[:MAX_LISTED]]
    more = f" and {len(uses) - MAX_LISTED} more" if len(uses) > MAX_LISTED else ""
    return f" Used here: {', '.join(names)}{more}."


def _context_path(expression: str) -> str:
    """Recognise literal index access as well as property access."""
    return INDEX_KEY.sub(r".\1", expression.lower())


def _script_hits(node: _Node, rule: str) -> Iterator[Hit]:
    for line, script in _counted([(node.line, node.value), *node.text]):
        if any(OUTSIDE_TEXT.search(_context_path(expression)) for expression in _counted(EXPRESSION.findall(script))):
            yield Hit(line, rule)


def _workflow(text: str) -> Iterator[Hit]:
    lines = text.split("\n")
    for document in _yaml(lines):
        trigger = document.get("on")
        targets = [node for node in trigger.walk() if "pull_request_target" in (node.key, node.value)] if trigger else []
        has_permissions = False
        mutable: list[_Node] = []
        for node in document.walk():
            if node.key == "permissions":
                has_permissions = True
                if node.value == "write-all":
                    yield Hit(node.line, "OC-IAC-GHA-003")
            elif node.key == "run":
                yield from _script_hits(node, "OC-IAC-GHA-002")
            elif node.key == "uses":
                owner, _, version = node.value.partition("@")
                is_mutable = version and not owner.startswith(("actions/", "github/", ".", "docker:")) and not COMMIT.fullmatch(version[:MAX_VALUE])
                if is_mutable and IGNORED.search(lines[node.line - 1]):
                    # Only counted: build_findings() leaves it out.
                    yield Hit(node.line, "OC-IAC-GHA-004")
                elif is_mutable:
                    mutable.append(node)
            elif node.key == ITEM or targets:
                action = node.value_of("uses").partition("@")[0].lower()
                if action == "actions/github-script":
                    options = node.get("with")
                    script = options.get("script") if options else None
                    if script:
                        yield from _script_hits(script, "OC-IAC-GHA-005")
                elif targets and action == "actions/checkout":
                    options = node.get("with")
                    ref = options.get("ref") if options else None
                    if ref and PULL_REQUEST_CODE.search(_context_path(ref.value[:MAX_VALUE])):
                        yield Hit(ref.line, "OC-IAC-GHA-001")
        if targets and not has_permissions:
            yield Hit(targets[0].line, "OC-IAC-GHA-003")
        if mutable:
            yield Hit(mutable[0].line, "OC-IAC-GHA-004", detail=_listed(mutable))


# Terraform

HCL_TOKEN = re.compile(
    r"""(?P<comment>(?:\#|//)[^\n]*+|/\*(?:[^*]|\*(?!/))*+(?:\*/)?)
    |(?P<heredoc><<-?(?P<end>\w++)[^\n]*+)
    |(?P<string>"(?:[^"\\\n]|\\.)*+"?)
    |(?P<newline>\n)
    |(?P<mark>[{}\[\](),])
    |(?P<other>[^\n\#/<"{}\[\](),]++|.)""",
    re.VERBOSE,
)
ATTRIBUTE = re.compile(r"""\s*+"?([\w.-]++)"?\s*+[=:](?!=)\s*+""")
HEADER = re.compile(r"\s*+([\w-]++)")
# Enough for the key and the labels of a block: tokens, and characters of what they are joined to.
MAX_HEADER = 20
MAX_KEY = 100

class _Hcl:
    """Blocks and objects as nodes with children, and attributes as nodes with a value."""

    def __init__(self) -> None:
        self.root = _Node(1)
        # Each open block, with the statement and the number of open brackets around it.
        self.stack: list[tuple[_Node, list[str], int, int]] = []
        self.block = self.root
        self.statement: list[str] = []
        self.start = 1
        self.brackets = 0

    def read(self, text: str) -> _Node:
        line, pos = 1, 0
        # Each match starts where the one before ended, except after a here-document.
        while pos < len(text):
            _steps.left -= 1
            if _steps.left < 0:
                raise TooManySteps
            match = HCL_TOKEN.match(text, pos)
            pos = match.end()
            token = match[0]
            if match.lastgroup == "comment":
                line += token.count("\n")
            elif match["heredoc"]:
                self._add("<<", line)
                end = re.compile(rf"\n[ \t]*+{match['end']}[ \t\r]*+(?=\n|\Z)").search(text, pos)
                line += text.count("\n", pos, end.end() if end else len(text))
                pos = end.end() if end else len(text)
            elif token == "\n":
                self._add(" ", line) if self.brackets else self._finish()
                line += 1
            elif match["mark"]:
                self._mark(token, line)
            else:
                self._add(token, line)
        self._finish()
        return self.root

    def _add(self, token: str, line: int) -> None:
        if not self.statement:
            if token.isspace():
                return
            self.start = line
        self.statement.append(token)

    def _finish(self) -> None:
        text = "".join(self.statement)
        match = ATTRIBUTE.match(text[:MAX_VALUE])
        if match:
            self.block.children.append(_Node(self.start, match[1][:MAX_KEY], text[match.end() :].strip()))
        self.statement = []

    def _mark(self, mark: str, line: int) -> None:
        if mark == "{":
            header = "".join(token[:MAX_VALUE] for token in self.statement[:MAX_HEADER])[:MAX_VALUE]
            match = ATTRIBUTE.match(header) or HEADER.match(header)
            # In a list the start of the statement is that of the list, the same for each object in it, so its text is not kept.
            labels = header[match.end() :].strip() if match and not self.brackets else ""
            node = _Node(self.start if self.statement else line, match[1][:MAX_KEY] if match else "", labels)
            self.block.children.append(node)
            self.stack.append((self.block, self.statement if self.brackets else [], self.start, self.brackets))
            self.block, self.statement, self.brackets = node, [], 0
        elif mark == "}":
            self._finish()
            if self.stack:
                self.block, self.statement, self.start, self.brackets = self.stack.pop()
        elif mark == "," and not self.brackets:
            self._finish()
        else:
            self._add(mark, line)
            self.brackets = max(0, self.brackets + (mark in "[(") - (mark in "])"))


EVERY_ADDRESS = ('"0.0.0.0/0"', '"::/0"')
CIDR_KEYS = {"cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"}
PUBLIC_ACLS = {'"public-read"', '"public-read-write"', '"authenticated-read"', '"website"'}
OFF_SETTINGS = {
    **dict.fromkeys(["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"], "OC-IAC-TF-003"),
    **dict.fromkeys(["encrypted", "storage_encrypted"], "OC-IAC-TF-004"),
}
DATABASE_BLOCK = re.compile("db|rds|redshift|neptune|database|postgres|mysql|sql", re.IGNORECASE)
WILD_ACTION = re.compile(r'"(?:[\w-]{1,50}+:)?\*"')


def _terraform(text: str) -> Iterator[Hit]:
    for block in _counted(_Hcl().read(text).children):
        is_ingress = "aws_vpc_security_group_ingress_rule" in block.value or ("aws_security_group_rule" in block.value and block.value_of("type") == '"ingress"')
        is_database = bool(DATABASE_BLOCK.search(block.value))
        if block.key == "variable" and is_credential_name(_unquoted(block.value), CLEAR_CREDENTIAL):
            default = block.get("default")
            if default and _is_literal_credential("password", default.value):
                yield Hit(default.line, "OC-IAC-TF-006", credential="default")
        for node in block.walk():
            if node.key == "ingress" or (is_ingress and node is block):
                yield from _ingress(node)
            elif node.get("Action", "actions"):
                yield from _policy(node)
            elif node.value == "false" and node.key in OFF_SETTINGS:
                yield Hit(node.line, OFF_SETTINGS[node.key])
            elif node.key == "acl" and node.value in PUBLIC_ACLS:
                yield Hit(node.line, "OC-IAC-TF-003")
            elif node.key == "publicly_accessible" and node.value == "true" and is_database:
                yield Hit(node.line, "OC-IAC-TF-005")
            elif is_credential_name(node.key, CLEAR_CREDENTIAL) and _is_literal_credential(node.key, node.value):
                yield Hit(node.line, "OC-IAC-TF-006", credential=node.key)


def _variables(text: str) -> Iterator[Hit]:
    """Of a .tfvars file, which only has values. The JSON form is read in the same way."""
    for node in _Hcl().read(text).walk():
        if is_credential_name(node.key, CLEAR_CREDENTIAL) and _is_literal_credential(node.key, node.value):
            yield Hit(node.line, "OC-IAC-TF-006", credential=node.key)


def _is_literal_credential(name: str, value: str) -> bool:
    if len(value) < 2 or value[0] != '"' or value.find('"', 1) != len(value) - 1:
        return False
    # `secret = "my-secret"` is the name of one, but `password = "password"` is a password.
    is_name = is_name_like(value[1:-1]) and "passw" not in name.lower()
    return not is_name and is_credential_value(value[1:-1])


def _port(value: str) -> int | None:
    value = _unquoted(value)
    return int(value) if re.fullmatch("-?[0-9]{1,5}", value[:MAX_VALUE]) else None


def _ingress(rule: _Node) -> Iterator[Hit]:
    first, last = _port(rule.value_of("from_port")), _port(rule.value_of("to_port"))
    is_every_port = _unquoted(rule.value_of("protocol", "ip_protocol")) in ("-1", "all") or (first in (0, -1) and last in (0, -1, 65535))
    is_remote_access = first is not None and last is not None and any(first <= port <= last for port in (22, 3389))
    for node in _counted(rule.children):
        if node.key in CIDR_KEYS and any(address in node.value for address in EVERY_ADDRESS):
            yield Hit(node.line, "OC-IAC-TF-001" if is_every_port or is_remote_access else "OC-IAC-TF-002")


def _policy(statement: _Node) -> Iterator[Hit]:
    # In the policy of a resource, which names a principal, * means that resource.
    if _unquoted(statement.value_of("Effect", "effect")) == "Deny" or statement.get("Principal", "principals"):
        return
    action = statement.get("Action", "actions")
    if WILD_ACTION.search(action.value[:MAX_VALUE]) and '"*"' in statement.value_of("Resource", "resources"):
        yield Hit(action.line, "OC-IAC-TF-007")


# The scan

YAML_FILE = re.compile(r"\.ya?ml\Z", re.IGNORECASE)
MANIFEST = [re.compile(rf"^{key}:", re.MULTILINE) for key in ("apiVersion", "kind")]
# By the name of the file. The first that fits counts.
KINDS: list[tuple[re.Pattern, Callable[[str], Iterator[Hit]]]] = [
    (re.compile(r"(?:^|/)Dockerfile(?:\.(?!dockerignore\Z)[^/]+)?\Z|\.dockerfile\Z", re.IGNORECASE), _dockerfile),
    (re.compile(r"(?:^|/)(?:docker-)?compose[^/]*\.ya?ml\Z", re.IGNORECASE), _compose),
    (re.compile(r"^\.github/workflows/[^/]+\.ya?ml\Z"), _workflow),
    (re.compile(r"\.tf\Z"), _terraform),
    (re.compile(r"\.tfvars(?:\.json)?\Z"), _variables),
    (YAML_FILE, _kubernetes),
]


def _check_for(name: str) -> Callable[[str], Iterator[Hit]] | None:
    return next((check for pattern, check in KINDS if pattern.search(name)), None)


def scan_iac(root: str) -> dict:
    """Report risky settings in the infrastructure and deployment files of a repository."""
    findings, skipped = [], []
    for name, reason, text in tracked_texts(root, lambda name: _check_for(name) is not None and not GENERATED.search(name)):
        check = _check_for(name)
        if check is _kubernetes and not reason and not all(key.search(text) for key in MANIFEST):
            continue
        if not reason and _is_generated(name, text):
            reason = "generated"
        found, left_out = [], []
        if not reason:
            _steps.left = MAX_STEPS
            try:
                found = build_findings(name, text.split("\n"), check(text), RULES, skipped=left_out)
            except TooManySteps:
                reason = TOO_MUCH_WORK
            except (MemoryError, RecursionError):
                reason = OUT_OF_MEMORY
            finally:
                _steps.left = math.inf
        skipped += [{"path": name, "reason": reason}] if reason else left_out
        add_findings(findings, found, skipped)
    return {"findings": findings, "skipped": skipped, "errors": []}
