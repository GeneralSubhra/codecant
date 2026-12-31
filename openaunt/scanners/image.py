"""The packages in a container image that was saved to a file, and their known vulnerabilities.

The file is what `docker save` writes, or an OCI image layout as a tar, either also compressed with gzip. Nothing is pulled,
run or written to disk: the layers are read in order as streams, and of all their files only those that WANTED names are kept,
in memory. The image is untrusted. When a limit is reached or a part cannot be read, that is in `errors`, as a package can be
missing then. The same goes for what a runtime could read in another way: tar has many forms, and only those that real tools
write are read. Each layer is checked against the digest in the config of the image.

The packages of a distribution are looked up by the name and version of their source package, for the release that os-release
names: that is how Debian, Ubuntu and Alpine write their advisories. The Python and npm packages that belong to a package of
the distribution are part of that one, because it can have the fix under an old version number.

A finding has the fields of one of the kind sca, with `file` the path in the image, and also
layer                 {"index", "digest"} of the layer that brought this version, counted from 1
binaryPackages        for a package of a distribution, which `package` names by its source: what is installed of it
distributionStatus    what the distribution says: "fixed" (in `fixedVersions`), "unfixed", "unimportant", "end-of-life", or
                      "fixed-in-ubuntu-pro", for a fix that needs a subscription. "unknown" when the advisory could not be read.
                      OSV does not say that a distribution ignores a problem, so that is "unfixed" here
upstream              the CVE ids of an announcement that is about several
"""

import gzip
import hashlib
import json
import posixpath
import re
import tarfile
import time
import zlib
from collections import deque
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from io import BytesIO
from typing import Any, BinaryIO
from urllib.parse import quote

from ..advisories import ALPINE_VERSION, DEBIAN_VERSION, DISTRIBUTIONS, Local, with_exploits
from ..cvss import rating as cvss_rating
from ..gitdiff import long_path
from ..review import by_severity
from . import MEGABYTE
from .complexity import clean
from .dependencies import ADVISORY_URL, LABELS, MAX_BATCHES, MAX_FAILURES, MAX_IN_FLIGHT, MAX_NAME, MAX_VERSION, QUERY_URL, Package, Source, _Advisory, _advisory, _describe, _groups, _highest, _look_up, _package, _preference, _vulnerability, source_of
from .run import identified
from .sbom import MAX_LISTED, MAX_SUMMARY, MAX_TEXT, _purl, shown

# Of the archive: its files, a JSON file in it, the images and how far an index can be in another one.
MAX_FILES = 20_000
MAX_JSON_BYTES = 8 * MEGABYTE
MAX_IMAGES = 100
MAX_DEPTH = 3
MAX_LAYERS = 500
# Of one layer, unpacked, and the entries of all layers.
MAX_LAYER_BYTES = 16 * 1024 * MEGABYTE
MAX_ENTRIES = 3_000_000
# What is read of layers that are listed again, unpacked, before the next one is refused.
MAX_REPEATED_BYTES = 512 * MEGABYTE
# Of what is done besides reading the entries: the folders of a path behind links, and the kept files in each layer.
MAX_STEPS = 20_000_000
# Of a layer that unpacks to more than RATIO_BYTES. gzip gets at most 1032, and real layers are around 3.
MAX_RATIO = 200
RATIO_BYTES = 256 * MEGABYTE
# Between the data of two entries, for long names and other metadata, all of which tarfile reads into memory.
MAX_HEADER_BYTES = 4 * MEGABYTE
# Of the files that are kept: a database of a distribution, a file of a language, and all of them.
MAX_DATABASE_BYTES = 64 * MEGABYTE
MAX_MANIFEST_BYTES = MEGABYTE
MAX_KEPT_BYTES = 256 * MEGABYTE
# What a kept file or link takes in memory besides its content and the names of its folders.
KEPT_OVERHEAD = 500
MAX_OS_RELEASE = 64 * 1024
MAX_LINES = 5_000_000
# The fields of METADATA that count are at its start, before the description.
MAX_METADATA_BYTES = 64 * 1024
MAX_SECONDS = 600
MAX_LINKS = 40
# Of a path or the target of a link, as in Linux, and how many folders it can have.
MAX_PATH = 4096
MAX_FOLDERS = 200
# Of the layers, when a link leads to a file that was not kept at first.
MAX_PASSES = 4
MAX_PACKAGES = 100_000
# Of the details of advisories in one look-up at OSV.dev. An image has far more than a lock file.
MAX_ONLINE = 2000
# CVEs of one announcement that are read for its rating.
MAX_RATED = 500

NAMED_BY_DIGEST = re.compile(r"(?:blobs/sha256/)?([0-9a-f]{64})(?:\.json)?")
GZIP, ZSTD = b"\x1f\x8b", b"\x28\xb5\x2f\xfd"

OS_RELEASE = ("etc/os-release", "usr/lib/os-release")
DPKG_STATUS = "var/lib/dpkg/status"
DPKG_FOLDER = "var/lib/dpkg/status.d"
APK_DATABASES = ("lib/apk/db/installed", "usr/lib/apk/db/installed")
RPM_DATABASES = tuple(f"{folder}/rpm/{name}" for folder in ("var/lib", "usr/lib/sysimage", "usr/share") for name in ("rpmdb.sqlite", "Packages", "Packages.db"))
FIXED = (*OS_RELEASE, DPKG_STATUS, *APK_DATABASES, *RPM_DATABASES)
LANGUAGE_FILE = re.compile(r"(?:.*/)?(?:[^/]+\.dist-info/METADATA|node_modules/(?:@[^/]+/)?[^/]+/package\.json)", re.DOTALL)
# A folder of packages, or of one, that can be a link to a folder with any name. Then a path in that folder is matched as if it had the ROLE of the link.
PACKAGE_FOLDERS = {
    "node_modules": (re.compile(r"(?:.*/)?node_modules", re.DOTALL), "x/package.json"),
    "node_modules/@x": (re.compile(r"(?:.*/)?node_modules/@[^/]+", re.DOTALL), "x/package.json"),
    "node_modules/x": (re.compile(r"(?:.*/)?node_modules/(?:@[^/]+/)?[^/@][^/]*", re.DOTALL), "package.json"),
    "x.dist-info": (re.compile(r"(?:.*/)?[^/]+\.dist-info", re.DOTALL), "METADATA"),
}
OWNED_FILE = re.compile(r"var/lib/dpkg/info/[^/]+\.list")
# Each distroless image has a file for each package here, and one with checksums.
DPKG_PART = re.compile(re.escape(DPKG_FOLDER) + r"/[^/]+(?<!\.md5sums)")
WANTED = re.compile("|".join([*map(re.escape, FIXED), DPKG_PART.pattern, OWNED_FILE.pattern, LANGUAGE_FILE.pattern]), re.DOTALL)

DEBIAN_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]*")
ALPINE_NAME = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.+-]*")
# The fields that are read of an entry in a database of dpkg or apk, and of METADATA.
FIELDS = {"Package", "Status", "Architecture", "Version", "Source", "P", "V", "A", "o", "Name"}
CVE_RECORD = re.compile(r"(?:(?:DEBIAN|UBUNTU|ALPINE)-)?(CVE-[0-9]{4}-[0-9]{4,19})")
PUBLISHED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{5,20}Z")
# The labels of dependencies.py for what Ubuntu calls the priority, and for the band of a score.
PRIORITIES = {"critical": "CRITICAL", "high": "HIGH", "medium": "MODERATE", "low": "LOW", "negligible": "LOW"}
# The most severe first.
LABEL_ORDER = list(LABELS)
# Only the headers of the kernel. A container runs on the kernel of its host, and some ten thousand advisories about it would hide all others.
KERNEL_HEADERS = ("linux-libc-dev", "linux-headers")
# In place of the ecosystem, for a package in the database of another distribution than that of the image.
FOREIGN = "unknown"
# Packages that every distribution has advisories about. "0" is before every version.
PROBES = ("openssl", "curl")

# In a GNU header, two times are where others have the start of a long name.
GNU_TIMES = re.compile(rb"(?:[0-7]{11}[\0 ]|\0{12}){2}")
PAX_RECORD = re.compile(rb"([0-9]{1,9}) ([^=\n\0]+)=")
PAX_HEADERS = {tarfile.XHDTYPE, tarfile.XGLTYPE}
GNU_NAMES = {tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK}
# A folder in an incremental backup of GNU tar, with the names in it as data.
GNU_FOLDER = b"D"

TOO_LATE = f"the image was not read completely, because the limit is {MAX_SECONDS} seconds"
STATUS_NOTES = {
    "unimportant": "The distribution rates this as unimportant.",
    "end-of-life": "The distribution no longer supports this package in this release.",
    "fixed-in-ubuntu-pro": "The fix is only in Ubuntu Pro, which needs a subscription.",
}


class Incomplete(Exception):
    """The reason a part of the image was not read."""


def _unreliable(reason: str) -> Incomplete:
    return Incomplete(f"it could not be read reliably: {reason}")


# Reading the archive


class _Reader:
    """A file of which no more than `allowed` bytes are read, and none after `end`. With `packed`, the reader of the compressed data, also not more than MAX_RATIO allows."""

    def __init__(self, file: Any, end: float, packed: "_Reader | None" = None, digest: Any = None) -> None:
        self.file, self.end, self.packed, self.digest = file, end, packed, digest
        self.position = 0
        self.allowed: float = float("inf")

    def read(self, size: int = -1) -> bytes:
        if time.monotonic() > self.end:
            raise Incomplete(TOO_LATE)
        data = self.file.read(size)
        self.position += len(data)
        if self.position > MAX_LAYER_BYTES:
            raise Incomplete(f"it is over {MAX_LAYER_BYTES // MEGABYTE} MB unpacked")
        if self.position > self.allowed:
            raise Incomplete(f"it has more than {MAX_HEADER_BYTES // MEGABYTE} MB of metadata about one file")
        if self.packed and self.position > max(RATIO_BYTES, self.packed.position * MAX_RATIO):
            raise Incomplete(f"it unpacks to more than {MAX_RATIO} times its size")
        if self.digest:
            self.digest.update(data)
        return data

    def seek(self, offset: int, whence: int = 0) -> int:
        self.position = self.file.seek(offset, whence)
        return self.position

    def tell(self) -> int:
        return self.position

    def seekable(self) -> bool:
        return True


class _Header(tarfile.TarInfo):
    """Refuses what tarfile and the runtimes, which use the package archive/tar of Go, read differently."""

    @classmethod
    def frombuf(cls, buf: bytes, encoding: str, errors: str) -> tarfile.TarInfo:
        try:
            info = super().frombuf(buf, encoding, errors)
        except (tarfile.EOFHeaderError, tarfile.EmptyHeaderError):
            raise
        except tarfile.HeaderError:
            # tarfile takes this for the end when it comes after the first entry.
            raise Incomplete("it is damaged, or not a tar file") from None
        if info.type == tarfile.GNUTYPE_SPARSE:
            raise Incomplete("it has a sparse file, which is not supported")
        if info.type not in (*tarfile.SUPPORTED_TYPES, *PAX_HEADERS, GNU_FOLDER):
            raise _unreliable("it has an entry of an unknown type")
        # Only the ustar header has the start of a long name here, which tarfile takes from all.
        if buf[257:265] == tarfile.GNU_MAGIC:
            is_known = GNU_TIMES.fullmatch(buf[345:369])
            info.name = tarfile.nts(buf[:100], encoding, errors)
        else:
            is_known = not any(buf[500:512] if buf[257:263] == b"ustar\0" else buf[345:512])
        if not is_known:
            raise _unreliable("it has a header of an unknown form")
        return info

    def _proc_member(self, tar: tarfile.TarFile) -> tarfile.TarInfo:
        # The headers since the last entry, which are all about the next one. Which of two counts is not the same everywhere.
        before = tar.__dict__.setdefault("before", set())
        is_extra = self.type in PAX_HEADERS | GNU_NAMES
        if is_extra and before and (self.type in before or PAX_HEADERS & {self.type, *before}):
            raise _unreliable("it has several headers with the name of one file")
        if is_extra and self.size > MAX_HEADER_BYTES:
            raise Incomplete(f"it has more than {MAX_HEADER_BYTES // MEGABYTE} MB of metadata about one file")
        if not is_extra:
            before.clear()
        elif self.type != tarfile.XGLTYPE:
            before.add(self.type)
        try:
            info = super()._proc_member(tar)
        except tarfile.HeaderError:
            raise Incomplete("it is damaged: a header has no file") from None
        if (self.type == tarfile.GNUTYPE_LONGNAME and not info.name) or (self.type == tarfile.GNUTYPE_LONGLINK and not info.linkname):
            raise _unreliable("it has an empty name")
        return info

    def _proc_pax(self, tar: tarfile.TarFile) -> tarfile.TarInfo:
        """In place of that of tarfile, which passes over damaged records in some versions, and keeps all others."""
        data = tar.fileobj.read(self._block(self.size))[: self.size]
        values: dict[str, str] = {}
        position = 0
        while position < len(data):
            match = PAX_RECORD.match(data, position)
            stop = position + int(match[1]) if match else 0
            if not match or stop <= match.end() or data[stop - 1 : stop] != b"\n":
                raise Incomplete("it has a damaged PAX header")
            position = stop
            key, value = match[2].decode("utf-8", "replace"), data[match.end() : stop - 1]
            if key.startswith("GNU.sparse."):
                raise Incomplete("it has a sparse file, which is not supported")
            if key in ("path", "linkpath", "size"):
                if self.type == tarfile.XGLTYPE:
                    raise _unreliable("it has one name or size for all files")
                if not value or b"\0" in value or (key == "size" and not re.fullmatch(rb"[0-9]{1,18}", value)):
                    raise _unreliable("it has a PAX header with a name or size that is not valid")
                values[key] = value.decode("utf-8", "surrogateescape")
        info = self.fromtarfile(tar)
        info.name, info.linkname = values.get("path", info.name), values.get("linkpath", info.linkname)
        if "size" in values:
            info.size = int(values["size"])
            has_data = info.isreg() or info.type not in tarfile.SUPPORTED_TYPES
            tar.offset = info.offset_data + (info._block(info.size) if has_data else 0)
        return info


def _entries(reader: _Reader, mode: str) -> Iterator[tuple[tarfile.TarFile, tarfile.TarInfo, str]]:
    """Each entry with its path."""
    reader.allowed = MAX_HEADER_BYTES
    with tarfile.open(fileobj=reader, mode=mode, tarinfo=_Header, encoding="utf-8", errors="surrogateescape") as tar:
        while info := tar.next():
            path = _path(info.name)
            if info.size < 0:
                raise Incomplete("it has an entry that is not supported")
            if max(len(info.name), len(info.linkname)) > MAX_PATH or max(info.name.count("/"), info.linkname.count("/")) > MAX_FOLDERS:
                raise Incomplete(f"it has a path with more than {MAX_PATH} characters or {MAX_FOLDERS} folders")
            if ".." in info.name.split("/") or (info.isreg() and info.name.endswith("/")) or not (path or info.isdir() or info.type == GNU_FOLDER):
                raise _unreliable(f"it has an entry with the name {clean(info.name, 100)!r}")
            # Behind the data of this entry, where the next header starts.
            reader.allowed = tar.offset + MAX_HEADER_BYTES
            yield tar, info, path
            # It keeps all of them.
            tar.members.clear()
        # tarfile stops at one empty block, others only at two.
        if any(tar.fileobj.read(tarfile.BLOCKSIZE)):
            raise _unreliable("it goes on behind its end")
    reader.allowed = float("inf")


def _path(name: str) -> str:
    return posixpath.normpath(f"/{name}").lstrip("/")


@dataclass(frozen=True, slots=True)
class _Image:
    name: str
    platform: str
    digest: str
    layers: list[str]
    # Of the layers unpacked, as the config has them. Each layer is checked against its own.
    digests: list[str]


class _Archive:
    def __init__(self, file: BinaryIO, end: float) -> None:
        self.end = end
        reader = _Reader(file, end)
        magic = reader.read(4)
        reader.seek(0)
        self.reader = _Reader(gzip.GzipFile(fileobj=reader), end, reader) if magic.startswith(GZIP) else reader
        self.members: dict[str, tarfile.TarInfo] = {}
        # What images() left out.
        self.over: list[str] = []
        self.notes: list[str] = []
        for tar, info, path in _entries(self.reader, "r:"):
            if path in self.members and path in ("index.json", "manifest.json"):
                raise _unreliable(f"it has {path} twice")
            self.members[path] = info
            if len(self.members) > MAX_FILES:
                raise Incomplete(f"it has more than {MAX_FILES} files")
            # Closed after this loop, but open() only needs the file that it reads.
            self.tar = tar

    def member(self, name: str) -> tarfile.TarInfo | None:
        # An older `docker save` has a link in place of a layer that an earlier image of the archive has too.
        for _ in range(MAX_LINKS):
            info = self.members.get(name)
            if info is None or not (info.issym() or info.islnk()):
                return info if info and info.isreg() else None
            name = _path(posixpath.join(posixpath.dirname(name), info.linkname) if info.issym() else info.linkname)
        return None

    def open(self, name: str) -> BinaryIO:
        info = self.member(name)
        if info is None:
            raise Incomplete("the archive does not have it")
        return tarfile.ExFileObject(self.tar, info)

    def json(self, name: str) -> tuple[Any, str]:
        """With the digest of the file, which has to be the one in its name."""
        with self.open(name) as f:
            data = f.read(MAX_JSON_BYTES + 1)
        if len(data) > MAX_JSON_BYTES:
            raise Incomplete(f"{clean(name, 100)} is over {MAX_JSON_BYTES // MEGABYTE} MB")
        digest = hashlib.sha256(data).hexdigest()
        if (named := NAMED_BY_DIGEST.fullmatch(name)) and named[1] != digest:
            raise _unreliable(f"the content of {clean(name, 100)} does not have the digest in its name")
        return json.loads(data), digest

    def images(self) -> list[_Image]:
        found: dict[str, _Image] = {}
        read: dict[str, tuple[dict, str]] = {}
        for name, config, layers in [*self._from_index("index.json", "", 0, [0]), *self._from_docker()]:
            shown_name = clean(name or config, 100)
            if config in read:
                about, digest = read[config]
            elif self.member(config) is None:
                self.notes.append(f"{shown_name} was not read, because the archive does not have its config")
                continue
            else:
                # Without the rest, of which 100 can take much memory.
                about, digest = self.json(config)
                about = {name: about.get(name) for name in ("rootfs", "os", "architecture", "variant")}
                read[config] = about, digest
            if about["rootfs"] is None:
                self.notes.append(f"{shown_name} was not read, because it is not an image")
                continue
            digests = list(map(str, about["rootfs"]["diff_ids"]))
            platform = "/".join(filter(None, (about.get("os"), about.get("architecture"), about.get("variant"))))
            if len(layers) != len(digests):
                raise _unreliable(f"{shown_name} has {len(layers)} layers, and {len(digests)} in its config")
            # The two lists of a newer `docker save` have the same image, but not always both its name.
            name = name or (found[digest].name if digest in found else "")
            found[digest] = _Image(clean(name, MAX_TEXT), clean(platform, MAX_TEXT), digest, layers, digests)
        return list(found.values())

    def _from_index(self, file: str, name: str, depth: int, count: list[int]) -> Iterator[tuple[str, str, list[str]]]:
        """`count` has the number of files that were read, in all calls."""
        if self.member(file) is None:
            # As when only one platform was pulled.
            return
        if depth > MAX_DEPTH:
            raise Incomplete(f"it has more than {MAX_DEPTH} lists of images in each other")
        count[0] += 1
        if count[0] > MAX_IMAGES:
            self.over.append(name or file)
            return
        manifest, _ = self.json(file)
        if "layers" in manifest:
            yield name, _blob(manifest["config"]), [_blob(layer) for layer in manifest["layers"]]
        for entry in manifest.get("manifests") or []:
            notes = entry.get("annotations") or {}
            if "vnd.docker.reference.type" in notes:
                # A list of materials, which is stored like an image.
                continue
            yield from self._from_index(_blob(entry), notes.get("io.containerd.image.name") or notes.get("org.opencontainers.image.ref.name") or name, depth + 1, count)

    def _from_docker(self) -> Iterator[tuple[str, str, list[str]]]:
        if self.member("manifest.json"):
            for number, entry in enumerate(self.json("manifest.json")[0]):
                name = ", ".join(entry.get("RepoTags") or [])
                if number < MAX_IMAGES:
                    yield name, _path(entry["Config"]), list(map(_path, entry["Layers"]))
                else:
                    self.over.append(name or entry["Config"])


def _blob(descriptor: dict) -> str:
    return _path("blobs/" + descriptor["digest"].replace(":", "/"))


def _choose(images: list[_Image], platform: str | None) -> _Image:
    if not images:
        raise ValueError("the archive has no image. It has to be the output of `docker save`, or an OCI image layout as a tar")
    fitting = [image for image in images if not platform or f"{image.platform}/".startswith(f"{platform.strip('/')}/")]
    if len(fitting) == 1:
        return fitting[0]
    listed = "; ".join(f"{image.name or image.digest[:12]} ({image.platform})" for image in images[:20])
    if fitting and len({image.platform for image in fitting}) < len(fitting):
        raise ValueError(f"the archive has several images for one platform. Save the one to check alone. It has: {listed}")
    raise ValueError(f"the archive has {f'no image for {clean(platform, 50)}' if not fitting else f'{len(images)} images'}. Choose one with --platform. It has: {listed}")


# Reading the layers


@dataclass(frozen=True, slots=True)
class _Link:
    target: str
    # A hard link leads to a file as it was when the link was made.
    is_hard: bool = False


# What is at a path, and the number of the layer that it is from.
Tree = dict[str, tuple[bytes | _Link, int]]


def _unpacked(raw: BinaryIO, end: float) -> _Reader:
    """With the digest of what is read."""
    packed = _Reader(raw, end)
    magic = packed.read(4)
    packed.seek(0)
    if magic.startswith(GZIP):
        return _Reader(gzip.GzipFile(fileobj=packed), end, packed, hashlib.sha256())
    if magic == ZSTD:
        try:
            from compression import zstd
        except ImportError:
            raise Incomplete("it is compressed with zstd, which needs Python 3.14 or later") from None
        return _Reader(zstd.ZstdFile(packed), end, packed, hashlib.sha256())
    return _Reader(packed, end, digest=hashlib.sha256())


class _Files:
    """The wanted files of an image after its last layer."""

    def __init__(self, archive: _Archive, image: _Image, extra: set[str], roles: set[tuple[str, str]]) -> None:
        """`extra` has the paths of more wanted files. In a folder of `roles`, those are wanted that would be in the folder beside it."""
        self.archive, self.extra, self.end = archive, extra, archive.end
        self.roles: dict[str, list[str]] = {}
        for folder, role in roles:
            self.roles.setdefault(folder, []).append(role)
        layers = image.layers
        self.tree: Tree = {}
        self.above: set[str] = set()
        self.steps = repeated = 0
        self.errors: list[str] = []
        self.entries = self.kept = 0
        # The packages of the distribution, and the first layer from which on each was there.
        self.packages: list[Installed] = []
        self.since: dict[tuple, int] = {}
        self.unread = 0
        self.state: tuple | None = None
        for number, name in enumerate(layers[:MAX_LAYERS]):
            new: Tree = {}
            gone: set[str] = set()
            is_repeated = image.digests[number] in image.digests[:number]
            try:
                if is_repeated and repeated > MAX_REPEATED_BYTES:
                    raise Incomplete(f"the limit for layers that are there several times is {MAX_REPEATED_BYTES // MEGABYTE} MB")
                with archive.open(name) as raw:
                    reader = _unpacked(raw, self.end)
                    try:
                        self._read(reader, number, new, gone)
                    except tarfile.ReadError:
                        # Nothing at all is a layer without entries.
                        if reader.position:
                            raise
                    while reader.read(MEGABYTE):
                        pass
                repeated += reader.position if is_repeated else 0
                if f"sha256:{reader.digest.hexdigest()}" != image.digests[number]:
                    raise _unreliable("its content does not have the digest in the config of the image")
            except Incomplete as err:
                self.errors.append(f"layer {number + 1} of {len(layers)} was not read completely: {err}")
            except Exception as err:
                self.errors.append(f"layer {number + 1} of {len(layers)} was not read completely: {_describe(err)}")
            self._apply(new, gone, number)
            if self.errors:
                # What the next ones change cannot be told.
                break
        if len(layers) > MAX_LAYERS:
            self.errors.append(f"{len(layers) - MAX_LAYERS} layers were not read, because the limit is {MAX_LAYERS}")

    def _read(self, reader: _Reader, number: int, new: Tree, gone: set[str]) -> None:
        """Adds what the layer has to `new`, and to `gone` the paths of which what earlier layers had is no longer there. With a / at the end, only what is in the folder."""
        for tar, info, path in _entries(reader, "r|"):
            self.entries += 1
            if self.entries > MAX_ENTRIES:
                raise Incomplete(f"the limit is {MAX_ENTRIES} entries in all layers")
            path = self._place(path, new, gone)
            folder, _, base = path.rpartition("/")
            if base == ".wh..wh..opq":
                if not folder or folder in self.above:
                    gone.add(f"{folder}/")
                continue
            is_whiteout = base.startswith(".wh.") and not base.startswith(".wh..wh.")
            if is_whiteout:
                path = f"{folder}/{base[4:]}".lstrip("/")
            is_folder = info.isdir() or info.type == GNU_FOLDER
            if path in self.tree or (path in self.above and not is_folder):
                gone.add(path)
            if is_whiteout:
                continue
            content = None if is_folder else self._content(tar, info, path, new, gone)
            new.pop(path, None)
            if content is not None:
                self.kept += _cost(path, content)
                if self.kept > MAX_KEPT_BYTES:
                    raise Incomplete(f"the files with package data are over {MAX_KEPT_BYTES // MEGABYTE} MB")
                known = self.tree.get(path)
                # Such as after a chown, which changes nothing here.
                new[path] = content, known[1] if known and known[0] == content else number

    def _place(self, path: str, new: Tree, gone: set[str]) -> str:
        """Where an entry of a layer goes: links in place of its folders are followed, in the image."""

        def link(folder: str) -> _Link | None:
            entry = new.get(folder)
            if entry is None and (entry := self.tree.get(folder)) and (folder in gone or any(above in gone or f"{above}/" in gone for above in _folders(folder)) or "/" in gone):
                entry = None
            return entry[0] if entry and isinstance(entry[0], _Link) and not entry[0].is_hard else None

        if not any(map(link, _folders(path))):
            return path
        folder, _, base = path.rpartition("/")
        real = self.real(folder, link)
        if real is None:
            raise _unreliable(f"it has a file behind a link that leads nowhere, {clean(path, 200)}")
        return f"{real}/{base}".lstrip("/")

    def _matches(self, pattern: re.Pattern, path: str) -> bool:
        if pattern.fullmatch(path):
            return True
        return bool(self.roles) and any(pattern.fullmatch(f"{role}/{path[len(folder):].lstrip('/')}") for folder in (*_folders(path), "") for role in self.roles.get(folder, ()))

    def _is_wanted(self, path: str) -> bool:
        return path in self.extra or self._matches(WANTED, path)

    def matching(self, pattern: re.Pattern) -> dict[str, str]:
        """The files at the paths that match, with links followed: the real path of each, and the one that matches. This is the only way to list files by a pattern."""
        found: dict[str, str] = {}
        for path in sorted(self.tree):
            if self._matches(pattern, path) and (file := self.file(path)):
                found.setdefault(file[0], path)
        return found

    def _content(self, tar: tarfile.TarFile, info: tarfile.TarInfo, path: str, new: Tree, gone: set[str]) -> bytes | _Link | None:
        """What to keep of an entry. Any link can be in place of a folder."""
        if info.issym():
            return _Link(info.linkname)
        if info.islnk():
            target = self._place(_path(info.linkname), new, gone)
            known = new.get(target) or self.tree.get(target)
            is_link = known and isinstance(known[0], _Link)
            return (known[0] if known else _Link(target, True)) if is_link or self._is_wanted(path) else None
        if not info.isreg() or not self._is_wanted(path):
            return None
        if path in RPM_DATABASES:
            # Only that it is there.
            return b""
        is_metadata = path.endswith("/METADATA")
        limit = MAX_METADATA_BYTES if is_metadata else MAX_MANIFEST_BYTES if self._matches(LANGUAGE_FILE, path) else MAX_DATABASE_BYTES
        if info.size > limit and not is_metadata:
            raise Incomplete(f"{clean(path, 200)} is over {limit // MEGABYTE} MB")
        data = tar.extractfile(info).read(min(limit, info.size))
        if OWNED_FILE.fullmatch(path):
            data = b"".join(line for line in self.lines(data) if line.rstrip().endswith((b"/METADATA", b"/package.json")))
        return data

    def _apply(self, new: Tree, gone: set[str], number: int) -> None:
        if gone:
            self.tree = {path: entry for path, entry in self.tree.items() if path not in gone and "/" not in gone and not any(folder in gone or f"{folder}/" in gone for folder in _folders(path))}
        # The database of a distribution is one file, so only a comparison tells what a layer added.
        self.tree |= new
        if new or gone:
            self._step(len(self.tree))
            # Where a file or a link in place of a folder removes something.
            self.above = {folder for path in self.tree for folder in _folders(path)}
            self.kept = sum(_cost(path, content) for path, (content, _) in self.tree.items())
        state = _release(self), self._databases()
        if state != self.state:
            self.state = state
            self.packages, self.unread = _distribution_packages(self, *state)
            self.since = {package.key: self.since.get(package.key, number) for package in self.packages}

    def _databases(self) -> list[tuple[str, str, bytes]]:
        """The path, the kind and the content of each. A path that a link leads to counts once."""
        kinds: dict[str | None, str] = dict.fromkeys(self.matching(DPKG_PART), "deb")
        kinds |= {self.real(path): "apk" for path in APK_DATABASES} | {self.real(DPKG_STATUS): "deb"}
        return [(path, kind, self.tree[path][0]) for path, kind in sorted((path, kind) for path, kind in kinds.items() if path) if isinstance(self.tree.get(path, (None,))[0], bytes)]

    def _link(self, path: str) -> _Link | None:
        content = self.tree.get(path, (None,))[0]
        return content if isinstance(content, _Link) and not content.is_hard else None

    def real(self, path: str, link: Callable[[str], _Link | None] | None = None) -> str | None:
        """The path without links, which stay in the image. None for a loop."""
        link = link or self._link
        parts, done, links = deque(path.split("/")), [], 0
        while parts:
            part = parts.popleft()
            if part == "..":
                done[-1:] = []
            elif part not in ("", "."):
                done.append(part)
                self._step(1)
                joined = "/".join(done)
                if len(done) > MAX_FOLDERS + 1 or len(joined) > MAX_PATH:
                    return None
                if content := link(joined):
                    links += 1
                    if links > MAX_LINKS:
                        return None
                    done = [] if content.target.startswith("/") else done[:-1]
                    parts.extendleft(reversed(content.target.split("/")))
        return "/".join(done)

    def _step(self, count: int) -> None:
        self.steps += count
        if self.steps > MAX_STEPS:
            raise Incomplete("it has too many links and layers")
        if time.monotonic() > self.end:
            raise Incomplete(TOO_LATE)

    def lines(self, data: bytes) -> Iterator[bytes]:
        """One by one, as each takes more memory than its text."""
        for number, line in enumerate(BytesIO(data)):
            if not number % 1000 and time.monotonic() > self.end:
                raise Incomplete(TOO_LATE)
            if number >= MAX_LINES:
                raise Incomplete(f"it has a file with package data of more than {MAX_LINES} lines")
            yield line

    def file(self, path: str) -> tuple[str, bytes] | None:
        """The real path and the content of a file."""
        real = self.real(path)
        content = self.tree.get(real, (None,))[0]
        return (real, content) if isinstance(content, bytes) else None

    def missing(self) -> dict[str, str]:
        """Of the links to a file that was not kept: the path of each, and where it leads."""
        found = {path: content.target if content.is_hard else self.real(path) for path, (content, _) in self.tree.items() if isinstance(content, _Link) and self._is_wanted(path)}
        return {path: real or "itself" for path, real in found.items() if real not in self.tree}

    def linked_folders(self) -> set[tuple[str, str]]:
        """The folders that a link in place of a folder of PACKAGE_FOLDERS leads to, when their names do not say so, with the role of the link."""
        found = set()
        for path, (content, _) in self.tree.items():
            if isinstance(content, _Link):
                for role, (pattern, file) in PACKAGE_FOLDERS.items():
                    if self._matches(pattern, path) and (real := self.real(path)) is not None and not LANGUAGE_FILE.fullmatch(f"{real}/{file}"):
                        found.add((real, role))
        return found

    def empty_links(self) -> list[str]:
        """The links in place of a folder with packages, behind which there are none."""
        with_packages = {folder for path in self.matching(LANGUAGE_FILE) for folder in (*_folders(path), "")}
        links = [path for path, (content, _) in self.tree.items() if isinstance(content, _Link)]
        # Also when the packages in it are links themselves.
        with_packages |= {folder for path in links if self._matches(PACKAGE_FOLDERS["node_modules/x"][0], path) and self.real(path) in with_packages for folder in _folders(path)}
        patterns = [PACKAGE_FOLDERS[role][0] for role in ("node_modules", "node_modules/@x")]
        return sorted(path for path in links if any(self._matches(pattern, path) for pattern in patterns) and self.real(path) not in with_packages)


def _folders(path: str) -> Iterator[str]:
    while path := path.rpartition("/")[0]:
        yield path


def _cost(path: str, content: bytes | _Link) -> int:
    """About the memory that a kept file takes, with the names of its folders in _read()."""
    return KEPT_OVERHEAD + len(path) + sum(map(len, _folders(path))) + len(content.target if isinstance(content, _Link) else content)


def _read_files(archive: _Archive, image: _Image) -> tuple[_Files, list[dict]]:
    """The files, and the links that lead nowhere."""
    extra: set[str] = set()
    roles: set[tuple[str, str]] = set()
    for _ in range(MAX_PASSES):
        files = _Files(archive, image, extra, roles)
        missing = files.missing()
        # A file can also be behind a link in place of one of its folders.
        targets = {real for real in (*missing.values(), *map(files.real, FIXED)) if real and not WANTED.fullmatch(real)} - extra
        folders = files.linked_folders()
        if (folder := files.real(DPKG_FOLDER)) and folder != DPKG_FOLDER:
            folders.add((folder, DPKG_FOLDER))
        folders -= roles
        if files.errors or not (targets or folders):
            break
        # Read again, now that it is known what the links lead to.
        extra |= targets
        roles |= folders
    else:
        files.errors.append(f"some links to files with package data were not followed, because the limit is {MAX_PASSES} times")
    return files, [{"path": clean(path, 300), "reason": f"it is a link to {clean(real, 300)}, which is not a file in the image"} for path, real in missing.items() if path not in extra]


# The packages


@dataclass(frozen=True, slots=True)
class Installed:
    # As OSV.dev names it, with the release. For another distribution what os-release says.
    ecosystem: str
    name: str
    version: str
    file: str
    line: int
    # What the advisories are about.
    source: str
    source_version: str
    arch: str = ""
    # "deb" or "apk", for a package of a distribution.
    kind: str = ""
    layer: int = 0

    @property
    def key(self) -> tuple:
        return self.name, self.version, self.arch


@dataclass(frozen=True, slots=True)
class _Release:
    title: str
    id: str
    # As OSV.dev names it, None when it has no advisories about it.
    ecosystem: str | None
    version: str

    @property
    def shown(self) -> str:
        return self.ecosystem or f"{self.id}:{self.version}".rstrip(":")


def _release(files: _Files) -> _Release | None:
    found = next(filter(None, map(files.file, OS_RELEASE)), None)
    if not found:
        return None
    if len(found[1]) > MAX_OS_RELEASE:
        raise _unreliable(f"{clean(found[0], 200)} is over {MAX_OS_RELEASE // 1024} KB")
    values = {}
    for line in found[1].decode("utf-8", "replace").split("\n"):
        name, _, value = line.partition("=")
        value = value.strip()
        values[name] = value[1:-1] if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'" else value
    name, version = clean(values.get("ID", "unknown"), 50), clean(values.get("VERSION_ID", ""), 50)
    ecosystem = None
    if name == "debian" and re.fullmatch(r"[0-9]+", version):
        ecosystem = f"Debian:{version}"
    elif name == "ubuntu" and re.fullmatch(r"[0-9]{2}\.[0-9]{2}", version):
        ecosystem = f"Ubuntu:{version}{':LTS' if 'LTS' in values.get('VERSION', '') else ''}"
    # Not edge, which has the version of the next release with a date behind it.
    elif name == "alpine" and (match := re.fullmatch(r"([0-9]+\.[0-9]+)(?:\.[0-9]+)*", version)):
        ecosystem = f"Alpine:v{match[1]}"
    return _Release(clean(values.get("PRETTY_NAME") or name, MAX_TEXT), name, ecosystem, version)


def _paragraphs(lines: Iterator[bytes]) -> Iterator[tuple[int, dict[str, str], bool]]:
    """The FIELDS of each package in the database of dpkg or apk, the number of the first line, and whether one is there twice, as when the line between two packages is missing."""
    fields: dict[str, str] = {}
    first, is_damaged = 0, False
    for number, data in enumerate(lines, 1):
        line = data.decode("utf-8", "replace")
        if not line.strip():
            if first:
                yield first, fields, is_damaged
            fields, first, is_damaged = {}, 0, False
        elif not line[0].isspace():
            first = first or number
            name, _, value = line.partition(":")
            is_damaged = is_damaged or name in fields
            if name in FIELDS:
                fields[name] = value.strip()
    if first:
        yield first, fields, is_damaged


def _distribution_packages(files: _Files, release: _Release | None, databases: list[tuple[str, str, bytes]]) -> tuple[list[Installed], int]:
    """Without their layer. Also the number of entries that are not valid."""
    packages: dict[tuple, Installed] = {}
    unread = 0
    for path, kind, data in databases:
        ecosystem = release.shown if release else "unknown"
        # Such as one that was copied from another image. The advisories are only about the packages of the distribution itself.
        if release and release.ecosystem and kind != ("apk" if release.ecosystem.startswith("Alpine") else "deb"):
            ecosystem = FOREIGN
        for line, fields, is_damaged in _paragraphs(files.lines(data)):
            if kind == "apk":
                name, version, arch = fields.get("P", ""), fields.get("V", ""), fields.get("A", "")
                source, source_version = fields.get("o") or name, version
                name_form, version_form = ALPINE_NAME, ALPINE_VERSION
            else:
                # The entry stays when only the settings of a removed package are left. A distroless image has no status.
                if not is_damaged and fields.get("Status", "installed")[-50:].split()[-1:] in (["not-installed"], ["config-files"]):
                    continue
                name, version, arch = fields.get("Package", ""), fields.get("Version", ""), fields.get("Architecture", "")
                # The version of the source is there only when it is another one, as in "openssl (1.1.1-1)".
                source, _, source_version = fields.get("Source", name).partition(" ")
                source_version = source_version.strip(" ()") or version
                name_form, version_form = DEBIAN_NAME, DEBIAN_VERSION
            # The length first: matching a long text takes many times its memory.
            is_short = max(map(len, (name, source, arch))) <= MAX_NAME and max(len(version), len(source_version)) <= MAX_VERSION
            if is_damaged or not is_short or not (name_form.fullmatch(name) and name_form.fullmatch(source) and version_form.fullmatch(version) and version_form.fullmatch(source_version)):
                unread += 1
                continue
            package = Installed(ecosystem, name, version, path, line, source, source_version, clean(arch, 50), kind)
            packages.setdefault(package.key, package)
            if len(packages) > MAX_PACKAGES:
                raise Incomplete(f"it has more than {MAX_PACKAGES} packages of the distribution")
    return list(packages.values()), unread


def _owned(files: _Files) -> dict[str, int]:
    """The files of languages that belong to a package of the distribution, with the layer that brought that. A file from a later one is not the one of the package."""
    owned: dict[str, int] = {}
    for path in files.matching(OWNED_FILE):
        content, layer = files.tree[path]
        for line in files.lines(content):
            name = line.decode("utf-8", "replace").strip("/\r\n")
            if name in files.tree:
                owned[name] = max(layer, owned.get(name, 0))
    for path in APK_DATABASES:
        package, folder = {}, ""
        for data in files.lines((files.file(path) or ("", b""))[1]):
            line = data.decode("utf-8", "replace")
            kind, value = line[:2], line[2:].strip()
            if not line.strip():
                package = {}
            elif kind in ("P:", "V:", "A:"):
                package[kind] = value
            elif kind == "F:":
                folder = value
            elif kind == "R:" and f"{folder}/{value}" in files.tree:
                key = package.get("P:", ""), package.get("V:", ""), clean(package.get("A:", ""), 50)
                owned[f"{folder}/{value}"] = files.since.get(key, 0)
    return owned


def _language_packages(files: _Files) -> tuple[list[Installed], list[str]]:
    owned = _owned(files)
    packages, of_distribution, invalid = [], 0, 0
    for real, path in files.matching(LANGUAGE_FILE).items():
        content, layer = files.tree[real]
        if owned.get(real, -1) >= layer:
            of_distribution += 1
            continue
        ecosystem = "PyPI" if path.endswith("/METADATA") else "npm"
        try:
            fields = next(_paragraphs(files.lines(content)), (0, {}))[1] if ecosystem == "PyPI" else {name.capitalize(): value for name, value in json.loads(content.decode("utf-8", "replace").removeprefix("\ufeff")).items() if name in ("name", "version")}
        except (ValueError, AttributeError, RecursionError):
            fields = {}
        if package := _package(ecosystem, fields.get("Name"), fields.get("Version"), 1):
            packages.append(Installed(ecosystem, package.name, package.version, path, 1, package.name, package.version, layer=layer))
        else:
            invalid += 1
    notes = [f"{of_distribution} Python and npm packages belong to packages of the distribution, and are not listed on their own"] if of_distribution else []
    if empty := files.empty_links():
        notes.append(f"{len(empty)} links in place of a folder with npm packages lead to no packages: {', '.join(clean(path, 100) for path in empty[:5])}")
    return packages, notes + ([f"{invalid} Python and npm packages without a valid name and version are not listed"] if invalid else [])


# Known vulnerabilities


class _Records:
    """Asks for the advisories, several at once, and keeps of them what dependencies.py does not. `transport` is one as there."""

    def __init__(self, transport: Callable[[str, bytes | None], bytes]) -> None:
        self.transport = transport
        source = source_of(transport)
        self.is_local = isinstance(transport, Local)
        self.source = source if self.is_local else Source(source.name, MAX_BATCHES, MAX_ONLINE)
        self.records: dict[str, dict] = {}
        self.wanted: set[str] = set()
        self.answers: dict[str, bytes | Exception] = {}
        # Of the questions of advisories(), those without an answer, and how many failed in a row.
        self.unrated: set[str] = set()
        self.failures = 0

    def __call__(self, url: str, body: bytes | None = None) -> bytes:
        if url == QUERY_URL:
            answer = self.transport(url, body)
            self.wanted |= {v["id"] for result in json.loads(answer)["results"] for v in result.get("vulns", [])}
            return answer
        name = url.removeprefix(ADVISORY_URL)
        if not self.is_local and name not in self.answers:
            # In the order in which _look_up() asks. After some failures it stops.
            following = sorted((other for other in self.wanted - self.answers.keys() if _preference(other) > _preference(name)), key=_preference)
            names = [name, *following[: 4 * MAX_IN_FLIGHT - 1]]
            with ThreadPoolExecutor(MAX_IN_FLIGHT) as pool:
                self.answers.update(zip(names, pool.map(self._ask, names)))
        answer = self.transport(url, None) if self.is_local else self.answers[name]
        if isinstance(answer, Exception):
            raise answer
        record = _labelled(json.loads(answer))
        self.records[name] = {
            **{key: record.get(key) for key in ("published", "severity", "upstream", "database_specific")},
            "affected": [{"package": a["package"], "urgency": (a.get("ecosystem_specific") or {}).get("urgency")} for a in record.get("affected") or [] if a.get("package")],
        }
        return json.dumps(record).encode()

    def advisories(self, names: list[str]) -> list[_Advisory]:
        """Those of `names` that there are."""
        if self.is_local:
            answers = list(map(self._ask, names))
        else:
            missing = [name for name in names if name not in self.answers]
            # Together with those of _look_up().
            missing = missing[: max(0, MAX_ONLINE - len(self.answers))]
            with ThreadPoolExecutor(MAX_IN_FLIGHT) as pool:
                while missing and self.failures < MAX_FAILURES:
                    some, missing = missing[:MAX_IN_FLIGHT], missing[MAX_IN_FLIGHT:]
                    self.answers.update(zip(some, pool.map(self._ask, some)))
                    for name in some:
                        self.failures = self.failures + 1 if _has_failed(self.answers[name]) else 0
            answers = [self.answers.get(name) for name in names]
            self.unrated.update(name for name, answer in zip(names, answers) if answer is None or _has_failed(answer))
        return [_advisory(_labelled(json.loads(answer))) for answer in answers if isinstance(answer, bytes)]

    def _ask(self, name: str) -> bytes | Exception:
        for _ in range(1 if self.is_local else 2):
            try:
                return self.transport(ADVISORY_URL + name, None)
            except Exception as err:
                failure = err
                # Once more, as one of many requests can fail by chance.
                if getattr(err, "code", None) == 404:
                    break
        return failure

    def releases(self, ecosystem: str) -> list[str]:
        """The advisories about any version of the PROBES in this release of a distribution."""
        queries = [{"package": {"name": name, "ecosystem": ecosystem}, "version": "0"} for name in PROBES]
        return [v["id"] for result in json.loads(self.transport(QUERY_URL, json.dumps({"queries": queries}).encode()))["results"] for v in result.get("vulns", [])]


def _has_failed(answer: bytes | Exception) -> bool:
    return isinstance(answer, Exception) and getattr(answer, "code", None) != 404


def _labelled(record: dict) -> dict:
    """With the label by which dependencies.py rates a finding. Distributions give a priority or only a score."""
    if not any(str((affected.get("package") or {}).get("ecosystem")).partition(":")[0] in DISTRIBUTIONS for affected in record.get("affected") or []):
        return record
    priority = next((PRIORITIES[s["score"]] for s in record.get("severity") or [] if s.get("score") in PRIORITIES), None)
    cvss = _highest(record.get("severity"))
    band = PRIORITIES.get(cvss_rating(cvss["score"]).lower()) if cvss else None
    return {**record, "database_specific": {"severity": priority or band or ""}}


def _pro(ecosystem: str) -> str | None:
    """Where Ubuntu has the fixes that only subscribers get. Without it, a release at the end of its support looks as if it had no problems."""
    return ecosystem.replace("Ubuntu:", "Ubuntu:Pro:", 1) if ecosystem.startswith("Ubuntu:") else None


@dataclass(slots=True)
class _Check:
    """What the look-up found."""

    records: _Records
    found: dict[tuple, list[str]] = field(default_factory=dict)
    advisories: dict[str, _Advisory] = field(default_factory=dict)

    def findings(self, group: list[Installed]) -> Iterator[tuple[dict, str]]:
        """Those about packages with the same source, each with its summary."""
        first = group[0]
        is_distribution = first.ecosystem.partition(":")[0] in DISTRIBUTIONS
        for names, ecosystem in self._of_distribution(first) if is_distribution else self._of_language(first):
            shared = self._shared(names)
            if is_distribution and shared.get("upstream"):
                self._rate(*names)
            package = Package(ecosystem, first.source, first.source_version, first.line)
            advisories = {name: self.advisories[i] for name, i in names.items() if i in self.advisories}
            finding = _vulnerability(first.file, package, set(names), any(i not in self.advisories for i in names.values()), advisories)
            ordered = sorted(names, key=_preference)
            fixed = list(dict.fromkeys(v for name in ordered if name in advisories for v in advisories[name].fixed.get((ecosystem, first.source), [])))
            finding |= {"kind": "sca", "package": first.source, "version": first.source_version, "ecosystem": first.ecosystem, "dev": False, "direct": None,
                        "advisory": ordered[0], "aliases": [*ordered[1:], *(i for i in names.values() if i not in names)], "fixedVersions": [shown(v, MAX_TEXT) for v in fixed[:MAX_LISTED]], "malicious": any(name.startswith("MAL-") for name in names), **shared}  # fmt: skip
            if is_distribution:
                finding |= {"binaryPackages": sorted({package.name for package in group}), **self._status(names, ecosystem, first, fixed, finding)}
            yield finding, next((advisory.summary for advisory in advisories.values() if advisory.summary), "")

    def _of_language(self, package: Installed) -> Iterator[tuple[dict[str, str], str]]:
        """The names of each problem, with the id of the record, and the ecosystem that its record has."""
        ids = self.found.get((package.ecosystem, package.source, package.source_version), [])
        for group in _groups(ids, self.advisories):
            yield {name: name if name in self.advisories or name in ids else next(i for i in ids if i in group) for name in sorted(group, key=_preference)}, package.ecosystem

    def _of_distribution(self, package: Installed) -> Iterator[tuple[dict[str, str], str]]:
        seen: set[str] = set()
        for ecosystem in filter(None, (package.ecosystem, _pro(package.ecosystem))):
            ids = [i for i in self.found.get((ecosystem, package.source, package.source_version), []) if not (i in self.advisories and self.advisories[i].withdrawn)]
            if ecosystem != package.ecosystem:
                # When a record is about the release itself too, that part decides.
                ids = [i for i in ids if not self._parts(i, package.ecosystem, package.source)]
            # The records of the distributions about one CVE each are named by that. The id of the distribution is an alias.
            of_cve = {match[1]: i for i in ids if (match := CVE_RECORD.fullmatch(i))}
            for cve, i in of_cve.items():
                if cve not in seen:
                    yield {cve: i}, ecosystem
            seen |= of_cve.keys()
            # An announcement, such as DSA-5532-1, repeats these. Older releases have only announcements.
            for i in ids:
                upstream = self._upstream(i)
                if not CVE_RECORD.fullmatch(i) and (not upstream or not seen.issuperset(upstream)):
                    yield {i: i}, ecosystem

    def _parts(self, advisory_id: str, ecosystem: str, name: str) -> list[dict]:
        """What a record says about a package in one release."""
        return [a for a in self.records.records.get(advisory_id, {}).get("affected", []) if (a["package"].get("ecosystem"), a["package"].get("name")) == (ecosystem, name)]

    def _upstream(self, advisory_id: str) -> list[str]:
        return [name for name in self.records.records.get(advisory_id, {}).get("upstream") or [] if re.fullmatch(r"CVE-[0-9-]{6,25}", name)]

    def _rate(self, advisory_id: str) -> None:
        """Announcements have no rating, so one gets that of the worst CVE in it."""
        advisory = self.advisories.get(advisory_id)
        if not advisory or advisory.rating or advisory.cvss:
            return
        family = advisory_id.partition("-")[0]
        known = self.records.advisories([f"{'UBUNTU' if family in ('USN', 'LSN') else 'DEBIAN'}-{cve}" for cve in self._upstream(advisory_id)[:MAX_RATED]])
        if worst := max((a for a in known if a.cvss or a.rating), key=lambda a: (-LABEL_ORDER.index(a.rating) if a.rating in LABEL_ORDER else -9, a.cvss["score"] if a.cvss else 0), default=None):
            self.advisories[advisory_id] = replace(advisory, rating=worst.rating, cvss=worst.cvss, summary=f"{advisory.summary}. Rated as the most severe CVE in it.")

    def _shared(self, names: dict[str, str]) -> dict:
        records = [self.records.records[i] for i in dict.fromkeys(names.values()) if i in self.records.records]
        published = next((r["published"] for r in records if PUBLISHED.fullmatch(str(r.get("published")))), None)
        upstream = [cve for i in names.values() for cve in self._upstream(i) if cve not in names][:MAX_LISTED]
        return {"published": published, **({"upstream": upstream} if upstream else {})}

    def _status(self, names: dict[str, str], ecosystem: str, package: Installed, fixed: list[str], finding: dict) -> dict:
        """What the distribution says, and what that changes in the finding."""
        [advisory_id] = names.values()
        record = self.records.records.get(advisory_id, {})
        urgency = next((part["urgency"] for part in self._parts(advisory_id, ecosystem, package.source) if part["urgency"] in STATUS_NOTES), None)
        status = "unknown" if not record else "fixed-in-ubuntu-pro" if ecosystem != package.ecosystem and fixed else urgency or ("fixed" if fixed else "unfixed")
        body, severity = finding["body"], finding["severity"]
        if urgency == "unimportant":
            severity = "minor"
        elif record and not record["database_specific"]["severity"] and any(s.get("type") == "CVSS_V4" for s in record.get("severity") or []):
            severity = "major"
            body = body.replace("The advisory gives no severity rating.", "Its only score is of CVSS 4, which OpenAunt does not evaluate, so the severity is a guess.")
        return {"distributionStatus": status, "severity": severity, "body": "\n".join(filter(None, (body, STATUS_NOTES.get(status))))}


def _is_foreign(package: Installed, release: _Release | None) -> bool:
    return bool(package.kind and release and release.ecosystem) and package.ecosystem == FOREIGN


def _look_up_all(packages: list[Installed], release: _Release | None, transport: Callable, lookup_unverified: bool, errors: list[str], skipped: list[dict]) -> tuple[_Check, set[int]]:
    """The answers, and which packages, by their place in the list, were checked."""
    records = _Records(transport)
    check = _Check(records)
    is_covered = False
    of_distribution = sum(bool(package.kind) and not _is_foreign(package, release) for package in packages)
    if of_distribution and not (release and release.ecosystem):
        errors.append(f"{of_distribution} packages of {release.title if release else 'an unknown distribution'} were not checked: OSV.dev has no advisories for this distribution or release that OpenAunt can match")
    elif of_distribution:
        family = release.ecosystem.partition(":")[0]
        # Without data its own error says so.
        if records.is_local and family not in transport.sources:
            is_covered = True
        else:
            try:
                known = records.releases(release.ecosystem)
            except Exception as err:
                errors.append(f"{of_distribution} packages of {release.title} were not checked, because {records.source.name} did not answer: {_describe(err)}")
            else:
                of_one = any(map(CVE_RECORD.fullmatch, known))
                is_covered = of_one or (bool(known) and family == "Debian")
                if not is_covered:
                    errors.append(f"{of_distribution} packages of {release.title} were not checked: {records.source.name} has no advisories for {release.ecosystem}")
                elif not of_one or family == "Alpine":
                    skipped.append({"path": "advisories", "reason": f"the advisories for {release.ecosystem} are only about problems that have a fix, so those without one are not listed"})
    asked: dict[int, list[tuple]] = {}
    headers, unverified = [], 0
    for i, package in enumerate(packages):
        key = package.ecosystem, package.source, package.source_version
        if package.ecosystem in ("npm", "PyPI"):
            # An installed package does not say which registry it is from, so its name can be private.
            if records.is_local or lookup_unverified:
                asked[i] = [key]
            else:
                unverified += 1
        elif package.name.startswith(KERNEL_HEADERS):
            headers.append(package.name)
        elif is_covered and not _is_foreign(package, release):
            asked[i] = [key, *([(pro, *key[1:])] if (pro := _pro(key[0])) else [])]
    if headers:
        skipped.append({"path": "advisories", "reason": f"{', '.join(headers[:5])} was not checked: it has only the headers of the Linux kernel, and a container runs on the kernel of its host"})
    if unverified:
        skipped.append({"path": "advisories", "reason": f"{unverified} Python and npm packages were not checked: the image does not say which registry they are from, so their names can be private. Use --local, or --lookup-unverified to send them"})
    if not packages:
        errors.append("no packages were found in the image, so nothing was checked")
    keys = sorted({key for of_package in asked.values() for key in of_package})
    if keys:
        check.found, check.advisories, left_out, failed = _look_up(keys, records)
        errors += left_out + failed
        asked = {i: of_package for i, of_package in asked.items() if all(key in check.found for key in of_package)}
    if isinstance(transport, Local):
        errors += transport.errors
        skipped += transport.skipped
        unclear = transport.missing | transport.late | transport.unjudged.keys()
        asked = {i: of_package for i, of_package in asked.items() if unclear.isdisjoint(of_package)}
    return check, set(asked)


# The scan


def _component(package: Installed, release: _Release | None, layer: dict) -> dict:
    if package.ecosystem in ("npm", "PyPI"):
        purl = _purl(Package(package.ecosystem, package.name, package.version, 1), None)
    else:
        release = None if _is_foreign(package, release) else release
        distribution = release.id if release else "unknown"
        details = {"arch": package.arch, "distro": f"{distribution}-{release.version}" if release and release.version else ""}
        purl = f"pkg:{package.kind}/{quote(distribution, safe='')}/{quote(package.name, safe='')}@{quote(package.version, safe='')}?" + "&".join(f"{name}={quote(value, safe='')}" for name, value in details.items() if value)
    return {
        "name": package.name,
        "version": package.version,
        "ecosystem": package.ecosystem,
        "purl": purl.rstrip("?"),
        "licence": None,
        "licenceClass": "unknown",
        "dev": False,
        "relation": "unknown",
        "direct": None,
        "source": "image",
        **({"sourcePackage": package.source, "sourceVersion": package.source_version} if package.ecosystem not in ("npm", "PyPI") else {}),
        "file": clean(package.file, 1000),
        "line": package.line,
        "layer": layer,
        "vulnerabilities": [],
    }


def scan_image(file: str, *, platform: str | None = None, transport: Callable[[str, bytes | None], bytes] | None = None, lookup_unverified: bool = False, on_progress: Callable[[str], None] = lambda line: None) -> dict:
    """The packages in the image, and with a `transport`, which is a Local or one as in dependencies.py, their vulnerabilities.

    Through it go the names and versions of the packages of the distribution, those of Python and npm packages only with
    `lookup_unverified` or to a Local. Raises a ValueError when the file has no image or several that fit.
    Returns {"image", "findings", "components", "facts", "errors", "skipped"}. With `errors` the result is not complete.
    """
    end = time.monotonic() + MAX_SECONDS
    errors: list[str] = []
    try:
        with open(long_path(file), "rb") as f:
            archive = _Archive(f, end)
            images = archive.images()
            image = _choose(images, platform)
            if others := [f"{other.name or other.digest[:12]} ({other.platform})" for other in images if other is not image]:
                archive.notes.append(f"the archive has {len(others)} other images, which were not read: {', '.join(others[:20])}")
            on_progress(f"Reading {len(image.layers)} layer(s) of {image.name or image.digest[:12]} ({image.platform})…")
            files, skipped = _read_files(archive, image)
            release = _release(files)
            of_languages, notes = _language_packages(files)
    except Incomplete as err:
        raise ValueError(f"the archive cannot be read: {err}") from None
    except (tarfile.TarError, EOFError, gzip.BadGzipFile, zlib.error, KeyError, TypeError, AttributeError, RecursionError, json.JSONDecodeError) as err:
        raise ValueError(f"the archive cannot be read: {_describe(err)}") from None
    errors += files.errors
    if archive.over:
        errors.append(f"{len(archive.over)} images in the archive were not looked at, because the limit is {MAX_IMAGES}: {', '.join(clean(name, 100) for name in archive.over[:20])}")
    if skipped:
        errors.append(f"{len(skipped)} file(s) with package data could not be read, because they are links that lead nowhere")
    of_distribution = [replace(package, layer=files.since[package.key]) for package in files.packages]
    skipped += [{"path": "image", "reason": note} for note in archive.notes + notes]
    if foreign := [package for package in of_distribution if _is_foreign(package, release)]:
        errors.append(f"{len(foreign)} packages were not checked, because they are in {clean(foreign[0].file, 200)}, a database that {release.title} does not use")
    if files.unread:
        errors.append(f"{files.unread} entries in the package database without a valid name and version are neither listed nor checked")
    if any(map(files.file, RPM_DATABASES)):
        errors.append("The RPM packages of this image are neither listed nor checked, because OpenAunt does not read the RPM database. Its Python and npm packages can be patched by the distribution")
    elif not of_distribution and files.unread:
        # An error already.
        pass
    elif not of_distribution and release:
        errors.append(f"The packages of {release.title} are neither listed nor checked, because no database of dpkg or apk was found")
    elif not of_distribution:
        skipped.append({"path": "image", "reason": "it names no distribution and has no package database, so only Python and npm packages are listed"})
    packages = of_distribution + of_languages
    if len(packages) > MAX_PACKAGES:
        errors.append(f"{len(packages) - MAX_PACKAGES} packages are not listed, because the limit is {MAX_PACKAGES}")
        packages = packages[:MAX_PACKAGES]

    def layer(number: int) -> dict:
        return {"index": number + 1, "digest": clean(image.digests[number], 100) if len(image.digests) == len(image.layers) else None}

    components = [_component(package, release, layer(package.layer)) for package in packages]
    findings: list[dict] = []
    checked: set[int] = set()
    if transport:
        check, checked = _look_up_all(packages, release, transport, lookup_unverified, errors, skipped)
        # The binary packages of one source have the same problems. A language package can be there several times.
        groups: dict[tuple, list[int]] = {}
        for i, package in enumerate(packages):
            groups.setdefault((package.ecosystem, package.source, package.source_version, package.file if package.ecosystem in ("npm", "PyPI") else ""), []).append(i)
        for places in groups.values():
            group = [packages[i] for i in places]
            for finding, summary in check.findings(group):
                findings.append({**finding, "file": components[places[0]]["file"], "layer": layer(group[0].layer)})
                about = {"id": finding["advisory"], "aliases": finding["aliases"], "severity": finding["severity"], "summary": shown(summary, MAX_SUMMARY), "fixed": finding["fixedVersions"], "malicious": finding["malicious"]}
                for i in places:
                    components[i]["vulnerabilities"].append(about)
        if check.records.unrated:
            errors.append(f"{len(check.records.unrated)} advisories were not read from {check.records.source.name}, because it did not answer or the limit is {MAX_ONLINE}, so the severity of some announcements can be too low")
        findings = sorted(identified(findings), key=by_severity)
        try:
            findings = with_exploits(findings)
        except Exception:
            skipped.append({"path": "advisories", "reason": "the local data about exploitation could not be read"})
    vulnerable = sum(bool(component["vulnerabilities"]) for component in components)
    return {
        "image": {"name": image.name, "platform": image.platform, "digest": image.digest, "distribution": release and release.title, "ecosystem": release and release.ecosystem, "layers": len(image.layers)},
        "findings": findings,
        "components": components,
        "facts": {"packages": len(packages), "checkedPackages": len(checked) if transport else None, "uncheckedPackages": len(packages) - len(checked) if transport else None, "vulnerablePackages": vulnerable if transport else None},
        "errors": errors,
        "skipped": skipped,
    }
