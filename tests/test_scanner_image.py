import contextlib
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile
import time
import tracemalloc
import unittest
import zlib
from unittest import mock

from openaunt.advisories import Local
from openaunt.scanners import image
from openaunt.scanners.dependencies import ADVISORY_URL, QUERY_URL
from openaunt.scanners.image import scan_image
from test_advisories import DatabaseTest, record
from test_gitdiff import temp_dir

DEBIAN = 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nVERSION_ID="12"\nID=debian\n'
ALPINE = 'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.19.1\nPRETTY_NAME="Alpine Linux v3.19"\n'
UBUNTU = 'PRETTY_NAME="Ubuntu 18.04.6 LTS"\nVERSION_ID="18.04"\nVERSION="18.04.6 LTS (Bionic Beaver)"\nID=ubuntu\n'


def dpkg(*packages, status="install ok installed"):
    return "\n".join(f"Package: {name}\nStatus: {status}\nArchitecture: amd64\n{f'Source: {source}' + chr(10) if source else ''}Version: {version}\nDescription: text\n more: text\n" for name, version, source in packages)


OPENSSL = ("libssl3", "3.0.9-1", "openssl")


def tarred(entries):
    """A tar of {name: content}. A pair is a link: "1" for a hard one or "2", and its target. None is a folder."""
    file = io.BytesIO()
    with tarfile.open(fileobj=file, mode="w") as tar:
        for name, content in entries.items():
            info = tarfile.TarInfo(name)
            if content is None:
                info.type = tarfile.DIRTYPE
            elif isinstance(content, tuple):
                info.type, info.linkname = content[0].encode(), content[1]
            else:
                content = content.encode() if isinstance(content, str) else content
                info.size = len(content)
            tar.addfile(info, io.BytesIO(content) if isinstance(content, bytes) else None)
    return file.getvalue()


def digest(data):
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def diff_ids(layers):
    """Of the layers unpacked. A damaged one has some other digest."""
    ids = []
    for layer in layers:
        with contextlib.suppress(OSError, EOFError, zlib.error):
            layer = gzip.decompress(layer) if layer.startswith(b"\x1f\x8b") else layer
        ids.append(digest(layer))
    return ids


def docker(*layers, tag="app:1", arch="amd64"):
    """The files of `docker save` for one image."""
    layers = [tarred(layer) if isinstance(layer, dict) else layer for layer in layers]
    config = {"os": "linux", "architecture": arch, "rootfs": {"diff_ids": diff_ids(layers)}}
    names = [f"{tag}-{i}/layer.tar".replace(":", "") for i in range(len(layers))]
    entry = {"Config": f"{tag}.json".replace(":", ""), "RepoTags": [tag], "Layers": names}
    return {entry["Config"]: json.dumps(config), **dict(zip(names, layers)), "manifest.json": json.dumps([entry])}


def oci(*images):
    """An OCI layout with an index in an index, of (platform, layers)."""
    files, entries = {}, []

    def blob(content):
        content = content.encode() if isinstance(content, str) else content
        files[f"blobs/{digest(content).replace(':', '/')}"] = content
        return {"digest": digest(content)}

    for arch, layers in images:
        layers = [gzip.compress(tarred(layer), mtime=0) for layer in layers]
        config = blob(json.dumps({"os": "linux" if arch != "unknown" else arch, "architecture": arch, "rootfs": {"diff_ids": diff_ids(layers)}}))
        entries.append(blob(json.dumps({"config": config, "layers": list(map(blob, layers))})))
        if arch == "unknown":
            entries[-1]["annotations"] = {"vnd.docker.reference.type": "attestation-manifest"}
    # As when only one platform was pulled.
    entries.append({"digest": "sha256:absent"})
    inner = blob(json.dumps({"manifests": entries}))
    return {**files, "index.json": json.dumps({"manifests": [{**inner, "annotations": {"org.opencontainers.image.ref.name": "app:2"}}]})}


class ImageTest(DatabaseTest):
    def setUp(self):
        super().setUp()
        self.file = os.path.join(temp_dir(self), "image.tar")

    def scan(self, *layers, files=None, raw=None, **options):
        files = files or docker(*layers)
        self.config = files.get("app1.json")
        with open(self.file, "wb") as f:
            f.write(raw if raw is not None else tarred(files))
        return scan_image(self.file, **options)

    def names(self, *layers, **options):
        result = self.scan(*layers, **options)
        self.assertEqual(result["errors"], [])
        return [f"{c['name']} {c['version']}" for c in result["components"]]


class ReadTest(ImageTest):
    def test_layers_whiteouts_and_the_layer_of_a_package(self):
        meta = "Metadata-Version: 2.1\nName: Foo_Bar\nVersion: 1.0\n\nName: not this\n"
        result = self.scan(
            {"etc/os-release": ("2", "../usr/lib/os-release"), "usr/lib/os-release": DEBIAN, "var/lib/dpkg/status": dpkg(OPENSSL), "a/foo.dist-info/METADATA": meta, "b/foo.dist-info/METADATA": meta, "c/foo.dist-info/METADATA": meta},
            {"./var/lib/dpkg/status": dpkg(OPENSSL, ("curl", "7.88.1-10+b1", "curl (7.88.1-10)")) + "\n" + dpkg(("gone", "1", None), status="deinstall ok config-files"), "a/.wh.foo.dist-info": "", "b/.wh..wh..opq": "", "b/new.dist-info/METADATA": meta.replace("Foo_Bar", "new")},
        )
        self.assertEqual(result["errors"], [])
        first, second = json.loads(self.config)["rootfs"]["diff_ids"]
        self.assertEqual(
            [(c["name"], c["version"], c["ecosystem"], c["file"], c["line"], c["layer"]) for c in result["components"]],
            [
                ("libssl3", "3.0.9-1", "Debian:12", "var/lib/dpkg/status", 1, {"index": 1, "digest": first}),
                ("curl", "7.88.1-10+b1", "Debian:12", "var/lib/dpkg/status", 9, {"index": 2, "digest": second}),
                ("new", "1.0", "PyPI", "b/new.dist-info/METADATA", 1, {"index": 2, "digest": second}),
                ("foo-bar", "1.0", "PyPI", "c/foo.dist-info/METADATA", 1, {"index": 1, "digest": first}),
            ],
        )
        self.assertEqual((result["components"][1]["sourceVersion"], result["components"][0]["purl"]), ("7.88.1-10", "pkg:deb/debian/libssl3@3.0.9-1?arch=amd64&distro=debian-12"))
        self.assertEqual(result["facts"], {"packages": 4, "checkedPackages": None, "uncheckedPackages": None, "vulnerablePackages": None})

    def test_a_file_or_link_in_place_of_a_folder_removes_what_was_in_it(self):
        package = {"node_modules/a/package.json": '{"name": "a", "version": "1.0.0"}'}
        self.assertEqual(self.names(package, {"node_modules/a": "a file"}), [])
        self.assertEqual(self.names(package, {"node_modules": ("2", "/elsewhere/node_modules")}), [])
        self.assertEqual(self.names(package, {"node_modules/a": None}), ["a 1.0.0"])
        # Not the files of the same layer, whatever the order.
        self.assertEqual(self.names(package, {"node_modules/b/package.json": '{"name": "b", "version": "1.0.0"}', "node_modules/.wh..wh..opq": ""}), ["b 1.0.0"])

    def test_links_are_followed_in_the_image_only(self):
        text = '{"name": "a", "version": "1.0.0"}'
        # The first link is to a file that is only known to matter after the link was read.
        self.assertEqual(self.names({"store/x": text, "node_modules/a/package.json": ("1", "store/x"), "node_modules/b/package.json": ("2", "../../../../../store/x")}, {"store/.wh.x": "", "store/y": text, "node_modules/b/package.json": ("2", "/store/y")}), ["a 1.0.0", "a 1.0.0"])
        self.assertEqual(self.names({"etc/os-release": ALPINE, "lib": ("2", "usr/lib"), "usr/lib/apk/db/installed": "P:musl\nV:1.2.4-r2\nA:x86_64\no:musl\n"}), ["musl 1.2.4-r2"])
        self.assertEqual(self.names({"etc/os-release": DEBIAN, "var/lib/dpkg": ("2", "/data"), "data/status": dpkg(OPENSSL)}), ["libssl3 3.0.9-1"])
        outside = os.path.join(temp_dir(self), "outside")
        with open(outside, "w") as f:
            f.write(text)
        for link in ("package.json", outside, "../nowhere"):
            result = self.scan({"node_modules/a/package.json": ("2", link)})
            self.assertEqual((result["components"], len(result["errors"])), ([], 1), link)
            self.assertIn("is a link to", result["skipped"][0]["reason"])

    def test_distroless_and_packages_that_the_distribution_owns(self):
        result = self.scan({
            "usr/lib/os-release": DEBIAN, "var/lib/dpkg/status.d/openssl": "Package: libssl3\nVersion: 3.0.9-1\nSource: openssl\n", "var/lib/dpkg/status.d/openssl.md5sums": "abc  usr/lib/x\n",
            "var/lib/dpkg/info/python3-x.list": "/.\n/usr/lib/python3/dist-packages/x.dist-info/METADATA\n", "usr/lib/python3/dist-packages/x.dist-info/METADATA": "Name: x\nVersion: 1\n",
            "app/node_modules/@s/p/package.json": '{"name": "@s/p", "version": "1.0.0"}', "app/node_modules/@s/p/dist/package.json": '{"type": "module"}',
        })  # fmt: skip
        self.assertEqual([c["name"] for c in result["components"]], ["libssl3", "@s/p"])
        self.assertIn("1 Python and npm packages belong to", result["skipped"][0]["reason"])
        alpine = self.scan({"etc/os-release": ALPINE, "lib/apk/db/installed": "P:py3-x\nV:1-r0\nF:usr/lib/python3.11/site-packages/x.dist-info\nR:METADATA\n", "usr/lib/python3.11/site-packages/x.dist-info/METADATA": "Name: x\nVersion: 1\n"})
        self.assertEqual([c["name"] for c in alpine["components"]], ["py3-x"])

    def test_archives_with_several_images(self):
        app = {"etc/os-release": ALPINE, "lib/apk/db/installed": "P:musl\nV:1.2.4-r2\n"}
        both = oci(("amd64", [app]), ("arm64", [app, {"node_modules/a/package.json": '{"name": "a", "version": "1.0.0"}'}]), ("unknown", [{}]))
        for platform, reason in [(None, r"2 images.*app:2 \(linux/amd64\); app:2 \(linux/arm64\)"), ("linux/s390x", "no image for linux/s390x")]:
            with self.assertRaisesRegex(ValueError, reason):
                self.scan(files=both, platform=platform)
        self.assertEqual(self.names(files=both, platform="linux/arm64"), ["musl 1.2.4-r2", "a 1.0.0"])
        self.assertEqual(self.names(raw=gzip.compress(tarred(oci(("amd64", [app]))))), ["musl 1.2.4-r2"])
        one, two = docker(app), docker(app, tag="other:1", arch="arm64")
        with self.assertRaisesRegex(ValueError, "2 images"):
            self.scan(files={**one, **two, "manifest.json": json.dumps(json.loads(one["manifest.json"]) + json.loads(two["manifest.json"]))})
        # A layer that another image has too can be a link.
        self.assertEqual(self.names(files={**one, "app1-0/layer.tar": ("2", "../shared/layer.tar"), "shared/layer.tar": tarred(app)}), ["musl 1.2.4-r2"])
        for raw in (b"", b"no archive" * 100, tarred({"a": "b"}), gzip.compress(tarred(one))[:-300]):
            with self.assertRaises(ValueError):
                self.scan(raw=raw)

    def test_a_limit_or_damage_is_an_error_and_never_clean(self):
        base = {"etc/os-release": DEBIAN, "var/lib/dpkg/status": dpkg(OPENSSL)}
        second = {f"node_modules/p{i}/package.json": json.dumps({"name": f"p{i}", "version": "1.0.0", "x": "y" * 2000}) for i in range(20)}
        packed = gzip.compress(tarred({"zeros": b"\0" * 9_000_000}))
        whole = tarred(second)
        long_name = tarred({"n" * 200_000: "x"})
        broken = bytearray(whole)
        broken[2560 + 3] ^= 1
        for layer, limits, reason in [
            (second, {"MAX_LAYERS": 1}, "the limit is 1"),
            (second, {"MAX_ENTRIES": 5}, "the limit is 5 entries"),
            (second, {"MAX_MANIFEST_BYTES": 1000}, "is over"),
            (second, {"MAX_KEPT_BYTES": 20_000}, "the files with package data are over"),
            (packed, {"MAX_LAYER_BYTES": 8_000_000}, "MB unpacked"),
            (packed, {"RATIO_BYTES": 1_000_000}, "more than 200 times"),
            (long_name, {"MAX_HEADER_BYTES": 100_000}, "of metadata about one file"),
            (packed[:-100], {}, "EOFError"),
            (whole[:3000], {}, "damaged"),
            (bytes(broken), {}, "damaged"),
            (b"\x28\xb5\x2f\xfd" + b"x" * 600, {}, "zstd" if sys.version_info < (3, 14) else "layer 2"),
        ]:
            with contextlib.ExitStack() as stack:
                for name, value in limits.items():
                    stack.enter_context(mock.patch.object(image, name, value))
                result = self.scan(base, layer)
            self.assertRegex(" ".join(result["errors"]), reason)
            self.assertEqual(result["components"][0]["name"], "libssl3", reason)
        files = docker(base, second)
        del files["app1-1/layer.tar"]
        self.assertIn("the archive does not have it", self.scan(files=files)["errors"][0])
        with mock.patch.object(image, "MAX_SECONDS", -1), self.assertRaisesRegex(ValueError, "because the limit is"):
            self.scan(base)
        self.assertIn("1 entries in the package database", self.scan({**base, "var/lib/dpkg/status": dpkg(("a b", "1", None))})["errors"][0])


    def test_a_large_database(self):
        # Also of apk, which names all files. Between two files are at most 4 MB of headers.
        many = [(f"p{i}", "1", None) for i in range(60_000)]
        layer = {"etc/os-release": DEBIAN, "var/lib/dpkg/status": dpkg(*many, OPENSSL), "z": "after"}
        self.assertGreater(len(layer["var/lib/dpkg/status"]), 5_000_000)
        self.assertEqual(self.names(layer)[-1], "libssl3 3.0.9-1")

    def test_headers_that_tar_tools_write(self):
        old, new = dpkg(("safe", "1", None)), dpkg(("safe", "1", None), OPENSSL)
        base = {"etc/os-release": DEBIAN, "var/lib/dpkg/status": old}

        def file(name="var/lib/dpkg/status", change=lambda header: None, kind=tarfile.REGTYPE, data=new.encode()):
            info = tarfile.TarInfo(name)
            info.type, info.size = kind, len(data)
            header = bytearray(info.tobuf(tarfile.GNU_FORMAT))
            change(header)
            header[148:156] = b" " * 8
            header[148:156] = b"%06o\0 " % sum(header)
            return bytes(header) + data + b"\0" * (-len(data) % 512)

        def pax(records, kind=tarfile.XHDTYPE):
            return file("pax", kind=kind, data=records)

        def put(place, data):
            def change(header):
                header[place : place + len(data)] = data

            return change

        def record_of(name, value):
            line = f" {name}={value}\n"
            return next(f"{size}{line}" for size in range(len(line), len(line) + 9) if len(f"{size}{line}") == size).encode()

        end = b"\0" * 1024
        times = put(345, b"14500000000\0" * 2)
        both = ["safe 1", "libssl3 3.0.9-1"]
        path = "var/lib/dpkg/status"
        for name, layer in [
            ("times", file(change=times)),
            ("backup", file("var/lib/dpkg", times, b"D", b"Ystatus\0\0") + file(change=times)),
            ("ustar", file("status", lambda header: (put(257, b"ustar\x0000")(header), put(345, b"var/lib/dpkg")(header)))),
            ("PAX", pax(record_of("path", path) + record_of("mtime", "1.5") + record_of("size", str(len(new)))) + file("x")),
            ("comment", pax(record_of("comment", "text"), tarfile.XGLTYPE) + file()),
            ("GNU", file("././@LongLink", kind=tarfile.GNUTYPE_LONGNAME, data=path.encode() + b"\0") + file("x")),
        ]:
            with self.subTest(name):
                self.assertEqual(self.names(base, layer + end), both)
        for name, layer, reason in [
            ("no magic", file(change=lambda header: (put(257, b"\0" * 8)(header), put(345, b"zzz")(header))), "unknown form"),
            ("GNU prefix", file(change=put(345, b"zzz")), "unknown form"),
            ("global name", pax(record_of("path", "junk"), tarfile.XGLTYPE) + file(), "for all files"),
            ("sparse name", pax(record_of("GNU.sparse.name", "junk")) + file(), "sparse"),
            ("empty name", pax(record_of("path", "")) + file(), "not valid"),
            ("damaged record", pax(b"99 a=b\n" + record_of("path", "junk")) + file(), "damaged PAX"),
            ("two names", pax(record_of("path", "a")) + pax(record_of("path", "b")) + file(), "several headers"),
            ("two kinds", pax(record_of("path", "a")) + file("L", kind=tarfile.GNUTYPE_LONGNAME, data=b"b\0") + file(), "several headers"),
            ("no file", pax(record_of("path", "a")), "no file"),
            ("type", file(kind=b"Z"), "unknown type"),
            ("behind the end", b"\0" * 512 + file(), "behind its end"),
            ("outside", file("../var/lib/dpkg/status"), "with the name"),
            ("long", pax(record_of("path", "a" * 5000)) + file(), "more than 4096 characters"),
            ("deep", pax(record_of("path", "a/" * 300 + "b")) + file(), "200 folders"),
        ]:
            with self.subTest(name):
                self.assertRegex(" ".join(self.scan(base, layer + end)["errors"]), reason)
                with self.assertRaisesRegex(ValueError, reason):
                    self.scan(raw=layer + end)

    def test_layers_have_to_be_those_of_the_config(self):
        base, second = {"etc/os-release": DEBIAN, "var/lib/dpkg/status": dpkg(("safe", "1", None))}, {"bin/x": "1", "var/lib/dpkg/status": dpkg(OPENSSL)}
        files = docker(base, second)
        [entry] = json.loads(files["manifest.json"])
        with self.assertRaisesRegex(ValueError, "has 1 layers, and 2 in its config"):
            self.scan(files={**files, "manifest.json": json.dumps([{**entry, "Layers": entry["Layers"][:1]}])})
        cut = tarred({"bin/x": "1"})[:1024]
        for changed in ({"manifest.json": json.dumps([{**entry, "Layers": entry["Layers"][::-1]}])}, {"app1-1/layer.tar": cut}):
            self.assertIn("does not have the digest", self.scan(files={**files, **changed})["errors"][0])
        # The two lists of one archive do not agree.
        files = oci(("amd64", [base, second]))
        config = next(name for name, content in files.items() if b"rootfs" in (content if isinstance(content, bytes) else b""))
        with self.assertRaisesRegex(ValueError, "in its config"):
            self.scan(files={**files, "manifest.json": json.dumps([{"Config": config, "RepoTags": ["app:2"], "Layers": ["x"]}])})
        with self.assertRaisesRegex(ValueError, "digest in its name"):
            self.scan(files={**files, config: files[config].replace(b"amd64", b"arm64")})

    def test_images_are_told_apart(self):
        layer = {"etc/os-release": DEBIAN, "var/lib/dpkg/status": dpkg(OPENSSL)}
        one, two = docker({}), docker(layer)
        entries = [{"Config": "a/c.json", "RepoTags": ["ok:1"], "Layers": ["a/layer"]}, {"Config": "b/c.json", "RepoTags": ["bad:1"], "Layers": ["b/layer"]}]
        files = {"a/c.json": one["app1.json"], "a/layer": one["app1-0/layer.tar"], "b/c.json": two["app1.json"], "b/layer": two["app1-0/layer.tar"], "manifest.json": json.dumps(entries)}
        with self.assertRaisesRegex(ValueError, "several images for one platform.*ok:1.*bad:1"):
            self.scan(files=files)
        for config in ("{broken", "[]", '{"rootfs": {}}', " " * 200):
            with self.assertRaisesRegex(ValueError, "cannot be read"), mock.patch.object(image, "MAX_JSON_BYTES", 199 if config.isspace() else image.MAX_JSON_BYTES):
                self.scan(files={**files, "b/c.json": config})
        self.assertIn("ok:1 was not read, because the archive does not have its config", [s["reason"] for s in self.scan(files={name: content for name, content in files.items() if name != "a/c.json"})["skipped"]])
        with mock.patch.object(image, "MAX_IMAGES", 1):
            self.assertRegex(self.scan(files=files)["errors"][0], "1 images in the archive were not looked at.*bad:1")
        # One without a known platform is an image too, and what is not chosen is named.
        files["b/c.json"] = files["b/c.json"].replace("linux", "unknown")
        with self.assertRaisesRegex(ValueError, "ok:1.*bad:1 .unknown/amd64"):
            self.scan(files=files)
        self.assertIn("1 other images, which were not read: bad:1", self.scan(files=files, platform="linux")["skipped"][0]["reason"])
        self.assertEqual(self.names(files=files, platform="unknown"), ["libssl3 3.0.9-1"])
        # A list that names itself is read a limited number of times.
        content = json.dumps({"manifests": [{"digest": "x"}] * 100})
        with self.assertRaisesRegex(ValueError, "lists of images in each other"):
            self.scan(files={"index.json": content, "blobs/x": content})

    def test_a_database_of_another_distribution(self):
        apk = {"lib/apk/db/installed": "P:libssl3\nV:3.1.0-r0\no:openssl\n"}
        for release, own in ((DEBIAN, {"var/lib/dpkg/status": dpkg(("safe", "1", None))}), (DEBIAN, {})):
            result = self.scan({"etc/os-release": release, **own, **apk})
            self.assertIn("1 packages were not checked, because they are in lib/apk/db/installed, a database that Debian", result["errors"][0])
            self.assertEqual([(c["name"], c["purl"]) for c in result["components"]][:1], [("libssl3", "pkg:apk/unknown/libssl3@3.1.0-r0")])
        self.assertIn("var/lib/dpkg/status, a database that Alpine", self.scan({"etc/os-release": ALPINE, "var/lib/dpkg/status": dpkg(OPENSSL)})["errors"][0])

    def test_a_damaged_entry_of_a_database(self):
        for release, path, text in [
            (DEBIAN, "var/lib/dpkg/status", dpkg(("safe", "1", None)).rstrip() + "\n" + dpkg(OPENSSL)),
            (DEBIAN, "var/lib/dpkg/status", dpkg(("safe", "1", None), status="deinstall ok config-files").rstrip() + "\n" + dpkg(OPENSSL)),
            (DEBIAN, "var/lib/dpkg/status", "Maintainer: x\nInstalled-Size: 1\n"),
            (ALPINE, "lib/apk/db/installed", "P:musl\nV:1-r0\nP:openssl\nV:3.1.0-r0\n"),
        ]:
            self.assertIn("1 entries in the package database", self.scan({"etc/os-release": release, path: text})["errors"][0], text)

    def test_links_in_place_of_folders(self):
        musl, both = "P:musl\nV:1-r0\n", "P:musl\nV:1-r0\n\nP:openssl\nV:3.1.0-r0\n"
        base = {"etc/os-release": ALPINE, "lib": ("2", "usr/lib"), "usr/lib/apk/db/installed": musl}
        self.assertEqual(self.names(base, {"lib/apk/db/installed": both}), ["musl 1-r0", "openssl 3.1.0-r0"])
        self.assertEqual(self.names(base, {"lib/apk/db/.wh.installed": ""}, {"usr/lib/apk/db/installed": both}), ["musl 1-r0", "openssl 3.1.0-r0"])
        self.assertIn("no database of dpkg or apk", self.scan(base, {"lib/apk/db/.wh.installed": ""})["errors"][0])
        # The link is made in the same layer, or replaced by a folder.
        self.assertEqual(self.names({"etc/os-release": ALPINE, "lib": ("2", "/usr/lib"), "lib/apk/db/installed": both}), ["musl 1-r0", "openssl 3.1.0-r0"])
        self.assertEqual(self.names(base, {"lib": None, "lib/apk/db/installed": both, "usr/lib/apk/.wh.db": ""}), ["musl 1-r0", "openssl 3.1.0-r0"])
        debian = {"etc/os-release": DEBIAN, "var/lib/dpkg": ("2", "/a"), "a": ("2", "/b")}
        self.assertEqual(self.names({**debian, "b/status": dpkg(OPENSSL)}), ["libssl3 3.0.9-1"])
        self.assertEqual(self.names({**debian, "b/status": dpkg(("safe", "1", None)), "b/status.d/openssl": dpkg(OPENSSL), "b/status.d/openssl.md5sums": "x"}), ["safe 1", "libssl3 3.0.9-1"])
        self.assertIn("a link that leads nowhere", self.scan(base, {"loop": ("2", "loop"), "loop/x": ""})["errors"][0])
        # The folder of a package, such as in a workspace of npm.
        self.assertEqual(self.names({"node_modules/a": ("2", "../packages/a"), "packages/a/package.json": '{"name": "a", "version": "1.0.0"}', "node_modules/b": ("2", "../nothing")}), ["a 1.0.0"])
        package = '{"name": "a", "version": "1.0.0"}'
        for files in (
            {"app/node_modules": ("2", "/deps"), "deps/a/package.json": package, "deps/a/lib/package.json": "{}"},
            {"node_modules": ("2", "/deps"), "deps/@s/a/package.json": package},
            {"node_modules/@s": ("2", "../packages"), "packages/a/package.json": package},
            {"node_modules": ("2", "/"), "a/package.json": package},
            {"node_modules": ("2", "/deps"), "deps": ("2", "real"), "real/a": ("2", "../b"), "b/package.json": package},
        ):
            self.assertEqual(self.names(files), ["a 1.0.0"], files)
            self.assertEqual(len(self.scan(files)["skipped"]), 1)
        for target in ("/mnt/cache/deps", "node_modules"):
            result = self.scan({**base, "app/node_modules": ("2", target)})
            self.assertEqual(result["errors"], [])
            self.assertIn("lead to no packages: app/node_modules", result["skipped"][0]["reason"])

    def test_links_in_place_of_files(self):
        meta, package = "Name: a\nVersion: 1.0.0\n", '{"name": "a", "version": "1.0.0"}'
        for release, path, text, expected in [
            (DEBIAN, "var/lib/dpkg/status.d/openssl", dpkg(OPENSSL), "libssl3 3.0.9-1"),
            (DEBIAN, "var/lib/dpkg/status", dpkg(OPENSSL), "libssl3 3.0.9-1"),
            (ALPINE, "lib/apk/db/installed", "P:a\nV:1.0.0\n", "a 1.0.0"),
            (None, "x/a.dist-info/METADATA", meta, "a 1.0.0"),
            (None, "node_modules/a/package.json", package, "a 1.0.0"),
        ]:
            # Beside another package, so that nothing else says that one is missing.
            base = {"node_modules/z/package.json": package.replace('"a"', '"z"'), **({"etc/os-release": ("2", "../opt/release"), "opt/release": release, "var/lib/dpkg/status.d/safe" if release == DEBIAN else "x": dpkg(("safe", "1", None))} if release else {})}
            for target in ("/opt/file", "../" * 9 + "opt/link"):
                files = {**base, path: ("2", target), "opt/link": ("2", "file"), "opt/file": text}
                self.assertIn(expected, self.names(files), path)
                del files["opt/file"]
                self.assertIn("links that lead nowhere", " ".join(self.scan(files)["errors"]), path)

    def test_small_files_that_would_take_long(self):
        long_path = "a/" * 150 + "node_modules/x/package.json"
        members = {f"f{i}": "" for i in range(50)}
        for layer, reason in [
            ({"etc/os-release": "ID=debian\nVERSION_ID=12\nA=" + " " * 60_000 + "x\n"}, "no database"),
            ({"etc/os-release": "ID=debian\nA=" + " " * 100_000 + "x\n"}, "over 64 KB"),
            ({f"{i}/{long_path}": "{}" for i in range(500)}, "no packages|None"),
        ]:
            start = time.monotonic()
            try:
                found = " ".join(self.scan(layer, members)["errors"]) or "None"
            except ValueError as err:
                found = str(err)
            self.assertRegex(found, reason)
            self.assertLess(time.monotonic() - start, 5)
        # The time counts also when nothing is read.
        files = image._Files.__new__(image._Files)
        files.end, files.tree, files.steps = 0, {}, 0
        for step in (lambda: files.real("a"), lambda: list(files.lines(b"a"))):
            with self.assertRaisesRegex(image.Incomplete, "the limit is"):
                step()

    def test_a_layer_of_zero_bytes_or_that_is_there_again(self):
        layer = {"etc/os-release": DEBIAN, "var/lib/dpkg/status": dpkg(OPENSSL)}
        for empty in (b"", gzip.compress(b"")):
            self.assertEqual(self.names(empty, layer, empty), ["libssl3 3.0.9-1"])
        files = docker(layer, {"a": "b"})
        self.assertIn("does not have the digest", self.scan(files={**files, "app1-1/layer.tar": b""})["errors"][0])
        big = {"zeros": b"\0" * 1_000_000}
        with mock.patch.object(image, "MAX_REPEATED_BYTES", 1_500_000):
            self.assertEqual(self.names(layer, big, big, big), ["libssl3 3.0.9-1"])
            self.assertIn("there several times", self.scan(layer, big, big, big, big)["errors"][0])

    def test_small_files_that_would_take_much_memory(self):
        for release, path, text, limit in [
            (ALPINE, "lib/apk/db/installed", "P:a\nV:1" + ".1" * 1_000_000 + "!\n", 40),
            (DEBIAN, "var/lib/dpkg/status", "Package: a\nVersion: 1\nStatus:" + " a" * 1_000_000 + "\n", 40),
            (DEBIAN, "var/lib/dpkg/info/a.list", "ab\n" * 1_000_000, 40),
        ]:
            tracemalloc.start()
            try:
                self.scan({"etc/os-release": release, path: text})
                # Without what the scan is made from, which is up to four times the text.
                peak = tracemalloc.get_traced_memory()[1] - 4 * len(text)
            finally:
                tracemalloc.stop()
            self.assertLess(peak / 1_000_000, limit, path)
        with mock.patch.object(image, "MAX_LINES", 5), self.assertRaisesRegex(ValueError, "more than 5 lines"):
            self.scan({"etc/os-release": DEBIAN, "var/lib/dpkg/status": dpkg(OPENSSL)})
        with mock.patch.object(image, "MAX_STEPS", 50), self.assertRaisesRegex(ValueError, "too many links"):
            self.scan({"l": ("2", "a/b/c"), **{f"l/{i}": "" for i in range(50)}})

    def test_a_later_layer_replaces_a_file_of_the_distribution(self):
        path = "usr/lib/node_modules/npm/package.json"
        old, new = ('{"name": "npm", "version": "%s"}' % version for version in ("10.0.0", "6.0.0"))
        apk = {"etc/os-release": ALPINE, "lib/apk/db/installed": f"P:npm\nV:10-r0\nF:{path.rpartition('/')[0]}\nR:package.json\n", path: old}
        deb = {"etc/os-release": DEBIAN, "var/lib/dpkg/status": dpkg(("npm", "10", None)), "var/lib/dpkg/info/npm.list": f"/{path}\n", path: old}
        for base, own in ((apk, "npm 10-r0"), (deb, "npm 10")):
            self.assertEqual(self.names(base, {path: new}), [own, "npm 6.0.0"])
            # Such as after a chown.
            self.assertEqual(self.names(base, {path: old}), [own])


class CheckTest(ImageTest):
    def debian(self, id, name="openssl", fixed="3.0.11-1~deb12u2", release="Debian:12", urgency="not yet assigned", **over):
        events = [{"introduced": "0"}, *([{"fixed": fixed}] if fixed else [])]
        found = record(id, name, release, events, "ECOSYSTEM", database_specific=None, **{"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}], **over})
        found["affected"][0]["ecosystem_specific"] = {"urgency": urgency}
        return found

    def check(self, *layers, ecosystem="Debian", records=(), **options):
        self.fill(*records, ecosystem=ecosystem)
        return self.scan(*layers, transport=Local(), **options)

    def test_debian_is_judged_by_the_source_package(self):
        records = [
            self.debian("DEBIAN-CVE-2023-5363", upstream=["CVE-2023-5363"]),
            self.debian("DEBIAN-CVE-2023-0001", fixed=None, urgency="unimportant", upstream=["CVE-2023-0001"]),
            self.debian("DEBIAN-CVE-2023-0002", fixed=None, severity=[]),
            self.debian("DEBIAN-CVE-2023-0003", fixed="3.0.9-1"),
            self.debian("DEBIAN-CVE-2023-0004", release="Debian:13"),
            self.debian("DEBIAN-CVE-2023-0005", fixed=None, severity=[{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}]),
            # The first repeats a CVE that has its own record.
            self.debian("DSA-1-1", severity=[], upstream=["CVE-2023-5363", "DEBIAN-CVE-2023-5363"]),
            self.debian("DSA-2-1", severity=[], upstream=["CVE-2023-5363", "CVE-2021-25900"]),
        ]
        result = self.check({"etc/os-release": DEBIAN, "var/lib/dpkg/status": dpkg(OPENSSL, ("openssl", "3.0.9-1", None), ("other", "1", None))}, records=records)
        self.assertEqual((result["errors"], result["skipped"]), ([], []))
        self.assertEqual(result["facts"], {"packages": 3, "checkedPackages": 3, "uncheckedPackages": 0, "vulnerablePackages": 2})
        found = {f["advisory"]: f for f in result["findings"]}
        self.assertEqual({name: (f["distributionStatus"], f["severity"], f["fixedVersions"]) for name, f in found.items()}, {
            "CVE-2023-5363": ("fixed", "critical", ["3.0.11-1~deb12u2"]),
            "CVE-2023-0001": ("unimportant", "minor", []),
            "CVE-2023-0002": ("unfixed", "minor", []),
            "CVE-2023-0005": ("unfixed", "major", []),
            "DSA-2-1": ("fixed", "critical", ["3.0.11-1~deb12u2"]),
        })  # fmt: skip
        first = found["CVE-2023-5363"]
        self.assertEqual({name: first[name] for name in ("kind", "package", "version", "ecosystem", "aliases", "binaryPackages", "file", "line", "securitySeverity")}, {
            "kind": "sca", "package": "openssl", "version": "3.0.9-1", "ecosystem": "Debian:12", "aliases": ["DEBIAN-CVE-2023-5363"], "binaryPackages": ["libssl3", "openssl"], "file": "var/lib/dpkg/status", "line": 1, "securitySeverity": "critical",
        })  # fmt: skip
        self.assertIn("names no fixed version", found["CVE-2023-0002"]["body"])
        self.assertIn("CVSS 4", found["CVE-2023-0005"]["body"])
        self.assertIn("unimportant", found["CVE-2023-0001"]["body"])
        # By the CVE ids of the announcement, as it has none itself.
        self.assertEqual((found["DSA-2-1"]["upstream"], found["DSA-2-1"]["exploit"]["epss"]), (["CVE-2023-5363", "CVE-2021-25900"], 0.5))
        self.assertEqual(len({f["key"] for f in result["findings"]}), 5)

    def test_what_nobody_looked_at_is_an_error(self):
        installed = {"var/lib/dpkg/status": dpkg(OPENSSL)}
        records = [self.debian("DEBIAN-CVE-2023-5363")]
        for files, reason in [
            ({"etc/os-release": "ID=kali\nVERSION_ID=2024.1\n", **installed}, "1 packages of kali were not checked"),
            ({"etc/os-release": "ID=debian\nPRETTY_NAME='Debian trixie/sid'\n", **installed}, "1 packages of Debian trixie/sid were not checked"),
            ({"etc/os-release": DEBIAN.replace("12", "77"), **installed}, "no advisories for Debian:77"),
            (installed, "an unknown distribution were not checked"),
            ({"etc/os-release": 'ID="rocky"\nVERSION_ID="9.3"\n', "var/lib/rpm/rpmdb.sqlite": b"x"}, "RPM packages of this image are neither listed nor checked"),
            ({"etc/os-release": "ID=arch\n"}, "The packages of arch are neither listed nor checked"),
            ({"bin/app": b"x"}, "nothing was checked"),
            ({"etc/os-release": ALPINE, "lib/apk/db/installed": "P:musl\nV:1.2.4-r2\n"}, "no data for Alpine, so 1 package version(s) were not checked. Run: openaunt advisories update --ecosystem Alpine"),
        ]:
            result = self.check(files, records=records)
            self.assertIn(reason, " ".join(result["errors"]))
            self.assertEqual((result["findings"], result["facts"]["checkedPackages"]), ([], 0), reason)
        # An older release has only announcements, so what has no fix is not known. The rating is in the records of other releases.
        records = [self.debian("DSA-1-1", release="Debian:11", severity=[], upstream=["CVE-2023-0001", "CVE-2023-0002"]), self.debian("DEBIAN-CVE-2023-0001"), self.debian("DEBIAN-CVE-2023-0002", severity=[])]
        result = self.check({"etc/os-release": DEBIAN.replace("12", "11"), **installed}, records=records)
        self.assertEqual((result["errors"], [(f["advisory"], f["severity"]) for f in result["findings"]]), ([], [("DSA-1-1", "critical")]))
        self.assertIn("only about problems that have a fix", result["skipped"][0]["reason"])
        # The headers of a kernel that a container does not run.
        result = self.check({"etc/os-release": DEBIAN, "var/lib/dpkg/status": dpkg(("linux-libc-dev", "6.1-1", "linux"))}, records=[*records, self.debian("DEBIAN-CVE-2023-0003", name="linux")])
        self.assertEqual((result["findings"], result["facts"]["uncheckedPackages"]), ([], 1))
        self.assertIn("linux-libc-dev was not checked", result["skipped"][0]["reason"])

    def test_ubuntu_also_has_fixes_for_subscribers_only(self):
        def part(release, fixed):
            return record("x", "openssl", release, [{"introduced": "0"}, {"fixed": fixed}], "ECOSYSTEM")["affected"]

        priority = [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, {"type": "Ubuntu", "score": "low"}]
        records = [
            record("UBUNTU-CVE-2023-0001", affected=part("Ubuntu:Pro:18.04:LTS", "1.1.1-1ubuntu2.1~18.04.23+esm3"), severity=priority),
            # This version has the fix of the release itself.
            record("UBUNTU-CVE-2023-0002", affected=part("Ubuntu:18.04:LTS", "1.1.1-1ubuntu2") + part("Ubuntu:Pro:18.04:LTS", "1.1.1-1ubuntu2.1~18.04.23+esm3"), severity=priority),
        ]
        result = self.check({"etc/os-release": UBUNTU, "var/lib/dpkg/status": dpkg(("libssl1.1", "1.1.1-1ubuntu2.1~18.04.23", "openssl"))}, ecosystem="Ubuntu", records=records)
        self.assertEqual([(f["advisory"], f["ecosystem"], f["severity"], f["distributionStatus"], f["fixedVersions"]) for f in result["findings"]], [("CVE-2023-0001", "Ubuntu:18.04:LTS", "minor", "fixed-in-ubuntu-pro", ["1.1.1-1ubuntu2.1~18.04.23+esm3"])])
        self.assertEqual(result["errors"], [])

    def test_a_lookup_sends_only_what_is_public(self):
        layer = {"etc/os-release": DEBIAN, "var/lib/dpkg/status": dpkg(OPENSSL), "node_modules/@corp/secret/package.json": '{"name": "@corp/secret", "version": "1.0.0"}'}
        asked = []

        def fetch(url, body=None):
            if url != QUERY_URL:
                return json.dumps(self.debian(url.removeprefix(ADVISORY_URL))).encode()
            queries = json.loads(body)["queries"]
            asked.extend((q["package"]["ecosystem"], q["package"]["name"], q["version"]) for q in queries)
            return json.dumps({"results": [{"vulns": [{"id": "DEBIAN-CVE-2023-5363"}]} if q["package"]["name"] == "openssl" else {} for q in queries]}).encode()

        # One request that fails by chance is sent again.
        chance = [ConnectionResetError("reset")]

        def shaky(url, body=None):
            if url != QUERY_URL and chance:
                raise chance.pop()
            return fetch(url, body)

        result = self.scan(layer, transport=shaky)
        self.assertEqual(asked, [("Debian:12", "openssl", "0"), ("Debian:12", "curl", "0"), ("Debian:12", "openssl", "3.0.9-1")])
        self.assertEqual(([f["advisory"] for f in result["findings"]], result["errors"], result["facts"]["uncheckedPackages"]), (["CVE-2023-5363"], [], 1))
        self.assertIn("can be private", result["skipped"][0]["reason"])
        self.assertEqual(self.scan(layer, transport=fetch, lookup_unverified=True)["facts"]["uncheckedPackages"], 0)
        self.assertIn(("npm", "@corp/secret", "1.0.0"), asked)

        def fail(url, body=None):
            raise OSError("no network")

        with mock.patch.object(image, "MAX_ONLINE", 3):
            # The CVEs of an announcement count too.
            asked_for = []

            def announced(url, body=None):
                if url == QUERY_URL:
                    return fetch(url, body).replace(b"DEBIAN-CVE-2023-5363", b"DSA-1-1")
                asked_for.append(url.removeprefix(ADVISORY_URL))
                return json.dumps(self.debian(asked_for[-1], severity=[], upstream=[f"CVE-2023-{i:04}" for i in range(20)])).encode()

            result = self.scan(layer, transport=announced)
            self.assertEqual(len(asked_for), 3)
            self.assertIn("18 advisories were not read", result["errors"][0])

        result = self.scan(layer, transport=fail)
        self.assertEqual((result["facts"]["checkedPackages"], len(result["errors"])), (0, 1))


if __name__ == "__main__":
    unittest.main()
