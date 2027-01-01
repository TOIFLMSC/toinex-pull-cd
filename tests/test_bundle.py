import hashlib
import json
import os
import stat
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

from toinex_cd import bundle


class BundleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.source = root / "source"
        self.source.mkdir()
        self.target = root / "release"
        self.archive = root / "artifact.zip"
        self.metadata = {
            "schema": 1, "project": "sample-app", "repository_id": 123,
            "sha": "a" * 40, "run_id": 456, "run_attempt": 2,
            "os": "linux", "controller": "1.0.0", "dependencies": "sha256:" + "b" * 64,
        }
        self.payload = {"app/main.py": b"print(123)\n", "empty.txt": b""}
        (self.source / "app").mkdir()
        for name, content in self.payload.items():
            (self.source / name).write_bytes(content)

    def build(self):
        bundle.build(self.source, self.metadata)
        return json.loads((self.source / "manifest.json").read_bytes())

    def pack(self, manifest, entries=None):
        with zipfile.ZipFile(self.archive, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, content in self.payload.items():
                archive.writestr(name, content)
            if manifest is not None:
                raw = json.dumps(manifest) if isinstance(manifest, dict) else manifest
                archive.writestr("manifest.json", raw)
            for name, content in entries or ():
                archive.writestr(name, content)
        return "sha256:" + hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def reject(self, digest, expected=None, *, reason=""):
        with self.assertRaisesRegex(ValueError, f"^{reason}$" if reason else ""):
            bundle.verify_extract(self.archive, self.target, digest,
                                  self.metadata if expected is None else expected)
        self.assertFalse(self.target.exists())

    def test_round_trip(self):
        for system in ("linux", "windows"):
            with self.subTest(system=system):
                self.metadata["os"] = system
                self.target = self.target.parent / system
                (self.source / "manifest.json").unlink(missing_ok=True)
                manifest = self.build()
                self.assertEqual(manifest["files"], {
                    name: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                    for name, data in self.payload.items()
                })
                digest = self.pack((self.source / "manifest.json").read_bytes(), [("app/", b"")])
                self.assertEqual(bundle.verify_extract(
                    self.archive, self.target, digest, self.metadata), manifest)
                for name in [*self.payload, "manifest.json"]:
                    self.assertEqual((self.target / name).read_bytes(),
                                     (self.source / name).read_bytes())
                    if os.name == "posix":
                        self.assertEqual(stat.S_IMODE((self.target / name).stat().st_mode), 0o600)
                with self.assertRaises(ValueError):
                    bundle.verify_extract(self.archive, self.target, digest, self.metadata)
                self.assertEqual((self.target / "app/main.py").read_bytes(), self.payload["app/main.py"])

    def test_metadata_strictness(self):
        invalid = {
            "schema": True, "project": "../app", "repository_id": 0, "sha": "A" * 40,
            "run_id": 1.0, "run_attempt": False, "os": "macos", "controller": "1.0",
            "dependencies": "a" * 64, "extra": 1, "files": {},
        }
        for key, value in invalid.items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                bundle.build(self.source, {**self.metadata, key: value})
        manifest = self.build()
        digest = self.pack(manifest)
        for key in self.metadata:
            with self.subTest(key=key):
                missing = self.metadata.copy()
                missing.pop(key)
                self.reject(digest, missing)
                self.reject(self.pack({**manifest, key: invalid[key]}))
        for key, value in {"project": "other", "os": "windows", "run_attempt": 3,
                           "repository_id": 124, "run_id": 457, "sha": "c" * 40,
                           "dependencies": "sha256:" + "d" * 64}.items():
            self.reject(digest, {**self.metadata, key: value})
        self.reject(self.pack({**manifest, "extra": 1}))

    def test_integrity_and_inventory(self):
        manifest = self.build()
        digest = self.pack(manifest)
        for wrong in (digest[7:], "sha256:" + "0" * 64, digest.upper()):
            self.reject(wrong)
        self.reject(self.pack(None))
        self.reject(self.pack(manifest, [("extra", b"")]))
        self.reject(self.pack({**manifest, "files": {}}))
        self.reject(self.pack({**manifest, "files": {**manifest["files"], "missing": {}}}))
        self.payload["app/main.py"] = b"print(321)\n"
        self.reject(self.pack(manifest))
        self.payload["app/main.py"] = b"short"
        self.reject(self.pack(manifest))

    def test_invalid_json_and_file_records(self):
        manifest = self.build()
        for raw in (b"\xff", b"{", "[]", '{"schema":1,' + json.dumps(manifest)[1:],
                    json.dumps(manifest).replace('"empty.txt":', '"empty.txt": {}, "empty.txt":')):
            self.reject(self.pack(raw))
        record = manifest["files"]["empty.txt"]
        for bad in ({**record, "size": False}, {**record, "sha256": "a"},
                    {**record, "mode": 511}, None):
            manifest["files"]["empty.txt"] = bad
            self.reject(self.pack(manifest))

    def test_private_paths(self):
        for name in (".env", ".git/config", "logs/app.txt", "db.sqlite3-wal", "a.SESSION",
                     "user_config.json", "id_rsa", "client.PEM", "snapshots/a", "media/a",
                     "weights.pt", "photo.jpg", "archive.tar.gz", "private-catalog/catalog.json"):
            with self.subTest(name=name):
                path = self.source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
                with self.assertRaises(ValueError):
                    bundle.build(self.source, self.metadata)
                path.unlink()
                if path.parent != self.source:
                    path.parent.rmdir()
        manifest = self.build()
        self.payload["data/user.json"] = b""
        manifest["files"]["data/user.json"] = manifest["files"]["empty.txt"]
        self.reject(self.pack(manifest), reason="private or runtime release path")

    def test_unsafe_zip_paths(self):
        manifest = self.build()
        cases = {
            "unsafe release path": ("../escape", "/absolute", "a/../b", "a//b", "C:/foo",
                                    "name:stream", "name.", "name "),
            "reserved Windows path": ("aux.txt", "COM1.py", "LPT9"),
            "release path collision": ("APP/x", "app", "app/main.py/child", "Manifest.json"),
            "duplicate or oversized release path": ("a" * 241,),
        }
        for reason, names in cases.items():
            for name in names:
                with self.subTest(name=name):
                    self.reject(self.pack(manifest, [(name, b"")]), reason=reason)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            self.reject(self.pack(manifest, [("app/main.py", b"")]),
                        reason="duplicate or oversized release path")
        self.assertFalse((self.target.parent / "escape").exists())

    def test_zip_raw_names(self):
        manifest = self.build()
        for separator in (b"\x00", b"\\"):
            with self.subTest(separator=separator):
                self.pack(manifest, [("sampleXbad", b"")])
                raw = self.archive.read_bytes()
                self.assertEqual(raw.count(b"sampleXbad"), 2)
                raw = raw.replace(b"sampleXbad", b"sample" + separator + b"bad")
                self.archive.write_bytes(raw)
                reason = ("unsupported ZIP entry" if separator == b"\x00" or os.name == "nt"
                          else "unsafe release path")
                self.reject("sha256:" + hashlib.sha256(raw).hexdigest(), reason=reason)

    def test_zip_links_and_special_files(self):
        manifest = self.build()
        for mode in (stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR, stat.S_IFDIR):
            entry = zipfile.ZipInfo("link")
            entry.external_attr = (mode | 0o777) << 16
            self.reject(self.pack(manifest, [(entry, b"app")]), reason="unsupported ZIP entry")
        entry = zipfile.ZipInfo("junction")
        entry.external_attr = stat.FILE_ATTRIBUTE_REPARSE_POINT
        self.reject(self.pack(manifest, [(entry, b"")]), reason="unsupported ZIP entry")

    def test_source_reparse_point(self):
        path = self.source / "app"
        attributes = path.lstat()
        with patch.object(Path, "lstat", autospec=True) as lstat:
            lstat.return_value.st_mode = attributes.st_mode
            lstat.return_value.st_file_attributes = stat.FILE_ATTRIBUTE_REPARSE_POINT
            with self.assertRaises(ValueError):
                bundle.build(path, self.metadata)

    def test_source_link(self):
        try:
            (self.source / "link").symlink_to(self.source / "empty.txt")
        except OSError as error:
            self.skipTest(str(error))
        with self.assertRaises(ValueError):
            bundle.build(self.source, self.metadata)

    def test_node_limit_includes_implicit_parents_once(self):
        self.payload["app/sub/item"] = b""
        (self.source / "app/sub").mkdir()
        (self.source / "app/sub/item").touch()
        # Three files, two directories and the manifest, with only four ZIP entries.
        with patch.object(bundle, "MAX_ENTRIES", 6):
            manifest = self.build()
            digest = self.pack(manifest)
            bundle.verify_extract(self.archive, self.target, digest, self.metadata)
            self.target = self.target.parent / "explicit"
            explicit = self.pack(manifest, [("app/", b""), ("app/sub/", b"")])
            bundle.verify_extract(self.archive, self.target, explicit, self.metadata)
        (self.source / "manifest.json").unlink()
        self.target = self.target.parent / "overflow"
        with patch.object(bundle, "MAX_ENTRIES", 5):
            with self.assertRaisesRegex(ValueError, "^too many release entries$"):
                self.build()
            self.assertFalse((self.source / "manifest.json").exists())
            self.reject(self.pack(manifest), reason="too many release entries")

    @unittest.skipUnless(os.name == "posix", "POSIX modes")
    def test_directory_modes_with_restrictive_umask(self):
        self.payload["app/sub/item"] = b""
        (self.source / "app/sub").mkdir()
        (self.source / "app/sub/item").touch()
        digest = self.pack(self.build())
        previous = os.umask(0o777)
        try:
            bundle.verify_extract(self.archive, self.target, digest, self.metadata)
        finally:
            os.umask(previous)
        for name in (".", "app", "app/sub"):
            self.assertEqual(stat.S_IMODE((self.target / name).stat().st_mode), 0o700)

    def test_limits_on_both_sides(self):
        manifest = self.build()
        digest = self.pack(manifest)
        (self.source / "manifest.json").unlink()
        for key, limit in (("MAX_ENTRIES", 2), ("MAX_BYTES", 10), ("MAX_MANIFEST", 10)):
            with self.subTest(key=key), patch.object(bundle, key, limit):
                with self.assertRaises(ValueError):
                    bundle.build(self.source, self.metadata)
                self.assertFalse((self.source / "manifest.json").exists())
                self.reject(digest)

    def test_corrupt_zip_and_partial_failure(self):
        manifest = self.build()
        digest = self.pack(manifest)
        raw = self.archive.read_bytes()
        self.archive.write_bytes(raw[:-10])
        self.reject("sha256:" + hashlib.sha256(raw[:-10]).hexdigest())
        self.archive.write_bytes(raw)
        original = Path.open

        def fail_second_file(path, *args, **kwargs):
            if path == self.target / "empty.txt":
                raise OSError("disk full")
            return original(path, *args, **kwargs)

        with patch.object(Path, "open", fail_second_file), self.assertRaises(OSError):
            bundle.verify_extract(self.archive, self.target, digest, self.metadata)
        self.assertFalse(self.target.exists())
        bundle.verify_extract(self.archive, self.target, digest, self.metadata)

    def test_partial_manifest_write(self):
        target = self.source / "manifest.json"
        original = Path.open

        def fail(data):
            raise OSError("disk full")

        def fail_write(path, *args, **kwargs):
            stream = original(path, *args, **kwargs)
            if path != target:
                return stream
            stream.write(b"{")
            stream.write = fail
            return stream

        with patch.object(Path, "open", fail_write), self.assertRaises(OSError):
            bundle.build(self.source, self.metadata)
        self.assertFalse(target.exists())
        self.build()

    def test_build_preserves_existing_manifest(self):
        self.build()
        before = (self.source / "manifest.json").read_bytes()
        with self.assertRaises(ValueError):
            bundle.build(self.source, self.metadata)
        self.assertEqual((self.source / "manifest.json").read_bytes(), before)
