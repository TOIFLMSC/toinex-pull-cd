"""Regression tests for stale setuptools outputs from another checkout."""

from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from tools.verify_wheel import verify


class WheelTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "toinex_cd").mkdir()
        self.path = self.root / "toinex_pull_cd-1.0.0-py3-none-any.whl"
        self.files = {"toinex_cd/__init__.py": b'__version__ = "1.0.0"\n',
                      "toinex_cd/controller.py": b"pass\n"}
        for name, data in self.files.items():
            (self.root / name).write_bytes(data)
        (self.root / "LICENSE").write_bytes(b"license")
        prefix = "toinex_pull_cd-1.0.0.dist-info/"
        for name in ("METADATA", "WHEEL", "entry_points.txt", "RECORD", "top_level.txt"):
            self.files[prefix + name] = b"metadata"
        self.files[prefix + "licenses/LICENSE"] = b"license"

    def build(self, files):
        with ZipFile(self.path, "w") as archive:
            for name, content in files.items():
                archive.writestr(name, content)

    def test_clean_wheel(self):
        self.build(self.files)
        verify(self.root, self.path)

    def test_stale_missing_changed_and_foreign_files(self):
        for name, data in (("toinex_cd/backup.py", b"pass"),
                           ("toinex_cd/controller.py", None),
                           ("toinex_cd/controller.py", b"old"),
                           ("toinex_pull_cd-1.0.0.dist-info/licenses/LICENSE", b"wrong"),
                           ("toinex_pull_cd-1.0.0.dist-info/licenses/other.py", b"pass"),
                           ("../outside", b"bad")):
            with self.subTest(name=name, data=data):
                files = self.files.copy()
                if data is None:
                    del files[name]
                else:
                    files[name] = data
                self.build(files)
                with self.assertRaises(ValueError):
                    verify(self.root, self.path)

    def test_duplicate_entry(self):
        self.build(self.files)
        with ZipFile(self.path, "a") as archive, self.assertWarns(UserWarning):
            archive.writestr("toinex_cd/controller.py", b"pass\n")
        with self.assertRaises(ValueError):
            verify(self.root, self.path)
