"""Use an isolated subprocess for the pipe protocol. The fixture has no cryptography."""

import hashlib
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from toinex_cd import backup

SCOPE = dict(project="sample-app", environment="prod", snapshot_id="ab" * 16)
FIXTURE = """
import os
import sys
assert not {"CONTROLLER_TOKEN", "GITHUB_TOKEN", "AGE_PASSPHRASE", "PYTHONPATH"}.intersection(os.environ)
args = sys.argv[1:]
assert args[:1] == ['-R'] or args[:2] == ['-d', '-i']
data = sys.stdin.buffer.read()
if args[0] == '-R':
    result = b'fixture:' + data[::-1]
else:
    assert data.startswith(b'fixture:')
    result = data[8:][::-1]
sys.stdout.buffer.write(result)
"""


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def command(args):
    # The Windows venv launcher spawns another Python that inherits the pipes
    # and ciphertext handle. Run the fixture directly, like the native age CLI.
    executable = sys._base_executable if os.name == "nt" else sys.executable
    return [executable, "-I", "-B", "-c", FIXTURE, *args]


class BackupTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "snapshot"
        self.source.mkdir()
        self.file = self.source / "data.db"
        self.file.write_bytes(b"payload")
        self.archive = self.root / "archive.age"
        self.destination = self.root / "restored"
        self.recipient = self.root / "recipient"
        self.identity = self.root / "identity"
        self.recipient.write_bytes(b"age1" + b"0" * 58)
        self.identity.write_bytes(b"# fixture\nAGE-SECRET-KEY-1" + b"0" * 58)
        self.enterContext(patch.object(backup, "_command", command))

    def seal(self, **changes):
        return backup.seal(self.source, self.archive, self.recipient, **(SCOPE | changes))

    def restore(self, **changes):
        options = SCOPE | {"digest": digest(self.archive.read_bytes())} | changes
        backup.restore(self.archive, self.destination, self.identity, **options)

    def reject(self, **changes):
        before = set(self.root.iterdir())
        with self.assertRaises(ValueError):
            self.restore(**changes)
        self.assertEqual(set(self.root.iterdir()), before)
        self.assertFalse(self.destination.exists())

    def test_round_trip(self):
        nested = self.source / "данные"
        nested.mkdir()
        (nested / ".empty").touch()
        (nested / "empty-dir").mkdir()
        self.file.write_bytes(os.urandom(backup.CHUNK * 2 + 1))
        result = self.seal()
        self.assertEqual(result, digest(self.archive.read_bytes()))
        self.restore(digest=result)
        self.assertEqual((self.destination / self.file.name).read_bytes(), self.file.read_bytes())
        self.assertTrue((self.destination / nested.name / "empty-dir").is_dir())
        self.assertEqual((self.destination / nested.name / ".empty").read_bytes(), b"")
        self.assertTrue((self.destination / backup.MARKER).is_file())
        if os.name == "posix":
            self.assertEqual(self.destination.stat().st_mode & 0o777, 0o700)
            self.assertEqual((self.destination / self.file.name).stat().st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError):
            self.restore()
        with self.assertRaises(ValueError):
            self.seal()
        self.assertEqual(digest(self.archive.read_bytes()), result)

    def test_scope_and_ciphertext(self):
        result = self.seal()
        for field, value in (("project", "another"), ("environment", "stage"),
                             ("snapshot_id", "bc" * 16), ("snapshot_id", "AB" * 16)):
            with self.subTest(field=field, value=value):
                self.reject(**{field: value})
        self.archive.write_bytes(self.archive.read_bytes() + b"x")
        with patch.object(backup, "_command", side_effect=AssertionError):
            self.reject(digest=result)
            self.reject(digest="invalid")

    @unittest.skipUnless(os.name == "posix", "POSIX permissions required")
    def test_private_modes_with_permissive_umask(self):
        nested = self.source / "nested"
        nested.mkdir()
        (nested / "empty").touch()
        for mask in (0o000, 0o022):
            with self.subTest(mask=oct(mask)):
                self.archive = self.root / f"archive-{mask}"
                self.destination = self.root / f"restored-{mask}"
                previous = os.umask(mask)
                try:
                    result = self.seal()
                    self.restore(digest=result)
                finally:
                    os.umask(previous)
                for path in (self.archive, self.destination, *self.destination.rglob("*")):
                    expected = 0o700 if path.is_dir() else 0o600
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), expected, path.name)

    def test_age_environment_is_isolated(self):
        tokens = {"CONTROLLER_TOKEN": "synthetic", "GITHUB_TOKEN": "synthetic",
                  "AGE_PASSPHRASE": "synthetic", "PYTHONPATH": "synthetic"}
        with patch.dict(os.environ, tokens):
            result = self.seal()
            self.restore(digest=result)

    def test_inventory_stops_at_entry_limit(self):
        def entries():
            yield Mock(path=str(self.file))
            raise AssertionError("inventory read beyond entry limit")

        scan = MagicMock()
        scan.__enter__.return_value = entries()
        with patch.object(backup, "MAX_ENTRIES", 0), patch.object(
                os, "scandir", return_value=scan) as scandir:
            with self.assertRaisesRegex(ValueError, "backup limits"):
                self.seal()
            scandir.assert_called_once_with(self.source)
            scan.__exit__.assert_called_once()

    def test_errors_hide_sensitive_input(self):
        self.archive.write_bytes(b"fixture:" + b"private-content\xff\n"[::-1])
        with self.assertRaises(ValueError) as error:
            self.restore()
        self.assertNotIn("private-content", str(error.exception))
        self.assertFalse(self.destination.exists())
        target = self.root / "new.age"
        with patch.object(backup, "_command", side_effect=OSError("private-path")) as launch:
            with self.assertRaises(ValueError) as error:
                backup.seal(self.source, target, self.recipient, **SCOPE)
            launch.assert_called_once_with(["-R", str(self.recipient)])
            self.assertNotIn("private-path", str(error.exception))
            self.assertEqual(set(self.root.iterdir()),
                             {self.archive, self.source, self.identity, self.recipient})

    def test_encrypted_copy_is_verified_before_use(self):
        self.seal()

        def replace_archive(args):
            self.archive.write_bytes(b"changed")
            return command(args)

        with patch.object(backup, "_command", replace_archive):
            self.restore()
        self.assertEqual((self.destination / self.file.name).read_bytes(), b"payload")

    def test_corrupt_inventory_and_payload(self):
        header = backup._encode(backup._header(**SCOPE))
        record = ["data", 1, digest(b"x")[7:]]
        cases = [
            b"", b"null\n", b"{}\n", b'["x",1,1]\n', b'["x",true,null]\n',
            b'["x",null,null]\n[ "y",null,null]\nnull\n',
            b'["x",null,null]\n["x",null,null]\nnull\n',
            b'["x",0,"bad"]\n', b'["x",null,null]\n' * 2,
            b'["x",null,null]\n["X/y",null,null]\n',
            b'["x",null,null]\n["x/Y",null,null]\n["x/y",null,null]\n',
            backup._encode(record) + b'["data/y",null,null]\n',
            b" " * (backup.MAX_LINE + 1) + b"\n",
            backup._encode(record) + b"null\n" + b"y",
            backup._encode(record) + b"null\n" + b"xx",
            backup._encode(record) + b"null\n",
        ]
        for name in ("", ".", "..", "../out", "/root", "C:/root", "a\\b",
                     "file:stream", "aux.txt", "COM¹", "name.", "a ", "x\x00",
                     "LONGNA~1", ".RESTORE-QUARANTINE", "a" * 256, "a//b"):
            cases.append(backup._encode([name, None, None]) + b"null\n")
        for index, body in enumerate(cases):
            with self.subTest(index=index):
                self.archive.write_bytes(b"fixture:" + (header + body)[::-1])
                self.reject()
                self.assertFalse((self.root / "out").exists())

    def test_limits_apply_to_both_directions(self):
        self.seal()
        for limit, value in (("MAX_BYTES", 6), ("MAX_ENTRIES", 0), ("MAX_INVENTORY", 1),
                             ("MAX_CIPHERTEXT", 1)):
            with self.subTest(limit=limit), patch.object(backup, limit, value):
                self.reject()
                target = self.root / "second"
                with self.assertRaises(ValueError):
                    backup.seal(self.source, target, self.recipient, **SCOPE)
                self.assertFalse(target.exists())

    def test_reject_invalid_keys_and_locations(self):
        self.seal()
        self.identity.write_bytes(b"invalid")
        self.reject()
        self.recipient.write_bytes(self.recipient.read_bytes() * 2)
        with self.assertRaises(ValueError):
            backup.seal(self.source, self.root / "other", self.recipient, **SCOPE)
        self.recipient.write_bytes(b"age1" + b"0" * 58)
        with self.assertRaises(ValueError):
            backup.seal(self.source, self.source / "output", self.recipient, **SCOPE)
        with self.assertRaises(ValueError):
            self.seal(snapshot_id="short")
        self.file.unlink()
        with self.assertRaises(ValueError):
            backup.seal(self.source, self.root / "other", self.recipient, **SCOPE)

    def test_file_attributes(self):
        for attributes, links in ((0, 2), (stat.FILE_ATTRIBUTE_REPARSE_POINT, 1)):
            info = Mock(st_mode=stat.S_IFREG, st_nlink=links, st_file_attributes=attributes)
            with patch.object(Path, "lstat", return_value=info), self.assertRaises(ValueError):
                backup._kind(self.file)

    def test_hard_links(self):
        link = self.source / "link"
        try:
            os.link(self.file, link)
        except PermissionError:
            self.skipTest("hard links unavailable")
        with self.assertRaises(ValueError):
            self.seal()

    def test_symlinks(self):
        link = self.source / "link"
        try:
            link.symlink_to(self.file)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(ValueError):
            self.seal()
        link.unlink()
        self.seal()
        self.destination.symlink_to(self.root / "missing", target_is_directory=True)
        self.reject()
        self.assertTrue(self.destination.is_symlink())

    def test_snapshot_change_during_pack(self):
        original = backup._pack

        def change(*args):
            self.file.write_bytes(b"changed")
            original(*args)

        with patch.object(backup, "_pack", change), self.assertRaises(ValueError):
            self.seal()
        self.assertFalse(self.archive.exists())

    def test_failed_process_after_output_and_timeout(self):
        # Exceed pipe capacity so a stalled reader can block the writer.
        self.file.write_bytes(b"x" * (2 * backup.CHUNK))
        self.seal()
        for code in (FIXTURE + "\nraise SystemExit(1)", "import time; time.sleep(30)"):
            with self.subTest(code=code), patch.object(backup, "AGE_TIMEOUT", 1):
                with patch.object(backup, "_command", lambda args: command(args)[:4] + [code, *args]):
                    started = time.monotonic()
                    self.reject()
                    self.assertLess(time.monotonic() - started, 5)
                    before = set(self.root.iterdir())
                    started = time.monotonic()
                    with self.assertRaises(ValueError):
                        backup.seal(self.source, self.root / "other", self.recipient, **SCOPE)
                    self.assertLess(time.monotonic() - started, 5)
                    self.assertEqual(set(self.root.iterdir()), before)

    def test_concurrent_target_creation(self):
        publish = backup._publish

        def race(source, target):
            if source.is_dir():
                target.mkdir()
            else:
                target.write_bytes(b"existing")
            publish(source, target)

        with patch.object(backup, "_publish", race):
            with self.assertRaises(ValueError):
                self.seal()
            self.assertEqual(self.archive.read_bytes(), b"existing")
            self.archive.unlink()
        self.seal()
        with patch.object(backup, "_publish", race), self.assertRaises(ValueError):
            self.restore()
        self.assertEqual(list(self.destination.iterdir()), [])
