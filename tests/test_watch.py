import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import Mock, patch

from toinex_cd.__main__ import main
from toinex_cd.shadow import Result
from toinex_cd.watch import load_key, schedule


ROOT = Path(__file__).resolve().parents[1]


class WatchTests(unittest.TestCase):
    def test_polling_reuses_provider_and_does_not_catch_up(self):
        client = Mock()
        client.poll.side_effect = [Result(x) for x in
                                   ("busy", "unavailable", "unavailable", "verified", "rejected")]
        seen = []
        delays = []

        def wait(delay):
            delays.append(delay)
            return len(delays) == 5

        schedule(client, 120, seen.append, wait, jitter=lambda: 0.5)
        self.assertEqual(delays, [123, 123, 243, 123, 123])
        self.assertEqual(len(seen), 5)
        self.assertEqual(client.poll.call_count, 5)

    def test_outage_backoff_is_bounded(self):
        client = Mock()
        client.poll.return_value = Result("unavailable")
        delays = []
        schedule(client, 120, Mock(), lambda delay: delays.append(delay) or len(delays) == 11,
                 jitter=lambda: 0)
        self.assertEqual(delays, [120, 240, 480] + [960] * 8)

    def test_key_rotation_permissions_and_limits(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "key"
            path.write_bytes(b"first")
            path.chmod(0o600)
            self.assertEqual(load_key(path), b"first")
            path.write_bytes(b"second")
            self.assertEqual(load_key(path), b"second")
            path.write_bytes(b"x" * 65537)
            with self.assertRaises(ValueError):
                load_key(path)
            if os.name == "posix":
                path.write_bytes(b"third")
                path.chmod(0o644)
                with self.assertRaises(PermissionError):
                    load_key(path)
                link = path.with_name("link")
                link.symlink_to(path)
                with self.assertRaises(OSError):
                    load_key(link)

    def test_cli_single_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            key = root / "test.pem"
            args = ["shadow", str(ROOT / "examples/profile.json"),
                    "--state", str(root / "state"), "--key-file", str(key),
                    "--client-id", "Iv1.example", "--installation-id", "12"]
            with patch("toinex_cd.watch.Shadow") as shadow:
                for status in ("verified", "unchanged", "unavailable", "busy", "rejected"):
                    shadow.return_value.poll.return_value = Result(status)
                    with redirect_stdout(io.StringIO()) as out:
                        code = main(args)
                    self.assertEqual(code, 0 if status in ("verified", "unchanged") else 1)
                    self.assertEqual(json.loads(out.getvalue())["status"], status)
                    self.assertEqual(shadow.call_args.args[0].profile.repository_id, 123)
                self.assertEqual(shadow.return_value.poll.call_count, 5)
                with redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(main(args + ["--key-file", str(root / "state/private")]), 1)
                self.assertNotIn("private", err.getvalue())
                self.assertEqual(shadow.return_value.poll.call_count, 5)

    def test_missing_key_never_reaches_transport(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            args = ["shadow", str(ROOT / "examples/profile.json"),
                    "--state", str(root / "state"), "--key-file", str(root / "absent.pem"),
                    "--client-id", "Iv1.example", "--installation-id", "12"]
            with patch("socket.getaddrinfo") as dns, patch("socket.socket.connect") as connect:
                with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(main(args), 1)
                dns.assert_not_called()
                connect.assert_not_called()
            self.assertEqual(json.loads(out.getvalue()),
                             {"mode": "shadow", "status": "unavailable", "release": None})
            self.assertEqual(err.getvalue(), "")
            self.assertFalse((root / "state/verified.json").exists())
