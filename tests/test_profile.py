import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from toinex_cd.__main__ import main
from toinex_cd.profile import Profile

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "profile.json"


class ProfileTests(unittest.TestCase):
    def test_strict_profile(self):
        raw = EXAMPLE.read_text(encoding="utf-8")
        self.assertIsNone(Profile.parse(raw).staging)
        obj = json.loads(raw)
        staging = dict(obj, staging="test")
        self.assertEqual(Profile.parse(json.dumps(staging)).staging, "test")
        for changes in ({"schema": True}, {"workflow_id": False}, {"poll_seconds": 120.0},
                        {"staging": obj["production"]}, {"project": "../escape"},
                        {"workflow": ".github/workflows/../test.yml"}, {"branch": "pr"},
                        {"token": "example"}, {"controller": "2"}, {"repository_id": -1},
                        {"required_jobs": []}, {"required_jobs": ["ok", "ok"]}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                Profile.parse(json.dumps(obj | changes))
        with self.assertRaises(ValueError):
            Profile.parse('{"staging": null,' + raw.lstrip()[1:])
        del obj["staging"]
        with self.assertRaises(ValueError):
            Profile.parse(json.dumps(obj))

    def test_package_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            root = Path(tmp)
            staging = root / "stage"
            staging.mkdir()
            (staging / "app.py").write_bytes(b"pass")
            identity = ["--sha", "a"*40, "--run-id", "48", "--attempt", "1"]
            self.assertEqual(main(["build", str(EXAMPLE), str(staging), *identity]), 0)
            archive = root / "release.zip"
            with zipfile.ZipFile(archive, "w") as z:
                for f in staging.iterdir():
                    z.write(f, f.name)
            digest = "sha256:" + hashlib.sha256(archive.read_bytes()).hexdigest()
            dest = root / "verified"
            cmd = ["verify", str(EXAMPLE), str(dest), "--archive", str(archive),
                   "--digest", digest, *identity]
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(cmd[:-1] + ["2"]), 1)
            self.assertFalse(dest.exists())
            self.assertEqual(main(cmd), 0)
            self.assertEqual((dest / "app.py").read_bytes(), b"pass")
