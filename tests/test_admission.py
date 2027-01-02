"""Local release admission, independent of the GitHub API."""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import UTC, datetime
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from toinex_cd.__main__ import main
from toinex_cd.admission import Admission, decision
from toinex_cd.production import Candidate
from toinex_cd.profile import Profile


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.file = self.root / "decision.json"
        self.example = Path(__file__).resolve().parents[1] / "examples/profile.json"
        self.profile = Profile.load(self.example)
        self.candidate = Candidate(self.profile, "a"*40, 82, 1, 100, "sha256:"+"b"*64,
                                   502, datetime(2030, 1, 1, tzinfo=UTC))
        self.authorize = Admission(self.file, self.profile)

    def publish(self, raw):
        scratch = self.root / "next"
        scratch.write_bytes(raw)
        scratch.chmod(0o600)
        scratch.replace(self.file)

    def test_refresh_and_exact_selection(self):
        c = self.candidate
        self.assertFalse(self.authorize(c))
        self.publish(decision(self.profile, "exact", c.release))
        self.assertTrue(self.authorize(c))
        for changes in (dict(sha="e"*40), dict(run_id=84), dict(attempt=2),
                        dict(artifact_id=102), dict(digest="sha256:"+"c"*64)):
            with self.subTest(changes=changes):
                self.assertFalse(self.authorize(replace(c, **changes)))
        self.publish(decision(self.profile, "paused"))
        self.assertFalse(self.authorize(c))
        self.publish(decision(self.profile, "automatic"))
        self.assertTrue(self.authorize(replace(c, attempt=2)))
        self.file.unlink()
        self.assertFalse(self.authorize(c))

    def test_profile_drift_never_inherits_approval(self):
        self.publish(decision(self.profile, "automatic"))
        for changes in (dict(project="another"), dict(production="other-prod"),
                        dict(adapter="different"), dict(required_jobs=("test",)),
                        dict(repository_id=555), dict(workflow_digest="sha256:"+"1"*64)):
            with self.subTest(changes=changes):
                altered = replace(self.profile, **changes)
                candidate = replace(self.candidate, profile=altered)
                self.assertFalse(self.authorize(candidate))
                self.assertFalse(Admission(self.file, altered)(candidate))

    def test_offline_decision_does_not_activate_a_release(self):
        for mode, extra, code in (("paused", [], 0), ("automatic", [], 0),
                                  ("exact", ["--release", self.candidate.release], 0),
                                  ("exact", [], 1), ("paused", ["--release", "bad"], 1)):
            with self.subTest(mode=mode, extra=extra):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(main(["decision", str(self.example), "--mode", mode, *extra]), code)
                self.assertEqual(list(self.root.iterdir()), [])
                if code:
                    self.assertEqual(out.getvalue(), "")
                    self.assertIn("decision failed", err.getvalue())
                else:
                    self.assertEqual(err.getvalue(), "")
                    expected = decision(self.profile, mode, extra[-1] if extra else None)
                    self.assertEqual(out.getvalue().encode(), expected)

    def test_invalid_rules(self):
        c = self.candidate
        for mode, release in (("automatic", c.release), ("paused", c.release), ("typo", None),
                              ("exact", None), ("exact", c.sha), ("exact", c.release+"\n")):
            with self.assertRaises(ValueError):
                decision(self.profile, mode, release)
        with self.assertRaises(ValueError):
            Admission(self.file, replace(self.profile, staging="sample-stg"))
        with self.assertRaises(ValueError):
            Admission(Path("relative"), self.profile)
        valid = decision(self.profile, "automatic")
        for malformed in (b"", b"\xff", valid + b"x", valid + b" "*65536,
                          b"["*10000 + b"]"*10000,
                          b'{"mode":"paused",' + valid[1:],
                          json.dumps(dict(json.loads(valid), schema=True)).encode(),
                          json.dumps(dict(json.loads(valid), unexpected=0)).encode(),
                          json.dumps(dict(json.loads(valid), release=c.release)).encode()):
            self.publish(malformed)
            self.assertFalse(self.authorize(c))

    def test_reject_unsafe_files(self):
        valid = decision(self.profile, "automatic")
        self.publish(valid)
        copy = self.root / "other"
        try:
            os.link(self.file, copy)
        except OSError:
            self.skipTest("hard links unavailable")
        self.assertFalse(self.authorize(self.candidate))
        copy.unlink()
        self.assertTrue(self.authorize(self.candidate))
        self.file.rename(copy)
        try:
            self.file.symlink_to(copy)
        except OSError:
            return
        self.assertFalse(self.authorize(self.candidate))

    @unittest.skipUnless(os.name == "posix", "requires POSIX permissions")
    def test_permissions_and_fifo(self):
        self.publish(decision(self.profile, "automatic"))
        self.file.chmod(0o666)
        self.assertFalse(self.authorize(self.candidate))
        self.file.chmod(0o600)
        self.root.chmod(0o777)
        self.assertFalse(self.authorize(self.candidate))
        self.root.chmod(0o700)
        self.file.unlink()
        os.mkfifo(self.file)
        self.assertFalse(self.authorize(self.candidate))
