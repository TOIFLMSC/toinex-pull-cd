"""Exercise the local operator decision through a full production poll."""

from dataclasses import replace
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from tests.test_production import Fixture, NOW, SHA, WORKFLOW, digest
from tests.test_transaction import Installation, Interrupted
from toinex_cd import bundle
from toinex_cd.admission import Admission, decision
from toinex_cd.controller import Controller
from toinex_cd.production import Production
from toinex_cd.profile import Profile
from toinex_cd.transaction import Transaction


class OperatorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.path = base / "decision.json"
        state = base / "state"
        state.mkdir(mode=0o700)
        self.app = Installation(state)
        self.app.tx = Transaction(state, self.app, single_use_stop=True)
        self.app.tx.initialize()
        profile = Path(__file__).resolve().parents[1] / "examples/profile.json"
        self.profile = replace(Profile.load(profile), workflow_digest=digest(WORKFLOW))
        source = base / "src"
        source.mkdir()
        (source / "app.py").write_bytes(b"raise SystemExit(1)\n")
        bundle.build(source, self.profile.manifest(SHA, 58, 2))
        raw = Path(shutil.make_archive(str(base / "archive"), "zip", source)).read_bytes()
        self.http = Fixture(self.profile)
        self.http.artifact.update(digest=digest(raw), size_in_bytes=len(raw))
        self.http.download = Mock(side_effect=lambda repo, ident, path, size: path.write_bytes(raw))
        self.provider = Production(self.profile, self.http, now=lambda: NOW)
        self.target = self.provider.resolve()
        self.controller = Controller(self.provider, self.app.tx, Admission(self.path, self.profile))

    def publish(self, mode, release=None):
        draft = self.path.with_suffix(".new")
        draft.write_bytes(decision(self.profile, mode, release))
        draft.chmod(0o600)
        draft.replace(self.path)

    def revoke_at(self, boundary):
        step = self.app.step

        def observe(name):
            step(name)
            if name == boundary:
                self.publish("paused")

        self.app.step = observe

    def test_exact_grant_is_specific_and_duplicate_skips_download(self):
        self.assertEqual(self.controller.poll().reason, "authorization")
        self.publish("exact", replace(self.target, attempt=3).release)
        self.assertEqual(self.controller.poll().reason, "authorization")
        self.http.download.assert_not_called()
        self.publish("exact", self.target.release)
        self.assertEqual(self.controller.poll().status, "deployed")
        self.assertEqual(self.app.tx.allowed_release(), self.target.release)
        self.assertEqual(self.controller.poll().status, "duplicate")
        self.http.download.assert_called_once()

    def test_pause_after_prepare_prevents_stop(self):
        self.publish("automatic")
        self.revoke_at("prepare")
        self.assertEqual(self.controller.poll().status, "deferred")
        self.assertEqual(self.app.calls, ["prepare"])
        self.assertEqual(self.app.tx.allowed_release(), "initial")

    def test_pause_after_switch_restores_local_data(self):
        self.publish("automatic")
        self.revoke_at("switch")
        self.assertEqual(self.controller.poll().status, "rolled_back")
        self.assertEqual(self.app.current(), "initial")
        self.assertEqual(self.app.tx.allowed_release(), "initial")
        self.assertEqual(self.app.data.read_text(), "original+new")

    def test_crash_during_stop_blocks_retry_even_without_policy_or_provider(self):
        self.publish("automatic")
        self.app.failures["stop"] = Interrupted()
        with self.assertRaises(Interrupted):
            self.controller.poll()
        self.path.unlink()
        fresh = Transaction(self.app.root, self.app)
        controller = Controller(self.provider, fresh, Admission(self.path, self.profile))
        with patch.object(self.provider, "resolve", side_effect=ConnectionError) as remote:
            for _ in range(2):
                result = controller.poll()
                self.assertEqual((result.status, result.reason), ("blocked", "stop_uncertain"))
                self.assertIsNone(fresh.allowed_release())
            remote.assert_not_called()
        self.assertEqual(self.app.calls, ["prepare", "stop"])

    def test_stop_intent_after_process_exit_prevents_network_and_replay(self):
        self.publish("exact", self.target.release)
        self.http.calls.clear()
        # The synthetic child closes neither SQLite nor the transaction lock explicitly.
        child = """
import os
from pathlib import Path
import sys
from tests.test_transaction import Installation
from toinex_cd.transaction import Transaction

root = Path(sys.argv[1])
app = Installation(root)
app.tx = Transaction(root, app, single_use_stop=True)
def interrupted():
    (root / "attempted").write_bytes(b"once")
    os._exit(71)
app.stop = interrupted
app.tx.deploy(sys.argv[2], root, lambda _: True)
"""
        command = [sys.executable, "-B", "-c", child, str(self.app.root), self.target.release]
        result = subprocess.run(command, cwd=Path(__file__).resolve().parents[1], timeout=15)
        self.assertEqual(result.returncode, 71)
        self.assertEqual((self.app.root / "attempted").read_bytes(), b"once")
        self.assertIsNone(self.app.tx.allowed_release())
        for _ in range(2):
            outcome = self.controller.poll()
            self.assertEqual((outcome.status, outcome.reason), ("blocked", "stop_uncertain"))
        self.assertEqual(self.app.calls, [])
        self.assertEqual(self.http.calls, [])
        self.http.download.assert_not_called()
