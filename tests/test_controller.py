from contextlib import contextmanager
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from tests.test_github_http import Reply
from tests.test_production import Fixture, NOW, SHA, WORKFLOW, digest
from tests.test_transaction import Installation
from toinex_cd import bundle
from toinex_cd.admission import Admission, decision
from toinex_cd.controller import Controller
from toinex_cd.github_http import GitHubError, GitHubHTTP
from toinex_cd.production import Production
from toinex_cd.profile import Profile
from toinex_cd.transaction import Result, transaction_lock


class ControllerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        # Transaction resolves its root, including short Windows TEMP aliases.
        self.base = Path(directory.name).resolve(strict=True)
        self.root = self.base / "state"
        self.root.mkdir(mode=0o700)
        self.app = Installation(self.root)
        self.tx = self.app.tx
        self.tx.initialize()
        self.runtime = self.base / "runtime"
        self.app.prepare = self.prepare
        self.source = self.base / "source"
        (self.source / "src").mkdir(parents=True)
        (self.source / "src/app.py").write_bytes(b"raise SystemExit('must not execute')\n")
        profile = Path(__file__).resolve().parents[1] / "examples/profile.json"
        self.profile = replace(Profile.load(profile), workflow_digest=digest(WORKFLOW))
        bundle.build(self.source, self.profile.manifest(SHA, 58, 2))
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            for item in self.source.rglob("*"):
                if item.is_file():
                    z.write(item, item.relative_to(self.source))
        self.raw = archive.getvalue()
        self.http = Fixture(self.profile)
        self.http.artifact.update(digest=digest(self.raw), size_in_bytes=len(self.raw))
        self.http.download = Mock(side_effect=self.download)
        self.provider = Production(self.profile, self.http, now=lambda: NOW)
        self.candidate = self.provider.resolve()
        self.http.calls.clear()
        self.authorize = Mock(return_value=True)
        self.controller = Controller(self.provider, self.tx, self.authorize)

    def download(self, repo, ident, path, size):
        self.assertEqual((repo, ident, size), (self.profile.repository, 82, len(self.raw)))
        self.assertEqual(path.parent.parent, self.root)
        with self.assertRaises(BlockingIOError):
            with transaction_lock(self.root):
                pass
        with path.open("xb") as output:
            output.write(self.raw)

    def prepare(self, release, package):
        self.app.step("prepare")
        self.assertEqual(release, self.candidate.release)
        self.assertTrue(package.is_relative_to(self.root))
        self.runtime.write_bytes((package / "src/app.py").read_bytes())

    def workspaces(self):
        return list(self.root.glob("controller-*"))

    def test_complete_cycle_recovery_first_and_duplicate_without_fetch(self):
        events = []
        searches = []
        recover = self.tx.recover
        resolve = self.provider.resolve

        def recovering():
            events.append("recover")
            return recover()

        def resolving(*, fresh):
            events.append("resolve")
            searches.append(fresh)
            return resolve(fresh=fresh)

        with patch.object(self.tx, "recover", side_effect=recovering), \
                patch.object(self.provider, "resolve", side_effect=resolving):
            result = self.controller.poll()
            self.assertEqual(events[:2], ["recover", "resolve"])
            self.assertEqual(result.status, "deployed")
            self.assertEqual(result.current, self.candidate.release)
            self.assertEqual(self.runtime.read_bytes(), (self.source / "src/app.py").read_bytes())
            self.assertTrue(self.app.active)
            self.assertEqual(self.workspaces(), [])
            self.assertTrue(all(call.args == (self.candidate,) for call in self.authorize.call_args_list))
            self.assertEqual(searches, [False] + [True] * 6)
            self.assertEqual(self.controller.poll().status, "duplicate")
            self.assertEqual(searches, [False] + [True] * 6 + [False])
        self.http.download.assert_called_once()
        self.assertEqual(self.app.calls.count("prepare"), 1)

    def test_duplicate_uses_etags_but_final_head_and_attempt_are_fresh(self):
        requests = []

        @contextmanager
        def transport(host, path, headers, timeout):
            conditional = "If-None-Match" in headers
            requests.append((path, conditional))
            if conditional:
                yield Reply(304)
            else:
                body = json.dumps(self.http.get(path, fresh=True)).encode()
                yield Reply(body=body, headers={"ETag": '"fixture"'})

        client = GitHubHTTP(Mock(token=Mock(return_value="ghs_fixture")), transport=transport)
        self.provider.http = client
        client.download = self.http.download
        self.assertEqual(self.controller.poll().status, "deployed")
        self.assertEqual(self.controller.poll().status, "duplicate")
        requests.clear()
        self.assertEqual(self.controller.poll().status, "duplicate")
        self.assertEqual([conditional for _, conditional in requests],
                         [True, False, False, True, True, True, False, False])
        self.assertIn("/actions/workflows/", requests[-2][0])
        self.assertTrue(requests[-1][0].endswith("/git/ref/heads/main"))
        self.http.download.assert_called_once()

    def test_recovery_result_is_returned_verbatim_without_api_or_admission(self):
        for status in ("rolled_back", "blocked", "deployed"):
            outcome = Result(status, self.candidate.release, "initial", None, "recovery")
            with patch.object(self.tx, "recover", return_value=outcome):
                self.assertIs(self.controller.poll(), outcome)
        self.assertEqual(self.http.calls, [])
        self.authorize.assert_not_called()

    def test_recovery_and_transaction_errors_have_safe_status(self):
        for error, expected in ((BlockingIOError("private"), "busy"), (OSError("private"), "blocked")):
            with patch.object(self.tx, "recover", side_effect=error):
                result = self.controller.poll()
                self.assertEqual(result.status, expected)
                self.assertNotIn("private", repr(result))
        self.assertFalse(self.http.calls)
        with patch.object(self.tx, "deploy_lazy", side_effect=OSError("private")):
            self.assertEqual(self.controller.poll().status, "blocked")
        self.http.download.assert_not_called()

    def test_stg_and_profile_changes_rejected_before_api(self):
        self.provider.profile = replace(self.profile, staging="stg")
        stg = Controller(self.provider, self.tx, self.authorize)
        self.assertEqual(stg.poll().status, "rejected")
        self.assertEqual(self.controller.poll().status, "rejected")
        self.assertEqual(self.http.calls, [])
        self.authorize.assert_not_called()

    def test_policy_needs_literal_true_before_any_attempt(self):
        for value in (False, 1, None, "true", RuntimeError("private")):
            with self.subTest(value=value):
                self.authorize.side_effect = [value]
                result = self.controller.poll()
                self.assertEqual(result.status, "deferred")
                self.assertNotIn("private", repr(result))
        self.assertEqual(self.app.calls, [])
        self.http.download.assert_not_called()

    def test_no_download_on_busy_or_low_space(self):
        self.app.busy = True
        self.assertEqual(self.controller.poll().status, "deferred")
        self.app.busy = False
        with patch("toinex_cd.controller.shutil.disk_usage", return_value=Mock(free=len(self.raw))):
            self.assertEqual(self.controller.poll().reason, "space")
        self.assertEqual(self.workspaces(), [])
        self.http.download.assert_not_called()

    def test_local_pointer_mismatch_blocks_before_download(self):
        self.app.pointer.write_text("other")
        result = self.controller.poll()
        self.assertEqual(result.status, "blocked")
        self.assertEqual(result.reason, "unexpected_current")
        self.http.download.assert_not_called()
        self.assertFalse(self.workspaces())

    def test_invalid_metadata_provider_outage_and_bad_archive(self):
        self.http.artifact["size_in_bytes"] = bundle.MAX_BYTES + 1
        self.assertEqual(self.controller.poll().status, "rejected")
        self.http.artifact["size_in_bytes"] = len(self.raw)
        with patch.object(self.provider, "resolve", side_effect=GitHubError("private")):
            self.assertEqual(self.controller.poll().status, "unavailable")
        self.http.download.side_effect = lambda *args: args[2].write_bytes(b"x" * len(self.raw))
        result = self.controller.poll()
        self.assertEqual(result.status, "rejected")
        self.assertEqual(self.app.calls, [])
        self.assertEqual((self.workspaces()[0] / "artifact.zip").read_bytes(), b"x" * len(self.raw))

    def test_revoked_before_download_or_prepare(self):
        self.authorize.side_effect = [True, False]
        self.assertEqual(self.controller.poll().status, "deferred")
        self.http.download.assert_not_called()
        self.authorize.side_effect = lambda candidate: not self.http.download.called
        self.assertEqual(self.controller.poll().status, "deferred")
        self.http.download.assert_called_once()
        self.assertEqual(self.app.calls, [])
        self.assertEqual(self.workspaces(), [])

    def test_pause_during_internal_stage_recheck_prevents_download(self):
        policy = self.base / "decision.json"
        policy.write_bytes(decision(self.profile, "automatic"))
        controller = Controller(self.provider, self.tx, Admission(policy, self.profile))
        original = self.provider.recheck

        def pause(candidate, release):
            allowed = original(candidate, release)
            if self.workspaces():
                policy.write_bytes(decision(self.profile, "paused"))
            return allowed

        with patch.object(self.provider, "recheck", side_effect=pause):
            result = controller.poll()
        self.assertEqual((result.status, result.reason), ("deferred", "authorization"))
        self.http.download.assert_not_called()
        self.assertFalse(self.workspaces())
        policy.write_bytes(decision(self.profile, "automatic"))
        self.assertEqual(controller.poll().status, "deployed")
        self.http.download.assert_called_once()

    def test_rejected_package_is_not_downloaded_again_after_restart(self):
        wrong = replace(self.profile, dependencies=digest(b"another dependency lock"))
        provider = Production(wrong, self.http, now=lambda: NOW)
        for _ in range(3):
            result = Controller(provider, self.tx, self.authorize).poll()
            self.assertEqual(result.status, "rejected")
        self.assertEqual(result.reason, "previously_rejected")
        self.http.download.assert_called_once()
        self.assertEqual(len(self.workspaces()), 1)
        self.assertEqual((self.workspaces()[0] / "artifact.zip").read_bytes(), self.raw)
        self.assertFalse(self.app.calls)
        self.assertEqual(self.controller.poll().status, "deployed")
        self.assertEqual(self.http.download.call_count, 2)

    def test_rejection_record_invalidated_by_new_candidate(self):
        wrong = replace(self.profile, dependencies=digest(b"wrong"))
        provider = Production(wrong, self.http, now=lambda: NOW)
        controller = Controller(provider, self.tx, self.authorize)
        self.assertEqual(controller.poll().status, "rejected")
        self.http.artifact["id"] = 83
        self.http.download.side_effect = lambda *args: args[2].write_bytes(self.raw)
        self.assertEqual(controller.poll().reason, "workspace_retained")
        self.assertEqual(controller.poll().reason, "previously_rejected")
        self.assertEqual(self.http.download.call_count, 2)

    def test_damaged_rejection_record_or_archive_is_not_trusted(self):
        wrong = replace(self.profile, dependencies=digest(b"wrong"))
        provider = Production(wrong, self.http, now=lambda: NOW)
        controller = Controller(provider, self.tx, self.authorize)
        self.assertEqual(controller.poll().status, "rejected")
        first = self.workspaces()[0]
        marker = first / "rejected"
        self.assertNotIn(b"example", marker.read_bytes())
        marker.write_bytes(b"damaged")
        self.assertEqual(controller.poll().reason, "workspace_retained")
        second = next(path for path in self.workspaces() if path != first)
        archive = second / "artifact.zip"
        archive.write_bytes(b"x" * len(self.raw))
        self.assertEqual(controller.poll().reason, "workspace_retained")
        self.assertEqual(controller.poll().reason, "previously_rejected")
        self.assertEqual(self.http.download.call_count, 3)
        self.assertEqual(marker.read_bytes(), b"damaged")
        self.assertEqual(archive.read_bytes(), b"x" * len(self.raw))

    def test_temporary_outage_and_unconfirmed_zip_allow_retry(self):
        self.http.download.side_effect = GitHubError("private")
        self.assertEqual(self.controller.poll().status, "unavailable")
        self.assertFalse(self.workspaces())
        self.http.download.side_effect = lambda *args: args[2].write_bytes(b"x" * len(self.raw))
        self.assertEqual(self.controller.poll().status, "rejected")
        self.assertFalse((self.workspaces()[0] / "rejected").exists())
        self.http.download.side_effect = self.download
        self.assertEqual(self.controller.poll().status, "deployed")
        self.assertEqual(self.http.download.call_count, 3)

    def test_changed_profile_and_changed_candidate_during_stage(self):
        for kind in ("profile", "candidate"):
            with self.subTest(kind=kind):
                def changed(*args):
                    self.download(*args)
                    if kind == "profile":
                        self.provider.profile = replace(self.profile, production="new-prod")
                    else:
                        self.http.artifact["id"] = 83

                self.http.download.side_effect = changed
                self.assertEqual(self.controller.poll().status, "rejected")
                self.assertEqual(self.app.calls, [])
                self.assertFalse(self.workspaces())
                self.provider.profile = self.profile
                self.http.artifact["id"] = 82

    def test_recheck_after_prepare_and_after_stop(self):
        self.authorize.side_effect = lambda candidate: "prepare" not in self.app.calls
        self.assertEqual(self.controller.poll().status, "deferred")
        self.assertNotIn("stop", self.app.calls)
        self.app.calls.clear()
        self.authorize.side_effect = lambda candidate: "candidate" not in self.app.calls
        result = self.controller.poll()
        self.assertEqual(result.status, "rolled_back")
        self.assertEqual(result.current, "initial")
        self.assertTrue(self.app.active)
        self.assertNotIn("apply", self.app.calls)
        self.assertFalse(self.workspaces())

    def test_revocation_before_admission_restores_previous_release(self):
        self.authorize.side_effect = lambda candidate: "probe_stop" not in self.app.calls
        result = self.controller.poll()
        self.assertEqual(result.status, "rolled_back")
        self.assertEqual(result.current, "initial")
        self.assertTrue(self.app.active)
        self.assertIn("restore", self.app.calls)
        self.assertFalse(self.workspaces())

    def test_recovery_after_interrupted_switch_never_calls_api(self):
        self.app.failures["switch"] = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.controller.poll()
        self.assertFalse(self.workspaces())
        self.http.calls.clear()
        self.authorize.reset_mock()
        self.assertEqual(self.controller.poll().status, "rolled_back")
        self.assertEqual(self.app.current(), "initial")
        self.assertTrue(self.app.active)
        self.assertEqual(self.http.calls, [])
        self.authorize.assert_not_called()

    def test_policy_is_checked_again_after_remote_recheck(self):
        original = self.provider.recheck

        def revoke(candidate, release):
            valid = original(candidate, release)
            self.authorize.return_value = False
            return valid

        self.provider.recheck = revoke
        self.assertEqual(self.controller.poll().status, "deferred")
        self.assertFalse(self.app.calls)
        self.http.download.assert_not_called()

    def test_unexpected_release_cannot_pass_the_transaction_gate(self):
        def deploy(release, fetch, recheck):
            self.assertFalse(recheck(release + "-other"))
            return Result("deferred", release, "initial", None, "stale")

        with patch.object(self.tx, "deploy_lazy", side_effect=deploy):
            self.assertEqual(self.controller.poll().status, "rejected")
        self.http.download.assert_not_called()

    def test_retained_workspace_does_not_mask_committed_result(self):
        def prepare(release, package):
            self.prepare(release, package)
            (package.parent / "foreign").write_bytes(b"keep")

        self.app.prepare = prepare
        result = self.controller.poll()
        self.assertEqual(result.status, "deployed")
        self.assertEqual(self.tx.allowed_release(), self.candidate.release)
        self.assertEqual((self.workspaces()[0] / "foreign").read_bytes(), b"keep")
        self.assertEqual(self.controller.poll().status, "duplicate")
        self.assertEqual((self.workspaces()[0] / "foreign").read_bytes(), b"keep")

    def test_outage_after_prepare_is_not_a_policy_denial(self):
        recheck = self.provider.recheck

        def offline(*args):
            if "prepare" in self.app.calls:
                raise GitHubError("private")
            return recheck(*args)

        self.provider.recheck = offline
        self.assertEqual(self.controller.poll().status, "unavailable")
        self.assertNotIn("stop", self.app.calls)
        self.assertFalse(self.workspaces())

    def test_interrupted_prepare_cleans_workspace(self):
        self.app.failures["prepare"] = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.controller.poll()
        self.assertFalse(self.workspaces())
        self.assertEqual(self.tx.recover().status, "idle")

    def test_foreign_files_and_substitution_are_never_deleted(self):
        for mode in ("foreign", "substitution"):
            with self.subTest(mode=mode):
                self.http.download.reset_mock()
                modified = []

                def mutate(candidate, release):
                    if self.http.download.called:
                        package = self.http.download.call_args.args[2].parent / "package"
                        path = package / ("foreign" if mode == "foreign" else "src/app.py")
                        path.write_bytes(b"other")
                        modified.append(path)
                    return True

                with patch.object(self.provider, "recheck", side_effect=mutate):
                    result = self.controller.poll()
                self.assertEqual(result.status, "rejected")
                self.assertFalse(self.app.calls)
                self.assertEqual(modified[0].read_bytes(), b"other")
                self.assertTrue(self.http.download.call_args.args[2].exists())
