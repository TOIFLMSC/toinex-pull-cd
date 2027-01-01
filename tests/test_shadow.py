from dataclasses import FrozenInstanceError, replace
from datetime import timedelta
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from tests.test_production import Fixture, NOW, SHA, WORKFLOW, digest
from toinex_cd import bundle
from toinex_cd.github_http import GitHubError
from toinex_cd.production import Production, Rejected
from toinex_cd.profile import Profile
from toinex_cd.shadow import Result, Shadow
from toinex_cd.transaction import transaction_lock


class ShadowTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.root = self.base / "shadow"
        self.state = self.root / "verified.json"
        self.work = self.root / "shadow.work"
        example = Path(__file__).resolve().parents[1] / "examples/profile.json"
        self.profile = replace(Profile.load(example), workflow_digest=digest(WORKFLOW))
        self.http = Fixture(self.profile)
        self.provider = Production(self.profile, self.http, now=lambda: NOW)
        self.shadow = Shadow(self.provider, self.root)
        source = self.base / "source"
        source.mkdir()
        (source / "app.py").write_text("raise RuntimeError('package must never run')")
        bundle.build(source, self.profile.manifest(SHA, 58, 2))
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as z:
            for item in source.iterdir():
                z.write(item, item.name)
        self.raw = archive.getvalue()
        self.http.artifact.update(digest=digest(self.raw), size_in_bytes=len(self.raw))
        self.http.download = Mock(side_effect=self.download)
        self.candidate = self.provider.resolve()
        self.http.calls.clear()

    def download(self, repository, artifact_id, path, size):
        self.assertEqual((repository, artifact_id, size), (self.profile.repository, 82, len(self.raw)))
        path.write_bytes(self.raw)

    def test_verified_then_unchanged_after_restart(self):
        verified = self.shadow.poll()
        self.assertEqual(verified, Result("verified", self.candidate.release))
        with self.assertRaises(FrozenInstanceError):
            verified.status = "changed"
        self.assertEqual({item.name for item in self.root.iterdir()},
                         {"transaction.lock", "shadow.owner", "verified.json"})
        original = self.state.read_bytes()
        self.http.calls.clear()
        self.assertEqual(Shadow(self.provider, self.root).poll(), Result("unchanged", verified.release))
        self.assertTrue(self.http.calls[-1][1])
        self.assertTrue(any(fresh and "/artifacts?" in path for path, fresh in self.http.calls))
        self.assertEqual(self.state.read_bytes(), original)
        self.http.download.assert_called_once()

    def test_all_profile_fields_and_candidate_metadata_bind_the_record(self):
        provider = Mock(spec=Production)
        provider.recheck.return_value = True
        provider.stage.side_effect = lambda candidate, archive, destination: archive.write_bytes(self.raw)
        shadow = Shadow(provider, self.root)
        for update in (
            {"adapter": "new-adapter"}, {"staging": "sample-stg"}, {"production": "new-prod"},
            {"workflow": ".github/workflows/new.yml"}, {"workflow_id": 789},
            {"workflow_digest": digest(b"other")}, {"required_jobs": ("check", "publish")},
            {"repository": "other/project"}, {"repository_id": 999}, {"project": "new-project"},
            {"os": "windows"}, {"dependencies": digest(b"other")},
        ):
            with self.subTest(update=update):
                provider.profile = self.profile
                provider.resolve.return_value = self.candidate
                shadow.poll()
                provider.profile = replace(self.profile, **update)
                provider.resolve.return_value = replace(self.candidate, profile=provider.profile)
                self.assertEqual(shadow.poll().status, "verified")
                self.assertEqual(shadow.poll().status, "unchanged")
        provider.profile = self.profile
        provider.resolve.return_value = self.candidate
        self.assertEqual(shadow.poll().status, "verified")
        provider.resolve.return_value = replace(self.candidate, expires=self.candidate.expires + timedelta(days=1))
        self.assertEqual(shadow.poll().status, "verified")
        provider.resolve.return_value = replace(provider.resolve.return_value, size=self.candidate.size + 1)
        self.assertEqual(shadow.poll(), Result("unavailable"))
        provider.stage.assert_called_with(provider.resolve.return_value, self.work / "artifact.zip",
                                           self.work / "release")

    def test_archive_must_match_candidate_before_final_recheck(self):
        for field, value in (("size", len(self.raw) + 1), ("digest", digest(b"foreign"))):
            with self.subTest(field=field):
                root = self.base / field
                provider = Mock(spec=Production)
                provider.profile = self.profile
                provider.resolve.return_value = replace(self.candidate, **{field: value})
                provider.stage.side_effect = lambda candidate, archive, destination: archive.write_bytes(self.raw)
                self.assertEqual(Shadow(provider, root).poll(), Result("unavailable"))
                provider.recheck.assert_not_called()
                self.assertEqual((root / "shadow.work" / "artifact.zip").read_bytes(), self.raw)
                self.assertFalse((root / "shadow.work" / "ownership").exists())
                self.assertEqual(Shadow(provider, root).poll(), Result("unavailable"))

    def test_corruption_forces_a_new_verification(self):
        self.shadow.poll()
        original = self.state.read_bytes()
        for damaged in (b"", b"not json", original[:-1], original + b"private", original * 10000):
            with self.subTest(length=len(damaged)):
                self.state.write_bytes(damaged)
                self.assertEqual(self.shadow.poll().status, "verified")
                self.assertEqual(self.state.read_bytes(), original)
        self.assertEqual(self.http.download.call_count, 6)

    def test_bad_zip_preserves_last_confirmation_and_unconfirmed_archive(self):
        self.shadow.poll()
        original = self.state.read_bytes()
        self.http.artifact["id"] = 83
        self.http.download.side_effect = lambda *args: args[2].write_bytes(b"x" * len(self.raw))
        self.assertEqual(self.shadow.poll(), Result("unavailable"))
        self.assertEqual(self.state.read_bytes(), original)
        self.assertEqual((self.work / "artifact.zip").read_bytes(), b"x" * len(self.raw))
        self.assertEqual(Shadow(self.provider, self.root).poll(), Result("unavailable"))
        self.assertEqual((self.work / "artifact.zip").read_bytes(), b"x" * len(self.raw))

    def test_changed_head_preserves_last_confirmation(self):
        self.shadow.poll()
        original = self.state.read_bytes()
        self.http.artifact["id"] = 83

        def change_head(repository, ident, path, size):
            path.write_bytes(self.raw)
            self.http.change_head = True

        self.http.download.side_effect = change_head
        self.assertEqual(self.shadow.poll(), Result("rejected"))
        self.assertEqual(self.state.read_bytes(), original)
        self.assertFalse(self.work.exists())

    def test_archive_substitution_during_final_recheck_is_quarantined(self):
        for outcome in ("success", "offline", "interrupted", "before_cleanup", "same_bytes"):
            with self.subTest(outcome=outcome):
                root = self.base / outcome
                shadow = Shadow(self.provider, root)
                self.assertEqual(shadow.poll().status, "verified")
                previous = (root / "verified.json").read_bytes()
                self.http.artifact["id"] += 1
                self.http.download.side_effect = lambda *args: args[2].write_bytes(self.raw)
                archive = root / "shadow.work" / "artifact.zip"
                replacement = self.base / f"{outcome}.zip"
                replacement.write_bytes(self.raw)
                if outcome != "same_bytes":
                    with zipfile.ZipFile(replacement, "a") as package:
                        package.comment = b"foreign"
                alternate = replacement.read_bytes()
                original = self.provider.recheck

                def recheck(candidate, release):
                    if archive.exists():
                        os.replace(replacement, archive)
                        if outcome == "offline":
                            raise GitHubError("offline")
                        if outcome == "interrupted":
                            raise KeyboardInterrupt
                    return original(candidate, release)

                cleanup = shadow._cleanup

                def stop_before_cleanup(**options):
                    if options.get("publish") and outcome == "before_cleanup":
                        raise KeyboardInterrupt
                    cleanup(**options)

                with patch.object(self.provider, "recheck", side_effect=recheck), \
                        patch.object(shadow, "_cleanup", side_effect=stop_before_cleanup):
                    if outcome in ("interrupted", "before_cleanup"):
                        with self.assertRaises(KeyboardInterrupt):
                            shadow.poll()
                    else:
                        self.assertEqual(shadow.poll(), Result("unavailable"))
                self.assertEqual(archive.read_bytes(), alternate)
                self.assertEqual((root / "verified.json").read_bytes(), previous)
                for _ in range(2):
                    self.assertEqual(Shadow(self.provider, root).poll(), Result("unavailable"))
                    self.assertEqual(archive.read_bytes(), alternate)
                    self.assertEqual((root / "verified.json").read_bytes(), previous)

    def test_unchanged_archive_on_failed_final_recheck_is_cleaned(self):
        original = self.provider.recheck

        def offline(candidate, release):
            if (self.work / "artifact.zip").exists():
                raise GitHubError("offline")
            return original(candidate, release)

        with patch.object(self.provider, "recheck", side_effect=offline):
            self.assertEqual(self.shadow.poll(), Result("unavailable"))
        self.assertFalse(self.work.exists())
        self.assertEqual(self.shadow.poll().status, "verified")

    def test_cached_candidate_needs_a_successful_fresh_recheck(self):
        self.shadow.poll()
        for fresh, status in ((False, "rejected"), (None, "rejected"), (True, "unchanged")):
            with patch.object(self.provider, "recheck", return_value=fresh) as check:
                self.assertEqual(self.shadow.poll().status, status)
                check.assert_called_once_with(self.candidate, self.candidate.release)
        self.http.download.assert_called_once()

    def test_failure_results_do_not_include_exception_text_or_paths(self):
        for error, status in (
            (Rejected("private"), "rejected"), (ValueError("private"), "rejected"),
            (GitHubError("private"), "unavailable"), (OSError("private"), "unavailable"),
            (BlockingIOError("private"), "unavailable"), (RuntimeError("private"), "unavailable"),
        ):
            with self.subTest(error=type(error).__name__):
                with patch.object(self.provider, "resolve", side_effect=error):
                    result = self.shadow.poll()
                self.assertEqual(result, Result(status))
                self.assertNotIn("private", repr(result))
                self.assertFalse(self.state.exists())
        self.http.download.side_effect = GitHubError("private")
        self.assertEqual(self.shadow.poll(), Result("unavailable"))
        self.assertFalse(self.work.exists())

    def test_write_failure_does_not_replace_previous_record(self):
        self.shadow.poll()
        original = self.state.read_bytes()
        self.http.artifact["id"] = 83
        self.http.download.side_effect = lambda *args: args[2].write_bytes(self.raw)
        for step in ("fsync", "replace"):
            with patch("toinex_cd.shadow.os." + step, side_effect=OSError("private")):
                self.assertEqual(self.shadow.poll(), Result("unavailable"))
            self.assertEqual(self.state.read_bytes(), original)
            self.assertFalse(self.work.exists())
        self.assertEqual(self.shadow.poll().status, "verified")

    def test_interrupt_cleans_work_and_releases_lock(self):
        self.http.download.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.shadow.poll()
        self.assertFalse(self.work.exists())
        self.assertFalse(self.state.exists())
        self.http.download.side_effect = self.download
        self.assertEqual(self.shadow.poll().status, "verified")

    def test_busy_and_process_exit_before_ownership_preserves_partial_file(self):
        command = [
            sys.executable, "-B", "-c",
            "from pathlib import Path; import sys, os\n"
            "from toinex_cd.shadow import Shadow\n"
            "from tests.test_production import Fixture, NOW, WORKFLOW, digest\n"
            "from toinex_cd.production import Production\n"
            "from toinex_cd.profile import Profile\n"
            "from dataclasses import replace\n"
            "p = replace(Profile.load(Path('examples/profile.json')), workflow_digest=digest(WORKFLOW))\n"
            "provider = Production(p, Fixture(p), now=lambda: NOW)\n"
            "def stage(candidate, archive, destination):\n"
            "    archive.write_bytes(b'partial')\n"
            "    os._exit(23)\n"
            "provider.stage = stage\n"
            "result = Shadow(provider, Path(sys.argv[1])).poll()\n"
            "sys.exit(75 if result.status == 'busy' else 1)\n",
            str(self.root),
        ]
        self.root.mkdir(mode=0o700)
        with transaction_lock(self.root):
            self.assertEqual(subprocess.run(command, timeout=10).returncode, 75)
            self.assertEqual(self.shadow.poll(), Result("busy"))
        self.assertEqual(subprocess.run(command, timeout=10).returncode, 23)
        self.assertTrue(self.work.exists())
        self.assertTrue((self.root / "shadow.owner").is_file())
        self.assertFalse(self.state.exists())
        for _ in range(2):
            self.assertEqual(Shadow(self.provider, self.root).poll(), Result("unavailable"))
            self.assertEqual((self.work / "artifact.zip").read_bytes(), b"partial")
        self.http.download.assert_not_called()

    def test_unsafe_state_path_cannot_modify_an_external_file(self):
        self.root.mkdir(mode=0o700)
        with patch.object(self.provider, "resolve", side_effect=GitHubError("offline")):
            self.assertEqual(self.shadow.poll(), Result("unavailable"))
        external = self.base / "external"
        external.write_text("original")
        try:
            self.state.hardlink_to(external)
        except PermissionError:
            self.state.write_bytes(external.read_bytes())
            original = Path.lstat

            def linked(path):
                info = original(path)
                if path == self.state:
                    return Mock(st_mode=info.st_mode, st_nlink=2, st_file_attributes=0)
                return info

            with patch.object(Path, "lstat", linked):
                self.assertEqual(self.shadow.poll(), Result("unavailable"))
        else:
            self.assertEqual(self.shadow.poll(), Result("unavailable"))
        self.assertEqual(external.read_text(), "original")
        self.assertEqual(self.state.read_text(), "original")
        self.http.download.assert_not_called()

    def test_unknown_work_files_are_preserved(self):
        self.shadow.poll()
        self.http.download.reset_mock()
        self.work.mkdir()
        unrelated = self.work / "other"
        unrelated.write_bytes(b"original")
        self.assertEqual(self.shadow.poll(), Result("unavailable"))
        self.assertEqual(unrelated.read_bytes(), b"original")
        self.http.download.assert_not_called()

    def test_reserved_names_with_wrong_types_preserve_all_files(self):
        self.shadow.poll()
        for name in ("artifact.zip", "verified.tmp", "release"):
            with self.subTest(name=name):
                if not self.work.exists():
                    self.work.mkdir()
                wrong = self.work / name
                if name == "release":
                    wrong.write_bytes(b"foreign")
                    foreign = wrong
                else:
                    wrong.mkdir()
                    foreign = wrong / "other"
                    foreign.write_bytes(b"foreign")
                sibling = self.work / ("artifact.zip" if name != "artifact.zip" else "verified.tmp")
                sibling.write_bytes(b"partial")
                self.assertEqual(self.shadow.poll(), Result("unavailable"))
                self.assertEqual(foreign.read_bytes(), b"foreign")
                self.assertEqual(sibling.read_bytes(), b"partial")
                foreign.unlink()
                if wrong.is_dir():
                    wrong.rmdir()
                sibling.unlink()

    def test_foreign_file_during_stage_prevents_cleanup_and_confirmation(self):
        stage = self.provider.stage

        def add_foreign_file(candidate, archive, destination):
            manifest = stage(candidate, archive, destination)
            (self.work / "other").write_bytes(b"foreign")
            return manifest

        self.provider.stage = add_foreign_file
        self.assertEqual(self.shadow.poll(), Result("unavailable"))
        self.assertEqual((self.work / "other").read_bytes(), b"foreign")
        self.assertFalse(self.state.exists())
        self.assertTrue((self.work / "artifact.zip").is_file())

    def test_foreign_temporary_record_during_stage_is_preserved(self):
        stage = self.provider.stage
        pending = self.work / "verified.tmp"

        def add_foreign_record(candidate, archive, destination):
            manifest = stage(candidate, archive, destination)
            pending.write_bytes(b"foreign")
            return manifest

        self.provider.stage = add_foreign_record
        self.assertEqual(self.shadow.poll(), Result("unavailable"))
        self.assertEqual(pending.read_bytes(), b"foreign")
        self.assertFalse(self.state.exists())
        with patch.object(self.provider, "resolve", side_effect=GitHubError("offline")) as resolve:
            self.assertEqual(Shadow(self.provider, self.root).poll(), Result("unavailable"))
            resolve.assert_not_called()
        self.assertEqual(pending.read_bytes(), b"foreign")
        self.assertEqual(Shadow(self.provider, self.root).poll(), Result("unavailable"))
        self.assertEqual(pending.read_bytes(), b"foreign")

    def test_archive_exclusive_create_conflict_survives_repeated_polls(self):
        archive = self.work / "artifact.zip"

        def conflict(repository, ident, path, size):
            path.write_bytes(b"foreign")
            with path.open("xb"):
                pass

        self.http.download.side_effect = conflict
        self.assertEqual(self.shadow.poll(), Result("unavailable"))
        self.assertEqual(archive.read_bytes(), b"foreign")
        with patch.object(self.provider, "resolve", side_effect=GitHubError("offline")) as resolve:
            self.assertEqual(Shadow(self.provider, self.root).poll(), Result("unavailable"))
            resolve.assert_not_called()
        self.assertEqual(Shadow(self.provider, self.root).poll(), Result("unavailable"))
        self.assertEqual(archive.read_bytes(), b"foreign")
        self.http.download.assert_called_once()

    def test_incomplete_initial_marker_recovers_without_truncation(self):
        owner = b"toinex-cd shadow v1\n"
        for count in (0, 1, len(owner) - 1, len(owner)):
            with self.subTest(count=count):
                root = self.base / f"prefix-{count}"
                root.mkdir(mode=0o700)
                pending = root / "shadow.owner.tmp"
                pending.write_bytes(owner[:count])
                original = pending.stat()
                self.assertEqual(Shadow(self.provider, root).poll().status, "verified")
                self.assertFalse(pending.exists())
                marker = root / "shadow.owner"
                self.assertEqual(marker.read_bytes(), owner)
                self.assertTrue(os.path.samestat(original, marker.stat()))

    def test_invalid_or_ambiguous_temporary_marker_does_not_claim_root(self):
        owner = b"toinex-cd shadow v1\n"
        for number, prefix in enumerate((b"foreign", owner + b"x", owner[:3], b"")):
            with self.subTest(number=number):
                root = self.base / f"bad-marker-{number}"
                root.mkdir(mode=0o700)
                pending = root / "shadow.owner.tmp"
                pending.write_bytes(prefix)
                if number >= 2:
                    (root / "verified.json").write_bytes(b"foreign")
                self.assertEqual(Shadow(self.provider, root).poll(), Result("unavailable"))
                self.assertEqual(pending.read_bytes(), prefix)
                self.assertFalse((root / "shadow.owner").exists())
        self.http.download.assert_not_called()

    def test_interruption_before_marker_publication_is_recoverable(self):
        with patch("toinex_cd.shadow.os.replace", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.shadow.poll()
        self.assertFalse((self.root / "shadow.owner").exists())
        self.assertTrue((self.root / "shadow.owner.tmp").is_file())
        self.assertEqual(self.shadow.poll().status, "verified")
        self.assertFalse((self.root / "shadow.owner.tmp").exists())

    def interrupted_checkpoint(self):
        cleanup = self.shadow._cleanup

        def stop_before_cleanup(**options):
            if options.get("publish"):
                raise KeyboardInterrupt
            cleanup(**options)

        with patch.object(self.shadow, "_cleanup", side_effect=stop_before_cleanup):
            with self.assertRaises(KeyboardInterrupt):
                self.shadow.poll()
        self.assertTrue((self.work / "ownership").is_file())

    def test_recovery_checks_nested_files_against_zip_before_removal(self):
        self.shadow.poll()
        self.state.write_bytes(b"damaged")
        self.interrupted_checkpoint()
        archive = self.work / "artifact.zip"
        release = self.work / "release"
        extra = release / "unknown"
        extra.write_bytes(b"foreign")
        self.assertEqual(self.shadow.poll(), Result("unavailable"))
        self.assertEqual(extra.read_bytes(), b"foreign")
        self.assertEqual(archive.read_bytes(), self.raw)
        extra.unlink()
        target = release / "app.py"
        original = target.read_bytes()
        target.write_bytes(b"x" * len(original))
        self.assertEqual(self.shadow.poll(), Result("unavailable"))
        self.assertEqual(target.read_bytes(), b"x" * len(original))
        self.assertTrue((release / "manifest.json").is_file())
        target.write_bytes(original)
        self.assertEqual(Shadow(self.provider, self.root).poll().status, "verified")
        self.assertFalse(self.work.exists())

    def test_restart_rejects_replaced_checkpoint_files(self):
        for name in ("artifact.zip", "verified.tmp", "ownership"):
            with self.subTest(name=name):
                self.root = self.base / name
                self.work = self.root / "shadow.work"
                self.shadow = Shadow(self.provider, self.root)
                self.interrupted_checkpoint()
                path = self.work / name
                path.write_bytes(b"foreign")
                for _ in range(2):
                    self.assertEqual(Shadow(self.provider, self.root).poll(), Result("unavailable"))
                    self.assertEqual(path.read_bytes(), b"foreign")

    def test_restart_rejects_different_file_with_identical_bytes(self):
        self.interrupted_checkpoint()
        path = self.work / "verified.tmp"
        replacement = self.base / "replacement"
        replacement.write_bytes(path.read_bytes())
        self.assertFalse(os.path.samefile(path, replacement))
        os.replace(replacement, path)
        self.assertEqual(Shadow(self.provider, self.root).poll(), Result("unavailable"))
        self.assertTrue(path.exists())

    def test_unowned_root_preserves_foreign_files_even_with_reserved_names(self):
        for name in ("verified.json", "shadow.work/artifact.zip", "shadow.work/release/app.py", "other"):
            with self.subTest(name=name):
                root = self.base / name.replace("/", "-")
                root.mkdir(mode=0o700)
                foreign = root / name
                foreign.parent.mkdir(parents=True, exist_ok=True)
                foreign.write_bytes(b"original")
                self.assertEqual(Shadow(self.provider, root).poll(), Result("unavailable"))
                self.assertEqual(foreign.read_bytes(), b"original")
                self.assertFalse((root / "shadow.owner").exists())
        self.http.download.assert_not_called()

    def test_missing_or_modified_marker_blocks_cleanup_and_replacement(self):
        self.shadow.poll()
        original = self.state.read_bytes()
        marker = self.root / "shadow.owner"
        owner = marker.read_bytes()
        self.work.mkdir()
        partial = self.work / "artifact.zip"
        partial.write_bytes(b"partial")
        self.http.artifact["id"] = 83
        self.http.download.reset_mock()
        for content in (None, b"", owner + b"extra", b"bad"):
            if content is None:
                marker.unlink()
            else:
                marker.write_bytes(content)
            self.assertEqual(self.shadow.poll(), Result("unavailable"))
            self.assertEqual(partial.read_bytes(), b"partial")
            self.assertEqual(self.state.read_bytes(), original)
            self.assertEqual(marker.read_bytes() if marker.exists() else None, content)
        self.http.download.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "POSIX root ownership and permissions")
    def test_public_or_foreign_root_is_refused_before_lock(self):
        self.root.mkdir(mode=0o700)
        self.root.chmod(0o755)
        self.assertEqual(self.shadow.poll(), Result("unavailable"))
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o755)
        self.root.chmod(0o700)
        with patch("toinex_cd.shadow.os.geteuid", return_value=os.geteuid() + 1):
            self.assertEqual(self.shadow.poll(), Result("unavailable"))
        self.assertEqual(list(self.root.iterdir()), [])
        self.http.download.assert_not_called()
