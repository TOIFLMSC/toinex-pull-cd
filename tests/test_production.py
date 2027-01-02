import base64
from dataclasses import replace
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
import zipfile

from toinex_cd import bundle
from toinex_cd.production import Production, Rejected
from toinex_cd.profile import Profile

SHA = "d" * 40
START = "2026-08-10T11:10:00Z"
END = "2026-08-10T11:11:00Z"
NOW = datetime(2026, 8, 10, 12, tzinfo=UTC)
WORKFLOW = b"name: release"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Fixture:
    def __init__(self, p):
        self.profile = p
        self.calls = []
        self.repo = dict(id=p.repository_id, full_name=p.repository)
        self.ref = dict(ref="refs/heads/main", object=dict(type="commit", sha=SHA))
        self.workflow = dict(type="file", path=p.workflow, encoding="base64",
                             content=base64.b64encode(WORKFLOW).decode())
        self.run = dict(id=58, event="push", path=p.workflow, workflow_id=p.workflow_id,
                        repository=self.repo.copy(), head_repository=self.repo.copy(),
                        head_sha=SHA, head_branch="main", status="completed",
                        conclusion="success", run_attempt=2, run_started_at=START)
        self.jobs = [dict(id=i, run_id=58, run_attempt=2, head_sha=SHA, name=name,
                          status="completed", conclusion="success",
                          started_at=START, completed_at=END)
                     for i, name in enumerate(p.required_jobs, 1)]
        self.artifact = dict(id=82, name=f"sample-api-linux-{SHA}-58-2", expired=False,
                             digest=digest(b"example"), size_in_bytes=600,
                             created_at=END, expires_at="2026-09-01T11:00:00Z",
                             workflow_run=dict(id=58, head_sha=SHA, head_branch="main",
                                               repository_id=123, head_repository_id=123))
        self.artifacts = [self.artifact]
        self.change_head = False

    def get(self, path, *, fresh):
        self.calls.append((path, fresh))
        suffix = path.removeprefix("/repos/example/sample-api")
        page = "?per_page=100&page=1"
        if suffix == "/git/ref/heads/main" and self.change_head and fresh:
            return dict(self.ref, object=dict(type="commit", sha="e"*40))
        responses = {
            "": self.repo,
            "/git/ref/heads/main": self.ref,
            f"/contents/{self.profile.workflow}?ref={SHA}": self.workflow,
            f"/actions/workflows/456/runs?branch=main&event=push&head_sha={SHA}&per_page=100&page=1":
                dict(total_count=1, workflow_runs=[self.run]),
            "/actions/runs/58/attempts/2/jobs" + page: dict(total_count=len(self.jobs), jobs=self.jobs),
        }
        for number in (1, 2):
            path = f"/actions/runs/58/artifacts?per_page=100&page={number}"
            responses[path] = dict(total_count=len(self.artifacts),
                                   artifacts=self.artifacts[100*(number-1):100*number])
        return responses[suffix]


class ProductionTests(unittest.TestCase):
    def setUp(self):
        example = Path(__file__).resolve().parents[1] / "examples/profile.json"
        self.p = replace(Profile.load(example), workflow_digest=digest(WORKFLOW))
        self.http = Fixture(self.p)
        self.source = Production(self.p, self.http, now=lambda: NOW)

    def test_identity_and_fresh_recheck(self):
        candidate = self.source.resolve()
        self.assertEqual(candidate.release, f"{SHA}-58-2-82-{digest(b'example')[7:]}")
        self.http.calls.clear()
        self.assertTrue(self.source.recheck(candidate, candidate.release))
        self.assertTrue(all(fresh for path, fresh in self.http.calls))
        self.http.artifact["id"] = 83
        self.assertFalse(self.source.recheck(candidate, candidate.release))
        self.http.artifact["id"] = 82
        self.http.artifact["digest"] = digest(b"other")
        self.assertFalse(self.source.recheck(candidate, candidate.release))

    def test_metadata_substitution(self):
        for field, changes in [
            ("repo", {"id": True}), ("repo", {"full_name": "someone/else"}),
            ("run", {"event": "pull_request"}), ("run", {"head_sha": "f"*40}),
            ("run", {"workflow_id": 457}), ("run", {"head_repository": {"id": 9}}),
            ("run", {"path": ".github/workflows/other.yml"}), ("run", {"conclusion": "failure"}),
            ("run", {"head_branch": "other"}), ("workflow", {"content": "YQ=="}),
            ("artifact", {"expired": True}), ("artifact", {"expires_at": NOW.isoformat()}),
            ("artifact", {"size_in_bytes": 0}), ("artifact", {"digest": "md5:invalid"}),
            ("artifact", {"workflow_run": {}}), ("artifact", {"created_at": "2026-08-09T00:00:00Z"}),
            ("artifact", {"name": f"sample-api-linux-{SHA}-58-1"}),
        ]:
            with self.subTest(field=field, changes=changes):
                http = Fixture(self.p)
                getattr(http, field).update(changes)
                with self.assertRaises(Rejected):
                    Production(self.p, http, now=lambda: NOW).resolve()

    def test_main_changed_and_partial_rerun(self):
        self.http.change_head = True
        with self.assertRaisesRegex(Rejected, "branch changed"):
            self.source.resolve()
        self.http.change_head = False
        self.http.jobs[0]["run_attempt"] = 1
        with self.assertRaisesRegex(Rejected, "wrong job"):
            self.source.resolve()
        self.http.jobs.pop(0)
        with self.assertRaisesRegex(Rejected, "missing or duplicate check"):
            self.source.resolve()

    def test_second_page_duplicate(self):
        self.http.artifacts.extend(dict(id=100+i, name="other") for i in range(99))
        self.http.artifacts.append(dict(self.http.artifact, id=999))
        with self.assertRaisesRegex(Rejected, "ambiguous package"):
            self.source.resolve()

    def test_expiry_during_last_network_request(self):
        candidate = self.source.resolve()
        original = self.http.get

        def delayed(path, *, fresh):
            response = original(path, fresh=fresh)
            if "/git/ref/heads/main" in path and any(
                    "/artifacts?" in item for item, _ in self.http.calls):
                self.source.now = lambda: candidate.expires
            return response

        self.http.calls.clear()
        self.http.get = delayed
        with self.assertRaises(Rejected):
            self.source.recheck(candidate, candidate.release)

    def test_rerun_while_reading_assets(self):
        candidate = self.source.resolve()
        original = self.http.get

        def rerun(path, *, fresh):
            response = original(path, fresh=fresh)
            if "/artifacts?" in path:
                self.http.run = dict(self.http.run, run_attempt=3, status="in_progress")
            return response

        self.http.get = rerun
        with self.assertRaises(Rejected):
            self.source.recheck(candidate, candidate.release)

    def test_stage_calls_local_gate_after_fresh_check_and_before_download(self):
        candidate = self.source.resolve()
        self.http.download = Mock()
        self.http.calls.clear()
        gate = Mock(return_value=False)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with self.assertRaises(Rejected):
                self.source.stage(candidate, root / "app.zip", root / "verified", before_download=gate)
        self.assertTrue(self.http.calls)
        self.assertTrue(all(fresh for _, fresh in self.http.calls))
        gate.assert_called_once_with(candidate)
        self.http.download.assert_not_called()

    def test_stage_uses_verified_package(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            (source / "app.py").write_bytes(b"pass")
            bundle.build(source, self.p.manifest(SHA, 58, 2))
            with zipfile.ZipFile(root / "fixture.zip", "w") as z:
                for path in source.iterdir():
                    z.write(path, path.name)
            raw = (root / "fixture.zip").read_bytes()
            self.http.artifact.update(digest=digest(raw), size_in_bytes=len(raw))

            def download(repo, artifact_id, path, size):
                self.assertEqual((repo, artifact_id, size), (self.p.repository, 82, len(raw)))
                path.write_bytes(raw)

            self.http.download = download
            candidate = self.source.resolve()
            self.source.stage(candidate, root / "app.zip", root / "verified")
            self.assertEqual((root / "verified/app.py").read_bytes(), b"pass")
            self.assertEqual(json.loads((root / "verified/manifest.json").read_bytes())["run_id"], 58)
