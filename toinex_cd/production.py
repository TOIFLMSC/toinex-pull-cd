"""Identify a production artifact. All remote inputs are untrusted until checked."""

import base64
from collections.abc import Callable
import hashlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from . import bundle
from .profile import DIGEST, Profile


class Rejected(ValueError):
    """No unambiguous, eligible production package."""


class PackageRejected(Rejected):
    """The downloaded package failed local verification."""


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def positive(value):
    require(type(value) is int and value > 0, "invalid numeric identifier")
    return value


def timestamp(raw):
    value = datetime.fromisoformat(raw)
    require(value.tzinfo is not None, "missing time zone")
    return value


def successful(item):
    require(item["status"] == "completed" and item["conclusion"] == "success",
            "incomplete or failed check")


@dataclass(frozen=True)
class Candidate:
    profile: Profile
    sha: str
    run_id: int
    attempt: int
    artifact_id: int
    digest: str
    size: int
    expires: datetime

    @property
    def release(self):
        return f"{self.sha}-{self.run_id}-{self.attempt}-{self.artifact_id}-{self.digest[7:]}"

    def metadata(self):
        return self.profile.manifest(self.sha, self.run_id, self.attempt)


class Production:
    """Select only successful push builds. Never use the PR API to select a release."""

    def __init__(self, profile: Profile, http, *, now=lambda: datetime.now(UTC)):
        self.profile = profile
        self.http = http
        self.now = now
        self.root = "/repos/" + profile.repository

    def _get(self, suffix, fresh):
        response = self.http.get(self.root + suffix, fresh=fresh)
        require(type(response) is dict, "invalid response")
        return response

    def _pages(self, path, key, fresh):
        sep = "&" if "?" in path else "?"
        found = {}
        total = None
        for page in range(1, 11):
            response = self._get(f"{path}{sep}per_page=100&page={page}", fresh)
            count = positive(response["total_count"])
            if total is None:
                total = count
            require(count == total and count <= 1000, "unstable or excessive results")
            items = response[key]
            require(type(items) is list and len(items) == min(100, count - len(found)),
                    "incomplete page")
            for item in items:
                ident = positive(item["id"])
                require(ident not in found, "duplicate page entry")
                found[ident] = item
            if len(found) == count:
                return list(found.values())
        raise Rejected("too many pages")

    def _head(self, fresh):
        ref = self._get("/git/ref/heads/main", fresh)
        require(ref["ref"] == "refs/heads/main" and ref["object"]["type"] == "commit",
                "invalid branch")
        sha = ref["object"]["sha"]
        require(re.fullmatch("[0-9a-f]{40}", sha), "invalid head")
        return sha

    def _repository(self, repo):
        require(positive(repo["id"]) == self.profile.repository_id
                and repo["full_name"] == self.profile.repository, "repository mismatch")

    def _workflow(self, sha, fresh):
        p = self.profile
        item = self._get(f"/contents/{p.workflow}?ref={sha}", fresh)
        require(item["type"] == "file" and item["path"] == p.workflow
                and item["encoding"] == "base64" and not item.get("target"), "invalid workflow")
        body = base64.b64decode(item["content"].replace("\n", ""), validate=True)
        require("sha256:" + hashlib.sha256(body).hexdigest() == p.workflow_digest,
                "unapproved workflow revision")

    def _run(self, sha, fresh):
        p = self.profile
        runs = self._pages(f"/actions/workflows/{p.workflow_id}/runs"
                           f"?branch=main&event=push&head_sha={sha}", "workflow_runs", fresh)
        require(len(runs) == 1, "ambiguous push")
        run = runs[0]
        self._repository(run["repository"])
        self._repository(run["head_repository"])
        require(positive(run["workflow_id"]) == p.workflow_id and run["path"] == p.workflow
                and run["event"] == "push" and run["head_branch"] == p.branch
                and run["head_sha"] == sha, "untrusted run")
        successful(run)
        positive(run["run_attempt"])
        return run

    def _jobs(self, run, fresh):
        rid, attempt = run["id"], run["run_attempt"]
        path = f"/actions/runs/{rid}/attempts/{attempt}/jobs"
        jobs = self._pages(path, "jobs", fresh)
        for item in jobs:
            require(positive(item["run_id"]) == rid and item["head_sha"] == run["head_sha"]
                    and positive(item.get("run_attempt", attempt)) == attempt, "wrong job")
        for name in self.profile.required_jobs:
            matches = [job for job in jobs if job["name"] == name]
            require(len(matches) == 1, "missing or duplicate check")
            successful(matches[0])
        return next(job for job in jobs if job["name"] == self.profile.required_jobs[-1])

    def _artifact(self, run, publisher, fresh):
        p = self.profile
        rid, attempt, sha = run["id"], run["run_attempt"], run["head_sha"]
        items = self._pages(f"/actions/runs/{rid}/artifacts", "artifacts", fresh)
        name = f"{p.project}-{p.os}-{sha}-{rid}-{attempt}"
        matches = [a for a in items if a["name"] == name]
        require(len(matches) == 1, "missing or ambiguous package")
        item = matches[0]
        origin = item["workflow_run"]
        require(positive(origin["id"]) == rid and origin["head_sha"] == sha
                and origin["head_branch"] == p.branch
                and positive(origin["repository_id"]) == p.repository_id
                and positive(origin["head_repository_id"]) == p.repository_id, "wrong artifact origin")
        expires, created = timestamp(item["expires_at"]), timestamp(item["created_at"])
        now = self.now()
        require(item["expired"] is False and created <= now < expires, "expired or future artifact")
        require(timestamp(run["run_started_at"]) <= timestamp(publisher["started_at"])
                <= created <= timestamp(publisher["completed_at"]), "wrong publication window")
        require(re.fullmatch(DIGEST, item["digest"]), "missing or invalid artifact digest")
        require(positive(item["size_in_bytes"]) <= bundle.MAX_BYTES, "oversized archive")
        return Candidate(p, sha, rid, attempt, item["id"], item["digest"], item["size_in_bytes"], expires)

    def resolve(self, *, fresh=False) -> Candidate:
        try:
            self._repository(self._get("", fresh))
            sha = self._head(fresh)
            run = self._run(sha, fresh)
            self._workflow(sha, fresh)
            publisher = self._jobs(run, fresh)
            package = self._artifact(run, publisher, fresh)
            # A rerun shares the SHA and run ID but replaces the current attempt.
            latest = self._run(sha, True)
            require((latest["id"], latest["run_attempt"]) == (package.run_id, package.attempt),
                    "run changed")
            require(self._head(True) == sha, "branch changed")
            require(self.now() < package.expires, "expired during verification")
            return package
        except Rejected:
            raise
        except (KeyError, TypeError, AttributeError, ValueError, OverflowError):
            raise Rejected("malformed provider metadata") from None

    def recheck(self, candidate: Candidate, release: str) -> bool:
        return release == candidate.release and self.resolve(fresh=True) == candidate

    def stage(self, candidate: Candidate, archive: Path, destination: Path, *,
              before_download: Callable[[Candidate], bool] | None = None):
        require(self.recheck(candidate, candidate.release), "stale candidate")
        if before_download is not None:
            require(before_download(candidate) is True, "download not authorized")
        self.http.download(self.profile.repository, candidate.artifact_id, archive, candidate.size)
        require(archive.stat().st_size == candidate.size, "download size mismatch")
        try:
            return bundle.verify_extract(archive, destination, candidate.digest, candidate.metadata())
        except ValueError:
            raise PackageRejected("package verification failed") from None
