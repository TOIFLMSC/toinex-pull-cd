"""Parse an operator-managed deployment profile. Never load it from a package."""

import json
import re
from dataclasses import dataclass, fields
from pathlib import Path

from . import __version__

SLUG = r"[a-z0-9]+(?:[-_][a-z0-9]+)*"
DIGEST = r"sha256:[a-f0-9]{64}"


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON field")
    return obj


def match(value, pattern, field):
    if type(value) is not str or not re.fullmatch(pattern, value):
        raise ValueError(f"invalid {field}")


@dataclass(frozen=True)
class Profile:
    schema: int
    project: str
    controller: str
    repository: str
    repository_id: int
    branch: str
    workflow: str
    workflow_id: int
    workflow_digest: str
    required_jobs: tuple[str, ...]
    os: str
    dependencies: str
    adapter: str
    staging: str | None
    production: str
    poll_seconds: int

    def __post_init__(self):
        for key in ("schema", "repository_id", "workflow_id", "poll_seconds"):
            value = getattr(self, key)
            if type(value) is not int or value < 1:
                raise ValueError(f"invalid {key}")
        if self.schema != 1 or self.controller != __version__:
            raise ValueError("unsupported schema or controller version")
        if self.poll_seconds != 120 or self.branch != "main":
            raise ValueError("unsupported poll interval or production branch")
        for key in ("project", "adapter", "production"):
            match(getattr(self, key), SLUG, key)
        if self.staging is not None:
            match(self.staging, SLUG, "staging")
            if self.staging == self.production:
                raise ValueError("environments must be distinct")
        match(self.os, "linux|windows", "os")
        match(self.repository, r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*", "repository")
        match(self.workflow, r"\.github/workflows/[A-Za-z0-9_-]+\.ya?ml", "workflow")
        match(self.workflow_digest, DIGEST, "workflow_digest")
        match(self.dependencies, DIGEST, "dependencies")
        if type(self.required_jobs) is not tuple or not self.required_jobs:
            raise ValueError("required jobs missing")
        for name in self.required_jobs:
            match(name, r"[A-Za-z0-9][A-Za-z0-9_. ()/-]*", "job")
        if len(set(self.required_jobs)) != len(self.required_jobs):
            raise ValueError("duplicate job")

    @classmethod
    def parse(cls, raw: str):
        obj = json.loads(raw, object_pairs_hook=unique)
        if type(obj) is not dict or set(obj) != {f.name for f in fields(cls)}:
            raise ValueError("unexpected or missing profile fields")
        if type(obj["required_jobs"]) is not list:
            raise ValueError("invalid job list")
        obj["required_jobs"] = tuple(obj["required_jobs"])
        return cls(**obj)

    @classmethod
    def load(cls, path: Path):
        return cls.parse(path.read_text(encoding="utf-8"))

    def manifest(self, sha: str, run_id: int, attempt: int) -> dict:
        match(sha, r"[a-f0-9]{40}", "sha")
        if any(type(x) is not int or x <= 0 for x in (run_id, attempt)):
            raise ValueError("invalid run identity")
        return dict(schema=1, project=self.project, repository_id=self.repository_id,
                    os=self.os, controller=self.controller, dependencies=self.dependencies,
                    sha=sha, run_id=run_id, run_attempt=attempt)
