"""One synchronous, production-only poll for a single local installation."""

from collections.abc import Callable
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile

from . import bundle
from .github_http import GitHubError
from .production import Candidate, PackageRejected, Production
from .transaction import Result, Transaction


class _Denied(Exception):
    def __init__(self, status: str, reason: str):
        self.status = status
        self.reason = reason


def _remote(call):
    try:
        return call()
    except ValueError:
        raise _Denied("rejected", "verification") from None
    except (GitHubError, ConnectionError, TimeoutError):
        raise _Denied("unavailable", "provider") from None


def _rejection_record(workspace: Path, candidate: Candidate) -> bytes:
    """Bind a negative result to the entire candidate and one retained local ZIP."""
    archive = workspace / "artifact.zip"
    if not bundle._kind(workspace) or bundle._kind(archive):
        raise ValueError("Invalid retained workspace")
    info = archive.lstat()
    if info.st_nlink != 1 or info.st_size != candidate.size:
        raise ValueError("Invalid retained archive")
    identity = asdict(candidate)
    identity["expires"] = candidate.expires.isoformat()
    fields = (1, identity, info.st_dev, info.st_ino)
    encoded = json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest().encode("ascii") + b"\n"


def _matches_archive(workspace: Path, candidate: Candidate) -> bool:
    archive = workspace / "artifact.zip"
    with archive.open("rb") as source:
        info = os.fstat(source.fileno())
        actual = bundle._hash(source, candidate.size)
        return (os.path.samestat(info, archive.lstat())
                and actual == {"size": candidate.size, "sha256": candidate.digest[7:]})


def _previously_rejected(root: Path, candidate: Candidate) -> bool:
    for workspace in root.glob("controller-*"):
        try:
            expected = _rejection_record(workspace, candidate)
            marker = workspace / "rejected"
            if bundle._kind(marker) or marker.lstat().st_nlink != 1:
                continue
            with marker.open("rb") as source:
                if source.read(len(expected) + 1) != expected:
                    continue
            if _matches_archive(workspace, candidate):
                return True
        except (OSError, ValueError):
            # A missing, damaged or unrelated receipt cannot suppress a new check.
            continue
    return False


class _Package:
    """Own one exclusive workspace. Never remove an unverified tree recursively."""

    def __init__(self, root: Path):
        self.root = Path(tempfile.mkdtemp(prefix="controller-", dir=root))
        self.archive = self.root / "artifact.zip"
        self.path = self.root / "package"
        self.directories = {self.root: self.root.lstat()}
        self.files = {}

    def remember_rejection(self, candidate: Candidate) -> None:
        if set(self.root.iterdir()) != {self.archive}:
            return
        try:
            record = _rejection_record(self.root, candidate)
            if not _matches_archive(self.root, candidate):
                return
            with (self.root / "rejected").open("xb") as output:
                output.write(record)
                output.flush()
                os.fsync(output.fileno())
        except (OSError, ValueError):
            # Leave unconfirmed files for inspection. Never replace an existing marker.
            return

    def capture(self, candidate: Candidate, manifest: dict) -> None:
        if {key: value for key, value in manifest.items() if key != "files"} != candidate.metadata():
            raise ValueError("Unexpected manifest metadata")
        inventory = bundle._Paths()
        for name in manifest["files"]:
            inventory.add(name, False)
        paths = {self.path / name: data for name, data in manifest["files"].items()}
        paths[self.path / bundle.MANIFEST] = None
        paths[self.archive] = {"size": candidate.size, "sha256": candidate.digest[7:]}
        directories = {self.path}
        for path in paths:
            directories.update(parent for parent in path.parents if self.path in parent.parents)
        for directory in sorted(directories, key=lambda path: len(path.parts)):
            if not bundle._kind(directory):
                raise ValueError("Invalid package directory")
            self.directories[directory] = directory.lstat()
        for path, expected in paths.items():
            if bundle._kind(path):
                raise ValueError("Invalid package file")
            info = path.lstat()
            if info.st_nlink != 1:
                raise ValueError("Linked package file")
            with path.open("rb") as source:
                if expected is None:
                    raw = source.read(bundle.MAX_MANIFEST + 1)
                    if len(raw) > bundle.MAX_MANIFEST or json.loads(raw) != manifest:
                        raise ValueError("Changed manifest")
                    source.seek(0)
                actual = bundle._hash(source, bundle.MAX_BYTES)
            if expected is not None and actual != expected:
                raise ValueError("Changed package file")
            self.files[path] = (info, actual)

    def check(self) -> None:
        expected = self.files.keys() | self.directories.keys()
        for path, info in self.directories.items():
            if (not bundle._kind(path) or not os.path.samestat(info, path.lstat())
                    or any(item not in expected for item in path.iterdir())):
                raise ValueError("Unexpected workspace contents")
        for path, (info, digest) in self.files.items():
            current = path.lstat()
            if (bundle._kind(path) or current.st_nlink != 1 or not os.path.samestat(info, current)
                    or current.st_size != digest["size"]):
                raise ValueError("Changed workspace file")
            with path.open("rb") as source:
                if bundle._hash(source, digest["size"]) != digest:
                    raise ValueError("Changed workspace content")

    def close(self) -> None:
        self.check()
        for path in self.files:
            path.unlink()
        for directory in reversed(self.directories):
            directory.rmdir()


class Controller:
    def __init__(self, provider: Production, transaction: Transaction,
                 authorize: Callable[[Candidate], bool]):
        self._provider = provider
        self._profile = provider.profile
        self._transaction = transaction
        self._authorize = authorize

    def _permit(self, candidate: Candidate) -> bool:
        if self._provider.profile != self._profile or candidate.profile != self._profile:
            raise _Denied("rejected", "profile")
        try:
            allowed = self._authorize(candidate)
        except Exception:
            raise _Denied("deferred", "authorization") from None
        if allowed is not True:
            raise _Denied("deferred", "authorization")
        if self._provider.profile != self._profile:
            raise _Denied("rejected", "profile")
        return True

    def _stage(self, candidate: Candidate, package: _Package) -> dict:
        try:
            return self._provider.stage(
                candidate, package.archive, package.path, before_download=self._permit,
            )
        except PackageRejected:
            package.remember_rejection(candidate)
            raise

    def _confirm(self, candidate: Candidate, release: str) -> None:
        if release != candidate.release:
            raise _Denied("rejected", "candidate")
        self._permit(candidate)
        if _remote(lambda: self._provider.recheck(candidate, release)) is not True:
            raise _Denied("rejected", "stale")
        self._permit(candidate)

    def poll(self) -> Result:
        try:
            prior = self._transaction.recover()
        except BlockingIOError:
            return Result("busy", None, None, None)
        except Exception:
            return Result("blocked", None, None, None, "recovery")
        if prior.status != "idle":
            return prior

        package = None
        failure = None
        release = None
        result = None

        def fetch() -> Path:
            nonlocal package, failure
            try:
                if package is not None:
                    raise _Denied("blocked", "unexpected_fetch")
                self._confirm(candidate, release)
                root = self._transaction.root
                if _previously_rejected(root, candidate):
                    raise _Denied("rejected", "previously_rejected")
                if shutil.disk_usage(root).free < candidate.size + bundle.MAX_BYTES:
                    raise _Denied("deferred", "space")
                package = _Package(root)
                manifest = _remote(lambda: self._stage(candidate, package))
                package.capture(candidate, manifest)
                self._confirm(candidate, release)
                package.check()
                self._permit(candidate)
                return package.path
            except _Denied as error:
                failure = error
                raise
            except ValueError:
                failure = _Denied("rejected", "verification")
                raise failure from None
            except Exception:
                failure = _Denied("blocked", "workspace")
                raise failure from None

        def recheck(requested: str) -> bool:
            nonlocal failure
            try:
                self._confirm(candidate, requested)
                return True
            except _Denied as error:
                failure = error
                return False

        try:
            if self._profile.staging is not None or self._provider.profile != self._profile:
                raise _Denied("rejected", "profile")
            candidate = _remote(lambda: self._provider.resolve(fresh=False))
            if (type(candidate) is not Candidate
                    or type(candidate.size) is not int or not 0 < candidate.size <= bundle.MAX_BYTES
                    or type(candidate.artifact_id) is not int or candidate.artifact_id < 1
                    or type(candidate.digest) is not str or not re.fullmatch(bundle.DIGEST, candidate.digest)):
                raise _Denied("rejected", "candidate")
            _remote(candidate.metadata)
            self._permit(candidate)
            release = candidate.release
            result = self._transaction.deploy_lazy(release, fetch, recheck)
            if failure is not None and result.status == "deferred":
                result = replace(result, status=failure.status, reason=failure.reason)
        except _Denied as error:
            result = Result(error.status, release, prior.current, prior.previous, error.reason)
        except BlockingIOError:
            result = Result("busy", release, prior.current, prior.previous)
        except Exception:
            result = Result("blocked", release, prior.current, prior.previous, "transaction")
        finally:
            if package is not None:
                try:
                    package.close()
                except Exception:
                    # Preserve the transaction outcome and leave the workspace for inspection.
                    if result is not None and result.status in {"deferred", "rejected", "unavailable"}:
                        result = replace(result, reason="workspace_retained")
        return result
