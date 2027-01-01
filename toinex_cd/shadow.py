"""Verify a production candidate in isolation and retain only a local observation."""

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import BinaryIO, Literal, NamedTuple
import zipfile

from . import bundle
from .production import Candidate, Production, Rejected
from .transaction import transaction_lock


_MARKER = b"toinex-cd shadow v1\n"


@dataclass(frozen=True, slots=True)
class Result:
    status: Literal["verified", "unchanged", "rejected", "unavailable", "busy"]
    release: str | None = None


def _record(candidate: Candidate) -> bytes:
    # Include every profile field, including settings outside the package manifest.
    identity = asdict(candidate)
    identity["expires"] = candidate.expires.isoformat()
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
    return json.dumps({
        "schema": 1,
        "release": candidate.release,
        "fingerprint": hashlib.sha256(encoded).hexdigest(),
    }, sort_keys=True).encode() + b"\n"


def _check_path(path: Path, *, directory: bool, private: bool = False) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if (stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            or (not directory and info.st_nlink != 1)):
        raise OSError("Unsafe shadow path")
    if private and os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise PermissionError("Shadow root must belong to the controller and be private")
    return True


def _sync(output: BinaryIO, data: bytes) -> None:
    if output.write(data) != len(data):
        raise OSError("Incomplete shadow record")
    output.flush()
    os.fsync(output.fileno())


class _Identity(NamedTuple):
    device: int
    inode: int
    size: int
    sha256: str


def _identity(path: Path, limit: int) -> _Identity:
    if not _check_path(path, directory=False):
        raise OSError("Missing checkpoint file")
    with path.open("rb") as source:
        info = os.fstat(source.fileno())
        if info.st_size > limit:
            raise OSError("Oversized checkpoint file")
        content = bundle._hash(source, limit)
        if content["size"] != info.st_size or not os.path.samestat(info, path.lstat()):
            raise OSError("Checkpoint file changed during inspection")
    return _Identity(info.st_dev, info.st_ino, info.st_size, content["sha256"])


def _proof(archive: _Identity, pending: Path) -> bytes:
    """Bind the checkpoint to the archive verified before the final network call."""
    files = {"artifact.zip": archive, "verified.tmp": _identity(pending, 1024)}
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest().encode()


def _release_entries(archive: Path, release: Path) -> tuple[list[Path], list[Path]]:
    """Check the nested tree against the package, including after a process exit."""
    files = []
    directories = [release]
    if archive.stat().st_size > bundle.MAX_BYTES:
        raise OSError("Oversized shadow archive")
    with zipfile.ZipFile(archive) as package:
        inventory = bundle._inventory(package)
        allowed = {release / name: entry for name, entry in inventory.items()}
        parents = {parent for path in allowed for parent in path.parents}
        for folder in directories:
            for item in folder.iterdir():
                if item in allowed and _check_path(item, directory=False):
                    entry = allowed[item]
                    if item.stat().st_size != entry.file_size:
                        raise OSError("Unexpected shadow file size")
                    with package.open(entry) as expected, item.open("rb") as actual:
                        if bundle._hash(expected, entry.file_size) != bundle._hash(actual, entry.file_size):
                            raise OSError("Unexpected shadow file content")
                    files.append(item)
                elif item in parents and _check_path(item, directory=True):
                    directories.append(item)
                else:
                    raise OSError("Unexpected file in shadow release")
    return files, directories


class Shadow:
    """A single poll under an exclusive lock on a dedicated private state root."""

    def __init__(self, provider: Production, root: Path):
        self.provider = provider
        self.root = Path(root).absolute()
        self._marker = self.root / "shadow.owner"
        self._work = self.root / "shadow.work"
        self._last = self.root / "verified.json"

    def poll(self) -> Result:
        locked = False
        try:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
            _check_path(self.root, directory=True, private=True)
            _check_path(self.root / "transaction.lock", directory=False)
            with transaction_lock(self.root):
                locked = True
                self._claim_root()
                return self._poll()
        except BlockingIOError:
            return Result("unavailable" if locked else "busy")
        except ValueError:
            return Result("rejected")
        except Exception:
            return Result("unavailable")

    def _claim_root(self) -> None:
        if _check_path(self._marker, directory=False):
            with self._marker.open("rb") as marker:
                if marker.read(len(_MARKER) + 1) != _MARKER:
                    raise OSError("Invalid shadow owner marker")
            return
        pending = self.root / "shadow.owner.tmp"
        if any(path.name not in {"transaction.lock", pending.name} for path in self.root.iterdir()):
            raise OSError("Shadow root is not empty")
        if _check_path(pending, directory=False):
            with pending.open("rb") as source:
                prefix = source.read(len(_MARKER) + 1)
            if not _MARKER.startswith(prefix):
                raise OSError("Invalid temporary shadow marker")
            with pending.open("ab") as output:
                _sync(output, _MARKER[len(prefix):])
        else:
            with pending.open("xb") as output:
                _sync(output, _MARKER)
        os.replace(pending, self._marker)

    def _cleanup(self, *, staged: _Identity | None = None, record: bytes | None = None,
                 publish: bool = False) -> None:
        if not _check_path(self._work, directory=True):
            if publish:
                raise OSError("Missing shadow work directory")
            return
        archive = self._work / "artifact.zip"
        pending = self._work / "verified.tmp"
        release = self._work / "release"
        proof = self._work / "ownership"
        entries = set(self._work.iterdir())
        if entries - {archive, pending, release, proof} or (publish and pending not in entries):
            raise OSError("Unexpected shadow work directory contents")
        for item in entries:
            if not _check_path(item, directory=item == release):
                raise OSError("Missing shadow work entry")
        if proof not in entries and (
            (archive in entries and staged is None) or (pending in entries and record is None)
        ):
            # Leave the entire directory in place for inspection on every poll.
            raise OSError("Unconfirmed shadow work files")
        if pending in entries and record is not None:
            with pending.open("rb") as source:
                data = source.read(len(record) + 1)
            if not record.startswith(data) or (publish and data != record):
                raise OSError("Unexpected shadow record")
        files = []
        directories = []
        if release in entries:
            # Only remove package paths, even when recovering after process exit.
            files, directories = _release_entries(archive, release)
        current = _identity(archive, bundle.MAX_BYTES) if archive in entries else None
        if staged is not None and current != staged:
            raise OSError("Verified archive changed")
        if proof in entries:
            if current is None:
                raise OSError("Missing checkpoint archive")
            expected = _proof(current, pending)
            with proof.open("rb") as source:
                if source.read(len(expected) + 1) != expected:
                    raise OSError("Unconfirmed shadow checkpoint")
        # Complete the entire preflight before deleting anything. Never recursively
        # delete paths that were not in the checked inventory.
        for path in files:
            path.unlink()
        for folder in reversed(directories):
            folder.rmdir()
        if archive in entries:
            archive.unlink()
        if proof in entries:
            proof.unlink()
        try:
            if publish:
                os.replace(pending, self._last)
                entries.remove(pending)
        finally:
            if pending in entries:
                pending.unlink()
            self._work.rmdir()

    def _poll(self) -> Result:
        self._cleanup()
        candidate = self.provider.resolve()
        if candidate.profile != self.provider.profile:
            raise Rejected("Profile changed")
        record = _record(candidate)
        if _check_path(self._last, directory=False):
            with self._last.open("rb") as source:
                unchanged = source.read(len(record) + 1) == record
            if unchanged:
                self._recheck(candidate)
                return Result("unchanged", candidate.release)

        self._work.mkdir(mode=0o700)
        staged = None
        created_record = None
        try:
            archive = self._work / "artifact.zip"
            self.provider.stage(candidate, archive, self._work / "release")
            checked = _identity(archive, bundle.MAX_BYTES)
            if checked.size != candidate.size or "sha256:" + checked.sha256 != candidate.digest:
                raise OSError("Archive differs from the verified candidate")
            staged = checked
            self._recheck(candidate)
            pending = self._work / "verified.tmp"
            with pending.open("xb") as output:
                created_record = record
                _sync(output, record)
            proof = _proof(staged, pending)
            with (self._work / "ownership").open("xb") as output:
                _sync(output, proof)
        except (KeyboardInterrupt, SystemExit):
            # An interrupted check must still stop the caller if cleanup is blocked.
            try:
                self._cleanup(staged=staged, record=created_record)
            except Exception:
                pass
            raise
        except Exception:
            self._cleanup(staged=staged, record=created_record)
            raise
        self._cleanup(staged=staged, record=created_record, publish=True)
        return Result("verified", candidate.release)

    def _recheck(self, candidate: Candidate) -> None:
        if self.provider.recheck(candidate, candidate.release) is not True:
            raise Rejected("Candidate changed")
