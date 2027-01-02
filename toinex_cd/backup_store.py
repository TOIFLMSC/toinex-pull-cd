"""Publish sealed snapshots through an operator-configured rclone remote."""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from .backup import MAX_CIPHERTEXT


class StoreError(RuntimeError):
    """Storage errors never carry provider output, command lines or credentials."""


def _slug(value):
    return (isinstance(value, str) and len(value) <= 128
            and re.fullmatch(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", value))


@dataclass(frozen=True)
class ObjectRef:
    project: str
    environment: str
    kind: str
    snapshot_id: str
    digest: str
    size: int

    def __post_init__(self):
        if (not _slug(self.project) or not _slug(self.environment)
                or self.kind not in ("nightly", "predeploy")
                or not re.fullmatch(r"[a-f0-9]{32}", self.snapshot_id)
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", self.digest)
                or type(self.size) is not int or not 0 < self.size <= MAX_CIPHERTEXT):
            raise ValueError("Invalid backup reference")

    def key(self):
        return (f"{self.project}/{self.environment}/{self.kind}/"
                f"{self.snapshot_id}-{self.digest[7:]}.age")


def _regular(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise StoreError("Expected a regular file")
    return info


def _verify(file, ref):
    if _regular(file).st_size != ref.size:
        raise StoreError("Backup size mismatch")
    with file.open("rb") as stream:
        if stream.readline(32) != b"age-encryption.org/v1\n":
            raise StoreError("Expected a binary age object")
        stream.seek(0)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != ref.digest[7:]:
        raise StoreError("Backup integrity mismatch")


def _stage(source, destination, ref):
    if _regular(source).st_size != ref.size:
        raise StoreError("Backup size mismatch")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(source, flags | getattr(os, "O_BINARY", 0)), "rb") as reader:
        if not stat.S_ISREG(os.fstat(reader.fileno()).st_mode):
            raise StoreError("Invalid source")
        with destination.open("xb") as writer:
            left = ref.size
            while left:
                part = reader.read(min(left, 1024 * 1024))
                if not part:
                    raise StoreError("Incomplete backup")
                writer.write(part)
                left -= len(part)
            if reader.read(1):
                raise StoreError("Unexpected backup data")
    _verify(destination, ref)


class RcloneStore:
    """Use one private, dedicated config and an explicitly pinned backend type."""

    def __init__(self, executable: Path, config: Path, remote: str, prefix: str, backend: str):
        if (not executable.is_absolute() or not config.is_absolute()
                or not re.fullmatch(r"[A-Za-z][a-zA-Z0-9_-]+", remote)
                or not all(_slug(part) for part in prefix.split("/"))
                or not re.fullmatch(r"[a-z0-9]+", backend)):
            raise ValueError("Invalid storage settings")
        self.executable = executable
        self.config = config
        self.remote = remote
        self.prefix = prefix
        self.backend = backend

    def _run(self, command, *args, stdout):
        safe = {k: v for k, v in os.environ.items()
                if k.upper() in {"SYSTEMROOT", "WINDIR", "TEMP", "TMP", "SYSTEMDRIVE"}}
        try:
            proc = subprocess.run(
                [str(self.executable), command, *args, "--config", str(self.config),
                 "--ask-password=false", "--retries", "1", "--low-level-retries", "2",
                 "--timeout", "60s", "--contimeout", "15s"],
                env=safe, cwd=self.config.parent, timeout=30 if command == "listremotes" else 1800,
                stdin=subprocess.DEVNULL, stdout=stdout, stderr=subprocess.DEVNULL, check=True,
            )
            return proc.stdout
        except (OSError, subprocess.SubprocessError):
            pass
        raise StoreError("Backup transport unavailable")

    def check_backend(self):
        info = _regular(self.config)
        if os.name == "posix" and (info.st_mode & 0o077 or info.st_uid not in (0, os.geteuid())):
            raise StoreError("Unprotected backup configuration")
        raw = self._run("listremotes", "--json", stdout=subprocess.PIPE)
        try:
            remotes = json.loads(raw)
            if isinstance(remotes, list):
                matches = [r for r in remotes if r["name"].casefold() == self.remote.casefold()]
                if (len(matches) == 1 and matches[0]["name"] == self.remote
                        and matches[0]["type"] == self.backend and matches[0]["source"] == "file"):
                    return self.backend
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            pass
        raise StoreError("Unexpected backup backend")

    def _name(self, ref):
        return f"{self.remote}:{self.prefix}/{ref.key()}"

    def _read_back(self, ref, path):
        with path.open("xb") as output:
            self._run("cat", self._name(ref), "--count", str(ref.size + 1), stdout=output)
            output.flush()
            os.fsync(output.fileno())
        _verify(path, ref)

    def publish(self, archive: Path, ref: ObjectRef):
        archive = archive.absolute()
        with tempfile.TemporaryDirectory(dir=archive.parent) as work:
            staged = Path(work) / "upload.age"
            _stage(archive, staged, ref)
            self.check_backend()
            self._run("copyto", str(staged), self._name(ref), "--immutable", "--ignore-existing",
                      "--no-update-modtime", stdout=subprocess.DEVNULL)
            staged.unlink()
            self._read_back(ref, Path(work) / "check.age")

    def fetch(self, ref: ObjectRef, destination: Path):
        destination = destination.absolute()
        if os.path.lexists(destination):
            raise FileExistsError("Backup destination exists")
        self.check_backend()
        with tempfile.TemporaryDirectory(dir=destination.parent) as work:
            checked = Path(work) / "download.age"
            self._read_back(ref, checked)
            # Windows rename and POSIX link both fail if another process claimed the path.
            if os.name == "nt":
                checked.rename(destination)
            else:
                os.link(checked, destination)
