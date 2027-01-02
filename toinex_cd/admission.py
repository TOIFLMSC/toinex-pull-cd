"""Read a protected, operator-owned decision at each production admission boundary."""

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from .production import Candidate
from .profile import Profile, unique


_LIMIT = 4096
_RELEASE = re.compile(r"[a-f0-9]{40}(?:-[1-9][0-9]*){3}-[a-f0-9]{64}")


def _binding(profile: Profile) -> str:
    if type(profile) is not Profile or profile.staging is not None:
        raise ValueError("Requires a standalone production profile without staging")
    encoded = json.dumps(asdict(profile), sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _rule(profile, mode, release):
    if type(mode) is not str:
        raise ValueError("Invalid admission mode")
    if mode == "exact":
        if not isinstance(release, str) or not _RELEASE.fullmatch(release):
            raise ValueError("Expected a complete release identifier")
    elif mode not in ("automatic", "paused") or release is not None:
        raise ValueError("Unexpected admission rule")
    return {"schema": 1, "profile": _binding(profile), "mode": mode, "release": release}


def decision(profile: Profile, mode: str, release: str | None = None) -> bytes:
    """Encode the operator's choice. Only an external trusted writer may publish it."""
    data = json.dumps(_rule(profile, mode, release), sort_keys=True).encode() + b"\n"
    if len(data) > _LIMIT:
        raise ValueError("Oversized admission decision")
    return data


def _inspect(path: Path, *, directory=False):
    info = path.lstat()
    if (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            or not directory and (info.st_nlink != 1 or not 0 < info.st_size <= _LIMIT)
            or os.name == "posix" and (info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022)):
        raise PermissionError("Unsafe admission path")
    return info


def _read(path: Path) -> dict:
    parent = _inspect(path.parent, directory=True)
    if path.resolve(strict=True) != path:
        raise PermissionError("Noncanonical admission path")
    before = _inspect(path)
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(before, opened):
            raise PermissionError("Admission decision changed")
        data = stream.read(_LIMIT + 1)
        after = _inspect(path)
        if (len(data) != before.st_size or after.st_size != before.st_size
                or before.st_mtime_ns != after.st_mtime_ns or not os.path.samestat(before, after)
                or not os.path.samestat(parent, _inspect(path.parent, directory=True))):
            raise PermissionError("Admission decision changed")
    rule = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    if type(rule) is not dict or type(rule.get("schema")) is not int:
        raise ValueError("Invalid admission decision")
    return rule


@dataclass(frozen=True)
class Admission:
    path: Path
    profile: Profile

    def __post_init__(self):
        _binding(self.profile)
        if not self.path.is_absolute() or ".." in self.path.parts:
            raise ValueError("Expected an absolute admission path")

    def __call__(self, candidate: Candidate) -> bool:
        if type(candidate) is not Candidate or candidate.profile != self.profile:
            return False
        try:
            rule = _read(self.path)
            mode, release = rule["mode"], rule["release"]
            if rule != _rule(self.profile, mode, release):
                return False
            return mode == "automatic" or (mode == "exact" and release == candidate.release)
        except (OSError, ValueError, KeyError, OverflowError, RuntimeError):
            return False
