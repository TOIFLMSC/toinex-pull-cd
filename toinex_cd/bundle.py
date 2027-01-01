"""Build and verify a GitHub Actions release directory."""

import hashlib
import json
import os
import re
import shutil
import stat
import zipfile
import zlib
from pathlib import Path

MANIFEST = "manifest.json"
MAX_ENTRIES = 4096
MAX_BYTES = 256 * 1024 * 1024
MAX_MANIFEST = 2 * 1024 * 1024
MAX_PATH = 240
DIGEST = r"sha256:[0-9a-f]{64}"
METADATA = {
    "schema", "project", "repository_id", "sha", "run_id", "run_attempt",
    "os", "controller", "dependencies",
}
RESERVED = {"con", "prn", "aux", "nul", "clock$", "conin$", "conout$"}
PRIVATE_NAMES = {
    "backup", "backups", "credentials", "data", "db", "keys", "logs", "media",
    "models", "private", "secrets", "sessions", "snapshots", "uploads", "weights",
    "private-catalog", "user-data", "user-config",
    "config.local", "settings.local", "service-account", "token", "tokens",
    "session", "secret", "credential", "password", "passwords", "api-key",
    "private-key", "user-settings", "local-settings", "local-config", "catalog-private",
}
PRIVATE_SUFFIXES = {
    "bak", "backup", "db", "db3", "sqlite", "sqlite3", "duckdb", "mdb", "dbf",
    "session", "journal", "wal", "shm", "log", "dump", "env", "key", "pem",
    "sqlitedb", "sqlite2", "db4", "db-backup", "bkp", "old", "save", "safetensor",
    "p12", "pfx", "ppk", "jks", "kdbx", "crt", "cer", "der", "pt", "pth",
    "onnx", "bin", "safetensors", "gguf", "ckpt", "h5", "tflite", "weights",
    "jpg", "jpeg", "png", "gif", "webp", "avif", "bmp", "tif", "tiff", "heic",
    "mp3", "wav", "flac", "aac", "ogg", "opus", "m4a", "mp4", "mkv", "mov",
    "avi", "webm", "m4v", "zip", "tar", "gz", "bz2", "xz", "7z", "rar", "zst",
}


def _metadata(values: dict) -> None:
    if type(values) is not dict or values.keys() != METADATA:
        raise ValueError("invalid manifest fields")
    for key in ("schema", "repository_id", "run_id", "run_attempt"):
        if type(values[key]) is not int or values[key] < 1:
            raise ValueError(f"invalid {key}")
    if values["schema"] != 1:
        raise ValueError("unsupported manifest schema")
    patterns = {
        "project": r"[a-z0-9]+(?:[-_][a-z0-9]+)*",
        "sha": r"[0-9a-f]{40}",
        "os": r"linux|windows",
        "controller": r"1\.0\.0",
        "dependencies": DIGEST,
    }
    for key, pattern in patterns.items():
        if type(values[key]) is not str or not re.fullmatch(pattern, values[key]):
            raise ValueError(f"invalid {key}")


def _part(name: str) -> None:
    if (not re.fullmatch(r"[A-Za-z0-9_@+-][A-Za-z0-9_@.+-]*", name)
            or name.endswith(".")):
        raise ValueError("unsafe release path")
    lower = name.lower()
    stem = lower.split(".", 1)[0]
    if stem in RESERVED or re.fullmatch(r"(?:com|lpt)[0-9]", stem):
        raise ValueError("reserved Windows path")
    normalized = lower.replace("_", "-")
    if (stem in PRIVATE_NAMES or normalized in PRIVATE_NAMES
            or normalized.rsplit(".", 1)[0] in PRIVATE_NAMES
            or re.fullmatch(r"id[-_](?:rsa|dsa|ecdsa|ed25519)(?:\..*)?", lower)
            or re.search(r"\.(?:sqlite3?|db|session|log)(?:[.-]|$)", lower)
            or lower.rsplit(".", 1)[-1] in PRIVATE_SUFFIXES):
        raise ValueError("private or runtime release path")


class _Paths:
    """Track implicit parents too, so Windows aliases fail on both hosts."""

    def __init__(self):
        self.entries = set()
        self.nodes = {}

    def add(self, name: str, directory: bool) -> None:
        if len(name) > MAX_PATH or name in self.entries:
            raise ValueError("duplicate or oversized release path")
        self.entries.add(name)
        parts = name.split("/")
        for index, part in enumerate(parts, 1):
            _part(part)
            prefix = "/".join(parts[:index])
            node = (prefix, directory or index < len(parts))
            if self.nodes.setdefault(prefix.lower(), node) != node:
                raise ValueError("release path collision")
            if len(self.nodes) > MAX_ENTRIES:
                raise ValueError("too many release entries")


def _kind(path: Path) -> bool:
    info = path.lstat()
    if (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
        raise ValueError("links and special files are forbidden")
    return stat.S_ISDIR(info.st_mode)


def _hash(stream, limit: int, output=None) -> dict:
    digest = hashlib.sha256()
    size = 0
    while chunk := stream.read(1024 * 1024):
        size += len(chunk)
        if size > limit:
            raise ValueError("release size limit exceeded")
        digest.update(chunk)
        if output is not None:
            output.write(chunk)
    return {"size": size, "sha256": digest.hexdigest()}


def build(source: Path, manifest: dict) -> None:
    """Seal a dedicated upload directory. The caller supplies only metadata."""
    _metadata(manifest)
    if not _kind(source):
        raise ValueError("expected a source directory")
    paths = _Paths()
    paths.add(MANIFEST, False)
    files = {}
    remaining = MAX_BYTES
    pending = [source]
    while pending:
        for path in pending.pop().iterdir():
            directory = _kind(path)
            name = path.relative_to(source).as_posix()
            paths.add(name, directory)
            if directory:
                pending.append(path)
                continue
            with path.open("rb") as stream:
                files[name] = _hash(stream, remaining)
            remaining -= files[name]["size"]
    if not files:
        raise ValueError("empty release")
    encoded = json.dumps({**manifest, "files": files}, sort_keys=True).encode() + b"\n"
    if len(encoded) > min(MAX_MANIFEST, remaining):
        raise ValueError("manifest exceeds size limit")
    target = source / MANIFEST
    output = target.open("xb")
    try:
        with output:
            output.write(encoded)
    except BaseException:
        target.unlink()
        raise


def _unique_pairs(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate manifest key")
    return result


def _inventory(bundle: zipfile.ZipFile) -> dict:
    entries = bundle.infolist()
    if len(entries) > MAX_ENTRIES or sum(e.file_size for e in entries) > MAX_BYTES:
        raise ValueError("oversized ZIP")
    paths = _Paths()
    files = {}
    for entry in entries:
        name = entry.orig_filename
        directory = name.endswith("/")
        mode = stat.S_IFMT(entry.external_attr >> 16)
        expected_mode = stat.S_IFDIR if directory else stat.S_IFREG
        if (name != entry.filename or mode not in (0, expected_mode)
                or entry.external_attr & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or entry.flag_bits & 1
                or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
            raise ValueError("unsupported ZIP entry")
        if directory:
            if entry.file_size or entry.CRC:
                raise ValueError("nonempty ZIP directory entry")
            paths.add(name[:-1], True)
            with bundle.open(entry) as stream:
                stream.read(1)
        else:
            paths.add(name, False)
            files[name] = entry
    if MANIFEST not in files or len(files) < 2 or files[MANIFEST].file_size > MAX_MANIFEST:
        raise ValueError("missing or oversized manifest or empty release")
    return files


def _read_manifest(bundle, entries, expected):
    raw = bundle.read(entries[MANIFEST])
    manifest = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    if type(manifest) is not dict:
        raise ValueError("invalid manifest")
    metadata = manifest.copy()
    files = metadata.pop("files", None)
    _metadata(metadata)
    if metadata != expected:
        raise ValueError("release metadata mismatch")
    if type(files) is not dict or files.keys() != entries.keys() - {MANIFEST}:
        raise ValueError("release inventory mismatch")
    for name, record in files.items():
        if (type(record) is not dict or record.keys() != {"size", "sha256"}
                or type(record["size"]) is not int or record["size"] != entries[name].file_size
                or type(record["sha256"]) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", record["sha256"])):
            raise ValueError("invalid file record")
    return manifest, hashlib.sha256(raw).hexdigest()


def _extract(bundle, entries, destination, manifest, manifest_hash):
    destination.mkdir(mode=0o700)
    try:
        if os.name == "posix":
            destination.chmod(0o700)
        created = {destination}
        for name, entry in entries.items():
            path = destination / name
            directory = destination
            for part in name.split("/")[:-1]:
                directory /= part
                if directory not in created:
                    directory.mkdir(mode=0o700)
                    if os.name == "posix":
                        directory.chmod(0o700)
                    created.add(directory)
            with bundle.open(entry) as stream, path.open("xb") as output:
                actual = _hash(stream, entry.file_size, output)
            if name == MANIFEST and actual["sha256"] != manifest_hash:
                raise ValueError("release manifest changed")
            if name != MANIFEST and actual != manifest["files"][name]:
                raise ValueError("release file mismatch")
            if os.name == "posix":
                path.chmod(0o600)
    except BaseException:
        shutil.rmtree(destination)
        raise


def verify_extract(archive: Path, destination: Path, digest: str, expected: dict) -> dict:
    """Verify a downloaded ZIP and create a fresh, private release directory."""
    _metadata(expected)
    if type(digest) is not str or not re.fullmatch(DIGEST, digest):
        raise ValueError("invalid GitHub digest")
    if _kind(archive) or not _kind(destination.parent):
        raise ValueError("invalid archive or destination parent")
    with archive.open("rb") as source:
        if "sha256:" + _hash(source, MAX_BYTES)["sha256"] != digest:
            raise ValueError("GitHub artifact digest mismatch")
        source.seek(0)
        try:
            with zipfile.ZipFile(source) as bundle:
                entries = _inventory(bundle)
                manifest, manifest_hash = _read_manifest(bundle, entries, expected)
                _extract(bundle, entries, destination, manifest, manifest_hash)
                return manifest
        except (zipfile.BadZipFile, EOFError, RuntimeError, NotImplementedError,
                RecursionError, OverflowError, zlib.error) as error:
            raise ValueError("invalid release ZIP") from error
        except FileExistsError as error:
            raise ValueError("destination already exists") from error
