"""Stream a frozen snapshot through age and restore it into a private quarantine."""

import ctypes
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import unicodedata
from contextlib import contextmanager
from functools import wraps
from pathlib import Path

MARKER = ".restore-quarantine"
MAX_ENTRIES = 100_000
MAX_BYTES = 1024 ** 4
MAX_INVENTORY = 32 * 1024 ** 2
MAX_CIPHERTEXT = MAX_BYTES + MAX_INVENTORY + 512 * 1024 ** 2
MAX_LINE = 4096
CHUNK = 1024 ** 2
AGE_TIMEOUT = 6 * 3600
SLUG = r"[a-z0-9]+(?:[-_][a-z0-9]+)*"
HEX = r"[0-9a-f]{64}"


def _header(project, environment, snapshot_id):
    for value in (project, environment):
        if type(value) is not str or len(value) > 128 or not re.fullmatch(SLUG, value):
            raise ValueError("invalid backup scope")
    if type(snapshot_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", snapshot_id):
        raise ValueError("invalid snapshot ID")
    return dict(format="snapshot-v1", project=project, environment=environment,
                snapshot_id=snapshot_id)


def _path(path):
    if not path.name or ".." in path.parts or path.is_reserved():
        raise ValueError("invalid backup location")
    path = path.absolute()
    if os.name == "nt" and (path.drive.startswith("\\\\") or any(
            ":" in part or part.endswith((" ", ".")) for part in path.parts[1:])):
        raise ValueError("invalid Windows backup location")
    for parent in reversed(path.parents):
        _kind(parent, directory=True)
    return path


def _kind(path, directory=None):
    info = path.lstat()
    folder = stat.S_ISDIR(info.st_mode)
    if (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not (folder or stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            or directory is not None and directory != folder):
        raise ValueError("invalid backup file type")
    return folder


def _target(path):
    path = _path(path)
    try:
        path.lstat()
    except FileNotFoundError:
        return path
    raise ValueError("backup target already exists")


def _publish(source, target):
    # POSIX rename alone can replace a concurrently created empty directory.
    if os.name == "nt":
        source.rename(target)
        return
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
                       ctypes.c_uint]
    at_fdcwd = -100
    rename_noreplace = 1
    if rename(at_fdcwd, os.fsencode(source), at_fdcwd, os.fsencode(target), rename_noreplace):
        raise OSError(ctypes.get_errno(), "cannot publish backup")


def _key(path, identity):
    path = _path(path)
    _kind(path, directory=False)
    with path.open("rb") as stream:
        data = stream.read(16385)
    if len(data) > 16384 or not data.isascii():
        raise ValueError("invalid age key file")
    lines = [line for line in data.splitlines() if line and not line.startswith(b"#")]
    pattern = (rb"AGE-SECRET-KEY-1[0-9A-Z]{58}" if identity else rb"age1[0-9a-z]{58}")
    if len(lines) != 1 or not re.fullmatch(pattern, lines[0]):
        raise ValueError("expected one age X25519 key")
    return path


def _command(args):
    executable = shutil.which("age")
    if not executable or not Path(executable).is_absolute():
        raise ValueError("age executable unavailable")
    return [executable, *args]


@contextmanager
def _age(args, *, stdin, stdout):
    env = {key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "TEMP", "TMP")
           if os.name == "nt" and key in os.environ}
    with subprocess.Popen(_command(args), stdin=stdin, stdout=stdout,
                          stderr=subprocess.DEVNULL, env=env) as process:
        timer = threading.Timer(AGE_TIMEOUT, process.kill)
        timer.start()
        try:
            yield process
            if process.stdin:
                process.stdin.close()
            if process.wait():
                raise ValueError("age operation failed")
        finally:
            timer.cancel()
            process.kill()
            timer.join()


def _encode(record):
    return json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"


def _read(stream):
    raw = stream.readline(MAX_LINE + 1)
    if len(raw) > MAX_LINE or not raw.endswith(b"\n"):
        raise ValueError("invalid backup record length")
    record = json.loads(raw.decode("utf-8"))
    if _encode(record) != raw:
        raise ValueError("noncanonical backup record")
    return record


def _validate_name(name):
    if (type(name) is not str or len(name.encode()) > 1024
            or unicodedata.normalize("NFC", name) != name):
        raise ValueError("invalid snapshot path")
    for part in name.split("/"):
        stem = part.split(".", 1)[0].rstrip().casefold()
        if (not part or len(part.encode()) > 255 or part.endswith((" ", "."))
                or re.search(r'[<>:"\\|?*~\x00-\x1f\x7f]', part)
                or re.fullmatch(r"con|prn|aux|nul|conin\$|conout\$|clock\$|(?:com|lpt)[0-9¹²³]", stem)):
            raise ValueError("unsafe snapshot path")


class _Inventory:
    def __init__(self):
        self.records = []
        self.directories = {""}
        self.names = {MARKER}
        self.size = 0
        self.length = 0

    def add(self, record):
        if type(record) is not list or len(record) != 3:
            raise ValueError("invalid inventory entry")
        name, size, digest = record
        _validate_name(name)
        if name.casefold() in self.names or name.rpartition("/")[0] not in self.directories:
            raise ValueError("duplicate path or missing directory")
        self.names.add(name.casefold())
        if size is None and digest is None:
            self.directories.add(name)
        elif (type(size) is int and size >= 0 and type(digest) is str
              and re.fullmatch(HEX, digest)):
            self.size += size
        else:
            raise ValueError("invalid file record")
        self.length += len(_encode(record))
        if (len(self.records) >= MAX_ENTRIES or self.size > MAX_BYTES
                or self.length > MAX_INVENTORY):
            raise ValueError("snapshot exceeds backup limits")
        self.records.append(record)


def _copy(stream, limit, output=None):
    digest = hashlib.sha256()
    size = 0
    while chunk := stream.read(min(CHUNK, limit - size + 1)):
        size += len(chunk)
        if size > limit:
            raise ValueError("backup size exceeded")
        digest.update(chunk)
        if output is not None:
            output.write(chunk)
    return size, digest.hexdigest()


def _inventory(source):
    inventory = _Inventory()
    pending = [source]
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                path = Path(entry.path)
                name = path.relative_to(source).as_posix()
                if _kind(path):
                    inventory.add([name, None, None])
                    pending.append(path)
                else:
                    with path.open("rb") as stream:
                        size, digest = _copy(stream, MAX_BYTES - inventory.size)
                    inventory.add([name, size, digest])
    if not inventory.records:
        raise ValueError("empty snapshot")
    return inventory


def _pack(source, header, inventory, stream):
    stream.write(_encode(header))
    for record in inventory.records:
        stream.write(_encode(record))
    stream.write(b"null\n")
    for name, size, digest in inventory.records:
        if size is not None:
            path = source / name
            _kind(path, directory=False)
            with path.open("rb") as file:
                if _copy(file, size, stream) != (size, digest):
                    raise ValueError("snapshot changed during encryption")


def _unpack(stream, header, staging):
    if _read(stream) != header:
        raise ValueError("backup scope mismatch")
    inventory = _Inventory()
    while (record := _read(stream)) is not None:
        inventory.add(record)
    if not inventory.records:
        raise ValueError("empty snapshot")
    for name, size, expected in inventory.records:
        path = staging / name
        if size is None:
            path.mkdir(mode=0o700)
            continue
        digest = hashlib.sha256()
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "wb") as file:
            remaining = size
            while remaining:
                chunk = stream.read(min(CHUNK, remaining))
                if not chunk:
                    raise ValueError("truncated snapshot")
                digest.update(chunk)
                file.write(chunk)
                remaining -= len(chunk)
        if digest.hexdigest() != expected:
            raise ValueError("snapshot file hash mismatch")
    if stream.read(1):
        raise ValueError("trailing snapshot data")


def _safe_errors(operation):
    """Keep paths, key material and decoder input out of public error messages."""
    @wraps(operation)
    def checked(*args, **kwargs):
        try:
            return operation(*args, **kwargs)
        except (OSError, ValueError, RuntimeError, AttributeError, OverflowError,
                subprocess.SubprocessError) as error:
            if type(error) is ValueError:
                raise
            raise ValueError("backup operation failed") from None
    return checked


@_safe_errors
def seal(source: Path, output: Path, recipient: Path, *, project: str,
         environment: str, snapshot_id: str) -> str:
    """Encrypt a read-only, consistent snapshot into a new file."""
    header = _header(project, environment, snapshot_id)
    source = _path(source)
    _kind(source, directory=True)
    output = _target(output)
    recipient = _key(recipient, identity=False)
    if output.is_relative_to(source) or recipient.is_relative_to(source):
        raise ValueError("backup locations overlap")
    inventory = _inventory(source)
    fd, name = tempfile.mkstemp(dir=output.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w+b") as ciphertext:
            with _age(["-R", str(recipient)], stdin=subprocess.PIPE, stdout=ciphertext) as age:
                _pack(source, header, inventory, age.stdin)
            ciphertext.seek(0)
            size, digest = _copy(ciphertext, MAX_CIPHERTEXT)
            if not size:
                raise ValueError("empty ciphertext")
            os.fsync(ciphertext.fileno())
        _publish(temporary, output)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return "sha256:" + digest


@_safe_errors
def restore(archive: Path, destination: Path, identity: Path, *, project: str,
            environment: str, snapshot_id: str, digest: str) -> None:
    """Verify trusted metadata and publish a fresh quarantine after age succeeds."""
    header = _header(project, environment, snapshot_id)
    if type(digest) is not str or not re.fullmatch("sha256:" + HEX, digest):
        raise ValueError("invalid ciphertext digest")
    archive = _path(archive)
    _kind(archive, directory=False)
    destination = _target(destination)
    identity = _key(identity, identity=True)
    staging = Path(tempfile.mkdtemp(dir=destination.parent))
    try:
        (staging / MARKER).touch(mode=0o600, exist_ok=False)
        with tempfile.TemporaryFile(dir=destination.parent) as ciphertext:
            with archive.open("rb") as stream:
                size, actual = _copy(stream, MAX_CIPHERTEXT, ciphertext)
            if not size or "sha256:" + actual != digest:
                raise ValueError("ciphertext digest mismatch")
            ciphertext.seek(0)
            with _age(["-d", "-i", str(identity)], stdin=ciphertext,
                      stdout=subprocess.PIPE) as age:
                _unpack(age.stdout, header, staging)
        _publish(staging, destination)
    except BaseException:
        shutil.rmtree(staging)
        raise
