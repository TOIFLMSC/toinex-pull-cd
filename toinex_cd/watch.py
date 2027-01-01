"""Run outbound shadow checks without loading any deployment adapter."""

import json
import os
from pathlib import Path
import random
import stat
from threading import Event

from .github_app import InstallationTokens, RS256Signer
from .github_http import GitHubHTTP
from .production import Production
from .shadow import Shadow


def load_key(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise PermissionError("Expected a private key file")
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as source:
        opened = os.fstat(source.fileno())
        if (not os.path.samestat(info, opened) or opened.st_nlink != 1
                or (os.name == "posix" and (
                    opened.st_uid not in (0, os.geteuid()) or opened.st_mode & 0o077))):
            raise PermissionError("Unprotected key file")
        data = source.read(65537)
    if not 0 < len(data) <= 65536:
        raise ValueError("Invalid key size")
    return data


def schedule(client, interval, emit, wait, *, jitter=random.random):
    failures = 0
    while True:
        result = client.poll()
        emit(result)
        failures = min(failures + 1, 4) if result.status == "unavailable" else 0
        delay = interval * 2 ** max(0, failures - 1)
        if wait(delay + 6 * jitter()):
            return


def _emit(result):
    print(json.dumps({"mode": "shadow", "status": result.status, "release": result.release}),
          flush=True)


def run(args, profile):
    root = args.state.absolute()
    key = args.key_file.absolute()
    if any(p.resolve().is_relative_to(root.resolve()) for p in (key, args.profile)):
        raise ValueError("State must be separate from credentials and configuration")
    tokens = InstallationTokens(args.client_id, args.installation_id,
                                profile.repository_id, RS256Signer(lambda: load_key(key)))
    client = Shadow(Production(profile, GitHubHTTP(tokens)), root)
    if not args.watch:
        result = client.poll()
        _emit(result)
        return 0 if result.status in ("verified", "unchanged") else 1
    try:
        schedule(client, profile.poll_seconds, _emit, Event().wait)
    except KeyboardInterrupt:
        return 130
    return 0
