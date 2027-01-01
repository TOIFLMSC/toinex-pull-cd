"""Durable, single-installation deployment transactions."""

from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
import os
from pathlib import Path
import re
import sqlite3
from typing import Protocol


class Adapter(Protocol):
    """Trusted local operations. See docs/transaction.md for the isolation contract."""

    def current(self) -> str | None: ...
    def running(self) -> bool: ...
    def prepare(self, release: str, package: Path) -> None: ...
    def can_stop(self) -> bool: ...
    def owns_process(self, release: str) -> bool: ...
    def start_probe(self, release: str) -> None: ...
    def probe_ready(self, release: str) -> bool: ...
    def stop_probe(self, release: str) -> bool: ...
    def compatible(self, release: str) -> bool: ...
    def stop(self) -> bool: ...
    def snapshot(self, release: str) -> None: ...
    def migrate(self, release: str) -> None: ...
    def verify_candidate(self, release: str) -> None: ...
    def apply(self, release: str) -> None: ...
    def switch(self, release: str | None) -> None: ...
    def verify(self, release: str | None) -> None: ...
    def restore(self, release: str) -> None: ...
    def startable(self, release: str) -> bool: ...
    def start(self) -> None: ...
    def healthy(self, release: str) -> bool: ...


@dataclass(frozen=True)
class Result:
    status: str
    release: str | None
    current: str | None
    previous: str | None
    reason: str | None = None


_RELEASE = re.compile(r"[0-9a-f]{40}(?:-[1-9][0-9]*){3}-[0-9a-f]{64}")
_ALLOWED = {"idle", "admitted", "starting", "returning", "restarting", "deployed", "rolled_back", "deferred"}
_PHASES = _ALLOWED | {"stopping", "preparing", "switching", "probing", "manual", "manual_switch", "reverting", "blocked"}


@contextmanager
def transaction_lock(root: Path) -> Iterator[None]:
    """Exclusive, nonblocking, released by the OS even on process exit."""
    with (root / "transaction.lock").open("a+b") as handle:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                if exc.errno != 13:
                    raise
                raise BlockingIOError("transaction busy") from exc
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


@dataclass(frozen=True)
class _Entry:
    release: str | None
    current: str | None
    previous: str | None
    running: bool
    phase: str
    reason: str | None = None

    def result(self) -> Result:
        return Result(self.phase, self.release, self.current, self.previous, self.reason)


def _confirmed(value: bool) -> bool:
    if type(value) is not bool:
        raise RuntimeError("indeterminate adapter response")
    return value


class Transaction:
    def __init__(self, root: Path, adapter: Adapter):
        self.root = Path(root).resolve()
        self.adapter = adapter
        self.path = self.root / "transaction.sqlite3"

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=5)

    def initialize(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        with transaction_lock(self.root):
            current = self.adapter.current()
            if current is not None and (not isinstance(current, str) or not current):
                raise ValueError("invalid initial release")
            sha = current.split("-")[0] if current else ""
            initial_sha = sha if re.fullmatch(r"[0-9a-f]{40}", sha) else None
            self.path.touch(exist_ok=False)
            with closing(self._connect()) as db, db:
                db.execute("""
                    CREATE TABLE attempts (
                        id INTEGER PRIMARY KEY, sha TEXT UNIQUE, release TEXT,
                        current TEXT, previous TEXT, running INTEGER NOT NULL,
                        phase TEXT NOT NULL, reason TEXT
                    )
                """)
                db.execute(
                    "INSERT INTO attempts (sha, current, running, phase) VALUES (?, ?, 0, 'idle')",
                    (initial_sha, current),
                )

    def _read(self, db: sqlite3.Connection) -> _Entry:
        row = db.execute("""
            SELECT release, current, previous, running, phase, reason
            FROM attempts ORDER BY id DESC LIMIT 1
        """).fetchone()
        if not row or row[3] not in (0, 1) or row[4] not in _PHASES:
            raise ValueError("invalid transaction journal")
        entry = _Entry(*row)
        if entry.phase != "idle" and not _RELEASE.fullmatch(entry.release or ""):
            raise ValueError("invalid journal release")
        if entry.phase in {"admitted", "starting", "deployed"} and entry.current != entry.release:
            raise ValueError("inconsistent admission")
        return entry

    def _save(self, db: sqlite3.Connection, entry: _Entry) -> _Entry:
        with db:
            cursor = db.execute("""
                UPDATE attempts SET current=?, previous=?, phase=?, reason=?
                WHERE id=(SELECT max(id) FROM attempts) AND release=?
            """, (entry.current, entry.previous, entry.phase, entry.reason, entry.release))
            if cursor.rowcount != 1:
                raise ValueError("missing transaction")
        return entry

    def allowed_release(self) -> str | None:
        with closing(self._connect()) as db:
            entry = self._read(db)
            return entry.current if entry.phase in _ALLOWED else None

    def recover(self) -> Result:
        """Reconcile an interrupted operation without calling the provider."""
        return self._cycle()

    def deploy(self, release: str, package: Path, recheck: Callable[[str], bool]) -> Result:
        if not _RELEASE.fullmatch(release):
            raise ValueError("invalid release identifier")
        return self._cycle(release, Path(package), recheck)

    def rollback(self, expected_current: str) -> Result:
        if not _RELEASE.fullmatch(expected_current):
            raise ValueError("invalid current release")
        return self._cycle(expected_current=expected_current)

    def _cycle(self, release=None, package=None, recheck=None, expected_current=None) -> Result:
        with transaction_lock(self.root), closing(self._connect()) as db:
            db.execute("PRAGMA synchronous=FULL")
            entry = self._read(db)
            if entry.phase == "blocked":
                return self._hold(entry)
            if entry.phase in {"admitted", "starting", "returning", "restarting"}:
                return self._finish(db, entry)
            if entry.phase == "manual":
                return self._cancel_manual(db, entry, "interrupted")
            if entry.phase in {"manual_switch", "reverting"}:
                return self._return_code(db, entry)
            if entry.phase in {"stopping", "preparing", "switching", "probing"}:
                if not entry.reason:
                    entry = replace(entry, reason="interrupted")
                return self._rollback(db, entry)
            if expected_current is not None:
                if entry.current != expected_current or not entry.previous:
                    return Result("deferred", expected_current, entry.current, entry.previous,
                                  "rollback_unavailable")
                if not _confirmed(self.adapter.can_stop()):
                    return Result("deferred", expected_current, entry.current, entry.previous, "busy")
                running = _confirmed(self.adapter.running())
                with db:
                    db.execute("""
                        INSERT INTO attempts (release, current, previous, running, phase)
                        VALUES (?, ?, ?, ?, 'manual')
                    """, (expected_current, entry.current, entry.previous, running))
                return self._manual(db, self._read(db))
            if release is None:
                return Result("idle", None, entry.current, entry.previous)
            if self._seen(db, entry, release):
                return Result("duplicate", release, entry.current, entry.previous)
            return self._deploy(db, entry, release, package, recheck)

    def _seen(self, db, entry, release):
        sha = release[:40]
        if entry.current and entry.current.split("-")[0] == sha:
            return True
        return db.execute("SELECT 1 FROM attempts WHERE sha=?", (sha,)).fetchone() is not None

    def _deploy(self, db, prior, release, package, recheck):
        adapter = self.adapter
        deferred = Result("deferred", release, prior.current, prior.previous, "busy")
        if not _confirmed(adapter.can_stop()):
            return deferred
        adapter.prepare(release, package)
        if not _confirmed(adapter.can_stop()):
            return deferred
        try:
            if not _confirmed(recheck(release)):
                return replace(deferred, reason="stale")
        except Exception:
            return replace(deferred, reason="recheck")
        running = _confirmed(adapter.running())
        current = adapter.current()
        entry = _Entry(release, prior.current, prior.previous, running, "stopping")
        with db:
            db.execute("""
                INSERT INTO attempts (sha, release, current, previous, running, phase)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (release[:40], release, prior.current, prior.previous, running, entry.phase))
        if current != prior.current or (running and prior.current is None):
            return self._block(db, entry, "unexpected_current")
        try:
            if running and not self._owns(prior.current):
                raise RuntimeError("unexpected process")
            if running and not _confirmed(adapter.stop()):
                if _confirmed(adapter.running()) and self._owns(prior.current):
                    with db:
                        db.execute("DELETE FROM attempts WHERE sha=?", (release[:40],))
                    return deferred
                raise RuntimeError("inconsistent stop")
            self._require_stopped()
        except Exception:
            return self._rollback(db, replace(entry, reason="stopping"))

        entry = self._save(db, replace(entry, phase="preparing"))
        try:
            adapter.snapshot(release)
            adapter.migrate(release)
            adapter.verify_candidate(release)
            if not _confirmed(recheck(release)):
                raise RuntimeError("stale release")
            self._require_stopped()
        except Exception:
            return self._rollback(db, replace(entry, reason="preparing"))

        entry = self._save(db, replace(entry, phase="switching"))
        try:
            adapter.apply(release)
            adapter.switch(release)
            self._verify(release)
        except Exception:
            return self._rollback(db, replace(entry, reason="switching"))
        entry = self._save(db, replace(entry, phase="probing"))
        try:
            if running:
                self._probe(release)
            self._require_stopped()
            if adapter.current() != release or not _confirmed(recheck(release)):
                raise RuntimeError("stale release")
        except Exception:
            return self._rollback(db, replace(entry, reason="probing"))
        admitted = replace(entry, phase="admitted", current=release, previous=prior.current)
        return self._finish(db, self._save(db, admitted))

    def _probe(self, release):
        self.adapter.start_probe(release)
        if not _confirmed(self.adapter.probe_ready(release)):
            raise RuntimeError("probe failed")
        if not _confirmed(self.adapter.stop_probe(release)):
            raise RuntimeError("probe still active")

    def _owns(self, release):
        return bool(release and self.adapter.current() == release
                    and _confirmed(self.adapter.owns_process(release)))

    def _require_stopped(self):
        if _confirmed(self.adapter.running()):
            raise RuntimeError("writers still active")

    def _verify(self, release):
        self._require_stopped()
        if self.adapter.current() != release:
            raise RuntimeError("unexpected release pointer")
        self.adapter.verify(release)

    def _retry_recovery(self, db, entry):
        # Preserve the durable intent and allow one reconciliation on the next poll.
        if (entry.reason or "").startswith("retry:"):
            return self._block(db, entry, "retry_exhausted")
        waiting = self._save(db, replace(entry, reason="retry:" + (entry.reason or "")))
        return replace(waiting, phase="blocked", reason="retry_pending").result()

    def _rollback(self, db, entry):
        adapter = self.adapter
        try:
            if entry.phase == "probing" and entry.running and not _confirmed(adapter.stop_probe(entry.release)):
                raise RuntimeError("probe still active")
            if entry.phase in {"switching", "probing"}:
                self._require_stopped()
                if adapter.current() not in (entry.current, entry.release):
                    raise RuntimeError("unexpected release pointer")
                adapter.restore(entry.release)
                adapter.switch(entry.current)
            if entry.phase == "stopping" and entry.running and _confirmed(adapter.running()):
                # The stop may have failed before touching the original process.
                if not self._owns(entry.current):
                    raise RuntimeError("unexpected running release")
            else:
                self._verify(entry.current)
        except OSError:
            return self._retry_recovery(db, entry)
        except Exception:
            return self._block(db, entry, "rollback")
        returning = self._save(db, replace(entry, phase="returning"))
        return self._finish(db, returning)

    def _manual(self, db, entry):
        adapter = self.adapter
        reason = None
        try:
            if adapter.current() != entry.current:
                raise RuntimeError("unexpected release pointer")
            if entry.running:
                if not self._owns(entry.current):
                    raise RuntimeError("unexpected process")
                if not _confirmed(adapter.stop()):
                    reason = "busy"
            if reason is None:
                self._require_stopped()
                if not _confirmed(adapter.compatible(entry.previous)):
                    reason = "incompatible"
        except Exception:
            reason = "manual_failed"
        if reason:
            return self._cancel_manual(db, entry, reason)
        decision = self._save(db, replace(entry, phase="manual_switch"))
        return self._return_code(db, decision)

    def _cancel_manual(self, db, entry, reason):
        try:
            if _confirmed(self.adapter.running()):
                if not entry.running or not self._owns(entry.current):
                    raise RuntimeError("unexpected process")
            else:
                self._verify(entry.current)
        except Exception:
            return self._block(db, entry, "manual_source")
        returning = replace(entry, phase="returning", reason=reason)
        return self._finish(db, self._save(db, returning))

    def _return_code(self, db, entry):
        adapter = self.adapter
        target = entry.previous
        manual = entry.phase == "manual_switch"
        pending = False
        try:
            if not target or adapter.current() not in (entry.current, target):
                raise RuntimeError("unexpected release pointer")
            if not manual and _confirmed(adapter.running()):
                if not self._owns(entry.current):
                    raise RuntimeError("unexpected process")
                pending = not _confirmed(adapter.stop())
            if not pending:
                self._require_stopped()
                if not manual and not _confirmed(adapter.compatible(target)):
                    raise RuntimeError("incompatible live data")
                if adapter.current() != target:
                    adapter.switch(target)
                self._verify(target)
        except OSError:
            return self._retry_recovery(db, entry)
        except Exception:
            return self._block(db, entry, "code_rollback")
        if pending:
            if not (entry.reason or "").startswith("retry:"):
                self._save(db, replace(entry, reason="stop_pending"))
            return replace(entry, phase="blocked", reason="stop_pending").result()
        previous = entry.current
        if not manual:
            previous, = db.execute("""
                SELECT previous FROM attempts ORDER BY id DESC LIMIT 1 OFFSET 1
            """).fetchone()
        returning = replace(entry, phase="returning", current=target, previous=previous)
        return self._finish(db, self._save(db, returning))

    def _finish(self, db, entry):
        adapter = self.adapter
        resuming = entry.phase in {"returning", "restarting"}
        try:
            matches = adapter.current() == entry.current
        except OSError:
            if resuming:
                return self._retry_recovery(db, entry)
            matches = False
        except Exception:
            matches = False
        if not matches:
            return self._block(db, entry, "unexpected_current")
        if entry.running:
            if entry.phase in {"admitted", "returning"}:
                phase = "starting" if entry.phase == "admitted" else "restarting"
                entry = self._save(db, replace(entry, phase=phase))
            try:
                active = _confirmed(adapter.running())
                if not active and (adapter.current() != entry.current
                                   or not _confirmed(adapter.startable(entry.current))):
                    raise RuntimeError("launch state uncertain")
            except OSError:
                if resuming:
                    return self._retry_recovery(db, entry)
                return self._block(db, entry, "uncertain_start")
            except Exception:
                return self._block(db, entry, "uncertain_start")
            if not active:
                try:
                    adapter.start()
                except OSError:
                    if resuming:
                        return self._retry_recovery(db, entry)
                    return self._launch_failed(db, entry)
                except Exception:
                    return self._launch_failed(db, entry)
        try:
            if entry.running:
                if not _confirmed(adapter.running()) or not self._owns(entry.current):
                    raise RuntimeError("unexpected process")
                if not _confirmed(adapter.healthy(entry.current)):
                    raise RuntimeError("health check failed")
                if not _confirmed(adapter.running()) or not self._owns(entry.current):
                    raise RuntimeError("service changed during health check")
            else:
                self._verify(entry.current)
        except OSError:
            if resuming and entry.release != entry.current:
                return self._retry_recovery(db, entry)
            return self._launch_failed(db, entry)
        except Exception:
            return self._launch_failed(db, entry)
        if (entry.reason or "").startswith("retry:"):
            entry = replace(entry, reason=entry.reason.removeprefix("retry:") or None)
        status = "deployed" if entry.phase in {"admitted", "starting"} else "rolled_back"
        if entry.release == entry.current and entry.reason in {
            "busy", "incompatible", "manual_failed", "interrupted"
        }:
            status = "deferred"
        return self._save(db, replace(entry, phase=status)).result()

    def _launch_failed(self, db, entry):
        if entry.phase in {"admitted", "starting"} and entry.previous:
            reverting = self._save(db, replace(entry, phase="reverting", reason=entry.phase))
            return self._return_code(db, reverting)
        return self._block(db, entry, entry.phase)

    def _block(self, db, entry, reason):
        if entry.phase in {"manual", "manual_switch"} or (
            entry.phase in {"returning", "restarting"} and entry.release == entry.current
        ):
            reason = "manual_source"
        blocked = self._save(db, replace(entry, phase="blocked", reason=reason))
        return self._hold(blocked)

    def _hold(self, entry):
        if entry.reason in {"unexpected_current", "uncertain_start", "manual_source", "retry_exhausted"}:
            return entry.result()
        try:
            if _confirmed(self.adapter.running()):
                if not self._owns(entry.current):
                    return replace(entry, reason="unexpected_process").result()
                if not _confirmed(self.adapter.stop()):
                    return replace(entry, reason="stop_pending").result()
                self._require_stopped()
        except Exception:
            return replace(entry, reason="stop_pending").result()
        return entry.result()
