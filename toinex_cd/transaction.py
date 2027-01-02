"""Durable, single-installation deployment transactions."""

from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from enum import Enum
import os
from pathlib import Path
import re
import sqlite3
import stat
import threading
from typing import Protocol


class StopOutcome(Enum):
    RESUME_CURRENT = "resume_current"


class StopUncertain(RuntimeError):
    """The stop may have taken effect. Only an operator can reconcile it."""


class _WriterActive(RuntimeError):
    """An active writer was observed while exclusive access was required."""


class _StopJournalError(sqlite3.OperationalError):
    """A journal write may have committed. Reopen the journal on the next cycle."""


class _StopPrecheck(RuntimeError):
    """Ownership was not confirmed before a single-use stop."""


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
    def stop(self) -> bool | StopOutcome: ...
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
_PHASES = _ALLOWED | {"stopping", "stop_check", "stop_intent", "preparing", "switching", "probing", "manual", "manual_switch", "reverting", "blocked"}


@contextmanager
def _locked_file(root: Path):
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
        yield handle


@contextmanager
def transaction_lock(root: Path) -> Iterator[None]:
    with _locked_file(root):
        yield


class TransactionLease:
    """Process-local proof of a live controller cycle, without a public handle."""

    __slots__ = ("__owner", "__check")

    def __init__(self, owner: "Transaction", check: Callable[[Path], None]):
        self.__owner = owner
        self.__check = check

    def _owned_by(self, transaction: "Transaction") -> bool:
        return self.__owner is transaction

    def __reduce__(self):
        raise TypeError("transaction leases cannot be transferred")

    def assert_held(self, root: Path) -> None:
        self.__check(root)


@dataclass(frozen=True)
class _Entry:
    release: str | None
    current: str | None
    previous: str | None
    running: bool
    phase: str
    reason: str | None = None
    stop_used: bool = False
    single_use: bool = False
    launching: bool = False

    def stored_phase(self):
        if self.launching:
            return "launch:" + self.phase
        if self.stop_used:
            return "stopped:" + self.phase
        return "single:" + self.phase if self.single_use else self.phase

    def result(self) -> Result:
        return Result(self.phase, self.release, self.current, self.previous, self.reason)


def _confirmed(value: bool) -> bool:
    if type(value) is not bool:
        raise RuntimeError("indeterminate adapter response")
    return value


class Transaction:
    def __init__(self, root: Path, adapter: Adapter, *, single_use_stop: bool = False):
        self.single_use_stop = single_use_stop
        self.root = Path(root).resolve()
        self.adapter = adapter
        self.path = self.root / "transaction.sqlite3"
        self._lease: TransactionLease | None = None

    def current_lease(self) -> TransactionLease:
        lease = self._lease
        if lease is None or not lease._owned_by(self):
            raise RuntimeError("no active transaction")
        lease.assert_held(self.root)
        return lease

    @contextmanager
    def _locked_cycle(self):
        root = self.root
        path = root / "transaction.lock"
        with _locked_file(root) as handle:
            owner = (os.getpid(), threading.current_thread())
            identity = os.fstat(handle.fileno())

            def check(expected):
                if (self._lease is not lease or owner != (os.getpid(), threading.current_thread())
                        or self.root != root or Path(expected).absolute() != root or handle.closed):
                    raise RuntimeError("invalid transaction lease")
                try:
                    current = path.stat(follow_symlinks=False)
                    opened = os.fstat(handle.fileno())
                    if (root.resolve(strict=True) != root or not identity.st_ino
                            or not stat.S_ISREG(current.st_mode) or current.st_nlink != 1
                            or not os.path.samestat(identity, opened)
                            or not os.path.samestat(identity, current)):
                        self._lease = None
                        raise RuntimeError("transaction lock changed")
                except (OSError, ValueError) as exc:
                    self._lease = None
                    raise RuntimeError("transaction lock unavailable") from exc

            lease = TransactionLease(self, check)
            self._lease = lease
            try:
                lease.assert_held(root)
                yield
                self.current_lease()
            finally:
                self._lease = None

    def _call(self, operation, *args):
        self.current_lease()
        result = operation(*args)
        # An adapter may have caught the exception that revoked the lease.
        self.current_lease()
        return result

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
        if not row or row[3] not in (0, 1) or not isinstance(row[4], str):
            raise ValueError("invalid transaction journal")
        entry = _Entry(*row)
        prefix, _, phase = entry.phase.partition(":")
        if prefix in {"single", "stopped", "launch"}:
            entry = replace(entry, phase=phase, single_use=True,
                            stop_used=prefix != "single", launching=prefix == "launch")
        if entry.launching and entry.phase not in {"starting", "restarting"}:
            raise ValueError("invalid launch intent")
        if entry.phase not in _PHASES:
            raise ValueError("invalid transaction journal")
        if entry.phase != "idle" and not _RELEASE.fullmatch(entry.release or ""):
            raise ValueError("invalid journal release")
        if entry.phase in {"admitted", "starting", "deployed"} and entry.current != entry.release:
            raise ValueError("inconsistent admission")
        return entry

    def _save(self, db: sqlite3.Connection, entry: _Entry) -> _Entry:
        self.current_lease()
        phase = entry.stored_phase()
        with db:
            cursor = db.execute("""
                UPDATE attempts SET current=?, previous=?, phase=?, reason=?
                WHERE id=(SELECT max(id) FROM attempts) AND release=?
            """, (entry.current, entry.previous, phase, entry.reason, entry.release))
            if cursor.rowcount != 1:
                raise ValueError("missing transaction")
        return entry

    def allowed_release(self) -> str | None:
        with closing(self._connect()) as db:
            entry = self._read(db)
            return entry.current if entry.phase in _ALLOWED and not entry.stop_used else None

    def launching_release(self) -> str | None:
        """Bootstrap only. A pending launch has no permission to write or act externally."""
        with closing(self._connect()) as db:
            entry = self._read(db)
            return entry.current if entry.launching else None

    def recover(self) -> Result:
        """Reconcile an interrupted operation without calling the provider."""
        return self._cycle()

    def deploy(self, release: str, package: Path, recheck: Callable[[str], bool]) -> Result:
        return self.deploy_lazy(release, lambda: package, recheck)

    def deploy_lazy(self, release: str, fetch: Callable[[], Path],
                    recheck: Callable[[str], bool]) -> Result:
        if not _RELEASE.fullmatch(release):
            raise ValueError("invalid release identifier")
        return self._cycle(release, fetch, recheck)

    def rollback(self, expected_current: str) -> Result:
        if not _RELEASE.fullmatch(expected_current):
            raise ValueError("invalid current release")
        return self._cycle(expected_current=expected_current)

    def _cycle(self, release=None, fetch=None, recheck=None, expected_current=None) -> Result:
        with self._locked_cycle(), closing(self._connect()) as db:
            db.execute("PRAGMA synchronous=FULL")
            entry = self._read(db)
            if entry.launching:
                return self._block(db, entry, "uncertain_start")
            if entry.phase == "stop_check":
                return self._block(db, entry, "stop_precheck")
            if entry.phase == "stop_intent":
                return self._stop_uncertain(db, entry)
            if entry.phase == "blocked":
                return self._hold(db, entry)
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
                if not _confirmed(self._call(self.adapter.can_stop)):
                    return Result("deferred", expected_current, entry.current, entry.previous, "busy")
                running = _confirmed(self._call(self.adapter.running))
                self.current_lease()
                with db:
                    db.execute("""
                        INSERT INTO attempts (release, current, previous, running, phase)
                        VALUES (?, ?, ?, ?, ?)
                    """, (expected_current, entry.current, entry.previous, running,
                          "single:manual" if self.single_use_stop else "manual"))
                return self._manual(db, self._read(db))
            if release is None:
                return Result("idle", None, entry.current, entry.previous)
            if self._call(self.adapter.current) != entry.current:
                return self._pointer_changed(db, entry, release)
            if self._seen(db, entry, release):
                return Result("duplicate", release, entry.current, entry.previous)
            return self._deploy(db, entry, release, fetch, recheck)

    def _pointer_changed(self, db, entry, release):
        self.current_lease()
        with db:
            db.execute("""
                INSERT INTO attempts (release, current, previous, running, phase, reason)
                VALUES (?, ?, ?, 0, 'blocked', 'unexpected_current')
            """, (release, entry.current, entry.previous))
        return self._read(db).result()

    def _seen(self, db, entry, release):
        sha = release[:40]
        if entry.current and entry.current.split("-")[0] == sha:
            return True
        return db.execute("SELECT 1 FROM attempts WHERE sha=?", (sha,)).fetchone() is not None

    def _deploy(self, db, prior, release, fetch, recheck):
        adapter = self.adapter
        deferred = Result("deferred", release, prior.current, prior.previous, "busy")
        safe = _confirmed(self._call(adapter.can_stop))
        if self._call(adapter.current) != prior.current:
            return self._pointer_changed(db, prior, release)
        if not safe:
            return deferred
        package = Path(self._call(fetch))
        self._call(adapter.prepare, release, package)
        if not _confirmed(self._call(adapter.can_stop)):
            return deferred
        try:
            if not _confirmed(self._call(recheck, release)):
                return replace(deferred, reason="stale")
        except Exception:
            return replace(deferred, reason="recheck")
        running = _confirmed(self._call(adapter.running))
        current = self._call(adapter.current)
        phase = "stop_check" if running and self.single_use_stop else "stopping"
        entry = _Entry(release, prior.current, prior.previous, running, phase,
                       single_use=self.single_use_stop)
        self.current_lease()
        with db:
            db.execute("""
                INSERT INTO attempts (sha, release, current, previous, running, phase)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (release[:40], release, prior.current, prior.previous, running, entry.stored_phase()))
        if current != prior.current or (running and prior.current is None):
            return self._block(db, entry, "unexpected_current")
        try:
            refused = False
            if running:
                entry, stopped = self._stop(db, entry)
                refused = not stopped
            if refused:
                if not entry.single_use and not (_confirmed(self._call(adapter.running)) and self._owns(prior.current)):
                    raise RuntimeError("inconsistent stop")
            else:
                self._require_stopped()
        except _StopJournalError:
            raise
        except _StopPrecheck:
            return self._block(db, entry, "stop_precheck")
        except StopUncertain:
            return self._stop_uncertain(db, entry)
        except Exception as exc:
            return self._rollback(db, replace(entry, reason=entry.reason or "stopping"), exc)

        if running and stopped is StopOutcome.RESUME_CURRENT:
            return self._resume_current(db, entry)
        if refused:
            self.current_lease()
            with db:
                db.execute("DELETE FROM attempts WHERE sha=?", (release[:40],))
            return deferred

        entry = self._save(db, replace(entry, phase="preparing"))
        try:
            self._require_stopped()
            self._call(adapter.snapshot, release)
            self._require_stopped()
            self._call(adapter.migrate, release)
            self._require_stopped()
            self._call(adapter.verify_candidate, release)
            self._require_stopped()
            if not _confirmed(self._call(recheck, release)):
                raise RuntimeError("stale release")
            self._require_stopped()
        except Exception as exc:
            return self._rollback(db, replace(entry, reason="preparing"), exc)

        entry = self._save(db, replace(entry, phase="switching"))
        try:
            self._require_stopped()
            self._call(adapter.apply, release)
            self._require_stopped()
            self._call(adapter.switch, release)
            self._verify(release)
        except Exception as exc:
            return self._rollback(db, replace(entry, reason="switching"), exc)
        entry = self._save(db, replace(entry, phase="probing"))
        try:
            self._require_stopped()
            if running:
                self._probe(release)
            self._require_stopped()
            if self._call(adapter.current) != release or not _confirmed(self._call(recheck, release)):
                raise RuntimeError("stale release")
            self._require_stopped()
        except Exception as exc:
            return self._rollback(db, replace(entry, reason="probing"), exc)
        admitted = replace(entry, phase="admitted", current=release, previous=prior.current)
        return self._finish(db, self._save(db, admitted))

    def _stop(self, db, entry):
        try:
            if not self._owns(entry.current):
                raise RuntimeError("unexpected process")
        except Exception as exc:
            if entry.single_use:
                raise _StopPrecheck() from exc
            raise
        if entry.single_use:
            try:
                if entry.phase != "stop_check":
                    self._save(db, replace(entry, phase="stop_check"))
                self._save(db, replace(entry, phase="stop_intent"))
            except Exception as exc:
                raise _StopJournalError("stop journal write failed") from exc
        try:
            outcome = self._call(self.adapter.stop)
            if outcome is StopOutcome.RESUME_CURRENT:
                if not entry.single_use:
                    raise StopUncertain("resume requires single-use stop")
                self._require_stopped()
                return replace(entry, stop_used=True, reason="resume_current"), outcome
            stopped = _confirmed(outcome)
            if entry.single_use:
                if stopped:
                    self._require_stopped()
                elif not _confirmed(self._call(self.adapter.running)) or not self._owns(entry.current):
                    raise StopUncertain("refusal not confirmed")
            if stopped and entry.single_use:
                entry = replace(entry, stop_used=True)
            return entry, stopped
        except StopUncertain:
            raise
        except Exception as exc:
            if entry.single_use:
                raise StopUncertain("stop not confirmed") from exc
            raise

    def _resume_current(self, db, entry):
        try:
            self._verify(entry.current)
        except Exception:
            return self._block(db, entry, "resume_unverified")
        returning = replace(entry, phase="returning")
        return self._finish(db, self._save(db, returning))

    def _stop_uncertain(self, db, entry):
        return self._save(db, replace(entry, phase="blocked", reason="stop_uncertain")).result()

    def _probe(self, release):
        self._call(self.adapter.start_probe, release)
        self._require_stopped()
        if not _confirmed(self._call(self.adapter.probe_ready, release)):
            raise RuntimeError("probe failed")
        self._require_stopped()
        if not _confirmed(self._call(self.adapter.stop_probe, release)):
            raise RuntimeError("probe still active")

    def _owns(self, release):
        return bool(release and self._call(self.adapter.current) == release
                    and _confirmed(self._call(self.adapter.owns_process, release)))

    def _require_stopped(self):
        if _confirmed(self._call(self.adapter.running)):
            raise _WriterActive("writers still active")

    def _verify(self, release):
        self._require_stopped()
        if self._call(self.adapter.current) != release:
            raise RuntimeError("unexpected release pointer")
        self._call(self.adapter.verify, release)
        self._require_stopped()

    def _retry_recovery(self, db, entry):
        # Preserve the durable intent and allow one reconciliation on the next poll.
        if (entry.reason or "").startswith("retry:"):
            return self._block(db, entry, "retry_exhausted")
        waiting = self._save(db, replace(entry, reason="retry:" + (entry.reason or "")))
        return replace(waiting, phase="blocked", reason="retry_pending").result()

    def _rollback(self, db, entry, failure=None):
        if entry.stop_used and isinstance(failure, _WriterActive):
            return self._block(db, entry, "writer_reappeared")
        adapter = self.adapter
        try:
            if entry.stop_used:
                self._require_stopped()
            if entry.phase == "probing" and entry.running and not _confirmed(self._call(adapter.stop_probe, entry.release)):
                raise RuntimeError("probe still active")
            if entry.phase in {"switching", "probing"}:
                self._require_stopped()
                if self._call(adapter.current) not in (entry.current, entry.release):
                    raise RuntimeError("unexpected release pointer")
                self._require_stopped()
                self._call(adapter.restore, entry.release)
                self._require_stopped()
                self._call(adapter.switch, entry.current)
            if entry.phase == "stopping" and entry.running and _confirmed(self._call(adapter.running)):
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
            if self._call(adapter.current) != entry.current:
                raise RuntimeError("unexpected release pointer")
            if entry.running:
                entry, stopped = self._stop(db, entry)
                if stopped is StopOutcome.RESUME_CURRENT:
                    reason = "resume_current"
                elif not stopped:
                    reason = "busy"
            if reason is None:
                self._require_stopped()
                if not _confirmed(self._call(adapter.compatible, entry.previous)):
                    reason = "incompatible"
                self._require_stopped()
        except _StopJournalError:
            raise
        except _StopPrecheck:
            return self._block(db, entry, "stop_precheck")
        except StopUncertain:
            return self._stop_uncertain(db, entry)
        except Exception as exc:
            if entry.stop_used and isinstance(exc, _WriterActive):
                return self._block(db, entry, "writer_reappeared")
            reason = "manual_failed"
        if reason == "resume_current":
            return self._resume_current(db, entry)
        if reason:
            return self._cancel_manual(db, entry, reason)
        decision = self._save(db, replace(entry, phase="manual_switch"))
        return self._return_code(db, decision)

    def _cancel_manual(self, db, entry, reason):
        try:
            if _confirmed(self._call(self.adapter.running)):
                if entry.stop_used or not entry.running or not self._owns(entry.current):
                    raise RuntimeError("unexpected process")
            else:
                if entry.single_use and reason == "busy":
                    raise RuntimeError("source disappeared after refusal")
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
            if not target or self._call(adapter.current) not in (entry.current, target):
                raise RuntimeError("unexpected release pointer")
            if not manual and _confirmed(self._call(adapter.running)):
                if entry.stop_used:
                    raise RuntimeError("writer reappeared after stop")
                entry, stopped = self._stop(db, entry)
                if stopped is StopOutcome.RESUME_CURRENT:
                    raise RuntimeError("cannot resume an unhealthy release")
                pending = not stopped
            if not pending:
                self._require_stopped()
                if not manual and not _confirmed(self._call(adapter.compatible, target)):
                    raise RuntimeError("incompatible live data")
                if self._call(adapter.current) != target:
                    self._require_stopped()
                    self._call(adapter.switch, target)
                self._verify(target)
        except _StopJournalError:
            raise
        except _StopPrecheck:
            return self._block(db, entry, "stop_precheck")
        except StopUncertain:
            return self._stop_uncertain(db, entry)
        except OSError:
            return self._retry_recovery(db, entry)
        except Exception:
            return self._block(db, entry, "code_rollback")
        if pending:
            if entry.single_use:
                return self._block(db, entry, "stop_refused")
            if not (entry.reason or "").startswith("retry:"):
                entry = replace(entry, reason="stop_pending")
            self._save(db, entry)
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
        refused = resuming and entry.reason == "busy"
        try:
            matches = self._call(adapter.current) == entry.current
        except OSError:
            if resuming and not refused:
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
                active = _confirmed(self._call(adapter.running))
                if active and entry.stop_used:
                    raise RuntimeError("writer reappeared after stop")
                if refused and not active:
                    raise RuntimeError("source disappeared after refusal")
                if not active and (self._call(adapter.current) != entry.current
                                   or not _confirmed(self._call(adapter.startable, entry.current))):
                    raise RuntimeError("launch state uncertain")
            except OSError:
                if resuming and not refused:
                    return self._retry_recovery(db, entry)
                return self._block(db, entry, "uncertain_start")
            except Exception:
                return self._block(db, entry, "uncertain_start")
            if not active:
                if entry.single_use:
                    entry = self._save(db, replace(entry, launching=True, stop_used=True))
                    try:
                        self._require_stopped()
                        self._call(adapter.start)
                        if not _confirmed(self._call(adapter.running)) or not self._owns(entry.current):
                            raise RuntimeError("unconfirmed launch")
                    except Exception:
                        return self._block(db, entry, "uncertain_start")
                    entry = self._save(db, replace(entry, launching=False, stop_used=False))
                else:
                    try:
                        self._call(adapter.start)
                    except OSError:
                        if resuming:
                            return self._retry_recovery(db, entry)
                        return self._launch_failed(db, entry)
                    except Exception:
                        return self._launch_failed(db, entry)
        try:
            if entry.running:
                if not _confirmed(self._call(adapter.running)) or not self._owns(entry.current):
                    raise RuntimeError("unexpected process")
                if not _confirmed(self._call(adapter.healthy, entry.current)):
                    raise RuntimeError("health check failed")
                if not _confirmed(self._call(adapter.running)) or not self._owns(entry.current):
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
            "busy", "incompatible", "manual_failed", "interrupted", "resume_current"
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
        blocked = self._save(db, replace(entry, phase="blocked", reason=reason, launching=False))
        return self._hold(db, blocked)

    def _hold(self, db, entry):
        if entry.stop_used or (entry.single_use and not entry.running):
            return entry.result()
        if entry.reason in {"unexpected_current", "uncertain_start", "manual_source",
                            "retry_exhausted", "stop_uncertain", "stop_precheck", "stop_refused", "stop_confirmed"}:
            return entry.result()
        try:
            if _confirmed(self._call(self.adapter.running)):
                if not entry.single_use and not self._owns(entry.current):
                    return replace(entry, reason="unexpected_process").result()
                entry, stopped = self._stop(db, entry)
                if not entry.single_use:
                    if not stopped:
                        return replace(entry, reason="stop_pending").result()
                    self._require_stopped()
            else:
                return entry.result()
        except _StopJournalError:
            raise
        except _StopPrecheck:
            return self._block(db, entry, "stop_precheck")
        except StopUncertain:
            return self._stop_uncertain(db, entry)
        except Exception:
            return replace(entry, reason="stop_pending").result()
        if entry.single_use:
            reason = "stop_confirmed" if stopped else "stop_refused"
            return self._save(db, replace(entry, reason=reason)).result()
        return entry.result()
