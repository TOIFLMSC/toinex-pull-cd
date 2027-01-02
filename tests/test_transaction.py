"""Local failure injection with a file-backed installation and no external effects."""

from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import copy
import os
import pickle
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from toinex_cd.transaction import StopOutcome, StopUncertain, Transaction, transaction_lock


def release(letter):
    return letter * 40 + "-12-1-34-" + "f" * 64


FIRST = release("a")
SECOND = release("b")


class Interrupted(BaseException):
    pass


class Installation:
    def __init__(self, root):
        self.root = root
        self.pointer = root / "current"
        self.pointer.write_text("initial")
        self.data = root / "data"
        self.data.write_text("original")
        self.active = True
        self.busy = False
        self.owned = True
        self.launching = False
        self.awaiting_admission = False
        self.probing = False
        self.compatibility = False
        self.failures = {}
        self.calls = []
        self.tx = Transaction(root, self)

    def step(self, name):
        self.calls.append(name)
        if name in self.failures:
            raise self.failures.pop(name)

    def current(self):
        return self.pointer.read_text() or None

    def running(self):
        return self.active

    def prepare(self, release, package):
        self.step("prepare")

    def can_stop(self):
        return not self.busy

    def owns_process(self, release):
        return self.owned and self.active and self.current() == release

    def start_probe(self, release):
        if self.tx.allowed_release() is not None or self.active:
            raise AssertionError("live launch allowed during probe")
        self.probing = True
        self.step("probe_start")

    def probe_ready(self, release):
        self.step("probe_ready")
        return self.probing and self.current() == release

    def stop_probe(self, release):
        self.step("probe_stop")
        self.probing = False
        return True

    def compatible(self, release):
        self.step("compatible")
        return self.compatibility

    def stop(self):
        if self.busy:
            return False
        self.active = False
        self.step("stop")
        return True

    def snapshot(self, release):
        (self.root / release).write_bytes(self.data.read_bytes())
        self.step("snapshot")

    def migrate(self, release):
        self.candidate = self.root / "candidate"
        self.candidate.write_text((self.root / release).read_text() + "+migration")
        self.step("migrate")

    def verify_candidate(self, release):
        self.step("candidate")

    def apply(self, release):
        self.data.write_text("partial")
        self.step("apply")
        self.data.write_bytes(self.candidate.read_bytes())

    def switch(self, release):
        self.pointer.write_text(release or "")
        self.step("switch")

    def verify(self, release):
        self.step("verify")

    def restore(self, release):
        self.data.write_text("partial restore")
        self.step("restore")
        self.data.write_bytes((self.root / release).read_bytes())

    def startable(self, release):
        return not self.active and not self.launching and self.current() == release

    def start(self):
        if (self.tx.launching_release() or self.tx.allowed_release()) != self.current():
            raise AssertionError("launch not admitted")
        self.active = True
        self.awaiting_admission = self.tx.launching_release() is not None
        if not self.awaiting_admission:
            self.data.write_text(self.data.read_text() + "+new")
        self.step("start")

    def healthy(self, release):
        if self.awaiting_admission:
            if self.tx.allowed_release() != release:
                raise AssertionError("writer not admitted")
            self.awaiting_admission = False
            self.data.write_text(self.data.read_text() + "+new")
        self.step("health")
        return self.active and self.current() == release


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.reset()

    def reset(self, *, running=True, initial="initial"):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.app = Installation(self.root)
        self.app.active = running
        self.app.pointer.write_text(initial)
        self.tx = self.app.tx
        self.tx.initialize()

    def deploy(self, target=FIRST, recheck=lambda release: True):
        return self.tx.deploy(target, self.root, recheck)

    def recover(self):
        return Transaction(self.root, self.app).recover()

    def test_revoked_lease_aborts_before_next_effect_or_journal_write(self):
        for stage in ("fetch", "recheck", "stop", "apply", "restore", "start"):
            for swallowed in (False, True):
                with self.subTest(stage=stage, swallowed=swallowed):
                    self.reset(initial=FIRST)
                    self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
                    save = self.tx._save
                    writes = []
                    revoked = []

                    def record(db, entry):
                        saved = save(db, entry)
                        writes.append(entry.phase)
                        return saved

                    def revoke():
                        lease = self.tx.current_lease()
                        revoked.append((self.app.calls.copy(), writes.copy()))
                        with patch.object(Path, "stat", side_effect=OSError("stat failed")):
                            try:
                                lease.assert_held(self.root)
                            except RuntimeError:
                                if not swallowed:
                                    raise

                    def fetch():
                        if stage == "fetch":
                            revoke()
                        return self.root

                    def recheck(release):
                        if stage == "recheck":
                            revoke()
                        return True

                    if stage == "restore":
                        self.app.failures["apply"] = OSError()
                    if stage not in ("fetch", "recheck"):
                        method = getattr(self.app, stage)

                        def effect(*args):
                            result = method(*args)
                            setattr(self.app, stage, method)
                            revoke()
                            return result

                        setattr(self.app, stage, effect)

                    with patch.object(self.tx, "_save", record), self.assertRaises(RuntimeError):
                        self.tx.deploy_lazy(SECOND, fetch, recheck)
                    self.assertEqual(revoked, [(self.app.calls, writes)])
                    with self.assertRaises(RuntimeError):
                        self.tx.current_lease()
                    with patch.object(Path, "stat", side_effect=OSError("stat failed")):
                        with self.assertRaises(RuntimeError):
                            self.recover()
                    self.assertEqual(revoked, [(self.app.calls, writes)])
                    if stage in ("apply", "restore"):
                        self.assertEqual(self.recover().status, "rolled_back")
                    elif stage in ("stop", "start"):
                        self.assertEqual(self.recover().status, "blocked")
                    else:
                        self.assertEqual(self.recover().status, "idle")

    def test_copied_transaction_cannot_obtain_active_lease(self):
        stop = self.app.stop

        def check_owner():
            lease = self.tx.current_lease()
            other = copy.copy(self.tx)
            with self.assertRaises(RuntimeError):
                other.current_lease()
            self.assertIs(self.tx.current_lease(), lease)
            lease.assert_held(self.root)
            return stop()

        self.app.stop = check_owner
        self.assertEqual(self.deploy().status, "deployed")
        self.assertEqual(self.app.calls.count("stop"), 1)

    def test_lease_lifetime_and_owner(self):
        leases = []

        def fetch():
            lease = self.tx.current_lease()
            leases.append(lease)
            lease.assert_held(self.root)
            with self.assertRaises(TypeError):
                pickle.dumps(lease)
            with self.assertRaises(RuntimeError):
                lease.assert_held(self.root / "other")
            with self.assertRaises(RuntimeError):
                Transaction(self.root, self.app).current_lease()
            with patch.object(os, "getpid", return_value=-1), self.assertRaises(RuntimeError):
                lease.assert_held(self.root)
            with ThreadPoolExecutor(1) as pool:
                with self.assertRaises(RuntimeError):
                    pool.submit(lease.assert_held, self.root).result()
            if len(leases) > 1:
                with self.assertRaises(RuntimeError):
                    leases[0].assert_held(self.root)
            return self.root

        for target in (FIRST, SECOND):
            self.assertEqual(self.tx.deploy_lazy(target, fetch, lambda _: True).status, "deployed")
            with self.assertRaises(RuntimeError):
                self.tx.current_lease()
            with self.assertRaises(RuntimeError):
                leases[-1].assert_held(self.root)

    def test_lease_rejects_moved_lock_and_expires_on_error(self):
        leases = []

        def fetch():
            lease = self.tx.current_lease()
            leases.append(lease)
            lock = self.root / "transaction.lock"
            lease.assert_held(self.root)
            with patch.object(Path, "stat", return_value=(self.root / "data").stat()):
                with self.assertRaisesRegex(RuntimeError, "transaction lock changed"):
                    lease.assert_held(self.root)
            self.assertTrue(lock.exists())
            with self.assertRaises(RuntimeError):
                lease.assert_held(self.root)
            raise Interrupted()

        with self.assertRaises(Interrupted):
            self.tx.deploy_lazy(FIRST, fetch, lambda _: True)
        with self.assertRaises(RuntimeError):
            leases[0].assert_held(self.root)

    def test_resume_current_after_single_use_stop(self):
        for manual in (False, True):
            self.reset(initial=FIRST)
            self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
            if manual:
                self.deploy(SECOND)
            self.app.calls.clear()
            current = self.app.current()
            before = self.app.data.read_text()
            stop = self.app.stop

            def resume():
                self.tx.current_lease().assert_held(self.root)
                stop()
                return StopOutcome.RESUME_CURRENT

            self.app.stop = resume
            result = self.tx.rollback(SECOND) if manual else self.deploy(SECOND)
            self.assertEqual(result.status, "deferred" if manual else "rolled_back")
            self.assertEqual(result.reason, "resume_current")
            self.assertEqual(self.app.current(), current)
            self.assertEqual(self.app.data.read_text(), before + "+new")
            self.assertEqual(self.app.calls.count("stop"), 1)
            self.assertEqual(self.app.calls.count("start"), 1)
            self.assertFalse(set(self.app.calls) & {"snapshot", "migrate", "restore", "apply", "switch"})
            self.assertEqual(self.recover().status, "idle")

    def test_resume_current_preserves_reason_after_running_error(self):
        for persistent in (False, True):
            with self.subTest(persistent=persistent):
                self.reset(initial=FIRST)
                self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
                stop, running = self.app.stop, self.app.running
                checks = 0

                def resume():
                    stop()
                    return StopOutcome.RESUME_CURRENT

                def check():
                    nonlocal checks
                    if not self.app.active:
                        checks += 1
                        if checks == 2 or (persistent and checks > 2):
                            raise OSError("running unavailable")
                    return running()

                self.app.stop = resume
                self.app.running = check
                save = self.tx._save
                saved = []

                def record(db, entry):
                    result = save(db, entry)
                    saved.append(self.tx._read(db))
                    return result

                with patch.object(self.tx, "_save", record):
                    result = self.deploy(SECOND)
                self.assertEqual(self.app.calls.count("stop"), 1)
                self.assertEqual(self.app.current(), FIRST)
                self.assertFalse(set(self.app.calls) & {"snapshot", "migrate", "restore", "apply", "switch"})
                if persistent:
                    self.assertEqual(result.status, "blocked")
                    self.assertEqual(self.recover().status, "blocked")
                    self.assertEqual(self.recover().status, "blocked")
                    self.assertIsNone(self.tx.allowed_release())
                    self.assertNotIn("start", self.app.calls)
                else:
                    self.assertEqual((result.status, result.reason), ("rolled_back", "resume_current"))
                    self.assertEqual((saved[-1].phase, saved[-1].reason), ("rolled_back", "resume_current"))
                    self.assertEqual(self.recover().status, "idle")
                    self.assertEqual(self.app.calls.count("start"), 1)
                self.assertGreaterEqual(checks, 3)
                self.assertEqual(self.app.calls.count("stop"), 1)

    def test_resume_current_interrupted_at_boundaries(self):
        for phase in ("before_return", "returning", "restarting", "launch", "started"):
            self.reset(initial=FIRST)
            self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
            stop = self.app.stop
            save = self.tx._save

            def resume():
                stop()
                return StopOutcome.RESUME_CURRENT

            def interrupt(db, entry):
                if phase == "before_return" and entry.phase == "returning":
                    raise Interrupted()
                result = save(db, entry)
                if (phase == "launch" and entry.launching) or phase == entry.phase:
                    raise Interrupted()
                return result

            self.app.stop = resume
            if phase == "started":
                self.app.failures["start"] = Interrupted()
            with patch.object(self.tx, "_save", interrupt), self.assertRaises(Interrupted):
                self.deploy(SECOND)
            success = phase in ("returning", "restarting")
            self.assertEqual(self.recover().status, "rolled_back" if success else "blocked")
            self.assertEqual(self.recover().status, "idle" if success else "blocked")
            self.assertEqual(self.app.calls.count("stop"), 1)
            self.assertEqual(self.app.calls.count("start"), int(success or phase == "started"))
            self.assertEqual(self.app.current(), FIRST)
            self.assertNotIn("restore", self.app.calls)

    def test_resume_current_rejects_unsafe_contexts(self):
        for mode in ("ordinary", "unconfirmed", "emergency", "hold"):
            with self.subTest(mode=mode):
                self.reset(initial=FIRST)
                self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=mode != "ordinary")
                stop = self.app.stop

                def resume():
                    if mode != "unconfirmed":
                        stop()
                    return StopOutcome.RESUME_CURRENT

                if mode in ("emergency", "hold"):
                    self.app.compatibility = True

                    def unhealthy(target):
                        if mode == "emergency" or target == FIRST:
                            self.app.stop = resume
                        return False

                    self.app.healthy = unhealthy
                else:
                    self.app.stop = resume
                self.assertEqual(self.deploy(SECOND).status, "blocked")
                calls = self.app.calls.copy()
                self.assertEqual(self.recover().status, "blocked")
                self.assertEqual(self.recover().status, "blocked")
                self.assertEqual(self.app.calls, calls)
                self.assertIsNone(self.tx.allowed_release())
                self.assertEqual(calls.count("start"), {"ordinary": 0, "unconfirmed": 0,
                                                        "emergency": 1, "hold": 2}[mode])

    def test_lazy_fetch_is_guarded_and_retryable(self):
        calls = []

        def fetch():
            calls.append("fetch")
            self.assertEqual(self.app.calls, [])
            self.assertEqual(self.tx.allowed_release(), "initial")
            if len(calls) == 1:
                raise OSError("offline")
            return self.root

        def deploy(target=FIRST):
            return self.tx.deploy_lazy(target, fetch, lambda release: True)

        self.app.busy = True
        self.assertEqual(deploy().status, "deferred")
        self.app.busy = False
        with self.assertRaisesRegex(OSError, "offline"):
            deploy()
        self.assertEqual(self.app.calls, [])
        self.assertEqual(deploy().status, "deployed")
        self.assertEqual(deploy(FIRST.replace("-12-1-", "-12-2-")).status, "duplicate")
        self.assertEqual(calls, ["fetch", "fetch"])

    def test_lazy_skips_provider_on_recovery_and_pointer_drift(self):
        self.app.failures["apply"] = Interrupted()
        with self.assertRaises(Interrupted):
            self.deploy()

        def unexpected(*args):
            self.fail("unexpected provider call")

        def deploy():
            return self.tx.deploy_lazy(SECOND, unexpected, unexpected)

        self.assertEqual(deploy().status, "rolled_back")
        self.app.calls.clear()
        self.app.pointer.write_text("foreign")
        self.assertEqual(deploy().reason, "unexpected_current")
        self.app.pointer.write_text("initial")
        self.assertEqual(self.recover().status, "blocked")
        self.assertEqual(deploy().status, "blocked")
        self.assertEqual(self.app.calls, [])

    def test_lazy_fetch_holds_lock(self):
        def fetch():
            with self.assertRaises(BlockingIOError):
                self.recover()
            return self.root

        self.assertEqual(self.tx.deploy_lazy(FIRST, fetch, lambda release: True).status, "deployed")

    def test_uncertain_stop_is_terminal(self):
        for operation in ("deploy", "manual", "emergency", "hold"):
            for failure in (StopUncertain, Interrupted, TimeoutError):
                for after in (False, True):
                    with self.subTest(operation=operation, failure=failure, after=after):
                        self.reset(initial=FIRST)
                        self.tx = self.app.tx = Transaction(
                            self.root, self.app, single_use_stop=failure is not StopUncertain)
                        if operation != "deploy":
                            self.deploy(SECOND)
                        self.app.calls.clear()
                        stop = self.app.stop

                        def uncertain():
                            if after:
                                stop()
                            else:
                                self.app.calls.append("stop")
                            raise failure()

                        if operation in ("emergency", "hold"):
                            self.app.compatibility = True

                            def unhealthy(target):
                                if operation == "emergency" or target == SECOND:
                                    self.app.stop = uncertain
                                return False

                            self.app.healthy = unhealthy
                        else:
                            self.app.stop = uncertain

                        def run():
                            if operation == "manual":
                                return self.tx.rollback(SECOND)
                            return self.deploy(release("c"))

                        if failure is Interrupted:
                            with self.assertRaises(Interrupted):
                                run()
                        else:
                            self.assertEqual(run().reason, "stop_uncertain")
                        calls = self.app.calls.copy()
                        self.app.current = self.app.running = lambda: self.fail("adapter touched")
                        for result in (self.recover(), self.recover(), self.deploy(),
                                       self.tx.rollback(SECOND)):
                            self.assertEqual((result.status, result.reason), ("blocked", "stop_uncertain"))
                        self.assertIsNone(self.tx.allowed_release())
                        self.assertEqual(self.app.calls, calls)

    def test_single_use_stop_intent_survives_crash_before_signal(self):
        self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
        with patch.object(self.app, "stop", side_effect=Interrupted()), self.assertRaises(Interrupted):
            self.deploy()
        self.assertEqual(self.recover().reason, "stop_uncertain")
        self.assertEqual(self.recover().reason, "stop_uncertain")
        self.assertNotIn("stop", self.app.calls)
        self.assertTrue(self.app.active)

    def test_single_use_confirmed_stop_allows_deployment_and_return(self):
        self.reset(initial=FIRST)
        self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
        self.assertEqual(self.deploy(SECOND).status, "deployed")
        self.app.compatibility = True
        self.assertEqual(self.tx.rollback(SECOND).status, "rolled_back")
        self.assertEqual(self.app.current(), FIRST)
        self.assertTrue(self.app.active)

    def test_recovery_keeps_single_use_for_new_process(self):
        self.reset(initial=FIRST)
        self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
        save = self.tx._save

        def interrupt(db, entry):
            saved = save(db, entry)
            if entry.phase == "admitted":
                raise Interrupted()
            return saved

        with patch.object(self.tx, "_save", interrupt), self.assertRaises(Interrupted):
            self.deploy(SECOND)
        self.app.failures.update(health=OSError(), stop=Interrupted())
        with self.assertRaises(Interrupted):
            self.recover()
        for _ in range(2):
            self.assertEqual(self.recover().status, "blocked")
        self.assertEqual(self.app.calls.count("stop"), 2)
        self.assertEqual(self.app.calls.count("start"), 1)

    def test_uncertain_source_launch_never_stops_again(self):
        for failure in (OSError, Interrupted):
            self.reset(initial=FIRST)
            self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
            self.app.failures["migrate"] = OSError()

            def refuse():
                self.assertEqual(self.tx.launching_release(), FIRST)
                self.assertIsNone(self.tx.allowed_release())
                self.app.active = True
                raise failure()

            self.app.start = refuse
            if failure is Interrupted:
                with self.assertRaises(Interrupted):
                    self.deploy(SECOND)
            else:
                self.assertEqual(self.deploy(SECOND).status, "blocked")
            for _ in range(2):
                self.assertEqual(self.recover().status, "blocked")
            self.assertEqual(self.app.calls.count("stop"), 1)
            self.assertTrue(self.app.active)
            self.assertIsNone(self.tx.allowed_release())
            self.assertIsNone(self.tx.launching_release())

    def test_no_effect_after_writer_returns(self):
        for step in ("snapshot", "apply", "restore", "compatible", "recheck"):
            with self.subTest(step=step):
                self.reset(initial=FIRST)
                self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
                self.app.compatibility = True
                if step == "restore":
                    self.app.failures["verify"] = ValueError()
                if step == "compatible":
                    self.app.failures["health"] = OSError()
                original = self.app.step

                def drift(name):
                    original(name)
                    if name == step:
                        self.app.active = True

                def recheck(target):
                    if "probe_stop" in self.app.calls:
                        drift("recheck")
                    return True

                self.app.step = drift
                self.assertEqual(self.deploy(SECOND, recheck).status, "blocked")
                self.assertEqual(self.recover().status, "blocked")
                self.assertEqual(self.app.current(), FIRST if step in ("snapshot", "apply") else SECOND)
                self.assertEqual(self.app.calls[-1], step)
                self.assertIsNone(self.tx.allowed_release())

    def test_single_use_writer_reappears(self):
        for when in ("early", "migrate", "interrupted"):
            with self.subTest(when=when):
                self.reset()
                self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
                running = self.app.running

                def status():
                    if when == "early" and self.app.calls.count("stop") == 1 and not self.app.active:
                        self.app.active = True
                        return False
                    return running()

                def migrate(release):
                    self.app.step("migrate")
                    self.app.active = True
                    if when == "interrupted":
                        raise Interrupted()

                self.app.running = status
                if when != "early":
                    self.app.migrate = migrate
                if when == "interrupted":
                    with self.assertRaises(Interrupted):
                        self.deploy()
                else:
                    self.assertEqual(self.deploy().status, "blocked")
                for _ in range(2):
                    self.assertEqual(self.recover().status, "blocked")
                self.assertEqual(self.app.calls.count("stop"), 1)
                self.assertNotIn("start", self.app.calls)
                self.assertTrue(self.app.active)
                self.assertIsNone(self.tx.allowed_release())

    def test_regular_adapter_can_stop_reappearing_writer(self):
        def migrate(release):
            self.app.active = True

        self.app.migrate = migrate
        self.assertEqual(self.deploy().status, "blocked")
        self.assertEqual(self.app.calls.count("stop"), 2)
        self.assertFalse(self.app.active)
        self.assertEqual(self.recover().status, "blocked")

    def test_writer_reappears_during_code_return(self):
        for manual in (True, False):
            for interrupted in (True, False):
                with self.subTest(manual=manual, interrupted=interrupted):
                    self.reset(initial=FIRST)
                    self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
                    self.deploy(SECOND)
                    self.app.calls.clear()

                    def compatible(target):
                        if interrupted and manual:
                            return True
                        self.app.active = True
                        if interrupted and not manual:
                            raise Interrupted()
                        return True

                    self.app.compatible = compatible
                    save = self.tx._save

                    def commit(db, entry):
                        result = save(db, entry)
                        if interrupted and entry.phase == "manual_switch":
                            self.app.active = True
                            raise Interrupted()
                        return result

                    if manual:
                        with patch.object(self.tx, "_save", commit):
                            if interrupted:
                                with self.assertRaises(Interrupted):
                                    self.tx.rollback(SECOND)
                            else:
                                self.assertEqual(self.tx.rollback(SECOND).status, "blocked")
                    else:
                        self.app.failures["health"] = OSError()
                        if interrupted:
                            with self.assertRaises(Interrupted):
                                self.deploy(release("c"))
                        else:
                            self.assertEqual(self.deploy(release("c")).status, "blocked")
                    for _ in range(2):
                        self.assertEqual(self.recover().status, "blocked")
                    self.assertEqual(self.app.calls.count("stop"), 1 if manual else 2)
                    self.assertEqual(self.app.calls.count("start"), 0 if manual else 1)
                    self.assertTrue(self.app.active)
                    self.assertIsNone(self.tx.allowed_release())

    def test_single_use_new_instance_can_be_stopped_on_failed_health(self):
        self.reset(initial=FIRST)
        self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
        self.app.compatibility = True
        self.app.failures["health"] = OSError()
        self.assertEqual(self.deploy(SECOND).status, "rolled_back")
        self.assertEqual(self.app.calls.count("stop"), 2)
        self.assertEqual(self.app.calls.count("start"), 2)
        self.assertEqual(self.app.current(), FIRST)
        self.assertTrue(self.app.active)

    def test_stop_intent_write_error_never_signals(self):
        for operation in ("deploy", "manual", "emergency", "hold"):
            for committed in (False, True):
                with self.subTest(operation=operation, committed=committed):
                    self.reset(initial=FIRST)
                    self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
                    if operation != "deploy":
                        self.deploy(SECOND)
                    self.app.calls.clear()
                    save = self.tx._save

                    def fail(db, entry):
                        if entry.phase == "stop_intent" and (
                            operation in ("deploy", "manual")
                            or (operation == "emergency" and entry.current == release("c"))
                            or (operation == "hold" and self.app.calls.count("stop") == 2)
                        ):
                            if committed:
                                save(db, entry)
                            raise sqlite3.OperationalError("journal")
                        return save(db, entry)

                    if operation in ("emergency", "hold"):
                        self.app.compatibility = True
                        self.app.healthy = lambda target: False
                    with patch.object(self.tx, "_save", fail):
                        with self.assertRaises(sqlite3.OperationalError):
                            if operation == "manual":
                                self.tx.rollback(SECOND)
                            else:
                                self.deploy(SECOND if operation == "deploy" else release("c"))
                    calls = self.app.calls.copy()
                    self.assertEqual(calls.count("stop"), {"deploy": 0, "manual": 0,
                                                          "emergency": 1, "hold": 2}[operation])
                    self.assertTrue(self.app.active)
                    for _ in range(2):
                        self.assertEqual(self.recover().status, "blocked")
                    self.assertEqual(self.app.calls, calls)
                    self.assertIsNone(self.tx.allowed_release())

    def test_refusal_journal_error_keeps_source_running(self):
        for operation in ("manual", "emergency", "hold"):
            for committed in (False, True):
                with self.subTest(operation=operation, committed=committed):
                    self.reset(initial=FIRST)
                    self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
                    self.deploy(SECOND)
                    self.app.calls.clear()
                    save = self.tx._save

                    def refuse():
                        self.app.calls.append("refused")
                        return False

                    def unhealthy(target):
                        if operation == "emergency" or target == SECOND:
                            self.app.stop = refuse
                        return False

                    def fail(db, entry):
                        if entry.reason in ("busy", "stop_refused"):
                            if committed:
                                save(db, entry)
                            raise sqlite3.OperationalError("refusal")
                        return save(db, entry)

                    if operation == "manual":
                        self.app.stop = refuse
                    else:
                        self.app.compatibility = True
                        self.app.healthy = unhealthy
                    with patch.object(self.tx, "_save", fail), self.assertRaises(sqlite3.OperationalError):
                        if operation == "manual":
                            self.tx.rollback(SECOND)
                        else:
                            self.deploy(release("c"))
                    for _ in range(2):
                        self.recover()
                    self.assertEqual(self.app.calls.count("refused"), 1)
                    self.assertTrue(self.app.active)
                    self.assertEqual(self.app.calls.count("stop"), {"manual": 0, "emergency": 1, "hold": 2}[operation])

    def test_manual_refusal_rechecks_running_without_restart(self):
        for value in (False, TimeoutError()):
            self.reset(initial=FIRST)
            self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
            self.deploy(SECOND)
            self.app.calls.clear()
            save = self.tx._save

            def inject(db, entry):
                saved = save(db, entry)
                if entry.phase == "returning" and entry.reason == "busy":
                    self.app.running = lambda: value
                    if isinstance(value, Exception):
                        self.app.running = lambda: self.app.step("running")
                        self.app.failures["running"] = value
                return saved

            self.app.stop = lambda: False
            with patch.object(self.tx, "_save", inject):
                self.assertEqual(self.tx.rollback(SECOND).status, "blocked")
            for _ in range(2):
                self.assertEqual(self.recover().status, "blocked")
            self.assertNotIn("start", self.app.calls)
            self.assertTrue(self.app.active)

    def test_recovery_read_failure_does_not_guess_phase(self):
        self.reset(initial=FIRST)
        self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
        with patch.object(self.app, "stop", side_effect=Interrupted()), self.assertRaises(Interrupted):
            self.deploy(SECOND)
        calls = self.app.calls.copy()
        with patch.object(Transaction, "_read", side_effect=sqlite3.OperationalError("read")):
            with self.assertRaises(sqlite3.OperationalError):
                self.recover()
        self.assertEqual(self.recover().reason, "stop_uncertain")
        self.assertEqual(self.recover().reason, "stop_uncertain")
        self.assertEqual(self.app.calls, calls)

    def test_refusal_delete_error_never_signals_twice(self):
        for committed in (False, True):
            self.reset(initial=FIRST)
            self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
            self.app.stop = lambda: self.app.calls.append("stop") or False
            connect = self.tx._connect

            class Fault:
                def __init__(self):
                    self.db = connect()

                def __getattr__(self, name):
                    return getattr(self.db, name)

                def __enter__(self):
                    return self.db.__enter__()

                def __exit__(self, *args):
                    return self.db.__exit__(*args)

                def execute(self, sql, *args):
                    if sql.startswith("DELETE FROM attempts"):
                        if committed:
                            self.db.execute(sql, *args)
                            self.db.commit()
                        raise sqlite3.OperationalError("delete")
                    return self.db.execute(sql, *args)

            with patch.object(self.tx, "_connect", Fault):
                with self.assertRaises(sqlite3.OperationalError):
                    self.deploy(SECOND)
            for _ in range(2):
                self.assertEqual(self.recover().status, "idle" if committed else "blocked")
            self.assertEqual(self.app.calls.count("stop"), 1)
            self.assertTrue(self.app.active)
            self.assertEqual(self.tx.allowed_release(), FIRST if committed else None)

    def test_duplicate_checks_actual_pointer_before_returning(self):
        self.deploy()
        self.app.calls.clear()
        self.app.pointer.write_text("foreign")

        def unexpected(*args):
            self.fail("provider called")

        target = FIRST.replace("-12-1-", "-12-2-")
        result = self.tx.deploy_lazy(target, unexpected, unexpected)
        self.assertEqual((result.status, result.reason), ("blocked", "unexpected_current"))
        self.assertIsNone(self.tx.allowed_release())
        self.assertEqual(self.recover().status, "blocked")
        self.assertEqual(self.app.calls, [])

    def test_single_use_precheck_or_refusal_never_repeats_stop(self):
        for mode in ("deploy", "manual", "emergency"):
            for refusal in (False, True):
                with self.subTest(mode=mode, refusal=refusal):
                    self.reset(initial=FIRST)
                    self.tx = self.app.tx = Transaction(self.root, self.app, single_use_stop=True)
                    if mode != "deploy":
                        self.deploy(SECOND)
                    self.app.calls.clear()

                    def inject():
                        if refusal:
                            def refuse():
                                self.app.calls.append("stop")
                                self.app.running = lambda: self.app.step("running")
                                self.app.failures["running"] = TimeoutError()
                                return False

                            self.app.stop = refuse
                        else:
                            owns = self.app.owns_process

                            def fail_once(target):
                                self.app.owns_process = owns
                                raise TimeoutError()

                            self.app.owns_process = fail_once

                    if mode == "emergency":
                        def unhealthy(target):
                            inject()
                            return False

                        self.app.healthy = unhealthy
                        result = self.deploy(release("c"))
                    else:
                        inject()
                        result = self.tx.rollback(SECOND) if mode == "manual" else self.deploy(SECOND)
                    self.assertEqual(result.status, "blocked")
                    self.app.running = lambda: self.app.active
                    for _ in range(2):
                        self.assertEqual(self.recover().status, "blocked")
                    self.assertEqual(self.app.calls.count("stop"), int(refusal) + int(mode == "emergency"))
                    self.assertTrue(self.app.active)
                    self.assertIsNone(self.tx.allowed_release())

    def test_success_history_and_deduplication(self):
        self.assertEqual(self.deploy().status, "deployed")
        result = self.deploy(SECOND)
        self.assertEqual((result.status, result.current, result.previous),
                         ("deployed", SECOND, FIRST))
        self.assertEqual(self.app.data.read_text(), "original+migration+new+migration+new")
        self.app.calls.clear()
        for target in (FIRST, SECOND, FIRST.replace("-12-1-", "-12-2-")):
            self.assertEqual(self.deploy(target).status, "duplicate")
        self.assertEqual(self.app.calls, [])
        self.assertEqual(self.recover().previous, FIRST)

    def test_disabled_and_empty_installation(self):
        for initial in ("initial", ""):
            with self.subTest(initial=initial):
                self.reset(running=False, initial=initial)
                self.assertEqual(self.deploy().status, "deployed")
                self.assertFalse(self.app.active)
                self.assertNotIn("start", self.app.calls)
                self.assertNotIn("stop", self.app.calls)
                self.app.failures["switch"] = OSError()
                self.assertEqual(self.deploy(SECOND).status, "rolled_back")
                self.assertFalse(self.app.active)
                self.assertEqual(self.app.data.read_text(), "original+migration")

    def test_deferrals_allow_retry(self):
        self.app.busy = True
        self.assertEqual(self.deploy().status, "deferred")
        self.assertEqual(self.app.calls, [])
        self.app.busy = False
        self.assertEqual(self.deploy(recheck=lambda release: False).reason, "stale")

        def busy_at_stop(release):
            self.app.busy = True
            return True

        self.assertEqual(self.deploy(recheck=busy_at_stop).status, "deferred")
        self.assertTrue(self.app.active)
        self.assertEqual(self.tx.allowed_release(), "initial")
        self.app.busy = False
        self.assertEqual(self.deploy().status, "deployed")

    def test_last_recheck_fails_before_apply(self):
        for response in (False, OSError("offline")):
            self.reset()
            answers = iter([True, response])

            def recheck(target):
                self.assertEqual(target, FIRST)
                value = next(answers)
                if isinstance(value, Exception):
                    raise value
                return value

            self.assertEqual(self.deploy(recheck=recheck).status, "rolled_back")
            self.assertNotIn("apply", self.app.calls)
            self.assertTrue(self.app.active)
            self.assertEqual(self.app.current(), "initial")

    def test_faults_before_admission(self):
        for step in ("stop", "snapshot", "migrate", "candidate", "apply", "switch", "verify"):
            for failure in (OSError, Interrupted):
                with self.subTest(step=step, failure=failure):
                    self.reset()
                    self.app.failures[step] = failure()
                    if failure is Interrupted:
                        with self.assertRaises(Interrupted):
                            self.deploy()
                        self.assertIsNone(self.tx.allowed_release())
                        result = self.recover()
                    else:
                        result = self.deploy()
                    self.assertEqual(result.status, "rolled_back")
                    self.assertEqual(self.app.current(), "initial")
                    self.assertEqual(self.app.data.read_text(), "original+new")
                    self.assertTrue(self.app.active)
                    self.assertEqual(self.app.calls.count("start"), 1)
                    self.assertEqual(self.deploy().status, "duplicate")

    def test_second_interruption_during_restore_or_return(self):
        for step in ("restore", "start"):
            self.reset()
            self.app.failures.update(apply=OSError(), **{step: Interrupted()})
            with self.assertRaises(Interrupted):
                self.deploy()
            self.assertEqual(self.recover().status, "rolled_back")
            self.assertEqual(self.app.data.read_text(), "original+new")
            self.assertEqual(self.app.calls.count("start"), 1)
            self.assertEqual(self.app.calls.count("restore"), 2 if step == "restore" else 1)

    def test_after_admission_preserves_new_data(self):
        for step in ("start", "health"):
            for failure in (Interrupted, OSError):
                self.reset()
                self.app.failures[step] = failure()
                if failure is Interrupted:
                    with self.assertRaises(Interrupted):
                        self.deploy()
                    self.assertEqual(self.recover().status, "deployed")
                else:
                    self.assertEqual(self.deploy().status, "blocked")
                    self.assertFalse(self.app.active)
                    self.assertIsNone(self.tx.allowed_release())
                    self.assertEqual(self.deploy(SECOND).status, "blocked")
                self.assertEqual(self.app.calls.count("start"), 1)
                self.assertNotIn("restore", self.app.calls)
                self.assertEqual(self.app.data.read_text(), "original+migration+new")

    def test_post_commit_error_reloads_admission(self):
        save = self.tx._save

        def fail_after_commit(db, entry):
            save(db, entry)
            if entry.phase == "admitted":
                raise sqlite3.OperationalError("ambiguous commit")
            return entry

        with patch.object(self.tx, "_save", fail_after_commit):
            with self.assertRaises(sqlite3.OperationalError):
                self.deploy()
        self.assertEqual(self.recover().status, "deployed")
        self.assertNotIn("restore", self.app.calls)
        self.assertEqual(self.app.data.read_text(), "original+migration+new")

    def test_pointer_drift_after_admission_blocks_before_start(self):
        save = self.tx._save

        def interrupt(db, entry):
            save(db, entry)
            if entry.phase == "admitted":
                raise Interrupted()
            return entry

        with patch.object(self.tx, "_save", interrupt):
            with self.assertRaises(Interrupted):
                self.deploy()
        self.app.pointer.write_text("unexpected")
        self.assertEqual(self.recover().status, "blocked")
        self.assertNotIn("start", self.app.calls)
        self.assertIsNone(self.tx.allowed_release())
        self.assertEqual(self.app.data.read_text(), "original+migration")

    def test_process_exit_during_apply(self):
        command = [
            sys.executable, "-B", "-c",
            "import os, sys\n"
            "from tests.test_transaction import Installation, FIRST, Path\n"
            "root = Path(sys.argv[1])\n"
            "app = Installation(root)\n"
            "app.active = False\n"
            "def terminate(release):\n"
            "    app.data.write_text('partial')\n"
            "    os._exit(23)\n"
            "app.apply = terminate\n"
            "app.tx.deploy(FIRST, root, lambda release: True)",
            str(self.root),
        ]
        self.assertEqual(subprocess.run(command, timeout=10).returncode, 23)
        self.assertEqual(self.app.data.read_text(), "partial")
        self.assertIsNone(self.tx.allowed_release())
        self.app.active = False
        self.assertEqual(self.recover().status, "rolled_back")
        self.assertEqual(self.app.data.read_text(), "original")
        self.assertFalse(self.app.active)

    def test_failed_restore_blocks(self):
        self.app.failures.update(apply=OSError(), restore=OSError())
        self.assertEqual(self.deploy().status, "blocked")
        self.app.failures["restore"] = OSError()
        self.assertEqual(self.recover().reason, "retry_exhausted")
        self.assertEqual(self.recover().status, "blocked")
        self.assertIsNone(self.tx.allowed_release())
        self.assertFalse(self.app.active)
        self.assertEqual(self.app.calls.count("restore"), 2)

    def test_blocked_stop_retries_without_restarting(self):
        def unhealthy(release):
            self.app.busy = True
            return False

        self.app.healthy = unhealthy
        self.assertEqual(self.deploy().reason, "stop_pending")
        self.assertTrue(self.app.active)
        self.app.busy = False
        self.assertEqual(self.recover().status, "blocked")
        self.assertFalse(self.app.active)
        self.assertEqual(self.app.data.read_text(), "original+migration+new")

    def test_lock_across_processes(self):
        command = [
            sys.executable, "-B", "-c",
            "from pathlib import Path; import sys; "
            "from toinex_cd.transaction import transaction_lock\n"
            "try:\n"
            "    with transaction_lock(Path(sys.argv[1])): pass\n"
            "except BlockingIOError: sys.exit(75)",
            str(self.root),
        ]
        with transaction_lock(self.root):
            self.assertEqual(subprocess.run(command, timeout=10).returncode, 75)
            self.assertEqual(self.tx.allowed_release(), "initial")
        subprocess.run(command, timeout=10, check=True)

    def test_probe_failures_and_interruptions(self):
        for step in ("probe_start", "probe_ready", "probe_stop"):
            for failure in (Interrupted, OSError):
                self.reset()
                self.app.failures[step] = failure()
                if failure is Interrupted:
                    with self.assertRaises(Interrupted):
                        self.deploy()
                    self.assertIsNone(self.tx.allowed_release())
                    result = self.recover()
                else:
                    result = self.deploy()
                self.assertEqual(result.status, "rolled_back")
                self.assertFalse(self.app.probing)
                self.assertEqual(self.app.current(), "initial")
                self.assertEqual(self.app.data.read_text(), "original+new")
                self.assertEqual(self.app.calls.count("start"), 1)

    def test_interrupted_before_probe(self):
        save = self.tx._save

        def interrupt(db, entry):
            save(db, entry)
            if entry.phase == "probing":
                raise Interrupted()
            return entry

        with patch.object(self.tx, "_save", interrupt):
            with self.assertRaises(Interrupted):
                self.deploy()
        self.assertNotIn("probe_start", self.app.calls)
        self.assertEqual(self.recover().status, "rolled_back")
        self.assertEqual(self.app.data.read_text(), "original+new")

    def test_final_recheck_after_probe(self):
        def recheck(release):
            return "probe_stop" not in self.app.calls

        self.assertEqual(self.deploy(recheck=recheck).status, "rolled_back")
        self.assertIn("probe_ready", self.app.calls)
        self.assertEqual(self.app.current(), "initial")
        self.assertEqual(self.app.data.read_text(), "original+new")

    def test_initial_sha_and_manual_rollback(self):
        self.reset(initial=FIRST)
        self.assertEqual(self.deploy(SECOND).status, "deployed")
        self.assertEqual(self.deploy(FIRST).status, "duplicate")
        self.app.compatibility = True
        result = self.tx.rollback(SECOND)
        self.assertEqual((result.status, result.current), ("rolled_back", FIRST))
        self.assertEqual(self.app.data.read_text(), "original+migration+new+new")
        self.assertEqual(self.tx.rollback(SECOND).status, "deferred")
        self.assertEqual(self.deploy(SECOND).status, "duplicate")
        self.assertNotIn("restore", self.app.calls)

    def test_code_only_return_after_launch_failure(self):
        for step in ("start", "health"):
            self.reset()
            self.app.compatibility = True
            self.app.failures[step] = OSError()
            self.assertEqual(self.deploy().status, "rolled_back")
            self.assertEqual(self.app.current(), "initial")
            self.assertEqual(self.app.data.read_text(), "original+migration+new+new")
            self.assertNotIn("restore", self.app.calls)

    def test_interrupted_manual_rollback_preserves_disabled_state(self):
        self.reset(initial=FIRST, running=False)
        self.deploy(SECOND)
        self.app.compatibility = True
        self.app.failures["switch"] = Interrupted()
        with self.assertRaises(Interrupted):
            self.tx.rollback(SECOND)
        self.assertIsNone(self.tx.allowed_release())
        self.assertEqual(self.recover().status, "rolled_back")
        self.assertEqual(self.app.current(), FIRST)
        self.assertFalse(self.app.active)
        self.assertEqual(self.app.data.read_text(), "original+migration")
        self.assertNotIn("restore", self.app.calls)

    def test_blocked_never_stops_foreign_process(self):
        self.app.failures["health"] = OSError()
        self.assertEqual(self.deploy().status, "blocked")
        self.app.active = True
        self.app.owned = False
        self.assertEqual(self.recover().status, "blocked")
        self.assertTrue(self.app.active)
        self.app.owned = True
        self.app.pointer.write_text("foreign")
        self.assertEqual(self.recover().status, "blocked")
        self.assertTrue(self.app.active)

    def test_manual_deferred_stop_and_incompatibility_keep_source(self):
        for reason in ("busy", "incompatible"):
            self.reset(initial=FIRST)
            self.deploy(SECOND)
            self.app.calls.clear()
            if reason == "busy":
                self.app.stop = lambda: self.app.calls.append("stop") or False
            result = self.tx.rollback(SECOND)
            self.assertEqual((result.status, result.reason), ("deferred", reason))
            self.assertEqual(self.app.calls.count("stop"), 1)
            self.assertEqual(self.app.calls.count("start"), int(reason == "incompatible"))
            self.assertIn("health", self.app.calls)
            self.assertNotIn("switch", self.app.calls)
            self.assertTrue(self.app.active)
            self.assertEqual(self.tx.allowed_release(), SECOND)
            self.assertEqual(self.recover().previous, FIRST)

    def test_emergency_stop_deferred_once(self):
        def unhealthy(release):
            self.app.stop = lambda: self.app.calls.append("stop") or False
            return False

        self.app.healthy = unhealthy
        self.assertEqual(self.deploy().reason, "stop_pending")
        self.assertEqual(self.app.calls.count("stop"), 2)
        self.assertIsNone(self.tx.allowed_release())

    def test_uncertain_state_after_stop_refusal_blocks_without_retry(self):
        self.reset(initial=FIRST)
        self.deploy(SECOND)
        self.app.calls.clear()

        def refuse():
            self.app.calls.append("stop")
            self.app.running = lambda: None
            return False

        self.app.stop = refuse
        self.assertEqual(self.tx.rollback(SECOND).status, "blocked")
        self.app.running = lambda: self.app.active
        for _ in range(2):
            self.assertEqual(self.recover().status, "blocked")
        self.assertTrue(self.app.active)
        self.assertEqual(self.app.calls.count("stop"), 1)
        self.assertIsNone(self.tx.allowed_release())

    def test_emergency_continues_after_deferred_stop(self):
        self.reset(initial=FIRST)
        self.deploy(SECOND)
        self.app.compatibility = True
        healthy = self.app.healthy

        def unhealthy(release):
            self.app.busy = True
            return False

        self.app.healthy = unhealthy
        self.assertEqual(self.deploy(release("c")).reason, "stop_pending")
        self.assertEqual(self.recover().reason, "stop_pending")
        self.app.healthy = healthy
        self.app.busy = False
        self.assertEqual(self.recover().status, "rolled_back")
        self.assertEqual(self.recover().status, "idle")
        self.assertEqual(self.app.current(), SECOND)
        self.assertEqual(self.recover().previous, FIRST)
        self.assertTrue(self.app.active)
        self.assertNotIn("restore", self.app.calls)

    def test_manual_busy_health_failure_never_stops_source(self):
        self.reset(initial=FIRST)
        self.deploy(SECOND)
        self.app.calls.clear()
        self.app.stop = lambda: self.app.calls.append("stop") or False
        self.app.failures["health"] = TimeoutError()
        self.assertEqual(self.tx.rollback(SECOND).status, "blocked")
        for _ in range(2):
            self.assertEqual(self.recover().status, "blocked")
        self.assertEqual(self.app.calls.count("stop"), 1)
        self.assertTrue(self.app.active)

    def test_manual_failure_restores_source(self):
        for step in ("before_stop", "stop", "compatible"):
            self.reset(initial=FIRST)
            self.deploy(SECOND)
            self.app.calls.clear()
            if step == "before_stop":
                self.app.stop = lambda: self.app.step("before_stop")
            self.app.failures[step] = OSError()
            self.assertEqual(self.tx.rollback(SECOND).status, "deferred")
            for _ in range(2):
                self.assertEqual(self.recover().status, "idle")
            self.assertEqual(self.app.current(), SECOND)
            self.assertTrue(self.app.active)
            self.assertEqual(self.app.calls.count("before_stop") + self.app.calls.count("stop"), 1)
            self.assertNotIn("switch", self.app.calls)

    def test_manual_interrupted_at_switch_decision(self):
        for committed in (False, True):
            self.reset(initial=FIRST)
            self.deploy(SECOND)
            self.app.calls.clear()
            self.app.compatibility = True
            save = self.tx._save

            def interrupt(db, entry):
                if entry.phase == "manual_switch":
                    if committed:
                        save(db, entry)
                    raise Interrupted()
                return save(db, entry)

            with patch.object(self.tx, "_save", interrupt), self.assertRaises(Interrupted):
                self.tx.rollback(SECOND)
            self.assertEqual(self.app.current(), SECOND)
            self.assertFalse(self.app.active)
            self.assertEqual(self.recover().status, "rolled_back" if committed else "deferred")
            self.assertEqual(self.recover().status, "idle")
            self.assertEqual(self.app.current(), FIRST if committed else SECOND)
            self.assertEqual(self.app.calls.count("start"), 1)
            self.assertEqual(self.app.calls.count("switch"), int(committed))
            self.assertTrue(self.app.active)

    def test_resume_io_failure_rechecks_before_start(self):
        for method in ("current", "running", "startable", "start"):
            for compatible in (True, False):
                with self.subTest(method=method, compatible=compatible):
                    self.reset(initial=FIRST)
                    self.deploy(SECOND)
                    self.app.compatibility = compatible
                    self.app.calls.clear()
                    original = getattr(self.app, method)
                    save = self.tx._save

                    def fail_once(*args):
                        setattr(self.app, method, original)
                        raise TimeoutError()

                    def inject(db, entry):
                        saved = save(db, entry)
                        if entry.phase == "returning" and entry.reason in (None, "incompatible"):
                            setattr(self.app, method, fail_once)
                        return saved

                    with patch.object(self.tx, "_save", inject):
                        result = self.tx.rollback(SECOND)
                    self.assertEqual((result.status, result.reason), ("blocked", "retry_pending"))
                    self.assertFalse(self.app.active)
                    self.assertEqual(self.recover().status, "rolled_back" if compatible else "deferred")
                    self.assertEqual(self.recover().status, "idle")
                    self.assertEqual(self.app.current(), FIRST if compatible else SECOND)
                    self.assertTrue(self.app.active)
                    self.assertEqual(self.app.calls.count("start"), 1)

    def test_resume_retry_rejects_unknown_state(self):
        for state in ("pointer", "running", "startable", "timeout"):
            self.reset(initial=FIRST)
            self.deploy(SECOND)
            self.app.compatibility = True
            self.app.calls.clear()
            self.app.startable = lambda release: self.app.step("startable")
            self.app.failures["startable"] = TimeoutError()
            self.assertEqual(self.tx.rollback(SECOND).reason, "retry_pending")
            if state == "pointer":
                self.app.pointer.write_text("foreign")
            elif state == "running":
                self.app.running = lambda: None
            elif state == "startable":
                self.app.startable = lambda release: False
            else:
                self.app.failures["startable"] = TimeoutError()
            for _ in range(2):
                self.assertEqual(self.recover().status, "blocked")
            self.assertNotIn("start", self.app.calls)
            self.assertIsNone(self.tx.allowed_release())

    def test_rollback_effect_boundaries(self):
        for manual in (True, False):
            operations = ("switch", "verify", "start", "healthy")
            if not manual:
                operations += ("stop", "compatible")
            for operation in operations:
                for after in (False, True):
                    for failure in (OSError, TimeoutError, Interrupted):
                        with self.subTest(manual=manual, operation=operation, after=after, failure=failure):
                            self.reset(initial=FIRST)
                            self.deploy(SECOND)
                            self.app.compatibility = True
                            self.app.calls.clear()
                            original = getattr(self.app, operation)
                            calls = []

                            def fault(*args):
                                calls.append(args)
                                if len(calls) == 1:
                                    if after:
                                        original(*args)
                                    raise failure()
                                return original(*args)

                            if manual:
                                setattr(self.app, operation, fault)
                            else:
                                def unhealthy(target):
                                    setattr(self.app, "healthy", lambda release: True)
                                    setattr(self.app, operation, fault)
                                    return False

                                self.app.healthy = unhealthy

                            def run():
                                return self.tx.rollback(SECOND) if manual else self.deploy(release("c"))

                            if failure is Interrupted:
                                with self.assertRaises(Interrupted):
                                    run()
                            else:
                                self.assertEqual(run().status, "blocked")
                            self.assertEqual(self.recover().status, "rolled_back")
                            self.assertEqual(self.recover().status, "idle")
                            self.assertEqual(self.app.current(), FIRST if manual else SECOND)
                            self.assertTrue(self.app.active)
                            self.assertNotIn("restore", self.app.calls)
                            if operation in ("switch", "start"):
                                self.assertEqual(len(calls), 1 if after else 2)

    def test_snapshot_rollback_effect_boundaries(self):
        for operation in ("restore", "switch", "verify", "start", "healthy"):
            for after in (False, True):
                for failure in (OSError, Interrupted):
                    self.reset()
                    self.app.failures["apply"] = OSError()
                    original = getattr(self.app, operation)
                    calls = []

                    def fault(*args):
                        calls.append(args)
                        if len(calls) == 1:
                            if after:
                                original(*args)
                            raise failure()
                        return original(*args)

                    setattr(self.app, operation, fault)
                    if failure is Interrupted:
                        with self.assertRaises(Interrupted):
                            self.deploy()
                    else:
                        self.assertEqual(self.deploy().status, "blocked")
                    self.assertEqual(self.recover().status, "rolled_back")
                    self.assertEqual(self.recover().status, "idle")
                    self.assertEqual(self.app.data.read_text(), "original+new")
                    self.assertTrue(self.app.active)
                    self.assertEqual(self.app.calls.count("start"), 1)

    def test_manual_switch_retry_exhaustion_and_pointer_drift(self):
        for drift in (False, True):
            self.reset(initial=FIRST)
            self.deploy(SECOND)
            self.app.compatibility = True
            self.app.calls.clear()

            def fail(target):
                self.app.calls.append("switch")
                raise OSError()

            self.app.switch = fail
            self.assertEqual(self.tx.rollback(SECOND).status, "blocked")
            if drift:
                self.app.pointer.write_text("foreign")
            for _ in range(2):
                self.assertEqual(self.recover().status, "blocked")
            self.assertEqual(self.app.calls.count("switch"), 1 if drift else 2)
            self.assertIsNone(self.tx.allowed_release())
            self.assertFalse(self.app.active)

    def test_emergency_preserves_previous_success(self):
        self.reset(initial=FIRST)
        self.deploy(SECOND)
        self.app.compatibility = True
        self.app.failures["health"] = OSError()
        result = self.deploy(release("c"))
        self.assertEqual((result.status, result.current, result.previous),
                         ("rolled_back", SECOND, FIRST))
        self.assertEqual(self.recover().previous, FIRST)
        self.assertNotIn("restore", self.app.calls)

    def test_restart_interrupted_before_and_after_launch(self):
        for phase in ("starting", "restarting"):
            for before in (True, False):
                self.reset()
                if phase == "restarting":
                    self.app.failures["apply"] = OSError()
                save = self.tx._save

                def interrupt(db, entry):
                    save(db, entry)
                    if entry.phase == phase and before:
                        raise Interrupted()
                    return entry

                if not before:
                    self.app.failures["start"] = Interrupted()
                with patch.object(self.tx, "_save", interrupt), self.assertRaises(Interrupted):
                    self.deploy()
                self.assertEqual(self.app.active, not before)
                result = self.recover()
                self.assertEqual(result.status, "deployed" if phase == "starting" else "rolled_back")
                self.assertTrue(self.app.active)
                self.assertEqual(self.app.calls.count("start"), 1)

    def test_uncertain_launch_blocks_without_duplicate_start(self):
        self.app.launching = True
        self.assertEqual(self.deploy().status, "blocked")
        self.assertEqual(self.recover().status, "blocked")
        self.assertNotIn("start", self.app.calls)
        self.assertIsNone(self.tx.allowed_release())

    def test_replaced_process_during_health_is_not_stopped(self):
        def replaced(release):
            self.app.owned = False
            return True

        self.app.healthy = replaced
        self.assertEqual(self.deploy().status, "blocked")
        self.assertTrue(self.app.active)
        self.assertEqual(self.app.calls.count("stop"), 1)
        self.assertEqual(self.recover().status, "blocked")
        self.assertEqual(self.app.calls.count("stop"), 1)

    def test_invalid_inputs_and_missing_journal_fail_closed(self):
        for invalid in ("../x", FIRST.upper(), FIRST + "\n", FIRST.replace("-12-", "-0-")):
            with self.assertRaises(ValueError):
                self.deploy(invalid)
        with self.assertRaises(FileExistsError):
            self.tx.initialize()
        self.tx.path.unlink()
        with self.assertRaises(sqlite3.OperationalError):
            self.recover()
        self.assertFalse(self.tx.path.exists())
        self.assertEqual(self.app.calls, [])


if __name__ == "__main__":
    unittest.main()
