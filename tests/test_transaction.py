"""Local failure injection with a file-backed installation and no external effects."""

from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from toinex_cd.transaction import Transaction, transaction_lock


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
        if self.tx.allowed_release() != self.current():
            raise AssertionError("launch not admitted")
        self.active = True
        self.data.write_text(self.data.read_text() + "+new")
        self.step("start")

    def healthy(self, release):
        self.step("health")
        return self.active and self.current() == release


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.reset()

    def reset(self, *, running=True, initial="initial"):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.app = Installation(self.root)
        self.app.active = running
        self.app.pointer.write_text(initial)
        self.tx = self.app.tx
        self.tx.initialize()

    def deploy(self, target=FIRST, recheck=lambda release: True):
        return self.tx.deploy(target, self.root, recheck)

    def recover(self):
        return Transaction(self.root, self.app).recover()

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
