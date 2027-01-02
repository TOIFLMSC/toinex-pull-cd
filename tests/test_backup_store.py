import hashlib
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from toinex_cd.backup_store import ObjectRef, RcloneStore, StoreError
from toinex_cd.backup import MAX_CIPHERTEXT


class StoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.config = self.root / "store.conf"
        self.config.write_bytes(b"operator secret")
        self.config.chmod(0o600)
        self.source = self.root / "snapshot.age"
        self.source.write_bytes(b"age-encryption.org/v1\nciphertext")
        self.payload = self.source.read_bytes()
        self.ref = ObjectRef("sample", "prod", "predeploy", "e"*32,
                             "sha256:" + hashlib.sha256(self.payload).hexdigest(), len(self.payload))
        self.store = RcloneStore(Path(sys.executable), self.config, "store", "archives", "yandex")
        self.remote = {}
        self.calls = []

    def run_tool(self, args, **kw):
        self.calls.append(args)
        self.assertFalse(set(kw["env"]) & {"RCLONE_CONFIG_STORE_TYPE", "GITHUB_TOKEN", "AGE_KEY"})
        self.assertIs(kw["stdin"], subprocess.DEVNULL)
        self.assertIs(kw["stderr"], subprocess.DEVNULL)
        self.assertGreater(kw["timeout"], 0)
        if args[1] == "listremotes":
            return subprocess.CompletedProcess(args, 0, json.dumps([
                dict(name="store", type="yandex", source="file", description="private")
            ]).encode())
        if args[1] == "copyto":
            self.assertIn("--immutable", args)
            self.assertIn("--ignore-existing", args)
            self.remote.setdefault(args[3], Path(args[2]).read_bytes())
        elif args[1] == "cat":
            self.assertIn("--count", args)
            size = int(args[args.index("--count")+1])
            self.assertEqual(size, self.ref.size+1)
            kw["stdout"].write(self.remote[args[2]][:size])
        else:
            self.fail(args[1])
        return subprocess.CompletedProcess(args, 0)

    def test_read_back_and_replay(self):
        with patch("subprocess.run", self.run_tool), patch.dict(os.environ, {
            "RCLONE_CONFIG_STORE_TYPE":"local", "GITHUB_TOKEN":"private", "AGE_KEY":"private"
        }):
            for _ in range(2):
                self.store.publish(self.source, self.ref)
            out = self.root / "download.age"
            self.store.fetch(self.ref, out)
            self.assertEqual(out.read_bytes(), self.payload)
            self.assertEqual(sum(x[1] == "cat" for x in self.calls), 3)
            self.assertEqual(len(self.remote), 1)
            self.assertIn("store:archives/sample/prod/predeploy/", next(iter(self.remote)))
            out.write_bytes(b"existing")
            with self.assertRaises(FileExistsError):
                self.store.fetch(self.ref, out)
            self.assertEqual(out.read_bytes(), b"existing")

    def test_wrong_config_and_failures_are_redacted(self):
        for result in (subprocess.CompletedProcess([],0,b"[]"),
                       subprocess.CompletedProcess([],0,b'[{"name":"store","type":"local","source":"file"}]'),
                       subprocess.CalledProcessError(1, "private"), subprocess.TimeoutExpired("private",1)):
            with patch("subprocess.run", side_effect=[result]) as runner:
                with self.assertRaises(StoreError) as caught:
                    self.store.publish(self.source, self.ref)
                self.assertEqual(runner.call_count, 1)
                self.assertNotIn("private", str(caught.exception))
                self.assertIsNone(caught.exception.__context__)

    def test_origin_replaced_during_backend_check(self):
        def replace_after_validation(args, **kwargs):
            if args[1] == "listremotes":
                self.source.write_bytes(b"private application data")
            return self.run_tool(args, **kwargs)

        with patch("subprocess.run", replace_after_validation):
            self.store.publish(self.source, self.ref)
        self.assertEqual(list(self.remote.values()), [self.payload])

    def test_object_boundaries(self):
        for update in ({"size": MAX_CIPHERTEXT + 1}, {"size": True},
                       {"project": "x"*129}, {"environment": "x"*129}):
            with self.assertRaises(ValueError):
                replace(self.ref, **update)
        replace(self.ref, size=MAX_CIPHERTEXT, project="x"*128, environment="e"*128)

    def test_corrupt_storage_never_replaces_a_file(self):
        with patch("subprocess.run", self.run_tool):
            self.store.publish(self.source, self.ref)
            key = next(iter(self.remote))
            for data in [self.payload[:-1], self.payload+b"+", b"x"*self.ref.size]:
                self.remote[key] = data
                with self.assertRaises(StoreError):
                    self.store.publish(self.source, self.ref)
                self.assertEqual(self.remote[key], data)
                target = self.root / "copy.age"
                with self.assertRaises(StoreError):
                    self.store.fetch(self.ref, target)
                self.assertFalse(target.exists())

    def test_local_damage_and_unsafe_paths_fail_before_network(self):
        with patch("subprocess.run") as process:
            self.source.write_bytes(b"cleartext")
            with self.assertRaises(StoreError):
                self.store.publish(self.source, self.ref)
            for remote, prefix in [("store:/", "ok"), ("-store", "ok"), ("store", "../other"),
                                   ("store", "/root"), ("store", "p//x"), ("x", "a:b")]:
                with self.assertRaises(ValueError):
                    RcloneStore(Path(sys.executable), self.config, remote, prefix, "yandex")
            process.assert_not_called()

    def test_real_local_round_trip(self):
        binary = os.environ.get("TOINEX_TEST_RCLONE")
        if not binary:
            self.skipTest("set TOINEX_TEST_RCLONE to an absolute executable path")
        self.config.write_text("[test]\ntype = local\n")
        store = RcloneStore(Path(binary), self.config, "test", "archives", "local")
        store.publish(self.source, self.ref)
        store.publish(self.source, self.ref)
        copy = self.root / "restored.age"
        store.fetch(self.ref, copy)
        self.assertEqual(copy.read_bytes(), self.payload)
        self.assertTrue((self.root / "archives").is_dir())
