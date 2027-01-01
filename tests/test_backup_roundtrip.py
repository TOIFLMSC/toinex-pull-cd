"""Full offline rehearsal using only a temporary key, database and local rclone remote."""

from contextlib import closing
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import unittest

from toinex_cd.backup import restore, seal
from toinex_cd.backup_store import RcloneStore, ObjectRef, StoreError


@unittest.skipUnless(os.environ.get("TOINEX_TEST_RCLONE"),
                     "requires opt-in with an absolute TOINEX_TEST_RCLONE path")
class OfflineRestoreTests(unittest.TestCase):
    def test_encrypted_database_round_trip(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "snapshot"
            source.mkdir()
            db = source / "synthetic.sqlite"
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute("CREATE TABLE jobs(id INTEGER PRIMARY KEY, state TEXT)")
                conn.execute("INSERT INTO jobs VALUES(101, 'delivery_unknown')")
            key = root / "lab.agekey"
            recipient = root / "recipient"
            keygen = shutil.which("age-keygen")
            self.assertTrue(keygen and Path(keygen).is_absolute())
            safe = {k: v for k, v in os.environ.items()
                    if k.upper() in {"SYSTEMROOT", "WINDIR", "TEMP", "TMP", "SYSTEMDRIVE"}}
            usage = subprocess.run([keygen, "--help"], timeout=20,
                                   env=safe, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            # Generate the supported X25519 fixture even when hybrid keys are the default.
            flags = ["-pq=false"] if b"-pq" in usage.stdout else []
            subprocess.run([keygen, *flags, "-o", key], check=True, env=safe,
                           timeout=20, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with recipient.open("xb") as out:
                subprocess.run([keygen, "-y", key], check=True, env=safe,
                               timeout=20, stdout=out, stderr=subprocess.DEVNULL)
            config = root / "test.conf"
            config.write_text("[offline]\ntype = local\n")
            config.chmod(0o600)
            scope = dict(project="sample", environment="prod", snapshot_id=secrets.token_hex(16))
            sealed = root / "archive.age"
            digest = seal(source, sealed, recipient, **scope)
            self.assertNotIn(b"delivery_unknown", sealed.read_bytes())
            ref = ObjectRef(kind="nightly", digest=digest, size=sealed.stat().st_size, **scope)
            store = RcloneStore(Path(os.environ["TOINEX_TEST_RCLONE"]), config,
                                "offline", "lab", "local")
            store.publish(sealed, ref)
            store.publish(sealed, ref)
            copy = root / "received.age"
            store.fetch(ref, copy)
            restored = root / "quarantine"
            with self.assertRaises(ValueError):
                restore(copy, restored, key, digest=digest, **dict(scope, environment="stg"))
            self.assertFalse(restored.exists())
            restore(copy, restored, key, digest=digest, **scope)
            self.assertTrue((restored / ".restore-quarantine").is_file())
            self.assertEqual((restored / db.name).read_bytes(), db.read_bytes())
            with closing(sqlite3.connect((restored / db.name).as_uri() + "?mode=ro", uri=True)) as conn:
                self.assertEqual(conn.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
                self.assertEqual(conn.execute("SELECT * FROM jobs").fetchall(), [(101,"delivery_unknown")])
            with self.assertRaises(ValueError):
                restore(copy, restored, key, digest=digest, **scope)
            remote = root / "lab" / ref.key()
            damaged = bytearray(remote.read_bytes())
            damaged[-1] ^= 1
            remote.write_bytes(damaged)
            with self.assertRaises(StoreError):
                store.publish(sealed, ref)
            self.assertEqual(remote.read_bytes(), damaged)
            with self.assertRaises(StoreError):
                store.fetch(ref, root / "damaged.age")
            self.assertFalse((root / "damaged.age").exists())
            wrong_digest = "sha256:" + hashlib.sha256(damaged).hexdigest()
            with self.assertRaises(ValueError):
                restore(remote, root / "bad-restore", key, digest=wrong_digest, **scope)
            self.assertFalse((root / "bad-restore").exists())
