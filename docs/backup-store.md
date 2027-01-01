# Verifying encrypted copies with rclone

Use a dedicated controller account, private directories and a trusted absolute path to rclone. Give the account a separate rclone configuration scoped to the chosen storage. Protect the file and its parent directory, including inherited Windows ACLs. On POSIX use mode 0600. OAuth refresh can require write access to the configuration. Keep the restore identity offline, outside the application host.

Run [listremotes](https://rclone.org/commands/rclone_listremotes/) with JSON output to check backend types during onboarding. The store expects an exact remote name from its own file and a matching backend type. A descriptive remote name alone is insufficient. A wrapper backend such as crypt or alias needs separate verification of its underlying storage. Confirm the owner, endpoint, access and prefix before use. Use trusted settings without command hooks. The controller supplies a minimal environment and disables password prompts. The offline test uses rclone 1.76 and the local backend.

```python
from pathlib import Path
from secrets import token_hex
from toinex_cd.backup import seal, restore
from toinex_cd.backup_store import ObjectRef, RcloneStore

store = RcloneStore(Path("/usr/local/bin/rclone"), Path("/etc/controller/rclone.conf"),
                    "archive", "backups", "yandex")
store.check_backend()
scope = dict(project="sample", environment="prod", snapshot_id=token_hex(16))
archive = Path("spool") / (scope["snapshot_id"] + ".age")
digest = seal(Path("snapshot"), archive, Path("recipient.txt"), **scope)
ref = ObjectRef(**scope, kind="nightly", digest=digest, size=archive.stat().st_size)
store.publish(archive, ref)
```

The operator supplies a consistent, immutable [snapshot](backup.md). Use a new random snapshot ID for each snapshot. Save the sealed bytes and the entire reference in a trusted journal before upload. Record success only after the function returns. Serialize writers. Retry failures with the same sealed object and reference. Keep earlier successful copies until the retention policy explicitly allows removal. This transport does not prune objects.

The remote key includes the project, environment, class, snapshot ID and ciphertext digest. [copyto](https://rclone.org/commands/rclone_copyto/) skips existing objects and requests immutable transfers. Each attempt reads the stored bytes back using [cat](https://rclone.org/commands/rclone_cat/) with a cap of the expected size plus one. The controller checks exact size and SHA-256. Plan for a second transfer and a temporary local copy. Server-enforced immutability, access control and retention are separate storage settings.

On an isolated recovery machine, obtain the reference from the protected journal and prepare a new private directory. Use the same backend and prefix with read-only credentials. Fetch, decrypt and inspect without activating services.

```python
download = Path("inspection") / (ref.snapshot_id + ".age")
store.fetch(ref, download)
restore(download, Path("inspection") / ref.snapshot_id, Path("offline-identity.txt"),
        project=ref.project, environment=ref.environment, snapshot_id=ref.snapshot_id,
        digest=ref.digest)
```

Verify the quarantine marker, database integrity and application-level invariants before considering a restore. A successful upload or read-back alone does not demonstrate recoverability. In a controlled environment with trusted age and age-keygen binaries on PATH, set `TOINEX_TEST_RCLONE` to the absolute path of a trusted rclone binary and run `python -B -m unittest discover -s tests -p test_backup_roundtrip.py -v`. Without this variable the exercise is skipped. It uses a temporary identity, a synthetic SQLite database and a local test remote.
