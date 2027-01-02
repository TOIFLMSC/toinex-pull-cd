# Local production admission

The [controller](controller.md) accepts a local policy callback. For a production-only
installation, pass `Admission(absolute_path, profile)` from `toinex_cd.admission`.
Use the same validated profile as the provider. This policy rejects profiles with a staging
environment. It cannot attest that a build passed staging.

## Prepare a decision

The following commands print JSON to standard output. They make no network calls and do
not update an installation. Run one command for the desired policy.

```sh
toinex-cd decision profile.json --mode paused
toinex-cd decision profile.json --mode exact --release "$VERIFIED_RELEASE"
toinex-cd decision profile.json --mode automatic
```

- Start with `paused`. No new deployment can pass a subsequent check.
- For `exact`, independently review the source and the build. Use the full release identifier
  from [shadow verification](shadow.md). It includes the commit, workflow run, attempt,
  artifact ID and archive digest. A rerun needs a new decision. This grant stays in force
  until replaced. The transaction journal separately prevents duplicate deployments.
- Enable `automatic` only after securing the production branch, mandatory review, workflow
  and CI permissions. It admits **every eligible build** for that profile. The provider
  verifies the push and required jobs. It cannot guarantee that a human reviewed the change.

Each decision includes a digest of the parsed profile. After changing the profile, restart
the controller with the reviewed profile and issue a new decision. The digest detects drift.
Anyone who can write the decision can authorize a release.

## Publish and revoke

Use a trusted local operator account. Keep the file and its entire directory chain outside
application control, deployment state and package trees. Protect all ancestors from renames
and writes by untrusted accounts. Use a canonical absolute path with no links. On POSIX,
use a private directory (0700) and file (0600) owned by the controller account, or provision
root-owned equivalents readable by the controller. On Windows, enforce equivalent ACLs
independently. The reader does not audit ACLs.

Write UTF-8 without a BOM to a new private file in that directory, check the command
exit status and content, flush it and atomically replace the live file. Sync the directory
where supported. Never truncate the live file in place. Missing, invalid or inaccessible
decisions deny admission. Test the reader under the controller identity before enabling updates.

The controller rereads the decision at each admission check. A pause observed before stopping
defers the attempt. A pause observed during migration or probing triggers recovery to the
previous version. A pause after the final check cannot cancel an already admitted start.
Recovery and rollback remain available offline. Use the installation's separate emergency
stop procedure when an immediate halt is required.
