# Selecting a release

Install the controller and the authenticated provider with `python -m pip install ".[github]"` from a reviewed checkout. Keep the operator's profile, adapter, trusted dependencies and application state outside the downloaded package.

## Operator policy

Start from [the example](../examples/profile.json) and [profile schema](../schemas/profile.schema.json). Use the operator's expected values, never values learned from the archive being installed.

- Pin the numeric repository ID and full name. Set the workflow ID, repository path and SHA-256 digest of the workflow file as stored in the commit. Hash the original bytes, including newlines. An approved workflow change requires a corresponding policy update.
- List the exact names of the jobs required on the current attempt. Put the job that uploads the package last. A partial rerun missing one of the required checks cannot supply a release.
- Pin the dependency lock digest in `dependencies`. Compute it independently in CI. The profile supplies an expected digest for comparison. The application adapter must still verify the runtime and dependencies it installs.
- Use a distinct state root, credentials and mutable data for each environment. Set `staging` to null explicitly for production-only installations. A staging identifier requires a separate successful staging receipt for the exact release before production. This provider selects a package only. It does not grant permission to install it.
- Select a locally registered adapter by ID. Never resolve an executable, module or command from the package manifest.

## Build

Pass a dedicated output directory, the actual commit and the current run and attempt. For example, in a trusted GitHub Actions push job running Bash:

```sh
toinex-cd build profile.json dist/release --sha "$GITHUB_SHA" --run-id "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT"
```

Use the printed name as the upload name. Upload the contents of that directory with the manifest at the root of the ZIP. Do not upload the checkout. Keep main packages for 30 days and PR packages for 7 days.

## Admission boundary

`Production.resolve()` checks the repository, main ref, push workflow, commit, attempt, jobs, upload window, artifact ID, digest and expiry. It rejects ambiguous runs and duplicate packages. `Production.stage()` rechecks the candidate and sends the download through the ZIP verifier. Use private, previously unused paths for the archive and extracted package.

Pass a callback bound to this candidate to the transaction engine. Check the current deployment policy, operator pause and any staging receipt in the same callback. Return false if a required check cannot be completed. Use `Production.recheck(candidate, release)` for fresh remote evidence. When a network request fails the callback must never fall back to stale evidence.

GitHub provides separate reads for the run and branch. Each final check reads the latest attempt and branch without a cache and checks expiry again. A change after the corresponding response can race the local admission. No atomic GitHub and host transaction is available. Monitor the head again on the next poll. Do not undo application writes on a later head change.

The publication window is a consistency check. It does not authenticate the uploading job. A trusted workflow must isolate the package builder from untrusted code and prevent any other job from uploading under the release name. Pin external actions and review the build inputs.

See the GitHub REST contracts for [workflow runs](https://docs.github.com/en/rest/actions/workflow-runs), [attempt jobs](https://docs.github.com/en/rest/actions/workflow-jobs) and [artifacts](https://docs.github.com/en/rest/actions/artifacts).
