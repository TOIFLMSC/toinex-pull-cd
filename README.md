# Toinex Pull CD

Pull-based delivery from GitHub Actions to Linux and Windows. The target host checks for an approved build over an outbound connection. Application data, credentials and deployment policy stay on the host.

**Development status** — the package contains build and verification commands, GitHub App authentication, an Actions artifact provider and a local transaction engine. The 1.0.0 contract is under development. No production release is available yet.

## Try it locally

From the repository root, use Python 3.12 or later in a virtual environment. These checks use synthetic inputs and require no GitHub credentials.

```sh
python -m pip install -e ".[test]"
python -m unittest discover -s tests -v
toinex-cd check examples/profile.json
python -m pip wheel --no-deps -w dist .
python -I -B tools/verify_wheel.py dist
```

Build in a fresh checkout with an empty output directory. Reusing a build tree across
branches can include modules removed from the current branch. The wheel check compares
the file list, source bytes and license with this checkout before installation. It assumes
a trusted build environment and does not authenticate externally supplied wheels.

The example explicitly disables staging and uses placeholder identifiers and digests. The check validates the local profile only. The [CI workflow](.github/workflows/ci.yml) builds a wheel and exercises the CLI on Ubuntu and Windows.

## Observe an installation

Use [shadow mode](docs/shadow.md) to verify production artifacts without running the package or changing the application. Install the GitHub extra with `python -m pip install ".[github]"`. Supply an operator-approved profile and a dedicated empty state directory. Keep the profile and key outside that directory. Never share it with deployment transactions.

```sh
toinex-cd shadow /etc/controller/profile.json --state /var/lib/controller/shadow \
  --client-id Iv1.example --installation-id 456 --key-file /etc/controller/key.pem
```

Run as a dedicated controller account. Restrict the state directory and key to that account. On POSIX use modes 0700 and 0600 respectively. On Windows provision and verify restrictive ACLs before use. The controller reads the file again when signing a new token. Restart the observer after changing its profile.

The default is a single check. Exit status zero means `verified` or `unchanged`. A failed or busy check returns one. Add `--watch` to wait 120 seconds plus up to six seconds of jitter after each check. Consecutive outages increase that delay to at most 960 seconds plus jitter. Output is one JSON record per check. A successful observation never authorizes deployment.

## Contracts

- [Production controller](docs/controller.md) connects artifact selection to a single installation.
- [Local admission](docs/admission.md) describes how to pause updates or authorize a verified build.
- [Profile and artifact selection](docs/selection.md) covers the trust boundary and conditions for accepting a push.
- [Build and verify a package](docs/bundle.md) describes the ZIP format, file limits and integrity checks.
- [Authenticate with a GitHub App](docs/github-app.md) and [fetch a private artifact](docs/github-http.md) describe token scope and transport.
- [Transaction adapter](docs/transaction.md) explains recovery, controlled startup and offline rollback.
- [Encrypted snapshots](docs/backup.md) and [storage and recovery](docs/backup-store.md) cover sealing, read-back and isolated restore drills.

## Design goals

- Bind each installation to a specific controller version, repository, workflow and environment.
- Verify the exact artifact before scheduling downtime. Promote the same build through staging when staging is configured.
- Prepare migrations on a copy, record the transition and recover locally after interruption.
- Keep previous code available offline. Preserve new writes when reverting a running release.

## License

[MIT](LICENSE)
