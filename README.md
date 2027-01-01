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
```

The example explicitly disables staging and uses placeholder identifiers and digests. The check validates the local profile only. The [CI workflow](.github/workflows/ci.yml) builds a wheel and exercises the CLI on Ubuntu and Windows.

## Contracts

- [Profile and artifact selection](docs/selection.md) covers the trust boundary and conditions for accepting a push.
- [Build and verify a package](docs/bundle.md) describes the ZIP format, file limits and integrity checks.
- [Authenticate with a GitHub App](docs/github-app.md) and [fetch a private artifact](docs/github-http.md) describe token scope and transport.
- [Transaction adapter](docs/transaction.md) explains recovery, controlled startup and offline rollback.

## Design goals

- Bind each installation to a specific controller version, repository, workflow and environment.
- Verify the exact artifact before scheduling downtime. Promote the same build through staging when staging is configured.
- Prepare migrations on a copy, record the transition and recover locally after interruption.
- Keep previous code available offline. Preserve new writes when reverting a running release.

## License

[MIT](LICENSE)
