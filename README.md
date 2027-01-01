# Toinex Pull CD

Pull-based delivery from GitHub Actions to Linux and Windows. The target host checks for an approved build over an outbound connection. Application data, credentials and deployment policy stay on the host.

**Development status** — this repository is being bootstrapped. No production release is available yet.

## Design goals

- Bind each installation to a specific controller version, repository, workflow and environment.
- Verify the exact artifact before scheduling downtime. Promote the same build through staging when staging is configured.
- Prepare migrations on a copy, record the transition and recover locally after interruption.
- Keep previous code available offline. Preserve new writes when reverting a running release.

## License

[MIT](LICENSE)
