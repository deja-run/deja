# Security Policy

## Report a vulnerability

Please do not describe a vulnerability in a public issue, discussion or pull request.

Report it privately through [GitHub Security Advisories](https://github.com/deja-run/deja/security/advisories/new). If that page does not let you submit a report, open an issue that only asks for a private contact, with no details.

Include, if you can:

- the output of `deja --version`, your OS and the platform under test
- steps or a minimal flow that reproduces the problem
- what an attacker could do with it

Remove credentials, personal data and local paths from anything you attach.

## Supported versions

Déjà is pre-1.0. Security fixes go into the latest release only.

| Version | Supported |
| --- | --- |
| 0.4.x | Yes |
| Older | No |

## What to know about the security model

- **Local only.** Déjà runs on your machine or CI runner. There is no Déjà cloud service, and replay needs no model or API key.
- **Flows can use the network.** Flow scripts can make HTTP requests, and your app makes its own. Scripts have no file or process access. Review a flow you did not write before you run it, as you would any test code.
- **Confined MCP server.** `deja mcp` speaks over stdio and is limited to the configured workspace, app and device.
- **Redaction has limits.** Reports, logs and crash reports are redacted for configured secrets, secret-like names and home paths. **Failure screenshots are not redacted.** Check everything in `.deja/` before you share it.
- **Owner-only evidence.** Failure evidence is written with `0700` and `0600` permissions on macOS and Linux. Checkpoints can hold real app sessions and are also owner-only.
- **Verified downloads.** Releases include `SHA256SUMS`. Pin the checksum, as [`install-deja.sh`](docs/examples/install-deja.sh) requires.
