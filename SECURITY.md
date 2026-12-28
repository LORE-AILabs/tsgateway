# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub Security Advisories
("Report a vulnerability" on this repository's Security tab). Do not open a
public issue for a vulnerability until a fix is available.

Include the affected version or commit, the gate involved (`/shell`,
`/manage`, `/system`, local admin UI, approver ingress), and a minimal
reproduction. Reports about the dedicated-user isolation, token scope
separation, or the fail-closed transcript are especially welcome — those are
the load-bearing parts of the design.

## Scope notes

- tsgateway is designed to be reachable only over your own tailnet via
  Tailscale Serve (loopback-bound, no Funnel). Exposing it to the public
  internet is outside the intended deployment model.
- The local admin UI is loopback-only by design and is never published
  through Tailscale Serve.
- `/shell` is opt-in and disabled by default. It executes commands as a
  dedicated standard Windows user; treat enabling it — and the optional
  startup auto-enable setting — as a deliberate reduction of the
  "everything is off after a restart" safety property.
