# Mini-Ops

[![CI](https://github.com/rg-onion/mini-ops/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/rg-onion/mini-ops/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/rg-onion/mini-ops)](https://github.com/rg-onion/mini-ops/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

English | [Русский](README.ru.md)

Mini-Ops is a self-hosted web panel for people who look after their own Linux
servers: it shows metrics, Docker containers and logs, audits security settings,
and checks the TLS certificates your services actually present.

![Mini-Ops security page: two open security events and a table of three TLS endpoints with expiry, hostname and trust results](docs/images/security-page.png)

*Security page with demo data: one certificate expires in 11 days, another does
not match its hostname.*

## TLS certificate checks

Mini-Ops connects to the endpoints you list (up to 32) and checks what each one
presents: expiry date, hostname match, and chain trust.

- Thresholds follow the certificate lifetime. A 90-day certificate becomes a
  warning 18 days before expiry and critical 7 days before.
- An endpoint that could not be checked is shown as unknown, never as healthy.
- Telegram gets a message when a problem appears, gets worse, or is resolved,
  not on every check.
- It does not search the disk for certificates or read private keys.

The checks are off by default. Setup:
[docs/SECURITY.md](docs/SECURITY.md#tls-certificate-monitoring).

## Server changes with a dry run and rollback

- `DEPLOY_DRY_RUN=1` validates the configuration and prints the plan. Nothing is
  built, and no connection to the server is made.
- The installer takes a snapshot before replacing files. If the new version
  fails its health checks, it restores the previous files and state.
- Firewall (UFW) changes are a separate opt-in. A rollback timer is armed on the
  server before the first rule changes, and the change is kept only after a new,
  independent SSH connection succeeds.

Details: [docs/DEPLOY.md](docs/DEPLOY.md#managed-bootstrap).

## Other features

- **Metrics**: current CPU, RAM, and disk usage, plus
  [history](docs/METRICS_HISTORY.md) from one hour to seven days.
- **Docker**: list, start, stop, and restart containers; stream their logs.
- **Security audit**: SSH configuration, Fail2Ban, UFW, listening ports, Docker.
  Confirmed risks are shown separately from checks that could not be completed.
- **File integrity**: opt-in detection of changes in sensitive system files.
- **SSH logins**: Telegram alerts through a PAM hook, with a list of trusted IPs
  that do not trigger alerts.
- **Alerts**: Telegram messages for CPU and disk thresholds and security changes.
- **Fleet push**: optional, outbound-only reporting of a minimized state to a Hub
  you run yourself.
- **Interface**: English and Russian.

The backend is Rust (Axum). The React frontend is embedded into the binary at
build time, so there is one service to run.

## Quick Start

### 1. Installation

For tagged OSS releases, download the binary archive, `SHA256SUMS`, and SBOM
from the same GitHub Release and verify them before use. See
[docs/RELEASING.md](docs/RELEASING.md).

Use the managed bootstrap only after reviewing its zero-mutation dry run:

```bash
DEPLOY_HOST=server.example DEPLOY_DRY_RUN=1 ./scripts/bootstrap_server.sh
```

Defaults keep the app on loopback and leave Docker, Nginx, UFW, public HTTP,
Docker-group access, and PAM unchanged. The legacy `deploy.sh` and
`provision.sh` entrypoints remain hard-stopped. See the actual invocation,
explicit mutation flags, rollback boundaries, and manual alternative in
[docs/DEPLOY.md](docs/DEPLOY.md).

### 2. Configuration (`.env`)

Create `.env` from the template:
```bash
cp .env.example .env
```

Minimal required variable:
```env
AUTH_TOKEN=
```

Standalone local mode can generate a token when this value is empty. Managed
systemd mode requires a preconfigured strong token and fails fast otherwise.
Generate one and paste it into `.env`:
```bash
openssl rand -hex 32
```

Optional:
```env
TELEGRAM_BOT_TOKEN=your_bot_token
TELEGRAM_CHAT_ID=your_chat_id
# Standalone-only override; omit it for the managed systemd service.
# DATABASE_URL=sqlite:mini-ops.db
SERVER_NAME=My-VPS-1
RUST_LOG=info
```

### 3. Run as a managed service

The shipped unit keeps code/config root-owned, stores mutable state under
`/var/lib/mini-ops`, rotates the PAM token under `/run/mini-ops`, and applies
`UMask=0077`, `ProtectSystem=strict`, and `ProtectHome=true`. See the exact
installation and verification commands in [docs/DEPLOY.md](docs/DEPLOY.md).

## Networking Modes

- **Default**: the application listens on `127.0.0.1:3000`.
- **External access**: configure TLS and a reverse proxy, VPN, tunnel, or
  private network separately. Do not expose `3000` directly.

## Development

### Prerequisites
- **Rust** (`1.93.0`)
- **Node.js** (`24.17.0`) and **npm** (`12.0.1`)
- **Docker**

### Local Setup

1. **Clone & Install Frontend**:
   ```bash
   git clone https://github.com/rg-onion/mini-ops.git
   cd mini-ops/frontend
   npm ci --strict-allow-scripts
   npm run build
   ```

2. **Run Backend**:
   ```bash
   cd ..
   cargo run
   ```

## Security

Mini-Ops is designed with security in mind:
- **Internal PAM Token**: SSH alert integration uses a random token generated
  at startup and read by the localhost PAM hook.
- **SSH Alert Throttling**: repeated SSH login alerts are throttled per source
  IP.
- **Protected API**: all user-facing API routes require `AUTH_TOKEN`.

Production recommendations:
- Put Mini-Ops behind HTTPS reverse proxy (Nginx/Caddy/Cloudflare Tunnel).
- Do not expose ports `3000` or `8090` publicly without TLS. `3000` is the
  application itself, on loopback only; `8090` is the default port of the optional
  Nginx site in front of it (`DEPLOY_NGINX_PORT`).
- Run service as dedicated non-root user whenever possible.
- Perform upgrades through the documented host deployment workflow with a
  verified artifact, backup, rollback point, and post-change health checks.

See [docs/SECURITY.md](docs/SECURITY.md) for details.

The repository contains an opt-in agent-side Fleet observation protocol, but no
hosted Hub or bundled Fleet server. Its current implementation status, privacy
boundary, and receiver contract are documented in
[docs/CLOUD_PUSH.md](docs/CLOUD_PUSH.md) and
[docs/FLEET_INTEGRATION.md](docs/FLEET_INTEGRATION.md).

Documentation index: [docs/README.md](docs/README.md)

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## License

This project is licensed under the [MIT License](LICENSE).
