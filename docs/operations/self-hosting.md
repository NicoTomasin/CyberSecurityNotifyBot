# Self-hosting

CyberSecurityNotifyBot is distributed as open-source software that anyone can run as a private instance.
Running it MUST be simple: one binary or one container, one database file, a few secrets, and no
inbound network exposure by default.

## Requirements

> Status: `Decided`

- The project is open source.
- Anyone can run their own private instance.
- Setup and configuration MUST be simple.

## Deployment shape

> Status: `Proposed`

- A single static binary, or a single container image with one data volume. A `docker-compose.yml`
  example has one service and one volume; the repository root holds it.
- The container image runs as a non-root user (UID 65532) on a read-only root filesystem; its data
  directory is `/data` (`DATA_DIR`), which also holds temporary files. Each release page names the
  image and its version tag.
- Persistence in a single SQLite file inside the data directory. No external database, cache, or
  message broker.
- Outbound connections only by default: every platform plugin connects outbound (see
  [../architecture/platforms.md](../architecture/platforms.md)). The optional HTTP server is the
  only inbound surface and is disabled by default (see
  [../architecture/web-panel.md](../architecture/web-panel.md)).
- Supported targets are listed in [../engineering/releases.md](../engineering/releases.md);
  resource expectations in [../architecture/performance.md](../architecture/performance.md).

## Configuration

> Status: `Proposed`

Three layers with distinct responsibilities:

| Layer | Who | Contents |
|---|---|---|
| Environment variables (or secret files) | operator | Secrets and runtime: platform tokens (`TELEGRAM_BOT_TOKEN`, `DISCORD_BOT_TOKEN`, `SMTP_URL`, ...), `SECRET_KEY` (encryption key for watched identities), provider API keys (e.g. `NVD_API_KEY`), `DATA_DIR`, `LOG_LEVEL`, `CONFIG_FILE`, `SOURCE_URL`. |
| Instance config file (`cybersecurity-notify-bot.toml`, optional) | operator | Enabled platforms, enabled/disabled sources and interval overrides, external plugins, plugin resource limits, content registry settings, registration settings, grace window, similarity thresholds, HTTP server surfaces and `public_url`, federation feeds, retention. Sensible defaults when absent. |
| Bot commands and web panel | each subscriber | Watches, inventory, identities, rules, delivery, endpoints, timezone, language. |

Environment variables read by the binary (every one is listed in `.env.example`; empty values count
as unset):

| Variable | Default | Meaning |
|---|---|---|
| `DATA_DIR` | `data` | Directory for the database and its backups. |
| `LOG_LEVEL` | `info` | `error`, `warn`, `info`, `debug`, or `trace`. |
| `CONFIG_FILE` | `cybersecurity-notify-bot.toml` in `DATA_DIR`, when present | Instance config file; when set, the file MUST exist. |
| `SOURCE_URL` | the canonical repository URL | Source link shown by `/about`. |
| `TELEGRAM_BOT_TOKEN` | none | Telegram bot token (secret; `TELEGRAM_BOT_TOKEN_FILE` reads it from a file). |
| `VULNCHECK_API_KEY` | none | Free community API key of VulnCheck, from <https://vulncheck.com/community>. The `vulncheck-kev` source stays disabled until it is set (secret; `VULNCHECK_API_KEY_FILE` reads it from a file). |
| `WORDFENCE_API_KEY` | none | Free API key of Wordfence Intelligence, from a wordfence.com account (Account, Integrations). The `wordfence-production` source stays disabled until it is set (secret; `WORDFENCE_API_KEY_FILE` reads it from a file). |
| `NVD_API_KEY` | none | Optional free key for the NVD CVE API (secret; `NVD_API_KEY_FILE`). The `nvd-cves` source runs without it; the key raises the API limit from 5 to 50 requests per 30 seconds. The source keeps polling at the slower rate either way (`rate = "5/30s"` in its manifest). |
| `GITHUB_API_KEY` | none | Optional GitHub token for the GitHub Advisory Database (secret; `GITHUB_API_KEY_FILE`). The `ghsa-global` source runs without it; a token (no scopes needed) raises the API limit from 60 to 5000 requests per hour. It is named after the provider, per the [naming rule](../engineering/configuration.md#naming), not `GITHUB_TOKEN`. |
| `CIRCL_API_KEY` | none | Optional key for CIRCL Vulnerability-Lookup (secret; `CIRCL_API_KEY_FILE`), shared by the `circl-vuln-lookup-last` and `circl-csaf-*` sources. They run without it. |

- At least one platform MUST be configured.
- `SOURCE_URL` defaults to the canonical repository URL and SHOULD point to the operator's source
  if they run a modified version (see [../product/licensing.md](../product/licensing.md)).
- Settings for content updates are in [../architecture/content-registry.md](../architecture/content-registry.md);
  registration settings in [../architecture/subscribers.md](../architecture/subscribers.md).
- Sources and plugins that require a missing secret are not run and are listed in `/status` as
  missing that secret.
- Keyed sources: a source that needs an API key names the environment variable it reads (for
  example `NVD_API_KEY`); set it, or set `<NAME>_FILE` to a file holding the value (never both).
  A source whose key is optional runs without it. The declaration format is in
  [../architecture/plugin-runtimes.md](../architecture/plugin-runtimes.md#source-secrets).

## First run

> Status: `Proposed`

1. Create a bot on at least one platform (e.g. Telegram's BotFather) and obtain its token.
2. Start the binary or container with the token set.
3. Read the one-time pairing code from the logs and send `/start <code>` to the bot. That person
   becomes the admin (see [../architecture/subscribers.md](../architecture/subscribers.md)).
4. Invite other people or teams with `/invite`, or enable open registration.
5. The first synchronization of each source runs as a backfill and does not notify (see
   [../architecture/deduplication.md](../architecture/deduplication.md)).

## Backups and upgrades

> Status: `Proposed`

- The data directory (`DATA_DIR`) holds the database file `cybersecurity-notify-bot.db`, the
  `backups/` directory, and `tmp/` for downloads in progress (deleted when closed).
- A database or instance config file that still has the project's previous technical name
  (`secure-notify.db`, `secure-notify.toml`) is renamed to its current name on startup, once, when
  no file with the current name exists. Until then the config file is read under its previous name.
- `cybersecurity-notify-bot backup <path>` writes a consistent online backup of the database.
  Copying the file while the instance is stopped is also valid.
- Upgrading means replacing the binary or image; migrations run automatically after an automatic
  backup (see [../engineering/migrations.md](../engineering/migrations.md)). Automatic backups
  are written to `backups/` in the data directory, and the three most recent are kept.

## Verifying a release

> Status: `Decided`

Releases are signed keylessly and carry build provenance and SBOM attestations (see
[../engineering/releases.md](../engineering/releases.md#integrity)). The accepted signer is the
release workflow of the project's repository, on a release tag; the canonical repository name is
in the root `README.md`. In the commands below, `<owner>/<repo>` is that name, in the case GitHub
shows it, and the image name is the lowercase form.

```sh
identity='https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/tags/v.*'
issuer=https://token.actions.githubusercontent.com

# Container image: resolve the digest of the tag you run, then verify it.
digest=$(docker buildx imagetools inspect ghcr.io/<owner>/<repo>:X.Y.Z --format '{{.Manifest.Digest}}')
cosign verify "ghcr.io/<owner>/<repo>@$digest" \
  --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer"
gh attestation verify "oci://ghcr.io/<owner>/<repo>@$digest" --repo <owner>/<repo>

# A binary (or SHA256SUMS, or the SBOM) with its bundle from the release assets.
cosign verify-blob --bundle cybersecurity-notify-bot-x86_64-unknown-linux-musl.sigstore.json \
  --certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer" \
  cybersecurity-notify-bot-x86_64-unknown-linux-musl
gh attestation verify cybersecurity-notify-bot-x86_64-unknown-linux-musl --repo <owner>/<repo>
```

- An image or binary that fails verification MUST NOT be run; report it as described in
  [../../SECURITY.md](../../SECURITY.md).
- The SBOM is the `cybersecurity-notify-bot.cdx.json` release asset (CycloneDX JSON).

## Operations

> Status: `Proposed`

- `/status` (admin) and the admin pages of the web panel show each source's, enricher's, and plugin's state
  (disabled, first synchronization pending, healthy, or failing), last success, last error,
  consecutive failures, and items ingested; the binary and content bundle versions; pending
  capability approvals; and instance counters (active subscribers, stories, events, queued
  notifications, pending initial scans).
- Sources and plugins failing repeatedly are backed off and reported to admins, at most once per
  failure streak: every active admin is told when the consecutive failed runs reach three, and the
  streak ends with the next successful run.
- Optional `/healthz`, `/readyz`, and `/metrics` endpoints (see
  [../architecture/web-panel.md](../architecture/web-panel.md)).
- Retention defaults to one week and is configurable; the rules, including what is kept for
  deduplication, are in [../architecture/deduplication.md](../architecture/deduplication.md).
- Logs are structured (JSON) and follow the logging rules in
  [../architecture/security.md](../architecture/security.md).
