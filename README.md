# CyberSecurityNotifyBot

[![CI](https://github.com/NicoTomasin/CyberSecurityNotifyBot/actions/workflows/ci.yml/badge.svg?branch=develop)](https://github.com/NicoTomasin/CyberSecurityNotifyBot/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/NicoTomasin/CyberSecurityNotifyBot?sort=semver)](https://github.com/NicoTomasin/CyberSecurityNotifyBot/releases/latest)
[![Container image](https://img.shields.io/badge/image-ghcr.io-blue?logo=docker&logoColor=white)](https://github.com/NicoTomasin/CyberSecurityNotifyBot/pkgs/container/cybersecuritynotifybot)
[![Telegram](https://img.shields.io/badge/platform-Telegram-26A5E4?logo=telegram&logoColor=white)](#quick-start-with-docker-compose)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

An open-source, self-hosted notification bot that tells developers, sysadmins, and security teams
early and without noise about vulnerabilities, exploits, and malicious packages that affect what
they actually use.

You run your own private instance. Your subscribers tell the bot what they use (by uploading lock
files or adding components) and get one message per relevant story, with an update when it gets
worse: a higher severity, known exploitation, a public exploit, or an available fix. Their
inventory never leaves your instance.

## What it does today

The project is in its first releases (`0.x`); the [roadmap](docs/roadmap.md) lists what comes next.

- **Inventory from your files:** JavaScript (`package.json`, `package-lock.json`,
  `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `bun.lock`), Python (`requirements.txt`, `poetry.lock`,
  `Pipfile.lock`, `uv.lock`), Rust (`Cargo.lock`), Go (`go.mod`, `go.sum`), Ruby (`Gemfile.lock`),
  PHP (`composer.lock`), Java (`gradle.lockfile`, `pom.xml`), and .NET (`packages.lock.json`), or
  components added by hand. Versions are checked exactly with each ecosystem's own version rules.
  After each upload the bot sends one report of everything already known to affect the uploaded
  versions.
- **Sources:** vulnerability databases, exploitation signals, and vendor announcements; see
  [Sources](#sources).
- **Deduplication:** reports from several sources about the same vulnerability become one story,
  notified once.
- **Telegram:** private chats, commands, buttons ("mute this story", "I no longer use this
  version", details), and uploads. Messages in English and Spanish.
- **Delivery:** a mode per severity level (instant, hourly digest, daily digest at a time you
  choose, or off) and quiet hours, set with `/delivery`; alerts already waiting are rescheduled
  when you change them.
- **Control:** rules and a minimum severity per subscriber, time-limited mutes, invites, and
  `/status` for admins, who are also told when a source keeps failing.
- **Small footprint:** one static binary or one small container image, one SQLite file, no
  inbound ports.

## Sources

Where the bot gets its information today. All of them are public, enabled by default, and polled
by your instance directly; your inventory is never sent to any of them.

| Source | What it provides | Checked every |
|---|---|---|
| [OSV](https://osv.dev) (npm, PyPI, crates.io, Go, RubyGems, Packagist, Maven, NuGet) | Vulnerabilities and malicious packages with affected versions. Kept as a local mirror, so matching against your exact versions happens on your instance. npm is mirrored from the first start; each other ecosystem starts when someone's inventory first contains a package of it. | 1 hour |
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities known to be exploited in the wild; marks the matching story as exploited. | 1 hour |
| [VulnCheck KEV](https://docs.vulncheck.com/community/vulncheck-kev/introduction) | Extended list of vulnerabilities exploited in the wild, with public exploit references. Needs a free API key (`VULNCHECK_API_KEY`); disabled until it is set. | 6 hours |
| [Wordfence Intelligence](https://www.wordfence.com/threat-intel/) | Vulnerabilities in WordPress core, plugins, and themes. Needs a free API key (`WORDFENCE_API_KEY`); disabled until it is set. | 6 hours |
| [NVD](https://nvd.nist.gov/developers/vulnerabilities) (CVE API 2.0) | CVEs with CVSS scores and the products and version ranges they affect (CPE). The first run reads the last 7 days. An optional free key raises limits. | 2 hours |
| [GitHub Advisory Database](https://github.com/advisories) | Reviewed advisories and malware advisories, with affected package versions and fixes, as soon as GitHub publishes them. An optional free token raises limits. | 1 hour |
| [CIRCL Vulnerability-Lookup](https://vulnerability.circl.lu) | The latest vulnerability records it aggregates, plus Cisco and Siemens advisories (CSAF). An optional free key raises limits. | 30 minutes to 1 hour |
| [Node.js security releases](https://nodejs.org/en/feed/vulnerability.xml) | Security release announcements for Node.js, for subscribers who watch it. | 30 minutes |
| [CISA alerts and advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) | All CISA alerts, joint cybersecurity advisories, and ICS advisories. | 30 minutes |
| [CISA ICS advisories](https://www.cisa.gov/news-events/ics-advisories) | Vulnerabilities in industrial control systems. | 1 hour |
| [NCSC UK](https://www.ncsc.gov.uk) | Reports, guidance, and blog posts from the UK National Cyber Security Centre. | 1 hour |
| [CERT-EU](https://www.cert.europa.eu/publications/security-advisories/) | Security advisories from the EU institutions' CERT. | 1 hour |
| [Canadian Cyber Centre](https://www.cyber.gc.ca/en/alerts-advisories) | Alerts and advisories from the Canadian Centre for Cyber Security. | 1 hour |
| [MS-ISAC](https://www.cisecurity.org/advisory) | Cybersecurity advisories from the Center for Internet Security. | 1 hour |
| [CERT/CC](https://kb.cert.org/vuls/) | Vulnerability notes from the CERT Coordination Center. | 1 hour |
| [Zero Day Initiative](https://www.zerodayinitiative.com/advisories/published/) | Published advisories for vulnerabilities with exploit research. | 1 hour |
| [Zero Day Initiative (upcoming)](https://www.zerodayinitiative.com/advisories/upcoming/) | Reported, still unpatched vulnerabilities, without details. | 6 hours |
| [cvefeed.io](https://cvefeed.io) (latest, and high and critical) | Newly published CVEs, as a second feed next to the NVD. | 30 minutes |
| [CVE Program delta log](https://github.com/CVEProject/cvelistV5) | CVE records added or updated in the official CVE List, as they change. | 1 hour |
| [Kubernetes official CVE feed](https://kubernetes.io/docs/reference/issues-security/official-cve-feed/) | Security issues in Kubernetes, for subscribers who watch it. | 6 hours |
| [Have I Been Pwned](https://haveibeenpwned.com) breaches | Data breaches added to the Have I Been Pwned catalog, with record counts and the kinds of data exposed. Breach data by Have I Been Pwned, licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). | 6 hours |
| [ransomware.live](https://www.ransomware.live) recent victims | Organizations that ransomware groups claim to have attacked, for subscribers who watch them. Only the claim is used, never leaked data. Victim claims by ransomware.live. | 30 minutes |
| [Ubuntu security notices](https://ubuntu.com/security/notices) | Security updates for Ubuntu packages. | 1 hour |
| [Debian security advisories](https://www.debian.org/security/) (DSA and LTS DLA) | Security updates for Debian packages. | 1 hour |
| [Microsoft Security Response Center](https://api.msrc.microsoft.com/update-guide/rss) | Security Update Guide: Microsoft vulnerabilities and advisories. | 1 hour |
| [Microsoft Security Response Center CVRF](https://api.msrc.microsoft.com/cvrf/v3.0/updates) | One vulnerability per CVE of the monthly Security Update Guide documents, with Microsoft's severity, CVSS score, and whether it is exploited. | 1 hour |
| [Cisco security advisories](https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml) | Cisco PSIRT security advisories. | 1 hour |
| [Palo Alto Networks security advisories](https://security.paloaltonetworks.com/rss.xml) | Palo Alto Networks security bulletins. | 1 hour |
| [Fortinet PSIRT advisories](https://filestore.fortinet.com/fortiguard/rss/ir.xml) | FortiGuard PSIRT security advisories. | 1 hour |
| [FortiGuard outbreak alerts](https://filestore.fortinet.com/fortiguard/rss/outbreakalert.xml) | Analysis of widely exploited vulnerabilities and attack campaigns. | 1 hour |
| [AWS security bulletins](https://aws.amazon.com/security/security-bulletins/rss/feed/) | Security bulletins for AWS services and open-source projects. | 1 hour |
| [Splunk security advisories](https://advisory.splunk.com/feed.xml) | Splunk product and third-party component advisories. | 1 hour |
| [WordPress security releases](https://wordpress.org/news/category/security/feed/) | WordPress core security release announcements. | 6 hours |
| [Spring security advisories](https://spring.io/security.atom) | Spring project vulnerability advisories. | 6 hours |
| [React blog](https://react.dev/rss.xml) | React releases and security disclosures. | 12 hours |
| [PHP releases](https://www.php.net/releases/feed.php) | PHP release announcements. | 6 hours |
| [Ruby news](https://www.ruby-lang.org/en/feeds/news.rss) | Ruby releases and security advisories. | 6 hours |
| [OpenSSL news](https://openssl-library.org/news/index.xml) | OpenSSL release announcements and end-of-life notices. | 12 hours |
| [Chrome stable releases](https://chromereleases.googleblog.com/feeds/posts/default/-/Stable%20updates) | Chrome stable channel release notes. | 6 hours |
| [Drupal security advisories](https://www.drupal.org/security) (core, and contributed modules and themes) | Drupal core and contributed project security advisories. | 6 hours |
| [Tenable security advisories](https://www.tenable.com/security) | Security advisories for Tenable products. | 6 hours |
| Security news outlets: BleepingComputer, The Hacker News, The Record, SecurityWeek, Dark Reading, Help Net Security, Security Affairs, CyberScoop, Ars Technica security, WIRED security, Infosecurity Magazine, Krebs on Security, Schneier on Security, Troy Hunt, SANS Internet Storm Center | Headlines and links about breaches, attacks, and vulnerabilities, reported as news. Stories about a CVE or GHSA join that vulnerability's story. | 15 minutes to 2 hours |
| Security research blogs: Cisco Talos, Unit 42, Google Cloud threat intelligence, Microsoft Security, Google Project Zero, Securelist, WeLiveSecurity, Check Point Research, SentinelLABS, Sophos, The DFIR Report, Malwarebytes Labs | Threat research and analysis posts, reported as news. | 2 to 6 hours |

Sources can be disabled or given other intervals in the instance file (see
[docs/operations/self-hosting.md](docs/operations/self-hosting.md#configuration)). The
[sources catalog](docs/product/sources-catalog.md) lists the candidates for future releases.

## Quick start with Docker Compose

You need a Linux host with Docker and the Compose plugin, outbound internet access, and a few
gigabytes of free disk for the vulnerability mirror. Images are published for `linux/amd64`,
`linux/arm64`, and `linux/arm/v7`.

### 1. Create a Telegram bot

1. In Telegram, open a chat with [@BotFather](https://t.me/BotFather) and send `/newbot`.
2. Choose a display name and a username ending in `bot`.
3. BotFather replies with a token like `123456789:AA...`. Keep it secret: anyone with it controls
   your bot.

### 2. Get the compose file

```sh
mkdir cybersecurity-notify-bot && cd cybersecurity-notify-bot
curl -fsSLO https://raw.githubusercontent.com/NicoTomasin/CyberSecurityNotifyBot/main/docker-compose.yml
```

The file runs one container with a read-only filesystem and one volume for the data, and publishes
no ports: the bot only makes outbound connections.

### 3. Configure it

Create a `.env` file next to `docker-compose.yml`, readable only by you:

```sh
umask 077
cat > .env <<'EOF'
CYBERSECURITY_NOTIFY_BOT_IMAGE=ghcr.io/nicotomasin/cybersecuritynotifybot:latest
TELEGRAM_BOT_TOKEN=paste-your-token-here
EOF
```

`latest` follows the newest release. To stay on a version, replace it with a version tag from the
[releases page](https://github.com/NicoTomasin/CyberSecurityNotifyBot/releases), and change it when you
upgrade.

### 4. Start it

```sh
docker compose up -d
docker compose logs -f
```

On the first start the bot creates its database and prints a **pairing code**:

```text
"message":"no admin yet: send /start <pairing_code> to the bot to become the admin","pairing_code":"..."
```

It also downloads the vulnerability mirror. That takes a few minutes; until it finishes, upload
reports are deferred and sent when the data is ready.

### 5. Become the admin

In Telegram, open your bot (search for its username) and send:

```text
/start <pairing code>
```

The first person to pair becomes the admin. Then:

- send `/help` to see the commands;
- send a lock file (for example `package-lock.json`) as a document to build your inventory;
- send `/invite` to get a one-time code for someone else, who sends `/start <code>` to join;
- send `/status` to check the sources.

## Everyday commands

| Command | What it does |
|---|---|
| `/inventory` | List, add, or remove components (`/inventory add pkg:npm/lodash 4.17.20`). |
| `/watch`, `/watching` | Follow technologies such as Node.js, vendors such as Cisco, and organizations (`/watch org adobe.com`) without an inventory. |
| `/rules` | Choose what gets notified: the minimum severity, and news, breaches, attacks, and outages on or off. |
| `/mutes` | List, add, and remove mutes; notification buttons create them too. |
| `/report` | Everything currently known to affect you, with PDF and Markdown downloads. |
| `/history` | What you received, newest first; `/history scan` shows the last upload report again. |
| `/search` | Find stories by CVE, GHSA, package name, or words in the title. |
| `/language`, `/timezone` | Switch between English and Spanish; set the time zone used in every time shown. |
| `/invite`, `/subscribers`, `/remove` | Manage who uses your instance (admins). |
| `/status` | Source health and instance counters (admins). |

The full command set is in [docs/architecture/platforms.md](docs/architecture/platforms.md#command-set).

## Operating it

**Logs:** `docker compose logs -f`. They are JSON lines and never contain the bot token.

**Upgrade:** with `latest`, pull the new image and recreate the container. Database migrations
run automatically on start. Take a backup first:

```sh
docker compose exec cybersecurity-notify-bot cybersecurity-notify-bot backup /data/backup-$(date +%Y%m%d).db
docker compose pull
docker compose up -d
```

With a pinned version, change the tag in `.env` before `docker compose pull`.

**Backups:** the command above writes a consistent copy of the database into the data volume while
the bot keeps running. Copy it out with
`docker compose cp cybersecurity-notify-bot:/data/backup-YYYYMMDD.db .`.

**Settings:** environment variables and the optional instance file (`cybersecurity-notify-bot.toml` in the
data directory: enabled sources, intervals, retention) are described in
[docs/operations/self-hosting.md](docs/operations/self-hosting.md#configuration).

## Without Docker

Each release also ships static Linux binaries for `x86_64`, `aarch64`, and `armv7`, and a
`SHA256SUMS` file. For example, on `x86_64`:

```sh
base=https://github.com/NicoTomasin/CyberSecurityNotifyBot/releases/latest/download
curl -fsSLO "$base/cybersecurity-notify-bot-x86_64-unknown-linux-musl"
curl -fsSLO "$base/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
sudo install -m 0755 cybersecurity-notify-bot-x86_64-unknown-linux-musl /usr/local/bin/cybersecurity-notify-bot
cybersecurity-notify-bot --version
```

Binaries and the image are signed and carry provenance and SBOM attestations. To verify the binary
you downloaded (needs [cosign](https://docs.sigstore.dev/cosign/) and the GitHub CLI; the full
procedure, including the image, is in
[docs/operations/self-hosting.md](docs/operations/self-hosting.md#verifying-a-release)):

```sh
curl -fsSLO "$base/cybersecurity-notify-bot-x86_64-unknown-linux-musl.sigstore.json"
cosign verify-blob --bundle cybersecurity-notify-bot-x86_64-unknown-linux-musl.sigstore.json \
  --certificate-identity-regexp 'https://github.com/NicoTomasin/CyberSecurityNotifyBot/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  cybersecurity-notify-bot-x86_64-unknown-linux-musl
gh attestation verify cybersecurity-notify-bot-x86_64-unknown-linux-musl --repo NicoTomasin/CyberSecurityNotifyBot
```

Run it as an unprivileged user with a data directory and the token in its environment:

```sh
export DATA_DIR=/var/lib/cybersecurity-notify-bot
export TELEGRAM_BOT_TOKEN=paste-your-token-here
cybersecurity-notify-bot run
```

Run only one instance per bot token: Telegram delivers each update to a single poller.

## Documentation

- [Product vision](docs/product/vision.md)
- [Self-hosting](docs/operations/self-hosting.md)
- [Architecture overview](docs/architecture/overview.md)
- [Roadmap](docs/roadmap.md)
- [All docs](docs/README.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributors and coding agents should start with
[AGENTS.md](AGENTS.md).

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

CyberSecurityNotifyBot is licensed under the [MIT License](LICENSE): free for any use, including commercial
use, modification, and redistribution. Details: [docs/product/licensing.md](docs/product/licensing.md).

The license allows private forks, but the project asks for the opposite: bring your sources,
parsers, platforms, and fixes upstream as modules and pull requests, so one complete bot stays free
for everyone. See [docs/community/contributing.md](docs/community/contributing.md#upstream-first).
