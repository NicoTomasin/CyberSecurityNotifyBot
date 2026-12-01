# Inventory

A subscriber's inventory is a flat, anonymous set of **components** (packages identified by purl,
products identified by CPE), each with an exact version when known. It is built from uploaded
manifests, lock files, and SBOMs, and from manual additions. The inventory is deliberately
minimal: uploaded files are reduced to "component + version" pairs, so a database leak reveals
versions and technologies but not which project they belong to. Matching against the inventory
uses locally mirrored data, so the inventory never leaves the instance.

## Privacy

> Status: `Decided`

- Uploaded files MUST NOT be stored, in whole or in part. They are parsed in memory and discarded.
- Only the parsed result is stored, as flat **component + version** entries per subscriber, plus
  the derived watched technologies.
- No project name, file name, file hash, repository identity, or grouping of entries per upload is
  stored. Entries from all uploads are merged into one flat inventory.
- Uploading a file MUST NOT trigger questions that identify the project or group its entries (no
  "which project is this?"). The only question allowed is what to add from the file (see
  [Upload flow](#upload-flow)), and its answer is not stored.
- Threat model: a database leak reveals, per subscriber, which component versions and
  technologies they use, but not project names, file names, or which components belong together.
- Logs MUST NOT contain uploaded file contents or inventory entries.

## Inventory stays local

> Status: `Decided` (single-ecosystem mirror from the first start) / `Proposed` (rest)

- Inventory entries MUST NOT be sent to any third party, including vulnerability database APIs.
- Exact-version matching uses vulnerability data mirrored locally by sources (see
  [matching-and-rules.md](matching-and-rules.md)). Bulk databases are mirrored only for the
  ecosystems present in at least one inventory, then kept current incrementally. While an instance
  supports a single ecosystem for uploads (npm today, see [Planned file support](#planned-file-support)),
  that ecosystem is mirrored from the first start, so its data is ready before the first upload.
- Each mirrored ecosystem of OSV is its own source, with its own state, cursor, and health: `osv`
  (npm), `osv-pypi`, `osv-crates-io`, `osv-go`, `osv-rubygems`, `osv-packagist`, `osv-maven`, and
  `osv-nuget`. They share the code of `plugins/sources/osv/`. The first synchronization of one
  downloads `<ecosystem>/all.zip` from the public OSV bucket to a temporary file in the data
  directory and reads it in batches; later runs read `<ecosystem>/modified_id.csv` and fetch only
  records modified since the last synchronization, or the whole archive again when more than 2,000
  changed. Records OSV withdraws are removed, with stories left without events.
- **Mirror gate.** The scheduler asks, before every run of a mirror, whether some inventory has a
  component of one of its `ecosystems` (a purl type, such as `pypi`). A mirror whose answer is no
  does not run and writes no state; it is asked again every minute, so it starts as soon as the
  first entry of its ecosystem arrives (an upload or a manual addition) and then follows its own
  schedule. The ecosystems the instance supports for uploads from the first start (npm) are always
  open. Entries of a gated ecosystem wait for that mirror's first synchronization like any other
  (see [Initial scan before the first synchronization](#initial-scan-before-the-first-synchronization)).
  When an ecosystem later disappears from every inventory, its mirror stops running and its data
  stays.

## Entries and maintenance

> Status: `Proposed`

- An entry is `(subscriber, component, version?, last_seen_at)`. `version` is empty when only a
  range is known (manifests such as `package.json`). Lock files and SBOMs give exact versions,
  including transitive dependencies. Entries do not record whether a dependency is direct or
  transitive; that distinction is used only while a file is uploaded (see [Upload flow](#upload-flow)).
- New uploads are merged as a **union**: new pairs are added, and pairs already present get their
  `last_seen_at` refreshed. Nothing is removed automatically, because without grouping the bot
  cannot know whether another project still uses an older version.
- Entries can also be added by hand (see [Manual entries](#manual-entries)).
- Stale entries are removed by the subscriber:
  - an inline **"I no longer use this version"** action on every alert that matched an inventory
    entry,
  - `/inventory` to list entries by readable name (`@astrojs/compiler 2.10.3`, not the
    percent-encoded purl), one page at a time; on platforms with buttons, a remove mode turns each
    entry of the page into a remove button, and clearing everything asks for confirmation;
  - `/inventory find <name>` to list matching entries once, paged, with the same remove mode;
  - `/inventory remove <component>[@version]` and `/inventory clear`.
- Alerts mention when the matched entry was last seen in an upload if that was long ago (threshold
  configurable), so stale entries are easy to spot.

## Manual entries

> Status: `Proposed`

- `/inventory add <component> [version]` adds one entry. The component is a purl
  (`pkg:cargo/tokio 1.40.0`), a product resolved through the taxonomy
  (`product:fortinet/fortios 7.2.3`, see [taxonomy.md](taxonomy.md)), or an npm package name, the
  supported upload ecosystem: `lodash 4.17.21`, `lodash@4.17.21`, `@scope/name@1.2.3`, or a name without
  version. Names are lowercased and turned into their purl.
- A manual entry gets the same initial scan as an upload (see [Upload flow](#upload-flow)), so the
  subscriber learns at once whether a known story affects it.

## Upload flow

> Status: `Proposed`

1. The subscriber sends a supported file (in groups: as a reply to a bot prompt, see
   [subscribers.md](subscribers.md)).
2. The core selects a parser by filename (see [plugins.md](plugins.md)), enforces size and
   complexity limits, and parses in memory. The file is discarded once parsed.
3. **What to add:** when the parser tells the project's direct dependencies apart from transitive
   ones (lock files) and some components are not direct, nothing is merged yet. The bot says how
   many packages the file has and how many are direct, and asks what to add: **all of them**
   (recommended, shown first, because vulnerabilities are often in transitive dependencies),
   **direct dependencies only**, or **nothing**. On platforms without buttons the answers are
   `/upload all`, `/upload direct`, and `/upload cancel`. The parsed result waits in memory only,
   one per subscriber, for at most 30 minutes; a newer upload, a restart, or the timeout drops it
   and nothing is added. Files without that distinction (`package.json`, npm lockfile version 1)
   are merged without asking.
4. The chosen entries are merged into the inventory and derived technologies are added as
   watches.
5. The bot replies with a summary: detected technologies, number of components added or refreshed,
   and any unsupported content.
6. **Initial scan:** the merged entries are checked once against the local vulnerability
   data, including backfilled stories, and a single report is sent. The report lists the stories
   whose relevance comes from those entries (exact version or component), that pass the
   subscriber's rules and mutes, and that are not already in the subscriber's delivery ledger; it
   says so when there are none. It starts with the number of stories per severity, lists the most
   severe ones, and links to `/report` for the rest. The stories in that report are recorded in the
   delivery ledger, so they are not sent again later as new. The entries wait as pending scans
   until the report is sent, so a restart does not lose it.

Limits, enforced by the core: files larger than 20 MB are refused before parsing; a parser runs
off the async executor and is abandoned after 10 seconds; a file that yields more than 100,000
components is refused. Parsers also bound nesting depth and YAML alias expansion.

Derived technologies are the ones a parser reports for the file (the package manager of a lock
file, `tech:javascript` for every JavaScript file, `tech:node` when `package.json` declares
`engines.node`) plus the entities the taxonomy maps exactly to the uploaded components' purls (see
[taxonomy.md](taxonomy.md#tagging)). `package.json` yields components without version; the root
package of a lock file (the project itself) is never an entry.

### Initial scan before the first synchronization

> Status: `Decided`

The initial scan MUST NOT run against a mirror that has not completed its first synchronization,
because the stories that synchronization backfills are never notified as new (see
[deduplication.md](deduplication.md#backfill)) and the subscriber would never learn about them.

- When a mirror covering the new entries' ecosystem is still in its first synchronization, the
  summary reply says that vulnerability data is still synchronizing and that the report will follow.
- The initial scan for those entries runs when that synchronization completes, and its report is
  sent then.

## Planned file support

> Status: `Proposed`

| Ecosystem or format | Files |
|---|---|
| JavaScript | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock` |
| Rust | `Cargo.toml`, `Cargo.lock` |
| Python | `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements.txt` |
| PHP | `composer.json`, `composer.lock` |
| Go | `go.mod`, `go.sum` |
| Ruby | `Gemfile.lock` |
| Java/Kotlin | `pom.xml`, `gradle.lockfile` |
| .NET | `packages.lock.json`, `*.csproj` |
| Other ecosystems | `pubspec.lock` (Dart), `mix.lock` (Elixir), `Package.resolved` (Swift) |
| SBOM | CycloneDX (JSON, XML), SPDX (JSON, tag-value) |
| Containers and tools | `Dockerfile` (base image → OS and runtime), `docker-compose.yml` (service images such as postgres or redis), `.nvmrc`, `.tool-versions` |

Uploads support the JavaScript formats for npm, pnpm, and Bun today (see [../roadmap.md](../roadmap.md)).
Bun's binary lockfile (`bun.lockb`) is not parsed; the bot replies with how to produce the text
lockfile (`bun.lock`) instead. The other formats are not supported yet.
