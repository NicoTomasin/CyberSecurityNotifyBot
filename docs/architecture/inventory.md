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

> Status: `Decided`

- Inventory entries MUST NOT be sent to any third party, including vulnerability database APIs.
- Exact-version matching uses vulnerability data mirrored locally by sources (see
  [matching-and-rules.md](matching-and-rules.md)). Bulk databases are mirrored only for the
  ecosystems present in at least one inventory, then kept current incrementally. npm, the ecosystem
  of the most common uploads, is mirrored from the first start, so its data is ready before the
  first upload; every other ecosystem waits for its first entry (see the mirror gate below).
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
  schedule. The ecosystem mirrored from the first start (npm) is always open. Entries of a gated ecosystem wait for that mirror's first synchronization like any other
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

## Supported files

> Status: `Decided`

Uploads support every ecosystem the OSV mirrors cover, with exact versions wherever the file pins
them. Detection is by file name.

| Ecosystem | Files | Notes |
|---|---|---|
| JavaScript (npm) | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `bun.lock` | `package.json` gives components without version. |
| Python (PyPI) | `requirements.txt` (and `requirements-*.txt`, `*-requirements.txt`), `poetry.lock`, `Pipfile.lock`, `uv.lock` | A requirement pinned with `==` gives its version; any other requirement is a component without version. Git, URL, and path packages are skipped. |
| Rust (crates.io) | `Cargo.lock` | The workspace's own crates are never entries. |
| Go | `go.mod`, `go.sum` | Versions are written without the leading `v`. `go.mod` tells direct requirements from `// indirect` ones. |
| Ruby (RubyGems) | `Gemfile.lock` | Platform suffixes are removed from versions; `GIT` and `PATH` gems are skipped. |
| PHP (Packagist) | `composer.lock` | Branch versions (`dev-main`, `1.x-dev`) are skipped. |
| Java (Maven) | `gradle.lockfile`, `pom.xml` | `gradle.lockfile` is exact. `pom.xml` is unresolved by nature: only the project's direct `<dependencies>` are read; a literal `<version>` is exact, a property placeholder, a range, or a version managed by a parent gives a component without version. |
| .NET (NuGet) | `packages.lock.json` | Project references are skipped. |

Every parser applies the same rules: only component names and versions leave the file, the
project itself is never an entry, and malformed input is refused. Bun's binary lockfile
(`bun.lockb`) is not parsed; the bot replies with how to produce the text lockfile (`bun.lock`)
instead. Formats not listed (SBOMs, `yarn.lock`, `pubspec.lock`, `Dockerfile`, and others) are not
supported yet and are tracked in [../roadmap.md](../roadmap.md).
