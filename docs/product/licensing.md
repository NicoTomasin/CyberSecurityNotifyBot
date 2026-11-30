# Licensing

CyberSecurityNotifyBot is free software under the MIT License. Anyone may use, copy, modify, merge,
publish, distribute, sublicense, and sell it, for any purpose, as long as the copyright notice and
the license text travel with substantial copies. The project asks, but does not require, that
improvements come back upstream as modules and pull requests, so that one complete bot stays free
for everyone (see [../community/contributing.md](../community/contributing.md#upstream-first)).

## License

> Status: `Decided`

- Everything in the repository is licensed under the **MIT License**: the core, the plugins, the
  SDKs and interface definitions, the schemas, content, translations, docs, and tooling. The full
  text is in [`../../LICENSE`](../../LICENSE).
- Copyright holder line: `The CyberSecurityNotifyBot contributors`.
- The project MUST remain OSI open source under a permissive license. Do not add terms that
  restrict use, modification, or sale (e.g. non-commercial or copyleft clauses), and do not add
  required attributions beyond what the MIT License itself asks.
- Plugins maintained outside this repository may use any license. Implementing the canonical feed
  protocol (see [../architecture/feed-protocol.md](../architecture/feed-protocol.md)) requires no
  license.
- Third-party data that sources fetch keeps its own terms; source plugins document them where they
  are configured.

## Repository URL

> Status: `Decided`

- The canonical repository URL is **`https://github.com/NicoTomasin/CyberSecurityNotifyBot`**.
- The repository stays under this personal namespace; moving it to an organization is
  reconsidered only if the project grows.
- This doc and the root [`../../README.md`](../../README.md) are the only places where the URL, or
  the namespace and repository name derived from it, are written out. The README uses them only
  for its badges, download links, and the container image name, so operators can copy its
  installation steps. Other docs refer to "the canonical repository URL" and link here.
- Values derived from it (the `SOURCE_URL` default, the source User-Agent, the default content
  registry location) are documented where they are used.

## `/about`

> Status: `Proposed`

- The bot MUST provide an `/about` command, available to every subscriber on every interactive
  platform, that shows the project credit line `Based on CyberSecurityNotifyBot (<canonical repository
  URL>)`, the license (MIT), the running version, and a link to the source code. The web panel,
  when enabled, shows the same information in its footer.
- The source link comes from the `SOURCE_URL` setting, which defaults to the canonical repository
  URL. Operators running a modified version SHOULD point it at their modified source. See
  [../operations/self-hosting.md](../operations/self-hosting.md).
- `/about` text goes through i18n like any other bot text, but the credit line and the license name
  are never translated.

## Source files and packages

> Status: `Proposed`

- Every source file starts with an SPDX header in the file type's comment syntax:
  `// SPDX-License-Identifier: MIT` (Rust, WIT), `# SPDX-License-Identifier: MIT` (TOML, Fluent,
  shell), or `-- SPDX-License-Identifier: MIT` (SQL).
- Every crate declares `license = "MIT"` in `Cargo.toml`, through the workspace.
- Every plugin manifest declares its license (see [../architecture/plugins.md](../architecture/plugins.md));
  plugins in this repository declare `MIT`.
- Dependencies MUST be permissively licensed (e.g. MIT, BSD, ISC, Apache-2.0, Zlib, Unicode-3.0),
  so the binary and the container image can be used and redistributed under MIT terms without
  copyleft obligations. Weak and strong copyleft licenses (MPL, LGPL, GPL, AGPL) are not accepted.
  CI enforces this with cargo-deny.

## Contributions

> Status: `Decided`

- Contributions are accepted under the MIT License (inbound = outbound). There is no CLA.
