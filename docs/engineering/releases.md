# Releases

How CyberSecurityNotifyBot is versioned, built, signed, and distributed. The application, the plugin API,
the canonical feed protocol, the event schema, and the content format each have their own version,
so they can evolve at different speeds without surprising operators or plugin authors. Database
schema changes follow [migrations.md](migrations.md); branches follow
[git-workflow.md](git-workflow.md).

## Versioning

> Status: `Proposed`

| Artifact | Scheme | Compatibility promise |
|---|---|---|
| Application | SemVer; `0.x` until the first stable release | Within a major version: config and data stay compatible; upgrades are automatic. |
| Plugin API (WIT packages) | SemVer in the WIT package version | The host supports the current and the previous major version of each world. |
| Event schema | `schema_version` integer | Additive changes keep the version (see [../architecture/data-model.md](../architecture/data-model.md)). |
| Canonical feed | Version in the path (`/feed/v1`) | See [../architecture/feed-protocol.md](../architecture/feed-protocol.md). |
| Content | Bundle version and `content_schema` | See [../architecture/content-registry.md](../architecture/content-registry.md). |

## Artifacts

> Status: `Proposed`

| Tier | Targets |
|---|---|
| Tier 1 (tested in CI, supported) | Static Linux binaries (musl) for x86_64, aarch64, armv7; multi-arch container image |
| Tier 2 (built, best effort) | macOS (aarch64, x86_64), Windows (x86_64) |

- The container image is published on GitHub Container Registry; it runs as a non-root user, with a
  read-only root filesystem and a single data volume. It contains only the static binary of its
  architecture (linux/amd64, linux/arm64, linux/arm/v7).
- Each release page carries the Tier 1 binaries, named `cybersecurity-notify-bot-<target>`, and a
  `SHA256SUMS` file.
- Pull requests build every Tier 1 artifact and smoke-test the image without publishing; only a
  release tag publishes them.
- Content bundles are released separately (see
  [../architecture/content-registry.md](../architecture/content-registry.md)).

## Integrity

> Status: `Decided` (from `0.5.0` on)

- Every release artifact and image is signed keylessly with Sigstore cosign, using the GitHub OIDC
  identity of the release workflow (`.github/workflows/release.yml` on the release tag). Nothing
  signs from a maintainer's machine and no long-lived signing key exists.
- The signed artifacts are the container image (signed by digest), each binary, `SHA256SUMS`, and
  the SBOM. Each blob is published with its Sigstore bundle, `<file>.sigstore.json`, as a release
  asset.
- Each release publishes one CycloneDX SBOM, `cybersecurity-notify-bot.cdx.json`, covering the
  dependency graph of the binary crate. It is attested for the binaries and for the image.
- Binaries and the image carry GitHub build provenance attestations; the image's attestations are
  also pushed to the registry.
- Operators verify them as described in
  [self-hosting.md](../operations/self-hosting.md#verifying-a-release).
- Release builds aim to be reproducible; differences are tracked as bugs.

## Release process

> Status: `Decided` (gitflow release and hotfix branches) / `Proposed` (details)

- A release is prepared on a `release/X.Y.Z` branch created from `develop`, where the workspace
  version is bumped and only fixes are accepted. It is merged into `main`, tagged `vX.Y.Z` on
  `main`, and `main` is then merged back into `develop` (see
  [git-workflow.md](git-workflow.md#branches)).
- A hotfix is prepared on a `hotfix/X.Y.Z` branch created from `main`, and is tagged and merged back
  the same way.
- Pushing a `vX.Y.Z` tag starts the release workflow, which runs in a protected environment that
  requires a maintainer's approval.
- Before a release is tagged, the upgrade path is verified locally: a database created by the
  previous release is upgraded by the release candidate (see [migrations.md](migrations.md)).
- Release notes list breaking changes, new settings, migrations that older binaries cannot read,
  and plugin capability changes.
- Release notes are generated from Conventional Commits and published on the repository's release
  page. They are not kept in `docs/` (docs describe only the current state, see
  [`../../AGENTS.md`](../../AGENTS.md)).
- Security fixes are released as soon as possible and announced through a security advisory (see
  [`../../SECURITY.md`](../../SECURITY.md)).
