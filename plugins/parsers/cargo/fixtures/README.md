# Fixtures: Cargo parser

Real files from public open-source repositories, retrieved on 2026-12-01.

| File | Origin | Commit | Notes |
|---|---|---|---|
| `Cargo.lock` | `BurntSushi/ripgrep`, `Cargo.lock` | `669cb4c755db20b26c3af3d923c042ae224c7496` | Complete; lockfile version 4, a workspace of ten local crates. |

Git, alternative-registry, and malformed inputs are synthetic, written inline in
`tests/fixtures.rs`.
