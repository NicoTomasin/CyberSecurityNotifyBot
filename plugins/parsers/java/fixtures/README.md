# Fixtures: Java parser

Real files from public open-source repositories, retrieved on 2026-12-01.

| File | Origin | Commit | Notes |
|---|---|---|---|
| `gradle.lockfile` | `embulk/embulk`, `gradle.lockfile` | `68b5d1bb5fc1a18bc6b32d470c31a9ad26b9536b` | Complete. |
| `pom.xml` | `apache/commons-io`, `pom.xml` | `7c46d69b6e6c5c73ae24af6eb283929aab5b8514` | The `<developers>` and `<contributors>` sections were removed (personal data); the rest is unchanged. Dependencies with literal versions, with property placeholders, and managed by the parent. |

Management sections, comments, CDATA, entity declarations, and malformed input are synthetic,
written inline in `tests/fixtures.rs`.
