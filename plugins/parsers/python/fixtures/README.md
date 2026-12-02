# Fixtures: Python parser

Real files from public open-source repositories, retrieved on 2026-12-01. Files marked "trimmed"
keep the original structure with fewer entries; no values were changed.

| File | Origin | Commit | Notes |
|---|---|---|---|
| `requirements.txt` | `mkdocs/mkdocs`, `requirements/requirements-docs.txt` | `9cd0cf4e173ee0acde26f487b23dd4ce23f3e601` | Complete; `pip-compile` output with `# via` comments. |
| `poetry.lock` | `python-poetry/poetry-plugin-export`, `poetry.lock` | `cc06037fb8314ccd6898f466198ebd2edf32f09d` | Trimmed: the first five packages and the `[metadata]` table. |
| `Pipfile.lock` | `pypa/pipenv`, `Pipfile.lock` | `be4321dc3ba915e11f67a365725f00386714afb2` | Trimmed: four packages of `default` and four of `develop` (reserialized with four-space indentation). |
| `uv.lock` | `rust-lang/fls`, `uv.lock` | `21bfde6e617a83a7869c4474e7c3262566081aeb` | Trimmed: four registry packages and the project's own (virtual) package. |

Variants with unpinned requirements, URLs, Git sources, and malformed or deeply nested input are
synthetic, written inline in `tests/fixtures.rs`.
