// SPDX-License-Identifier: MIT

//! Data files written under the project's previous name are adopted on startup
//! (docs/operations/self-hosting.md#backups-and-upgrades): the database and the instance config file
//! in the data directory are renamed to their current names, once, when the current file does not
//! exist yet.

use std::path::Path;

/// The project's previous technical name, used only to find files it wrote.
const PREVIOUS_NAME: &str = "secure-notify";

/// The previous name of `current`, a file name that starts with the current technical name.
pub(crate) fn previous_file_name(current: &str) -> String {
    let rest = current
        .strip_prefix(env!("CARGO_PKG_NAME"))
        .unwrap_or(current);
    format!("{PREVIOUS_NAME}{rest}")
}

/// Renames each file in `data_dir` from its previous name to `names`, with the SQLite `-wal` and
/// `-shm` companions of a database, when only the previous file exists. Returns the renamed names.
pub(crate) fn adopt(data_dir: &Path, names: &[&str]) -> std::io::Result<Vec<String>> {
    let mut adopted = Vec::new();
    for name in names {
        let current = data_dir.join(name);
        let previous = data_dir.join(previous_file_name(name));
        if current.exists() || !previous.exists() {
            continue;
        }
        // Companions first, so the database never appears without its write-ahead log.
        for suffix in ["-wal", "-shm"] {
            let companion = data_dir.join(format!("{}{suffix}", previous_file_name(name)));
            if companion.exists() {
                std::fs::rename(&companion, data_dir.join(format!("{name}{suffix}")))?;
            }
        }
        std::fs::rename(&previous, &current)?;
        adopted.push((*name).to_string());
    }
    Ok(adopted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_with_the_previous_name_are_renamed_once() {
        let dir = tempfile::tempdir().unwrap();
        let db = format!("{}.db", env!("CARGO_PKG_NAME"));
        let old = previous_file_name(&db);
        assert_ne!(old, db);
        std::fs::write(dir.path().join(&old), "db").unwrap();
        std::fs::write(dir.path().join(format!("{old}-wal")), "wal").unwrap();

        assert_eq!(
            adopt(dir.path(), &[&db]).unwrap(),
            std::slice::from_ref(&db)
        );
        assert_eq!(std::fs::read_to_string(dir.path().join(&db)).unwrap(), "db");
        assert_eq!(
            std::fs::read_to_string(dir.path().join(format!("{db}-wal"))).unwrap(),
            "wal"
        );
        assert!(!dir.path().join(&old).exists());

        // A current file always wins: the previous one is left alone.
        std::fs::write(dir.path().join(&old), "stale").unwrap();
        assert!(adopt(dir.path(), &[&db]).unwrap().is_empty());
        assert_eq!(std::fs::read_to_string(dir.path().join(&db)).unwrap(), "db");
    }
}
