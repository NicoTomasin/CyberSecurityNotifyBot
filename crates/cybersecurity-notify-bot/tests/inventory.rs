// SPDX-License-Identifier: MIT

//! The upload flow and `/inventory` through the conversation layer, with the real parsers on real
//! fixtures (docs/architecture/inventory.md).

#![allow(clippy::unwrap_used)]

mod common;

use common::Instance;

fn fixture(parser: &str, name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../plugins/parsers/{parser}/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(path).unwrap()
}

#[tokio::test]
async fn uploads_merge_as_a_union_and_refresh_known_entries() {
    // inventory.md#entries-and-maintenance: new pairs are added, known pairs refreshed, nothing
    // removed.
    let instance = Instance::with_admin().await;
    let first = instance
        .upload(
            "alice",
            "npm-shrinkwrap.json",
            fixture("npm", "npm-shrinkwrap-v3.json"),
        )
        .await
        .unwrap();
    assert!(
        first.starts_with("✅ Inventory updated: 8 new, 0 already known."),
        "{first}"
    );
    // The bun.lock shares typescript 5.9.3 with the first file and adds 22 other pairs.
    let second = instance
        .upload("alice", "bun.lock", fixture("bun", "bun.lock"))
        .await
        .unwrap();
    assert!(
        second.starts_with("✅ Inventory updated: 22 new, 1 already known."),
        "{second}"
    );
    let listed = instance.send("alice", "/inventory").await.unwrap();
    assert!(listed.starts_with("📦 Inventory · 30 entries"), "{listed}");
    assert!(listed.contains("• clipanion 4.0.0-rc.4"), "{listed}");
    assert!(listed.contains("(▶)"), "a second page: {listed}");
}

#[tokio::test]
async fn uploads_add_derived_watches() {
    let instance = Instance::with_admin().await;
    let reply = instance
        .upload(
            "alice",
            "package-lock.json",
            fixture("npm", "package-lock-v3.json"),
        )
        .await
        .unwrap();
    assert!(
        reply.contains("Technologies detected, now watched: JavaScript, npm.\n"),
        "{reply}"
    );
    // typescript in a lock file maps to tech:typescript through the taxonomy.
    let reply = instance
        .upload(
            "alice",
            "npm-shrinkwrap.json",
            fixture("npm", "npm-shrinkwrap-v3.json"),
        )
        .await
        .unwrap();
    assert!(
        reply.contains("now watched: JavaScript, npm, TypeScript.\n"),
        "{reply}"
    );
    let watching = instance.send("alice", "/watching").await.unwrap();
    assert!(
        watching.starts_with(
            "👀 You watch 3 things:\n\
             • JavaScript · from your uploads\n\
             • npm · from your uploads\n\
             • TypeScript · from your uploads\n"
        ),
        "{watching}"
    );
    // Each watched entity has a stop button.
    assert!(watching.contains("[✕ npm] /unwatch tech:npm"), "{watching}");
}

#[tokio::test]
async fn lock_files_ask_whether_to_add_every_package_or_direct_ones() {
    // inventory.md#upload-flow: nothing is merged until the subscriber chooses.
    let instance = Instance::with_admin().await;
    let ask = instance
        .upload_raw(
            "alice",
            "npm-shrinkwrap.json",
            fixture("npm", "npm-shrinkwrap-v3.json"),
        )
        .await
        .unwrap();
    assert!(ask.starts_with("📦 8 packages found\n4 of them"), "{ask}");
    assert!(
        ask.contains("[✓ All 8 (recommended)] /upload all  [Direct only (4)] /upload direct"),
        "{ask}"
    );
    assert!(
        instance
            .send("alice", "/inventory")
            .await
            .unwrap()
            .starts_with("Your inventory is empty"),
        "nothing is merged before the choice"
    );
    let done = instance.send("alice", "/upload direct").await.unwrap();
    assert!(
        done.starts_with("✅ Inventory updated: 4 new, 0 already known."),
        "{done}"
    );
    // The choice is consumed: a second answer finds nothing waiting.
    assert!(
        instance
            .send("alice", "/upload all")
            .await
            .unwrap()
            .starts_with("That upload is no longer waiting"),
    );
    // Cancelling adds nothing.
    instance
        .upload_raw("alice", "bun.lock", fixture("bun", "bun.lock"))
        .await
        .unwrap();
    assert_eq!(
        instance.send("alice", "/upload cancel").await.unwrap(),
        "Upload cancelled; nothing was added."
    );
    let listed = instance.send("alice", "/inventory").await.unwrap();
    assert!(listed.starts_with("📦 Inventory · 4 entries"), "{listed}");
}

#[tokio::test]
async fn a_pending_upload_expires() {
    let instance = Instance::with_admin().await;
    instance
        .upload_raw(
            "alice",
            "npm-shrinkwrap.json",
            fixture("npm", "npm-shrinkwrap-v3.json"),
        )
        .await
        .unwrap();
    instance.advance(jiff::SignedDuration::from_mins(31));
    assert!(
        instance
            .send("alice", "/upload all")
            .await
            .unwrap()
            .starts_with("That upload is no longer waiting"),
    );
}

#[tokio::test]
async fn inventory_entries_are_removed_with_buttons() {
    let instance = Instance::with_admin().await;
    for (component, version) in [
        ("pkg:npm/lodash", "4.17.20"),
        ("pkg:npm/%40babel/core", "7.0.0"),
    ] {
        instance
            .send("alice", &format!("/inventory add {component} {version}"))
            .await
            .unwrap();
    }
    let lodash = cybersecurity_notify_bot_conversation::display::entry_key(
        "pkg:npm/lodash",
        Some("4.17.20"),
    );
    let edit = instance.send("alice", "inv:edit:1").await.unwrap();
    assert!(edit.contains("(✕ @babel/core 7.0.0)"), "{edit}");
    assert!(edit.contains("(✕ lodash 4.17.20)"), "{edit}");
    let after = instance
        .send("alice", &format!("inv:rm:{lodash}:1"))
        .await
        .unwrap();
    assert!(
        after.starts_with("Removed lodash 4.17.20.\n📦 Inventory · one entry"),
        "{after}"
    );
    // Pressing a stale button again removes nothing else.
    assert!(
        instance
            .send("alice", &format!("inv:rm:{lodash}:1"))
            .await
            .unwrap()
            .starts_with("That entry was already removed."),
    );
    // Find lists each match once, with removal behind an explicit mode.
    let found = instance
        .send("alice", "/inventory find BABEL")
        .await
        .unwrap();
    assert_eq!(
        found,
        "One entry matches “BABEL”:\n• @babel/core 7.0.0\n(✕ Remove entries)  (📦 Whole inventory)"
    );
    let remove_mode = instance.send("alice", "inv:f:1:1:BABEL").await.unwrap();
    assert!(
        remove_mode.contains("(✕ @babel/core 7.0.0)"),
        "{remove_mode}"
    );
    assert!(!remove_mode.contains("• @babel/core"), "{remove_mode}");
    let babel = cybersecurity_notify_bot_conversation::display::entry_key(
        "pkg:npm/%40babel/core",
        Some("7.0.0"),
    );
    assert!(
        instance
            .send("alice", &format!("inv:frm:{babel}:1:BABEL"))
            .await
            .unwrap()
            .starts_with("Removed @babel/core 7.0.0.\nNo entry matches “BABEL”."),
    );
    instance
        .send("alice", "/inventory add @babel/core@7.0.0")
        .await
        .unwrap();
    let confirm = instance.send("alice", "inv:clear").await.unwrap();
    assert!(
        confirm.contains("[🗑 Yes, clear everything] /inventory clear"),
        "{confirm}"
    );
}

#[tokio::test]
async fn uploaded_files_are_stored_nowhere() {
    // inventory.md#privacy: files are never stored, in whole or in part; no project name.
    let instance = Instance::with_admin().await;
    instance
        .upload(
            "alice",
            "package-lock.json",
            fixture("npm", "package-lock-v3.json"),
        )
        .await
        .unwrap();
    instance.database.close();
    let mut stored = Vec::new();
    for entry in std::fs::read_dir(instance.dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            stored.extend(std::fs::read(&path).unwrap());
        }
    }
    let stored = String::from_utf8_lossy(&stored);
    // An integrity hash and the project name from the uploaded file.
    assert!(
        stored.contains("pkg:npm/before-after-hook"),
        "entries are stored"
    );
    assert!(
        !stored.contains("sha512-"),
        "file content leaked into the data directory"
    );
    assert!(
        !stored.contains("0.0.0-development"),
        "the project version leaked"
    );
    let inventory = instance.send("alice", "/inventory").await.unwrap();
    assert!(
        !inventory.contains("octokit/core"),
        "the project itself became an entry"
    );
}

#[tokio::test]
async fn rejected_uploads_get_an_explanation() {
    let instance = Instance::with_admin().await;
    let cases: [(&str, Vec<u8>, &str); 4] = [
        (
            "yarn.lock",
            b"# yarn lockfile v1".to_vec(),
            "I cannot read yarn.lock. Supported files:",
        ),
        (
            "bun.lockb",
            vec![0, 1, 2],
            "Bun’s binary lockfile (bun.lockb) is not supported.",
        ),
        (
            "package-lock.json",
            b"{ not json".to_vec(),
            "package-lock.json could not be read",
        ),
        // Synthetic: one byte over the 20 MB limit, checked before parsing.
        (
            "pnpm-lock.yaml",
            vec![b' '; 20 * 1024 * 1024 + 1],
            "The file is larger than 20 MB.",
        ),
    ];
    for (name, bytes, expected) in cases {
        let reply = instance.upload("alice", name, bytes).await.unwrap();
        assert!(reply.starts_with(expected), "{name}: {reply}");
    }
    assert_eq!(
        instance.send("alice", "/inventory").await.unwrap(),
        "Your inventory is empty. Send a lock file or package.json here, or tap ➕ Add to type a package.
(➕ Add)  [📤 Upload a file] /upload"
    );
}

#[tokio::test]
async fn manual_entries_and_removal() {
    let instance = Instance::with_admin().await;
    assert_eq!(
        instance
            .send("alice", "/inventory add pkg:npm/lodash 4.17.20")
            .await
            .unwrap(),
        "Added lodash 4.17.20. I’ll check it now and tell you if a known vulnerability affects it."
    );
    instance
        .send("alice", "/inventory add pkg:npm/lodash 4.17.21")
        .await
        .unwrap();
    instance
        .send("alice", "/inventory add pkg:npm/%40babel/core")
        .await
        .unwrap();
    // npm names work without a package URL; anything else is explained.
    for (typed, listed) in [
        ("left-pad 1.3.0", "left-pad 1.3.0"),
        ("@types/node@20.1.0", "@types/node 20.1.0"),
    ] {
        let added = instance
            .send("alice", &format!("/inventory add {typed}"))
            .await
            .unwrap();
        assert!(added.starts_with(&format!("Added {listed}.")), "{added}");
    }
    assert!(
        instance
            .send("alice", "/inventory add lodash@1.0.0 2.0.0")
            .await
            .unwrap()
            .starts_with("I could not read “lodash@1.0.0 2.0.0” as a package.")
    );
    assert_eq!(
        instance
            .send("alice", "/inventory remove pkg:npm/lodash@4.17.20")
            .await
            .unwrap(),
        "Removed one entry."
    );
    let listed = instance.send("alice", "/inventory").await.unwrap();
    assert!(listed.contains("• @babel/core (no version)"), "{listed}");
    assert!(listed.contains("• lodash 4.17.21"), "{listed}");
    assert!(!listed.contains("4.17.20"), "{listed}");
    assert_eq!(
        instance.send("alice", "/inventory clear").await.unwrap(),
        "Your inventory was cleared (4 entries removed)."
    );
}

#[tokio::test]
async fn each_subscriber_has_their_own_inventory() {
    let instance = Instance::with_admin().await;
    let invite = instance.invite("alice").await;
    instance
        .send("bob", &format!("/start {invite}"))
        .await
        .unwrap();
    instance
        .send("alice", "/inventory add pkg:npm/lodash 4.17.20")
        .await
        .unwrap();
    assert!(
        instance
            .send("bob", "/inventory")
            .await
            .unwrap()
            .starts_with("Your inventory is empty")
    );
}
