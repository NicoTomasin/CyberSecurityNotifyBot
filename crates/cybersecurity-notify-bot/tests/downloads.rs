// SPDX-License-Identifier: MIT

//! `/report file pdf|md` (docs/architecture/platforms.md#command-set).

#![allow(clippy::unwrap_used)]

mod common;

use common::Instance;
use cybersecurity_notify_bot_conversation::{ChatKind, Incoming, Message};
use cybersecurity_notify_bot_core::subscribers::EndpointRef;

async fn reply(instance: &Instance, text: &str) -> Message {
    instance
        .conversation
        .handle(&Incoming {
            endpoint: EndpointRef {
                platform: "test".to_string(),
                address: "alice".to_string(),
            },
            chat_kind: ChatKind::Private,
            text: text.to_string(),
            language_hint: None,
            attachment: None,
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn the_report_downloads_as_markdown_and_pdf() {
    let instance = Instance::with_admin().await;
    instance.backfill_osv_fixtures().await;
    instance
        .upload("alice", "npm-shrinkwrap.json", common::shrinkwrap())
        .await
        .unwrap();
    let report = instance.send("alice", "/report").await.unwrap();
    assert!(
        report.contains("[📥 PDF] /report file pdf  [📥 Markdown] /report file md"),
        "{report}"
    );

    let markdown = reply(&instance, "/report file md").await;
    assert_eq!(markdown.files.len(), 1);
    let file = &markdown.files[0];
    assert!(file.name.starts_with("security-report-"), "{}", file.name);
    assert_eq!(
        std::path::Path::new(&file.name).extension(),
        Some(std::ffi::OsStr::new("md"))
    );
    assert_eq!(file.media_type, "text/markdown");
    let text = String::from_utf8(file.bytes.clone()).unwrap();
    assert!(text.starts_with("# Security report\n"), "{text}");
    assert!(
        text.contains("## Issues affecting your inventory"),
        "{text}"
    );
    assert!(text.contains(r"form\-data 4\.0\.0 → 4\.0\.4"), "{text}");
    assert!(
        text.contains("(https://osv.dev/vulnerability/GHSA-fjxv-7rqg-78g4)"),
        "{text}"
    );
    assert!(
        text.contains(r"_Based on CyberSecurityNotifyBot \(https://github\.com/"),
        "the credit line closes the file: {text}"
    );

    let pdf = reply(&instance, "/report file pdf").await;
    let file = &pdf.files[0];
    assert_eq!(file.media_type, "application/pdf");
    assert!(file.bytes.starts_with(b"%PDF-"));
    let raw = String::from_utf8_lossy(&file.bytes);
    assert!(raw.contains("/BaseFont /Helvetica"), "standard fonts only");

    // In Spanish, the labels are translated and still fit the standard fonts.
    instance.send("alice", "/language es").await.unwrap();
    let spanish = reply(&instance, "/report file md").await;
    let text = String::from_utf8(spanish.files[0].bytes.clone()).unwrap();
    assert!(text.starts_with("# Reporte de seguridad\n"), "{text}");
    assert!(
        instance
            .send("alice", "/report file docx")
            .await
            .unwrap()
            .starts_with("Mandá /report")
    );
}
