//! Phase 5 HTML report: an insta snapshot of the plan report, and checks that a report has no
//! script, no link, no URL and escapes every value, even when message text and paths carry
//! markup.

#![cfg(windows)]
#![forbid(unsafe_code)]

mod cleaning_support;

use std::path::PathBuf;

use candor_core::cleaning::CleanupPlan;
use candor_core::report::html_report::{escape_html, markdown_to_html, plan_to_html};
use candor_core::report::{MessageFormatter, ReportError};
use candor_os::{FileTime, KnownFolder, Message, ProcessUse};
use candor_testkit::fakes::FakeSyncRoots;
use cleaning_support::{IdFormatter, Machine, RuleText, file, placeholder, rule_set};

/// Markup and URLs that must never reach a report unescaped.
const HOSTILE: &str = "<script>alert('x')</script> <img src=\"https://evil.invalid/a.png\"> \
                       & | `tick` [link](https://evil.invalid)";

/// Every fetch- or script-capable element a report must not contain (escaped text such as
/// `&lt;img` is harmless and is not one).
const FORBIDDEN: [&str; 10] = [
    "<script", "<img", "<link", "<iframe", "<object", "<embed", "<a ", "<base", "<form", "<svg",
];

/// Attribute and style constructs that may fetch; none may appear in a report built from
/// plain message text.
const FETCHING: [&str; 6] = ["href", "src=", "url(", "@import", "://", "//"];

/// A formatter whose every sentence is [`HOSTILE`] text around the message id.
struct HostileFormatter;

impl MessageFormatter for HostileFormatter {
    fn format(&self, message: &Message) -> Result<String, ReportError> {
        Ok(format!("{HOSTILE} {}", message.id()))
    }
}

/// A plan with a Safe item, a Review item with a cloud warning, skips and a limitation.
fn sample_plan(odd_name: &str) -> CleanupPlan {
    let mut machine = Machine::new();
    let temp: PathBuf = machine.temp();
    let downloads: PathBuf = machine.known(KnownFolder::Downloads);

    machine
        .add(temp.join("old.tmp"), file(4096, 30))
        .add(temp.join(odd_name), file(512, 30))
        .add(temp.join("held.tmp"), file(100, 30))
        .add(temp.join("cloud.tmp"), placeholder(10))
        .add(downloads.join("setup.tmp"), file(2048, 90));
    machine.in_use.hold(
        temp.join("held.tmp"),
        ProcessUse {
            pid: 1,
            start_time: FileTime(1),
            name: "app".to_owned(),
        },
    );
    machine.sync = FakeSyncRoots::default().with_root(downloads, "OneDrive");

    let rules = rule_set(&[
        RuleText {
            older_than_days: Some(7),
            ..RuleText::default()
        },
        RuleText {
            id: "test.downloads",
            risk: "review",
            roots: vec!["{known:Downloads}"],
            action: "kind = 'recycle'",
            ..RuleText::default()
        },
    ]);

    machine.plan(&rules)
}

/// The first forbidden construct found in `html`, if any.
fn forbidden_in(html: &str) -> Option<&'static str> {
    let lower: String = html.to_lowercase();

    FORBIDDEN
        .into_iter()
        .find(|construct| lower.contains(construct))
}

#[test]
fn p5_plan_html_report() {
    let html: String = plan_to_html(&sample_plan("b&b's <x>.tmp"), &IdFormatter).unwrap();

    insta::assert_snapshot!("p5_plan_html_report", html);
}

#[test]
fn plan_html_has_no_script_link_or_url() {
    let html: String = plan_to_html(&sample_plan("plain.tmp"), &IdFormatter).unwrap();

    assert_eq!(forbidden_in(&html), None);

    for construct in FETCHING {
        assert!(!html.contains(construct), "{construct} reached the report");
    } // End of for construct.

    assert!(html.contains("<style>"));
    assert!(html.contains("default-src 'none'"));
}

#[test]
fn hostile_message_text_and_paths_are_escaped() {
    let html: String =
        plan_to_html(&sample_plan("<b onmouseover=x>.tmp"), &HostileFormatter).unwrap();
    let escaped_script: String = escape_html("<script>alert('x')</script>");

    assert_eq!(forbidden_in(&html), None, "{html}");
    assert!(html.contains(&escaped_script));
    assert!(html.contains("&lt;b onmouseover=x&gt;.tmp"));
    assert!(html.contains("&quot;https://evil.invalid/a.png&quot;"));
}

#[test]
fn every_tag_in_a_report_is_from_the_fixed_set() {
    let html: String = plan_to_html(&sample_plan("b&b's <x>.tmp"), &HostileFormatter).unwrap();
    let allowed: [&str; 17] = [
        "!DOCTYPE", "html", "head", "meta", "title", "style", "body", "main", "h1", "h2", "h3",
        "p", "ul", "li", "table", "thead", "tbody",
    ];
    let allowed_cells: [&str; 4] = ["tr", "th", "td", "code"];

    for piece in html.split('<').skip(1) {
        let name: &str = piece
            .trim_start_matches('/')
            .split(|c: char| c == '>' || c.is_whitespace())
            .next()
            .unwrap();
        let is_allowed = allowed.contains(&name) || allowed_cells.contains(&name);

        assert!(is_allowed, "unexpected tag <{name}");
    } // End of for piece.
}

#[test]
fn markdown_of_any_report_becomes_one_escaped_document() {
    let markdown = "# Scan of `D:\\data`\n\n| Path | Size |\n| --- | --- |\n\
                    | `D:\\a\\|b <c>` | 10 |\n\n- note \"quoted\"\n";
    let html: String = markdown_to_html(markdown, "unused", "en-US");

    assert!(html.contains("<title>Scan of `D:\\data`</title>"));
    assert!(html.contains("<td><code>D:\\a|b &lt;c&gt;</code></td>"));
    assert!(html.contains("<li>note &quot;quoted&quot;</li>"));
    assert_eq!(forbidden_in(&html), None);
}
