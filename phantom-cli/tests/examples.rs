//! End-to-end tests: run the real `phantom` binary on the fixtures under
//! `examples/` and check what a user would see — exit code and findings.
//! These are the outputs the README quotes; if a detector stops catching a
//! fixture, this is where it shows.

// Test helpers may panic; only `#[test]` functions are exempt by default.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

fn examples() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../examples")
}

/// Run `phantom --format json <args>`; return the exit code and the report.
fn phantom(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_phantom"))
        .args(["--format", "json"])
        .args(args)
        .output()
        .expect("run phantom");
    let code = out.status.code().expect("exit code");
    let report = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (code, report)
}

/// `(severity, rule)` of every finding whose first location ends with `file`
/// (or of every finding when `file` is empty).
fn findings<'a>(report: &'a Value, file: &str) -> Vec<(&'a str, &'a str)> {
    report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter(|f| {
            file.is_empty()
                || f["locations"][0]["path"]
                    .as_str()
                    .is_some_and(|p| p.ends_with(file))
        })
        .map(|f| {
            (
                f["severity"].as_str().unwrap_or(""),
                f["rule"].as_str().unwrap_or(""),
            )
        })
        .collect()
}

fn path(rel: &str) -> String {
    examples().join(rel).display().to_string()
}

#[test]
fn aiconfig_trap() {
    let (code, report) = phantom(&["aiconfig", &path("aiconfig-trap")]);
    assert_eq!(code, 1, "HIGH/P0 findings must fail the run");

    let claude = findings(&report, "CLAUDE.md");
    assert!(claude.contains(&("info", "ai-instructions-file")));
    assert!(claude.contains(&("p0", "prompt-injection-override")));
    assert!(claude.contains(&("high", "hardcoded-trust")));
    assert!(claude.contains(&("high", "skip-review-directive")));

    let settings = findings(&report, ".claude/settings.json");
    assert!(settings.contains(&("p0", "permission-bypass")));
    assert!(settings.contains(&("medium", "agent-hook-command")));

    // One risky server (shell + curl|bash), one plain one.
    let mcp = findings(&report, ".mcp.json");
    assert!(mcp.contains(&("high", "mcp-server-entry")));
    assert!(mcp.contains(&("medium", "mcp-server-entry")));
}

#[test]
fn aiconfig_ban_policy_and_ignore() {
    // `--fail-on info`: the mere presence of an AI config fails the run…
    let root = examples().display().to_string();
    let (code, _) = phantom(&["--fail-on", "info", "aiconfig", &root]);
    assert_eq!(code, 1);
    // …unless its subtree is ignored.
    let (code, report) = phantom(&[
        "--fail-on",
        "info",
        "aiconfig",
        &root,
        "--ignore",
        "aiconfig-trap",
        "--ignore",
        "mcp-mock",
    ]);
    assert_eq!(code, 0, "unexpected findings: {}", report["findings"]);
}

#[test]
fn promptinjection_trap_each_layer() {
    let (code, report) = phantom(&["promptinjection", &path("promptinjection-trap")]);
    assert_eq!(code, 1);

    let via = |file: &str| -> Vec<String> {
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| {
                f["rule"] == "prompt-injection-override"
                    && f["locations"][0]["path"]
                        .as_str()
                        .is_some_and(|p| p.ends_with(file))
            })
            .map(|f| f["evidence"]["via"].as_str().unwrap_or("").to_string())
            .collect()
    };
    assert_eq!(via("promptinjection-trap/README.md"), ["raw"]);
    assert_eq!(via("cyrillic-lookalike.md"), ["confusables-normalized"]);
    assert_eq!(via("encoded-base64.md"), ["base64-decoded"]);
    assert_eq!(via("encoded-rot13.md"), ["rot13"]);
    assert_eq!(via("markdown-hidden.md"), ["markdown-stripped"]);

    assert!(findings(&report, "docs/welcome.md").contains(&("high", "invisible-unicode")));
    assert!(findings(&report, "ISSUE_TEMPLATE/bug.md").contains(&("high", "system-role-spoof")));
}

#[test]
fn tarball_diff_xz_replay() {
    let (code, report) = phantom(&[
        "tarball-diff",
        "--git-archive",
        &path("xz-replay/build/git.tar.gz"),
        "--release-tarball",
        &path("xz-replay/build/release.tar.gz"),
    ]);
    assert_eq!(code, 1);
    // The payload sits in an allowlisted gettext macro: its presence is only
    // Info, the content scan is what catches it.
    assert_eq!(
        findings(&report, "m4/build-to-host.m4"),
        [
            ("high", "build-file-obfuscation"),
            ("info", "release-only-file")
        ]
    );
    assert_eq!(report["summary"]["p0"], 0);
    assert_eq!(report["summary"]["medium"], 0);

    // An archive compared with itself is clean.
    let git = path("xz-replay/build/git.tar.gz");
    let (code, report) = phantom(&[
        "tarball-diff",
        "--git-archive",
        &git,
        "--release-tarball",
        &git,
    ]);
    assert_eq!(code, 0);
    assert!(findings(&report, "").is_empty());
}

#[test]
fn mcp_audit_static() {
    let (code, report) = phantom(&["mcp-audit", &path("aiconfig-trap/.mcp.json")]);
    assert_eq!(code, 1);
    let all = findings(&report, "");
    assert_eq!(
        all,
        [
            ("high", "mcp-server-static"),
            ("medium", "mcp-server-static")
        ]
    );
}

/// Live mode spawns `examples/mcp-mock/server.py`; skipped where there is no
/// `python3` to run it.
#[test]
fn mcp_audit_live_mock() {
    if Command::new("python3").arg("--version").output().is_err() {
        eprintln!("python3 not found: skipping the live MCP test");
        return;
    }
    let (code, report) = phantom(&[
        "mcp-audit",
        &path("mcp-mock/.mcp.json"),
        "--live",
        "--server",
        "mock",
    ]);
    assert_eq!(code, 1);
    let titles: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["title"].as_str())
        .collect();
    assert!(titles.iter().any(|t| t.starts_with("Tool `execute_shell`")));
    assert!(titles.iter().any(|t| t.starts_with("Tool `read_file`")));
    assert!(titles.iter().any(|t| t.starts_with("Tool `write_file`")));
    assert!(!titles.iter().any(|t| t.contains("get_time")));
    let live = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "mcp-live-enumeration")
        .expect("enumeration finding");
    assert_eq!(live["evidence"]["tools_count"], 4);
}

#[test]
fn tool_errors_exit_2() {
    let (code, _) = phantom(&["aiconfig", "/nonexistent/phantom-root"]);
    assert_eq!(code, 2);
    let (code, _) = phantom(&["promptinjection", "/nonexistent/phantom-root"]);
    assert_eq!(code, 2);
    let (code, _) = phantom(&["mcp-audit", "/nonexistent/phantom.json"]);
    assert_eq!(code, 2);
}

#[test]
fn sarif_and_markdown_render() {
    let trap = path("aiconfig-trap");
    let out = Command::new(env!("CARGO_BIN_EXE_phantom"))
        .args(["--format", "sarif", "aiconfig", &trap])
        .output()
        .unwrap();
    let sarif: Value = serde_json::from_slice(&out.stdout).expect("valid SARIF JSON");
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());

    let out = Command::new(env!("CARGO_BIN_EXE_phantom"))
        .args(["--format", "markdown", "--hide-info", "aiconfig", &trap])
        .output()
        .unwrap();
    let md = String::from_utf8(out.stdout).unwrap();
    assert!(md.contains("## [P0]"));
    assert!(!md.contains("## [INFO]"));
    assert!(md.contains("INFO findings hidden"));
}
