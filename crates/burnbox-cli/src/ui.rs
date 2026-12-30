//! Terminal UI helpers: color gating (NO_COLOR / non-TTY), audit receipt,
//! secret listings, and port lines.

use burnbox_core::types::{AuditReport, CheckStatus};
use burnbox_safety::sanitizer::SanitizeReport;

pub fn colors_enabled() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    #[cfg(unix)]
    {
        // isatty via /dev/tty presence check is unreliable; use `test -t 1`.
        std::process::Command::new("/bin/sh")
            .args(["-c", "test -t 1"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn paint(enabled: bool, code: &str, text: &str) -> String {
    if enabled {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn bold(text: &str) -> String {
    paint(colors_enabled(), "1", text)
}

pub fn green(text: &str) -> String {
    paint(colors_enabled(), "32", text)
}

pub fn yellow(text: &str) -> String {
    paint(colors_enabled(), "33", text)
}

pub fn red(text: &str) -> String {
    paint(colors_enabled(), "31", text)
}

pub fn cyan(text: &str) -> String {
    paint(colors_enabled(), "36", text)
}

pub fn dim(text: &str) -> String {
    paint(colors_enabled(), "2", text)
}

fn status_tag(status: CheckStatus) -> String {
    match status {
        CheckStatus::Pass => green("[PASS]"),
        CheckStatus::Warn => yellow("[WARN]"),
        CheckStatus::Fail => red("[FAIL]"),
    }
}

/// Renders the audit receipt with colored status tags and fixed-width labels.
pub fn render_audit(report: &AuditReport) -> String {
    let mut out = String::new();
    out.push_str(&bold("Burnbox Pre-flight Audit Receipt"));
    out.push('\n');
    for check in &report.checks {
        out.push_str(&format!(
            "{} {:<24} {}\n",
            status_tag(check.status),
            check.label,
            check.detail
        ));
    }
    out.push_str(&format!(
        "{} {:<24} {}\n",
        if report.passed {
            green("[PASS]")
        } else {
            red("[FAIL]")
        },
        "VERDICT",
        if report.passed {
            "isolation invariants hold; safe to boot"
        } else {
            "refusing to boot (fail closed)"
        }
    ));
    out
}

/// Lists every stripped path and the reason it was excluded.
pub fn render_skipped_secrets(sanitize: &SanitizeReport) -> String {
    let mut out = String::new();
    if sanitize.skipped.is_empty() {
        out.push_str("  (no secrets detected in target)\n");
        return out;
    }
    out.push_str(&format!(
        "  {} secret/sensitive paths stripped before sync:\n",
        sanitize.skipped.len()
    ));
    for s in &sanitize.skipped {
        out.push_str(&format!("  - {:<40} {}\n", s.path, dim(&s.reason)));
    }
    if !sanitize.scrubbed.is_empty() {
        out.push_str(&format!(
            "  scrubbed in place: {}\n",
            sanitize.scrubbed.join(", ")
        ));
    }
    out
}

pub fn port_line(url: &str, guest_port: u16, note: &str) -> String {
    let suffix = if note.is_empty() {
        String::new()
    } else {
        format!("  {}", dim(note))
    };
    format!(
        "[proxy] listening → {}  (guest :{}){}",
        cyan(url),
        guest_port,
        suffix
    )
}

pub fn step(label: &str) {
    println!("{} {}", dim("→"), bold(label));
}

pub fn ok_line(msg: &str) {
    println!("{} {}", green("✓"), msg);
}

pub fn warn_line(msg: &str) {
    eprintln!("{} {}", yellow("!"), msg);
}

pub fn err_line(msg: &str) {
    eprintln!("{} {}", red("✗"), msg);
}
