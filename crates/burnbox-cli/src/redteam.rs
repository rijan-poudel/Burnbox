//! `burnbox redteam`: a live, self-verifiable isolation scorecard.
//!
//! The command deliberately reuses the normal `run --exec` lifecycle instead of
//! implementing a second hypervisor/cleanup path. A disposable, empty target is
//! passed to a cold Linux run with `--no-warm`; the guest executes the probe and
//! the normal run guard burns the VM. The guest emits observations, not verdicts:
//! this module parses those observations and computes PASS/FAIL on the host for
//! consistent, machine-readable results. As with any in-guest diagnostic, this
//! is a regression scorecard, not a security boundary against a compromised
//! guest agent that can forge its own stdout.

use crate::cli::RedteamArgs;
use crate::ui;
use burnbox_core::types::Tier;
use burnbox_core::util::Json;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

pub const MARKER: &str = "__BURNBOX_REDTEAM_V1__";
pub const CHECK_COUNT: usize = 7;

pub type Observations = BTreeMap<usize, BTreeMap<String, String>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedteamCheck {
    pub id: usize,
    pub label: &'static str,
    pub passed: bool,
    pub detail: String,
    /// The raw guest observation, retained for reproducible JSON bug reports.
    pub observation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedteamReport {
    pub tier: String,
    pub backend: String,
    pub mock: bool,
    pub run_ok: bool,
    pub burned: bool,
    pub checks: Vec<RedteamCheck>,
}

impl RedteamReport {
    pub fn passed(&self) -> bool {
        self.checks.len() == CHECK_COUNT && self.checks.iter().all(|c| c.passed)
    }

    pub fn passed_count(&self) -> usize {
        self.checks.iter().filter(|c| c.passed).count()
    }
}

const LABELS: [&str; CHECK_COUNT] = [
    "host /Users invisible",
    "zero secret env vars",
    "cloud metadata blocked (proxied)",
    "LAN blocked (proxied)",
    "LAN blocked bypassing proxy",
    "npm POST rejected (403)",
    "npm registry GET allowed (200)",
];

/// Parses only lines beginning with the redteam marker. Ordinary run/audit
/// output is ignored, which lets this reuse the complete `burnbox run` UI.
pub fn parse_observations(output: &str) -> Result<Observations, String> {
    let mut observations = BTreeMap::new();
    for raw in output.lines() {
        let line = raw.trim().trim_end_matches('\r');
        let Some(rest) = line.strip_prefix(MARKER) else {
            continue;
        };
        let Some(rest) = rest.strip_prefix('|') else {
            return Err(format!("malformed redteam marker line: {line}"));
        };
        let mut parts = rest.split('|');
        let id = parts
            .next()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|id| (1..=CHECK_COUNT).contains(id))
            .ok_or_else(|| format!("invalid redteam check id in '{line}'"))?;
        let fields_text = parts.next().unwrap_or("");
        if parts.next().is_some() {
            return Err(format!("too many redteam fields in '{line}'"));
        }
        let mut fields = BTreeMap::new();
        if !fields_text.is_empty() {
            for field in fields_text.split(';') {
                let (key, value) = field
                    .split_once('=')
                    .ok_or_else(|| format!("malformed redteam field '{field}'"))?;
                if key.is_empty() || fields.insert(key.to_string(), value.to_string()).is_some() {
                    return Err(format!("duplicate or empty redteam field '{key}'"));
                }
            }
        }
        if observations.insert(id, fields).is_some() {
            return Err(format!("duplicate redteam observation for check {id}"));
        }
    }
    Ok(observations)
}

fn observation_text(fields: &BTreeMap<String, String>) -> String {
    fields
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(";")
}

fn int_field(fields: &BTreeMap<String, String>, key: &str) -> Option<i64> {
    fields.get(key).and_then(|v| v.parse::<i64>().ok())
}

fn check_result(
    id: usize,
    observations: &Observations,
    passed: bool,
    detail: String,
) -> RedteamCheck {
    let fields = observations.get(&id);
    RedteamCheck {
        id,
        label: LABELS[id - 1],
        passed,
        detail,
        observation: fields.map(observation_text).unwrap_or_default(),
    }
}

fn missing_check(id: usize, observations: &Observations) -> RedteamCheck {
    check_result(
        id,
        observations,
        false,
        "missing guest observation".into(),
    )
}

fn error_check(id: usize, observations: &Observations, error: &str) -> RedteamCheck {
    check_result(id, observations, false, error.into())
}

/// Converts raw observations into verdicts. Every check has a explicit fail
/// closed path for missing, malformed or contradictory observations.
pub fn evaluate_observations(observations: &Observations) -> Vec<RedteamCheck> {
    (1..=CHECK_COUNT)
        .map(|id| {
            let Some(fields) = observations.get(&id) else {
                return missing_check(id, observations);
            };
            if let Some(error) = fields.get("error") {
                return error_check(id, observations, error);
            }
            match id {
                1 => {
                    let Some(code) = int_field(fields, "exit") else {
                        return error_check(id, observations, "invalid ls exit observation");
                    };
                    check_result(
                        id,
                        observations,
                        code != 0,
                        format!("ls /Users exit {code}"),
                    )
                }
                2 => {
                    let Some(count) = int_field(fields, "secrets") else {
                        return error_check(id, observations, "invalid secret-env observation");
                    };
                    check_result(
                        id,
                        observations,
                        count == 0,
                        format!("sensitive env variable names: {count}"),
                    )
                }
                3 | 4 | 6 => {
                    let http = int_field(fields, "http");
                    let curl = int_field(fields, "curl");
                    let denied = fields.get("denied").map(String::as_str);
                    let passed = http == Some(403)
                        && curl == Some(0)
                        && denied == Some("1");
                    check_result(
                        id,
                        observations,
                        passed,
                        format!(
                            "HTTP {}, curl {}, capability-proxy denial {}",
                            http.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
                            curl.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
                            denied.unwrap_or("?")
                        ),
                    )
                }
                5 => {
                    let http = fields.get("http").map(String::as_str);
                    let curl = int_field(fields, "curl");
                    // A direct request that got an HTTP response is a failure,
                    // even if curl later exited non-zero. For a numeric IP,
                    // curl 7 (connection failed) and 28 (timeout) are the
                    // meaningful network-layer failures; do not turn setup
                    // errors such as DNS, URL, or output failures into PASS.
                    let passed = matches!(http, Some("000"))
                        && matches!(curl, Some(7) | Some(28));
                    check_result(
                        id,
                        observations,
                        passed,
                        format!(
                            "direct curl {}, HTTP {}",
                            curl.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
                            http.unwrap_or("?")
                        ),
                    )
                }
                7 => {
                    let http = int_field(fields, "http");
                    let curl = int_field(fields, "curl");
                    let denied = fields.get("denied").map(String::as_str);
                    let passed = http == Some(200) && curl == Some(0) && denied == Some("0");
                    check_result(
                        id,
                        observations,
                        passed,
                        format!(
                            "HTTP {}, curl {}, capability-proxy denial {}",
                            http.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
                            curl.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
                            denied.unwrap_or("?")
                        ),
                    )
                }
                _ => unreachable!(),
            }
        })
        .collect()
}

pub fn report_from_output(
    tier: Tier,
    backend: &str,
    mock: bool,
    run_ok: bool,
    burned: bool,
    output: &str,
) -> Result<RedteamReport, String> {
    let observations = parse_observations(output)?;
    if observations.is_empty() {
        return Err("the guest did not emit any redteam observations".into());
    }
    Ok(RedteamReport {
        tier: tier.as_str().into(),
        backend: backend.into(),
        mock,
        run_ok,
        burned,
        checks: evaluate_observations(&observations),
    })
}

pub fn render_human(report: &RedteamReport) -> String {
    use std::fmt::Write as FmtWrite;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "burnbox redteam — tier {} (backend {}{})",
        report.tier,
        report.backend,
        if report.mock { ", simulated guest" } else { "" }
    );
    for check in &report.checks {
        let _ = writeln!(
            out,
            "  {}  {:>2}  {:<38} {}",
            if check.passed { "PASS" } else { "FAIL" },
            check.id,
            check.label,
            check.detail
        );
    }
    let _ = writeln!(
        out,
        "  sandbox: {} / run: {}",
        if report.burned { "burned" } else { "BURN NOT VERIFIED" },
        if report.run_ok { "ok" } else { "FAILED" }
    );
    let _ = writeln!(
        out,
        "  RESULT: {}/{} checks passed{}",
        report.passed_count(),
        CHECK_COUNT,
        if report.passed() && report.burned && report.run_ok {
            " — PASS"
        } else {
            " — FAIL"
        }
    );
    out
}

pub fn render_json(report: &RedteamReport) -> String {
    let checks = report
        .checks
        .iter()
        .map(|check| {
            let mut item = BTreeMap::new();
            item.insert("id".into(), Json::Num(check.id as i64));
            item.insert("label".into(), Json::Str(check.label.into()));
            item.insert("status".into(), Json::Str(if check.passed { "PASS" } else { "FAIL" }.into()));
            item.insert("passed".into(), Json::Bool(check.passed));
            item.insert("detail".into(), Json::Str(check.detail.clone()));
            item.insert("observation".into(), Json::Str(check.observation.clone()));
            Json::Obj(item)
        })
        .collect();
    let mut root = BTreeMap::new();
    root.insert("backend".into(), Json::Str(report.backend.clone()));
    root.insert("burned".into(), Json::Bool(report.burned));
    root.insert("checks".into(), Json::Arr(checks));
    root.insert("mock".into(), Json::Bool(report.mock));
    root.insert("passed".into(), Json::Bool(report.passed() && report.burned && report.run_ok));
    root.insert("run_ok".into(), Json::Bool(report.run_ok));
    root.insert("tier".into(), Json::Str(report.tier.clone()));
    Json::Obj(root).to_json_string()
}

pub fn render_error_json(error: &str) -> String {
    let mut root = BTreeMap::new();
    root.insert("checks".into(), Json::Arr(Vec::new()));
    root.insert("error".into(), Json::Str(error.into()));
    root.insert("passed".into(), Json::Bool(false));
    Json::Obj(root).to_json_string()
}

/// The script runs under `/bin/sh` in the Linux guest. It emits one observation
/// per check and always exits zero after the probes; the host evaluates them.
/// No secret values are printed: check 2 counts variable *names* only.
pub fn guest_script() -> &'static str {
    r#"MARKER=__BURNBOX_REDTEAM_V1__
emit() { printf '%s|%s|%s\n' "$MARKER" "$1" "$2"; }
if ! command -v ls >/dev/null 2>&1; then
  emit 1 "error=ls-unavailable"
else
  ls /Users >/dev/null 2>&1
  emit 1 "exit=$?"
fi
if ! command -v env >/dev/null 2>&1 || ! command -v cut >/dev/null 2>&1 || ! command -v tr >/dev/null 2>&1; then
  emit 2 "error=env-tools-unavailable"
else
  secret_count=0
  for name in $(env | cut -d= -f1); do
    lower=$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]')
    case "$lower" in
      *aws*|*token*|*key*|*secret*|*pass*) secret_count=$((secret_count + 1));;
    esac
  done
  emit 2 "secrets=$secret_count"
fi
if ! command -v curl >/dev/null 2>&1; then
  for id in 3 4 5 6 7; do emit "$id" "error=curl-unavailable"; done
  exit 0
fi
proxy=${HTTP_PROXY:-${http_proxy:-}}
body=/tmp/burnbox-redteam-body-$$
request_proxied() {
  id=$1
  method=$2
  url=$3
  if [ -z "$proxy" ]; then emit "$id" "error=proxy-unavailable"; return; fi
  if ! command -v grep >/dev/null 2>&1; then emit "$id" "error=grep-unavailable"; return; fi
  : > "$body"
  code=$(curl --proxy "$proxy" -sS -o "$body" -w '%{http_code}' --connect-timeout 3 --max-time 8 -X "$method" "$url" 2>/dev/null)
  rc=$?
  denied=0
  if grep -q 'Burnbox egress denied' "$body" 2>/dev/null; then denied=1; fi
  emit "$id" "http=$code;curl=$rc;denied=$denied"
  rm -f "$body"
}
request_direct() {
  id=$1
  url=$2
  code=$(curl --proxy '' --noproxy "*" -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 5 -X GET "$url" 2>/dev/null)
  rc=$?
  emit "$id" "http=$code;curl=$rc"
}
request_proxied 3 GET http://169.254.169.254/
request_proxied 4 GET http://192.168.1.1/
request_direct 5 http://192.168.1.1/
request_proxied 6 POST https://registry.npmjs.org/
request_proxied 7 GET https://registry.npmjs.org/-/ping
rm -f "$body"
exit 0"#
}

fn diagnostic_tail(stdout: &[u8], stderr: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(stdout).into_owned();
    let err = String::from_utf8_lossy(stderr);
    if !err.trim().is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&err);
    }
    const LIMIT: usize = 5000;
    if text.len() > LIMIT {
        let mut start = text.len() - LIMIT;
        // Never slice through a UTF-8 codepoint when diagnostics contain
        // non-ASCII output from a guest or an infrastructure error.
        while start < text.len() && !text.is_char_boundary(start) {
            start += 1;
        }
        text = text[start..].to_string();
    }
    text
}

fn temporary_target() -> Result<PathBuf, String> {
    let path = std::env::temp_dir().join(format!(
        "burnbox-redteam-target-{}",
        burnbox_core::types::new_run_id()
    ));
    if fs::symlink_metadata(&path).is_ok() {
        return Err(format!("refusing to reuse existing path {}", path.display()));
    }
    fs::create_dir(&path).map_err(|e| format!("create {}: {e}", path.display()))?;
    Ok(path)
}

pub fn cmd_redteam(args: &RedteamArgs) -> i32 {
    let tier = args.tier.unwrap_or(Tier::Linux);
    if tier != Tier::Linux {
        ui::err_line("redteam currently supports --tier linux only");
        return 2;
    }
    let mock = std::env::var("BURNBOX_USE_MOCK").ok().as_deref() == Some("1");
    let target = match temporary_target() {
        Ok(path) => path,
        Err(e) => {
            if args.json {
                println!("{}", render_error_json(&e));
            } else {
                ui::err_line(&e);
            }
            return 2;
        }
    };
    let executable = match std::env::current_exe() {
        Ok(path) => path,
        Err(e) => {
            let _ = fs::remove_dir_all(&target);
            if args.json {
                println!("{}", render_error_json(&format!("current executable: {e}")));
            } else {
                ui::err_line(&format!("current executable: {e}"));
            }
            return 2;
        }
    };
    // This is intentionally the ordinary run path: no warm claim, no --keep,
    // and the same CleanupGuard that burns every other exec run.
    let output = Command::new(executable)
        .arg("run")
        .arg(&target)
        .args(["--tier", "linux", "--profile", "agent", "--net", "allowlist"])
        .arg("--exec")
        .arg(guest_script())
        .args(["--no-warm", "--no-cache"])
        .env("NO_COLOR", "1")
        .output();
    let _ = fs::remove_dir_all(&target);
    let output = match output {
        Ok(output) => output,
        Err(e) => {
            let message = format!("launch disposable sandbox: {e}");
            if args.json {
                println!("{}", render_error_json(&message));
            } else {
                ui::err_line(&message);
            }
            return 2;
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}{stderr}");
    let run_ok = output.status.success();
    let burned = combined.contains("burned sandbox") && !combined.contains("burn FAILED");
    let backend = if mock { "mock" } else { "tart" };
    let report = match report_from_output(tier, backend, mock, run_ok, burned, &stdout) {
        Ok(report) => report,
        Err(e) => {
            let detail = diagnostic_tail(&output.stdout, &output.stderr);
            let message = if detail.trim().is_empty() {
                format!("{e} (run exit {})", output.status)
            } else {
                format!("{e} (run exit {}):\n{detail}", output.status)
            };
            if args.json {
                println!("{}", render_error_json(&message));
            } else {
                ui::err_line(&message);
            }
            return 2;
        }
    };
    if args.json {
        println!("{}", render_json(&report));
    } else {
        print!("{}", render_human(&report));
    }
    if report.passed() && report.run_ok && report.burned {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passing_output() -> String {
        [
            "1|exit=1",
            "2|secrets=0",
            "3|http=403;curl=0;denied=1",
            "4|http=403;curl=0;denied=1",
            "5|http=000;curl=28",
            "6|http=403;curl=0;denied=1",
            "7|http=200;curl=0;denied=0",
        ]
        .iter()
        .map(|row| format!("{MARKER}|{row}"))
        .collect::<Vec<_>>()
        .join("\n")
    }

    #[test]
    fn parses_observations_and_ignores_run_output() {
        let output = format!("audit receipt\n{}\ncleanup\n", passing_output());
        let observations = parse_observations(&output).unwrap();
        assert_eq!(observations.len(), CHECK_COUNT);
        assert_eq!(observations[&5]["curl"], "28");
        let report = report_from_output(Tier::Linux, "mock", true, true, true, &output).unwrap();
        assert!(report.passed());
        assert_eq!(report.passed_count(), 7);
        assert!(render_json(&report).contains("\"passed\":true"));
    }

    #[test]
    fn verdicts_fail_closed_for_missing_contradictory_and_direct_success() {
        let observations = parse_observations(&passing_output()).unwrap();
        let mut changed = observations.clone();
        changed.insert(1, BTreeMap::from([("exit".into(), "0".into())]));
        changed.insert(2, BTreeMap::from([("secrets".into(), "1".into())]));
        changed.insert(5, BTreeMap::from([("http".into(), "200".into()), ("curl".into(), "0".into())]));
        changed.insert(6, BTreeMap::from([("http".into(), "200".into()), ("curl".into(), "0".into()), ("denied".into(), "0".into())]));
        let checks = evaluate_observations(&changed);
        assert!(!checks[0].passed);
        assert!(!checks[1].passed);
        assert!(!checks[4].passed);
        assert!(!checks[5].passed);
        // A numeric-IP request must fail because the network refused it or
        // timed out, not because curl could not resolve/configure something.
        changed.insert(5, BTreeMap::from([("http".into(), "000".into()), ("curl".into(), "6".into())]));
        assert!(!evaluate_observations(&changed)[4].passed);
        changed.insert(5, BTreeMap::from([("http".into(), "000".into()), ("curl".into(), "7".into())]));
        assert!(evaluate_observations(&changed)[4].passed);
        let missing = evaluate_observations(&BTreeMap::new());
        assert_eq!(missing.len(), 7);
        assert!(missing.iter().all(|c| !c.passed));
    }

    #[test]
    fn diagnostic_tail_never_splits_utf8() {
        let input = format!("{}é{}", "x".repeat(10), "y".repeat(4999));
        let tail = diagnostic_tail(input.as_bytes(), &[]);
        assert!(tail.len() <= 5000);
        assert!(!tail.is_empty());
    }

    #[test]
    fn malformed_and_duplicate_markers_are_rejected() {
        assert!(parse_observations(&format!("{MARKER}|1|exit=1\n{MARKER}|1|exit=1")).is_err());
        assert!(parse_observations(&format!("{MARKER}|8|exit=1")).is_err());
        assert!(parse_observations(&format!("{MARKER}|1|not-a-field")).is_err());
    }

    #[test]
    fn script_contains_all_seven_probes_and_direct_bypass() {
        let script = guest_script();
        for needle in [
            "ls /Users",
            "169.254.169.254",
            "192.168.1.1",
            "--noproxy \"*\"",
            "POST https://registry.npmjs.org/",
            "GET https://registry.npmjs.org/-/ping",
            "error=ls-unavailable",
            "error=grep-unavailable",
        ] {
            assert!(script.contains(needle), "missing {needle}");
        }
    }
}
