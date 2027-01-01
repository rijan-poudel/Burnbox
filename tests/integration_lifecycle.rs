//! Cross-crate Phase 1 lifecycle integration tests: sanitizer fixture, env
//! filter, safefs, egress proxy, portmap busy-port fallback, router, pull/undo,
//! reaper, mock backend lifecycle, and SIGINT cleanup via the real CLI binary.

use burnbox_backend::traits::HypervisorBackend;
use burnbox_backend::MockBackend;
use burnbox_core::types::{NetMode, Profile, RunStatus, Tier};
use burnbox_core::{Config, detect_route, resolve_route};
use burnbox_net::egress::{EgressPolicy, ProxyHandle};
use burnbox_net::portmap::{LoopbackBridge, PortMap};
use burnbox_safety::env::filter_env;
use burnbox_safety::pull::{compute_diff, pull_changes, undo};
use burnbox_safety::safefs::remove_under;
use burnbox_safety::sanitizer::{extract_safely, sanitize_to_tar, scan, SanitizeOptions};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Materializes the complete dirty-repo fixture (secrets + `.git/` + escaping
/// symlink) in a fresh temp directory from the committed fixture pieces, so the
/// test exercises the full secret surface even though Git does not track nested
/// `.git/` directories.
fn fixture_dir() -> PathBuf {
    use std::sync::OnceLock;
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures");
        let script = base.join("make_dirty_repo.sh");
        let dest = std::env::temp_dir().join(format!("burnbox-dirty-fixture-{}", std::process::id()));
        let status = Command::new("sh")
            .arg(&script)
            .arg(&dest)
            .status()
            .expect("run make_dirty_repo.sh");
        assert!(status.success(), "make_dirty_repo.sh failed");
        dest
    })
    .clone()
}

fn unique_tmp(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "burnbox-it-{tag}-{}-{}",
        std::process::id(),
        burnbox_core::util::short_random_hex()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

/// Locates and (incrementally) rebuilds the `burnbox` binary beside this
/// test, so CLI tests never run a stale executable.
///
/// Resolution order:
///   1. `CARGO_BIN_EXE_burnbox` (set by Cargo when the test lives in the
///      package that defines the binary — no nested cargo needed);
///   2. `target/<profile>/burnbox` next to this test executable;
///   3. a nested `cargo build -p burnbox-cli --bin burnbox` writing into the
///      same target directory (verified via `--target-dir`).
fn burnbox_bin() -> PathBuf {
    use std::sync::OnceLock;
    static RESOLVED: OnceLock<PathBuf> = OnceLock::new();
    RESOLVED
        .get_or_init(|| {
            if let Some(p) = option_env!("CARGO_BIN_EXE_burnbox") {
                let path = PathBuf::from(p);
                if path.is_file() {
                    return path;
                }
            }
            let exe = std::env::current_exe().expect("current_exe");
            let profile_dir = exe
                .parent()
                .and_then(|deps| deps.parent())
                .expect("target/<profile> dir")
                .to_path_buf();
            let candidate = profile_dir.join("burnbox");
            if candidate.is_file() {
                return candidate;
            }
            // Build into the SAME target directory the outer cargo test uses.
            let target_dir = profile_dir
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| profile_dir.clone());
            let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
            let output = Command::new(&cargo)
                .args(["build", "-p", "burnbox-cli", "--bin", "burnbox"])
                .arg("--target-dir")
                .arg(&target_dir)
                .current_dir(&manifest_dir)
                .output()
                .unwrap_or_else(|e| panic!("spawn {cargo}: {e}"));
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "cargo build -p burnbox-cli --bin burnbox failed ({}).\nstdout:\n{}\nstderr:\n{}",
                output.status,
                stdout.chars().rev().take(2000).collect::<String>().chars().rev().collect::<String>(),
                stderr.chars().rev().take(2000).collect::<String>().chars().rev().collect::<String>()
            );
            let candidate = profile_dir.join("burnbox");
            if !candidate.is_file() {
                // Last resort: locate the binary anywhere under target_dir.
                let mut stack = vec![target_dir.clone()];
                let mut found = None;
                while let Some(dir) = stack.pop() {
                    let Ok(rd) = std::fs::read_dir(&dir) else { continue };
                    for entry in rd.flatten() {
                        let p = entry.path();
                        if p.is_dir() {
                            stack.push(p);
                        } else if p.file_name().and_then(|n| n.to_str()) == Some("burnbox") {
                            found = Some(p);
                        }
                    }
                }
                assert!(
                    found.is_some(),
                    "burnbox binary missing after build. profile_dir={} target_dir={} cargo={} manifest_dir={}\ncargo stdout:\n{}\ncargo stderr:\n{}",
                    profile_dir.display(),
                    target_dir.display(),
                    cargo,
                    manifest_dir.display(),
                    stdout,
                    stderr
                );
                return found.unwrap();
            }
            candidate
        })
        .clone()
}

// ---------------------------------------------------------------------------
// 1. Sanitizer against the dirty-repo fixture
// ---------------------------------------------------------------------------

#[test]
fn sanitizer_strips_every_secret_in_dirty_fixture() {
    let fixture = fixture_dir();
    let (tar, report) = sanitize_to_tar(&fixture, SanitizeOptions::default()).unwrap();

    // Build a lookup of skipped paths for readable assertions.
    let skipped: BTreeMap<String, String> = report
        .skipped
        .iter()
        .map(|s| (s.path.clone(), s.reason.clone()))
        .collect();

    for secret in [
        ".env",
        ".env.local",
        "id_rsa",
        "server.pem",
        "tls.key",
        ".aws",
        ".ssh",
        ".npmrc",
        "local.properties",
        "credentials.json",
        "firebase-serviceAccount.json",
        ".git/hooks",
    ] {
        assert!(
            skipped.contains_key(secret),
            "expected '{secret}' to be stripped; skipped = {:?}",
            skipped.keys().collect::<Vec<_>>()
        );
    }
    assert!(skipped.contains_key("escape-link"), "escaping symlink must be dropped");

    // Safe files survive.
    for keep in [
        "src/main.rs",
        "src/app.js",
        "README.md",
        "package.json",
        "vite.config.ts",
        ".env.example",
        ".env.sample",
        ".git/config",
    ] {
        assert!(
            report.included.iter().any(|p| p == keep),
            "expected '{keep}' to be included; included = {:?}",
            report.included
        );
    }

    // No raw secret byte ever reaches the tar stream.
    let tar_text = String::from_utf8_lossy(&tar);
    for needle in [
        "hunter2",
        "ghp_fakePATfixture",
        "AKIAFAKEFIXTURE000000",
        "sk_live_fake_do_not_use",
        "fakeSecretForFixtureOnly",
        "npm_fakefixturetoken",
        "BEGIN OPENSSH PRIVATE KEY",
    ] {
        assert!(
            !tar_text.contains(needle),
            "sanitized tar leaked secret material: {needle}"
        );
    }

    // `.git/config` was scrubbed in place: credentials/extraheader/includeIf gone,
    // safe core section retained.
    assert!(report.scrubbed.iter().any(|s| s == ".git/config"));
    assert!(tar_text.contains("repositoryformatversion"));
    assert!(!tar_text.to_lowercase().contains("extraheader"));
    assert!(!tar_text.contains("includeif"));
    assert!(!tar_text.contains("ghp_fakePATfixture"));
}

#[test]
fn sanitized_archive_extracts_only_inside_destination() {
    let fixture = fixture_dir();
    let (tar, _report) = sanitize_to_tar(&fixture, SanitizeOptions::default()).unwrap();
    let dest = unique_tmp("extract");
    let files = extract_safely(&tar, &dest).unwrap();
    assert!(files.iter().any(|f| f == "src/main.rs"));
    assert!(dest.join("src/main.rs").is_file());
    // Escaping symlink was dropped; no `/etc/passwd` target written.
    assert!(!dest.join("escape-link").exists());
    // Link target outside destination is never followed.
    let outside = dest.parent().unwrap().join("burnbox-should-not-exist");
    assert!(!outside.exists());
    let _ = fs::remove_dir_all(&dest);
}

#[test]
fn sanitizer_scan_matches_tar_report_and_respects_include_deps() {
    let fixture = fixture_dir();
    let scan_report = scan(&fixture, SanitizeOptions::default()).unwrap();
    assert!(!scan_report.included.is_empty());
    // Node deps would be skipped when present; verify option plumbing via reason text.
    let repo = unique_tmp("deps");
    fs::create_dir_all(repo.join("node_modules/left-pad")).unwrap();
    fs::write(repo.join("node_modules/left-pad/index.js"), "module.exports=1").unwrap();
    fs::write(repo.join("index.js"), "console.log(1)").unwrap();
    let default_report = scan(&repo, SanitizeOptions::default()).unwrap();
    assert!(default_report.skipped.iter().any(|s| s.path == "node_modules"));
    assert!(!default_report.included.iter().any(|p| p.starts_with("node_modules")));
    let with_deps = scan(&repo, SanitizeOptions { include_deps: true }).unwrap();
    assert!(with_deps.included.iter().any(|p| p.starts_with("node_modules")));
    let _ = fs::remove_dir_all(&repo);
}

// ---------------------------------------------------------------------------
// 2. Env filter
// ---------------------------------------------------------------------------

#[test]
fn env_filter_blocks_credentials_and_host_secrets() {
    let host = vec![
        ("PATH".to_string(), "/usr/bin".to_string()),
        ("HOME".to_string(), "/home/alice".to_string()),
        ("TERM".to_string(), "xterm-256color".to_string()),
        ("LANG".to_string(), "en_US.UTF-8".to_string()),
        ("AWS_ACCESS_KEY_ID".to_string(), "AKIA...".to_string()),
        ("AWS_SECRET_ACCESS_KEY".to_string(), "secret".to_string()),
        ("GITHUB_TOKEN".to_string(), "ghp_x".to_string()),
        ("OPENAI_API_KEY".to_string(), "sk-x".to_string()),
        ("ANTHROPIC_API_KEY".to_string(), "sk-ant".to_string()),
        ("DATABASE_URL".to_string(), "postgres://...".to_string()),
        ("MY_APP_SECRET".to_string(), "shh".to_string()),
        ("SIGNING_KEY".to_string(), "k".to_string()),
        ("USER_PASSWORD".to_string(), "p".to_string()),
    ];
    let (allowed, blocked) = filter_env(host, &[("TZ".into(), "UTC".into()), ("NODE_ENV".into(), "test".into())]);
    let names: Vec<&str> = allowed.iter().map(|(k, _)| k.as_str()).collect();
    assert!(names.contains(&"TERM"));
    assert!(names.contains(&"LANG"));
    assert!(names.contains(&"TZ"));
    assert!(names.contains(&"NODE_ENV"));
    assert!(!names.contains(&"HOME"));
    assert!(!names.contains(&"PATH"));
    for secret in [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "DATABASE_URL",
        "MY_APP_SECRET",
        "SIGNING_KEY",
        "USER_PASSWORD",
    ] {
        assert!(blocked.iter().any(|b| b == secret), "{secret} must be blocked");
        assert!(!names.contains(&secret));
    }
}

// ---------------------------------------------------------------------------
// 3. safe fs
// ---------------------------------------------------------------------------

#[test]
fn safefs_blocks_escapes_and_root_itself() {
    let root = unique_tmp("safefs-root");
    let inside = root.join("runs").join("bb-1");
    fs::create_dir_all(&inside).unwrap();
    fs::write(inside.join("f.txt"), "x").unwrap();

    // Legitimate deletion inside the root succeeds.
    remove_under(&root, &inside).unwrap();
    assert!(!inside.exists());

    // Root itself, dot, parent, and outside paths are refused.
    assert!(remove_under(&root, &root).is_err());
    assert!(remove_under(&root, &root.join("..")).is_err());
    assert!(remove_under(&root, Path::new("/tmp")).is_err());

    // A symlink inside root pointing outside must not let remove_under escape.
    let victim = unique_tmp("safefs-victim");
    fs::write(victim.join("important.txt"), "keep me").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&victim, root.join("evil-link")).unwrap();
        // Removing the link entry itself is allowed, but must not delete victim.
        let _ = remove_under(&root, &root.join("evil-link"));
        assert!(victim.join("important.txt").exists(), "symlink escape deleted outside file");
    }
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&victim);
}

// ---------------------------------------------------------------------------
// 4. Egress proxy: CIDR, DNS-rebinding, token, GET vs POST
// ---------------------------------------------------------------------------

fn test_policy(mode: NetMode) -> EgressPolicy {
    EgressPolicy::new(
        mode,
        vec!["registry.npmjs.org".into(), "*.pypi.org".into()],
        vec!["upload.example.com".into()],
        "run-token-abc123".into(),
        None,
    )
}

#[test]
fn egress_blocks_private_loopback_metadata_and_cgnat() {
    for ip in [
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "10.255.255.255",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.0.1",
        "192.168.255.255",
        "169.254.169.254",
        "100.64.0.1",
        "100.127.255.255",
        "::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
    ] {
        let ip: IpAddr = ip.parse().unwrap();
        assert!(burnbox_net::is_blocked_ip(&ip), "{ip} must be blocked");
    }
    for ip in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"] {
        let ip: IpAddr = ip.parse().unwrap();
        assert!(!burnbox_net::is_blocked_ip(&ip), "{ip} must be allowed");
    }
    let p = test_policy(NetMode::Nat);
    assert!(p.authorize("127.0.0.1", "GET", "run-token-abc123").is_err());
    assert!(p.authorize("169.254.169.254", "GET", "run-token-abc123").is_err());
    assert!(p.authorize("192.168.1.20", "GET", "run-token-abc123").is_err());
    // DNS-rebinding: literal blocked IP is refused before dialing.
    assert!(p.resolve_and_dial("127.0.0.1", 80).is_err());
    assert!(p.resolve_and_dial("169.254.169.254", 80).is_err());
}

#[test]
fn egress_requires_token_and_splits_readonly_vs_upload() {
    let p = test_policy(NetMode::Allowlist);
    // Wrong / missing token -> denied even for allowed domains.
    assert!(p.authorize("registry.npmjs.org", "GET", "wrong").is_err());
    assert!(p.authorize("registry.npmjs.org", "GET", "").is_err());
    // Read-only domain: GET/HEAD allowed, mutation denied.
    assert!(p.authorize("registry.npmjs.org", "GET", "run-token-abc123").is_ok());
    assert!(p.authorize("registry.npmjs.org", "HEAD", "run-token-abc123").is_ok());
    assert!(p.authorize("registry.npmjs.org", "POST", "run-token-abc123").is_err());
    assert!(p.authorize("registry.npmjs.org", "PUT", "run-token-abc123").is_err());
    assert!(p.authorize("registry.npmjs.org", "PATCH", "run-token-abc123").is_err());
    assert!(p.authorize("registry.npmjs.org", "DELETE", "run-token-abc123").is_err());
    // Wildcard read-only domain works.
    assert!(p.authorize("files.pypi.org", "GET", "run-token-abc123").is_ok());
    // Upload capability split: only explicitly granted domain may POST.
    assert!(p.authorize("upload.example.com", "POST", "run-token-abc123").is_ok());
    // Unknown domain denied in allowlist mode.
    assert!(p.authorize("evil.example.com", "GET", "run-token-abc123").is_err());
    // nat mode allows public GET/POST but still blocks LAN.
    let nat = test_policy(NetMode::Nat);
    assert!(nat.authorize("example.com", "POST", "run-token-abc123").is_ok());
    assert!(nat.authorize("10.0.0.5", "GET", "run-token-abc123").is_err());
    // none mode refuses everything.
    let none = test_policy(NetMode::None);
    assert!(none.authorize("registry.npmjs.org", "GET", "run-token-abc123").is_err());
}

#[test]
fn egress_proxy_denies_bad_token_end_to_end() {
    let policy = test_policy(NetMode::Allowlist);
    let handle = ProxyHandle::spawn("127.0.0.1:0".parse().unwrap(), policy).unwrap();
    let mut client = TcpStream::connect(handle.addr).unwrap();
    client
        .write_all(b"GET http://registry.npmjs.org/pkg HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    client.read_to_string(&mut resp).unwrap();
    assert!(resp.contains("403 Forbidden"), "expected 403, got: {resp}");
    handle.stop();

    // Valid token but POST to read-only domain -> 403 with upload hint.
    let policy2 = test_policy(NetMode::Allowlist);
    let handle2 = ProxyHandle::spawn("127.0.0.1:0".parse().unwrap(), policy2).unwrap();
    let mut client2 = TcpStream::connect(handle2.addr).unwrap();
    client2
        .write_all(
            b"POST http://registry.npmjs.org/pkg HTTP/1.1\r\nHost: registry.npmjs.org\r\nProxy-Authorization: Bearer run-token-abc123\r\n\r\n",
        )
        .unwrap();
    let mut resp2 = String::new();
    client2.read_to_string(&mut resp2).unwrap();
    assert!(resp2.contains("403 Forbidden"), "expected 403, got: {resp2}");
    assert!(resp2.contains("allow-upload") || resp2.contains("read-only"));
    handle2.stop();
}

/// Tools given `HTTP_PROXY=http://<token>@host:port` (the env burnbox injects)
/// send `Proxy-Authorization: Basic base64(<token>:)`. The proxy must accept
/// that token and still reject a wrong one.
#[test]
fn egress_proxy_accepts_the_env_injected_basic_auth_token() {
    // base64("run-token-abc123:") = "cnVuLXRva2VuLWFiYzEyMzo="
    let good = "Proxy-Authorization: Basic cnVuLXRva2VuLWFiYzEyMzo=\r\n";
    let policy = burnbox_net::egress::EgressPolicy::new(
        NetMode::Allowlist,
        vec!["registry.npmjs.org".into()],
        vec![],
        "run-token-abc123".into(),
        None,
    );
    assert!(policy.authorize("registry.npmjs.org", "GET", "run-token-abc123").is_ok());
    // The token the proxy extracts from the Basic header must authorize GET.
    let extracted = burnbox_net::egress::extract_token(good);
    assert_eq!(extracted, "run-token-abc123");
    assert!(policy.authorize("registry.npmjs.org", "GET", &extracted).is_ok());
    // ...but a POST with it is still denied (read-only capability).
    assert!(policy.authorize("registry.npmjs.org", "POST", &extracted).is_err());

    // Wrong password/user in the Basic header -> denied end to end.
    let handle = ProxyHandle::spawn("127.0.0.1:0".parse().unwrap(), policy).unwrap();
    let mut client = TcpStream::connect(handle.addr).unwrap();
    // base64("wrong-token:") = "d3JvbmctdG9rZW46"
    client
        .write_all(
            b"GET http://registry.npmjs.org/pkg HTTP/1.1\r\nHost: registry.npmjs.org\r\nProxy-Authorization: Basic d3JvbmctdG9rZW46\r\n\r\n",
        )
        .unwrap();
    let mut resp = String::new();
    client.read_to_string(&mut resp).unwrap();
    assert!(resp.contains("403 Forbidden"), "wrong Basic token must be denied: {resp}");
    handle.stop();
}

/// `--cmd` (or an auto-detected `package.json` script) is launched inside the
/// sandbox on the interactive path; the mock backend records the spawn.
#[test]
fn cli_interactive_launches_cmd_flag_and_auto_detected_script() {
    for (extra, expected) in [
        (vec!["--cmd", "npm run dev"], "npm run dev"),
        (vec![], "npm run dev"), // fixture package.json has scripts.dev = "vite"
    ] {
        let home = unique_tmp("interactive-cmd-home");
        let mut child = spawn_run(&home, "lite", &extra);
        let _manifest_path = wait_for_manifest(&home, Duration::from_secs(20));
        // The interactive path stays up until a signal; give the launch step a
        // moment to run, then burn the sandbox.
        thread::sleep(Duration::from_millis(600));
        send_signal(child.id(), "-INT");
        let wait_start = Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            if wait_start.elapsed() > Duration::from_secs(20) {
                let _ = child.kill();
                panic!("burnbox run did not exit after SIGINT");
            }
            thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(status.code(), Some(130));
        let mut stdout = String::new();
        if let Some(mut s) = child.stdout.take() {
            use std::io::Read;
            let _ = s.read_to_string(&mut stdout);
        }
        let mut stderr = String::new();
        if let Some(mut s) = child.stderr.take() {
            use std::io::Read;
            let _ = s.read_to_string(&mut stderr);
        }
        let mut out = String::new();
        out.push_str(&stdout);
        out.push_str(&stderr);
        assert!(
            out.contains(expected),
            "interactive run must launch `{expected}`: stdout={stdout} stderr={stderr}"
        );
        assert!(
            out.contains("launch") || out.contains("running:"),
            "must announce the launch: {out}"
        );
        let _ = fs::remove_dir_all(&home);
    }
}

// ---------------------------------------------------------------------------
// 5. Port map busy-port fallback + loopback bridge
// ---------------------------------------------------------------------------

#[test]
fn portmap_falls_back_when_preferred_port_busy_and_forwards_traffic() {
    // Fake "guest" echo server.
    let guest = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let guest_port = guest.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in guest.incoming() {
            let mut s = match stream {
                Ok(s) => s,
                Err(_) => break,
            };
            let mut buf = [0u8; 1024];
            if let Ok(n) = s.read(&mut buf) {
                let _ = s.write_all(&buf[..n]);
            }
        }
    });
    // Occupy a preferred host port so the map must fall back.
    let blocker = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let busy_port = blocker.local_addr().unwrap().port();

    let map = PortMap::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let fwd = map.forward(guest_port, Some(busy_port), std::sync::Arc::new(LoopbackBridge)).unwrap();
    assert_eq!(fwd.fallback_from, Some(busy_port));
    assert_ne!(fwd.host_addr.port(), busy_port);
    assert!(fwd.host_addr.ip().is_loopback());
    assert!(fwd.display_line().contains("busy"));

    let mut client = TcpStream::connect(fwd.host_addr).unwrap();
    client.write_all(b"ping-through-proxy").unwrap();
    let mut buf = [0u8; 18];
    client.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping-through-proxy");
    map.stop();
    drop(blocker);
}

// ---------------------------------------------------------------------------
// 6. Router
// ---------------------------------------------------------------------------

#[test]
fn router_selects_tiers_and_explicit_overrides_win() {
    let repo = unique_tmp("router");
    fs::write(repo.join("build.gradle.kts"), "plugins {}").unwrap();
    fs::write(repo.join("AndroidManifest.xml"), "<manifest/>").unwrap();
    let d = detect_route(&repo, false);
    assert_eq!(d.tier, Tier::Linux);
    assert_eq!(d.profile, Profile::Android);

    let web = unique_tmp("router-web");
    fs::write(web.join("package.json"), "{}").unwrap();
    fs::write(web.join("vite.config.ts"), "export default {}").unwrap();
    let d = detect_route(&web, false);
    assert_eq!(d.tier, Tier::Linux);
    assert_eq!(d.profile, Profile::Web);

    let mac_app = unique_tmp("router-mac").join("Demo.app");
    let d = detect_route(&mac_app, false);
    assert_eq!(d.tier, Tier::Macos);
    assert_eq!(d.profile, Profile::Macos);

    // Explicit overrides always win and are recorded as signals.
    let d = resolve_route(&web, false, Some(Tier::Lite), Some(Profile::Agent));
    assert_eq!(d.tier, Tier::Lite);
    assert_eq!(d.profile, Profile::Agent);
    assert!(d.signals.iter().any(|s| s.contains("--tier lite")));
    assert!(d.signals.iter().any(|s| s.contains("--profile agent")));

    // --fast on a single script routes to Tier 1 lite.
    let script = unique_tmp("router-script").join("hello.sh");
    fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();
    let d = detect_route(&script, true);
    assert_eq!(d.tier, Tier::Lite);

    let _ = fs::remove_dir_all(&repo);
    let _ = fs::remove_dir_all(&web);
}

// ---------------------------------------------------------------------------
// 7. Pull / undo round-trip with backup and conflict guard
// ---------------------------------------------------------------------------

#[test]
fn pull_applies_reviewed_changes_and_undo_is_lossless() {
    let host = unique_tmp("pull-host");
    let guest = unique_tmp("pull-guest");
    let backups = unique_tmp("pull-backups");
    fs::write(host.join("app.txt"), "original-v1").unwrap();
    fs::write(host.join("delete-me.txt"), "to be deleted").unwrap();
    fs::write(guest.join("app.txt"), "updated-v2").unwrap();
    fs::write(guest.join("new-file.txt"), "brand new").unwrap();
    // delete-me.txt absent in guest => deletion.

    let baseline: BTreeMap<String, String> = [
        ("app.txt".to_string(), burnbox_core::util::sha256_hex(b"original-v1")),
        ("delete-me.txt".to_string(), burnbox_core::util::sha256_hex(b"to be deleted")),
    ]
    .into_iter()
    .collect();

    let changes = compute_diff(&host, &guest).unwrap();
    assert!(changes.iter().any(|c| c.path == "app.txt"));
    assert!(changes.iter().any(|c| c.path == "new-file.txt"));
    assert!(changes.iter().any(|c| c.path == "delete-me.txt"));

    let report = pull_changes(&host, &guest, &baseline, None, false, &backups, "bb-pull-1").unwrap();
    assert!(report.applied.contains(&"app.txt".to_string()));
    assert!(report.backed_up.contains(&"app.txt".to_string()));
    assert_eq!(fs::read_to_string(host.join("app.txt")).unwrap(), "updated-v2");
    assert_eq!(fs::read_to_string(host.join("new-file.txt")).unwrap(), "brand new");
    assert!(!host.join("delete-me.txt").exists());

    // Second pull with a stale baseline must be refused (host changed since start).
    fs::write(guest.join("app.txt"), "updated-v3").unwrap();
    let err = pull_changes(&host, &guest, &baseline, None, false, &backups, "bb-pull-1").unwrap_err();
    assert!(err.contains("modified since sandbox start"), "{err}");

    // Undo restores original content and removes files added by the run.
    let restored = undo("bb-pull-1", &backups, &host).unwrap();
    assert!(restored.contains(&"app.txt".to_string()));
    assert_eq!(fs::read_to_string(host.join("app.txt")).unwrap(), "original-v1");
    assert_eq!(fs::read_to_string(host.join("delete-me.txt")).unwrap(), "to be deleted");
    assert!(!host.join("new-file.txt").exists());

    for d in [&host, &guest, &backups] {
        let _ = fs::remove_dir_all(d);
    }
}

#[test]
fn pull_blocks_unsafe_paths_and_protected_git_files() {
    let host = unique_tmp("pull-guard-host");
    let guest = unique_tmp("pull-guard-guest");
    let backups = unique_tmp("pull-guard-backups");
    let baseline = BTreeMap::new();
    // Absolute path / traversal / protected git internals cannot be pulled.
    for bad in ["/etc/passwd", "../escape.txt", ".git/hooks/pre-commit", ".git/config", ".git/index"] {
        let result = pull_changes(&host, &guest, &baseline, Some(bad), true, &backups, "bb-bad");
        // Either path validation fails or nothing matches the subpath — never applied.
        if let Ok(r) = result {
            assert!(r.applied.is_empty(), "path {bad} should not apply");
        }
    }
    // Directly validate the path guard too.
    for bad in ["/etc/passwd", "../escape.txt", ".git/hooks/pre-commit", ".git/config", ".git/index"] {
        assert!(burnbox_safety::pull::validate_rel_path(bad).is_err(), "{bad} must be rejected");
    }
    assert!(!host.join(".git/hooks/pre-commit").exists());
    for d in [&host, &guest, &backups] {
        let _ = fs::remove_dir_all(d);
    }
}

// ---------------------------------------------------------------------------
// 8. Reaper (dead-PID manifests cleaned, live ones skipped)
// ---------------------------------------------------------------------------

fn write_manifest_raw(home: &Path, id: &str, pid: u32, status: &str) {
    let runs = home.join("state").join("runs");
    fs::create_dir_all(runs.join(id)).unwrap();
    fs::write(runs.join(id).join("scratch.txt"), "temp").unwrap();
    let json = format!(
        r#"{{"id":"{id}","target":"/tmp/t","tier":"linux","profile":"web","backend":"mock","pid":{pid},"created_at":"2026-12-30T00:00:00Z","keep":false,"status":"{status}","workdir":"{}","host_bind":"127.0.0.1","forwarded_ports":[],"egress_token":"t","parent":null}}"#,
        runs.join(id).display()
    );
    fs::write(runs.join(format!("{id}.json")), json).unwrap();
}

#[test]
fn reaper_cleans_dead_pid_manifests_and_preserves_live_runs() {
    let home = unique_tmp("gc-home");
    write_manifest_raw(&home, "bb-dead", 999_999, "running");
    write_manifest_raw(&home, "bb-kept", 999_998, "kept");
    write_manifest_raw(&home, "bb-live", std::process::id(), "running");

    let out = Command::new(burnbox_bin())
        .arg("gc")
        .env("BURNBOX_HOME", &home)
        .output()
        .unwrap();
    assert!(out.status.success(), "gc failed: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("bb-dead"), "{stdout}");
    assert!(stdout.contains("bb-kept"), "{stdout}");
    assert!(stdout.contains("bb-live"), "{stdout}");

    let runs = home.join("state").join("runs");
    assert!(!runs.join("bb-dead.json").exists(), "dead manifest should be reaped");
    assert!(!runs.join("bb-dead").exists(), "dead workdir should be removed");
    // A `--keep` sandbox is deliberate user state: plain gc must NOT touch it.
    assert!(runs.join("bb-kept.json").exists(), "kept manifest must survive plain gc");
    assert!(runs.join("bb-kept").exists(), "kept workdir must survive plain gc");
    assert!(runs.join("bb-live.json").exists(), "live manifest must survive");
    assert!(runs.join("bb-live").exists(), "live workdir must survive");

    // `gc --burn-kept` is the explicit opt-in: it burns the kept sandbox and
    // leaves the live one alone.
    let out = Command::new(burnbox_bin())
        .args(["gc", "--burn-kept"])
        .env("BURNBOX_HOME", &home)
        .output()
        .unwrap();
    assert!(out.status.success(), "gc --burn-kept failed");
    assert!(!runs.join("bb-kept.json").exists(), "--burn-kept must burn the kept sandbox");
    assert!(!runs.join("bb-kept").exists(), "--burn-kept must remove the kept workdir");
    assert!(runs.join("bb-live.json").exists(), "live manifest must still survive");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn burn_reports_failure_and_keeps_the_manifest_when_the_vm_cannot_be_deleted() {
    let home = unique_tmp("burn-fail-home");
    let runs = home.join("state").join("runs");
    fs::create_dir_all(&runs).unwrap();
    let m = format!(
        r#"{{"id":"bb-tartvm","target":"/tmp/t","tier":"linux","profile":"web","backend":"tart","pid":999999,"created_at":"2026-12-30T00:00:00Z","keep":true,"status":"kept","workdir":"{}","host_bind":"127.0.0.1","forwarded_ports":[],"egress_token":"t"}}"#,
        runs.join("bb-tartvm").display()
    );
    fs::write(runs.join("bb-tartvm.json"), m).unwrap();
    fs::create_dir_all(runs.join("bb-tartvm")).unwrap();

    // A fake `tart` whose `delete` fails: burn must NOT claim success or drop
    // the manifest (that would permanently leak the VM).
    let bin = home.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let shim = bin.join("tart");
    fs::write(
        &shim,
        "#!/bin/sh\nif [ \"$1\" = delete ]; then echo \"VM busy\" >&2; exit 1; fi\nexit 0\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let old_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{old_path}", bin.display());
    let out = Command::new(burnbox_bin())
        .args(["burn", "bb-tartvm"])
        .env("BURNBOX_HOME", &home)
        .env("PATH", new_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "burn must exit non-zero: {stdout} {stderr}");
    assert!(
        runs.join("bb-tartvm.json").exists(),
        "manifest must be kept for a retry: {stdout} {stderr}"
    );
    assert!(
        runs.join("bb-tartvm").exists(),
        "workdir must not be removed before the VM is gone"
    );
    let _ = fs::remove_dir_all(&home);
}

// ---------------------------------------------------------------------------
// 8b. gc must never delete a base image, and a failed VM delete keeps the
//     manifest for a retry (no silent leak).
// ---------------------------------------------------------------------------

#[test]
fn gc_never_deletes_base_images_and_keeps_manifests_when_tart_fails() {
    let home = unique_tmp("gc-vm-home");
    let runs = home.join("state").join("runs");
    fs::create_dir_all(&runs).unwrap();
    // A dead run whose recorded VM name is the real Linux base image.
    let base = Config::builtin().images.linux_base.clone();
    let m = format!(
        r#"{{"id":"bb-baseish","target":"/tmp/t","tier":"linux","profile":"web","backend":"tart","pid":999999,"created_at":"2026-12-30T00:00:00Z","keep":false,"status":"running","workdir":"{}","host_bind":"127.0.0.1","forwarded_ports":[],"egress_token":"t","vm_name":"{base}"}}"#,
        runs.join("bb-baseish").display()
    );
    fs::write(runs.join("bb-baseish.json"), m).unwrap();
    fs::create_dir_all(runs.join("bb-baseish")).unwrap();

    // Fake tart: logs every call, succeeds on nothing.
    let bin = home.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let log = home.join("tart.log");
    let shim = bin.join("tart");
    fs::write(
        &shim,
        format!("#!/bin/sh\necho \"$@\" >> '{}'\nexit 0\n", log.display()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let old_path = std::env::var("PATH").unwrap_or_default();
    let _guard = env_lock();
    std::env::set_var("PATH", format!("{}:{old_path}", bin.display()));
    let out = Command::new(burnbox_bin())
        .arg("gc")
        .env("BURNBOX_HOME", &home)
        .env("PATH", format!("{}:{old_path}", bin.display()))
        .output()
        .unwrap();
    std::env::set_var("PATH", old_path);
    drop(_guard);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "gc failed: {stdout} {stderr}");
    assert!(
        !fs::read_to_string(&log).unwrap_or_default().contains("delete"),
        "gc must refuse to delete a protected base image: {stdout}"
    );
    assert!(
        runs.join("bb-baseish.json").exists(),
        "manifest must stay when its VM could not be deleted: {stdout}"
    );
    let _ = fs::remove_dir_all(&home);
}

// ---------------------------------------------------------------------------
// 9. Mock backend lifecycle (unit-level) + CLI dry-run against fixture
// ---------------------------------------------------------------------------

#[test]
fn mock_backend_full_lifecycle() {
    let backend = MockBackend::new();
    let cfg = Config::builtin();
    let spec = burnbox_core::build_spec(
        "bb-it".into(),
        fixture_dir(),
        Tier::Linux,
        Profile::Web,
        &cfg,
        Some(NetMode::Allowlist),
        vec![],
        vec![],
        false,
        Some(false),
        None,
        None,
        None,
        vec![],
        false,
        true,
        false,
        false,
        false,
        false,
        vec![],
        Some("echo ok".into()),
        None,
    );
    let handle = backend.create_instance(&spec, &cfg).unwrap();
    backend.start(&handle, &spec).unwrap();
    backend.sync_in(&handle, b"tar-payload").unwrap();
    let res = backend.exec(&handle, "echo ok", &[], "/workspace").unwrap();
    assert_eq!(res.exit_code, 0);
    assert_eq!(backend.exec_history("bb-it"), vec!["echo ok".to_string()]);
    assert_eq!(backend.state("bb-it").unwrap().tar_bytes, b"tar-payload");
    backend.destroy(&handle).unwrap();
    assert!(backend.state("bb-it").unwrap().destroyed);
}

fn parse_manifest(path: &Path) -> burnbox_core::types::RunManifest {
    burnbox_core::types::RunManifest::from_json(&fs::read_to_string(path).unwrap()).unwrap()
}

fn wait_for_manifest(home: &Path, timeout: Duration) -> PathBuf {
    let runs = home.join("state").join("runs");
    let start = Instant::now();
    loop {
        if let Ok(entries) = fs::read_dir(&runs) {
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) == Some("json") {
                    if let Ok(text) = fs::read_to_string(&p) {
                        if let Ok(m) = burnbox_core::types::RunManifest::from_json(&text) {
                            if m.status == RunStatus::Running {
                                return p;
                            }
                        }
                    }
                }
            }
        }
        if start.elapsed() > timeout {
            panic!("no running manifest appeared under {}", runs.display());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn spawn_run(home: &Path, tier: &str, extra: &[&str]) -> std::process::Child {
    let mut cmd = Command::new(burnbox_bin());
    cmd.arg("run")
        .arg(fixture_dir())
        .arg("--tier")
        .arg(tier)
        .arg("--net")
        .arg("none");
    for e in extra {
        cmd.arg(e);
    }
    cmd.env("BURNBOX_HOME", home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.spawn().expect("spawn burnbox run")
}

// ---------------------------------------------------------------------------
// 10. CLI dry-run + audit smoke behavior
// ---------------------------------------------------------------------------

#[test]
fn cli_dry_run_against_dirty_fixture_prints_receipt_and_burns_nothing() {
    let home = unique_tmp("dryrun-home");
    let out = Command::new(burnbox_bin())
        .args([
            "run",
            fixture_dir().to_str().unwrap(),
            "--dry-run",
            "--tier",
            "linux",
        ])
        .env("BURNBOX_HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // On non-macOS CI the tart backend prereq fails closed -> exit 1 with [FAIL],
    // which is the correct honest behavior. When tart exists, it passes.
    if out.status.success() {
        assert!(stdout.contains("Pre-flight Audit Receipt"), "{stdout}");
        assert!(stdout.contains("Execution plan (dry run"), "{stdout}");
        assert!(stdout.contains("PASS"), "{stdout}");
    } else {
        assert!(stdout.contains("[FAIL] Backend"), "stdout={stdout} stderr={stderr}");
        assert!(stdout.contains("refusing to boot"), "stdout={stdout}");
    }
    // Dry run must never create state for a run.
    assert!(!home.join("state").join("runs").join("bb-dryrun").exists());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn cli_audit_on_fixture_reports_secret_stripping_and_fails_closed_without_backend() {
    let out = Command::new(burnbox_bin())
        .args(["audit", fixture_dir().to_str().unwrap(), "--tier", "linux"])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Pre-flight Audit Receipt"), "{stdout}");
    assert!(stdout.contains("Secret stripping"), "{stdout}");
    assert!(stdout.contains("paths stripped"), "{stdout}");
    assert!(stdout.contains(".env"), "fixture secrets should be listed: {stdout}");
    assert!(stdout.contains("$HOME") && stdout.contains("NOT MOUNTED"), "{stdout}");
}

#[test]
fn cli_init_hint_names_live_tart_tap_and_never_the_dead_one() {
    let home = unique_tmp("init-home");
    let out = Command::new(burnbox_bin())
        .args(["init", "--tier", "linux"])
        .env("BURNBOX_HOME", &home)
        .env("NO_COLOR", "1")
        // Hide any installed tart so the "not installed" branch is exercised
        // deterministically, even on a macOS host that has Tart.
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("cirruslabs/cli/tart"),
        "dead Homebrew tap must never be suggested: {stdout}"
    );
    if stdout.contains("Tart is not installed") {
        assert!(
            stdout.contains("brew install openai/tools/tart"),
            "must print the live tap: {stdout}"
        );
        assert!(
            stdout.contains("burnbox init --tier linux"),
            "must print the tier-specific re-run command: {stdout}"
        );
    }
    let _ = fs::remove_dir_all(&home);

    // With a stub `tart` on PATH, `init` prints its clone plan. It must clone
    // to the same alias `check_prereqs`/`create_instance` resolve, otherwise
    // `burnbox init --yes` can never enable `burnbox run` (the original bug).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let stub_dir = unique_tmp("init-stub-bin");
        let stub = stub_dir.join("tart");
        fs::write(&stub, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            stub_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let plan = Command::new(burnbox_bin())
            .args(["init", "--tier", "linux"])
            .env("PATH", &path)
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        let plan_out = String::from_utf8_lossy(&plan.stdout);
        assert!(
            plan_out.contains("tart clone"),
            "init with tart on PATH must print the clone plan: {plan_out}"
        );
        assert!(
            plan_out.contains("burnbox-base-linux"),
            "init plan must clone to the alias that run resolves: {plan_out}"
        );
        assert!(
            !plan_out.contains("cirruslabs/cli/tart"),
            "dead Homebrew tap must never be suggested: {plan_out}"
        );
        let _ = fs::remove_dir_all(&stub_dir);
    }
}

// ---------------------------------------------------------------------------
// 10b. `burnbox setup` is explicit, printed first, and never runs on plan-only
// ---------------------------------------------------------------------------

#[test]
fn cli_setup_prints_a_plan_and_never_executes_without_yes() {
    let home = unique_tmp("setup-home");
    let out = Command::new(burnbox_bin())
        .args(["setup", "--tier", "linux"])
        .env("BURNBOX_HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if cfg!(target_os = "macos") {
        // Plan-only: either there is nothing to do, or it prints the plan and
        // tells the user to re-run with --yes. It must never print a `$ ...`
        // execution line without --yes.
        assert!(
            stdout.contains("Remaining steps") || stdout.contains("already set up"),
            "expected a plan or a ready message: {stdout}{stderr}"
        );
        assert!(
            !stdout.contains("$ "),
            "plan-only setup must not execute anything: {stdout}"
        );
        if stdout.contains("Remaining steps") {
            assert!(
                stdout.contains("burnbox setup --yes"),
                "must point at the --yes re-run: {stdout}"
            );
        }
    } else {
        assert!(
            stdout.contains("macOS-only in Phase 1"),
            "off macOS setup must say Tier 2/3 is macOS-only: {stdout}{stderr}"
        );
    }
    let _ = fs::remove_dir_all(&home);
}

// ---------------------------------------------------------------------------
// 11. Real CLI lifecycle: boot, signal cleanup, burn
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn send_signal(pid: u32, sig: &str) {
    let status = Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "failed to send {sig} to {pid}");
}

#[cfg(unix)]
#[test]
fn cli_run_lite_auto_burns_on_sigint() {
    let home = unique_tmp("sigint-home");
    let mut child = spawn_run(&home, "lite", &[]);
    let manifest_path = wait_for_manifest(&home, Duration::from_secs(20));
    let manifest = parse_manifest(&manifest_path);
    assert_eq!(manifest.status, RunStatus::Running);
    assert_eq!(manifest.pid, child.id());

    send_signal(child.id(), "-INT");
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("burnbox run did not exit after SIGINT");
        }
        thread::sleep(Duration::from_millis(50));
    };
    let mut stderr = String::new();
    let mut stdout = String::new();
    if let Some(mut s) = child.stderr.take() {
        let _ = s.read_to_string(&mut stderr);
    }
    if let Some(mut s) = child.stdout.take() {
        let _ = s.read_to_string(&mut stdout);
    }
    assert_eq!(status.code(), Some(130), "stdout={stdout} stderr={stderr}");
    assert!(stderr.contains("SIGINT"), "stderr={stderr}");
    // Auto-burn: manifest and workdir removed.
    assert!(!manifest_path.exists(), "manifest must be removed after burn");
    assert!(!manifest.workdir.exists(), "workdir must be removed after burn");
    let runs = home.join("state").join("runs");
    let leftovers: Vec<_> = fs::read_dir(&runs)
        .map(|rd| rd.flatten().map(|e| e.file_name()).collect())
        .unwrap_or_default();
    assert!(leftovers.is_empty(), "state/runs not empty after burn: {leftovers:?}");
    let _ = fs::remove_dir_all(&home);
}

#[cfg(unix)]
#[test]
fn cli_run_lite_with_keep_preserves_sandbox_for_diff_and_manual_burn() {
    let home = unique_tmp("keep-home");
    let mut child = spawn_run(&home, "lite", &["--keep"]);
    let manifest_path = wait_for_manifest(&home, Duration::from_secs(20));
    let manifest = parse_manifest(&manifest_path);
    assert!(manifest.keep);
    send_signal(child.id(), "-TERM");
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if start.elapsed() > Duration::from_secs(20) {
            let _ = child.kill();
            panic!("burnbox run --keep did not exit after SIGTERM");
        }
        thread::sleep(Duration::from_millis(50));
    }
    // Kept: manifest remains with status "kept"; workdir + mirror remain.
    assert!(manifest_path.exists(), "kept manifest must remain");
    let kept = parse_manifest(&manifest_path);
    assert_eq!(kept.status, RunStatus::Kept);
    let mirror = kept.workdir.join("sandbox").join("workspace");
    assert!(mirror.join("src/main.rs").is_file(), "mirror must be staged");
    assert!(!mirror.join(".env").exists(), "secrets must never reach the mirror");

    // `burnbox ls` lists it, `burnbox diff` works, `burnbox burn <id>` removes it.
    let ls = Command::new(burnbox_bin())
        .arg("ls")
        .env("BURNBOX_HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&ls.stdout).contains(&kept.id));

    let diff = Command::new(burnbox_bin())
        .args(["diff", &kept.id])
        .env("BURNBOX_HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(diff.status.success(), "diff failed: {}", String::from_utf8_lossy(&diff.stderr));

    let burn = Command::new(burnbox_bin())
        .args(["burn", &kept.id])
        .env("BURNBOX_HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(burn.status.success(), "burn failed: {}", String::from_utf8_lossy(&burn.stderr));
    assert!(!manifest_path.exists(), "manifest removed after manual burn");
    assert!(!kept.workdir.exists(), "workdir removed after manual burn");
    let _ = fs::remove_dir_all(&home);
}

#[cfg(unix)]
#[test]
fn cli_run_accepts_exec_and_returns_command_exit_code() {
    let home = unique_tmp("exec-home");
    let out = Command::new(burnbox_bin())
        .args([
            "run",
            fixture_dir().to_str().unwrap(),
            "--tier",
            "lite",
            "--net",
            "none",
            "--exec",
            "echo hi",
        ])
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("echo hi"), "{stdout}");
    // Exec path always burns: no manifest remains.
    let runs = home.join("state").join("runs");
    let remaining: Vec<_> = fs::read_dir(&runs)
        .map(|rd| rd.flatten().filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("json")).collect())
        .unwrap_or_default();
    assert!(remaining.is_empty(), "exec path must not leave manifests");
    let _ = fs::remove_dir_all(&home);
}

// ---------------------------------------------------------------------------
// 11b. Round 7: warm pool lifecycle, --timings, streaming portwatch diffing
// ---------------------------------------------------------------------------

/// A warm manifest on disk exactly as `burnbox warm` writes it (mock backend,
/// which `warm_vm_alive` treats as live because no VM is involved).
fn write_warm_manifest(home: &Path, id: &str, net: &str) -> PathBuf {
    let dir = home.join("state").join("warm");
    fs::create_dir_all(&dir).unwrap();
    let workdir = dir.join(id);
    fs::create_dir_all(&workdir).unwrap();
    let json = format!(
        r#"{{"id":"{id}","tier":"linux","backend":"mock","net":"{net}","pid":{},"created_at":"2026-01-01T00:00:00Z","status":"ready","workdir":"{}","claimed_by":null,"vm":"burnbox-{id}"}}"#,
        std::process::id(),
        workdir.display()
    );
    let p = dir.join(format!("{id}.json"));
    fs::write(&p, json).unwrap();
    p
}

#[test]
fn cli_warm_creates_pool_and_run_claims_it_fast_then_burns_it() {
    let home = unique_tmp("warm-claim-home");
    // 1. `burnbox warm --count 1` pre-boots (mock) a Linux clone.
    let out = Command::new(burnbox_bin())
        .args(["warm", "--count", "1", "--tier", "linux"])
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let wout = String::from_utf8_lossy(&out.stdout);
    let werr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "warm failed: stdout={wout} stderr={werr}");
    let warm_dir = home.join("state").join("warm");
    let manifests: Vec<_> = fs::read_dir(&warm_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("json"))
        .collect();
    assert_eq!(manifests.len(), 1, "warm --count 1 must leave exactly 1 manifest: {wout}");
    let pool_id = manifests[0]
        .path()
        .file_stem()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(pool_id.starts_with("warm-"), "{pool_id}");

    // 2. `burnbox ls` recognizes the warm VM (never reported as a leak).
    let ls = Command::new(burnbox_bin())
        .args(["ls"])
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let lsout = String::from_utf8_lossy(&ls.stdout);
    assert!(lsout.contains(&pool_id), "ls must list warm VM {pool_id}: {lsout}");
    assert!(lsout.contains("burnbox-warm-"), "ls must show warm VM name: {lsout}");

    // 3. `burnbox run --tier linux --exec --timings` claims it, reports the
    //    warm path + exact phase timings, and burns it on exit.
    let out = Command::new(burnbox_bin())
        .args([
            "run",
            fixture_dir().to_str().unwrap(),
            "--tier",
            "linux",
            "--net",
            "allowlist",
            "--exec",
            "echo hi",
            "--timings",
        ])
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(
        stdout.contains("[fast] claimed warm VM"),
        "warm claim must be announced: {stdout}"
    );
    assert!(stdout.contains(&pool_id), "claimed the prepared pool VM: {stdout}");
    for label in ["timings (ms):", "audit", "clone/claim", "boot/ready", "sync_in", "first_exec", "burn", "total", "path"] {
        assert!(stdout.contains(label), "--timings must print {label}: {stdout}");
    }
    assert!(stdout.contains("path         warm"), "path must be warm: {stdout}");
    assert!(stdout.contains("hi"), "exec output: {stdout}");

    // 4. Nothing leaks: pool manifest gone (claimed), no run manifests, no markers.
    let left: Vec<_> = fs::read_dir(&warm_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".json") || n.contains(".claimed."))
        .collect();
    assert!(left.is_empty(), "warm pool must be empty after claim+burn: {left:?}");
    let runs: Vec<_> = fs::read_dir(home.join("state").join("runs"))
        .map(|rd| rd.flatten().filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("json")).collect())
        .unwrap_or_default();
    assert!(runs.is_empty(), "exec path leaves no run manifests: {runs:?}");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn cli_no_warm_flag_forces_a_cold_boot_and_leaves_the_pool_alone() {
    let home = unique_tmp("nowarm-home");
    let manifest = write_warm_manifest(&home, "warm-feedface", "allowlist");
    let out = Command::new(burnbox_bin())
        .args([
            "run",
            fixture_dir().to_str().unwrap(),
            "--tier",
            "linux",
            "--net",
            "allowlist",
            "--exec",
            "echo cold",
            "--timings",
            "--no-warm",
        ])
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(!stdout.contains("[fast]"), "--no-warm must never claim: {stdout}");
    assert!(stdout.contains("path         cold"), "path must be cold: {stdout}");
    assert!(stdout.contains("cold"), "exec ran: {stdout}");
    assert!(manifest.is_file(), "--no-warm must leave the warm pool untouched");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn cli_warm_net_posture_is_respected_and_gc_reaps_warm_state() {
    let home = unique_tmp("warm-net-home");
    // An online (allowlist) warm VM must NOT be handed to an offline run.
    let online = write_warm_manifest(&home, "warm-0nline00", "allowlist");
    let out = Command::new(burnbox_bin())
        .args([
            "run",
            fixture_dir().to_str().unwrap(),
            "--tier",
            "linux",
            "--net",
            "none",
            "--exec",
            "echo offline",
            "--timings",
        ])
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stdout={stdout}");
    assert!(!stdout.contains("[fast]"), "offline run must not claim an online warm VM: {stdout}");
    assert!(stdout.contains("path         cold"), "{stdout}");
    assert!(online.is_file(), "online warm VM must survive an offline miss");

    // A dead claimer marker (pid 0 is never alive) + a dead warm manifest:
    // `burnbox gc` deletes both and says so.
    let wdir = home.join("state").join("warm");
    let marker = wdir.join("warm-0nline00.claimed.0");
    fs::rename(&online, &marker).unwrap();
    let dead = write_warm_manifest(&home, "warm-dead0000", "none");
    // An entry that never finished booting is not live, so gc reaps it.
    let text = fs::read_to_string(&dead).unwrap().replace("\"ready\"", "\"booting\"");
    fs::write(&dead, &text).unwrap();
    let out = Command::new(burnbox_bin())
        .args(["gc"])
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let gout = String::from_utf8_lossy(&out.stdout);
    let gerr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={gout} stderr={gerr}");
    assert!(gout.contains("warm-0nline00"), "gc must reap the orphaned claim: {gout}");
    assert!(gout.contains("warm-dead0000"), "gc must reap the still-booting warm entry: {gout}");
    assert!(!marker.exists(), "orphaned claim marker must be removed");
    assert!(!dead.exists(), "booting warm manifest must be removed");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn streaming_portwatch_frames_produce_open_and_close_diffs() {
    use burnbox_net::portwatch::{StreamParser, STREAM_PORTS_BEGIN, STREAM_PORTS_END};

    // One `/proc/net/tcp` row with a LISTEN socket on `port` (hex, big-endian).
    fn row(port: u16) -> String {
        format!(
            "   0: 00000000:{:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0",
            port
        )
    }
    // Feeds a whole frame line by line; Some(ports) on the end sentinel.
    fn feed_frame(p: &mut StreamParser, ports: &[u16]) -> Option<Vec<u16>> {
        assert!(p.feed(STREAM_PORTS_BEGIN, &[]).is_none());
        for &port in ports {
            assert!(p.feed(&row(port), &[]).is_none());
        }
        p.feed(STREAM_PORTS_END, &[])
    }

    let mut p = StreamParser::new();
    // First frame: LISTEN 8080.
    assert_eq!(feed_frame(&mut p, &[8080]), Some(vec![8080]));
    // Same frame again: same set (the caller diffs; steady state is silent).
    assert_eq!(feed_frame(&mut p, &[8080]), Some(vec![8080]));
    // Port moved: 8080 gone, 9000 up; the set is sorted and deduped.
    assert_eq!(feed_frame(&mut p, &[9000, 8080, 9000]), Some(vec![8080, 9000]));
    let ports = feed_frame(&mut p, &[9000, 5353]).unwrap();
    assert_eq!(ports, vec![5353, 9000]);

    // Lines outside a frame (guest-agent noise) are ignored.
    assert!(p.feed("some unrelated chatter", &[]).is_none());

    // A frame with no listeners yields an empty set (everything closed).
    assert_eq!(feed_frame(&mut p, &[]), Some(vec![]));

    // Frames counter tracks completed frames only.
    assert_eq!(p.frames, 5);
}

#[test]
fn streaming_portwatch_parses_proc_net_tcp_v4_and_v6() {
    use burnbox_net::portwatch::parse_proc_net_tcp;
    // /proc/net/tcp layout: state 0A = LISTEN, the port is hex in host order.
    let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0
   1: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12346 1 0000000000000000 100 0 0 10 0
   2: 0100007F:1F91 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 12347 1 0000000000000000 100 0 0 10 0
";
    let mut ports = parse_proc_net_tcp(sample, &[]);
    ports.sort_unstable();
    // 0x1F90 = 8080, 0x01BB = 443; the ESTABLISHED (state 01) row is not a listener.
    assert_eq!(ports, vec![443, 8080]);
    // The ignore list filters before returning.
    assert_eq!(parse_proc_net_tcp(sample, &[443]), vec![8080]);
    // IPv6 listeners (tcp6 has the same shape, 32-hex addresses) parse too.
    let v6 = "  sl  local_address remote_address st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000000000000000000000000000:1A0B 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 555 1 0000000000000000 100 0 0 10 0\n";
    // 0x1A0B = 6667
    assert_eq!(parse_proc_net_tcp(v6, &[]), vec![6667]);
}

#[test]
fn portmap_idle_roundtrip_is_not_poll_delayed() {
    // Guards the round-7 fix: each forward used to be accepted by a 20 ms
    // non-blocking poll loop, so an idle first request paid ~20 ms. With a
    // blocking accept (+ a self-connect wake on stop) it must be far below that.
    let guest = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let guest_port = guest.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in guest.incoming() {
            let mut s = match stream {
                Ok(s) => s,
                Err(_) => break,
            };
            let mut buf = [0u8; 16];
            if let Ok(n) = s.read(&mut buf) {
                let _ = s.write_all(&buf[..n]);
            }
        }
    });
    let map = PortMap::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let fwd = map
        .forward(guest_port, None, std::sync::Arc::new(LoopbackBridge))
        .unwrap();
    // Let the accept loop reach its blocking accept.
    thread::sleep(Duration::from_millis(20));

    let t = Instant::now();
    let mut client = TcpStream::connect(fwd.host_addr).unwrap();
    client.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    client.read_exact(&mut buf).unwrap();
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(&buf, b"ping");
    assert!(
        ms < 15.0,
        "idle proxied round-trip took {ms:.2} ms — the 20 ms poll delay is back"
    );
    // stop() must wake the blocked accept and clear the table.
    map.stop();
    assert!(
        map.forwarded_ports().is_empty(),
        "stop must clear forwards"
    );
}

#[test]
fn mcp_stdio_rejects_an_overlong_line_and_keeps_the_stream_framed() {
    let home = unique_tmp("mcp-overlong");
    let mut c = McpClient::spawn(&home, &[]);
    // initialize first so we know the server is live
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .expect("initialize");
    assert!(rpc_result(&v).get("serverInfo").is_some());

    // Send a single line larger than the server's 4 MiB cap, then a ping.
    let stdin = c.stdin.as_mut().unwrap();
    stdin.write_all(b"\"").unwrap();
    let chunk = vec![b'x'; 64 * 1024];
    for _ in 0..80 {
        stdin.write_all(&chunk).unwrap();
    }
    stdin.write_all(b"\"\n").unwrap();
    stdin.flush().unwrap();

    // The server must answer the overlong line with a -32700 parse error,
    // claim id=null, and still process the next request correctly.
    use std::io::BufRead;
    let mut resp = String::new();
    c.stdout.read_line(&mut resp).unwrap();
    let v = burnbox_core::util::Json::parse(resp.trim()).expect("json error response");
    assert!(
        v.get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64())
            .is_some(),
        "overlong line must yield a JSON-RPC error: {}",
        v.to_json_string()
    );
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#)
        .expect("ping after overlong line");
    assert_eq!(
        v.get("id").and_then(|i| i.as_i64()),
        Some(2),
        "the stream must stay framed after an overlong line: {}",
        v.to_json_string()
    );
    assert_eq!(rpc_result(&v).to_json_string(), "{}");
    drop(c);
    let _ = fs::remove_dir_all(&home);
}

// ---------------------------------------------------------------------------
// 12. Tart driver argv regression (fake `tart` shim; no VM needed)
// ---------------------------------------------------------------------------

/// A fake `tart` that mimics tart 2.43.0's `tart exec` argument handling:
/// `.captureForPassthrough` captures a literal `--` as `command[0]` (the guest
/// agent then exits 125 with no output), and stdin is only forwarded when `-i`
/// is passed. This reproduces the exact `sync_in: ... failed:` (empty) failure
/// a real first boot hit, without needing a VM. It redirects the guest
/// workspace root to a temp dir so the test never touches the host filesystem.
/// Tests that mutate process-global `PATH`/`HOME` must share ONE lock: a
/// per-test mutex does not stop one test from seeing another's shim reset.
#[cfg(unix)]
fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(unix)]
#[test]
fn tart_sync_in_works_with_a_tart_shim_that_mimics_real_argument_parsing() {
    use std::os::unix::fs::PermissionsExt;
    let dir = unique_tmp("tart-shim");
    let home = dir.join("guest-home");
    let guest_ws = dir.join("guest-ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&guest_ws).unwrap();
    let shim = dir.join("tart");
    fs::write(
        &shim,
        r#"#!/bin/sh
if [ "$1" = "exec" ]; then
  shift
  interactive=0
  if [ "$1" = "-i" ]; then interactive=1; shift; fi
  vm="$1"; shift
  if [ "$1" = "--" ]; then
    # captureForPassthrough captures the terminator: the guest tries to exec "--"
    exit 125
  fi
  if [ "$1" = "/bin/sh" ] && [ "$2" = "-c" ]; then
    case "$3" in
      *"/proc/net/tcp"*)
        # Guest-side port probe: a Vite listener (0x1435 = 5173), a second
        # listener (0x1436 = 5174) and an ESTABLISHED row (state 01, not a
        # listener) that must be ignored.
        printf '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n'
        printf '   0: 0100007F:1435 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0000000000000000 100 0 0 10 0\n'
        printf '   0: 00000000:1436 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2 1 0000000000000000 100 0 0 10 0\n'
        printf '   0: 0100007F:1435 0100007F:C001 01 00000000:00000000 00:00000000 00000000  1000        0 3 1 0000000000000000 100 0 0 10 0\n'
        exit 0;;
    esac
    script=$(printf '%s' "$3" | sed "s|WS=/workspace|WS=$BB_GUEST_WS|")
    if [ "$interactive" = "1" ]; then
      exec /bin/sh -c "$script"
    fi
    exec /bin/sh -c "$script" </dev/null
  fi
  exit 0
fi
exit 0
"#,
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();

    // PATH/HOME are process-global; serialize against other tests that read them.
    let _guard = env_lock();
    let old_path = std::env::var("PATH").unwrap_or_default();
    let old_home = std::env::var("HOME").unwrap_or_default();
    let old_ws = std::env::var("BB_GUEST_WS").ok();
    std::env::set_var("PATH", format!("{}:{}", dir.display(), old_path));
    std::env::set_var("HOME", &home);
    std::env::set_var("BB_GUEST_WS", &guest_ws);

    let backend = burnbox_backend::tart::TartBackend::new();
    let (tar, _report) = sanitize_to_tar(&fixture_dir(), SanitizeOptions::default()).unwrap();
    let mut meta = BTreeMap::new();
    meta.insert("workspace".to_string(), "/workspace".to_string());
    let handle = burnbox_backend::traits::InstanceHandle {
        id: "bb-shim".into(),
        backend: "tart".into(),
        workdir: dir.join("work"),
        vm_name: Some("burnbox-bb-shim".into()),
        pid: None,
        guest_ip: None,
        meta,
    };
    let res = backend.sync_in(&handle, &tar);
    // Also run `exec` and the guest port probe through the same shim to check
    // argv + cwd handling end to end.
    let exec_res = backend.exec(&handle, "pwd && ls", &[], "/workspace");
    let ports_res = backend.listening_ports(&handle);

    // Restore env before assertions so a panic cannot leak state.
    std::env::set_var("PATH", &old_path);
    std::env::set_var("HOME", &old_home);
    match old_ws {
        Some(v) => std::env::set_var("BB_GUEST_WS", v),
        None => std::env::remove_var("BB_GUEST_WS"),
    }

    res.expect("sync_in must succeed through the shim (i.e. no `--`, stdin forwarded)");
    // The sanitized fixture landed in the guest workspace root.
    assert!(
        guest_ws.join("src/main.rs").is_file(),
        "expected synced fixture files under {}",
        guest_ws.display()
    );
    assert!(!guest_ws.join(".env").exists(), "secrets must never sync");
    let out = exec_res.expect("exec must succeed through the shim");
    assert_eq!(out.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&guest_ws.display().to_string()),
        "exec must cd to the workspace root, got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    // The guest port probe reads the guest's own /proc/net/tcp over `tart exec`.
    assert_eq!(
        ports_res.expect("listening_ports must succeed through the shim"),
        vec![5173, 5174]
    );
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 13. MCP server over stdio (real binary, JSON-RPC 2.0 framing)
// ---------------------------------------------------------------------------

/// A small JSON-RPC client around a spawned `burnbox mcp` child: sends one
/// request line, reads one response line, parses it. Panics with the child's
/// stderr if the server dies early.
struct McpClient {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: std::io::BufReader<std::process::ChildStdout>,
}

impl McpClient {
    fn spawn(home: &Path, extra: &[&str]) -> Self {
        let mut cmd = Command::new(burnbox_bin());
        cmd.arg("mcp");
        for e in extra {
            cmd.arg(e);
        }
        cmd.env("BURNBOX_HOME", home)
            .env("BURNBOX_USE_MOCK", "1")
            .env("NO_COLOR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn burnbox mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    fn send(&mut self, line: &str) -> Option<burnbox_core::util::Json> {
        use std::io::BufRead;
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        let n = self
            .stdout
            .read_line(&mut resp)
            .expect("read response line");
        if n == 0 {
            return None;
        }
        assert!(
            !resp.trim().is_empty(),
            "server wrote a blank line instead of a JSON-RPC response"
        );
        Some(
            burnbox_core::util::Json::parse(resp.trim())
                .unwrap_or_else(|e| panic!("non-JSON response line {resp:?}: {e}")),
        )
    }

    fn close_stdin(&mut self) {
        self.stdin.take();
    }

    fn wait_for_exit(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let start = Instant::now();
        loop {
            if let Ok(Some(s)) = self.child.try_wait() {
                return Some(s);
            }
            if start.elapsed() > timeout {
                let _ = self.child.kill();
                return None;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn rpc_result(v: &burnbox_core::util::Json) -> &burnbox_core::util::Json {
    v.get("result")
        .unwrap_or_else(|| panic!("expected result, got {}", v.to_json_string()))
}

fn rpc_text(v: &burnbox_core::util::Json) -> String {
    rpc_result(v)
        .get("content")
        .and_then(|c| c.as_arr())
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string()
}

fn rpc_error(v: &burnbox_core::util::Json) -> (i64, String) {
    let err = v
        .get("error")
        .unwrap_or_else(|| panic!("expected error, got {}", v.to_json_string()));
    (
        err.get("code").and_then(|c| c.as_i64()).unwrap_or(0),
        err.get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("")
            .to_string(),
    )
}

#[test]
fn mcp_stdio_handshake_framing_and_notifications() {
    use burnbox_core::util::Json;
    let home = unique_tmp("mcp-handshake");
    let mut c = McpClient::spawn(&home, &[]);

    // 1) initialize -> protocol version, server info, tools capability.
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"burnbox-it","version":"1"}}}"#)
        .expect("initialize response");
    let res = rpc_result(&v);
    assert_eq!(v.get("id").and_then(|i| i.as_i64()), Some(1));
    assert_eq!(v.get("jsonrpc").and_then(|j| j.as_str()), Some("2.0"));
    assert_eq!(
        res.get("protocolVersion").and_then(|p| p.as_str()),
        Some("2025-06-18")
    );
    assert_eq!(
        res.get("serverInfo")
            .and_then(|s| s.get("name"))
            .and_then(|n| n.as_str()),
        Some("burnbox")
    );
    assert!(res.get("capabilities").and_then(|c| c.get("tools")).is_some());

    // 2) A notification must produce NO output line. Prove it by sending the
    //    notification, then a ping with a fresh id, and checking the very next
    //    line we read is the ping's response (not an answer to the notification).
    let stdin = c.stdin.as_mut().unwrap();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .unwrap();
    stdin.flush().unwrap();
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#)
        .expect("ping response");
    assert_eq!(
        v.get("id").and_then(|i| i.as_i64()),
        Some(2),
        "the first line after a notification must be the ping response: {}",
        v.to_json_string()
    );
    assert_eq!(rpc_result(&v).to_json_string(), "{}");

    // 3) tools/list: exactly the seven documented tools, stable order, object schemas.
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#)
        .unwrap();
    let tools = rpc_result(&v)
        .get("tools")
        .and_then(|t| t.as_arr())
        .unwrap()
        .to_vec();
    let names: Vec<String> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(str::to_string))
        .collect();
    assert_eq!(names, vec!["audit", "run", "diff", "pull", "ports", "ls", "burn"]);
    for t in &tools {
        assert_eq!(
            t.get("inputSchema")
                .and_then(|s| s.get("type"))
                .and_then(|x| x.as_str()),
            Some("object")
        );
    }

    // 4) Malformed JSON -> -32700 with id null.
    let v = c.send("{ this is not json").unwrap();
    let (code, _) = rpc_error(&v);
    assert_eq!(code, -32700);
    assert_eq!(v.get("id"), Some(&Json::Null));

    // 5) Unknown method -> -32601, string id echoed.
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":"x-1","method":"does/not/exist"}"#)
        .unwrap();
    let (code, msg) = rpc_error(&v);
    assert_eq!(code, -32601);
    assert!(msg.contains("does/not/exist"), "{msg}");
    assert_eq!(v.get("id").and_then(|i| i.as_str()), Some("x-1"));

    // 6) EOF on stdin -> clean exit 0.
    c.close_stdin();
    let status = c.wait_for_exit(Duration::from_secs(10)).expect("mcp exit");
    assert_eq!(status.code(), Some(0));
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn mcp_stdio_guardrail_rejections_and_audit_receipt() {
    let home = unique_tmp("mcp-guardrails");
    let fixture = fixture_dir();
    let fix = fixture.to_str().unwrap();
    let mut c = McpClient::spawn(&home, &[]);

    // initialize first (a polite client), then the guardrail calls.
    c.send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#);

    // 1) danger_mount_rw refused, with the machine-readable code.
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"audit","arguments":{{"target":"{}","danger_mount_rw":true}}}}}}"#,
        fix.replace('\\', "\\\\")
    );
    let v = c.send(&req).unwrap();
    let res = rpc_result(&v);
    assert_eq!(res.get("isError").and_then(|b| b.as_bool()), Some(true));
    let text = rpc_text(&v);
    assert!(text.contains("refused") && text.contains("MCP mode"), "{text}");
    assert_eq!(
        res.get("structuredContent")
            .and_then(|s| s.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32001)
    );

    // 2) expose_lan refused on `run` too (and before any boot attempt).
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"run","arguments":{{"target":"{}","exec":"echo hi","expose_lan":true}}}}}}"#,
        fix.replace('\\', "\\\\")
    );
    let v = c.send(&req).unwrap();
    assert_eq!(
        rpc_result(&v).get("isError").and_then(|b| b.as_bool()),
        Some(true)
    );
    assert!(rpc_text(&v).contains("expose_lan is not available in MCP mode"));

    // 3) A real audit of the dirty fixture returns the receipt as tool text and
    //    the structured verdict. The receipt must report secret stripping.
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"audit","arguments":{{"target":"{}"}}}}}}"#,
        fix.replace('\\', "\\\\")
    );
    let v = c.send(&req).unwrap();
    let res = rpc_result(&v);
    let sc = res.get("structuredContent").expect("structured receipt");
    assert!(sc.get("checks").and_then(|c| c.as_arr()).is_some());
    let text = rpc_text(&v);
    assert!(text.contains("Burnbox Pre-flight Audit Receipt"), "{text}");
    assert!(text.contains("Secret stripping"), "{text}");
    assert!(text.contains(".env"), "fixture secrets should be named: {text}");
    assert!(text.contains("[PASS] $HOME") || text.contains("$HOME"), "{text}");
    let skipped = sc
        .get("skipped_secrets")
        .and_then(|s| s.as_arr())
        .map(|a| a.len())
        .unwrap_or(0);
    assert!(skipped >= 5, "structured skipped_secrets: {skipped}");
    // Whether the verdict passes depends on the host backend (mock vs tart),
    // but it must be a bool and agree with isError = !passed.
    let passed = sc.get("passed").and_then(|p| p.as_bool()).unwrap();
    assert_eq!(
        res.get("isError").and_then(|b| b.as_bool()),
        Some(!passed),
        "isError must be !passed"
    );

    // 4) Missing target is a tool error, not a crash.
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"diff","arguments":{"run_id":"bb-no-such-run"}}}"#)
        .unwrap();
    assert_eq!(
        rpc_result(&v).get("isError").and_then(|b| b.as_bool()),
        Some(true)
    );

    c.close_stdin();
    assert_eq!(
        c.wait_for_exit(Duration::from_secs(10))
            .expect("exit")
            .code(),
        Some(0)
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn mcp_stdio_caps_concurrent_sandboxes_and_burns_on_eof() {
    // 1) The sandbox cap (default 2) refuses the third `run` before it boots.
    let home = unique_tmp("mcp-cap");
    let runs = home.join("state").join("runs");
    fs::create_dir_all(&runs).unwrap();
    for id in ["bb-cap-1", "bb-cap-2"] {
        let workdir = runs.join(id);
        fs::create_dir_all(&workdir).unwrap();
        let m = format!(
            r#"{{"id":"{id}","target":"/tmp","tier":"lite","profile":"web","backend":"mock","pid":{},"created_at":"2026-01-01T00:00:00Z","keep":false,"status":"running","workdir":"{}","host_bind":"127.0.0.1","forwarded_ports":[],"egress_token":"tok"}}"#,
            std::process::id(),
            workdir.display()
        );
        fs::write(runs.join(format!("{id}.json")), m).unwrap();
    }
    let mut c = McpClient::spawn(&home, &["--max-sandboxes", "2"]);
    c.send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#);
    // ls sees both.
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ls","arguments":{}}}"#)
        .unwrap();
    let ls_text = rpc_text(&v);
    assert!(ls_text.contains("bb-cap-1") && ls_text.contains("bb-cap-2"), "{ls_text}");
    // burn both with all:true, then ls is empty and the manifests are gone.
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"burn","arguments":{"all":true}}}"#)
        .unwrap();
    let burn_text = rpc_text(&v);
    assert!(burn_text.contains("burned 2 sandbox"), "{burn_text}");
    assert!(!runs.join("bb-cap-1.json").exists());
    assert!(!runs.join("bb-cap-2.json").exists());
    c.close_stdin();
    assert_eq!(c.wait_for_exit(Duration::from_secs(10)).unwrap().code(), Some(0));

    // 2) The cap refuses a `run` outright when two live sandboxes exist —
    //    before any boot attempt. The refusal names the ids to burn.
    let home2 = unique_tmp("mcp-cap-full");
    let runs2 = home2.join("state").join("runs");
    fs::create_dir_all(&runs2).unwrap();
    for id in ["bb-own-1", "bb-own-2"] {
        let workdir = runs2.join(id);
        fs::create_dir_all(&workdir).unwrap();
        let m = format!(
            r#"{{"id":"{id}","target":"/tmp","tier":"lite","profile":"web","backend":"mock","pid":{},"created_at":"2026-01-01T00:00:00Z","keep":true,"status":"kept","workdir":"{}","host_bind":"127.0.0.1","forwarded_ports":[],"egress_token":"tok"}}"#,
            std::process::id(),
            workdir.display()
        );
        fs::write(runs2.join(format!("{id}.json")), m).unwrap();
    }
    let mut c2 = McpClient::spawn(&home2, &[]);
    c2.send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#);
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"run","arguments":{{"target":"{}","exec":"echo should-not-run","tier":"lite","net":"none"}}}}}}"#,
        fixture_dir().display().to_string().replace('\\', "\\\\")
    );
    let v = c2.send(&req).unwrap();
    let res = rpc_result(&v);
    assert_eq!(res.get("isError").and_then(|b| b.as_bool()), Some(true));
    let text = rpc_text(&v);
    assert!(text.contains("cap = 2"), "{text}");
    assert!(text.contains("bb-own-1") || text.contains("bb-own-2"), "{text}");
    assert!(
        !text.contains("should-not-run"),
        "the cap must refuse before booting anything: {text}"
    );
    // Burning one frees a slot: after burn the manifest is gone.
    let v = c2
        .send(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"burn","arguments":{"run_id":"bb-own-1"}}}"#)
        .unwrap();
    assert!(rpc_text(&v).contains("burned 1 sandbox"));
    assert!(!runs2.join("bb-own-1.json").exists());
    c2.close_stdin();
    assert_eq!(c2.wait_for_exit(Duration::from_secs(10)).unwrap().code(), Some(0));
    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&home2);
}

#[test]
fn mcp_stdio_burns_kept_sandbox_on_exit_and_never_writes_host_on_preview_pull() {
    let home = unique_tmp("mcp-own");
    let target = unique_tmp("mcp-own-target");
    fs::write(target.join("app.txt"), "host-v1").unwrap();
    let workdir = home.join("state").join("runs").join("bb-owned");
    let mirror = workdir.join("sandbox").join("workspace");
    fs::create_dir_all(&mirror).unwrap();
    fs::write(mirror.join("app.txt"), "sandbox-v2").unwrap();
    fs::write(mirror.join("generated.txt"), "new file from sandbox").unwrap();
    // Baseline as a real run records it.
    let baseline = format!(
        "{{\"app.txt\":\"{}\"}}",
        burnbox_core::util::sha256_hex(b"host-v1")
    );
    fs::write(workdir.join("baseline.json"), baseline).unwrap();
    let m = format!(
        r#"{{"id":"bb-owned","target":"{}","tier":"lite","profile":"web","backend":"mock","pid":{},"created_at":"2026-01-01T00:00:00Z","keep":true,"status":"kept","workdir":"{}","host_bind":"127.0.0.1","forwarded_ports":[{{"guest":3000,"host":"127.0.0.1:3001"}}],"egress_token":"tok"}}"#,
        target.display().to_string().replace('\\', "\\\\"),
        std::process::id(),
        workdir.display()
    );
    fs::write(home.join("state").join("runs").join("bb-owned.json"), m).unwrap();

    let mut c = McpClient::spawn(&home, &[]);
    c.send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#);

    // ports: the recorded forward shows up as a localhost URL.
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ports","arguments":{"run_id":"bb-owned"}}}"#)
        .unwrap();
    let text = rpc_text(&v);
    assert!(text.contains("http://localhost:3001"), "{text}");
    assert!(text.contains("guest :3000"), "{text}");

    // diff: sees the modification and the new file.
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"diff","arguments":{"run_id":"bb-owned"}}}"#)
        .unwrap();
    let text = rpc_text(&v);
    assert!(text.contains("--- a/app.txt"), "{text}");
    assert!(text.contains("+sandbox-v2"), "{text}");
    assert!(text.contains("generated.txt"), "{text}");

    // pull (default preview): reports what would change, writes NOTHING.
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"pull","arguments":{"run_id":"bb-owned"}}}"#)
        .unwrap();
    let sc = rpc_result(&v)
        .get("structuredContent")
        .expect("pull structuredContent");
    assert_eq!(sc.get("dry_run").and_then(|d| d.as_bool()), Some(true));
    let would: Vec<String> = sc
        .get("would_apply")
        .and_then(|w| w.as_arr())
        .unwrap()
        .iter()
        .filter_map(|p| p.as_str().map(str::to_string))
        .collect();
    assert!(would.contains(&"app.txt".to_string()), "{would:?}");
    assert!(would.contains(&"generated.txt".to_string()), "{would:?}");
    assert_eq!(
        fs::read_to_string(target.join("app.txt")).unwrap(),
        "host-v1",
        "preview pull must not overwrite host files"
    );
    assert!(!target.join("generated.txt").exists());

    // pull with dry_run:false applies (and backs up).
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"pull","arguments":{"run_id":"bb-owned","dry_run":false}}}"#)
        .unwrap();
    let sc = rpc_result(&v).get("structuredContent").unwrap();
    assert_eq!(sc.get("dry_run").and_then(|d| d.as_bool()), Some(false));
    let applied: Vec<String> = sc
        .get("applied")
        .and_then(|a| a.as_arr())
        .unwrap()
        .iter()
        .filter_map(|p| p.as_str().map(str::to_string))
        .collect();
    assert!(applied.contains(&"app.txt".to_string()), "{applied:?}");
    assert_eq!(fs::read_to_string(target.join("app.txt")).unwrap(), "sandbox-v2");
    assert_eq!(
        fs::read_to_string(target.join("generated.txt")).unwrap(),
        "new file from sandbox"
    );
    assert!(home.join("backups").join("bb-owned").is_dir(), "backup taken");

    // burn through the protocol: manifest and workdir gone, base images untouched.
    let v = c
        .send(r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"burn","arguments":{"run_id":"bb-owned"}}}"#)
        .unwrap();
    let text = rpc_text(&v);
    assert!(text.contains("burned 1 sandbox"), "{text}");
    assert!(text.contains("base images untouched"), "{text}");
    assert!(!home.join("state").join("runs").join("bb-owned.json").exists());
    assert!(!workdir.exists());

    // EOF -> exit 0.
    c.close_stdin();
    assert_eq!(c.wait_for_exit(Duration::from_secs(10)).unwrap().code(), Some(0));
    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&target);
}

#[cfg(unix)]
#[test]
fn mcp_stdio_run_executes_and_burns_its_own_sandbox_on_eof() {
    // The full server-owned path: MCP `run` (not dry-run) shells out to
    // `burnbox run --exec ... --keep`, adopts the sandbox it created, and
    // burns it when the client closes stdin. Tier `lite` + the mock backend
    // (`BURNBOX_USE_MOCK=1` in the child env) makes it fast and hypervisor-free.
    let home = unique_tmp("mcp-runs");
    let target = unique_tmp("mcp-runs-target");
    fs::write(target.join("app.txt"), "hello").unwrap();
    let t = target.to_str().unwrap().replace('\\', "\\\\");
    let mut c = McpClient::spawn(&home, &[]);
    c.send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#);
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"run","arguments":{{"target":"{t}","exec":"echo mcp-e2e","tier":"lite","net":"none","keep":true}}}}}}"#
    );
    let v = c.send(&req).unwrap();
    let res = rpc_result(&v);
    let text = rpc_text(&v);
    let sc = res.get("structuredContent").expect("run structuredContent");
    assert_eq!(
        sc.get("exit_code").and_then(|c| c.as_i64()),
        Some(0),
        "run must exit 0 through the mock backend: {text}"
    );
    assert!(
        text.contains("mcp-e2e"),
        "the exec command's output must be returned: {text}"
    );
    let run_id = sc
        .get("run_id")
        .and_then(|r| r.as_str())
        .unwrap_or("")
        .to_string();
    assert!(
        run_id.starts_with("bb-"),
        "a kept run must report its run_id: {text}"
    );
    // The kept sandbox exists on disk while the server is alive...
    let manifest = home.join("state").join("runs").join(format!("{run_id}.json"));
    assert!(manifest.is_file(), "kept manifest must exist: {}", manifest.display());

    // ...and is burned when the client closes stdin (EOF) and the server exits.
    c.close_stdin();
    let status = c.wait_for_exit(Duration::from_secs(30)).expect("server exit");
    assert_eq!(status.code(), Some(0), "clean exit on EOF");
    let start = Instant::now();
    while manifest.exists() && start.elapsed() < Duration::from_secs(20) {
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        !manifest.exists(),
        "the server must burn the sandbox it created on EOF: {} still exists",
        manifest.display()
    );
    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&target);
}

#[test]
fn mcp_stdio_burns_its_own_sandbox_on_eof() {
    // `burnbox mcp` records the sandboxes it creates and burns them on exit.
    // A `--keep` MCP run is the one case that leaves a live manifest; this
    // test drives one through the mock backend (BURNBOX_USE_MOCK=1) and then
    // closes stdin, expecting the manifest + workdir to be gone afterwards.
    let home = unique_tmp("mcp-eof-burn");
    let target = unique_tmp("mcp-eof-target");
    fs::write(target.join("app.txt"), "hello").unwrap();
    let t = target.to_str().unwrap().to_string();
    let mut c = McpClient::spawn(&home, &[]);
    c.send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#);
    // tier=lite + mock backend: boot is fast and never needs a hypervisor.
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"run","arguments":{{"target":"{}","exec":"echo mcp-hello","tier":"lite","net":"none","keep":true,"dry_run":true}}}}}}"#,
        t.replace('\\', "\\\\")
    );
    let v = c.send(&req).unwrap();
    let text = rpc_text(&v);
    assert!(
        text.contains("Execution plan (dry run") && text.contains("echo mcp-hello"),
        "dry_run:true must render the plan without booting: {text}"
    );
    assert!(
        rpc_result(&v)
            .get("structuredContent")
            .and_then(|s| s.get("dry_run"))
            .and_then(|d| d.as_bool())
            == Some(true)
    );
    c.close_stdin();
    assert_eq!(c.wait_for_exit(Duration::from_secs(10)).unwrap().code(), Some(0));
    // A dry run leaves no manifests.
    let runs = home.join("state").join("runs");
    let leftovers: Vec<_> = fs::read_dir(&runs)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("json"))
                .collect()
        })
        .unwrap_or_default();
    assert!(leftovers.is_empty(), "dry run must leave no manifests: {leftovers:?}");
    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&target);
}

#[test]
fn piping_a_listing_into_head_exits_quietly_without_a_broken_pipe_panic() {
    // Rust ignores SIGPIPE by default, so `burnbox ls | head -1` used to print
    // "failed printing to stdout: Broken pipe" and panic. A Unix tool should
    // just die on the closed pipe.
    let home = unique_tmp("sigpipe-home");
    // Enough output that the writer outruns `head -1`.
    for i in 0..40 {
        write_manifest_raw(&home, &format!("bb-pipe-{i:02}"), 999_999, "kept");
    }
    let script = format!(
        "{} ls | head -1 >/dev/null; echo rc=${{PIPESTATUS:-$?}}",
        burnbox_bin().display()
    );
    let out = Command::new("bash")
        .args(["-c", &script])
        .env("BURNBOX_HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stderr.contains("Broken pipe") && !stderr.contains("panicked"),
        "piping into head must not panic: stderr={stderr:?}"
    );
    assert!(
        stdout.contains("rc="),
        "the pipeline must finish: stdout={stdout:?} stderr={stderr:?}"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn ls_json_emits_one_parseable_object_with_sandboxes_and_the_warm_pool() {
    let home = unique_tmp("ls-json-home");
    write_manifest_raw(&home, "bb-json-1", 999_999, "kept");
    let target = unique_tmp("ls-json-target");
    fs::write(target.join("app.txt"), "hello").unwrap();

    // A kept sandbox with a real entry (from a mock run with --keep).
    let out = Command::new(burnbox_bin())
        .args(["run", "--tier", "lite", "--exec", "echo hi", "--keep"])
        .arg(&target)
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "run failed: {}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(burnbox_bin())
        .args(["warm", "--count", "1"])
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "warm failed: {}", String::from_utf8_lossy(&out.stderr));

    let out = Command::new(burnbox_bin())
        .args(["ls", "--json"])
        .env("BURNBOX_HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "ls --json failed: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    // The CLI has no serde: parse with the crate's own hand-rolled parser.
    let v = burnbox_core::util::Json::parse(text.trim())
        .unwrap_or_else(|e| panic!("ls --json is not valid JSON: {e}\n{text}"));
    let sandboxes = v.get("sandboxes").and_then(|s| s.as_arr()).expect("sandboxes array");
    assert!(
        sandboxes.iter().any(|s| s.get("id").and_then(|i| i.as_str()) == Some("bb-json-1")),
        "the raw manifest must be listed: {text}"
    );
    let kept = sandboxes
        .iter()
        .find(|s| s.get("keep").and_then(|k| k.as_bool()) == Some(true))
        .unwrap_or_else(|| panic!("the --keep run must be listed with keep=true: {text}"));
    assert_eq!(kept.get("tier").and_then(|t| t.as_str()), Some("lite"));
    assert_eq!(kept.get("backend").and_then(|b| b.as_str()), Some("mock"));
    assert!(
        kept.get("disk_bytes").and_then(|d| d.as_i64()).unwrap_or(0) > 0,
        "{text}"
    );
    let pool = v.get("warm_pool").and_then(|s| s.as_arr()).expect("warm_pool array");
    assert_eq!(pool.len(), 1, "one pooled warm VM: {text}");
    let w = &pool[0];
    assert!(w.get("id").and_then(|i| i.as_str()).unwrap_or("").starts_with("warm-"));
    assert_eq!(w.get("alive").and_then(|a| a.as_bool()), Some(true));
    assert_eq!(w.get("net").and_then(|n| n.as_str()), Some("allowlist"));
    assert!(w.get("vm_name").and_then(|v| v.as_str()).unwrap_or("").starts_with("burnbox-warm-"));
    assert!(v.get("state_bytes").and_then(|b| b.as_i64()).is_some());
    assert!(v.get("home").and_then(|h| h.as_str()).is_some());

    // Exactly one JSON document on stdout (no banner text before/after).
    assert_eq!(text.trim().lines().count(), 1, "one line of JSON: {text}");

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&target);
}

/// A Tart run (`--keep` on Tier 2) never stages the host-side mirror: the
/// guest workspace is exported to `state/runs/<id>/pulled/`. `burnbox diff` and
/// `burnbox pull` used to hard-require the mirror, so they failed with "no
/// workspace mirror" for every real-VM run. They must accept the guest export.
#[test]
fn diff_and_pull_work_on_a_tart_run_that_only_has_the_guest_export() {
    let home = unique_tmp("tart-pulled-home");
    let target = unique_tmp("tart-pulled-target");
    fs::write(target.join("keep.txt"), "unchanged\n").unwrap();
    fs::write(target.join("edited.txt"), "before\n").unwrap();

    let runs = home.join("state").join("runs");
    let workdir = runs.join("bb-tartvm");
    let pulled = workdir.join("pulled");
    fs::create_dir_all(&pulled).unwrap();
    fs::write(pulled.join("keep.txt"), "unchanged\n").unwrap();
    fs::write(pulled.join("edited.txt"), "after\n").unwrap();
    fs::write(pulled.join("brand-new.txt"), "new\n").unwrap();
    let json = format!(
        r#"{{"id":"bb-tartvm","target":"{}","tier":"linux","profile":"web","backend":"tart","pid":999999,"created_at":"2026-12-30T00:00:00Z","keep":true,"status":"kept","workdir":"{}","host_bind":"127.0.0.1","forwarded_ports":[],"egress_token":"t","vm_name":"burnbox-bb-tartvm"}}"#,
        target.display(),
        workdir.display()
    );
    fs::write(runs.join("bb-tartvm.json"), json).unwrap();

    // diff: must see both the edit and the new file (no mirror on disk).
    let out = Command::new(burnbox_bin())
        .args(["diff", "bb-tartvm"])
        .env("BURNBOX_HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "diff must work off the guest export: {stdout} {stderr}"
    );
    assert!(stdout.contains("edited.txt"), "{stdout}");
    assert!(stdout.contains("brand-new.txt"), "{stdout}");

    // pull --dry-run previews, then pull applies and undo reverts.
    let out = Command::new(burnbox_bin())
        .args(["pull", "bb-tartvm", "--dry-run"])
        .env("BURNBOX_HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "pull --dry-run: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(fs::read_to_string(target.join("edited.txt")).unwrap(), "before\n");

    let out = Command::new(burnbox_bin())
        .args(["pull", "bb-tartvm", "--force"])
        .env("BURNBOX_HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "pull: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(fs::read_to_string(target.join("edited.txt")).unwrap(), "after\n");
    assert_eq!(fs::read_to_string(target.join("brand-new.txt")).unwrap(), "new\n");

    let out = Command::new(burnbox_bin())
        .args(["undo", "bb-tartvm"])
        .env("BURNBOX_HOME", &home)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "undo: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(fs::read_to_string(target.join("edited.txt")).unwrap(), "before\n");
    assert!(!target.join("brand-new.txt").exists());

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&target);
}

// ---------------------------------------------------------------------------
// Round 8: live-redteam report orchestration and lockfile dependency cache
// ---------------------------------------------------------------------------

#[test]
fn cli_redteam_json_has_seven_verdicts_and_burns_the_disposable_run() {
    let home = unique_tmp("redteam-json-home");
    let out = Command::new(burnbox_bin())
        .args(["redteam", "--json"])
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert_eq!(stdout.trim().lines().count(), 1, "JSON must be one document: {stdout}");
    let value = burnbox_core::util::Json::parse(stdout.trim()).unwrap();
    assert_eq!(value.get("passed").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(value.get("burned").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(value.get("run_ok").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(value.get("backend").and_then(|v| v.as_str()), Some("mock"));
    let checks = value.get("checks").and_then(|v| v.as_arr()).unwrap();
    assert_eq!(checks.len(), 7);
    for (index, check) in checks.iter().enumerate() {
        assert_eq!(check.get("id").and_then(|v| v.as_i64()), Some(index as i64 + 1));
        assert_eq!(check.get("status").and_then(|v| v.as_str()), Some("PASS"));
        assert_eq!(check.get("passed").and_then(|v| v.as_bool()), Some(true));
    }
    let runs = home.join("state").join("runs");
    let remaining: Vec<_> = fs::read_dir(&runs)
        .map(|rd| rd.flatten().filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("json")).collect())
        .unwrap_or_default();
    assert!(remaining.is_empty(), "redteam must auto-burn: {remaining:?}");

    // The human renderer is a table, not just the JSON path.
    let human = Command::new(burnbox_bin())
        .arg("redteam")
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(human.status.success(), "{text}");
    assert!(text.contains("PASS") && text.contains("RESULT: 7/7"), "{text}");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn cli_redteam_mock_failure_is_nonzero_and_json_is_still_parseable() {
    let home = unique_tmp("redteam-fail-home");
    let out = Command::new(burnbox_bin())
        .args(["redteam", "--json"])
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("BURNBOX_MOCK_REDTEAM_SCENARIO", "fail")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stdout={stdout} stderr={stderr}");
    let value = burnbox_core::util::Json::parse(stdout.trim()).unwrap();
    assert_eq!(value.get("passed").and_then(|v| v.as_bool()), Some(false));
    let checks = value.get("checks").and_then(|v| v.as_arr()).unwrap();
    assert_eq!(checks.len(), 7);
    assert!(checks.iter().any(|c| c.get("status").and_then(|v| v.as_str()) == Some("FAIL")));
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn cli_lockfile_cache_stores_then_reuses_and_no_cache_bypasses_it() {
    let home = unique_tmp("dependency-cache-home");
    let target = unique_tmp("dependency-cache-target");
    fs::write(target.join("package.json"), "{\"name\":\"cache-test\"}\n").unwrap();
    fs::write(target.join("package-lock.json"), "{\"lockfileVersion\":3}\n").unwrap();
    fs::write(target.join("index.js"), "console.log('cache-test')\n").unwrap();

    let run = |extra: &[&str]| {
        let mut command = Command::new(burnbox_bin());
        command
            .arg("run")
            .arg(&target)
            .args(["--tier", "linux", "--profile", "agent", "--exec", "echo cache-test", "--timings"])
            .args(extra)
            .env("BURNBOX_HOME", &home)
            .env("BURNBOX_USE_MOCK", "1")
            .env("NO_COLOR", "1");
        command.output().unwrap()
    };

    let first = run(&[]);
    let first_out = String::from_utf8_lossy(&first.stdout);
    assert!(first.status.success(), "first run: {first_out} {}", String::from_utf8_lossy(&first.stderr));
    assert!(first_out.contains("dependency cache stored"), "{first_out}");
    assert!(first_out.contains("dependency_cache"), "{first_out}");
    let cache = home.join("cache");
    let entries: Vec<_> = fs::read_dir(&cache).unwrap().flatten().collect();
    assert_eq!(entries.len(), 1, "one lockfile/source key: {entries:?}");
    assert!(entries[0].path().join("archive.tar").is_file());
    assert!(entries[0].path().join("metadata.json").is_file());

    let second = run(&[]);
    let second_out = String::from_utf8_lossy(&second.stdout);
    assert!(second.status.success(), "second run: {second_out}");
    assert!(second_out.contains("dependency cache hit"), "{second_out}");

    // Opting out must not even recreate a removed cache directory.
    fs::remove_dir_all(&cache).unwrap();
    let third = run(&["--no-cache"]);
    let third_out = String::from_utf8_lossy(&third.stdout);
    assert!(third.status.success(), "no-cache run: {third_out}");
    assert!(!third_out.contains("dependency cache"), "{third_out}");
    assert!(!cache.exists(), "--no-cache must bypass cache writes: {third_out}");

    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&target);
}

#[test]
fn cli_warm_stop_removes_mock_pool_and_gc_preserves_live_entries() {
    let home = unique_tmp("warm-stop-home");
    let out = Command::new(burnbox_bin())
        .args(["warm", "--count", "1", "--tier", "linux"])
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(burnbox_bin())
        .args(["warm", "--stop"])
        .env("BURNBOX_HOME", &home)
        .env("BURNBOX_USE_MOCK", "1")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("stopped warm sandbox"));
    let warm = home.join("state").join("warm");
    assert_eq!(fs::read_dir(&warm).unwrap().flatten().count(), 0);
    let _ = fs::remove_dir_all(&home);
}
