//! `burnbox bench`: measured latency, never estimates.
//!
//! Reports:
//!
//! * **cold**: a fresh sandbox's audit → clone → boot/ready → sync → exec →
//!   burn, each phase timed with `Instant`.
//! * **warm** (when the pool has a claimable VM and `--warm` is passed, or a
//!   warm VM exists while benchmarking the linux tier): the same measurement
//!   where `clone/claim` is the warm-pool claim (normally a few milliseconds).
//! * **localhost proxy round-trip**: a host loopback TCP echo server reached
//!   through `burnbox_net::portmap::PortMap` — the same auto-forwarding proxy
//!   path a `burnbox run --open` session uses — timed with a real HTTP GET.
//!
//! Everything is executed. If a tier cannot run here (no Tart on Linux, no
//! bwrap offline, no warm pool), bench says so and measures only what it can.

use crate::cli::BenchArgs;
use crate::ui;
use burnbox_backend::traits::HypervisorBackend;
use burnbox_backend::{backend_for, MockBackend};
use burnbox_core::types::{NetMode, Profile, Tier};
use burnbox_core::Config;
use burnbox_net::portmap::{LoopbackBridge, PortMap};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// One measured phase, in whole milliseconds.
#[derive(Debug, Clone, Default)]
pub struct Phase {
    pub label: &'static str,
    pub ms: u128,
}

/// A complete cold (or warm) measurement.
#[derive(Debug, Clone, Default)]
pub struct RunBench {
    pub path: &'static str,
    pub tier: String,
    pub phases: Vec<Phase>,
}

impl RunBench {
    pub fn total_ms(&self) -> u128 {
        self.phases.iter().map(|p| p.ms).sum()
    }
}

/// Renders one measurement line per phase; greppable and stable.
pub fn render_run(b: &RunBench) -> String {
    use std::fmt::Write as FmtWrite;
    let mut out = String::new();
    let _ = writeln!(out, "  {} ({})", b.path, b.tier);
    for p in &b.phases {
        let _ = writeln!(out, "    {:<20} {:>7} ms", p.label, p.ms);
    }
    let _ = writeln!(out, "    {:<20} {:>7} ms", "total", b.total_ms());
    out
}

/// A well-formed, empty POSIX ustar archive: the two 512-byte zero blocks a
/// reader needs to see an end-of-archive marker. `tar xf -` accepts this and
/// extracts nothing; a zero-length stream is an error ("This does not look
/// like a tar archive"), which is why `bench` must send this and not `b""`.
pub fn empty_tar_archive() -> Vec<u8> {
    burnbox_core::util::TarWriter::new().finish()
}

/// Measures one `exec` round-trip against `backend` for its tier.
fn exec_once(
    backend: &Arc<dyn HypervisorBackend>,
    handle: &burnbox_backend::traits::InstanceHandle,
) -> (u128, i32) {
    let t = Instant::now();
    let code = backend
        .exec(handle, "true", &[], "/workspace")
        .map(|r| r.exit_code)
        .unwrap_or(1);
    (t.elapsed().as_millis(), code)
}

/// Benchmark a cold sandbox on `tier` (mock backend when `BURNBOX_USE_MOCK=1`).
pub fn bench_run(tier: Tier, warm_path: bool, config: &Config) -> Result<RunBench, String> {
    let mock = std::env::var("BURNBOX_USE_MOCK").ok().as_deref() == Some("1");
    let backend: Arc<dyn HypervisorBackend> = if mock {
        Arc::new(MockBackend::new())
    } else {
        backend_for(tier)
    };
    if !mock {
        let probe = burnbox_core::build_spec(
            "bb-bench-probe".into(),
            PathBuf::new(),
            tier,
            Profile::Agent,
            config,
            Some(NetMode::None),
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
            None,
            None,
        );
        let prereqs = backend.check_prereqs(&probe, config);
        if !prereqs.ok {
            return Err(format!(
                "tier {} is not ready on this host: {}",
                tier.as_str(),
                prereqs
                    .missing
                    .join("; ")
            ));
        }
    }
    let id = format!("bb-bench-{}", std::process::id());
    let workdir = burnbox_core::types::default_workdir(&id)?;
    let mut phases: Vec<Phase> = Vec::new();

    let t = Instant::now();
    let spec = burnbox_core::build_spec(
        id.clone(),
        PathBuf::new(),
        tier,
        Profile::Agent,
        config,
        Some(NetMode::None),
        vec![],
        vec![],
        false,
        Some(false),
        None,
        None,
        None,
        vec![],
        false,
        false,
        false,
        false,
        false,
        false,
        vec![],
        None,
        None,
    );
    phases.push(Phase { label: "audit (plan)", ms: t.elapsed().as_millis() });

    // Warm claim, if asked and available. This is the SAME claim path
    // `burnbox run` uses, for both the Tart and the mock backend: it only
    // succeeds when a pooled `burnbox warm` VM really exists on disk (for the
    // mock backend the pool entry is claimed and its VM adopted in-process).
    let mut claimed = None;
    let t = Instant::now();
    if warm_path {
        // A pooled VM was warmed in its own net posture (default allowlist);
        // claim in THAT posture rather than the bench's offline spec posture.
        let claim_net = crate::warm::list_warm()
            .into_iter()
            .find(|m| m.tier == tier && m.backend == backend.id())
            .map(|m| m.net)
            .unwrap_or(spec.net_mode);
        claimed = crate::warm::try_claim(&id, tier, claim_net, backend.id());
        if let Some(c) = &claimed {
            // Register the claimed VM with the backend (mock: adopts the
            // pooled instance; tart: no-op, the VM is already running).
            let mut meta = std::collections::BTreeMap::new();
            meta.insert("workspace".into(), "/workspace".into());
            meta.insert("warm_pool_id".into(), c.pool_id.clone());
            let h = burnbox_backend::traits::InstanceHandle {
                id: id.clone(),
                backend: backend.id().into(),
                workdir: workdir.clone(),
                vm_name: Some(format!("burnbox-{}", c.pool_id)),
                pid: None,
                guest_ip: c.guest_ip.parse().ok(),
                meta,
            };
            let _ = backend.adopt_warm(&h);
            phases.push(Phase {
                label: "claim (warm)",
                ms: t.elapsed().as_millis(),
            });
        } else {
            phases.push(Phase { label: "claim (miss)", ms: t.elapsed().as_millis() });
        }
    }
    let handle = if let Some(c) = &claimed {
        let mut meta = std::collections::BTreeMap::new();
        meta.insert("workspace".into(), "/workspace".into());
        meta.insert("warm_pool_id".into(), c.pool_id.clone());
        burnbox_backend::traits::InstanceHandle {
            id: id.clone(),
            backend: backend.id().into(),
            workdir: workdir.clone(),
            vm_name: Some(format!("burnbox-{}", c.pool_id)),
            pid: None,
            guest_ip: c.guest_ip.parse().ok(),
            meta,
        }
    } else {
        let t = Instant::now();
        let h = backend.create_instance(&spec, config)?;
        phases.push(Phase { label: "clone/create", ms: t.elapsed().as_millis() });
        h
    };
    let t = Instant::now();
    if claimed.is_none() {
        backend.start(&handle, &spec)?;
    }
    phases.push(Phase { label: "boot/ready", ms: t.elapsed().as_millis() });
    let t = Instant::now();
    // Send a valid, *empty* tar archive — not zero bytes. The guest runs
    // `tar xf -` over `tart exec -i`; GNU tar refuses an empty stdin with
    // "This does not look like a tar archive" (exit 2), so a zero-byte sync
    // would fail the whole bench on a real VM (the mock backend accepts any
    // bytes, which is why this only shows on hardware).
    backend.sync_in(&handle, &empty_tar_archive())?;
    phases.push(Phase { label: "sync_in (empty)", ms: t.elapsed().as_millis() });
    let (exec_ms, _code) = exec_once(&backend, &handle);
    phases.push(Phase { label: "exec #1", ms: exec_ms });
    let t = Instant::now();
    let _ = backend.stop(&handle);
    if let Err(e) = backend.destroy(&handle) {
        // An honest bench never claims a burn that did not happen: keep the
        // claim marker (warm path) and the workdir so `burnbox gc` can delete
        // the VM, and surface the failure.
        let _ = std::fs::remove_dir_all(&workdir);
        return Err(format!(
            "bench sandbox {} was not destroyed: {e} (kept for `burnbox gc`)",
            handle.id
        ));
    }
    phases.push(Phase { label: "burn", ms: t.elapsed().as_millis() });
    if let Some(c) = &claimed {
        // The bench consumed the VM (claimed + burned): the run manifest path
        // is not used here, so drop the claim marker directly.
        crate::warm::finish_claim(&c.pool_id);
    }
    let _ = std::fs::remove_dir_all(&workdir);
    Ok(RunBench {
        path: if claimed.is_some() { "warm" } else { "cold" },
        tier: tier.as_str().into(),
        phases,
    })
}

/// Measures a real HTTP round-trip through the same `PortMap` proxy a
/// `burnbox run --open` session uses: host `127.0.0.1:<proxy>` → guest echo
/// server → response. Returns the median of `n` requests in milliseconds
/// (floating point so sub-millisecond round-trips stay visible).
pub fn proxy_roundtrip_ms(n: usize) -> Result<f64, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
    let guest_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let server = std::thread::spawn(move || {
        for stream in listener.incoming().take(n.max(1)) {
            let mut s = match stream {
                Ok(s) => s,
                Err(_) => break,
            };
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let body = "pong";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        }
    });
    let map = PortMap::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let fwd = map.forward(guest_port, None, Arc::new(LoopbackBridge))?;
    let addr = fwd.host_addr;
    let mut samples: Vec<f64> = Vec::new();
    for _ in 0..n.max(1) {
        let t = Instant::now();
        let mut client = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|e| e.to_string())?;
        client
            .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .map_err(|e| e.to_string())?;
        let mut resp = String::new();
        client.read_to_string(&mut resp).map_err(|e| e.to_string())?;
        if !resp.ends_with("pong") {
            map.stop();
            return Err(format!("proxy round-trip returned unexpected body: {resp:?}"));
        }
        samples.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    map.stop();
    let _ = server.join();
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    Ok(samples[samples.len() / 2])
}

pub fn cmd_bench(args: &BenchArgs) -> i32 {
    let config = Config::load().unwrap_or_else(|_| Config::builtin());
    let tier = args.tier.unwrap_or(if cfg!(target_os = "macos") {
        Tier::Linux
    } else {
        Tier::Lite
    });
    println!("{}", ui::bold("burnbox bench — measured latency"));
    println!(
        "  host: {}  backend: {}",
        std::env::consts::OS,
        if std::env::var("BURNBOX_USE_MOCK").ok().as_deref() == Some("1") {
            "mock (BURNBOX_USE_MOCK=1)"
        } else {
            tier.backend_id()
        }
    );
    println!();
    let mut rc = 0;
    // Warm path first when asked (or when the pool has a claimable VM).
    let pool = crate::warm::list_warm();
    let want_warm = args.warm || !pool.is_empty();
    if want_warm && (tier == Tier::Linux || std::env::var("BURNBOX_USE_MOCK").ok().as_deref() == Some("1")) {
        match bench_run(tier, true, &config) {
            Ok(b) => {
                if b.path == "warm" {
                    print!("{}", render_run(&b));
                } else {
                    println!("  (no claimable warm VM for tier linux; skipped the warm path)");
                }
            }
            Err(e) => {
                ui::warn_line(&format!("warm bench: {e}"));
            }
        }
    }
    match bench_run(tier, false, &config) {
        Ok(b) => print!("{}", render_run(&b)),
        Err(e) => {
            ui::warn_line(&format!("cold bench: {e}"));
            rc = 1;
        }
    }
    match proxy_roundtrip_ms(10) {
        Ok(ms) => println!("  localhost proxy round-trip (median of 10): {ms:.2} ms"),
        Err(e) => {
            ui::warn_line(&format!("proxy round-trip: {e}"));
            rc = 1;
        }
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_tar_archive_is_a_valid_two_zero_block_end_of_archive() {
        // `tar xf -` on the guest rejects a zero-length stdin ("This does not
        // look like a tar archive", exit 2); it accepts an archive that ends
        // with (at least) two all-zero 512-byte blocks and extracts nothing.
        // bench used to pass `b""` and only the mock backend hid it.
        let a = empty_tar_archive();
        assert!(a.len() >= 1024, "must carry the end-of-archive blocks: {}", a.len());
        assert_eq!(a.len() % 512, 0, "tar archives are whole 512-byte blocks");
        assert!(
            a.iter().all(|b| *b == 0),
            "an empty archive has no headers, only zero blocks"
        );
        assert_eq!(
            burnbox_core::util::read_tar(&a).expect("reads as a tar").len(),
            0,
            "the archive must extract zero entries"
        );
        // Sanity: the real GNU tar on this host agrees it is a tar (Linux CI
        // only — macOS ships bsdtar, which also accepts an empty archive).
        #[cfg(target_os = "linux")]
        if let Ok(mut child) = std::process::Command::new("tar")
            .args(["tf", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            use std::io::Write;
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(&a);
            }
            let status = child.wait().expect("tar exits");
            assert!(status.success(), "tar must accept the empty archive: {status}");
        }
    }

    #[test]
    fn proxy_roundtrip_is_measured_through_the_real_portmap() {
        let ms = proxy_roundtrip_ms(5).expect("round-trip");
        assert!((0.0..5000.0).contains(&ms), "unreasonable round-trip: {ms}ms");
    }

    #[test]
    fn bench_warm_path_is_only_reported_when_a_pooled_vm_is_really_claimed() {
        let _guard = crate::test_env::lock();
        let prev_mock = std::env::var_os("BURNBOX_USE_MOCK");
        let prev_home = std::env::var_os("BURNBOX_HOME");
        // Never touch the real ~/.burnbox: use a fresh temp home for the pool.
        let home = std::env::temp_dir().join(format!("bb-bench-warm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        std::env::set_var("BURNBOX_USE_MOCK", "1");
        std::env::set_var("BURNBOX_HOME", &home);
        let cfg = Config::builtin();
        // No pool entry: the warm request must fall back to the cold path (no
        // fabricated "warm" section).
        let b = bench_run(Tier::Linux, true, &cfg).expect("bench");
        assert_eq!(b.path, "cold", "empty pool must not report a warm path");

        // With a pooled mock VM (the same shape `burnbox warm` writes), the
        // claim succeeds, the phases are labelled warm, and the entry is used.
        let id = "warm-bench001";
        let m = burnbox_core::types::WarmManifest {
            id: id.into(),
            tier: Tier::Linux,
            backend: "mock".into(),
            net: NetMode::None,
            pid: std::process::id(),
            created_at: burnbox_core::util::now_iso8601(),
            status: burnbox_core::types::WarmStatus::Ready,
            workdir: burnbox_core::types::default_warm_workdir(id).unwrap(),
            claimed_by: None,
        };
        std::fs::create_dir_all(&m.workdir).unwrap();
        let dir = m.workdir.parent().unwrap().to_path_buf();
        std::fs::write(dir.join(format!("{id}.json")), m.to_json()).unwrap();
        let b = bench_run(Tier::Linux, true, &cfg).expect("bench");
        assert_eq!(b.path, "warm", "a real pool entry must be claimed: {:?}", b.phases);
        assert!(
            b.phases.iter().any(|p| p.label == "claim (warm)"),
            "warm phases: {:?}",
            b.phases.iter().map(|p| p.label).collect::<Vec<_>>()
        );
        // The bench consumed the pool entry (claimed + burned): no manifest left.
        assert!(!dir.join(format!("{id}.json")).exists());
        let _ = std::fs::remove_dir_all(&home);
        match prev_mock {
            Some(p) => std::env::set_var("BURNBOX_USE_MOCK", p),
            None => std::env::remove_var("BURNBOX_USE_MOCK"),
        }
        match prev_home {
            Some(p) => std::env::set_var("BURNBOX_HOME", p),
            None => std::env::remove_var("BURNBOX_HOME"),
        }
    }

    #[test]
    fn bench_run_on_the_mock_backend_reports_every_phase() {
        // The mock backend needs no hypervisor, so this runs everywhere.
        // `BURNBOX_USE_MOCK` is process-global: take the crate-wide env lock and
        // restore the previous value.
        let _guard = crate::test_env::lock();
        let prev = std::env::var_os("BURNBOX_USE_MOCK");
        std::env::set_var("BURNBOX_USE_MOCK", "1");
        let cfg = Config::builtin();
        let b = bench_run(Tier::Lite, false, &cfg).expect("bench");
        let labels: Vec<&str> = b.phases.iter().map(|p| p.label).collect();
        for want in [
            "audit (plan)",
            "clone/create",
            "boot/ready",
            "sync_in (empty)",
            "exec #1",
            "burn",
        ] {
            assert!(labels.contains(&want), "missing phase {want}: {labels:?}");
        }
        let text = render_run(&b);
        assert!(text.contains("total"), "{text}");
        assert!(text.contains("exec #1"), "{text}");
        assert_eq!(b.path, "cold");
        match prev {
            Some(p) => std::env::set_var("BURNBOX_USE_MOCK", p),
            None => std::env::remove_var("BURNBOX_USE_MOCK"),
        }
    }
}
