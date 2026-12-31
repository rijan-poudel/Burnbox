//! `/proc/net/tcp{,6}` listener parser and polling watcher for zero-config
//! localhost auto-forwarding.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub const TCP_LISTEN: &str = "0A";
pub const DEFAULT_IGNORE_PORTS: &[u16] = &[22, 53, 68, 631, 5353];

/// Parses listening (`0A`) TCP ports from a `/proc/net/tcp` or `/proc/net/tcp6`
/// formatted table.
pub fn parse_proc_net_tcp(contents: &str, ignore: &[u16]) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in contents.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // sl, local_address, rem_address, st, tx_queue:rx_queue, ...
        if fields.len() < 4 || fields[3] != TCP_LISTEN {
            continue;
        }
        let Some((_, port_hex)) = fields[1].rsplit_once(':') else {
            continue;
        };
        if let Ok(port) = u16::from_str_radix(port_hex, 16) {
            if port > 0 && !ignore.contains(&port) && !ports.contains(&port) {
                ports.push(port);
            }
        }
    }
    ports.sort_unstable();
    ports
}

/// Reads live listening TCP ports from a guest `/proc` mount (or host `/proc`
/// in tests). Returns an empty list on non-Linux hosts.
pub fn read_listening_ports(
    proc_dir: Option<&Path>,
    ignore: &[u16],
) -> Vec<u16> {
    let base = proc_dir.map(Path::to_path_buf).unwrap_or_else(|| Path::new("/proc").to_path_buf());
    let mut ports = Vec::new();
    for file in ["net/tcp", "net/tcp6"] {
        if let Ok(contents) = fs::read_to_string(base.join(file)) {
            for p in parse_proc_net_tcp(&contents, ignore) {
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
        }
    }
    ports.sort_unstable();
    ports
}

pub struct PortWatcher {
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PortWatcher {
    /// Polls a local `/proc` mount for listening TCP ports (Tier 1).
    pub fn spawn<F>(
        poll_interval_ms: u64,
        proc_dir: Option<std::path::PathBuf>,
        ignore: Vec<u16>,
        on_change: F,
    ) -> Self
    where
        F: FnMut(Vec<u16>) + Send + 'static,
    {
        Self::spawn_with(
            poll_interval_ms,
            move || read_listening_ports(proc_dir.as_deref(), &ignore),
            on_change,
        )
    }

    /// Polls an arbitrary port probe (e.g. the guest's `/proc/net/tcp{,6}` read
    /// over `tart exec`) and reports port-list changes to `on_change`.
    pub fn spawn_with<P, F>(poll_interval_ms: u64, mut probe: P, mut on_change: F) -> Self
    where
        P: FnMut() -> Vec<u16> + Send + 'static,
        F: FnMut(Vec<u16>) + Send + 'static,
    {
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&shutdown);
        let thread = thread::spawn(move || {
            let mut previous: Vec<u16> = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                let mut current = probe();
                current.sort_unstable();
                current.dedup();
                if current != previous {
                    on_change(current.clone());
                    previous = current;
                }
                thread::sleep(Duration::from_millis(poll_interval_ms.max(50)));
            }
        });
        Self {
            shutdown,
            thread: Some(thread),
        }
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for PortWatcher {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346 1 0000000000000000 100 0 0 10 0
   2: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12347 1 0000000000000000 100 0 0 10 0
   3: 0100007F:0BB8 0100007F:C001 01 00000000:00000000 00:00000000 00000000     0        0 12348 1 0000000000000000 100 0 0 10 0
";

    #[test]
    fn parses_listen_state_and_ignores_noise() {
        let ports = parse_proc_net_tcp(SAMPLE, DEFAULT_IGNORE_PORTS);
        assert_eq!(ports, vec![3000, 8080]);
    }
}
